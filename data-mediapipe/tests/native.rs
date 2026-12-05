use std::path::Path;
use std::time::Duration;

use data_graph::{DataGraph, END, ExecutionConfig, START};
use data_mediapipe::{
    MediaPipeNode, MediaPipeOutput, PacketBatch, PacketType, SendStatus, SessionEvent,
    SessionLimits, SessionPacket, TimedPacket,
};
use serde_json::json;
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(5);

fn node(config: &str) -> MediaPipeNode {
    let config = Path::new(env!("CARGO_MANIFEST_DIR")).join(config);
    if let Some(library) = std::env::var_os("DATA_MEDIAPIPE_LIBRARY") {
        return MediaPipeNode::from_library("mediapipe", library, config);
    }
    let runner = std::env::var_os("DATA_MEDIAPIPE_RUNNER")
        .expect("set DATA_MEDIAPIPE_LIBRARY or DATA_MEDIAPIPE_RUNNER");
    MediaPipeNode::new("mediapipe", runner, config)
}

fn presence(input_type: PacketType) -> MediaPipeNode {
    node("examples/presence.pbtxt")
        .input("in", "input", input_type)
        .output("out", "output", input_type)
        .output("present", "present", PacketType::Bool)
}

fn graph(input_type: PacketType) -> DataGraph {
    DataGraph::builder("native")
        .channels(&["input", "output", "present"])
        .node(presence(input_type))
        .edge(START, "mediapipe")
        .edge("mediapipe", END)
        .build()
        .unwrap()
}

fn synchronized() -> MediaPipeNode {
    node("tests/fixtures/synchronized.pbtxt")
        .input("in", "input", PacketType::Text)
        .input("aux", "aux_in", PacketType::Text)
        .output("out", "output", PacketType::Text)
        .output("aux_out", "aux_output", PacketType::Text)
}

fn text(timestamp: i64, value: &str) -> TimedPacket {
    TimedPacket {
        timestamp,
        value: json!(value),
    }
}

fn input_batch(packets: impl IntoIterator<Item = TimedPacket>) -> PacketBatch {
    [("in".into(), packets.into_iter().collect())].into()
}

async fn next(output: &mut MediaPipeOutput) -> Option<SessionEvent> {
    timeout(TIMEOUT, output.recv())
        .await
        .expect("output stalled")
}

#[tokio::test]
#[ignore = "requires the native runner built against the sibling MediaPipe checkout"]
async fn runs_real_calculators_with_exact_timestamps_and_typed_packets() {
    for (kind, value) in [
        (PacketType::Text, json!("你好")),
        (PacketType::Bool, json!(false)),
        (PacketType::Int32, json!(0)),
        (PacketType::Float32, json!(1.25)),
        (PacketType::Bytes, json!("AP/+")),
    ] {
        let timestamp = 9_007_199_254_740_993_i64;
        let input = json!([{"timestamp": timestamp, "value": value}]);
        let state = graph(kind)
            .invoke(
                [("input".into(), input.clone())].into(),
                ExecutionConfig::new("native"),
            )
            .await
            .unwrap();
        assert_eq!(state["output"], input);
        assert!(
            state["present"]
                .as_array()
                .unwrap()
                .contains(&json!({"timestamp": timestamp, "value": true}))
        );
    }
}

#[tokio::test]
#[ignore = "requires the native runner built against the sibling MediaPipe checkout"]
async fn returns_an_empty_batch_and_rejects_out_of_order_timestamps() {
    let graph = graph(PacketType::Text);
    let state = graph
        .invoke(
            [("input".into(), json!([]))].into(),
            ExecutionConfig::new("empty"),
        )
        .await
        .unwrap();
    assert_eq!(state["output"], json!([]));

    let input = json!([{"timestamp": 2, "value": "a"}, {"timestamp": 1, "value": "b"}]);
    let error = graph
        .invoke(
            [("input".into(), input)].into(),
            ExecutionConfig::new("out-of-order"),
        )
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("requires strictly increasing MediaPipe timestamps")
    );
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn single_input_single_output() {
    let packet = text(10, "first");
    let output = timeout(
        TIMEOUT,
        presence(PacketType::Text).run_once(input_batch([packet.clone()])),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(output["out"], vec![packet]);
    assert_eq!(output["present"][0].value, json!(true));
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn single_input_streaming_output_with_small_queues() {
    let node = presence(PacketType::Text).with_session_limits(SessionLimits {
        input_queue_capacity: 2,
        output_queue_capacity: 1,
        max_collected_packets: 1,
        ..SessionLimits::default()
    });
    let packets: Vec<_> = (0..128).map(|timestamp| text(timestamp, "batch")).collect();
    let mut output = node
        .stream_once(input_batch(packets.clone()))
        .await
        .unwrap();
    let mut received = Vec::new();
    let mut presence_packets = 0;
    loop {
        match next(&mut output).await {
            Some(SessionEvent::Packet { stream, packet }) if stream == "out" => {
                received.push(packet);
            }
            Some(SessionEvent::Packet { stream, packet }) if stream == "present" => {
                assert_eq!(packet.value, json!(true));
                presence_packets += 1;
            }
            Some(SessionEvent::Completed) => break,
            other => panic!("unexpected output: {other:?}"),
        }
    }
    assert_eq!(received, packets);
    assert_eq!(presence_packets, packets.len());
    assert!(next(&mut output).await.is_none());
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn streaming_input_single_output_matches_run_once() {
    let node = presence(PacketType::Text);
    let packets = [text(10, "first"), text(11, "second")];
    let (input, output) = node.open_session().await.unwrap().split();
    let mut result = Box::pin(output.collect());
    input.send("in", &packets[0]).await.unwrap();
    assert!(
        timeout(Duration::from_millis(30), &mut result)
            .await
            .is_err(),
        "the aggregate resolved before the inputs closed"
    );
    input.send("in", &packets[1]).await.unwrap();
    input.finish_inputs().unwrap();
    let collected = timeout(TIMEOUT, result).await.unwrap().unwrap();
    let batch = node.run_once(input_batch(packets)).await.unwrap();
    assert_eq!(collected, batch);
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn streaming_input_streaming_output_arrives_before_next_input_or_close() {
    let node = presence(PacketType::Text);
    let (input, mut output) = node.open_session().await.unwrap().split();
    for packet in [text(10, "first"), text(11, "second")] {
        input.send("in", &packet).await.unwrap();
        // Wait for both outputs before sending the next packet or closing
        // the input. A runner that waits for EOF cannot pass this test.
        let mut seen = Vec::new();
        for _ in 0..2 {
            match next(&mut output).await {
                Some(SessionEvent::Packet {
                    stream,
                    packet: result,
                }) => {
                    assert_eq!(result.timestamp, packet.timestamp);
                    let expected = if stream == "out" {
                        packet.value.clone()
                    } else {
                        assert_eq!(stream, "present");
                        json!(true)
                    };
                    assert_eq!(result.value, expected);
                    seen.push(stream);
                }
                other => panic!("output before input close: {other:?}"),
            }
        }
        seen.sort();
        assert_eq!(seen, vec!["out", "present"]);
    }
    input.finish_inputs().unwrap();
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Completed)
    ));
    assert!(next(&mut output).await.is_none());
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn advances_sparse_port_and_closes_ports_independently() {
    let (input, mut output) = synchronized().open_session().await.unwrap().split();
    let first = text(10, "unblocked by a bound");
    input.send("in", &first).await.unwrap();
    assert!(
        timeout(Duration::from_millis(30), output.recv())
            .await
            .is_err()
    );
    input.advance_bound("aux", 11).unwrap();
    assert!(input.advance_bound("aux", 10).is_err());
    assert!(input.try_send("aux", &text(10, "too late")).is_err());
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Packet { stream, packet }) if stream == "out" && packet == first
    ));

    input.close_input("aux").unwrap();
    assert!(input.try_send("aux", &text(11, "closed")).is_err());
    let second = text(12, "other port still open");
    input.send("in", &second).await.unwrap();
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Packet { stream, packet }) if stream == "out" && packet == second
    ));
    input.close_input("in").unwrap();
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Completed)
    ));
    assert!(next(&mut output).await.is_none());
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn unbound_and_empty_ports_do_not_stall_synchronized_inputs() {
    let packet = text(3, "only one input has packets");
    let (input, mut output) = node("tests/fixtures/synchronized.pbtxt")
        .input("in", "input", PacketType::Text)
        .output("out", "output", PacketType::Text)
        .open_session()
        .await
        .unwrap()
        .split();
    input.send("in", &packet).await.unwrap();
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Packet { stream, packet: result }) if stream == "out" && result == packet
    ));
    input.finish_inputs().unwrap();
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Completed)
    ));

    let batch = timeout(
        TIMEOUT,
        synchronized().run_once(input_batch([packet.clone()])),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(batch["out"], vec![packet]);
    assert!(batch["aux_out"].is_empty());
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn cancels_a_throttled_producer_and_discards_pending_output() {
    let node = presence(PacketType::Text).with_session_limits(SessionLimits {
        input_queue_capacity: 1,
        output_queue_capacity: 1,
        ..SessionLimits::default()
    });
    let (input, mut output) = node.open_session().await.unwrap().split();
    let mut timestamp = 0;
    for _ in 0..256 {
        let packet = text(timestamp, "queued");
        if input.try_send("in", &packet).unwrap() == SendStatus::Full {
            break;
        }
        timestamp += 1;
    }
    assert!(timestamp < 256, "expected to see native backpressure");
    let mut writer = tokio::spawn({
        let input = input.clone();
        async move {
            for timestamp in timestamp..1024 {
                input.send("in", &text(timestamp, "queued")).await?;
            }
            Ok::<_, data_graph::GraphError>(())
        }
    });
    assert!(
        timeout(Duration::from_millis(30), &mut writer)
            .await
            .is_err()
    );
    input.cancel();
    assert!(timeout(TIMEOUT, writer).await.unwrap().unwrap().is_err());
    assert!(matches!(
        next(&mut output).await,
        Some(SessionEvent::Cancelled)
    ));
    assert!(next(&mut output).await.is_none());
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn draining_outputs_wakes_both_throttled_input_producers() {
    let node = node("tests/fixtures/independent.pbtxt")
        .input("in", "input", PacketType::Text)
        .input("aux", "aux_input", PacketType::Text)
        .output("out", "output", PacketType::Text)
        .output("aux_out", "aux_output", PacketType::Text)
        .with_session_limits(SessionLimits {
            input_queue_capacity: 1,
            output_queue_capacity: 1,
            ..SessionLimits::default()
        });
    let (input, output) = node.open_session().await.unwrap().split();
    let produce = |stream: &'static str| {
        let input = input.clone();
        tokio::spawn(async move {
            for timestamp in 0..128 {
                input.send(stream, &text(timestamp, stream)).await?;
            }
            input.close_input(stream)
        })
    };
    let mut primary = produce("in");
    let mut auxiliary = produce("aux");
    assert!(
        timeout(Duration::from_millis(30), &mut primary)
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(30), &mut auxiliary)
            .await
            .is_err()
    );

    let outputs = timeout(TIMEOUT, output.collect()).await.unwrap().unwrap();
    primary.await.unwrap().unwrap();
    auxiliary.await.unwrap().unwrap();
    for (stream, value) in [("out", "in"), ("aux_out", "aux")] {
        let expected: Vec<_> = (0..128).map(|timestamp| text(timestamp, value)).collect();
        assert_eq!(outputs[stream], expected);
    }
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn raw_bytes_arrive_while_inputs_are_open_and_json_readers_still_work() {
    let (input, mut output) = presence(PacketType::Bytes)
        .open_session()
        .await
        .unwrap()
        .split();
    let bytes = [0, 127, 255];
    input.send_bytes("in", 9, &bytes).await.unwrap();
    let mut seen = false;
    for _ in 0..2 {
        let event = timeout(TIMEOUT, output.recv_raw()).await.unwrap();
        if let Some(SessionEvent::Packet { stream, packet }) = event
            && stream == "out"
        {
            let SessionPacket::Bytes {
                timestamp,
                bytes: received,
            } = packet
            else {
                panic!("expected native bytes");
            };
            assert_eq!(timestamp, 9);
            assert_eq!(received, bytes);
            seen = true;
        }
    }
    assert!(seen);

    input.send_bytes("in", 10, &bytes).await.unwrap();
    input.finish_inputs().unwrap();
    let mut batch = timeout(TIMEOUT, output.collect()).await.unwrap().unwrap();
    assert_eq!(batch.remove("out").unwrap(), vec![text(10, "AH//")]);
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn wakes_a_waiting_receiver_on_cancel() {
    let (input, mut output) = presence(PacketType::Text)
        .open_session()
        .await
        .unwrap()
        .split();
    let mut pending = Box::pin(output.recv());
    assert!(
        timeout(Duration::from_millis(30), &mut pending)
            .await
            .is_err()
    );
    input.cancel();
    assert!(matches!(
        timeout(TIMEOUT, pending).await.unwrap(),
        Some(SessionEvent::Cancelled)
    ));
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn reports_typed_output_errors_while_inputs_are_open() {
    let (input, mut output) = node("examples/presence.pbtxt")
        .input("in", "input", PacketType::Text)
        .output("out", "output", PacketType::Bool)
        .open_session()
        .await
        .unwrap()
        .split();
    input
        .send("in", &text(0, "wrong output binding"))
        .await
        .unwrap();
    let Some(SessionEvent::Failed(error)) = next(&mut output).await else {
        panic!("expected a terminal packet type error");
    };
    assert!(error.to_string().contains("output stream 'out'"));
    assert!(input.send("in", &text(1, "too late")).await.is_err());
    assert!(next(&mut output).await.is_none());
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn rejects_oversized_collections() {
    let node = presence(PacketType::Text).with_session_limits(SessionLimits {
        max_collected_packets: 1,
        ..SessionLimits::default()
    });
    let error = timeout(TIMEOUT, node.run_once(input_batch([text(0, "too many")])))
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("collected output limit"));
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn shared_bytes_keep_their_data_after_the_session_closes() {
    let (input, mut output) = presence(PacketType::Bytes)
        .open_session()
        .await
        .unwrap()
        .split();
    input
        .send_bytes_parts("in", 17, &[1, 2], &[3, 4])
        .await
        .unwrap();
    input.finish_inputs().unwrap();
    let mut received = None;
    while let Some(event) = timeout(TIMEOUT, output.recv_shared()).await.unwrap() {
        if let SessionEvent::Packet {
            stream,
            packet: SessionPacket::Bytes { timestamp, bytes },
        } = event
        {
            assert_eq!(stream, "out");
            assert_eq!(timestamp, 17);
            received = Some(bytes);
        }
    }
    drop(input);
    drop(output);
    assert_eq!(received.unwrap().as_ref(), &[1, 2, 3, 4]);
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn capacity_wakes_a_producer_even_when_the_graph_has_no_observed_output() {
    let library = std::env::var_os("DATA_MEDIAPIPE_LIBRARY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(std::env::var_os("DATA_MEDIAPIPE_RUNNER").unwrap())
                .with_file_name("libdata_mediapipe_session.so")
        });
    let config = r#"
        input_stream: "in"
        num_threads: 1
        node {
          calculator: "PassThroughCalculator"
          input_stream: "in"
          output_stream: "processed"
        }
    "#;
    let node = MediaPipeNode::from_pbtxt("capacity", library, config)
        .input("in", "input", PacketType::Text)
        .with_session_limits(SessionLimits {
            input_queue_capacity: 1,
            ..SessionLimits::default()
        })
        .with_input_progress_notifications();
    let (input, mut output) = node.open_session().await.unwrap().split();
    timeout(TIMEOUT, async {
        for timestamp in 0..256 {
            input.send("in", &text(timestamp, "silent")).await.unwrap();
        }
        input.finish_inputs().unwrap();
        assert!(matches!(output.recv().await, Some(SessionEvent::Completed)));
    })
    .await
    .expect("producer was not notified when the graph consumed an input");
}

#[tokio::test]
#[ignore = "requires the native MediaPipe session library"]
async fn finite_tts_node_can_publish_a_pcm_file_descriptor() {
    use data_mediapipe::speech::{AudioFile, TtsNode};

    let library = std::env::var_os("DATA_MEDIAPIPE_LIBRARY")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(std::env::var_os("DATA_MEDIAPIPE_RUNNER").unwrap())
                .with_file_name("libdata_mediapipe_session.so")
        });
    let model = r#"
        input_stream: "text"
        input_side_packet: "model"
        output_stream: "audio"
        node {
          calculator: "PassThroughCalculator"
          input_stream: "text"
          output_stream: "audio"
        }
    "#;
    let directory = std::env::temp_dir().join(format!(
        "data-mediapipe-artifact-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let graph = DataGraph::builder("speech-artifact")
        .channels(&["text", "audio"])
        .node(
            TtsNode::from_model_graph("speak", library, model, json!({}))
                .with_audio_directory(&directory),
        )
        .edge(START, "speak")
        .edge("speak", END)
        .build()
        .unwrap();

    // The fixture forwards a UTF-8-safe PCM envelope so it needs no ML assets.
    let bytes = b"\x40\x1f\0\0\0\0\0\0\0\0\0\0\x01\0\x02\0";
    let phrase = text(0, std::str::from_utf8(bytes).unwrap());
    let inputs = [("text".to_owned(), json!([phrase]))].into();
    let output = timeout(TIMEOUT, graph.invoke(inputs, ExecutionConfig::new("test")))
        .await
        .unwrap()
        .unwrap();
    let audio: AudioFile = serde_json::from_value(output["audio"].clone()).unwrap();
    assert_eq!(audio.sample_rate_hz, 8000);
    assert_eq!(audio.frames, 2);
    assert_eq!(
        std::fs::read(directory.join(audio.file_name)).unwrap(),
        &bytes[12..]
    );
    std::fs::remove_dir_all(directory).unwrap();
}
