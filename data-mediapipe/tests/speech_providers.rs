#![cfg(feature = "audio-providers")]

use std::{pin::Pin, sync::Arc, time::Duration};

use async_trait::async_trait;
use data_audio::{
    AudioFrame, AudioResult, SttOptions, SttProvider, TranscriptEvent, TranscriptStream,
    TtsProvider, TtsRequest, Voice,
};
use data_graph::{DataGraph, END, ExecutionConfig, START};
use data_mediapipe::speech::{Pcm16, SttNode, SttProviderInput, Transcript, TtsNode};
use data_mediapipe::{MediaPipeOutput, SessionEvent, SessionLimits, TimedPacket};
use futures::{Stream, StreamExt, stream};
use serde_json::json;
use tokio::time::timeout;

const DEADLINE: Duration = Duration::from_secs(3);

struct Recognizer;

#[async_trait]
impl SttProvider for Recognizer {
    async fn transcribe(
        &self,
        audio: &AudioFrame,
        options: &SttOptions,
    ) -> AudioResult<data_audio::Transcript> {
        Ok(data_audio::Transcript {
            text: format!("batch {} samples", audio.samples().len()),
            language_detected: options.language.clone(),
            confidence: 0.75,
            speakers: vec![data_audio::Speaker {
                id: 0,
                label: Some("fixture".into()),
            }],
            ..Default::default()
        })
    }

    async fn transcribe_stream(
        &self,
        audio: Pin<Box<dyn Stream<Item = AudioFrame> + Send>>,
        options: &SttOptions,
    ) -> AudioResult<TranscriptStream> {
        let language = options.language.clone();
        let events = audio.map(|frame| {
            Ok(TranscriptEvent::Partial {
                turn_id: Some(1),
                text: format!("stream {} samples", frame.samples().len()),
            })
        });
        let final_event = stream::once(async move {
            Ok(TranscriptEvent::Final {
                turn_id: Some(1),
                transcript: data_audio::Transcript {
                    text: "finished".into(),
                    language_detected: language,
                    ..Default::default()
                },
            })
        });
        Ok(Box::pin(events.chain(final_event)))
    }
}

struct Synthesizer;

#[async_trait]
impl TtsProvider for Synthesizer {
    async fn synthesize(&self, _request: &TtsRequest) -> AudioResult<AudioFrame> {
        Ok(AudioFrame::new(vec![3, 0, 4, 0], 24_000, 1))
    }

    async fn synthesize_stream(
        &self,
        request: &TtsRequest,
    ) -> AudioResult<Pin<Box<dyn Stream<Item = AudioResult<AudioFrame>> + Send>>> {
        assert_eq!(request.voice, "fixture-voice");
        assert_eq!(request.output_format, data_audio::AudioFormat::Pcm16);
        assert!(!request.text.is_empty());
        // An HTTP provider can split a sample across transport chunks.
        Ok(Box::pin(stream::iter([
            Ok(AudioFrame::new(vec![1], 24_000, 1)),
            Ok(AudioFrame::new(vec![0, 2, 0], 24_000, 1)),
        ])))
    }

    fn voice_catalog(&self) -> &[Voice] {
        &[]
    }
}

fn stt() -> SttNode {
    SttNode::from_provider(
        "recognize",
        Arc::new(Recognizer),
        SttOptions::default().with_language("zh"),
        SttProviderInput::Stream,
    )
    .with_session_limits(SessionLimits {
        input_queue_capacity: 1,
        output_queue_capacity: 1,
        ..Default::default()
    })
}

fn tts() -> TtsNode {
    TtsNode::from_provider(
        "speak",
        Arc::new(Synthesizer),
        TtsRequest {
            voice: "fixture-voice".into(),
            ..Default::default()
        },
    )
    .with_session_limits(SessionLimits {
        input_queue_capacity: 1,
        output_queue_capacity: 1,
        ..Default::default()
    })
}

fn pcm(start_sample: u64) -> Pcm16 {
    Pcm16 {
        sample_rate_hz: 16_000,
        start_sample,
        samples: vec![8, -8],
    }
}

fn text(timestamp: i64, text: &str) -> TimedPacket {
    TimedPacket {
        timestamp,
        value: json!(text),
    }
}

async fn transcript(output: &mut MediaPipeOutput) -> Transcript {
    match timeout(DEADLINE, output.recv()).await.unwrap().unwrap() {
        SessionEvent::Packet { stream, packet } => {
            assert_eq!(stream, "transcript");
            Transcript::from_packet(packet).unwrap()
        }
        other => panic!("expected a transcript, received {other:?}"),
    }
}

async fn audio(output: &mut MediaPipeOutput) -> Pcm16 {
    match timeout(DEADLINE, output.recv_shared())
        .await
        .unwrap()
        .unwrap()
    {
        SessionEvent::Packet { stream, packet } => {
            assert_eq!(stream, "audio");
            Pcm16::from_session_packet(packet).unwrap()
        }
        other => panic!("expected PCM, received {other:?}"),
    }
}

#[tokio::test]
async fn stt_supports_finite_and_live_inputs_with_either_collected_or_streaming_output() {
    let node = stt();
    let blocks = [pcm(0), pcm(2)];
    let finite = timeout(DEADLINE, node.run_once(&blocks))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(finite[0].text, "batch 4 samples");
    assert_eq!(finite[0].language.as_deref(), Some("zh"));
    let metadata = finite[0].metadata.as_ref().unwrap();
    assert_eq!(metadata["confidence"], 0.75);
    assert_eq!(metadata["speakers"][0]["label"], "fixture");

    let mut finite_stream = node.stream_once(&blocks).await.unwrap();
    assert_eq!(
        transcript(&mut finite_stream).await.text,
        "stream 2 samples"
    );
    assert_eq!(
        transcript(&mut finite_stream).await.text,
        "stream 2 samples"
    );
    assert!(transcript(&mut finite_stream).await.is_final);

    let all = timeout(DEADLINE, node.run_blocks(blocks))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(all.len(), 3);
    assert!(all[2].is_final);

    let (input, mut live) = node.open_session().await.unwrap().split();
    pcm(0).send(&input, "audio").await.unwrap();
    assert!(!transcript(&mut live).await.is_final);
    pcm(2).send(&input, "audio").await.unwrap();
    assert!(!transcript(&mut live).await.is_final);
    input.finish_inputs().unwrap();
    assert!(transcript(&mut live).await.is_final);
    assert!(matches!(
        timeout(DEADLINE, live.recv()).await.unwrap(),
        Some(SessionEvent::Completed)
    ));
}

#[tokio::test]
async fn tts_plays_while_open_and_can_restart_after_cancellation() {
    let node = tts();
    let batch = timeout(DEADLINE, node.run_once(vec![text(0, "batch")]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(batch[0].samples, [3, 4]);
    let mut finite_stream = node.stream_once(vec![text(0, "stream")]).await.unwrap();
    assert_eq!(audio(&mut finite_stream).await.samples, [1]);
    assert_eq!(audio(&mut finite_stream).await.samples, [2]);
    let (input, mut old) = node.open_session().await.unwrap().split();
    input.send("text", &text(0, "first")).await.unwrap();
    let spoken = audio(&mut old).await;
    assert_eq!((spoken.start_sample, spoken.samples), (0, vec![1]));
    input.cancel();
    assert!(matches!(
        timeout(DEADLINE, old.recv()).await.unwrap(),
        Some(SessionEvent::Cancelled)
    ));
    assert!(input.send("text", &text(1, "stale")).await.is_err());

    let (input, mut fresh) = node.open_session().await.unwrap().split();
    input.send("text", &text(0, "again")).await.unwrap();
    for (offset, sample) in [(0, 1), (1, 2)] {
        let pcm = audio(&mut fresh).await;
        assert_eq!((pcm.start_sample, pcm.samples), (offset, vec![sample]));
    }
    input.send("text", &text(1, "second")).await.unwrap();
    assert_eq!(audio(&mut fresh).await.start_sample, 2);
    input.close_input("text").unwrap();
    assert_eq!(audio(&mut fresh).await.start_sample, 3);
    assert!(matches!(
        timeout(DEADLINE, fresh.recv()).await.unwrap(),
        Some(SessionEvent::Completed)
    ));
}

#[tokio::test]
async fn provider_nodes_use_existing_data_graph_channels() {
    let graph = DataGraph::builder("provider-nodes")
        .channels(&["text", "audio", "transcript"])
        .node(tts())
        .node(stt())
        .edge(START, "speak")
        .edge("speak", "recognize")
        .edge("recognize", END)
        .build()
        .unwrap();
    let output = timeout(
        DEADLINE,
        graph.invoke(
            [("text".into(), json!([text(0, "compose")]))].into(),
            ExecutionConfig::new("provider-test"),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let packet: TimedPacket = serde_json::from_value(output["transcript"][0].clone()).unwrap();
    let transcript = Transcript::from_packet(packet).unwrap();
    assert!(transcript.is_final);
    assert_eq!(transcript.text, "batch 2 samples");
}
