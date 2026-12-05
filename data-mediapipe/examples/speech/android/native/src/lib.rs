use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use data_mediapipe::speech::{
    KokoroModel, MatchaModel, Pcm16, Pcm16View, SenseVoiceModel, SttNode, TtsNode,
};
use data_mediapipe::{
    MediaPipeInput, MediaPipeOutput, MediaPipeSession, SessionEvent, SessionPacket, TimedPacket,
};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteBuffer, JClass, JObject, JShortArray, JString, JValue};
use jni::strings::JNIString;
use jni::sys::{jint, jlong};
use jni::{Env, EnvUnowned, jni_sig, jni_str};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Session {
    input: MediaPipeInput,
    output: tokio::sync::Mutex<MediaPipeOutput>,
}

static SESSION_IDS: AtomicI64 = AtomicI64::new(1);
static SESSIONS: LazyLock<Mutex<BTreeMap<jlong, Arc<Session>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .expect("speech demo runtime")
});

fn stt(library: PathBuf, root: &Path) -> Result<SttNode> {
    let model = root.join("sensevoice");
    Ok(SttNode::sense_voice(
        "sensevoice",
        library,
        SenseVoiceModel {
            model: model.join("model.int8.onnx"),
            tokens: model.join("tokens.txt"),
            vad_model: Some(root.join("silero_vad.onnx")),
            language: None,
            threads: 2,
        },
    )?)
}

fn tts(library: PathBuf, root: &Path, speaker: i32) -> Result<TtsNode> {
    let matcha = root.join("matcha");
    if matcha.is_dir() {
        return Ok(TtsNode::matcha(
            "matcha",
            library,
            MatchaModel {
                model: matcha.join("model-steps-3.onnx"),
                vocoder: matcha.join("vocos-16khz-univ.onnx"),
                tokens: matcha.join("tokens.txt"),
                lexicons: vec![matcha.join("lexicon.txt"), matcha.join("lexicon-us-en.txt")],
                rule_fsts: vec![
                    matcha.join("date-zh.fst"),
                    matcha.join("number-zh.fst"),
                    matcha.join("phone-zh.fst"),
                ],
                speaker_id: 0,
                speed: 1.0,
                threads: 2,
            },
        )?);
    }
    let model = root.join("kokoro");
    let cores = std::thread::available_parallelism().map_or(2, |cores| cores.get());
    let threads = if cores >= 6 { 4 } else { cores.min(2) as u32 };
    Ok(TtsNode::kokoro(
        "kokoro",
        library,
        KokoroModel {
            model: model.join("model.int8.onnx"),
            voices: model.join("voices.bin"),
            tokens: model.join("tokens.txt"),
            data_dir: model.join("espeak-ng-data"),
            lexicons: vec![
                model.join("lexicon-us-en.txt"),
                model.join("lexicon-zh.txt"),
            ],
            rule_fsts: vec![
                model.join("date-zh.fst"),
                model.join("number-zh.fst"),
                model.join("phone-zh.fst"),
            ],
            speaker_id: speaker,
            speed: 1.0,
            threads,
        },
    )?)
}

fn register(session: MediaPipeSession) -> jlong {
    let (input, output) = session.split();
    let id = SESSION_IDS.fetch_add(1, Ordering::Relaxed);
    SESSIONS.lock().unwrap().insert(
        id,
        Arc::new(Session {
            input,
            output: tokio::sync::Mutex::new(output),
        }),
    );
    id
}

fn session(id: jlong) -> Result<Arc<Session>> {
    SESSIONS
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .ok_or_else(|| "speech session is closed".into())
}

fn jni_call<'a, T: Default>(
    mut env: EnvUnowned<'a>,
    work: impl FnOnce(&mut Env<'a>) -> Result<T>,
) -> T {
    env.with_env(|env| -> jni::errors::Result<T> {
        match work(env) {
            Ok(value) => Ok(value),
            Err(error) => {
                if !env.exception_check() {
                    env.throw_new(
                        jni_str!("java/lang/IllegalStateException"),
                        JNIString::from(error.to_string()),
                    )?;
                }
                Ok(T::default())
            }
        }
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

fn pcm(
    env: &Env<'_>,
    array: JShortArray<'_>,
    start_sample: u64,
    offset: jint,
    count: Option<usize>,
) -> Result<Pcm16> {
    let available = array
        .len(env)?
        .checked_sub(usize::try_from(offset)?)
        .ok_or("PCM buffer offset is out of range")?;
    let count = count.unwrap_or(available);
    if count > available {
        return Err("PCM buffer count is out of range".into());
    }
    let mut samples = vec![0; count];
    array.get_region(env, offset, &mut samples)?;
    Ok(Pcm16 {
        sample_rate_hz: 16_000,
        start_sample,
        samples,
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_open(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    library: JString<'_>,
    root: JString<'_>,
    mode: jint,
    speaker: jint,
) -> jlong {
    jni_call(env, |env| {
        let library = PathBuf::from(library.try_to_string(env)?);
        let root = PathBuf::from(root.try_to_string(env)?);
        let graph = RUNTIME.block_on(async {
            let open = async {
                match mode {
                    0 => Result::Ok(stt(library, &root)?.open_session().await?),
                    1 => Ok(tts(library, &root, speaker)?.open_session().await?),
                    _ => Err("unknown speech session".into()),
                }
            };
            tokio::time::timeout(Duration::from_secs(10), open)
                .await
                .map_err(|_| "speech graph open timed out")?
        })?;
        Ok(register(graph))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_prepare(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    library: JString<'_>,
    root: JString<'_>,
    mode: jint,
    speaker: jint,
) {
    jni_call(env, |env| {
        let library = PathBuf::from(library.try_to_string(env)?);
        let root = PathBuf::from(root.try_to_string(env)?);
        RUNTIME.block_on(async {
            let prepare = async {
                match mode {
                    0 => {
                        stt(library, &root)?.run_once(&[]).await?;
                    }
                    1 => {
                        tts(library, &root, speaker)?.run_once(Vec::new()).await?;
                    }
                    _ => return Err("unknown speech session".into()),
                }
                Result::Ok(())
            };
            tokio::time::timeout(Duration::from_secs(45), prepare)
                .await
                .map_err(|_| "speech model preparation timed out")?
        })
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_transcribeOnce<'a>(
    env: EnvUnowned<'a>,
    _: JClass<'_>,
    library: JString<'_>,
    root: JString<'_>,
    audio: JShortArray<'_>,
) -> JString<'a> {
    jni_call(env, |env| {
        let library = PathBuf::from(library.try_to_string(env)?);
        let root = PathBuf::from(root.try_to_string(env)?);
        let audio = pcm(env, audio, 0, 0, None)?;
        let results = RUNTIME.block_on(stt(library, &root)?.run_blocks([audio]))?;
        Ok(env.new_string(serde_json::to_string(&results)?)?)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_synthesizeOnce(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    library: JString<'_>,
    root: JString<'_>,
    speaker: jint,
    text: JString<'_>,
) -> jlong {
    jni_call(env, |env| {
        let library = PathBuf::from(library.try_to_string(env)?);
        let root = PathBuf::from(root.try_to_string(env)?);
        let phrase = TimedPacket {
            timestamp: 0,
            value: Value::String(text.try_to_string(env)?),
        };
        let chunks = RUNTIME.block_on(tts(library, &root, speaker)?.run_once(vec![phrase]))?;
        let mut frames = 0;
        let first_rate = chunks.first().map(|chunk| chunk.sample_rate_hz);
        for chunk in chunks {
            if chunk.start_sample != frames || Some(chunk.sample_rate_hz) != first_rate {
                return Err("TTS batch audio is discontinuous".into());
            }
            frames += chunk.samples.len() as u64;
        }
        Ok(i64::try_from(frames)?)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_sendAudio(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    id: jlong,
    start: jlong,
    audio: JShortArray<'_>,
    offset: jint,
    count: jint,
) {
    jni_call(env, |env| {
        let input = session(id)?;
        let block = pcm(
            env,
            audio,
            u64::try_from(start)?,
            offset,
            Some(usize::try_from(count)?),
        )?;
        Ok(RUNTIME.block_on(block.send(&input.input, "audio"))?)
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_sendAudioBuffer(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    id: jlong,
    start: jlong,
    audio: JByteBuffer<'_>,
    count: jint,
) {
    jni_call(env, |env| {
        let count = usize::try_from(count)?;
        if count > env.get_direct_buffer_capacity(&audio)? {
            return Err("PCM buffer count is out of range".into());
        }
        let address = env.get_direct_buffer_address(&audio)?;
        let session = session(id)?;
        // SAFETY: The recorder transfers ownership of this direct buffer to
        // the sender until this JNI call returns.
        let bytes = unsafe { std::slice::from_raw_parts(address, count) };
        Ok(RUNTIME.block_on(Pcm16::send_le_bytes(
            &session.input,
            "audio",
            16_000,
            u64::try_from(start)?,
            bytes,
        ))?)
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_trim(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    library: JString<'_>,
) {
    jni_call(env, |env| {
        let library = PathBuf::from(library.try_to_string(env)?);
        Ok(data_mediapipe::speech::trim_model_cache(&library)?)
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_sendText(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    id: jlong,
    sequence: jlong,
    text: JString<'_>,
) {
    jni_call(env, |env| {
        let input = session(id)?;
        let packet = TimedPacket {
            timestamp: sequence,
            value: Value::String(text.try_to_string(env)?),
        };
        Ok(RUNTIME.block_on(input.input.send("text", &packet))?)
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_finish(
    env: EnvUnowned<'_>,
    _: JClass<'_>,
    id: jlong,
) {
    jni_call(env, |_| Ok(session(id)?.input.finish_inputs()?));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_close(
    _: EnvUnowned<'_>,
    _: JClass<'_>,
    id: jlong,
) {
    let session = SESSIONS.lock().unwrap().remove(&id);
    if let Some(session) = session {
        // The native destructor may wait for a calculator already running.
        drop(RUNTIME.spawn_blocking(move || session.input.cancel()));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_speech_SpeechNative_receive<'a>(
    env: EnvUnowned<'a>,
    _: JClass<'_>,
    id: jlong,
    wait_ms: jint,
    pcm: JByteBuffer<'_>,
) -> JObject<'a> {
    jni_call(env, |env| {
        let session = session(id)?;
        let event = RUNTIME.block_on(async {
            let mut output = session.output.lock().await;
            tokio::time::timeout(
                Duration::from_millis(wait_ms.clamp(1, 5000) as u64),
                output.recv_shared(),
            )
            .await
        });

        let mut transcript = JObject::null();
        let mut frames = 0;
        let mut rate = 0;
        let mut start = 0;
        let kind = match event {
            Err(_) => return Ok(JObject::null()),
            Ok(Some(SessionEvent::Packet {
                stream,
                packet: SessionPacket::Value(packet),
            })) if stream == "transcript" => {
                transcript = env
                    .new_string(serde_json::to_string(&packet.value)?)?
                    .into();
                1
            }
            Ok(Some(SessionEvent::Packet {
                stream,
                packet: SessionPacket::Bytes { bytes, .. },
            })) if stream == "audio" => {
                let audio = Pcm16View::from_bytes(bytes.as_ref())?;
                if audio.samples_le.len() > env.get_direct_buffer_capacity(&pcm)? {
                    return Err("playback buffer is too small".into());
                }
                let address = env.get_direct_buffer_address(&pcm)?;
                // SAFETY: The playback worker owns this direct buffer for
                // both the JNI receive and the subsequent AudioTrack write.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        audio.samples_le.as_ptr(),
                        address,
                        audio.samples_le.len(),
                    );
                }
                frames = i32::try_from(audio.samples_le.len() / 2)?;
                rate = i32::try_from(audio.sample_rate_hz)?;
                start = i64::try_from(audio.start_sample)?;
                2
            }
            Ok(Some(SessionEvent::Completed)) | Ok(None) => 3,
            Ok(Some(SessionEvent::Cancelled)) => 4,
            Ok(Some(SessionEvent::Failed(error))) => return Err(error.into()),
            Ok(Some(SessionEvent::Packet { stream, .. })) => {
                return Err(format!("unexpected speech output {stream}").into());
            }
        };
        Ok(env.new_object(
            jni_str!("org/lingxi/datagraph/speech/SpeechNative$Event"),
            jni_sig!((int, java.lang.String, int, long, int) -> void),
            &[
                JValue::Int(kind),
                JValue::Object(&transcript),
                JValue::Int(rate),
                JValue::Long(start),
                JValue::Int(frames),
            ],
        )?)
    })
}
