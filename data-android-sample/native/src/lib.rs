use std::sync::Arc;

use data_graph::prelude::*;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JObject, JString};
use jni::strings::JNIString;
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean};
use jni::{EnvUnowned, jni_sig, jni_str};
use serde_json::json;

#[cfg(feature = "webrtc")]
mod playout;
#[cfg(feature = "webrtc")]
mod publisher;
#[cfg(feature = "webrtc")]
mod receiver;
#[cfg(feature = "webrtc")]
mod rtc;
#[cfg(feature = "webrtc")]
mod video;

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_DataGraphNative_hasWebRtc<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jboolean {
    if cfg!(feature = "webrtc") {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_DataGraphNative_setRunning<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    endpoint: JObject<'local>,
    running: jboolean,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<_> {
            let endpoint = Arc::new(env.new_global_ref(endpoint)?);
            let vm = Arc::new(env.get_java_vm()?);
            let (method, status) = if running == JNI_FALSE {
                (jni_str!("stop"), "stopped")
            } else {
                (jni_str!("start"), "starting")
            };

            let run = || -> Result<State> {
                let graph = DataGraph::builder("android-camera")
                    .channels(&["surface"])
                    .node_fn("surface", move |_| {
                        let endpoint = Arc::clone(&endpoint);
                        let vm = Arc::clone(&vm);
                        async move {
                            vm.attach_current_thread_for_scope(|env| {
                                env.call_method(
                                    endpoint.as_obj(),
                                    method,
                                    jni_sig!(() -> void),
                                    &[],
                                )
                                .map(|_| ())
                            })
                            .map_err(|error| {
                                GraphError::NodeExecutionFailed {
                                    node: "surface".into(),
                                    message: error.to_string(),
                                }
                            })?;

                            let mut output = NodeOutput::new();
                            output.updates.insert("surface".into(), json!(status));
                            Ok(output)
                        }
                    })
                    .edge(START, "surface")
                    .edge("surface", END)
                    .build()?;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .map_err(|error| GraphError::NodeExecutionFailed {
                        node: "surface".into(),
                        message: error.to_string(),
                    })?;
                runtime.block_on(graph.invoke(State::new(), ExecutionConfig::default()))
            };

            // The current-thread runtime keeps Android lifecycle calls on the caller's UI thread.
            match run() {
                Ok(state) => JString::from_str(env, state["surface"].as_str().unwrap_or(status)),
                Err(error) => {
                    if !env.exception_check() {
                        env.throw_new(
                            jni_str!("java/lang/IllegalStateException"),
                            JNIString::from(error.to_string()),
                        )?;
                    }
                    Ok(JString::null())
                }
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}
