use std::ffi::c_void;
use std::path::Path;
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::Arc;

use libloading::Library;
use serde::Deserialize;
use tokio::sync::Notify;

use crate::WirePacket;

const OK: i32 = 0;
const WOULD_BLOCK: i32 = 1;
const PENDING: i32 = 2;
const PACKET: i32 = 3;
const COMPLETED: i32 = 4;
const CANCELLED: i32 = 5;
const FAILED: i32 = 6;
const BYTES_PACKET: i32 = 7;

#[derive(Default)]
#[repr(C)]
struct Bytes {
    data: *const u8,
    size: usize,
}

impl From<&[u8]> for Bytes {
    fn from(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            size: bytes.len(),
        }
    }
}

#[derive(Default)]
#[repr(C)]
struct Buffer {
    data: *mut u8,
    size: usize,
}

type NotifyCallback = extern "C" fn(*mut c_void);
type Open = unsafe extern "C" fn(
    Bytes,
    Bytes,
    i32,
    i32,
    usize,
    NotifyCallback,
    *mut c_void,
    *mut *mut c_void,
    *mut Buffer,
) -> i32;

// Synced with native/data_mediapipe/session.h. The versioned entry point
// returns a table that lives as long as the loaded library.
#[derive(Debug)]
#[repr(C)]
struct Api {
    open: Open,
    try_send: unsafe extern "C" fn(*mut c_void, Bytes, Bytes, *mut Buffer) -> i32,
    advance_bound: unsafe extern "C" fn(*mut c_void, Bytes, i64, *mut Buffer) -> i32,
    close_input: unsafe extern "C" fn(*mut c_void, Bytes, *mut Buffer) -> i32,
    finish_inputs: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> i32,
    poll: unsafe extern "C" fn(*mut c_void, *mut Buffer) -> i32,
    cancel: unsafe extern "C" fn(*mut c_void, Bytes),
    destroy: unsafe extern "C" fn(*mut c_void),
    release_buffer: unsafe extern "C" fn(Buffer),
}

#[derive(Debug)]
#[repr(C)]
struct PacketApi {
    prepare:
        unsafe extern "C" fn(*mut c_void, i32, i64, Bytes, *mut *mut c_void, *mut Buffer) -> i32,
    try_send: unsafe extern "C" fn(*mut c_void, Bytes, *const c_void, *mut Buffer) -> i32,
    release_packet: unsafe extern "C" fn(*mut c_void),
    poll: unsafe extern "C" fn(*mut c_void, *mut Buffer, *mut Bytes, *mut i64) -> i32,
}

#[derive(Debug)]
#[repr(C)]
struct BufferApi {
    open_with_progress: Open,
    has_input_progress: unsafe extern "C" fn(*mut c_void) -> i32,
    prepare_bytes:
        unsafe extern "C" fn(*mut c_void, i64, Bytes, Bytes, *mut *mut c_void, *mut Buffer) -> i32,
    poll: unsafe extern "C" fn(
        *mut c_void,
        *mut Buffer,
        *mut Bytes,
        *mut i64,
        *mut Bytes,
        *mut *mut c_void,
    ) -> i32,
    release_bytes: unsafe extern "C" fn(*mut c_void),
}

/// An immutable byte packet. The native allocation stays alive independently
/// of the session when shared transport is available.
pub struct PacketBytes(ByteStorage);

enum ByteStorage {
    Native(SharedBytes),
    Owned(Vec<u8>),
}

struct SharedBytes {
    bytes: Bytes,
    owner: NonNull<c_void>,
    release: unsafe extern "C" fn(*mut c_void),
    _library: Arc<NativeLibrary>,
}

// SAFETY: The shared ABI promises immutable data and independent lifetime
// until its uniquely owned handle is released.
unsafe impl Send for SharedBytes {}
unsafe impl Sync for SharedBytes {}

impl Drop for SharedBytes {
    fn drop(&mut self) {
        // SAFETY: This is the owner returned by the matching native library.
        unsafe { (self.release)(self.owner.as_ptr()) };
    }
}

impl AsRef<[u8]> for PacketBytes {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            ByteStorage::Owned(bytes) => bytes,
            ByteStorage::Native(shared) if shared.bytes.size == 0 => &[],
            ByteStorage::Native(shared) => {
                // SAFETY: The byte view is stable for the owned handle's lifetime.
                unsafe { slice::from_raw_parts(shared.bytes.data, shared.bytes.size) }
            }
        }
    }
}

impl std::fmt::Debug for PacketBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketBytes")
            .field("len", &self.as_ref().len())
            .finish()
    }
}

impl PacketBytes {
    #[cfg(feature = "audio-providers")]
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        Self(ByteStorage::Owned(bytes))
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self.0 {
            ByteStorage::Owned(bytes) => bytes,
            _ => self.as_ref().to_vec(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct NativeLibrary {
    api: Api,
    packets: Option<PacketApi>,
    buffers: Option<BufferApi>,
    _library: Library,
}

impl NativeLibrary {
    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        // SAFETY: The host supplies a trusted library built for this ABI.
        let library = unsafe { Library::new(path) }.map_err(|error| error.to_string())?;
        let (api, packets, buffers) = unsafe {
            let load = library
                .get::<unsafe extern "C" fn() -> *const Api>(b"data_mediapipe_session_api_v1\0")
                .map_err(|error| error.to_string())?;
            let table = NonNull::new(load().cast_mut()).ok_or("missing MediaPipe session API")?;
            let api = table.as_ptr().read();
            let packets = library
                .get::<unsafe extern "C" fn() -> *const PacketApi>(
                    b"data_mediapipe_packet_api_v1\0",
                )
                .ok()
                .and_then(|load| NonNull::new(load().cast_mut()))
                .map(|table| table.as_ptr().read());
            let buffers = library
                .get::<unsafe extern "C" fn() -> *const BufferApi>(
                    b"data_mediapipe_buffer_api_v1\0",
                )
                .ok()
                .and_then(|load| NonNull::new(load().cast_mut()))
                .map(|table| table.as_ptr().read());
            (api, packets, buffers)
        };
        Ok(Self {
            api,
            packets,
            buffers,
            _library: library,
        })
    }
}

pub(crate) fn trim_speech_models(path: &Path) -> Result<(), String> {
    // SAFETY: This symbol is optional and supplied by the trusted speech library.
    unsafe {
        let library = Library::new(path).map_err(|error| error.to_string())?;
        let trim = library
            .get::<unsafe extern "C" fn()>(b"data_mediapipe_trim_speech_models\0")
            .map_err(|error| error.to_string())?;
        trim();
    }
    Ok(())
}

struct NativeBuffer<'a> {
    buffer: Buffer,
    api: &'a Api,
}

impl NativeBuffer<'_> {
    fn as_bytes(&self) -> &[u8] {
        if self.buffer.size == 0 {
            return &[];
        }
        // SAFETY: The native library allocated this buffer and we still own it.
        unsafe { slice::from_raw_parts(self.buffer.data, self.buffer.size) }
    }

    fn message(&self) -> String {
        String::from_utf8_lossy(self.as_bytes()).into_owned()
    }
}

impl Drop for NativeBuffer<'_> {
    fn drop(&mut self) {
        // SAFETY: The allocating library is loaded for the duration of this call.
        unsafe { (self.api.release_buffer)(std::mem::take(&mut self.buffer)) };
    }
}

struct Handle {
    session: NonNull<c_void>,
    notify: Arc<Notify>,
    library: Arc<NativeLibrary>,
}

// SAFETY: The C API synchronizes operations inside a session. Drop only runs
// once all Rust users have released the handle.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: This is the owned handle. Both the callback context and
        // library stay alive until destroy has joined the native workers.
        unsafe { (self.library.api.destroy)(self.session.as_ptr()) };
    }
}

pub(crate) struct NativeSession {
    handle: Option<Handle>,
}

pub(crate) struct PreparedPacket<'a> {
    packet: NonNull<c_void>,
    session: &'a NativeSession,
    api: &'a PacketApi,
}

// SAFETY: The packet owns an immutable, reference-counted native payload.
// Its native library and session stay alive through the borrowed session.
unsafe impl Send for PreparedPacket<'_> {}

impl PreparedPacket<'_> {
    pub(crate) fn try_send(&self, stream: &str) -> Result<bool, String> {
        let (result, buffer) = self.session.call(|_, session, error| unsafe {
            (self.api.try_send)(
                session,
                stream.as_bytes().into(),
                self.packet.as_ptr(),
                error,
            )
        });
        send_result(result, &buffer)
    }
}

impl Drop for PreparedPacket<'_> {
    fn drop(&mut self) {
        // SAFETY: This is the uniquely owned prepared packet handle.
        unsafe { (self.api.release_packet)(self.packet.as_ptr()) };
    }
}

extern "C" fn notify(context: *mut c_void) {
    // SAFETY: open retains the Arc for this callback through native destroy.
    unsafe { &*context.cast::<Notify>() }.notify_waiters();
}

#[derive(Deserialize)]
pub(crate) struct OutputPacket {
    pub stream: String,
    pub packet: WirePacket,
}

pub(crate) enum Event {
    Pending,
    Packet(OutputPacket, usize),
    Bytes {
        stream: String,
        timestamp: i64,
        bytes: PacketBytes,
    },
    Completed,
    Cancelled,
    Failed(String),
}

impl NativeSession {
    pub(crate) fn open(
        library: Arc<NativeLibrary>,
        graph: &[u8],
        bindings: &[u8],
        input_capacity: i32,
        output_capacity: i32,
        max_packet_bytes: usize,
        watch_progress: bool,
    ) -> Result<Self, String> {
        let signal = Arc::new(Notify::new());
        let mut session = ptr::null_mut();
        let mut error = NativeBuffer {
            buffer: Buffer::default(),
            api: &library.api,
        };
        let open = library
            .buffers
            .as_ref()
            .filter(|_| watch_progress)
            .map_or(library.api.open, |api| api.open_with_progress);
        // SAFETY: Slices are valid during the call and the Arc outlives all callbacks.
        let result = unsafe {
            open(
                graph.into(),
                bindings.into(),
                input_capacity,
                output_capacity,
                max_packet_bytes,
                notify,
                Arc::as_ptr(&signal).cast_mut().cast(),
                &mut session,
                &mut error.buffer,
            )
        };
        if result != OK {
            return Err(error.message());
        }
        let session = NonNull::new(session).ok_or("native MediaPipe session is missing")?;
        drop(error);
        Ok(Self {
            handle: Some(Handle {
                session,
                notify: signal,
                library,
            }),
        })
    }

    fn handle(&self) -> &Handle {
        self.handle.as_ref().expect("native session is owned")
    }

    pub(crate) fn notification(&self) -> &Notify {
        &self.handle().notify
    }

    pub(crate) fn has_input_progress(&self) -> bool {
        let handle = self.handle();
        handle.library.buffers.as_ref().is_some_and(|api| {
            // SAFETY: The session is live for the call.
            unsafe { (api.has_input_progress)(handle.session.as_ptr()) != 0 }
        })
    }

    fn call(
        &self,
        operation: impl FnOnce(&Api, *mut c_void, *mut Buffer) -> i32,
    ) -> (i32, NativeBuffer<'_>) {
        let handle = self.handle();
        let api = &handle.library.api;
        let mut buffer = NativeBuffer {
            buffer: Buffer::default(),
            api,
        };
        let result = operation(api, handle.session.as_ptr(), &mut buffer.buffer);
        (result, buffer)
    }

    pub(crate) fn try_send(&self, stream: &str, packet: &[u8]) -> Result<bool, String> {
        // SAFETY: call supplies a live session and a writable buffer.
        let (result, buffer) = self.call(|api, session, error| unsafe {
            (api.try_send)(session, stream.as_bytes().into(), packet.into(), error)
        });
        send_result(result, &buffer)
    }

    pub(crate) fn prepare(
        &self,
        raw_timestamp: Option<i64>,
        payload: &[u8],
    ) -> Result<Option<PreparedPacket<'_>>, String> {
        let Some(api) = &self.handle().library.packets else {
            return Ok(None);
        };
        let mut packet = ptr::null_mut();
        let (result, error) = self.call(|_, session, error| unsafe {
            (api.prepare)(
                session,
                i32::from(raw_timestamp.is_some()),
                raw_timestamp.unwrap_or_default(),
                payload.into(),
                &mut packet,
                error,
            )
        });
        if result != OK {
            return Err(error.message());
        }
        Ok(Some(PreparedPacket {
            packet: NonNull::new(packet).ok_or("native prepared packet is missing")?,
            session: self,
            api,
        }))
    }

    pub(crate) fn prepare_bytes(
        &self,
        timestamp: i64,
        prefix: &[u8],
        bytes: &[u8],
    ) -> Result<Option<PreparedPacket<'_>>, String> {
        let library = &self.handle().library;
        let (Some(api), Some(buffers)) = (&library.packets, &library.buffers) else {
            return Ok(None);
        };
        let mut packet = ptr::null_mut();
        let (result, error) = self.call(|_, session, error| {
            // SAFETY: The native prepare call copies the slices before returning.
            unsafe {
                (buffers.prepare_bytes)(
                    session,
                    timestamp,
                    prefix.into(),
                    bytes.into(),
                    &mut packet,
                    error,
                )
            }
        });
        if result != OK {
            return Err(error.message());
        }
        Ok(Some(PreparedPacket {
            packet: NonNull::new(packet).ok_or("native prepared packet is missing")?,
            session: self,
            api,
        }))
    }

    pub(crate) fn advance_bound(&self, stream: &str, next_timestamp: i64) -> Result<(), String> {
        self.command(|api, session, error| unsafe {
            (api.advance_bound)(session, stream.as_bytes().into(), next_timestamp, error)
        })
    }

    pub(crate) fn close_input(&self, stream: &str) -> Result<(), String> {
        self.command(|api, session, error| unsafe {
            (api.close_input)(session, stream.as_bytes().into(), error)
        })
    }

    pub(crate) fn finish_inputs(&self) -> Result<(), String> {
        self.command(|api, session, error| unsafe { (api.finish_inputs)(session, error) })
    }

    fn command(
        &self,
        operation: impl FnOnce(&Api, *mut c_void, *mut Buffer) -> i32,
    ) -> Result<(), String> {
        let (result, buffer) = self.call(operation);
        if result == OK {
            Ok(())
        } else {
            Err(buffer.message())
        }
    }

    pub(crate) fn cancel(&self, failure: Option<&str>) {
        let handle = self.handle();
        let bytes = failure.unwrap_or_default().as_bytes();
        // SAFETY: The session and borrowed bytes remain live during the call.
        unsafe { (handle.library.api.cancel)(handle.session.as_ptr(), bytes.into()) };
    }

    pub(crate) fn poll(&self, raw: bool) -> Result<Event, String> {
        // SAFETY: call supplies a live session and a writable buffer.
        let library = &self.handle().library;
        let packets = library.packets.as_ref().filter(|_| raw);
        let shared = library.buffers.as_ref().filter(|_| raw);
        let mut stream = Bytes::default();
        let mut bytes = Bytes::default();
        let mut owner = ptr::null_mut();
        let mut timestamp = 0;
        let (result, buffer) = self.call(|api, session, payload| unsafe {
            if let Some(shared) = shared {
                return (shared.poll)(
                    session,
                    payload,
                    &mut stream,
                    &mut timestamp,
                    &mut bytes,
                    &mut owner,
                );
            }
            match packets {
                Some(packets) => (packets.poll)(session, payload, &mut stream, &mut timestamp),
                None => (api.poll)(session, payload),
            }
        });
        Ok(match result {
            PENDING => Event::Pending,
            PACKET => {
                let packet = serde_json::from_slice(buffer.as_bytes())
                    .map_err(|error| format!("invalid MediaPipe output packet: {error}"))?;
                Event::Packet(packet, buffer.buffer.size)
            }
            BYTES_PACKET => {
                let storage = if let Some(api) = shared {
                    let owner = NonNull::new(owner).ok_or("missing native byte packet owner")?;
                    let shared = SharedBytes {
                        bytes,
                        owner,
                        release: api.release_bytes,
                        _library: Arc::clone(library),
                    };
                    if shared.bytes.size != 0 && shared.bytes.data.is_null() {
                        return Err("missing native byte packet data".into());
                    }
                    ByteStorage::Native(shared)
                } else {
                    ByteStorage::Owned(buffer.as_bytes().to_vec())
                };
                if stream.data.is_null() {
                    return Err("missing native byte packet stream".into());
                }
                // SAFETY: Output names are immutable for the lifetime of the session.
                let name = unsafe { slice::from_raw_parts(stream.data, stream.size) };
                Event::Bytes {
                    stream: std::str::from_utf8(name)
                        .map_err(|error| error.to_string())?
                        .to_owned(),
                    timestamp,
                    bytes: PacketBytes(storage),
                }
            }
            COMPLETED => Event::Completed,
            CANCELLED => Event::Cancelled,
            FAILED => Event::Failed(buffer.message()),
            _ => return Err(format!("unexpected native MediaPipe event code: {result}")),
        })
    }
}

fn send_result(result: i32, buffer: &NativeBuffer<'_>) -> Result<bool, String> {
    match result {
        OK => Ok(true),
        WOULD_BLOCK => Ok(false),
        _ => Err(buffer.message()),
    }
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        let handle = self.handle.take().expect("native session is owned");
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            // Waiting for a running calculator must not block async callers.
            runtime.spawn_blocking(move || drop(handle));
        } else {
            drop(handle);
        }
    }
}
