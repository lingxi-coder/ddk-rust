//! C ABI used by native media pipelines. All returned allocations stay owned by Rust.

use crate::h264::AnnexB;
use std::ptr;
use std::slice;

#[repr(C)]
pub struct H264Bytes {
    data: *const u8,
    size: usize,
    owner: *mut Vec<u8>,
}

impl H264Bytes {
    fn new(bytes: Vec<u8>) -> Self {
        let owner = Box::new(bytes);
        Self {
            data: owner.as_ptr(),
            size: owner.len(),
            owner: Box::into_raw(owner),
        }
    }
}

#[repr(C)]
pub struct DecoderConfig {
    width: u32,
    height: u32,
    sps: H264Bytes,
    pps: H264Bytes,
}

#[unsafe(no_mangle)]
pub extern "C" fn ddk_h264_new() -> *mut AnnexB {
    Box::into_raw(Box::new(AnnexB::default()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ddk_h264_delete(codec: *mut AnnexB) {
    if !codec.is_null() {
        drop(unsafe { Box::from_raw(codec) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ddk_h264_release_bytes(owner: *mut Vec<u8>) {
    if !owner.is_null() {
        drop(unsafe { Box::from_raw(owner) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ddk_h264_configure(codec: &mut AnnexB, bytes: *const u8, size: usize) {
    if !bytes.is_null() && size != 0 {
        codec.update_parameter_sets(unsafe { slice::from_raw_parts(bytes, size) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ddk_h264_config_generation(codec: &AnnexB) -> u64 {
    codec.configuration_generation()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ddk_h264_normalize(
    codec: &mut AnnexB,
    bytes: *const u8,
    size: usize,
    require_idr: bool,
    result: &mut H264Bytes,
    idr: &mut bool,
) -> bool {
    if bytes.is_null() || size == 0 {
        return false;
    }
    let Some(unit) = codec.access_unit(unsafe { slice::from_raw_parts(bytes, size) }, require_idr)
    else {
        return false;
    };
    *idr = unit.idr;
    *result = H264Bytes::new(unit.bytes);
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn ddk_h264_decoder_config(codec: &AnnexB, result: *mut DecoderConfig) -> bool {
    let (Some((width, height)), Some([sps, pps])) = (codec.dimensions(), codec.decoder_config())
    else {
        return false;
    };
    if result.is_null() {
        return false;
    }
    unsafe {
        ptr::write(
            result,
            DecoderConfig {
                width,
                height,
                sps: H264Bytes::new(sps),
                pps: H264Bytes::new(pps),
            },
        );
    }
    true
}
