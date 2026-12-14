// SPDX-License-Identifier: Apache-2.0
#ifndef DATA_MEDIA_CODEC_NATIVE_ANNEX_B_H_
#define DATA_MEDIA_CODEC_NATIVE_ANNEX_B_H_

#include <stddef.h>
#include <stdint.h>

extern "C" {

struct DdkH264Parser;

struct DdkH264Bytes {
  const uint8_t* data;
  size_t size;
  void* owner;
};

struct DdkH264DecoderConfig {
  uint32_t width;
  uint32_t height;
  DdkH264Bytes sps;
  DdkH264Bytes pps;
};

DdkH264Parser* ddk_h264_new();
void ddk_h264_delete(DdkH264Parser*);
void ddk_h264_release_bytes(void* owner);
void ddk_h264_configure(DdkH264Parser*, const uint8_t*, size_t);
uint64_t ddk_h264_config_generation(const DdkH264Parser*);
bool ddk_h264_normalize(DdkH264Parser*, const uint8_t*, size_t, bool require_idr,
                        DdkH264Bytes*, bool* idr);
bool ddk_h264_decoder_config(const DdkH264Parser*, DdkH264DecoderConfig*);

}  // extern "C"
#endif  // DATA_MEDIA_CODEC_NATIVE_ANNEX_B_H_
