#ifndef DATA_MEDIAPIPE_SESSION_H_
#define DATA_MEDIAPIPE_SESSION_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DataMediaPipeSession DataMediaPipeSession;
typedef struct DataMediaPipePreparedPacket DataMediaPipePreparedPacket;
typedef struct DataMediaPipeOwnedBytes DataMediaPipeOwnedBytes;

typedef struct {
  const uint8_t* data;
  size_t size;
} DataMediaPipeSlice;

typedef struct {
  uint8_t* data;
  size_t size;
} DataMediaPipeBuffer;

enum DataMediaPipeResult {
  DM_OK = 0,
  DM_WOULD_BLOCK = 1,
  DM_PENDING = 2,
  DM_PACKET = 3,
  DM_COMPLETED = 4,
  DM_CANCELLED = 5,
  DM_FAILED = 6,
  DM_BYTES_PACKET = 7,
};

typedef void (*DataMediaPipeNotify)(void* context);

// A notification only signals a possible change. It may run on any thread
// until destroy returns, and must not block or call back into the session.
// All operations except destroy can overlap. The caller releases returned
// buffers via release_buffer and stops calling the session before destroy.
typedef struct {
  int32_t (*open)(DataMediaPipeSlice pbtxt, DataMediaPipeSlice bindings_json,
                  int32_t input_capacity, int32_t output_capacity,
                  size_t max_packet_bytes, DataMediaPipeNotify notify,
                  void* context, DataMediaPipeSession** session,
                  DataMediaPipeBuffer* error);
  int32_t (*try_send)(DataMediaPipeSession* session, DataMediaPipeSlice stream,
                      DataMediaPipeSlice packet_json,
                      DataMediaPipeBuffer* error);
  int32_t (*advance_bound)(DataMediaPipeSession* session,
                           DataMediaPipeSlice stream, int64_t next_timestamp,
                           DataMediaPipeBuffer* error);
  int32_t (*close_input)(DataMediaPipeSession* session,
                         DataMediaPipeSlice stream, DataMediaPipeBuffer* error);
  int32_t (*finish_inputs)(DataMediaPipeSession* session,
                           DataMediaPipeBuffer* error);
  int32_t (*poll)(DataMediaPipeSession* session, DataMediaPipeBuffer* payload);
  void (*cancel)(DataMediaPipeSession* session, DataMediaPipeSlice failure);
  void (*destroy)(DataMediaPipeSession* session);
  void (*release_buffer)(DataMediaPipeBuffer buffer);
} DataMediaPipeApiV1;

const DataMediaPipeApiV1* data_mediapipe_session_api_v1(void);

// Optional extension. Prepare once, retry the immutable packet until accepted,
// then release it. A zero format means JSON, and a one means raw bytes with
// a separate timestamp. The poll stream name is borrowed until session destroy.
typedef struct {
  int32_t (*prepare)(DataMediaPipeSession* session, int32_t format,
                     int64_t timestamp, DataMediaPipeSlice payload,
                     DataMediaPipePreparedPacket** packet,
                     DataMediaPipeBuffer* error);
  int32_t (*try_send)(DataMediaPipeSession* session, DataMediaPipeSlice stream,
                      const DataMediaPipePreparedPacket* packet,
                      DataMediaPipeBuffer* error);
  void (*release_packet)(DataMediaPipePreparedPacket* packet);
  int32_t (*poll)(DataMediaPipeSession* session, DataMediaPipeBuffer* payload,
                  DataMediaPipeSlice* byte_stream, int64_t* byte_timestamp);
} DataMediaPipePacketApiV1;

const DataMediaPipePacketApiV1* data_mediapipe_packet_api_v1(void);

// Optional shared byte transport. The returned data is immutable and remains
// valid until release_bytes, including after the originating session is closed.
typedef struct {
  int32_t (*open_with_progress)(
      DataMediaPipeSlice pbtxt, DataMediaPipeSlice bindings_json,
      int32_t input_capacity, int32_t output_capacity, size_t max_packet_bytes,
      DataMediaPipeNotify notify, void* context, DataMediaPipeSession** session,
      DataMediaPipeBuffer* error);
  int32_t (*has_input_progress)(DataMediaPipeSession* session);
  int32_t (*prepare_bytes)(
      DataMediaPipeSession* session, int64_t timestamp, DataMediaPipeSlice prefix,
      DataMediaPipeSlice data, DataMediaPipePreparedPacket** packet,
      DataMediaPipeBuffer* error);
  int32_t (*poll)(
      DataMediaPipeSession* session, DataMediaPipeBuffer* payload,
      DataMediaPipeSlice* byte_stream, int64_t* byte_timestamp,
      DataMediaPipeSlice* bytes, DataMediaPipeOwnedBytes** owner);
  void (*release_bytes)(DataMediaPipeOwnedBytes* owner);
} DataMediaPipeBufferApiV1;

const DataMediaPipeBufferApiV1* data_mediapipe_buffer_api_v1(void);

#ifdef __cplusplus
}
#endif

#endif  // DATA_MEDIAPIPE_SESSION_H_
