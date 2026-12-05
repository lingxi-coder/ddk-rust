package org.lingxi.datagraph.speech;

import java.nio.ByteBuffer;

final class SpeechNative {
  static final int STT = 0;
  static final int TTS = 1;
  static final int TRANSCRIPT = 1;
  static final int AUDIO = 2;
  static final int COMPLETED = 3;
  static final int CANCELLED = 4;

  static {
    System.loadLibrary("data_mediapipe_speech_session");
    System.loadLibrary("data_mediapipe_speech_android");
  }

  static final class Event {
    final int type;
    final String transcript;
    final int rate;
    final long start;
    final int frames;

    Event(int type, String transcript, int rate, long start, int frames) {
      this.type = type;
      this.transcript = transcript;
      this.rate = rate;
      this.start = start;
      this.frames = frames;
    }
  }

  private SpeechNative() {}

  static native long open(String library, String root, int mode, int speaker);

  static native void prepare(String library, String root, int mode, int speaker);

  static native String transcribeOnce(String library, String root, short[] audio);

  static native long synthesizeOnce(String library, String root, int speaker, String phrase);

  static native void sendAudio(long session, long startSample, short[] pcm, int offset, int count);

  static native void sendAudioBuffer(long session, long startSample, ByteBuffer pcm, int bytes);

  static native void trim(String library);

  static native void sendText(long session, long sequence, String phrase);

  static native Event receive(long session, int waitMs, ByteBuffer pcm);

  static native void finish(long session);

  static native void close(long session);
}
