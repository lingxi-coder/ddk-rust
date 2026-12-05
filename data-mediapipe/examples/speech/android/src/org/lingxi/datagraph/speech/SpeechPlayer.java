package org.lingxi.datagraph.speech;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.os.Build;
import android.os.SystemClock;
import java.nio.ByteBuffer;
import java.util.function.BooleanSupplier;

final class SpeechPlayer implements AutoCloseable {
  private static final long WRITE_STALL_MS = 5000;
  private final ByteBuffer pcm = ByteBuffer.allocateDirect(192000 / 20 * 2);
  private AudioTrack track;
  private int rate;
  private int startFrames;
  private long written;
  private boolean started;

  ByteBuffer buffer() {
    return pcm;
  }

  void write(SpeechNative.Event event, BooleanSupplier cancelled) {
    if (cancelled.getAsBoolean()) return;
    if (track == null) open(event.rate);
    if (event.rate != rate || event.start != written || event.frames <= 0) {
      throw new IllegalStateException("TTS stream has a sample gap or changed sample rate");
    }
    pcm.position(0);
    pcm.limit(event.frames * 2);
    written += writeBuffer(pcm, cancelled);
    if (!started && written >= startThreshold() && !cancelled.getAsBoolean()) start();
  }

  private void open(int sampleRate) {
    rate = sampleRate;
    int minimum = AudioTrack.getMinBufferSize(
        rate, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT);
    if (minimum <= 0) throw new IllegalStateException("Unsupported playback rate " + rate);
    // Newer Android releases let the track hold a reserve after the same
    // 40 ms startup threshold. Older releases start when the buffer fills.
    int bufferFrames = rate / (Build.VERSION.SDK_INT >= 31 ? 4 : 10);
    track = new AudioTrack.Builder()
        .setAudioAttributes(new AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
            .build())
        .setAudioFormat(new AudioFormat.Builder()
            .setSampleRate(rate)
            .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
            .build())
        .setBufferSizeInBytes(Math.max(minimum, bufferFrames * 2))
        .setTransferMode(AudioTrack.MODE_STREAM)
        .build();
    startFrames = track.getBufferSizeInFrames();
    if (Build.VERSION.SDK_INT >= 31) {
      track.setStartThresholdInFrames(Math.max(1, Math.min(startFrames, rate / 25)));
    }
  }

  private int startThreshold() {
    if (Build.VERSION.SDK_INT >= 31) {
      return Math.min(track.getStartThresholdInFrames(), track.getBufferSizeInFrames());
    }
    return startFrames;
  }

  private void start() {
    track.play();
    started = true;
  }

  private int writeBuffer(ByteBuffer data, BooleanSupplier cancelled) {
    long deadline = SystemClock.elapsedRealtime() + WRITE_STALL_MS;
    int bytes = 0;
    while (data.hasRemaining() && !cancelled.getAsBoolean()) {
      int count = track.write(data, data.remaining(), AudioTrack.WRITE_NON_BLOCKING);
      if (count < 0) throw new IllegalStateException("AudioTrack.write " + count);
      if (count == 0) {
        if (!started) start();
        if (SystemClock.elapsedRealtime() >= deadline) {
          throw new IllegalStateException("AudioTrack stopped accepting samples");
        }
        SystemClock.sleep(5);
      } else {
        bytes += count;
        deadline = SystemClock.elapsedRealtime() + WRITE_STALL_MS;
      }
    }
    return bytes / 2;
  }

  void finish(BooleanSupplier cancelled) {
    if (track == null || cancelled.getAsBoolean()) return;
    // Give the mixer time to consume the last speech frame before close pauses
    // the track. The same padding primes clips shorter than the start threshold.
    int paddingFrames = Math.min(track.getBufferSizeInFrames(),
        (int) Math.max(rate / 20, startThreshold() - written));
    writeBuffer(ByteBuffer.allocateDirect(paddingFrames * 2), cancelled);
    if (!started && !cancelled.getAsBoolean()) start();
  }

  boolean started() {
    return started;
  }

  long written() {
    return written;
  }

  long played() {
    return track == null ? 0
        : Math.min(written, Integer.toUnsignedLong(track.getPlaybackHeadPosition()));
  }

  int rate() {
    return rate;
  }

  int underruns() {
    return track == null ? 0 : track.getUnderrunCount();
  }

  void awaitPlayed(long count, long timeoutMs, BooleanSupplier cancelled) {
    long deadline = SystemClock.elapsedRealtime() + timeoutMs;
    while (!cancelled.getAsBoolean() && played() < count) {
      if (SystemClock.elapsedRealtime() >= deadline) {
        throw new IllegalStateException("AudioTrack playback head stalled at " + played());
      }
      SystemClock.sleep(5);
    }
  }

  @Override
  public void close() {
    if (track != null) {
      if (track.getPlayState() == AudioTrack.PLAYSTATE_PLAYING) track.pause();
      track.flush();
      track.release();
    }
  }
}
