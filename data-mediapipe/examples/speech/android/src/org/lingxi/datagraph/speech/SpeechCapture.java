package org.lingxi.datagraph.speech;

import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.AudioTimestamp;
import android.media.MediaRecorder;
import android.os.Process;
import android.os.SystemClock;
import java.nio.ByteBuffer;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

final class SpeechCapture {
  static final int RATE = 16000;
  private static final int BLOCK_FRAMES = RATE / 50;
  private static final int RING_BLOCKS = 50;
  private static final Frame END = new Frame(null);

  private static final class Frame {
    final ByteBuffer audio;
    long start;
    int bytes;

    Frame(ByteBuffer audio) {
      this.audio = audio;
    }
  }

  static final class Metrics {
    long readFrames;
    long sentFrames;
    int ringOverruns;
    int queuedPeak;
    int timestampSamples;
    int timestampDiscontinuities;
    long deviceFrameStart;
    long deviceFrameEnd;
    long clockStartNs;
    long clockEndNs;
    long maxLagGrowth;
    int recordBufferFrames;
    long maxReadGapNs;
    long elapsedMs;

    @Override
    public String toString() {
      return "elapsed_ms=" + elapsedMs + " read_frames=" + readFrames
          + " graph_frames=" + sentFrames + " ring_overruns=" + ringOverruns
          + " queue_peak_blocks=" + queuedPeak + " timestamp_samples=" + timestampSamples
          + " timestamp_discontinuities=" + timestampDiscontinuities
          + " device_frames=" + (deviceFrameEnd - deviceFrameStart)
          + " clock_span_ms=" + ((clockEndNs - clockStartNs) / 1000000)
          + " max_lag_growth_frames=" + maxLagGrowth
          + " record_buffer_frames=" + recordBufferFrames
          + " max_read_gap_ms=" + (maxReadGapNs / 1000000);
    }
  }

  private final ArrayBlockingQueue<Frame> free = new ArrayBlockingQueue<>(RING_BLOCKS);
  private final ArrayBlockingQueue<Frame> ready = new ArrayBlockingQueue<>(RING_BLOCKS + 1);
  private final Metrics metrics = new Metrics();
  private final Object recorderLock = new Object();
  private AudioRecord active;
  private RuntimeException failure;
  private volatile boolean halt;

  SpeechCapture() {
    for (int i = 0; i < RING_BLOCKS; i++) {
      free.add(new Frame(ByteBuffer.allocateDirect(BLOCK_FRAMES * 2)));
    }
  }

  Metrics send(long session, BooleanSupplier finish, BooleanSupplier cancelled,
               long durationMs, long testStallMs) throws InterruptedException {
    Thread recorder = new Thread(() -> record(finish, durationMs), "SpeechCapture");
    recorder.start();
    boolean stalled = false;
    try {
      while (!cancelled.getAsBoolean()) {
        Frame frame = ready.poll(50, TimeUnit.MILLISECONDS);
        if (frame == null) continue;
        if (frame == END) {
          if (failure != null) throw failure;
          return metrics;
        }
        if (!stalled && testStallMs > 0 && frame.start >= RATE) {
          stalled = true;
          SystemClock.sleep(testStallMs);
        }
        try {
          SpeechNative.sendAudioBuffer(session, frame.start, frame.audio, frame.bytes);
          metrics.sentFrames += frame.bytes / 2;
        } finally {
          free.add(frame);
        }
      }
    } finally {
      halt = true;
      synchronized (recorderLock) {
        if (active != null && active.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) {
          active.stop();
        }
      }
      recorder.join(1000);
    }
    return metrics;
  }

  private void record(BooleanSupplier finish, long durationMs) {
    AudioRecord record = null;
    long begin = SystemClock.elapsedRealtime();
    try {
      Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO);
      int minimum = AudioRecord.getMinBufferSize(
          RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
      if (minimum <= 0) throw new IllegalStateException("无法打开 16 kHz 麦克风");
      record = new AudioRecord.Builder()
          .setAudioSource(MediaRecorder.AudioSource.VOICE_RECOGNITION)
          .setAudioFormat(new AudioFormat.Builder()
              .setChannelMask(AudioFormat.CHANNEL_IN_MONO)
              .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
              .setSampleRate(RATE).build())
          .setBufferSizeInBytes(Math.max(minimum, RATE / 2))
          .build();
      synchronized (recorderLock) {
        if (halt) return;
        active = record;
        record.startRecording();
      }
      begin = SystemClock.elapsedRealtime();
      metrics.recordBufferFrames = record.getBufferSizeInFrames();
      AudioTimestamp timestamp = new AudioTimestamp();
      long previousRead = System.nanoTime();
      long minimumLag = Long.MAX_VALUE;
      long nextTimestamp = 0;
      while (!halt && !finish.getAsBoolean()
          && (durationMs == 0 || SystemClock.elapsedRealtime() - begin < durationMs)) {
        Frame frame = free.poll();
        if (frame == null) {
          metrics.ringOverruns++;
          throw new IllegalStateException("语音识别积压，录音缓冲已满");
        }
        int count = record.read(frame.audio, frame.audio.capacity(), AudioRecord.READ_BLOCKING);
        if (count < 0) {
          if (halt) break;
          throw new IllegalStateException("AudioRecord.read " + count);
        }
        if (count == 0) {
          free.add(frame);
          continue;
        }
        if ((count & 1) != 0) throw new IllegalStateException("麦克风返回了不完整的样本");
        long readTime = System.nanoTime();
        metrics.maxReadGapNs = Math.max(metrics.maxReadGapNs, readTime - previousRead);
        previousRead = readTime;
        frame.start = metrics.readFrames;
        frame.bytes = count;
        metrics.readFrames += count / 2;
        if (metrics.readFrames >= nextTimestamp) {
          nextTimestamp = metrics.readFrames + RATE / 10;
          if (record.getTimestamp(timestamp, AudioTimestamp.TIMEBASE_MONOTONIC)
              == AudioRecord.SUCCESS) {
            if (metrics.timestampSamples++ == 0) {
              metrics.deviceFrameStart = timestamp.framePosition;
              metrics.clockStartNs = timestamp.nanoTime;
            } else if (timestamp.framePosition < metrics.deviceFrameEnd
                || timestamp.nanoTime < metrics.clockEndNs) {
              metrics.timestampDiscontinuities++;
            }
            metrics.deviceFrameEnd = timestamp.framePosition;
            metrics.clockEndNs = timestamp.nanoTime;
            long lag = timestamp.framePosition - metrics.readFrames;
            minimumLag = Math.min(minimumLag, lag);
            metrics.maxLagGrowth = Math.max(metrics.maxLagGrowth, lag - minimumLag);
            if (metrics.timestampDiscontinuities > 0
                || metrics.maxLagGrowth > metrics.recordBufferFrames + BLOCK_FRAMES) {
              throw new IllegalStateException("麦克风时间戳不连续，录音已停止");
            }
          }
        }
        ready.add(frame);
        metrics.queuedPeak = Math.max(metrics.queuedPeak, ready.size());
      }
    } catch (RuntimeException error) {
      if (!halt) failure = error;
    } finally {
      metrics.elapsedMs = SystemClock.elapsedRealtime() - begin;
      synchronized (recorderLock) {
        active = null;
        if (record != null) {
          try {
            if (record.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) record.stop();
          } finally {
            record.release();
          }
        }
      }
      ready.add(END);
    }
  }
}
