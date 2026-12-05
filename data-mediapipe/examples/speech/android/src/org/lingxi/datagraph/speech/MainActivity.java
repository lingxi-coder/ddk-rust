package org.lingxi.datagraph.speech;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.SystemClock;
import android.os.Trace;
import android.text.InputFilter;
import android.util.Log;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.text.BreakIterator;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
  private static final String TAG = "DataGraphSpeech";
  private static final int RATE = SpeechCapture.RATE;
  private static final int SPEAKER = 50;
  private static final int EVENT_WAIT_MS = 750;
  private static final long TEST_TIMEOUT_MS = 45000;
  private static final long GRAPH_STALL_MS = 15000;
  private static final Object MODEL_SWITCH = new Object();

  private final ExecutorService workers = Executors.newFixedThreadPool(6);
  private TextView status;
  private TextView results;
  private EditText text;
  private Button mic;
  private Button play;
  private Button test;
  private Button stop;
  private Work job;
  private boolean stopping;

  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    ScrollView screen = new ScrollView(this);
    LinearLayout contents = new LinearLayout(this);
    contents.setOrientation(LinearLayout.VERTICAL);
    int pad = Math.round(20 * getResources().getDisplayMetrics().density);
    contents.setPadding(pad, pad, pad, pad);
    screen.addView(contents);
    TextView heading = new TextView(this);
    heading.setText("离线语音");
    heading.setTextSize(26);
    heading.setTypeface(null, Typeface.BOLD);
    contents.addView(heading);
    status = new TextView(this);
    status.setText("SenseVoiceSmall · 离线语音合成");
    contents.addView(status);
    mic = button(contents, "开始录音", this::startMic);
    text = new EditText(this);
    text.setHint("输入要朗读的文本");
    text.setFilters(new InputFilter[] { new InputFilter.LengthFilter(1024) });
    text.setText("你好，这是离线语音播放。第二句话也在设备上生成。");
    contents.addView(text, new LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    play = button(contents, "播放文本", this::startPlayback);
    test = button(contents, "运行离线验证", this::startSmoke);
    stop = button(contents, "停止", this::stopWork);
    stop.setEnabled(false);
    results = new TextView(this);
    results.setTextIsSelectable(true);
    contents.addView(results);
    setContentView(screen);
    if (getIntent().getBooleanExtra("speech_smoke", false)) {
      startSmoke();
    } else if (getIntent().getBooleanExtra("speech_perf", false)) {
      startPerformanceCheck();
    }
  }

  private Button button(LinearLayout parent, String title, Runnable onClick) {
    Button button = new Button(this);
    button.setText(title);
    button.setOnClickListener(view -> onClick.run());
    parent.addView(button);
    return button;
  }

  private String library() {
    return new File(getApplicationInfo().nativeLibraryDir,
        "libdata_mediapipe_speech_session.so").getAbsolutePath();
  }

  private File models() {
    File marker = new File(getFilesDir(), "speech-model-current");
    if (marker.isFile()) {
      try {
        String version = readVersion(marker.toPath());
        return new File(getFilesDir(), "speech-models/" + version);
      } catch (java.io.IOException error) {
        throw new IllegalStateException("无法读取语音模型版本", error);
      }
    }
    return new File(getFilesDir(), "models");
  }

  private static String readVersion(Path marker) throws java.io.IOException {
    String version = new String(Files.readAllBytes(marker), StandardCharsets.US_ASCII).trim();
    if (!version.matches("[a-f0-9]{16}")) {
      throw new IllegalStateException("语音模型版本无效");
    }
    return version;
  }

  private void activateStagedModels(Work work) throws java.io.IOException {
    Path files = getFilesDir().toPath();
    Path candidate = files.resolve("speech-model-candidate");
    if (!Files.isRegularFile(candidate)) return;
    synchronized (MODEL_SWITCH) {
      File current = models();
      try {
        String version = readVersion(candidate);
        File staged = new File(getFilesDir(), "speech-models/" + version);
        if (staged.equals(current) || work.cancelled) return;
        String library = library();
        SpeechNative.prepare(library, staged.getPath(), SpeechNative.STT, 0);
        if (work.cancelled) return;
        SpeechNative.prepare(library, staged.getPath(), SpeechNative.TTS, SPEAKER);
        if (work.cancelled) return;
        Path marker = Files.createTempFile(files, ".speech-model-", ".pending");
        try {
          Files.write(marker, version.getBytes(StandardCharsets.US_ASCII));
          Files.move(marker, files.resolve("speech-model-current"),
              StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
          Files.deleteIfExists(marker);
        }
        Log.i(TAG, "SPEECH_MODELS_ACTIVE version=" + version);
      } catch (RuntimeException | java.io.IOException error) {
        if (!current.isDirectory()) throw error;
        Log.w(TAG, "Speech model switch failed. Kept the installed bundle.", error);
      }
    }
  }

  @Override
  public void onTrimMemory(int level) {
    super.onTrimMemory(level);
    if (level >= TRIM_MEMORY_RUNNING_LOW && !stopping && job == null) {
      workers.execute(() -> {
        try {
          SpeechNative.trim(library());
        } catch (RuntimeException | LinkageError error) {
          Log.w(TAG, "Could not release idle speech models", error);
        }
      });
    }
  }

  private interface Action {
    void run(Work work) throws Exception;
  }

  private interface Input {
    void send() throws Exception;
  }

  private interface EventHandler {
    void handle(SpeechNative.Event event) throws Exception;
  }

  private static final class Work {
    final boolean microphone;
    volatile boolean cancelled;
    volatile boolean finishRecording;
    private long session;

    Work(boolean microphone) {
      this.microphone = microphone;
    }

    synchronized long attach(long opened) {
      if (cancelled) {
        SpeechNative.close(opened);
        throw new IllegalStateException("cancelled");
      }
      session = opened;
      return session;
    }

    synchronized void release() {
      if (session != 0) {
        SpeechNative.close(session);
        session = 0;
      }
    }

    void cancel() {
      cancelled = true;
      release();
    }
  }

  private void startWork(String title, boolean microphone, Action action) {
    if (job != null || stopping) return;
    Work work = new Work(microphone);
    job = work;
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    status.setText(title);
    results.setText("");
    buttons();
    workers.execute(() -> {
      String outcome = "完成";
      try {
        if (!work.cancelled) activateStagedModels(work);
        if (!work.cancelled) action.run(work);
      } catch (Exception | LinkageError error) {
        if (!work.cancelled) {
          Log.e(TAG, "Speech operation failed", error);
          outcome = error.getMessage();
        }
      } finally {
        work.release();
        final String message = work.cancelled ? "已停止" : outcome;
        runOnUiThread(() -> {
          if (job != work) return;
          job = null;
          getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
          status.setText(message);
          buttons();
        });
      }
    });
  }

  private void buttons() {
    boolean ready = job == null && !stopping;
    mic.setEnabled(ready);
    play.setEnabled(ready);
    test.setEnabled(ready);
    stop.setEnabled(!ready && job != null);
  }

  private void publish(Work work, String line) {
    runOnUiThread(() -> {
      if (job == work && !work.cancelled) results.append(line + "\n");
    });
  }

  private void stopWork() {
    if (job == null) return;
    if (job.microphone && !job.finishRecording) {
      job.finishRecording = true;
      status.setText("正在完成转写");
    } else {
      Work previous = job;
      previous.cancel();
      if (!previous.microphone) {
        job = null;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        status.setText("已停止");
        buttons();
      }
    }
  }

  private void startMic() {
    if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
      requestPermissions(new String[] {Manifest.permission.RECORD_AUDIO}, 1);
      return;
    }
    startWork("正在准备录音", true, work -> record(work, 0, 0));
  }

  @Override
  public void onRequestPermissionsResult(int request, String[] permissions, int[] grants) {
    super.onRequestPermissionsResult(request, permissions, grants);
    if (grants.length == 0 || grants[0] != PackageManager.PERMISSION_GRANTED) return;
    if (request == 1) startMic();
    if (request == 2) startPerformanceCheck();
  }

  private SpeechCapture.Metrics record(Work work, long durationMs, long stallMs)
      throws Exception {
    File root = models();
    SpeechNative.prepare(library(), root.getPath(), SpeechNative.STT, 0);
    long session = open(work, SpeechNative.STT, 0);
    runOnUiThread(() -> {
      if (job == work && !work.finishRecording && !work.cancelled) status.setText("正在录音");
    });
    SpeechCapture.Metrics[] measured = new SpeechCapture.Metrics[1];
    stream(work, session, null, () -> {
      Trace.beginSection("SpeechCaptureAndSubmit");
      try {
        measured[0] = new SpeechCapture().send(session, () -> work.finishRecording,
            () -> work.cancelled, durationMs, stallMs);
        Log.i(TAG, "SPEECH_CAPTURE " + measured[0]);
      } finally {
        Trace.endSection();
      }
    }, event -> publish(work, transcriptLine(new JSONObject(event.transcript))));
    return measured[0];
  }

  private void startPlayback() {
    String source = text.getText().toString();
    if (source.trim().isEmpty()) {
      status.setText("请输入要朗读的文本");
      return;
    }
    startWork("正在播放", false, work -> {
      long session = open(work, SpeechNative.TTS, SPEAKER);
      try (SpeechPlayer player = new SpeechPlayer()) {
        stream(work, session, player.buffer(), () -> sendPhrases(work, session, source),
            event -> player.write(event, () -> work.cancelled));
        player.finish(() -> work.cancelled);
        player.awaitPlayed(player.written(), GRAPH_STALL_MS, () -> work.cancelled);
      }
    });
  }

  private long open(Work work, int mode, int speaker) {
    Trace.beginSection(mode == SpeechNative.STT ? "SpeechOpenStt" : "SpeechOpenTts");
    try {
      return work.attach(SpeechNative.open(library(), models().getPath(), mode, speaker));
    } finally {
      Trace.endSection();
    }
  }

  private void stream(Work work, long session, ByteBuffer pcm, Input sendInputs,
                      EventHandler handler) throws Exception {
    Future<Long> input = workers.submit(() -> {
      sendInputs.send();
      if (!work.cancelled) SpeechNative.finish(session);
      return SystemClock.elapsedRealtime();
    });
    long last = SystemClock.elapsedRealtime();
    boolean received = false;
    boolean completed = false;
    try {
      while (!work.cancelled) {
        SpeechNative.Event event = SpeechNative.receive(session, EVENT_WAIT_MS, pcm);
        if (event == null) {
          long now = SystemClock.elapsedRealtime();
          long inputDone = input.isDone() ? input.get() : 0;
          if ((pcm != null && now - last >= (received ? GRAPH_STALL_MS : TEST_TIMEOUT_MS))
              || (inputDone != 0 && now - Math.max(last, inputDone) >= GRAPH_STALL_MS)) {
            throw new IllegalStateException("语音处理超时");
          }
        } else if (event.type == SpeechNative.COMPLETED || event.type == SpeechNative.CANCELLED) {
          completed = true;
          break;
        } else {
          handler.handle(event);
          received = true;
          last = SystemClock.elapsedRealtime();
        }
      }
      if (!work.cancelled) input.get();
    } finally {
      if (!completed) {
        work.release();
        input.cancel(true);
      }
    }
  }

  private static void sendPhrases(Work work, long session, String source) {
    BreakIterator iterator = BreakIterator.getSentenceInstance(Locale.CHINESE);
    iterator.setText(source);
    long sequence = 0;
    for (int start = iterator.first(), end = iterator.next();
        end != BreakIterator.DONE && !work.cancelled; start = end, end = iterator.next()) {
      for (int offset = start; offset < end && !work.cancelled;) {
        int limit = offset;
        int count = 0;
        while (limit < end && count < 160) {
          limit += Character.charCount(source.codePointAt(limit));
          count++;
        }
        String phrase = source.substring(offset, limit).trim();
        if (!phrase.isEmpty()) SpeechNative.sendText(session, sequence++, phrase);
        offset = limit;
      }
    }
  }

  private void startPerformanceCheck() {
    if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
      requestPermissions(new String[] {Manifest.permission.RECORD_AUDIO}, 2);
      return;
    }
    int seconds = Math.max(5, Math.min(180, getIntent().getIntExtra("capture_seconds", 65)));
    int stall = Math.max(0, Math.min(2000, getIntent().getIntExtra("capture_stall_ms", 600)));
    startWork("正在验证真机音频", true, work -> {
      try {
        SpeechCapture.Metrics capture = record(work, seconds * 1000L, stall);
        require(!work.cancelled && capture != null, "Capture was cancelled");
        require(capture.elapsedMs >= seconds * 1000L, "Capture stopped early");
        require(capture.readFrames == capture.sentFrames && capture.ringOverruns == 0,
            "Capture lost frames before graph submission");
        require(capture.timestampSamples >= 2 && capture.timestampDiscontinuities == 0
                && capture.deviceFrameEnd > capture.deviceFrameStart,
            "Microphone timestamp did not advance continuously");
        work.release();
        SpeechNative.trim(library());
        String phrase = "你好，我们正在验证离线语音，"
            + "第一段播放后继续生成，后面的内容用于测试连续播放。";
        measureSpeechStart(work, "cold", phrase);
        measureSpeechStart(work, "warm_long", phrase
            + "This offline test checks continuous playback. " + phrase);
        for (int trial = 1; trial <= 5 && !work.cancelled; trial++) {
          long previous = open(work, SpeechNative.TTS, SPEAKER);
          SpeechNative.sendText(previous, 0, phrase);
          SpeechNative.sendText(previous, 1, phrase);
          SystemClock.sleep(60);
          long cancelled = SystemClock.elapsedRealtime();
          work.release();
          measureSpeechStart(work, "reopen_" + trial, phrase, cancelled);
        }
        verifyRejectedModel();
        measureSpeechStart(work, "short", "嗯。");
        verifyShortPlayback(work);
        require(!work.cancelled, "Performance test was cancelled");
        Log.i(TAG, "SPEECH_PERF_PASS capture_seconds=" + seconds + " reopen_trials=5");
        publish(work, "连续录音、离线首声与取消后重开验证通过");
      } catch (Exception error) {
        Log.e(TAG, "SPEECH_PERF_FAIL", error);
        throw error;
      }
    });
  }

  private void measureSpeechStart(Work work, String label, String text) throws Exception {
    measureSpeechStart(work, label, text, SystemClock.elapsedRealtime());
  }

  private void measureSpeechStart(Work work, String label, String text, long started)
      throws Exception {
    long session = open(work, SpeechNative.TTS, SPEAKER);
    long opened = SystemClock.elapsedRealtime();
    SpeechNative.sendText(session, 0, text);
    SpeechNative.finish(session);
    try (SpeechPlayer player = new SpeechPlayer()) {
      long firstPcm = 0;
      long firstPlay = 0;
      while (!work.cancelled) {
        SpeechNative.Event event = next(session, started + TEST_TIMEOUT_MS, work, player.buffer());
        if (event.type == SpeechNative.COMPLETED) break;
        require(event.type == SpeechNative.AUDIO, "Unexpected TTS performance event");
        if (firstPcm == 0) firstPcm = SystemClock.elapsedRealtime() - started;
        player.write(event, () -> work.cancelled);
        if (firstPlay == 0 && player.started()) {
          player.awaitPlayed(1, 5000, () -> work.cancelled);
          firstPlay = SystemClock.elapsedRealtime() - started;
          if (label.startsWith("reopen_")) break;
        }
      }
      player.finish(() -> work.cancelled);
      if (firstPlay == 0) {
        player.awaitPlayed(1, 5000, () -> work.cancelled);
        firstPlay = SystemClock.elapsedRealtime() - started;
      }
      player.awaitPlayed(player.written(), GRAPH_STALL_MS, () -> work.cancelled);
      require(!work.cancelled && firstPcm > 0 && player.played() > 0, "No TTS audio played");
      long frames = player.played();
      int underruns = player.underruns();
      Log.i(TAG, "SPEECH_TTS_PERF case=" + label + " open_ms=" + (opened - started)
          + " first_pcm_ms=" + firstPcm + " first_play_ms=" + firstPlay
          + " frames=" + frames + " rate=" + player.rate()
          + " playback_ms=" + (SystemClock.elapsedRealtime() - started - firstPlay)
          + " underruns=" + underruns);
      if (label.equals("cold") || label.equals("warm_long")) {
        require(frames == player.written(), "Long TTS did not play every frame");
        require(underruns == 0, "Long TTS AudioTrack underruns=" + underruns);
      }
    } finally {
      work.release();
    }
  }

  private static void verifyShortPlayback(Work work) {
    try (SpeechPlayer player = new SpeechPlayer()) {
      player.write(new SpeechNative.Event(SpeechNative.AUDIO, null, 24000, 0, 24),
          () -> work.cancelled);
      player.finish(() -> work.cancelled);
      player.awaitPlayed(24, 5000, () -> work.cancelled);
      require(player.played() >= 24, "Sub-threshold clip never started");
      Log.i(TAG, "SPEECH_SHORT_CLIP_PASS frames=24");
    }
  }

  private void verifyRejectedModel() throws Exception {
    Path bundle = models().toPath();
    boolean matcha = Files.isDirectory(bundle.resolve("matcha"));
    String family = matcha ? "matcha" : "kokoro";
    Path root = bundle.resolve(family);
    Path bad = Files.createTempDirectory(getCacheDir().toPath(), "bad-tts");
    Path model = Files.createDirectory(bad.resolve(family));
    String brokenResource = matcha ? "vocos-16khz-univ.onnx" : "voices.bin";
    String[] resources = matcha
        ? new String[] {"model-steps-3.onnx", "tokens.txt", "lexicon.txt", "lexicon-us-en.txt",
            "date-zh.fst", "number-zh.fst", "phone-zh.fst"}
        : new String[] {"model.int8.onnx", "tokens.txt", "espeak-ng-data", "lexicon-us-en.txt",
            "lexicon-zh.txt", "date-zh.fst", "number-zh.fst", "phone-zh.fst"};
    try {
      for (String resource : resources) {
        Files.createSymbolicLink(model.resolve(resource), root.resolve(resource));
      }
      Files.write(model.resolve(brokenResource), new byte[4]);
      boolean rejected = false;
      try {
        SpeechNative.prepare(library(), bad.toString(), SpeechNative.TTS, SPEAKER);
      } catch (IllegalStateException expected) {
        rejected = true;
        Log.i(TAG, "SPEECH_MODEL_REJECTED " + expected.getMessage());
      }
      require(rejected, "Incompatible TTS bundle was accepted");
    } finally {
      Files.deleteIfExists(model.resolve(brokenResource));
      for (String resource : resources) Files.deleteIfExists(model.resolve(resource));
      Files.deleteIfExists(model);
      Files.deleteIfExists(bad);
    }
  }

  private void startSmoke() {
    startWork("正在验证离线语音", false, work -> {
      try {
        smoke(work);
      } catch (Exception error) {
        if (!work.cancelled) Log.e(TAG, "SPEECH_SMOKE_FAIL", error);
        throw error;
      }
    });
  }

  private void smoke(Work work) throws Exception {
    short[] audio = readWave(new File(models(), "sensevoice/test_wavs/zh.wav"));
    audio = Arrays.copyOf(audio, audio.length + RATE);
    long batchStart = SystemClock.elapsedRealtime();
    JSONArray batch = new JSONArray(SpeechNative.transcribeOnce(
        library(), models().getPath(), audio));
    require(batch.length() == 1, "Expected one complete batch transcript");
    JSONObject batchTranscript = batch.getJSONObject(0);
    String expected = batchTranscript.optString("text");
    require(batchTranscript.optBoolean("isFinal")
        && expected.contains("时间早上9点") && expected.contains("下午5点")
        && "NEUTRAL".equalsIgnoreCase(batchTranscript.optString("emotion")),
        "Unexpected batch transcript for the shipped Chinese fixture: " + batchTranscript);
    Log.i(TAG, "ASR batch " + batchTranscript);
    publish(work, transcriptLine(batchTranscript));
    Log.i(TAG, "ASR batch_ms=" + (SystemClock.elapsedRealtime() - batchStart));

    long longStart = SystemClock.elapsedRealtime();
    // Cross the single-packet limit with the same utterance and a silent tail.
    int longSeconds = 140;
    short[] longAudio = Arrays.copyOf(audio, longSeconds * RATE);
    JSONArray longBatch = new JSONArray(SpeechNative.transcribeOnce(
        library(), models().getPath(), longAudio));
    require(longBatch.length() == 1 && sameTranscript(batchTranscript, longBatch.getJSONObject(0)),
        "Long ASR changed the transcript: " + longBatch);
    Log.i(TAG, "ASR long_input_seconds=" + longSeconds + " elapsed_ms="
        + (SystemClock.elapsedRealtime() - longStart));

    long stt = open(work, SpeechNative.STT, 0);
    long sendStarted = SystemClock.elapsedRealtime();
    int fixtureChunk = 1379;
    for (int offset = 0; offset < audio.length && !work.cancelled; offset += fixtureChunk) {
      int count = Math.min(fixtureChunk, audio.length - offset);
      SpeechNative.sendAudio(stt, offset, audio, offset, count);
    }
    long sttDeadline = SystemClock.elapsedRealtime() + TEST_TIMEOUT_MS;
    SpeechNative.Event transcriptEvent = next(stt, sttDeadline, work);
    require(transcriptEvent.type == SpeechNative.TRANSCRIPT, "STT terminated with input still open");
    JSONObject early = new JSONObject(transcriptEvent.transcript);
    require(sameTranscript(batchTranscript, early),
        "STT batch and streaming results differ: " + early);
    Log.i(TAG, "ASR before_close_ms=" + (SystemClock.elapsedRealtime() - sendStarted) + " " + early);
    publish(work, "流式转写 · " + transcriptLine(early));
    SpeechNative.finish(stt);
    require(next(stt, sttDeadline, work).type == SpeechNative.COMPLETED,
        "Expected STT completion after the fixture's single segment");
    work.release();
    String firstPhrase = "你好，第一句话已经开始播放。接下来的内容仍在生成。";
    long ttsBatchStart = SystemClock.elapsedRealtime();
    long ttsBatchFrames = SpeechNative.synthesizeOnce(
        library(), models().getPath(), SPEAKER, firstPhrase);
    require(ttsBatchFrames > 0, "No one-shot TTS audio");
    Log.i(TAG, "TTS batch_frames=" + ttsBatchFrames
        + " batch_ms=" + (SystemClock.elapsedRealtime() - ttsBatchStart));

    long ttsOpenStart = SystemClock.elapsedRealtime();
    long tts = open(work, SpeechNative.TTS, SPEAKER);
    long ttsStart = SystemClock.elapsedRealtime();
    long ttsDeadline = ttsStart + TEST_TIMEOUT_MS;
    SpeechNative.sendText(tts, 0, firstPhrase);
    try (SpeechPlayer player = new SpeechPlayer()) {
      while (player.written() == 0 || player.written() < player.rate() / 5) {
        SpeechNative.Event event = next(tts, ttsDeadline, work, player.buffer());
        require(event.type == SpeechNative.AUDIO, "TTS terminated with input still open");
        if (player.written() == 0) {
          Log.i(TAG, "TTS warm_open_ms=" + (ttsStart - ttsOpenStart)
              + " first_pcm_ms=" + (SystemClock.elapsedRealtime() - ttsStart));
        }
        player.write(event, () -> work.cancelled);
      }
      player.awaitPlayed(1, 5000, () -> work.cancelled);
      long earlyFrames = player.played();
      long firstPlayMs = SystemClock.elapsedRealtime() - ttsStart;
      require(earlyFrames > 0, "No AudioTrack frames played before the second phrase");
      Log.i(TAG, "TTS playback_check_ms=" + firstPlayMs + " rate=" + player.rate()
          + " frames_before_second=" + earlyFrames);
      SpeechNative.sendText(tts, 1, "现在开始生成第二句话");
      SpeechNative.finish(tts);
      while (!work.cancelled) {
        SpeechNative.Event event = next(tts, ttsDeadline, work, player.buffer());
        if (event.type == SpeechNative.COMPLETED) break;
        require(event.type == SpeechNative.AUDIO, "Unexpected TTS event");
        player.write(event, () -> work.cancelled);
      }
      require(player.written() > ttsBatchFrames, "The second phrase added no audio");
      player.finish(() -> work.cancelled);
      player.awaitPlayed(player.written(), 10000, () -> work.cancelled);
      require(!work.cancelled, "cancelled");
      Log.i(TAG, "SPEECH_SMOKE_PASS frames=" + player.written() + " played=" + player.played()
          + " batch_segments=" + batch.length() + " emotion=" + early.getString("emotion"));
      publish(work, "流式播放通过 · " + player.rate() + " Hz · " + player.played() + " 帧");
    }
  }

  private static SpeechNative.Event next(long session, long deadline, Work work) {
    return next(session, deadline, work, null);
  }

  private static SpeechNative.Event next(long session, long deadline, Work work, ByteBuffer pcm) {
    while (!work.cancelled && SystemClock.elapsedRealtime() < deadline) {
      SpeechNative.Event event = SpeechNative.receive(session, EVENT_WAIT_MS, pcm);
      if (event != null) return event;
    }
    throw new IllegalStateException("Speech graph did not produce an event before the deadline");
  }

  private static boolean sameTranscript(JSONObject expected, JSONObject actual) {
    return actual.optBoolean("isFinal")
        && expected.optString("text").equals(actual.optString("text"))
        && expected.optString("emotion").equals(actual.optString("emotion"))
        && expected.optDouble("startSeconds") == actual.optDouble("startSeconds")
        && expected.optDouble("endSeconds") == actual.optDouble("endSeconds");
  }

  private static String transcriptLine(JSONObject transcript) {
    String emotion = transcript.isNull("emotion") ? "" : transcript.optString("emotion");
    return transcript.optString("text") + (emotion.isEmpty() ? "" : "   [" + emotion + "]");
  }

  private static short[] readWave(File file) throws Exception {
    ByteBuffer wave = ByteBuffer.wrap(Files.readAllBytes(file.toPath())).order(ByteOrder.LITTLE_ENDIAN);
    require(wave.remaining() >= 12 && wave.getInt() == 0x46464952, "Expected a RIFF WAV");
    wave.getInt();
    require(wave.getInt() == 0x45564157, "Expected a WAV file");
    boolean pcm16 = false;
    while (wave.remaining() >= 8) {
      int kind = wave.getInt();
      int size = wave.getInt();
      require(size >= 0 && size <= wave.remaining(), "Invalid WAV chunk");
      int start = wave.position();
      if (kind == 0x20746d66) {
        require(size >= 16, "Invalid WAV format chunk");
        pcm16 = wave.getShort() == 1 && wave.getShort() == 1 && wave.getInt() == RATE
            && wave.getShort(start + 14) == 16;
      } else if (kind == 0x61746164) {
        require(pcm16 && size % 2 == 0, "Expected 16 kHz mono PCM16 WAV");
        short[] audio = new short[size / 2];
        wave.asShortBuffer().get(audio);
        return audio;
      }
      int next = start + size + (size & 1);
      if (next > wave.limit()) break;
      wave.position(next);
    }
    throw new IllegalStateException("No PCM samples in the WAV file");
  }

  private static void require(boolean condition, String message) {
    if (!condition) throw new IllegalStateException(message);
  }

  @Override
  protected void onStop() {
    super.onStop();
    if (job != null) job.cancel();
  }

  @Override
  protected void onDestroy() {
    stopping = true;
    workers.shutdownNow();
    super.onDestroy();
  }
}
