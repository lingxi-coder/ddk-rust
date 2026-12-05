#!/usr/bin/env bash
set -euo pipefail

sample="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
project="$(cd "$sample/../../.." && pwd -P)"
models="$(cd "${DATA_MEDIAPIPE_SPEECH_ASSETS:-$project/target/speech-assets}/models" && pwd -P)"
adb=(adb -s "${1:?pass the Android device serial}")
package=org.lingxi.datagraph.speech
asr=sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-2024-07-17
backend="${2:-matcha}"
case "$backend" in
  matcha) tts=matcha-icefall-zh-en ;;
  kokoro) tts=kokoro-int8-multi-lang-v1_1 ;;
  *) printf 'Expected matcha or kokoro.\n' >&2; exit 2 ;;
esac
if [[ ! -d "$models/$tts" ]]; then
  printf 'Prepare the Android speech assets with examples/speech/prepare-assets.sh android.\n' >&2
  exit 1
fi
stage="$(mktemp -d "${TMPDIR:-/tmp}/data-graph-speech-models.XXXXXX")"
trap 'rm -f "$stage"/sensevoice "$stage/$backend" "$stage"/silero_vad.onnx "$stage"/manifest.sha256; rmdir "$stage"' EXIT
ln -s "$models/$asr" "$stage/sensevoice"
ln -s "$models/$tts" "$stage/$backend"
ln -s "$models/silero_vad.onnx" "$stage/silero_vad.onnx"

python3 -B - "$stage" "$backend" <<'PY'
import hashlib
import os
from pathlib import Path
import sys

stage = Path(sys.argv[1])
paths = [stage / 'silero_vad.onnx']
for model in ('sensevoice', sys.argv[2]):
    for directory, _, files in os.walk(stage / model, followlinks=True):
        paths.extend(Path(directory) / name for name in files)
with (stage / 'manifest.sha256').open('w', encoding='utf-8') as output:
    for path in sorted(paths):
        digest = hashlib.sha256()
        with path.open('rb') as resource:
            for block in iter(lambda: resource.read(1024 * 1024), b''):
                digest.update(block)
        output.write(f'{digest.hexdigest()}  {path.relative_to(stage).as_posix()}\n')
PY
version="$(shasum -a 256 "$stage/manifest.sha256" | cut -c1-16)"
remote="files/speech-models/$version"
incoming="files/speech-models/.incoming-$version-$$"
if ! "${adb[@]}" shell "run-as $package test -d $remote"; then
  "${adb[@]}" shell "run-as $package mkdir -p $incoming"
  if ! COPYFILE_DISABLE=1 tar -chf - -C "$stage" sensevoice "$backend" silero_vad.onnx manifest.sha256 |
      "${adb[@]}" shell -T "run-as $package tar -xf - -C $incoming"; then
    "${adb[@]}" shell "run-as $package rm -rf $incoming"
    exit 1
  fi
  if ! "${adb[@]}" shell "run-as $package sh -c 'cd $incoming && sha256sum -c manifest.sha256 >/dev/null'"; then
    "${adb[@]}" shell "run-as $package rm -rf $incoming"
    exit 1
  fi
  "${adb[@]}" shell "run-as $package mv $incoming $remote"
else
  "${adb[@]}" shell "run-as $package sh -c 'cd $remote && sha256sum -c manifest.sha256 >/dev/null'"
fi
marker="files/.speech-model-candidate-$$"
"${adb[@]}" shell "run-as $package sh -c 'printf %s $version > $marker && mv $marker files/speech-model-candidate'"
printf 'Verified speech model bundle %s staged for activation on next launch.\n' "$version"
