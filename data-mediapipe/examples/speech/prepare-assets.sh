#!/usr/bin/env bash
set -euo pipefail

example_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
project="$(cd "$example_dir/../.." && pwd -P)"
assets="${DATA_MEDIAPIPE_SPEECH_ASSETS:-$project/target/speech-assets}"
downloads="$project/target/speech-downloads"
release=https://github.com/k2-fsa/sherpa-onnx/releases/download
asr=sherpa-onnx-sense-voice-zh-en-ja-ko-yue-int8-2024-07-17
tts=kokoro-int8-multi-lang-v1_1
matcha=matcha-icefall-zh-en
mkdir -p "$downloads" "$assets/models"

fetch() {
  local file="$downloads/$1" url="$2" checksum="$3"
  if [[ ! -f "$file" ]]; then
    curl --fail --location --silent --show-error --retry 2 \
      --output "$file.part" "$url"
    printf '%s  %s\n' "$checksum" "$file.part" | shasum -a 256 -c -
    mv "$file.part" "$file"
  fi
  printf '%s  %s\n' "$checksum" "$file" | shasum -a 256 -c -
}

fetch sensevoice.tar.bz2 "$release/asr-models/$asr.tar.bz2" \
  7d1efa2138a65b0b488df37f8b89e3d91a60676e416f515b952358d83dfd347e
fetch silero_vad.onnx "$release/asr-models/silero_vad.onnx" \
  9e2449e1087496d8d4caba907f23e0bd3f78d91fa552479bb9c23ac09cbb1fd6
fetch kokoro.tar.bz2 "$release/tts-models/$tts.tar.bz2" \
  259c9c8bc906d6078e4e0570421885dabb68b539c2f970fcbb890a58eeaf3e9c

cp "$downloads/silero_vad.onnx" "$assets/models/silero_vad.onnx"

[[ -f "$assets/models/$asr/model.int8.onnx" ]] ||
  tar -xjf "$downloads/sensevoice.tar.bz2" -C "$assets/models"
[[ -f "$assets/models/$tts/model.int8.onnx" ]] ||
  tar -xjf "$downloads/kokoro.tar.bz2" -C "$assets/models"

if [[ "${1:-}" == android ]]; then
  fetch "$matcha.tar.bz2" "$release/tts-models/$matcha.tar.bz2" \
    271b804af570400d3bcdcb53bf6e53cc9f75180ee763b9f13eb5eaf2b0d086ef
  fetch vocos-16khz-univ.onnx "$release/vocoder-models/vocos-16khz-univ.onnx" \
    b599142a1fb8ff03de3e84ac35ff537c619e56f4267a6fe894851a42844acf9e
  [[ -f "$assets/models/$matcha/model-steps-3.onnx" ]] ||
    tar -xjf "$downloads/$matcha.tar.bz2" -C "$assets/models"
  cp "$downloads/vocos-16khz-univ.onnx" "$assets/models/$matcha/"
  cp "$assets/models/$tts/lexicon-us-en.txt" "$assets/models/$matcha/"
fi
printf 'Speech assets: %s\n' "$assets"
