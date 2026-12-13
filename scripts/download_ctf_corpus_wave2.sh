#!/usr/bin/env bash
set -e
cd /mnt/c/Users/hp/Desktop/angerona/benchmarks/ctf_corpus
for pair in \
  "gctf_ilovecrackmes https://raw.githubusercontent.com/google/google-ctf/main/2024/quals/rev-ilovecrackmes/challenge/chal" \
  "flare_aray.7z https://raw.githubusercontent.com/fareedfauzi/Flare-On-Challenges/master/Challenges/2024/aray.7z" \
  "flare_mememaker3000.7z https://raw.githubusercontent.com/fareedfauzi/Flare-On-Challenges/master/Challenges/2024/mememaker3000.7z" \
  "flare_serpentine.7z https://raw.githubusercontent.com/fareedfauzi/Flare-On-Challenges/master/Challenges/2024/serpentine.7z" \
  "flare_clearlyfake.7z https://raw.githubusercontent.com/fareedfauzi/Flare-On-Challenges/master/Challenges/2024/clearlyfake.7z"; do
  name="${pair%% *}"
  url="${pair#* }"
  if [ ! -s "$name" ]; then
    curl -sSL --retry 4 --retry-delay 5 -o "$name" "$url"
  fi
  ls -lh "$name"
done
