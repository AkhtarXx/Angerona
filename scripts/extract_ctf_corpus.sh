#!/usr/bin/env bash
set -e
cd /mnt/c/Users/hp/Desktop/angerona/benchmarks/ctf_corpus
pass=$(cat PASSWORD.txt | tr -d '\r\n')
for f in flare_frog.7z flare_fullspeed.7z flare_checksum.7z; do
  d="${f%.7z}"
  mkdir -p "$d"
  if ! 7z x -y -p"$pass" -o"$d" "$f" >/dev/null; then
    7z x -y -pflare -o"$d" "$f" >/dev/null
  fi
done
find . -maxdepth 3 -type f -printf '%p %s\n' | sort
