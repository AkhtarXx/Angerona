#!/usr/bin/env bash
set -o pipefail
cd /mnt/c/Users/hp/Desktop/angerona || exit 1
export GHIDRA_INSTALL_DIR=/mnt/c/Users/hp/ghidra/ghidra_12.1.3_PUBLIC
export PATH="/usr/bin:$PATH"
rm -f reversed/reconstruct_wsl_core_v8.json reversed/reconstruct_wsl_core_v8.log
.venv-wsl/bin/python -m src.cli reconstruct \
  /mnt/c/Users/hp/Downloads/idman643build20.exe \
  --engine ghidra \
  --analysis-json /mnt/c/Users/hp/Desktop/angerona/reversed/idman643build20_stub/code/analysis_installer_core.json \
  --cf-creds /mnt/c/Users/hp/Downloads/cloudflare_creds.txt \
  --output-dir /mnt/c/Users/hp/Desktop/angerona/reversed/reconstruct_wsl_core_v8 \
  --model @cf/openai/gpt-oss-120b \
  --thinking low \
  --functions FUN_004018f0 \
  --max-functions 1 \
  --max-rounds 1 \
  --no-behavior-verify \
  --no-security-review \
  --no-symbolic-seeds \
  --no-ddpf \
  --json > reversed/reconstruct_wsl_core_v8.json 2> reversed/reconstruct_wsl_core_v8.log
code=$?
echo "EXIT=$code" >> reversed/reconstruct_wsl_core_v8.log
exit $code
