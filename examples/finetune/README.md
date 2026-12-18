# Fine-Tuning Local Coding Models on OpenRemedy Trajectories

OpenRemedy logs secret-redacted remediation runs to `trajectories/runs.jsonl` and syncs real developer PR outcomes (`merged_as_is`, `merged_with_edits`, `closed_rejected`) via `openremedy sync-feedback`.

## End-to-End Fine-Tuning Workflow

```bash
# 1. Sync human-reviewed PR outcomes into trajectories & Fix-Memory
openremedy sync-feedback \
  --trajectory-file trajectories/runs.jsonl \
  --memory-file memory/fix_memory.jsonl

# 2. Export redacted fine-tuning datasets (SFT, DPO, or GRPO/RLVR)
openremedy export-dataset --input trajectories/runs.jsonl --format sft  --output sft.jsonl
openremedy export-dataset --input trajectories/runs.jsonl --format dpo  --output dpo.jsonl
openremedy export-dataset --input trajectories/runs.jsonl --format rlvr --output rlvr.jsonl

# 3. Train a LoRA adapter (requires GPU + transformers/peft/trl)
pip install transformers datasets peft trl accelerate
python examples/finetune/train_lora.py \
  --mode sft \
  --dataset sft.jsonl \
  --model Qwen/Qwen2.5-Coder-7B-Instruct \
  --output ./adapters/openremedy-sft

# 4. Evaluate candidate adapter vs. baseline before promoting
openremedy eval --benchmarks-dir ./benchmarks --enable-llm --llm-model base-model --json-out base.json
openremedy eval --benchmarks-dir ./benchmarks --enable-llm --llm-model openremedy-sft --json-out cand.json
openremedy eval-compare base.json cand.json
```
