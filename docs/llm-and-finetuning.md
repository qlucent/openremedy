# Local LLMs, Fix-Memory RAG & Fine-Tuning

OpenRemedy runs **100% on-prem / air-gapped** with zero source code leaving your network. Deterministic fixers require no GPU; for SAST code vulnerabilities, plug in **Ollama**, **vLLM**, or any OpenAI-compatible inference server.

---

## 1. Running with Local Ollama or vLLM

```bash
# Local Ollama (laptop / dev)
openremedy remediate --repo . --reports-dir ./openremedy-reports \
  --enable-llm \
  --llm-base-url http://127.0.0.1:11434/v1 \
  --llm-model gemma4:e2b \
  --llm-reasoning-effort none \
  --memory-file memory/fix_memory.jsonl

# Production vLLM (recommended 24B-30B+ coding models on 1-2x L40S/H100)
openremedy remediate --repo . --reports-dir ./openremedy-reports \
  --enable-llm \
  --llm-base-url http://vllm.internal:8000/v1 \
  --llm-model Qwen/Qwen3-Coder-30B-A3B-Instruct \
  --sandbox docker \
  --memory-file memory/fix_memory.jsonl
```

---

## 2. Closed-Loop Fix-Memory RAG

Every verified patch (and every human-merged PR synced via `openremedy sync-feedback`) is automatically secret-redacted and stored in `fix_memory.jsonl`, indexed by domain, ecosystem, scanner rule IDs, and CWEs.

```bash
openremedy memory sync --trajectories trajectories/runs.jsonl --memory-file memory/fix_memory.jsonl
openremedy memory list --memory-file memory/fix_memory.jsonl
openremedy memory search --cwe CWE-89 --ecosystem python --memory-file memory/fix_memory.jsonl
```

On real local Ollama (`gemma4:e2b`) evaluations, injecting verified Fix-Memory RAG examples cut multi-line Go path-traversal fix latency by **31.8%** (`68.44s → 46.66s`), while `LocalSandbox` automatically caught and logged syntax-error failures instead of opening broken PRs.

---

## 3. Exporting Redacted Fine-Tuning Datasets (SFT / DPO / RLVR)

Every remediation attempt—both **verified passes** and **sandbox/policy failures**—is logged to `trajectories.jsonl` (secrets & PII redacted):

```bash
# Supervised Fine-Tuning (verified passing diffs)
openremedy export-dataset --trajectories trajectories/runs.jsonl --format sft --output datasets/sft.jsonl

# Direct Preference Optimization (rejected/failed vs. verified/human-edited diffs)
openremedy export-dataset --trajectories trajectories/runs.jsonl --format dpo --output datasets/dpo.jsonl

# Reinforcement Learning with Verifiable Rewards (GRPO / RLVR reward-scored diffs)
openremedy export-dataset --trajectories trajectories/runs.jsonl --format rlvr --output datasets/rlvr.jsonl
```

Ready-to-run QLoRA SFT and DPO training scripts live in `examples/finetune/` in the repository.
