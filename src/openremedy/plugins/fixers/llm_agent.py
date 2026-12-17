"""OpenAI-compatible LLM coding agent fixer for SAST code bugs & breaking upgrades."""

from __future__ import annotations

import json
import re
from pathlib import Path

from openremedy.core.models import FileEdit, FixUnit, PatchProposal
from openremedy.core.redactor import SecretRedactor
from openremedy.plugins.base import LLMPlugin
from openremedy.plugins.fixers.deterministic import make_unified_diff
from openremedy.telemetry.memory import FixMemoryStore

SYSTEM_PROMPT = """You are OpenRemedy's security remediation engineer.
Your job is to fix the reported security vulnerability cleanly with minimal, idiomatic code changes.

HARD RULES (enforced by automated policy guard):
1. NEVER suppress, silence, or ignore the scanner (# nosec, // lgtm, nosemgrep, @SuppressWarnings, .trivyignore, etc.).
2. NEVER delete, skip, or weaken existing unit tests.
3. NEVER hardcode secrets or write [REDACTED:...] placeholders into source code.
4. Keep changes minimal and strictly scoped to fixing the vulnerability (and adding a regression test if appropriate).
5. Respond ONLY with a valid JSON object matching this schema:
{
  "summary": "Short PR title",
  "rationale": "Brief explanation of root cause and security fix",
  "edits": [
    {
      "file_path": "relative/path/to/file.py",
      "new_content": "full updated file content"
    }
  ]
}
"""


class LLMAgentFixer:
    """Proposes security patches using a local (vLLM/Ollama) or remote OpenAI-compatible LLM."""

    name = "llm_agent"

    def __init__(
        self,
        llm: LLMPlugin,
        model: str | None = None,
        fix_memory: FixMemoryStore | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self.llm = llm
        self.model = model
        self.fix_memory = fix_memory
        self.redactor = redactor or SecretRedactor(redact_pii=True)

    def can_handle(self, fix_unit: FixUnit) -> bool:
        # LLM agent edits source/manifest/Dockerfile files; skip binary-only image units without files
        return bool(fix_unit.target_files)

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        file_contexts = _load_target_files(workspace_dir, fix_unit.target_files)
        redacted_contexts = {
            path: self.redactor.redact(content).redacted_text
            for path, content in file_contexts.items()
        }
        memory_block = ""
        if self.fix_memory is not None:
            refs = self.fix_memory.search_for_unit(fix_unit, top_k=3)
            memory_block = self.redactor.redact(FixMemoryStore.format_for_prompt(refs)).redacted_text
        safe_feedback = self.redactor.redact(feedback).redacted_text if feedback else None
        user_prompt = self.redactor.redact(
            _build_user_prompt(fix_unit, redacted_contexts, safe_feedback, memory_block=memory_block)
        ).redacted_text

        try:
            raw_response = self.llm.chat(
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                model=self.model,
                temperature=0.0,
            )
        except Exception:
            return None
        parsed = _extract_json_payload(raw_response)
        if not parsed:
            return None

        edits: list[FileEdit] = []
        diffs: list[str] = []
        for item in parsed.get("edits", []):
            rel_path = str(item.get("file_path", "")).lstrip("./")
            new_content = item.get("new_content")
            if not rel_path or not isinstance(new_content, str):
                continue
            full_path = (workspace_dir / rel_path).resolve()
            # Prevent path traversal outside workspace
            if workspace_dir.resolve() not in full_path.parents and full_path != workspace_dir.resolve():
                continue
            original = full_path.read_text(encoding="utf-8") if full_path.exists() else ""
            if new_content == original:
                continue
            edits.append(
                FileEdit(
                    file_path=rel_path,
                    original_content=original,
                    new_content=new_content,
                )
            )
            diffs.append(make_unified_diff(rel_path, original, new_content))

        if not edits:
            return None

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=str(parsed.get("summary") or fix_unit.summary),
            diff="\n".join(diffs),
            edits=edits,
            rationale=str(parsed.get("rationale") or ""),
            model_name=self.model or getattr(self.llm, "default_model", None),
            confidence=0.75,
        )


def _load_target_files(workspace_dir: Path, target_files: list[str], max_chars: int = 24000) -> dict[str, str]:
    loaded: dict[str, str] = {}
    used = 0
    for rel in target_files:
        path = workspace_dir / rel
        if not path.exists() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if used + len(text) > max_chars:
            text = text[: max(0, max_chars - used)]
        loaded[rel] = text
        used += len(text)
    return loaded


def _build_user_prompt(
    fix_unit: FixUnit,
    file_contexts: dict[str, str],
    feedback: str | None,
    memory_block: str = "",
) -> str:
    finding_lines: list[str] = []
    for f in fix_unit.findings:
        loc = f"{f.location.file_path}:{f.location.start_line}" if f.location else (f.manifest_path or "unknown")
        cwe = f" ({', '.join(f.cwe_ids)})" if f.cwe_ids else ""
        finding_lines.append(
            f"- [{f.severity.value.upper()}] {f.rule_id or f.cve_id or f.title}{cwe} at {loc}\n"
            f"  Description: {f.description[:500]}"
        )
        if f.location and f.location.dataflow_steps:
            steps = " -> ".join(f.location.dataflow_steps[:6])
            finding_lines.append(f"  Dataflow: {steps}")

    files_block = "\n\n".join(
        f"=== FILE: {path} ===\n{content}" for path, content in file_contexts.items()
    )

    prompt = (
        f"Fix Unit: {fix_unit.id} ({fix_unit.domain.value})\n"
        f"Summary: {fix_unit.summary}\n\n"
        f"Findings:\n" + "\n".join(finding_lines) + "\n"
        f"{memory_block}\n"
        f"Current File Contents:\n{files_block}\n"
    )
    if feedback:
        prompt += (
            "\nPREVIOUS ATTEMPT FAILED VERIFICATION. Fix the errors below without violating policy rules:\n"
            f"{feedback}\n"
        )
    return prompt


def _extract_json_payload(text: str) -> dict | None:
    # Strip <think>...</think> reasoning blocks emitted by local reasoning models
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE).strip()
    if not cleaned:
        return None

    # 1. Try optional markdown code fence
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.DOTALL)
    candidate = fence_match.group(1) if fence_match else cleaned
    try:
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 2. Fallback: extract first valid JSON object from surrounding prose
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(cleaned):
        if ch == "{":
            try:
                obj, _ = decoder.raw_decode(cleaned[idx:])
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    return None
