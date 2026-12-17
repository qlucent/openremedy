"""Deterministic IaC security hardening fixer for Terraform (.tf) and Kubernetes (.yaml/.yml)."""

from __future__ import annotations

import re
from pathlib import Path

from openremedy.core.models import Domain, FileEdit, FixUnit, PatchProposal
from openremedy.plugins.fixers.deterministic import make_unified_diff

# Rule sets -> (regex pattern, replacement, human rationale)
_IAC_RULES: tuple[tuple[set[str], str, str, str], ...] = (
    # Kubernetes securityContext hardening
    (
        {"CKV_K8S_16", "KSV017", "AVD-KSV-0017"},
        r"(?m)^(\s*privileged:\s*)true\b",
        r"\g<1>false",
        "Disabled privileged container execution",
    ),
    (
        {"CKV_K8S_20", "KSV001", "AVD-KSV-0001"},
        r"(?m)^(\s*allowPrivilegeEscalation:\s*)true\b",
        r"\g<1>false",
        "Disabled allowPrivilegeEscalation",
    ),
    (
        {"CKV_K8S_23", "KSV012", "AVD-KSV-0012"},
        r"(?m)^(\s*runAsNonRoot:\s*)false\b",
        r"\g<1>true",
        "Enforced runAsNonRoot: true",
    ),
    (
        {"CKV_K8S_22", "KSV014", "AVD-KSV-0014"},
        r"(?m)^(\s*readOnlyRootFilesystem:\s*)false\b",
        r"\g<1>true",
        "Enforced readOnlyRootFilesystem: true",
    ),
    # Terraform AWS / Cloud security hardening
    (
        {"CKV_AWS_20", "AVD-AWS-0086", "AWS-0086"},
        r'(?m)^(\s*acl\s*=\s*)"public-read(?:-write)?"',
        r'\g<1>"private"',
        'Restricted S3 bucket ACL to "private"',
    ),
    (
        {"CKV_AWS_3", "CKV_AWS_16", "CKV_AWS_19", "AVD-AWS-0026", "AVD-AWS-0088"},
        r"(?m)^(\s*(?:storage_)?encrypted\s*=\s*)false\b",
        r"\g<1>true",
        "Enabled encryption at rest",
    ),
    (
        {"CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56", "AVD-AWS-0087"},
        r"(?m)^(\s*(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*)false\b",
        r"\g<1>true",
        "Enabled S3 public access block flags",
    ),
)


class IaCHardeningFixer:
    """Applies deterministic Terraform and Kubernetes security fixes with zero LLM calls."""

    name = "iac_fix"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return fix_unit.domain == Domain.IAC and bool(fix_unit.target_files)

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        rule_ids = {(f.rule_id or "").upper() for f in fix_unit.findings}
        edits: list[FileEdit] = []
        diffs: list[str] = []
        applied: list[str] = []

        for rel_path in fix_unit.target_files:
            full_path = workspace_dir / rel_path
            if not full_path.exists() or not full_path.is_file():
                continue

            original = full_path.read_text(encoding="utf-8")
            updated = original

            for supported_rules, pattern, replacement, rationale in _IAC_RULES:
                if rule_ids & supported_rules:
                    candidate = re.sub(pattern, replacement, updated)
                    if candidate != updated:
                        updated = candidate
                        if rationale not in applied:
                            applied.append(rationale)

            if updated != original:
                rel_posix = Path(rel_path).as_posix()
                edits.append(
                    FileEdit(
                        file_path=rel_posix,
                        original_content=original,
                        new_content=updated,
                    )
                )
                diffs.append(make_unified_diff(rel_posix, original, updated))

        if not edits:
            return None

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=f"Harden IaC: {'; '.join(applied)}",
            diff="\n".join(diffs),
            edits=edits,
            rationale="; ".join(applied) + ".",
            confidence=0.94,
        )
