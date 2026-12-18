"""Deterministic IaC security hardening fixer for Terraform (.tf) and Kubernetes (.yaml/.yml)."""

from __future__ import annotations

import copy
import io
import json
import re
from pathlib import Path
from typing import Any

import yaml

from openremedy.core.models import Domain, FileEdit, FixUnit, PatchProposal
from openremedy.plugins.fixers.deterministic import make_unified_diff

try:
    from ruamel.yaml import YAML as _RuamelYAML
except ImportError:  # pragma: no cover - optional fallback when ruamel.yaml is not installed
    _RuamelYAML = None


class _NoAliasSafeDumper(yaml.SafeDumper):
    """YAML SafeDumper that never emits &id001 / *id001 anchors."""

    def ignore_aliases(self, data: Any) -> bool:
        return True

# Regex fallback rules for in-place Terraform attribute fixes
_TF_INPLACE_RULES: tuple[tuple[set[str], str, str, str], ...] = (
    (
        {"CKV_AWS_20", "AVD-AWS-0086", "AWS-0086"},
        r'(?m)^(\s*acl\s*=\s*)"public-read(?:-write)?"',
        r'\g<1>"private"',
        'Restricted S3 bucket ACL to "private"',
    ),
    (
        {"CKV_AWS_3", "CKV_AWS_16", "CKV_AWS_19", "CKV_AWS_96", "AVD-AWS-0026", "AVD-AWS-0088"},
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
    (
        {"CKV_AWS_17", "AVD-AWS-0080"},
        r"(?m)^(\s*publicly_accessible\s*=\s*)true\b",
        r"\g<1>false",
        "Disabled public accessibility on RDS instance",
    ),
    (
        {"CKV_AWS_157"},
        r"(?m)^(\s*multi_az\s*=\s*)false\b",
        r"\g<1>true",
        "Enabled Multi-AZ on RDS instance",
    ),
    (
        {"CKV_AWS_118"},
        r"(?m)^(\s*monitoring_interval\s*=\s*)0\b",
        r"\g<1>60",
        "Enabled enhanced monitoring on RDS instance",
    ),
    (
        {"CKV_AWS_133", "CKV_AWS_353"},
        r"(?m)^(\s*backup_retention_period\s*=\s*)[01]\b",
        r"\g<1>7",
        "Increased RDS backup retention period to 7 days",
    ),
    (
        {"CKV_AWS_51"},
        r'(?m)^(\s*image_tag_mutability\s*=\s*)"MUTABLE"',
        r'\g<1>"IMMUTABLE"',
        "Enforced immutable ECR image tags",
    ),
    (
        {"CKV_AWS_130"},
        r"(?m)^(\s*map_public_ip_on_launch\s*=\s*)true\b",
        r"\g<1>false",
        "Disabled auto-assigned public IPs on subnet",
    ),
)

# Structural missing-attribute / missing-block injections per Terraform resource type:
# resource_type -> list of (rule_ids, presence_regex, hcl_snippet, rationale)
_TF_RESOURCE_INJECTIONS: dict[str, list[tuple[set[str], str, str, str]]] = {
    "aws_s3_bucket": [
        (
            {"CKV_AWS_19", "CKV_AWS_145", "AVD-AWS-0088"},
            r"\bserver_side_encryption_configuration\b",
            (
                "  server_side_encryption_configuration {\n"
                "    rule {\n"
                "      apply_server_side_encryption_by_default {\n"
                '        sse_algorithm = "AES256"\n'
                "      }\n"
                "    }\n"
                "  }"
            ),
            "Added S3 server-side encryption configuration",
        ),
        (
            {"CKV_AWS_21", "AVD-AWS-0090"},
            r"\bversioning\b",
            "  versioning {\n    enabled = true\n  }",
            "Enabled S3 bucket versioning",
        ),
    ],
    "aws_ebs_volume": [
        (
            {"CKV_AWS_3", "AVD-AWS-0026"},
            r"(?m)^\s*encrypted\s*=",
            "  encrypted = true",
            "Enabled EBS volume encryption",
        ),
    ],
    "aws_instance": [
        (
            {"CKV_AWS_79", "AVD-AWS-0028"},
            r"\bmetadata_options\b",
            '  metadata_options {\n    http_tokens = "required"\n  }',
            "Enforced EC2 IMDSv2 (http_tokens = required)",
        ),
        (
            {"CKV_AWS_135"},
            r"(?m)^\s*ebs_optimized\s*=",
            "  ebs_optimized = true",
            "Enabled EC2 EBS optimization",
        ),
        (
            {"CKV_AWS_126"},
            r"(?m)^\s*monitoring\s*=",
            "  monitoring = true",
            "Enabled EC2 detailed monitoring",
        ),
        (
            {"CKV_AWS_8"},
            r"\broot_block_device\b",
            "  root_block_device {\n    encrypted = true\n  }",
            "Encrypted EC2 root block device",
        ),
    ],
    "aws_db_instance": [
        (
            {"CKV_AWS_16"},
            r"(?m)^\s*storage_encrypted\s*=",
            "  storage_encrypted = true",
            "Enabled RDS storage encryption",
        ),
        (
            {"CKV_AWS_17"},
            r"(?m)^\s*publicly_accessible\s*=",
            "  publicly_accessible = false",
            "Disabled RDS public accessibility",
        ),
        (
            {"CKV_AWS_157"},
            r"(?m)^\s*multi_az\s*=",
            "  multi_az = true",
            "Enabled RDS Multi-AZ",
        ),
        (
            {"CKV_AWS_161"},
            r"(?m)^\s*iam_database_authentication_enabled\s*=",
            "  iam_database_authentication_enabled = true",
            "Enabled RDS IAM database authentication",
        ),
        (
            {"CKV_AWS_293"},
            r"(?m)^\s*deletion_protection\s*=",
            "  deletion_protection = true",
            "Enabled RDS deletion protection",
        ),
        (
            {"CKV_AWS_226"},
            r"(?m)^\s*auto_minor_version_upgrade\s*=",
            "  auto_minor_version_upgrade = true",
            "Enabled RDS auto minor version upgrades",
        ),
        (
            {"CKV_AWS_354"},
            r"(?m)^\s*copy_tags_to_snapshot\s*=",
            "  copy_tags_to_snapshot = true",
            "Enabled RDS copy_tags_to_snapshot",
        ),
        (
            {"CKV_AWS_129"},
            r"(?m)^\s*enabled_cloudwatch_logs_exports\s*=",
            '  enabled_cloudwatch_logs_exports = ["audit", "error", "general", "slowquery"]',
            "Enabled RDS CloudWatch log exports",
        ),
    ],
    "aws_rds_cluster": [
        (
            {"CKV_AWS_96", "CKV_AWS_16"},
            r"(?m)^\s*storage_encrypted\s*=",
            "  storage_encrypted = true",
            "Enabled RDS cluster storage encryption",
        ),
        (
            {"CKV_AWS_139"},
            r"(?m)^\s*deletion_protection\s*=",
            "  deletion_protection = true",
            "Enabled RDS cluster deletion protection",
        ),
        (
            {"CKV_AWS_162"},
            r"(?m)^\s*iam_database_authentication_enabled\s*=",
            "  iam_database_authentication_enabled = true",
            "Enabled RDS cluster IAM authentication",
        ),
        (
            {"CKV_AWS_313"},
            r"(?m)^\s*copy_tags_to_snapshot\s*=",
            "  copy_tags_to_snapshot = true",
            "Enabled RDS cluster copy_tags_to_snapshot",
        ),
        (
            {"CKV_AWS_128", "CKV_AWS_324"},
            r"(?m)^\s*enabled_cloudwatch_logs_exports\s*=",
            '  enabled_cloudwatch_logs_exports = ["audit", "error", "general", "slowquery"]',
            "Enabled RDS cluster CloudWatch log exports",
        ),
    ],
    "aws_kms_key": [
        (
            {"CKV_AWS_7", "AVD-AWS-0065"},
            r"(?m)^\s*enable_key_rotation\s*=",
            "  enable_key_rotation = true",
            "Enabled KMS key rotation",
        ),
    ],
    "aws_ecr_repository": [
        (
            {"CKV_AWS_163"},
            r"\bimage_scanning_configuration\b",
            "  image_scanning_configuration {\n    scan_on_push = true\n  }",
            "Enabled ECR image scan on push",
        ),
        (
            {"CKV_AWS_136"},
            r"\bencryption_configuration\b",
            '  encryption_configuration {\n    encryption_type = "KMS"\n  }',
            "Enabled ECR KMS encryption",
        ),
    ],
    "aws_elb": [
        (
            {"CKV_AWS_92", "CKV_AWS_127"},
            r"(?m)^\s*desync_mitigation_mode\s*=",
            '  desync_mitigation_mode = "strictest"',
            "Set ELB desync mitigation mode to strictest",
        ),
    ],
    "aws_security_group": [
        (
            {"CKV_AWS_23"},
            r"(?m)^\s*description\s*=",
            '  description = "Managed security group"',
            "Added security group description",
        ),
    ],
    "aws_eks_cluster": [
        (
            {"CKV_AWS_37"},
            r"(?m)^\s*enabled_cluster_log_types\s*=",
            '  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]',
            "Enabled EKS control plane audit logging",
        ),
    ],
    "aws_elasticsearch_domain": [
        (
            {"CKV_AWS_5"},
            r"\bencrypt_at_rest\b",
            "  encrypt_at_rest {\n    enabled = true\n  }",
            "Enabled Elasticsearch encryption at rest",
        ),
        (
            {"CKV_AWS_6"},
            r"\bnode_to_node_encryption\b",
            "  node_to_node_encryption {\n    enabled = true\n  }",
            "Enabled Elasticsearch node-to-node encryption",
        ),
        (
            {"CKV_AWS_83", "CKV_AWS_84"},
            r"\bdomain_endpoint_options\b",
            (
                "  domain_endpoint_options {\n"
                "    enforce_https       = true\n"
                '    tls_security_policy = "Policy-Min-TLS-1-2-2019-07"\n'
                "  }"
            ),
            "Enforced HTTPS & TLS 1.2 on Elasticsearch domain",
        ),
    ],
}

_K8S_WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "DaemonSet",
    "StatefulSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}

_RESOURCE_HEADER_RE = re.compile(r'(?m)^resource\s+"?([a-zA-Z0-9_]+)"?\s+"?([a-zA-Z0-9_-]+)"?\s*\{')


class IaCHardeningFixer:
    """Applies deterministic structural Terraform and Kubernetes security fixes with zero LLM calls."""

    name = "iac_fix"

    def can_handle(self, fix_unit: FixUnit) -> bool:
        return fix_unit.domain in {Domain.IAC, Domain.CLOUD, Domain.API, Domain.CICD} and bool(fix_unit.target_files)

    def propose_fix(
        self,
        fix_unit: FixUnit,
        workspace_dir: Path,
        feedback: str | None = None,
    ) -> PatchProposal | None:
        rule_ids = _expand_rule_aliases({(f.rule_id or "").upper() for f in fix_unit.findings})
        edits: list[FileEdit] = []
        diffs: list[str] = []
        applied: list[str] = []

        for rel_path in fix_unit.target_files:
            full_path = workspace_dir / rel_path
            if not full_path.exists() or not full_path.is_file():
                continue

            original = full_path.read_text(encoding="utf-8", errors="ignore")
            suffix = full_path.suffix.lower()
            norm_rel = Path(rel_path).as_posix().lower()
            fname = full_path.name.lower()

            if ".github/workflows/" in norm_rel and suffix in {".yaml", ".yml"}:
                updated, reasons = _harden_github_actions_workflow(original, rule_ids)
            elif fname.startswith(("openapi", "swagger")) and suffix in {".yaml", ".yml", ".json"}:
                updated, reasons = _harden_openapi_spec(original, rule_ids, is_json=(suffix == ".json"))
            elif fname.startswith("values") and suffix in {".yaml", ".yml"}:
                updated, reasons = _harden_helm_values(original, rule_ids)
            elif suffix in {".yaml", ".yml"}:
                updated, reasons = _harden_kubernetes_yaml(original, rule_ids)
            elif suffix == ".tf":
                updated, reasons = _harden_terraform_hcl(original, rule_ids)
            else:
                updated, reasons = original, []

            for r in reasons:
                if r not in applied:
                    applied.append(r)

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

        summary_reasons = "; ".join(applied[:4])
        if len(applied) > 4:
            summary_reasons += f" (+{len(applied) - 4} more)"

        return PatchProposal(
            fix_unit_id=fix_unit.id,
            fixer_name=self.name,
            summary=f"Harden IaC: {summary_reasons}",
            diff="\n".join(diffs),
            edits=edits,
            rationale="; ".join(applied) + ".",
            confidence=0.94,
        )


def _expand_rule_aliases(rule_ids: set[str]) -> set[str]:
    """Normalize Trivy v0.70+ hyphenated AVD/KSV IDs (e.g. KSV-0001 / AVD-KSV-0001 -> KSV001)."""
    expanded = set(rule_ids)
    for rid in rule_ids:
        m = re.match(r"^(?:AVD-)?KSV-0*(\d+)$", rid)
        if m:
            expanded.add(f"KSV{int(m.group(1)):03d}")
    return expanded


def _harden_terraform_hcl(content: str, rule_ids: set[str]) -> tuple[str, list[str]]:
    updated = content
    applied: list[str] = []

    # 1. In-place attribute toggles
    for supported_rules, pattern, replacement, rationale in _TF_INPLACE_RULES:
        if rule_ids & supported_rules:
            candidate = re.sub(pattern, replacement, updated)
            if candidate != updated:
                updated = candidate
                if rationale not in applied:
                    applied.append(rationale)

    # 2. Structural missing attribute/block injection into matching resource blocks
    matches = list(_RESOURCE_HEADER_RE.finditer(updated))
    if not matches:
        return updated, applied

    # Process from bottom to top so character offsets remain valid
    for match in reversed(matches):
        res_type = match.group(1)
        rules = _TF_RESOURCE_INJECTIONS.get(res_type)
        if not rules:
            continue

        open_brace = match.end() - 1
        close_brace = _find_matching_brace(updated, open_brace)
        if close_brace is None:
            continue

        block_body = updated[open_brace + 1 : close_brace]
        injections: list[str] = []
        for supported_rules, presence_re, snippet, rationale in rules:
            if not (rule_ids & supported_rules):
                continue
            if re.search(presence_re, block_body):
                continue
            injections.append(snippet)
            if rationale not in applied:
                applied.append(rationale)

        if injections:
            prefix = "\n" if not updated[open_brace + 1 : close_brace].endswith("\n") else ""
            injected_text = prefix + "\n".join(injections) + "\n"
            updated = updated[:close_brace] + injected_text + updated[close_brace:]

    return updated, applied


def _find_matching_brace(text: str, open_idx: int) -> int | None:
    """Find matching '}' for a Terraform resource block, respecting quotes and heredocs."""
    depth = 0
    in_str = False
    escape = False
    i = open_idx
    n = len(text)

    while i < n:
        ch = text[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        # Skip line comments (# or //)
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue

        # Skip heredoc bodies (<<EOF ... EOF or <<-EOF ... EOF)
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            heredoc_m = re.match(r"<<-?\s*([A-Za-z0-9_]+)\s*\r?\n", text[i:])
            if heredoc_m:
                marker = heredoc_m.group(1)
                end_m = re.search(rf"(?m)^\s*{re.escape(marker)}\s*$", text[i + heredoc_m.end() :])
                if end_m:
                    i = i + heredoc_m.end() + end_m.end()
                    continue

        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1

    return None


def _normalize_semgrep_k8s_rules(rule_ids: set[str]) -> set[str]:
    expanded = set(rule_ids)
    joined = " ".join(r.lower() for r in rule_ids)
    if "allow-privilege-escalation" in joined:
        expanded.add("CKV_K8S_20")
    if "run-as-non-root" in joined:
        expanded.add("CKV_K8S_23")
    if "read-only-root-filesystem" in joined:
        expanded.add("CKV_K8S_22")
    if "privileged" in joined:
        expanded.add("CKV_K8S_16")
    if "capabilities" in joined:
        expanded.add("CKV_K8S_25")
    return expanded


def _harden_kubernetes_yaml(content: str, rule_ids: set[str]) -> tuple[str, list[str]]:
    # Never mutate Helm templates containing Go template delimiters
    if "{{" in content and "}}" in content:
        return content, []

    rule_ids = _normalize_semgrep_k8s_rules(rule_ids)
    # Preserve leading comment/license header before the first '---' separator
    leading_prefix = ""
    yaml_body = content
    m_head = re.match(r"^((?:[ \t]*#[^\n]*\r?\n|[ \t]*\r?\n)+---\r?\n)", content)
    if m_head:
        leading_prefix = m_head.group(1)
        yaml_body = content[len(leading_prefix):]

    ryaml = None
    if _RuamelYAML is not None:
        try:
            ryaml = _RuamelYAML(typ="rt")
            ryaml.preserve_quotes = True
            ryaml.width = 4096
            docs = list(ryaml.load_all(yaml_body))
        except Exception:
            ryaml = None
            docs = []
    if ryaml is None:
        try:
            docs = list(yaml.safe_load_all(yaml_body))
        except yaml.YAMLError:
            return content, []

    changed = False
    applied: list[str] = []

    def _note(msg: str) -> None:
        nonlocal changed
        changed = True
        if msg not in applied:
            applied.append(msg)

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = str(doc.get("kind") or "")
        if kind not in _K8S_WORKLOAD_KINDS:
            continue

        pod_spec = _extract_pod_spec(doc, kind)
        if not isinstance(pod_spec, dict):
            continue

        # Pod-level hardening
        if rule_ids & {"CKV_K8S_17", "KSV010"} and pod_spec.get("hostPID") is True:
            pod_spec["hostPID"] = False
            _note("Disabled hostPID")

        if rule_ids & {"CKV_K8S_18", "KSV008"} and pod_spec.get("hostIPC") is True:
            pod_spec["hostIPC"] = False
            _note("Disabled hostIPC")

        if rule_ids & {"CKV_K8S_19", "KSV009"} and pod_spec.get("hostNetwork") is True:
            pod_spec["hostNetwork"] = False
            _note("Disabled hostNetwork")

        if rule_ids & {"CKV_K8S_38", "KSV036"} and pod_spec.get("automountServiceAccountToken") is not False:
            pod_spec["automountServiceAccountToken"] = False
            _note("Disabled automountServiceAccountToken")

        pod_sc = pod_spec.get("securityContext")
        if isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0 and (rule_ids & {"CKV_K8S_23", "CKV_K8S_40", "KSV012", "KSV020"}):
            pod_sc["runAsUser"] = 10001
            _note("Set pod runAsUser to non-root UID 10001")

        if rule_ids & {"CKV_K8S_31", "KSV030"}:
            pod_sc = pod_spec.setdefault("securityContext", {})
            if isinstance(pod_sc, dict) and "seccompProfile" not in pod_sc:
                pod_sc["seccompProfile"] = {"type": "RuntimeDefault"}
                _note("Enforced RuntimeDefault seccompProfile")

        # Container-level hardening across both containers and initContainers
        for list_key in ("containers", "initContainers"):
            containers = pod_spec.get(list_key)
            if not isinstance(containers, list):
                continue
            for container in containers:
                if not isinstance(container, dict):
                    continue
                _harden_k8s_container(
                    container,
                    rule_ids=rule_ids,
                    is_init=(list_key == "initContainers"),
                    note=_note,
                )

    if not changed:
        return content, []

    if ryaml is not None:
        buf = io.StringIO()
        ryaml.dump_all(docs, buf)
        return leading_prefix + buf.getvalue(), applied

    rendered = yaml.dump_all(docs, Dumper=_NoAliasSafeDumper, sort_keys=False)
    return leading_prefix + rendered, applied


def _extract_pod_spec(doc: dict[str, Any], kind: str) -> dict[str, Any] | None:
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_spec = spec.get("jobTemplate", {}).get("spec", {})
        if isinstance(job_spec, dict):
            return job_spec.get("template", {}).get("spec")
        return None
    tpl = spec.get("template")
    if isinstance(tpl, dict):
        return tpl.get("spec")
    return None


def _harden_k8s_container(
    container: dict[str, Any],
    *,
    rule_ids: set[str],
    is_init: bool,
    note: Any,
) -> None:
    need_sc = bool(
        rule_ids
        & {
            "CKV_K8S_16",
            "CKV_K8S_20",
            "CKV_K8S_22",
            "CKV_K8S_23",
            "CKV_K8S_25",
            "CKV_K8S_28",
            "CKV_K8S_29",
            "CKV_K8S_30",
            "CKV_K8S_31",
            "CKV_K8S_37",
            "CKV_K8S_40",
            "KSV001",
            "KSV003",
            "KSV012",
            "KSV014",
            "KSV017",
            "KSV020",
            "KSV022",
            "KSV030",
        }
    )

    if need_sc:
        sc = container.setdefault("securityContext", {})
        if isinstance(sc, dict):
            if rule_ids & {"CKV_K8S_16", "KSV017"} and sc.get("privileged") is True:
                sc["privileged"] = False
                note("Disabled privileged container execution")

            if rule_ids & {"CKV_K8S_20", "KSV001"} and sc.get("allowPrivilegeEscalation") is not False:
                sc["allowPrivilegeEscalation"] = False
                note("Disabled allowPrivilegeEscalation")

            if rule_ids & {"CKV_K8S_22", "KSV014"} and sc.get("readOnlyRootFilesystem") is not True:
                sc["readOnlyRootFilesystem"] = True
                note("Enforced readOnlyRootFilesystem: true")

            if rule_ids & {"CKV_K8S_23", "CKV_K8S_29", "CKV_K8S_30", "KSV012"} and sc.get("runAsNonRoot") is not True:
                sc["runAsNonRoot"] = True
                note("Enforced runAsNonRoot: true")

            if rule_ids & {"CKV_K8S_40", "KSV020"}:
                uid = sc.get("runAsUser")
                if not isinstance(uid, int) or uid < 10000:
                    sc["runAsUser"] = 10001
                    note("Set container runAsUser >= 10000")

            if rule_ids & {"CKV_K8S_25", "CKV_K8S_28", "CKV_K8S_37", "KSV003", "KSV022"}:
                caps = sc.setdefault("capabilities", {})
                if isinstance(caps, dict):
                    drops = caps.get("drop")
                    if not isinstance(drops, list) or "ALL" not in [str(d).upper() for d in drops]:
                        caps["drop"] = ["ALL"]
                        note("Dropped ALL Linux capabilities")
                    if "add" in caps:
                        caps.pop("add", None)
                        note("Removed added Linux capabilities")

            if rule_ids & {"CKV_K8S_31", "KSV030"} and "seccompProfile" not in sc:
                sc["seccompProfile"] = {"type": "RuntimeDefault"}
                note("Enforced RuntimeDefault seccompProfile")

    # Resource requests & limits (CKV_K8S_10..13)
    if rule_ids & {"CKV_K8S_10", "CKV_K8S_11", "CKV_K8S_12", "CKV_K8S_13"}:
        res = container.setdefault("resources", {})
        if isinstance(res, dict):
            if rule_ids & {"CKV_K8S_10", "CKV_K8S_12"}:
                reqs = res.setdefault("requests", {})
                if isinstance(reqs, dict):
                    if "cpu" not in reqs:
                        reqs["cpu"] = "100m"
                        note("Added CPU resource request")
                    if "memory" not in reqs:
                        reqs["memory"] = "128Mi"
                        note("Added memory resource request")
            if rule_ids & {"CKV_K8S_11", "CKV_K8S_13"}:
                lims = res.setdefault("limits", {})
                if isinstance(lims, dict):
                    if "cpu" not in lims:
                        lims["cpu"] = "250m"
                        note("Added CPU resource limit")
                    if "memory" not in lims:
                        lims["memory"] = "256Mi"
                        note("Added memory resource limit")

    # Image pull policy (CKV_K8S_15)
    if rule_ids & {"CKV_K8S_15"} and container.get("imagePullPolicy") != "Always":
        container["imagePullPolicy"] = "Always"
        note("Enforced imagePullPolicy: Always")

    # Liveness / readiness probes on main containers (CKV_K8S_8, CKV_K8S_9)
    if not is_init:
        ports = container.get("ports")
        first_port = None
        if isinstance(ports, list) and ports and isinstance(ports[0], dict):
            first_port = ports[0].get("containerPort")

        probe = (
            {"tcpSocket": {"port": first_port}, "initialDelaySeconds": 10, "periodSeconds": 15}
            if isinstance(first_port, int)
            else {"exec": {"command": ["true"]}, "initialDelaySeconds": 10, "periodSeconds": 15}
        )
        if rule_ids & {"CKV_K8S_8"} and "livenessProbe" not in container:
            container["livenessProbe"] = copy.deepcopy(probe)
            note("Added container livenessProbe")
        if rule_ids & {"CKV_K8S_9"} and "readinessProbe" not in container:
            container["readinessProbe"] = copy.deepcopy(probe)
            note("Added container readinessProbe")


def _load_single_yaml_doc(content: str) -> tuple[Any, Any, str]:
    """Load single YAML document using ruamel.yaml (comment-preserving) or PyYAML fallback."""
    leading_comments = ""
    m_head = re.match(r"^((?:[ \t]*#[^\n]*\r?\n|[ \t]*\r?\n)+)", content)
    if m_head:
        leading_comments = m_head.group(1)

    if _RuamelYAML is not None:
        try:
            ryaml = _RuamelYAML(typ="rt")
            ryaml.preserve_quotes = True
            ryaml.width = 4096
            return ryaml, ryaml.load(content), ""
        except Exception:
            pass
    try:
        return None, yaml.safe_load(content), leading_comments
    except yaml.YAMLError:
        return None, None, ""


def _dump_single_yaml_doc(ryaml: Any, doc: Any, leading_comments: str = "") -> str:
    if ryaml is not None:
        buf = io.StringIO()
        ryaml.dump(doc, buf)
        return buf.getvalue()
    dumped = yaml.dump(doc, Dumper=_NoAliasSafeDumper, sort_keys=False)
    # Restore GitHub Actions `on:` key if PyYAML YAML 1.1 loader parsed it as boolean `True`
    dumped = re.sub(r"(?m)^true:", "on:", dumped)
    return leading_comments + dumped


def _harden_github_actions_workflow(content: str, rule_ids: set[str]) -> tuple[str, list[str]]:
    """Harden GitHub Actions workflows: least-privilege permissions, checkout persist-credentials, safe triggers."""
    ryaml, doc, leading = _load_single_yaml_doc(content)
    if not isinstance(doc, dict):
        return content, []

    changed = False
    applied: list[str] = []
    joined_rules = " ".join(rule_ids)

    def _note(msg: str) -> None:
        nonlocal changed
        changed = True
        if msg not in applied:
            applied.append(msg)

    # 1. Enforce least-privilege top-level `permissions: {contents: read}`
    wants_perms = (
        not rule_ids
        or "CKV2_GHA_1" in rule_ids
        or "PERMISSION" in joined_rules
        or "WRITE-ALL" in joined_rules
        or "WRITE_ALL" in joined_rules
    )
    if wants_perms and (doc.get("permissions") == "write-all" or "permissions" not in doc):
        doc["permissions"] = {"contents": "read"}
        _note("Enforced least-privilege GitHub Actions `permissions: {contents: read}`")

    # 2. Replace unsafe `pull_request_target` trigger with `pull_request` when flagged
    on_key = "on" if "on" in doc else (True if True in doc else None)
    if on_key is not None and ("PULL-REQUEST-TARGET" in joined_rules or "PULL_REQUEST_TARGET" in joined_rules):
        on_val = doc[on_key]
        if isinstance(on_val, dict) and "pull_request_target" in on_val:
            prt_cfg = on_val.pop("pull_request_target")
            if "pull_request" not in on_val:
                on_val["pull_request"] = prt_cfg
            _note("Replaced unsafe `pull_request_target` trigger with `pull_request`")
        elif isinstance(on_val, list) and "pull_request_target" in on_val:
            doc[on_key] = ["pull_request" if x == "pull_request_target" else x for x in on_val]
            _note("Replaced unsafe `pull_request_target` trigger with `pull_request`")

    # 3. Disable `persist-credentials` on `actions/checkout` steps when flagged
    wants_checkout = "CKV_GHA_7" in rule_ids or "PERSIST" in joined_rules or "CHECKOUT" in joined_rules
    jobs = doc.get("jobs")
    if wants_checkout and isinstance(jobs, dict):
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses") or "")
                if uses.startswith("actions/checkout@"):
                    step_with = step.setdefault("with", {})
                    if isinstance(step_with, dict) and step_with.get("persist-credentials") is not False:
                        step_with["persist-credentials"] = False
                        _note("Set `persist-credentials: false` on `actions/checkout`")

    if not changed:
        return content, []
    return _dump_single_yaml_doc(ryaml, doc, leading), applied


def _harden_helm_values(content: str, rule_ids: set[str]) -> tuple[str, list[str]]:
    """Harden Helm chart `values.yaml` podSecurityContext & securityContext defaults."""
    ryaml, doc, leading = _load_single_yaml_doc(content)
    if not isinstance(doc, dict):
        return content, []

    changed = False
    applied: list[str] = []

    def _note(msg: str) -> None:
        nonlocal changed
        changed = True
        if msg not in applied:
            applied.append(msg)

    pod_sc = doc.get("podSecurityContext")
    if isinstance(pod_sc, dict):
        if pod_sc.get("runAsNonRoot") is not True and (
            not rule_ids or rule_ids & {"CKV_K8S_23", "KSV012", "KSV020"}
        ):
            pod_sc["runAsNonRoot"] = True
            _note("Enabled `podSecurityContext.runAsNonRoot: true` in Helm values")
        if "seccompProfile" not in pod_sc and (not rule_ids or rule_ids & {"CKV_K8S_31", "KSV030"}):
            pod_sc["seccompProfile"] = {"type": "RuntimeDefault"}
            _note("Set `podSecurityContext.seccompProfile.type: RuntimeDefault` in Helm values")

    sc = doc.get("securityContext")
    if isinstance(sc, dict):
        if sc.get("privileged") is True:
            sc["privileged"] = False
            _note("Disabled `securityContext.privileged` in Helm values")
        if sc.get("allowPrivilegeEscalation") is not False:
            sc["allowPrivilegeEscalation"] = False
            _note("Disabled `securityContext.allowPrivilegeEscalation` in Helm values")
        if sc.get("readOnlyRootFilesystem") is not True and (
            not rule_ids or rule_ids & {"CKV_K8S_22", "KSV014"}
        ):
            sc["readOnlyRootFilesystem"] = True
            _note("Enabled `securityContext.readOnlyRootFilesystem: true` in Helm values")
        caps = sc.get("capabilities")
        if not isinstance(caps, dict) or "ALL" not in [str(c).upper() for c in (caps.get("drop") or [])]:
            sc["capabilities"] = {"drop": ["ALL"]}
            _note("Dropped ALL Linux capabilities in Helm values")

    if not changed:
        return content, []
    return _dump_single_yaml_doc(ryaml, doc, leading), applied


def _harden_openapi_spec(content: str, rule_ids: set[str], *, is_json: bool = False) -> tuple[str, list[str]]:
    """Harden OpenAPI 3.x / Swagger specs: enforce HTTPS server URLs and default global Bearer auth."""
    ryaml = None
    leading = ""
    if is_json:
        try:
            doc = json.loads(content)
        except json.JSONDecodeError:
            return content, []
    else:
        ryaml, doc, leading = _load_single_yaml_doc(content)

    if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
        return content, []

    changed = False
    applied: list[str] = []

    def _note(msg: str) -> None:
        nonlocal changed
        changed = True
        if msg not in applied:
            applied.append(msg)

    # 1. Upgrade non-localhost http:// server URLs to https://
    servers = doc.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            url = str(srv.get("url") or "")
            if url.lower().startswith("http://") and not re.match(
                r"^http://(localhost|127\.0\.0\.1|0\.0\.0\.0)(:|/|$)", url, re.IGNORECASE
            ):
                srv["url"] = "https://" + url[7:]
                _note("Upgraded OpenAPI server URL from HTTP to HTTPS")

    # 2. Add global security requirement + Bearer JWT securityScheme when missing
    if not doc.get("security"):
        components = doc.setdefault("components", {})
        if isinstance(components, dict):
            schemes = components.setdefault("securitySchemes", {})
            if isinstance(schemes, dict) and not schemes:
                schemes["bearerAuth"] = {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            if isinstance(schemes, dict) and schemes:
                first_scheme = next(iter(schemes))
                doc["security"] = [{first_scheme: []}]
                _note(f"Added global OpenAPI security requirement (`{first_scheme}`)")

    if not changed:
        return content, []
    if is_json:
        return json.dumps(doc, indent=2) + "\n", applied
    return _dump_single_yaml_doc(ryaml, doc, leading), applied
