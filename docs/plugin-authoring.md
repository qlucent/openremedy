# Authoring OpenRemedy Plugins

OpenRemedy discovers third-party and internal plugins dynamically via standard Python entry points declared in `pyproject.toml`.

## Plugin Entry-Point Groups

| Group | Protocol (`openremedy.plugins.base`) | Purpose |
| :--- | :--- | :--- |
| `openremedy.scanners` | `ScannerPlugin` | Ingest custom scanner JSON/SARIF into canonical `Finding`s |
| `openremedy.fixers` | `FixerPlugin` | Generate deterministic or agentic `PatchProposal`s |
| `openremedy.sandboxes` | `SandboxPlugin` | Verify patches in custom build/test/rescan environments |
| `openremedy.scm` | `SCMPlugin` | Open PRs/MRs and fetch human review feedback |

## Example: Custom Scanner Plugin

```python
from pathlib import Path
from openremedy.core.models import Domain, Finding, Severity

class CustomScanner:
    name = "custom_scanner"

    def ingest(self, source: Path, repo_url: str = "") -> list[Finding]:
        return [
            Finding(
                scanner=self.name,
                domain=Domain.PACKAGE,
                severity=Severity.HIGH,
                cve_id="CVE-2026-0001",
                package_name="example-pkg",
                installed_version="1.0.0",
                fixed_version="1.0.1",
                title="Example CVE",
                repo_url=repo_url,
            )
        ]
```

Register in your plugin package's `pyproject.toml`:

```toml
[project.entry-points."openremedy.scanners"]
custom_scanner = "my_plugin.scanner:CustomScanner"
```

## Adding a New Language Ecosystem Profile

Drop a YAML file in `src/openremedy/ecosystems/profiles/<language>.yaml` (or add `.remediate.yaml` to any repository):

```yaml
name: rust
detectors:
  - file: Cargo.toml
    tool: cargo
    image: rust:1.82-slim
    lockfile_sync_cmd: "cargo update"
    build_cmd: "cargo check"
    test_cmd: "cargo test"
rescan_commands:
  package: "trivy fs --format json --scanners vuln --exit-code 1 ."
```
