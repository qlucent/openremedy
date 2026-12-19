#!/usr/bin/env bash
set -euo pipefail

python -m pip install --upgrade pip
python -m pip install -e ".[dev,server]"

echo "OpenRemedy Codespaces sandbox installed."
echo "Run the Control Plane UI + embedded worker:"
echo "  openremedy serve --host 0.0.0.0 --port 8080 --with-worker"
echo "Or scan any repository in zero-PR Shadow Mode:"
echo "  openremedy remediate --repo . --reports-dir ./openremedy-reports --shadow-mode"
