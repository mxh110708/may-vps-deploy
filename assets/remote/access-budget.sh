#!/usr/bin/env bash
set -euo pipefail
umask 077
python3 -I - <<'PY'
import os
import base64
import json

source = os.environ["VPS_BUDGET_PROGRAM"]
scope = {"__name__": "budget"}
exec(compile(source, "access-budget.py", "exec"), scope)
result = scope["run"](json.loads(os.environ["VPS_PARAM_BUDGET"]), source)
print("VPSMANAGER_BUDGET_RESULT_B64=" + base64.b64encode(json.dumps(result).encode()).decode())
print("VPSMANAGER_BUDGET_OK")
PY
