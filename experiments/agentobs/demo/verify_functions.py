"""Outcome check for the Ollama demo: the model's JSON must name every top-level def/class."""
import json, re, sys
from pathlib import Path

here = Path(__file__).resolve().parent
src = (here.parent / "agentobs.py").read_text(encoding="utf-8")
want = set(re.findall(r"^(?:def|class) (\w+)", src, re.M))
raw = json.loads((here / "results" / "agentobs-functions.json").read_text(encoding="utf-8"))["response"]
raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip())
try:
    got = {d["name"] for d in json.loads(raw)}
except Exception as e:
    sys.exit(f"FAIL: response is not the requested JSON ({e})")
missing, extra = want - got, got - want
print(f"expected {len(want)}, got {len(got)}; missing {sorted(missing)}; invented {sorted(extra)}")
sys.exit(1 if missing or extra else 0)
