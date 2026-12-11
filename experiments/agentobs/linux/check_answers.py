"""Outcome check for agent_demo (runs on the Linux host): both model answers exist and are correct."""
import json, re, sys
from pathlib import Path
f = Path.home() / "trinetra-obi-exp/out/answers.json"
if not f.exists():
    sys.exit("no answers")
a = json.loads(f.read_text())
nums = lambda s: [int(x) for x in re.findall(r"\d+", s)]
prime = any(n > 1 and all(n % d for d in range(2, int(n ** .5) + 1)) for n in nums(a.get("prime", "")))
even = any(n % 2 == 0 for n in nums(a.get("even", "")))
print({"prime_ok": prime, "even_ok": even}); sys.exit(0 if prime and even else 1)
