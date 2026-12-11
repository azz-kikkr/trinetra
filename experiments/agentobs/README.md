# Agent observability (experimental, not part of the shipped app)

A stdlib-only proof of concept. It records what Claude Code, Codex and local Ollama do during a
task: model calls, tool calls and failures, token counts and cost, and verified outcome. It relates
those to the agent's processes, CPU, memory and network connections, and to what Trinetra itself
captured. Windows only for now (process sampling uses `winproc.py`).

```sh
# Claude Code (uses its built-in OpenTelemetry export; --claude-auth login ignores ANTHROPIC_API_KEY)
python agentobs.py run --task "fix bug" --cwd REPO --verify "python -m unittest -q" --claude-auth login -- claude -p "..." --model haiku
# Codex (OTel exporter set with -c overrides; your config.toml is not changed)
python agentobs.py run --task "fix bug" --cwd REPO --verify "python -m unittest -q" -- codex exec --sandbox workspace-write "..."
# Ollama (calls go through a local proxy that emits OpenTelemetry GenAI spans)
python agentobs.py run --task "..." --ollama-proxy --verify "..." -- python worker.py task.json
python agentobs.py report [TASK_ID]          # re-render; Trinetra cells appear once their 5-minute period closes
python agentobs.py accept TASK_ID yes|no     # record your own acceptance
# Claude Code on a local model (Ollama's Anthropic-compatible API); subagents and MCP tools are traced the same way
python agentobs.py run --task "..." --claude-auth ollama[:MODEL] [--ollama-proxy --inject-errors 2] -- claude -p "..." --mcp-config demo/mcp.json
python privacy_test.py        # canary test of the redaction rules (JSON + protobuf); exit 1 on any leak
python bench_overhead.py      # receiver and sampler overhead on synthetic load
```

- **Protocols reused:** OTLP/HTTP in (JSON or protobuf, decoded by the stdlib `otlp_pb.py`), OpenTelemetry GenAI attributes, and W3C `traceparent`
  for nesting. Nothing custom on the wire.
- **Local and bounded:** listens on 127.0.0.1 only. Request bodies ≤ 4 MiB, ≤ 200k records,
  ≤ 3600 samples per task. Spans under 2 ms are rolled up into counts. The database is
  `%LOCALAPPDATA%\trinetra-agentobs\agentobs.sqlite`.
- **Privacy:** values of prompt, content, message, output, argument and command attributes are
  stored as `[redacted N chars]`; turn this off per run with `--capture-content`. Account and
  email attributes are stored as short hashes. Agent command-line arguments are not stored.
- **Labelled evidence:**
  - *Observed:* telemetry emitted by the agents; process, CPU, memory and TCP samples; verification exit codes.
  - *Inferred:* links between model calls and connections, made by process and time; Trinetra's 5-minute cells.
  - *Reported by the agent:* Claude Code's `cost_usd`.
  - *Estimated:* Codex reports tokens but no cost; its cost is estimated from `prices.json` (source URL and date in the
    file) and labelled ESTIMATED. Models not in the file stay unknown. When Claude Code runs on a local model it still
    reports a dollar cost from its own price table; that figure is shown but replaced by $0 API cost.
- **Attribution** (`attrib.py`): per answer (turn), per agent and subagent (from span parents), per model, retries
  (attempt counts; `--inject-errors` gives ground truth), and per tool result consumed (inferred, split evenly).
- **Verification:** `--verify` runs the check on the untouched tree first (baseline), again after the agent in a clean
  copy with a minimal environment, and hashes `--protect` files (default: test files) before and after. Only
  "failed before, passes in a clean copy, tests untouched" is reported as VERIFIED.
- **Hardware** (`hw.py`): collectors are detected at start; missing ones are listed with the reason and their
  values stay unknown. Windows: GPU performance counters (any vendor, per process) and NVML if an NVIDIA driver
  is present. Linux: amdgpu/i915/xe sysfs, DRM fdinfo per process, NVML if present, RAPL if readable. macOS:
  IOAccelerator statistics (untested). No vendor library is required.
- **Cost kinds:** actually charged (pay-per-use keys), API-equivalent (covered by a subscription; not a charge),
  local inference (energy from measured device power, agent share inferred by utilisation; priced only if you set
  `electricity.usd_per_kwh` in `prices.json`), unknown.
