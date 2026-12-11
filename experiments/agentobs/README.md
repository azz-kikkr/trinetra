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
  - Codex reports tokens but no cost, so its dollar cost is shown as unknown.
