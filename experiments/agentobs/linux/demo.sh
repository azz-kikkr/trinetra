#!/bin/bash
# One bounded OBI run on this host: start the uninstrumented workload from ~/trinetra-obi-exp/bin, attach OBI
# (root-owned binary with file capabilities, scoped to that folder), run the synthetic agent, stop everything.
# Env in: TRACEPARENT TRINETRA_TASK_ID CANARY [OBI_EXTRA="VAR=value ..."]
set -u
E=$HOME/trinetra-obi-exp; cd "$E"; mkdir -p out
bin/agentpy tool_server.py 18765 & TP=$!
OLLAMA_HOST=127.0.0.1:11500 OLLAMA_MODELS=/var/lib/ollama/models bin/ollama-exp serve > ollama-exp.log 2>&1 & OP=$!
sleep 3
env OTEL_EBPF_AUTO_TARGET_EXE="$E/bin/*" OTEL_EBPF_BPF_FS_PATH=/opt/trinetra-obi/bpffs OTEL_EBPF_LOG_LEVEL=warn \
    OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf OTEL_EBPF_METRICS_INTERVAL=5s \
    OTEL_EBPF_OTLP_TRACES_BATCH_TIMEOUT=1s OTEL_RESOURCE_ATTRIBUTES="trinetra.collector=obi" ${OBI_EXTRA:-} \
    timeout 300 /opt/trinetra-obi/obi > obi-run.log 2>&1 & OB=$!
sleep 15
OLLAMA=http://127.0.0.1:11500 TOOLS=http://127.0.0.1:18765 OTLP=http://127.0.0.1:4318 timeout 240 bin/agentpy agent_demo.py; RC=$?
sleep 12                                   # let OBI export its last batches
kill $OB 2>/dev/null; pkill -TERM -P $OB 2>/dev/null; kill $TP $OP 2>/dev/null; wait 2>/dev/null
grep -cE "level=ERROR" obi-run.log | sed 's/^/obi errors: /'
exit $RC
