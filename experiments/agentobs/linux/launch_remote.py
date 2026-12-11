"""Run linux/demo.sh on the remote host with this task's trace context, exporting OTLP back through an SSH
reverse tunnel to the local receiver. Host and key come from env (AGENTOBS_REMOTE, AGENTOBS_REMOTE_KEY)."""
import os, shlex, subprocess, sys
env = {k: os.environ.get(k, "") for k in ("TRACEPARENT", "TRINETRA_TASK_ID", "CANARY", "OBI_EXTRA")}
remote = "cd ~/trinetra-obi-exp && " + " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items()) + " bash demo.sh"
cmd = ["ssh", "-i", os.environ["AGENTOBS_REMOTE_KEY"], "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
       "-R", "4318:127.0.0.1:4318", os.environ["AGENTOBS_REMOTE"], remote]
sys.exit(subprocess.run(cmd, timeout=600).returncode)
