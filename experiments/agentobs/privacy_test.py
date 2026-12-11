"""Privacy test: push canary values through every content-bearing shape we know of, then scan the raw
database file for them. Runs against a throwaway database; no network. Exit 1 on any leak.

  python privacy_test.py [--real DB --canary C]   # optional: also scan a real database for a canary
"""
import json, os, secrets, sys, tempfile
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="agentobs-privacy-")
os.environ["AGENTOBS_DB"] = str(Path(tmp) / "t.sqlite")
sys.path.insert(0, str(Path(__file__).parent))
import agentobs  # noqa: E402

CAN = "CANARY" + secrets.token_hex(6)
CONTENT_KEYS = ["prompt", "user_prompt", "prompt_text", "gen_ai.prompt", "gen_ai.completion", "gen_ai.input.messages",
                "gen_ai.output.messages", "gen_ai.system_instructions", "gen_ai.tool.call.arguments", "gen_ai.tool.call.result",
                "tool_input", "tool_parameters", "output", "response", "assistant_response", "llm_request.context", "input.value",
                "output.value", "command", "bash_command", "stdout", "stderr", "body", "http.request.body", "url.full", "url.query",
                "http.url", "db.statement", "file_path", "cwd", "diff", "http.request.header.authorization", "api_key", "secret",
                "password", "cookie"]
IDENTITY_KEYS = ["user.email", "user.account_uuid", "organization.id", "host.name"]

def sv(v):
    return {"stringValue": v}

def kv(k, v):
    return {"key": k, "value": v}

attrs = [kv(k, sv(f"{CAN} {k}")) for k in CONTENT_KEYS + IDENTITY_KEYS]
attrs.append(kv("gen_ai.input", {"kvlistValue": {"values": [kv("role", sv("user")), kv("content", sv(CAN + " nested"))]}}))
attrs.append(kv("messages_list", {"arrayValue": {"values": [{"kvlistValue": {"values": [kv("content", sv(CAN + " in array"))]}}]}}))
res = {"attributes": [kv("service.name", sv("privacy-test")), kv("trinetra.task.id", sv("privacytest00"))]}
spans = {"resourceSpans": [{"resource": res, "scopeSpans": [{"spans": [{"traceId": "ab" * 16, "spanId": "cd" * 8, "name": "chat test",
          "startTimeUnixNano": "1", "endTimeUnixNano": "900000000", "attributes": attrs}]}]}]}
logs = {"resourceLogs": [{"resource": res, "scopeLogs": [{"logRecords": [
    {"timeUnixNano": "5", "attributes": attrs + [kv("event.name", sv("user_prompt"))], "body": sv(CAN + "-short")},
    {"timeUnixNano": "6", "attributes": [], "body": sv(f"free text body {CAN}")},
    {"timeUnixNano": "7", "attributes": [], "body": sv(CAN)}]}]}]}

# protobuf: a tiny encoder for the same shapes (OTLP field numbers)
def vint(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out
def fld(no, data):
    return vint(no << 3 | 2) + vint(len(data)) + data
def pkv(k, v):
    return fld(1, k.encode()) + fld(2, fld(1, v.encode()))
pb_attrs = b"".join(fld(9, pkv(k, f"{CAN} pb {k}")) for k in CONTENT_KEYS)
pb_span = fld(1, bytes.fromhex("ab" * 16)) + fld(2, bytes.fromhex("cd" * 8)) + fld(5, b"pb span") + bytes([0x39]) + (1).to_bytes(8, "little") + bytes([0x41]) + (9 * 10**8).to_bytes(8, "little") + pb_attrs
pb_res = fld(1, fld(1, pkv("service.name", "privacy-test-pb")) + fld(1, pkv("trinetra.task.id", "privacytest00")))
pb_traces = fld(1, pb_res + fld(2, fld(2, pb_span)))
pb_log = bytes([0x09]) + (5).to_bytes(8, "little") + fld(5, fld(1, (CAN + " pb body").encode())) + b"".join(fld(6, pkv(k, f"{CAN} pblog {k}")) for k in CONTENT_KEYS)
pb_logs = fld(1, pb_res + fld(2, fld(2, pb_log)))

ing = agentobs.Ingest(capture=False)
ing.handle("spans", spans); ing.handle("logs", logs)
ing.handle("spans", agentobs.otlp_pb.decode("spans", pb_traces)); ing.handle("logs", agentobs.otlp_pb.decode("logs", pb_logs))
n = ing.c.execute("select count(*) from record").fetchone()[0]
kept = json.loads(ing.c.execute("select attrs from record where kind='span' limit 1").fetchone()[0])
ing.c.close()
raw = Path(os.environ["AGENTOBS_DB"]).read_bytes()
hits = raw.count(CAN.encode())
print(f"records stored: {n}; content keys tested: {len(CONTENT_KEYS)} x (JSON span, JSON log, protobuf span, protobuf log) + nested kvlist, array, 3 bodies")
print(f"canary occurrences in the raw database file: {hits}")
print("identity values stored as:", {k: kept.get(k) for k in IDENTITY_KEYS})
print("kept for analysis (examples):", {k: kept.get(k) for k in ("gen_ai.input",)})

# opt-in check: with --capture-content the same input IS stored (proves the switch, and that the scan can see it)
os.environ["AGENTOBS_DB"] = str(Path(tmp) / "c.sqlite"); agentobs.DB = Path(os.environ["AGENTOBS_DB"])
ing2 = agentobs.Ingest(capture=True); ing2.handle("spans", spans); ing2.c.close()
print(f"control (--capture-content): canary occurrences {Path(agentobs.DB).read_bytes().count(CAN.encode())} (expected > 0)")

if "--real" in sys.argv:
    db, can = sys.argv[sys.argv.index("--real") + 1], sys.argv[sys.argv.index("--canary") + 1]
    rb = Path(db).read_bytes() + (Path(db + "-wal").read_bytes() if Path(db + "-wal").exists() else b"")
    print(f"real database {Path(db).name}: {len(rb):,} bytes scanned, occurrences of the run's canary: {rb.count(can.encode())}")
    hits += rb.count(can.encode())
sys.exit(1 if hits else 0)
