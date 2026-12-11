"""Minimal stdio MCP server (JSON-RPC 2.0, newline-delimited) with one tool, for tracing demos. Stdlib only."""
import json, sys

TOOLS = [{"name": "price_check", "description": "Correct line total for qty * unit price with a percentage discount (0-100).",
          "inputSchema": {"type": "object", "properties": {"qty": {"type": "number"}, "unit": {"type": "number"},
                                                            "discount_pct": {"type": "number"}}, "required": ["qty", "unit"]}}]

def reply(i, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": i, "result": result}) + "\n"); sys.stdout.flush()

for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    meth, i = m.get("method"), m.get("id")
    if meth == "initialize":
        reply(i, {"protocolVersion": m.get("params", {}).get("protocolVersion", "2025-06-18"),
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "invoice", "version": "0.1"}})
    elif meth == "tools/list":
        reply(i, {"tools": TOOLS})
    elif meth == "tools/call":
        a = m["params"].get("arguments", {})
        total = round(float(a.get("qty", 0)) * float(a.get("unit", 0)) * (1 - float(a.get("discount_pct", 0)) / 100), 2)
        reply(i, {"content": [{"type": "text", "text": f"{total:.2f}"}]})
    elif i is not None:
        reply(i, {})
