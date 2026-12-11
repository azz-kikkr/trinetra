"""Minimal OTLP protobuf decoder (stdlib). Converts ExportTrace/Logs/MetricsServiceRequest bytes into
the same dict shape as OTLP/JSON, so one ingest path serves both encodings.

Only the fields the receiver uses are mapped (field numbers from opentelemetry-proto v1). Unknown fields
are skipped by wire type. Input is untrusted: every length is bounds-checked and nesting is limited.
"""
import struct

class DecodeError(ValueError):
    pass

def _varint(b, i):
    r = s = 0
    while True:
        if i >= len(b):
            raise DecodeError("truncated varint")
        c = b[i]; i += 1
        r |= (c & 0x7F) << s
        if not c & 0x80:
            return r, i
        s += 7
        if s > 63:
            raise DecodeError("varint too long")

def fields(b):
    """Yield (field_number, wire_type, value) where value is int or bytes."""
    i, n = 0, len(b)
    while i < n:
        key, i = _varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 1:
            if i + 8 > n: raise DecodeError("truncated fixed64")
            v = b[i:i + 8]; i += 8
        elif wt == 2:
            ln, i = _varint(b, i)
            if i + ln > n: raise DecodeError("truncated bytes")
            v = b[i:i + ln]; i += ln
        elif wt == 5:
            if i + 4 > n: raise DecodeError("truncated fixed32")
            v = b[i:i + 4]; i += 4
        else:
            raise DecodeError(f"unsupported wire type {wt}")
        yield f, wt, v

u64 = lambda v: struct.unpack("<Q", v)[0]
f64 = lambda v: struct.unpack("<d", v)[0]
s64 = lambda v: v - (1 << 64) if v >= 1 << 63 else v
txt = lambda v: v.decode("utf-8", "replace")

def any_value(b, depth=0):
    if depth > 16:
        raise DecodeError("nesting too deep")
    for f, wt, v in fields(b):
        if f == 1: return {"stringValue": txt(v)}
        if f == 2: return {"boolValue": bool(v)}
        if f == 3: return {"intValue": str(s64(v))}
        if f == 4: return {"doubleValue": f64(v)}
        if f == 5: return {"arrayValue": {"values": [any_value(x, depth + 1) for g, _, x in fields(v) if g == 1]}}
        if f == 6: return {"kvlistValue": {"values": [kv(x, depth + 1) for g, _, x in fields(v) if g == 1]}}
        if f == 7: return {"bytesValue": v.hex()}
    return {}

def kv(b, depth=0):
    d = {"key": "", "value": {}}
    for f, _, v in fields(b):
        if f == 1: d["key"] = txt(v)
        elif f == 2: d["value"] = any_value(v, depth + 1)
    return d

def attrs_of(b_list):
    return [kv(x) for x in b_list]

def resource(b):
    return {"attributes": [kv(v) for f, _, v in fields(b) if f == 1]}

def scope(b):
    out = {}
    for f, _, v in fields(b):
        if f == 1: out["name"] = txt(v)
        elif f == 2: out["version"] = txt(v)
    return out

def span(b):
    s, at = {}, []
    for f, wt, v in fields(b):
        if f == 1: s["traceId"] = v.hex()
        elif f == 2: s["spanId"] = v.hex()
        elif f == 4: s["parentSpanId"] = v.hex()
        elif f == 5: s["name"] = txt(v)
        elif f == 6: s["kind"] = v
        elif f == 7: s["startTimeUnixNano"] = str(u64(v))
        elif f == 8: s["endTimeUnixNano"] = str(u64(v))
        elif f == 9: at.append(v)
        elif f == 15:
            st = {}
            for g, _, x in fields(v):
                if g == 2: st["message"] = txt(x)
                elif g == 3: st["code"] = x
            s["status"] = st
    s["attributes"] = attrs_of(at)
    return s

def log_record(b):
    r, at = {}, []
    for f, wt, v in fields(b):
        if f == 1: r["timeUnixNano"] = str(u64(v))
        elif f == 2: r["severityNumber"] = v
        elif f == 3: r["severityText"] = txt(v)
        elif f == 5: r["body"] = any_value(v)
        elif f == 6: at.append(v)
        elif f == 9: r["traceId"] = v.hex()
        elif f == 10: r["spanId"] = v.hex()
        elif f == 11: r["observedTimeUnixNano"] = str(u64(v))
        elif f == 12: r["eventName"] = txt(v)
    r["attributes"] = attrs_of(at)
    if r.get("eventName"):
        r["attributes"].append({"key": "event.name", "value": {"stringValue": r["eventName"]}})
    return r

def number_point(b, attr_field=7):
    p, at = {}, []
    for f, wt, v in fields(b):
        if f == attr_field: at.append(v)
        elif f == 2: p["startTimeUnixNano"] = str(u64(v))
        elif f == 3: p["timeUnixNano"] = str(u64(v))
        elif f == 4 and attr_field == 7: p["asDouble"] = f64(v)
        elif f == 6 and attr_field == 7: p["asInt"] = str(s64(u64(v)))
        elif f == 4 and attr_field == 9: p["count"] = str(u64(v))
        elif f == 5 and attr_field == 9: p["sum"] = f64(v)
    p["attributes"] = attrs_of(at)
    return p

def metric(b):
    m = {}
    for f, wt, v in fields(b):
        if f == 1: m["name"] = txt(v)
        elif f == 3: m["unit"] = txt(v)
        elif f in (5, 7):  # gauge, sum
            m["gauge" if f == 5 else "sum"] = {"dataPoints": [number_point(x) for g, _, x in fields(v) if g == 1]}
        elif f == 9:  # histogram
            m["histogram"] = {"dataPoints": [number_point(x, 9) for g, _, x in fields(v) if g == 1]}
    return m

KINDS = {  # kind -> (resource-level key, scope-level key, item key, item decoder)
    "spans": ("resourceSpans", "scopeSpans", "spans", span),
    "logs": ("resourceLogs", "scopeLogs", "logRecords", log_record),
    "metrics": ("resourceMetrics", "scopeMetrics", "metrics", metric),
}

def decode(kind, b):
    rk, sk, ik, dec = KINDS[kind]
    out = []
    for f, _, rb in fields(b):
        if f != 1:
            continue
        r = {"resource": {"attributes": []}, sk: []}
        for g, _, v in fields(rb):
            if g == 1: r["resource"] = resource(v)
            elif g == 2:
                sc = {"scope": {}, ik: []}
                for h, _, x in fields(v):
                    if h == 1: sc["scope"] = scope(x)
                    elif h == 2: sc[ik].append(dec(x))
                r[sk].append(sc)
        out.append(r)
    return {rk: out}
