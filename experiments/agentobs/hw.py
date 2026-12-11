"""Capability-detected resource collectors. Each one is optional: detect() returns only those that work here,
plus the reason each other one is unavailable. Nothing needs admin, a vendor SDK or a cloud account.

Every sample is a list of device dicts in one shape (None = unknown, never 0 by default):
  {"device", "vendor", "source", "util_pct", "mem_used", "mem_total", "power_w", "proc": {pid: {"util_pct", "mem"}}}

  gpu-nvml        NVIDIA, Windows/Linux  driver library (nvml.dll / libnvidia-ml.so.1), loaded only if present
  gpu-pdh         any vendor, Windows    "GPU Engine" / "GPU Process Memory" performance counters (WDDM, per process)
  gpu-amdgpu      AMD, Linux             /sys/class/drm/card*/device (busy %, VRAM, hwmon power)
  gpu-i915/xe     Intel, Linux           sysfs frequency; utilisation from fdinfo only
  gpu-drm-fdinfo  any vendor, Linux      /proc/<pid>/fdinfo drm-engine-* / drm-memory-* (per process, own processes)
  gpu-apple       Apple Silicon, macOS   ioreg IOAccelerator PerformanceStatistics (untested here)
  energy-rapl     x86 CPU package, Linux /sys/class/powercap energy_uj (usually root-only: then unavailable)
"""
import ctypes, glob, os, re, subprocess, sys, time

class Collector:
    name = "?"
    def sample(self, pids):
        return []

# ------------------------------------------------------------------ NVIDIA (optional)
class Nvml(Collector):
    name = "gpu-nvml"
    def __init__(self):
        import gpu
        self.g = gpu.NVML()
    def sample(self, pids):
        out = []
        for name, util, used, total, mw, procs in self.g.sample():
            out.append(dict(device=name, vendor="NVIDIA", source=self.name, util_pct=util, mem_used=used, mem_total=total,
                            power_w=mw / 1000 if mw is not None else None,
                            proc={p: {"util_pct": sm, "mem": m} for p, (sm, m) in procs.items() if p in pids}))
        return out

# ------------------------------------------------------------------ Windows, any vendor: PDH GPU counters
class Pdh(Collector):
    name = "gpu-pdh"
    PDH_FMT_DOUBLE = 0x200
    class _V(ctypes.Structure):
        _fields_ = [("CStatus", ctypes.c_ulong), ("doubleValue", ctypes.c_double)]
    class _Item(ctypes.Structure):
        pass
    _Item._fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", _V)]

    def __init__(self):
        self.pdh = ctypes.WinDLL("pdh.dll")
        self.q = ctypes.c_void_p()
        if self.pdh.PdhOpenQueryW(None, None, ctypes.byref(self.q)):
            raise OSError("PdhOpenQuery failed")
        self.c = {}
        for k, path in (("eng", r"\GPU Engine(*)\Utilization Percentage"), ("pmem", r"\GPU Process Memory(*)\Dedicated Usage"),
                        ("amem", r"\GPU Adapter Memory(*)\Dedicated Usage")):
            h = ctypes.c_void_p()
            if self.pdh.PdhAddEnglishCounterW(self.q, path, None, ctypes.byref(h)) == 0:
                self.c[k] = h
        if "eng" not in self.c:
            raise OSError("GPU Engine counters not present (pre-WDDM 2 driver?)")
        self.pdh.PdhCollectQueryData(self.q)

    def _array(self, h):
        size, n = ctypes.c_ulong(0), ctypes.c_ulong(0)
        self.pdh.PdhGetFormattedCounterArrayW(h, self.PDH_FMT_DOUBLE, ctypes.byref(size), ctypes.byref(n), None)
        if not size.value:
            return []
        buf = ctypes.create_string_buffer(size.value)
        if self.pdh.PdhGetFormattedCounterArrayW(h, self.PDH_FMT_DOUBLE, ctypes.byref(size), ctypes.byref(n), buf):
            return []
        items = ctypes.cast(buf, ctypes.POINTER(self._Item))
        return [(items[i].szName, items[i].FmtValue.doubleValue) for i in range(n.value) if items[i].FmtValue.CStatus in (0, 1)]

    def sample(self, pids):
        self.pdh.PdhCollectQueryData(self.q)
        dev = {}
        for inst, v in self._array(self.c["eng"]):  # pid_1234_luid_0x..._0x..._phys_0_eng_0_engtype_3D
            m = re.match(r"pid_(\d+)_luid_(0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+)_.*engtype_(\w+)", inst)
            if not m:
                continue
            pid, luid, eng = int(m.group(1)), m.group(2), m.group(3)
            d = dev.setdefault(luid, {"eng": {}, "proc": {}})
            d["eng"][eng] = d["eng"].get(eng, 0.0) + v  # Task Manager convention: busiest engine type = adapter util
            if pid in pids:
                p = d["proc"].setdefault(pid, {"util_pct": 0.0, "mem": None, "_eng": {}})
                p["_eng"][eng] = p["_eng"].get(eng, 0.0) + v
        for inst, v in self._array(self.c.get("pmem")) if "pmem" in self.c else []:
            m = re.match(r"pid_(\d+)_luid_(0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+)", inst)
            if m and int(m.group(1)) in pids:
                d = dev.setdefault(m.group(2), {"eng": {}, "proc": {}})
                d["proc"].setdefault(int(m.group(1)), {"util_pct": 0.0, "mem": None, "_eng": {}})["mem"] = int(v)
        amem = {}
        for inst, v in self._array(self.c["amem"]) if "amem" in self.c else []:
            m = re.match(r"luid_(0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+)", inst)
            if m:
                amem[m.group(1)] = int(v)
        out = []
        for luid, d in dev.items():
            for p in d["proc"].values():
                p["util_pct"] = round(min(100.0, max(p.pop("_eng").values() or [0])), 1)
            out.append(dict(device=f"adapter {luid}", vendor=None, source=self.name,
                            util_pct=round(min(100.0, max(d["eng"].values() or [0])), 1), mem_used=amem.get(luid), mem_total=None,
                            power_w=None, proc=d["proc"]))
        return out

# ------------------------------------------------------------------ Linux sysfs (AMD / Intel) and DRM fdinfo
def _rd(p):
    try:
        return int(open(p).read().strip())
    except (OSError, ValueError):
        return None

class LinuxDrm(Collector):
    name = "gpu-linux-drm"
    VENDORS = {"0x1002": "AMD", "0x8086": "Intel", "0x10de": "NVIDIA"}
    def __init__(self):
        self.cards = []
        for dev in sorted(d for d in glob.glob("/sys/class/drm/card*/device") if re.fullmatch(r"card\d+", os.path.basename(os.path.dirname(d)))):
            vid = (open(f"{dev}/vendor").read().strip() if os.path.exists(f"{dev}/vendor") else "")
            drv = os.path.basename(os.path.realpath(f"{dev}/driver")) if os.path.exists(f"{dev}/driver") else "?"
            if dev not in [c[0] for c in self.cards]:
                self.cards.append((dev, self.VENDORS.get(vid, vid), drv))
        if not self.cards:
            raise OSError("no DRM devices")
        self.prev = {}

    def _fdinfo(self, pid):
        """Per-process engine busy ns and memory from DRM fdinfo (vendor-neutral, readable for own processes)."""
        eng, mem, seen = {}, 0, set()
        for f in glob.glob(f"/proc/{pid}/fdinfo/*"):
            try:
                txt = open(f).read()
            except OSError:
                continue
            if "drm-driver" not in txt:
                continue
            cid = re.search(r"drm-client-id:\s*(\d+)", txt)
            if cid and cid.group(1) in seen:
                continue
            seen.add(cid.group(1) if cid else f)
            for k, v in re.findall(r"drm-engine-(\w+):\s*(\d+) ns", txt):
                eng[k] = eng.get(k, 0) + int(v)
            for k, v, unit in re.findall(r"drm-(?:memory|total|resident)-(\w+):\s*(\d+)\s*(KiB|MiB)?", txt):
                if k in ("vram", "local0", "system0") or k.startswith("vram"):
                    mem += int(v) * {"KiB": 1024, "MiB": 2**20}.get(unit, 1)
        return eng, mem

    def sample(self, pids):
        now = time.monotonic(); out = []
        proc = {}
        for pid in pids:
            eng, mem = self._fdinfo(pid)
            if not eng and not mem:
                continue
            pe, pt = self.prev.get(pid, (eng, now))
            dt = max(1e-3, now - pt)
            util = max([100 * (eng[k] - pe.get(k, eng[k])) / (dt * 1e9) for k in eng] or [0])
            proc[pid] = {"util_pct": round(min(100.0, util), 1), "mem": mem or None}
            self.prev[pid] = (eng, now)
        for dev, vendor, drv in self.cards:
            hw = (glob.glob(f"{dev}/hwmon/hwmon*") or [None])[0]
            pw = (_rd(f"{hw}/power1_average") or _rd(f"{hw}/power1_input")) if hw else None
            out.append(dict(device=f"{vendor} {os.path.basename(os.path.dirname(dev))} ({drv})", vendor=vendor, source=f"gpu-{drv}",
                            util_pct=_rd(f"{dev}/gpu_busy_percent"), mem_used=_rd(f"{dev}/mem_info_vram_used"),
                            mem_total=_rd(f"{dev}/mem_info_vram_total"), power_w=pw / 1e6 if pw is not None else None,
                            proc=proc))  # fdinfo is per DRM client; with one GPU it maps to this device
        return out

# ------------------------------------------------------------------ macOS Apple Silicon (untested here)
class AppleIoreg(Collector):
    name = "gpu-apple"
    def __init__(self):
        if not self._read():
            raise OSError("no IOAccelerator statistics")
    def _read(self):
        try:
            out = subprocess.run(["ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.TimeoutExpired):
            return None
        u = re.search(r'"Device Utilization %"=(\d+)', out); m = re.search(r'"In use system memory"=(\d+)', out)
        return (int(u.group(1)) if u else None, int(m.group(1)) if m else None) if (u or m) else None
    def sample(self, pids):
        r = self._read() or (None, None)
        return [dict(device="Apple GPU", vendor="Apple", source=self.name, util_pct=r[0], mem_used=r[1], mem_total=None, power_w=None, proc={})]

# ------------------------------------------------------------------ CPU package energy (Linux RAPL; AMD Zen exposes it too)
class Rapl(Collector):
    name = "energy-rapl"
    def __init__(self):
        self.zones = [z for z in glob.glob("/sys/class/powercap/intel-rapl:[0-9]") if _rd(f"{z}/energy_uj") is not None]
        if not self.zones:
            raise OSError("energy_uj not readable (root-only on this kernel)" if glob.glob("/sys/class/powercap/intel-rapl:*") else "no RAPL")
        self.prev = None
    def sample(self, pids):
        now, e = time.monotonic(), sum(_rd(f"{z}/energy_uj") or 0 for z in self.zones)
        w = None
        if self.prev and e >= self.prev[1]:
            w = (e - self.prev[1]) / 1e6 / max(1e-3, now - self.prev[0])
        self.prev = (now, e)
        return [dict(device="CPU package", vendor=None, source=self.name, util_pct=None, mem_used=None, mem_total=None, power_w=w, proc={})]

CANDIDATES = {"win32": [Nvml, Pdh], "linux": [Nvml, LinuxDrm, Rapl], "darwin": [AppleIoreg]}

def detect():
    """(working collectors, {name: reason unavailable})"""
    ok, why = [], {}
    for cls in CANDIDATES.get(sys.platform, []):
        try:
            ok.append(cls())
        except Exception as e:  # missing library/device/permission: unavailable, reported, never fatal
            why[cls.name] = f"{type(e).__name__}: {e}"[:120]
    return ok, why

if __name__ == "__main__":
    import json
    cs, why = detect()
    print("available:", [c.name for c in cs]); print("unavailable:", why)
    pids = {int(a) for a in sys.argv[1:]} or {os.getpid()}
    for c in cs:
        c.sample(pids)
    time.sleep(1)
    for c in cs:
        t = time.perf_counter(); s = c.sample(pids); dt = (time.perf_counter() - t) * 1000
        for d in s:
            d["proc"] = {k: v for k, v in list(d["proc"].items())[:4]}
            print(f"[{c.name} {dt:.1f} ms]", json.dumps(d, default=str))
