"""GPU sampling through NVIDIA's NVML (the library nvidia-smi uses), via ctypes. No admin, read-only.

Windows: nvml.dll (System32, installed with the driver). Linux: libnvidia-ml.so.1.
Returns None everywhere NVML is missing (no NVIDIA GPU, or AMD/Intel/Apple): unknown, not zero.
"""
import ctypes, sys, time

NOT_AVAILABLE = 0xFFFFFFFFFFFFFFFF

class _Util(ctypes.Structure):
    _fields_ = [("gpu", ctypes.c_uint), ("memory", ctypes.c_uint)]

class _Mem(ctypes.Structure):
    _fields_ = [("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong), ("used", ctypes.c_ulonglong)]

class _ProcInfo(ctypes.Structure):  # nvmlProcessInfo_t (v2/v3 layout)
    _fields_ = [("pid", ctypes.c_uint), ("usedGpuMemory", ctypes.c_ulonglong),
                ("gpuInstanceId", ctypes.c_uint), ("computeInstanceId", ctypes.c_uint)]

class _ProcUtil(ctypes.Structure):  # nvmlProcessUtilizationSample_t
    _fields_ = [("pid", ctypes.c_uint), ("timeStamp", ctypes.c_ulonglong), ("smUtil", ctypes.c_uint),
                ("memUtil", ctypes.c_uint), ("encUtil", ctypes.c_uint), ("decUtil", ctypes.c_uint)]

class _Pci(ctypes.Structure):  # nvmlPciInfo_t
    _fields_ = [("busIdLegacy", ctypes.c_char * 16), ("domain", ctypes.c_uint), ("bus", ctypes.c_uint), ("device", ctypes.c_uint),
                ("pciDeviceId", ctypes.c_uint), ("pciSubSystemId", ctypes.c_uint), ("busId", ctypes.c_char * 32)]

class NVML:
    def __init__(self):
        name = "nvml.dll" if sys.platform == "win32" else "libnvidia-ml.so.1"
        self.lib = ctypes.CDLL(name)
        if self.lib.nvmlInit_v2() != 0:
            raise OSError("nvmlInit failed")
        n = ctypes.c_uint()
        self.lib.nvmlDeviceGetCount_v2(ctypes.byref(n))
        self.devs = []
        for i in range(n.value):
            h = ctypes.c_void_p()
            if self.lib.nvmlDeviceGetHandleByIndex_v2(i, ctypes.byref(h)) == 0:
                buf = ctypes.create_string_buffer(96)
                self.lib.nvmlDeviceGetName(h, buf, 96)
                self.devs.append((h, buf.value.decode(errors="replace")))
        self.ids = []  # stable hardware identity per device: PCI vendor/device id, bus id, UUID
        for h, _ in self.devs:
            pci, uuid = _Pci(), ctypes.create_string_buffer(96)
            ok = (getattr(self.lib, "nvmlDeviceGetPciInfo_v3", None) or self.lib.nvmlDeviceGetPciInfo)(h, ctypes.byref(pci)) == 0
            self.lib.nvmlDeviceGetUUID(h, uuid, 96)
            self.ids.append({"pci": (pci.pciDeviceId & 0xFFFF, pci.pciDeviceId >> 16) if ok else None,
                             "bus": pci.busId.decode(errors="replace") if ok else None, "uuid": uuid.value.decode(errors="replace") or None})
        self.last_ts = 0

    def sample(self):
        """[(name, util%, mem_used, mem_total, power_mw, {pid: (sm%, mem_bytes|None)})] for each GPU."""
        out = []
        for h, name in self.devs:
            u, m, p = _Util(), _Mem(), ctypes.c_uint()
            ok_u = self.lib.nvmlDeviceGetUtilizationRates(h, ctypes.byref(u)) == 0
            ok_m = self.lib.nvmlDeviceGetMemoryInfo(h, ctypes.byref(m)) == 0
            ok_p = self.lib.nvmlDeviceGetPowerUsage(h, ctypes.byref(p)) == 0
            procs = {}
            cnt = ctypes.c_uint(64); arr = (_ProcInfo * 64)()
            fn = getattr(self.lib, "nvmlDeviceGetComputeRunningProcesses_v3", None) or self.lib.nvmlDeviceGetComputeRunningProcesses_v2
            if fn(h, ctypes.byref(cnt), arr) == 0:
                for i in range(cnt.value):
                    mem = arr[i].usedGpuMemory
                    procs[arr[i].pid] = [None, None if mem == NOT_AVAILABLE else mem]  # WDDM often hides per-process memory
            cnt = ctypes.c_uint(64); us = (_ProcUtil * 64)()
            if self.lib.nvmlDeviceGetProcessUtilization(h, us, ctypes.byref(cnt), ctypes.c_ulonglong(self.last_ts)) == 0:
                for i in range(cnt.value):
                    procs.setdefault(us[i].pid, [None, None])[0] = max(procs.get(us[i].pid, [0])[0] or 0, us[i].smUtil)
            out.append((name, u.gpu if ok_u else None, m.used if ok_m else None, m.total if ok_m else None,
                        p.value if ok_p else None, {k: tuple(v) for k, v in procs.items()}))
        self.last_ts = int(time.time() * 1e6) - 1_000_000
        return out

def open_nvml():
    try:
        return NVML()
    except (OSError, AttributeError):
        return None

if __name__ == "__main__":
    g = open_nvml()
    if not g:
        print("NVML unavailable"); sys.exit()
    t = time.perf_counter(); s = g.sample(); dt = time.perf_counter() - t
    print(s, f"{dt * 1000:.2f} ms")
