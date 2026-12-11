"""Windows process-tree and TCP-socket sampling with ctypes (stdlib only, no admin).

Observed facts only: process ids/parents/names (Toolhelp32), CPU times and working set
(GetProcessTimes, K32GetProcessMemoryInfo), TCP endpoints owned by a pid (GetExtendedTcpTable).
"""
import ctypes, socket, struct, sys
from ctypes import wintypes as W

if sys.platform != "win32":
    raise ImportError("winproc is Windows-only")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
iph = ctypes.WinDLL("iphlpapi")
psapi = ctypes.WinDLL("psapi")

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", W.DWORD), ("cntUsage", W.DWORD), ("th32ProcessID", W.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", W.DWORD),
                ("cntThreads", W.DWORD), ("th32ParentProcessID", W.DWORD),
                ("pcPriClassBase", W.LONG), ("dwFlags", W.DWORD), ("szExeFile", W.WCHAR * 260)]

class PMC(ctypes.Structure):
    _fields_ = [("cb", W.DWORD), ("PageFaultCount", W.DWORD)] + [
        (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                                       "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                                       "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]

k32.CreateToolhelp32Snapshot.restype = W.HANDLE
k32.OpenProcess.restype = W.HANDLE
k32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
k32.CloseHandle.argtypes = [W.HANDLE]
k32.Process32FirstW.argtypes = k32.Process32NextW.argtypes = [W.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.GetProcessTimes.argtypes = [W.HANDLE] + [ctypes.POINTER(W.FILETIME)] * 4
psapi.GetProcessMemoryInfo.argtypes = [W.HANDLE, ctypes.POINTER(PMC), W.DWORD]
INVALID = W.HANDLE(-1).value

def processes():
    """{pid: (ppid, exe)} for every process (one snapshot)."""
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if snap == INVALID:
        return {}
    out, e = {}, PROCESSENTRY32W()
    e.dwSize = ctypes.sizeof(e)
    try:
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile)
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out

def descendants(roots, procs):
    kids = {}
    for pid, (ppid, _) in procs.items():
        kids.setdefault(ppid, []).append(pid)
    seen, stack = set(), [r for r in roots if r in procs]
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        stack.extend(c for c in kids.get(p, []) if c != p)
    return seen

def _ft(f):
    return ((f.dwHighDateTime << 32) | f.dwLowDateTime) / 1e7

def usage(pid):
    """(cpu_seconds, working_set_bytes) or None if the process can't be opened."""
    h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        c, x, kt, ut = (W.FILETIME() for _ in range(4))
        if not k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(x), ctypes.byref(kt), ctypes.byref(ut)):
            return None
        m = PMC(); m.cb = ctypes.sizeof(m)
        ws = m.WorkingSetSize if psapi.GetProcessMemoryInfo(h, ctypes.byref(m), m.cb) else 0
        return _ft(kt) + _ft(ut), ws
    finally:
        k32.CloseHandle(h)

TCP_STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1",
              7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}

def _table(af):
    size = W.DWORD(0)
    iph.GetExtendedTcpTable(None, ctypes.byref(size), False, af, 5, 0)
    for _ in range(3):
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = W.DWORD(len(buf))
        if iph.GetExtendedTcpTable(buf, ctypes.byref(size), False, af, 5, 0) == 0:
            return buf.raw[: size.value]
    return b""

def tcp_connections():
    """[(pid, state, local, remote)] for IPv4 and IPv6 TCP; remote as 'ip:port'."""
    out = []
    raw = _table(2)
    if raw:
        n = struct.unpack_from("<I", raw)[0]
        for i in range(n):
            st, la, lp, ra, rp, pid = struct.unpack_from("<6I", raw, 4 + i * 24)
            out.append((pid, TCP_STATES.get(st, st), f"{socket.inet_ntoa(struct.pack('<I', la))}:{socket.ntohs(lp & 0xffff)}",
                        f"{socket.inet_ntoa(struct.pack('<I', ra))}:{socket.ntohs(rp & 0xffff)}"))
    raw = _table(23)
    if raw:
        n = struct.unpack_from("<I", raw)[0]
        for i in range(n):
            o = 4 + i * 56
            la, _, lp = raw[o:o + 16], 0, struct.unpack_from("<I", raw, o + 20)[0]
            ra, rp, st, pid = raw[o + 24:o + 40], *struct.unpack_from("<III", raw, o + 44)
            out.append((pid, TCP_STATES.get(st, st), f"[{socket.inet_ntop(socket.AF_INET6, la)}]:{socket.ntohs(lp & 0xffff)}",
                        f"[{socket.inet_ntop(socket.AF_INET6, ra)}]:{socket.ntohs(rp & 0xffff)}"))
    return out

def self_usage():
    return usage(k32.GetCurrentProcessId())
