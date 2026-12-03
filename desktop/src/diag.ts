// Responsiveness diagnostics for this window (OWNER: lead). Reports only anomalies to the
// backend's bounded diagnostics log: event-loop stalls (the page itself was busy) and IPC calls
// still unanswered after 5 s (the backend or the main thread was busy). No traffic data.

type Invoke = (cmd: string, args?: unknown, options?: unknown) => Promise<unknown>;

interface Internals {
  invoke: Invoke;
}

export function installDiagnostics() {
  const internals = (window as unknown as { __TAURI_INTERNALS__?: Internals }).__TAURI_INTERNALS__;
  if (!internals || (internals as { diagInstalled?: boolean } & Internals).diagInstalled) return;
  const original = internals.invoke.bind(internals);
  (internals as { diagInstalled?: boolean }).diagInstalled = true;
  const report = (what: string) => void original("diag_report", { what }).catch(() => {});

  let nextId = 0;
  const pending = new Map<number, { cmd: string; since: number; reported: boolean }>();
  internals.invoke = (cmd, args, options) => {
    const id = nextId++;
    pending.set(id, { cmd, since: performance.now(), reported: false });
    const done = () => {
      const p = pending.get(id);
      pending.delete(id);
      if (p?.reported) report(`IPC call ${cmd} answered after ${Math.round(performance.now() - p.since)} ms`);
    };
    return original(cmd, args, options).then(
      (v) => {
        done();
        return v;
      },
      (e) => {
        done();
        throw e;
      },
    );
  };

  let last = performance.now();
  setInterval(() => {
    const now = performance.now();
    // timers in hidden pages are throttled by the browser: only a visible page counts as stalled
    if (now - last > 3000 && document.visibilityState === "visible") {
      report(`page event loop stalled for ${Math.round(now - last - 1000)} ms`);
    }
    last = now;
    for (const p of pending.values()) {
      if (!p.reported && now - p.since > 5000) {
        p.reported = true;
        report(`IPC call ${p.cmd} pending for over 5 s (${pending.size} calls pending)`);
      }
    }
  }, 1000);
}
