import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { fetchIcon, fetchNow, serviceLabel, setPaused, type NowSnapshot } from "./api";
import About from "./About";
import AppDetail from "./AppDetail";
import { AppRow, displayName, totalOf, useStableRanking } from "./apps";
import { fetchFingerprints, sigilBins } from "./cosmos/sigils";
import { isShown, useLivePoll } from "./glance/live";
import mark from "./assets/mark.png";
import { CaptureNotice, GapNotice } from "./Now";
import Intel from "./Intel";
import Welcome from "./Welcome";
import { History, Networks, ServicePage } from "./Sections";
import ServicesView from "./cosmos/ServicesView";
import { NavContext, type Frame, type Nav, type Section } from "./nav";
import Metro from "./metro/Metro";
import Bindu from "./bindu/Bindu";
import River from "./river/River";
import Atlas from "./atlas/Atlas";
import Lab from "./lab/Lab";
import { ContextMenuHost } from "./ui/ContextMenu";
import { SearchHost } from "./ui/Search";
import { targetLabel } from "./ui/target";

const SECTIONS: { id: Section; label: string; glyph: string }[] = [
  { id: "metro", label: "Metro", glyph: "M5 6a2 2 0 1 0 0 .1M19 18a2 2 0 1 0 0 .1M5 6h7l4 12h3M12 6v12" },
  { id: "bindu", label: "Bindu", glyph: "M2 12c4-6.5 16-6.5 20 0-4 6.5-16 6.5-20 0zM12 8.5c1.2 1 1.2 6 0 7-1.2-1-1.2-6 0-7z" },
  { id: "river", label: "River", glyph: "M3 8c3-3 6 3 9 0s6 3 9 0M3 16c3-3 6 3 9 0s6 3 9 0" },
  { id: "atlas", label: "Atlas", glyph: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" },
  { id: "lab", label: "Packets", glyph: "M9 3h6M10 3v6l-5 10a1 1 0 0 0 1 2h12a1 1 0 0 0 1-2l-5-10V3" },
  { id: "apps", label: "Apps", glyph: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z" },
  { id: "services", label: "Services", glyph: "M4 6h16M4 12h16M4 18h10" },
  { id: "networks", label: "Networks", glyph: "M5 6a2 2 0 1 0 0 .1M19 6a2 2 0 1 0 0 .1M12 18a2 2 0 1 0 0 .1M6.5 7.5l4.5 9M17.5 7.5l-4.5 9M7 6h10" },
  { id: "history", label: "History", glyph: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2" },
];
const ABOUT = { id: "about" as const, label: "About", glyph: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v6M12 7.5v.5" };
const NAV = [...SECTIONS, ABOUT];

function AllApps({ s, icons, onOpenApp }: { s: NowSnapshot; icons: Record<string, string>; onOpenApp: (id: string) => void }) {
  const apps = useStableRanking(s.apps.filter((a) => totalOf(a) > 0), totalOf);
  const max = Math.max(1, ...apps.map(totalOf));
  // the shape changes at most once per 5-minute bucket, so a slow poll is enough
  const prints = useLivePoll(() => fetchFingerprints(4), [], 60_000).value;
  const byApp = new Map((prints ?? []).map((f) => [f.app, f]));
  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>Apps</h1>
        <p className="subtle">
          Network use since Trinetra was opened. Each app’s sigil is drawn from its last 4 hours of traffic and glows
          while it is active.
        </p>
      </header>
      <CaptureNotice s={s} />
      {apps.length === 0 ? (
        <p className="subtle">No app has used the network since monitoring started.</p>
      ) : (
        <ul className="app-list" role="list">
          {apps.map((a) => (
            <AppRow
              key={a.id}
              app={a}
              icon={a.iconKey ? icons[a.iconKey] : undefined}
              share={totalOf(a) / max}
              totals
              onOpen={onOpenApp}
              sigil={prints ? sigilBins(a.id, byApp.get(a.id)) : undefined}
            />
          ))}
        </ul>
      )}
    </>
  );
}

export default function App() {
  const [snapshot, setSnapshot] = useState<NowSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [icons, setIcons] = useState<Record<string, string>>({});
  const [stack, setStack] = useState<Frame[]>([{ section: "metro" }]);
  const [onboarded, setOnboarded] = useState(() => localStorage.getItem("trinetra.onboarded") === "1");
  const requested = useRef(new Set<string>());
  const content = useRef<HTMLElement>(null);
  const top = stack[stack.length - 1];

  useEffect(() => {
    let busy = false;
    const poll = async () => {
      // nothing to show while hidden or minimised: the backend keeps recording regardless
      if (busy || !isShown()) return;
      busy = true;
      try {
        setSnapshot(await fetchNow());
        setError(null);
      } catch (e) {
        setError(String(e));
      } finally {
        busy = false;
      }
    };
    poll();
    const timer = setInterval(poll, 1000);
    return () => clearInterval(timer);
  }, []);

  // fetch each executable icon once the backend has it
  useEffect(() => {
    for (const app of snapshot?.apps ?? []) {
      const key = app.iconKey;
      if (!key || requested.current.has(key)) continue;
      requested.current.add(key);
      fetchIcon(key).then((url) => {
        if (url) setIcons((m) => ({ ...m, [key]: url }));
        else setTimeout(() => requested.current.delete(key), 3000);
      });
    }
  }, [snapshot]);

  // move focus to the new page's heading so keyboard and screen-reader users follow navigation
  const viewKey = JSON.stringify(top) + stack.length;
  useLayoutEffect(() => {
    content.current?.scrollTo(0, 0);
    const t = setTimeout(() => content.current?.querySelector<HTMLElement>("h1, h2[tabindex]")?.focus(), 0);
    return () => clearTimeout(t);
  }, [viewKey]);

  const push = (f: Omit<Frame, "section">) => setStack((s) => [...s, { section: s[s.length - 1].section, ...f }]);
  const back = () => setStack((s) => (s.length > 1 ? s.slice(0, -1) : s));

  // Glance (tray, flyout, hotkey) asks the main window to show a section: event "navigate", payload a Section
  useEffect(() => {
    const off = listen<Section>("navigate", (e) => setStack([{ section: e.payload }]));
    return () => {
      off.then((f) => f());
    };
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.key === "Escape" || (e.altKey && e.key === "ArrowLeft")) && stack.length > 1) {
        e.preventDefault();
        back();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const appName = (id: string) => {
    const a = snapshot?.apps.find((x) => x.id === id);
    if (a) return displayName(a);
    if (id === "unattributed") return "Unidentified apps";
    return snapshot?.appNames.find(([k]) => k === id)?.[1] ?? id;
  };
  const openApp = (id: string) => push({ app: id });
  const openService = (name: string) => push({ service: name });
  const nav: Nav = {
    push: (f) => setStack((s) => [...s, f]),
    go: (section) => setStack([{ section }]),
    back,
    openApp,
    openService,
    investigate: (target, atlasTab) => setStack((s) => [...s, { section: "atlas", target, atlasTab }]),
    filterRiver: (filter) => setStack((s) => [...s, { section: "river", filter }]),
    inspectPackets: (filter, startCapture) => setStack((s) => [...s, { section: "lab", filter, startCapture }]),
  };
  const label = (f: Frame) =>
    f.target
      ? targetLabel(f.target)
      : f.intel
      ? "Network intelligence"
      : f.connection
      ? "Connection"
      : f.place
        ? f.place
        : f.app
          ? appName(f.app)
          : f.service !== undefined
            ? serviceLabel(f.service)
            : NAV.find((s) => s.id === f.section)!.label;

  let page;
  const immersive = onboarded && !!snapshot && top.section === "bindu";
  if (!onboarded) {
    page = (
      <Welcome
        snapshot={snapshot}
        onDone={() => {
          localStorage.setItem("trinetra.onboarded", "1");
          setOnboarded(true);
          setStack([{ section: "metro" }]);
        }}
      />
    );
  } else if (!snapshot) {
    page = (
      <>
        <h1 tabIndex={-1}>Overview</h1>
        <p className="summary" role="status">
          {error ? `The monitoring service isn’t responding (${error}).` : "Loading…"}
        </p>
      </>
    );
  } else if (top.section === "atlas") {
    page = <Atlas target={top.target} tab={top.atlasTab} />;
  } else if (top.section === "bindu") {
    page = <Bindu appName={appName} icons={icons} />;
  } else if (top.section === "river") {
    page = <River filter={top.filter} />;
  } else if (top.section === "lab") {
    page = <Lab filter={top.filter} startCapture={top.startCapture} />;
  } else if (top.intel) {
    page = <Intel address={top.intel} port={top.port ?? null} appName={appName} />;
  } else if (top.app) {
    page = (
      <AppDetail
        id={top.app}
        snapshot={snapshot}
        icons={icons}
        place={top.place ?? null}
        connectionId={top.connection ?? null}
        appName={appName}
        onOpenPlace={(p) => push({ app: top.app, place: p })}
        onOpenConnection={(c) => c && push({ app: top.app, place: top.place, connection: c })}
        onOpenService={openService}
        onIntel={(address, port) => push({ intel: address, port })}
      />
    );
  } else if (top.service !== undefined) {
    page = <ServicePage name={top.service} appName={appName} onOpenApp={openApp} />;
  } else if (top.section === "about") {
    page = <About onWelcome={() => setOnboarded(false)} />;
  } else if (top.section === "apps") {
    page = <AllApps s={snapshot} icons={icons} onOpenApp={openApp} />;
  } else if (top.section === "services") {
    page = <ServicesView appName={appName} onOpenService={openService} />;
  } else if (top.section === "networks") {
    page = <Networks appName={appName} />;
  } else if (top.section === "history") {
    page = <History appName={appName} />;
  } else {
    page = <Metro snapshot={snapshot} icons={icons} />;
  }

  return (
    <NavContext.Provider value={nav}>
    <div className="shell">
      <nav className="sidebar" aria-label="Sections">
        <div className="brand">
          <img src={mark} alt="" width={22} height={22} />
          Trinetra
        </div>
        <ul role="list">
          {NAV.map((s) => (
            <li key={s.id} className={s.id === "about" ? "nav-end" : undefined}>
              <button
                type="button"
                className="nav-item"
                aria-current={top.section === s.id && stack.length === 1 ? "page" : undefined}
                data-active={top.section === s.id || undefined}
                onClick={() => setStack([{ section: s.id }])}
              >
                <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
                  <path d={s.glyph} />
                </svg>
                {s.label}
              </button>
            </li>
          ))}
        </ul>
        {snapshot && snapshot.state !== "failed" && (
          <div className="status">
            <span className={snapshot.paused ? "pulse paused" : "pulse"} aria-hidden="true" />
            <span role="status">{snapshot.paused ? "Paused" : "Monitoring"}</span>
            <button
              type="button"
              className="link"
              onClick={() => setPaused(!snapshot.paused).then(() => fetchNow().then(setSnapshot))}
            >
              {snapshot.paused ? "Resume" : "Pause"}
            </button>
          </div>
        )}
        {snapshot && <GapNotice s={snapshot} />}
      </nav>
      <main className={immersive ? "content immersive" : "content"} ref={content}>
        {immersive ? (
          page
        ) : (
          <div className="page">
            {stack.length > 1 && (
              <button type="button" className="back" onClick={back}>
                <span aria-hidden="true">‹ </span>
                {label(stack[stack.length - 2])}
              </button>
            )}
            {page}
          </div>
        )}
      </main>
      <ContextMenuHost />
      <SearchHost />
    </div>
    </NavContext.Provider>
  );
}
