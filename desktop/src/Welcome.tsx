import { useState } from "react";
import type { NowSnapshot } from "./api";
import { browsersConnected, connectBrowsers, fetchBrowser } from "./api";
import photo from "./assets/kulshan.jpg";
import { usePoll } from "./Sections";

const STEPS = ["Welcome", "Seeing network activity", "Your browser", "Ready"];

/** First-run guide: what the app sees, what it needs, and what stays private. */
export default function Welcome({ snapshot, onDone }: { snapshot: NowSnapshot | null; onDone: () => void }) {
  const [step, setStep] = useState(0);
  const registered = usePoll(browsersConnected, [step]);
  const browser = usePoll(fetchBrowser, [step], 3000);
  const [connectError, setConnectError] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);
  const capture = snapshot?.state;

  return (
    <div className="welcome">
      {step === 0 && <img className="about-photo" src={photo} alt="Mount Baker (Kulshan) at dusk" />}
      <p className="subtle">
        Step {step + 1} of {STEPS.length}
      </p>
      <h1 tabIndex={-1}>{step === 0 ? "Welcome to Trinetra" : STEPS[step]}</h1>

      {step === 0 && (
        <>
          <p className="lead">
            <strong>See beyond the connection.</strong> See which apps on this computer use the internet, which services and websites they reach, and how much data
            they send and receive.
          </p>
          <ul className="plain-list" role="list">
            <li className="plain-row">Everything is analysed on this computer. Nothing is uploaded; there is no account.</li>
            <li className="plain-row">
              Only traffic totals are saved, as history you control: pause monitoring or delete all history at any time.
            </li>
            <li className="plain-row">
              Results say how sure they are: “seen in the connection” is observed; “inferred” is a well-founded guess.
            </li>
          </ul>
        </>
      )}

      {step === 1 && (
        <ul className="plain-list" role="list">
          <li className="plain-row">
            <span className="plain-main">
              <span className="app-name">
                {capture === "running" ? "✓ Network capture is working" : capture === "failed" ? "Network capture isn’t available" : "Starting…"}
              </span>
              <span className="subtle">
                {capture === "failed"
                  ? "Trinetra reads traffic through Npcap, the packet capture driver also used by Wireshark. Install Npcap from npcap.com, then reopen this app."
                  : "Trinetra reads traffic through Npcap, the packet capture driver also used by Wireshark. It only reads; it never changes your traffic."}
              </span>
            </span>
          </li>
          <li className="plain-row">
            <span className="plain-main">
              <span className="app-name">
                {snapshot?.kernelAttribution ? "✓ Exact app identification" : "App identification from Windows’ connection list"}
              </span>
              <span className="subtle">
                {snapshot?.kernelAttribution
                  ? "Windows reports which app opened each connection."
                  : "Most apps are identified by matching connections to Windows’ list of open connections. Starting Trinetra as administrator lets Windows report the app for every connection, including very short ones."}
              </span>
            </span>
          </li>
        </ul>
      )}

      {step === 2 && (
        <>
          <p className="lead">
            Browsers encrypt the names of the websites they visit. The free companion extension tells this app which
            websites your tabs load from which servers — only host names and server addresses, never page addresses,
            content or passwords, and only to this app.
          </p>
          <ol className="steps">
            <li>
              <button
                type="button"
                className="action"
                disabled={connecting || registered === true}
                onClick={() => {
                  setConnecting(true);
                  setConnectError(null);
                  connectBrowsers()
                    .catch((e) => setConnectError(String(e)))
                    .finally(() => setConnecting(false));
                }}
              >
                {registered ? "✓ Browsers can reach Trinetra" : connecting ? "Connecting…" : "Allow browsers to connect"}
              </button>
              {connectError && <p className="notice">{connectError}</p>}
              <p className="subtle">Lets Firefox, Chrome, Edge and Brave start the companion’s small helper, for your Windows account only.</p>
            </li>
            <li>
              Add the companion to your browser:
              <ul className="subtle">
                <li>Firefox: open the signed companion file (.xpi) to install it permanently.</li>
                <li>
                  Chrome, Edge or Brave: open the extensions page, turn on Developer mode, choose “Load unpacked” and select
                  the companion’s Chromium folder.
                </li>
              </ul>
            </li>
            <li>
              {browser?.connected
                ? `✓ Companion connected — ${browser.websites.length} ${browser.websites.length === 1 ? "website" : "websites"} seen so far.`
                : "Waiting for the companion… (you can also skip this and connect a browser later from About)."}
            </li>
          </ol>
        </>
      )}

      {step === 3 && (
        <p className="lead">
          Overview shows today at a glance. Apps, Services and Networks show where your traffic goes; each app’s page has a
          map of how it connects, with technical details one step further for those who want them.
        </p>
      )}

      <div className="welcome-actions">
        {step > 0 && (
          <button type="button" className="link" onClick={() => setStep(step - 1)}>
            Back
          </button>
        )}
        {step < STEPS.length - 1 ? (
          <button type="button" className="action" onClick={() => setStep(step + 1)}>
            {step === 2 && !browser?.connected ? "Skip for now" : "Continue"}
          </button>
        ) : (
          <button type="button" className="action" onClick={onDone}>
            Start using Trinetra
          </button>
        )}
      </div>
    </div>
  );
}
