import { useState } from "react";
import type { NowSnapshot } from "./api";
import photo from "./assets/kulshan.jpg";
import { usePoll } from "./Sections";
import { text } from "./platform";

const STEPS = ["Welcome", "Seeing network activity", "Ready"];

/** First-run guide: what the app sees, what it needs, and what stays private. */
export default function Welcome({ snapshot, onDone }: { snapshot: NowSnapshot | null; onDone: () => void }) {
  const [step, setStep] = useState(0);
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
                {capture === "failed" ? text.captureFix : text.captureWorks}
              </span>
            </span>
          </li>
          <li className="plain-row">
            <span className="plain-main">
              <span className="app-name">
                {snapshot?.kernelAttribution ? "✓ Exact app identification" : text.connectionList}
              </span>
              <span className="subtle">
                {snapshot?.kernelAttribution ? text.exact : text.fallback}
              </span>
            </span>
          </li>
        </ul>
      )}

      {step === 2 && (
        <p className="lead">
          Network Metro shows where your traffic goes right now; Packet River, Atlas and Packets go deeper. Services are
          named from what the network shows (DNS, TLS and QUIC server names); anything Trinetra can’t confirm is marked
          inferred or not identified.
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
            Continue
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
