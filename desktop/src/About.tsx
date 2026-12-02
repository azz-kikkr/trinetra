import { useEffect, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";
import photo from "./assets/kulshan.jpg";
import { os } from "./platform";

export default function About({ onWelcome }: { onWelcome: () => void }) {
    const [version, setVersion] = useState<string | null>(null);
    useEffect(() => {
        getVersion().then(setVersion, () => setVersion(null));
    }, []);

    return (
        <>
            <img
                className="about-photo"
                src={photo}
                alt="Mount Baker (Kulshan) at dusk"
            />
            <header className="page-header">
                <h1 tabIndex={-1}>Trinetra</h1>
                <p className="subtle">See beyond the connection. · त्रिनेत्र</p>
                {version && <p className="subtle">Version {version}</p>}
            </header>
            <button type="button" className="link" onClick={onWelcome}>
                Show the welcome guide (capture, browser companion, privacy)
            </button>
            <p className="lead">
                See which apps on this computer use the network, where their
                traffic goes and how much they send and receive.
            </p>

            <section className="about-section" aria-labelledby="privacy-title">
                <h2 id="privacy-title" className="list-title">
                    Privacy
                </h2>
                <ul className="plain-list" role="list">
                    <li className="plain-row">
                        Trinetra analyses traffic on this computer and sends
                        nothing anywhere: no account, analytics or telemetry,
                        and host names are not looked up.
                    </li>
                    <li className="plain-row">
                        History is saved only on this computer, as totals per
                        app, service and network for the period you choose
                        (History). Individual connections and addresses are not
                        saved. Monitoring can be paused, and all history
                        deleted, at any time.
                    </li>
                    {os === "windows" && (
                        <li className="plain-row">
                            <span className="plain-main">
                                <span>
                                    Microsoft WebView2 contacts Microsoft at
                                    startup
                                </span>
                                <span className="subtle">
                                    The Windows component that draws this window
                                    connects to Microsoft 365 servers
                                    (substrate.office.com) when the app opens.
                                    Trinetra doesn’t request this and no
                                    supported setting turns it off yet. It stays
                                    visible in the app list as msedgewebview2,
                                    marked “Trinetra”.
                                </span>
                            </span>
                        </li>
                    )}
                </ul>
            </section>

            <section className="about-section" aria-labelledby="credits-title">
                <h2 id="credits-title" className="list-title">
                    Acknowledgements
                </h2>
                <ul className="plain-list" role="list">
                    <li className="plain-row">
                        <span className="plain-main">
                            <span>Sniffnet</span>
                            <span className="subtle">
                                Capture and analysis engine, by Giuliano Bellini
                                and contributors. MIT / Apache-2.0.
                            </span>
                        </span>
                    </li>
                    <li className="plain-row">
                        <span className="plain-main">
                            <span>
                                {os === "windows" ? "Npcap" : "libpcap"}
                            </span>
                            <span className="subtle">
                                {os === "windows"
                                    ? "Packet capture driver for Windows, installed separately."
                                    : "Packet capture library (BSD licence), provided by the system."}
                            </span>
                        </span>
                    </li>
                    <li className="plain-row">
                        <span className="plain-main">
                            <span>DB-IP Lite</span>
                            <span className="subtle">
                                IP to ASN and country data: IP Geolocation by
                                DB-IP (db-ip.com), licensed under CC BY 4.0.
                            </span>
                        </span>
                    </li>
                </ul>
            </section>
        </>
    );
}
