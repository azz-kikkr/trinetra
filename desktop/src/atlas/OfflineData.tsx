import { isShown } from "../glance/live";
// Offline data sets: bundled databases, the optional DB-IP City Lite download, and the IANA
// RDAP bootstrap snapshots. Downloads happen only when the user presses a button.
import { Fragment, useEffect, useState } from "react";
import { bootstrapInfo, bootstrapRefresh, cityDownload, cityRemove, cityStatus, type BootstrapInfo, type CityDbStatus, type DatabaseInfo } from "./api";
import { bytes } from "./common";

export function OfflineData({ databases }: { databases: DatabaseInfo[] }) {
  const [city, setCity] = useState<CityDbStatus | null>(null);
  const [boot, setBoot] = useState<BootstrapInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);

  useEffect(() => {
    cityStatus().then(setCity, (e) => setError(String(e)));
    bootstrapInfo().then(setBoot, () => {});
  }, []);
  // progress while a download runs (bounded: stops when it finishes or the view closes)
  useEffect(() => {
    if (!city?.downloading) return;
    const t = setInterval(() => isShown() && cityStatus().then(setCity, () => {}), 1000);
    return () => clearInterval(t);
  }, [city?.downloading]);

  const download = () => {
    setConfirming(false);
    setError(null);
    setCity((c) => (c ? { ...c, downloading: true } : c));
    cityDownload().then(setCity, (e) => {
      setError(String(e));
      cityStatus().then(setCity, () => {});
    });
  };

  return (
    <section className="stack">
      <div>
        <h2 className="list-title">Offline data</h2>
        <dl className="fields">
          {databases.map((d) => (
            <Fragment key={d.name}>
              <dt>{d.name}</dt>
              <dd>Bundled, built {d.built || "unknown"} · IP Geolocation by DB-IP (db-ip.com), CC BY 4.0</dd>
            </Fragment>
          ))}
          <dt>DB-IP IP to City Lite</dt>
          <dd>
            {city?.present ? (
              <>
                Installed ({bytes(city.sizeBytes)}{city.built ? `, built ${city.built}` : ""}). Region and city estimates use it;
                it is loaded into memory (about its file size) when first needed.{" "}
                <button type="button" className="atlas-link" onClick={() => cityRemove().then(setCity, (e) => setError(String(e)))}>
                  Remove
                </button>
              </>
            ) : city?.downloading ? (
              <>Downloading… {bytes(city.progressBytes)}{city.totalBytes ? ` of ${bytes(city.totalBytes)}` : ""}</>
            ) : (
              <>
                Not installed: locations are estimated to country only.{" "}
                {!confirming ? (
                  <button type="button" className="atlas-link" onClick={() => setConfirming(true)}>Download for region and city…</button>
                ) : (
                  <span className="atlas-confirm">
                    Downloads about {city?.approxDownloadMb ?? 120} MB (compressed) over HTTPS from {city?.sourceUrl ?? "download.db-ip.com"}.
                    DB-IP sees this computer's public address and the time of the request; nothing else is sent. The file is
                    checked (size limits, database type, a sanity lookup) and stored in the app data folder. Licence:{" "}
                    {city?.licence ?? "CC BY 4.0"}.{" "}
                    <button type="button" className="action" onClick={download}>Download</button>{" "}
                    <button type="button" className="atlas-link" onClick={() => setConfirming(false)}>Cancel</button>
                  </span>
                )}
              </>
            )}
            {(error || city?.error) && <span className="notice">{error ?? city?.error}</span>}
          </dd>
          <dt>RDAP server directory</dt>
          <dd>
            {boot ? (
              <>
                {boot.source}: {boot.files.map((f) => `${f.name} ${f.publication.slice(0, 10)} (${f.origin})`).join(", ")}.{" "}
                <button
                  type="button"
                  className="atlas-link"
                  disabled={busy}
                  title="Downloads asn.json, ipv4.json, ipv6.json and dns.json from data.iana.org over HTTPS"
                  onClick={() => {
                    setBusy(true);
                    bootstrapRefresh().then(
                      (b) => { setBoot(b); setBusy(false); },
                      (e) => { setError(String(e)); setBusy(false); },
                    );
                  }}
                >
                  {busy ? "Refreshing…" : "Refresh from data.iana.org"}
                </button>
                <span className="subtle"> (sends four fixed requests to IANA; nothing about you or your traffic)</span>
              </>
            ) : (
              "Unavailable"
            )}
          </dd>
        </dl>
      </div>
    </section>
  );
}
