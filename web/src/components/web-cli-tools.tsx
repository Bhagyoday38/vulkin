"use client";

import { useState, type FormEvent } from "react";

import {
  investigateIndicator,
  scanDependencyFile,
  type DependencyScanResponse,
  type IndicatorReport,
} from "@/lib/api";

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export function WebCliTools() {
  const [file, setFile] = useState<File | null>(null);
  const [scan, setScan] = useState<DependencyScanResponse | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [indicator, setIndicator] = useState("");
  const [report, setReport] = useState<IndicatorReport | null>(null);
  const [investigateError, setInvestigateError] = useState<string | null>(null);
  const [investigating, setInvestigating] = useState(false);

  async function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) {
      setScanError("Choose a supported dependency manifest or SBOM.");
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setScanError("The selected file exceeds the 10 MiB upload limit.");
      return;
    }
    setScanning(true);
    setScanError(null);
    setScan(null);
    try {
      setScan(await scanDependencyFile(file));
    } catch (error) {
      setScanError(error instanceof Error ? error.message : "Dependency scan failed.");
    } finally {
      setScanning(false);
    }
  }

  async function submitInvestigation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setInvestigating(true);
    setInvestigateError(null);
    setReport(null);
    try {
      setReport(await investigateIndicator(indicator.trim()));
    } catch (error) {
      setInvestigateError(error instanceof Error ? error.message : "Indicator investigation failed.");
    } finally {
      setInvestigating(false);
    }
  }

  return (
    <section className="panel tools-panel" id="tools">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">App commands</p>
          <h2>CLI workflows, in the web</h2>
        </div>
        <span className="panel-count">API-backed · no shell access</span>
      </div>
      <div className="tools-grid">
        <article className="tool-card">
          <div className="tool-command">cve-intel scan-deps &lt;manifest&gt;</div>
          <h3>Scan dependencies</h3>
          <p>Upload a supported lockfile, manifest, or SBOM for vulnerability matching.</p>
          <form onSubmit={submitScan}>
            <label className="file-picker">
              <span>{file?.name ?? "Choose a file (max 10 MiB)"}</span>
              <input
                type="file"
                accept=".json,.lock,.txt,.mod,.toml,.xml,.gradle,.spdx"
                onChange={(event) => {
                  setFile(event.target.files?.[0] ?? null);
                  setScanError(null);
                  setScan(null);
                }}
              />
            </label>
            <button className="primary-button" type="submit" disabled={!file || scanning}>
              {scanning ? "Scanning…" : "Scan manifest"}
            </button>
          </form>
          {scanError && <p className="tool-error" role="alert">{scanError}</p>}
          {scan && (
            <div className="tool-result" aria-live="polite">
              <p>
                <strong>{scan.scan.summary.findings}</strong> findings across{" "}
                <strong>{scan.scan.summary.packages}</strong> packages.
              </p>
              <button
                className="text-button"
                type="button"
                onClick={() => downloadCycloneDx(scan.cyclonedx)}
              >
                Download enriched CycloneDX <span aria-hidden="true">↓</span>
              </button>
              {scan.scan.findings.filter((finding) => finding.cve_id).slice(0, 5).map((finding, index) => (
                <div className="tool-finding" key={`${finding.cve_id}-${finding.package}-${index}`}>
                  <strong>{finding.cve_id}</strong>
                  <span>{finding.package} {finding.version} · {finding.source}</span>
                </div>
              ))}
            </div>
          )}
        </article>

        <article className="tool-card">
          <div className="tool-command">cve-intel investigate &lt;indicator&gt;</div>
          <h3>Investigate an indicator</h3>
          <p>Check an IP, domain, URL, or file hash against configured sources.</p>
          <form className="indicator-form" onSubmit={submitInvestigation}>
            <label className="visually-hidden" htmlFor="indicator-input">IP, domain, URL, or file hash</label>
            <input
              id="indicator-input"
              required
              maxLength={2048}
              value={indicator}
              onChange={(event) => setIndicator(event.target.value)}
              placeholder="IP, domain, URL, or file hash"
              autoComplete="off"
              spellCheck={false}
            />
            <button className="primary-button" type="submit" disabled={investigating}>
              {investigating ? "Checking…" : "Investigate"}
            </button>
          </form>
          {investigateError && <p className="tool-error" role="alert">{investigateError}</p>}
          {report && (
            <div className="tool-result" aria-live="polite">
              <p><strong>{report.indicator_type}</strong> · {report.reputation.summary}</p>
              <p className="tool-muted">
                {report.reputation.sources_with_matches} matching sources of {report.reputation.sources_queried} enabled.
              </p>
              {report.associated_cves.length > 0 && (
                <div className="indicator-cves">
                  <span>Associated CVEs</span>
                  {report.associated_cves.map((cve) => <span className="weakness-tag" key={cve}>{cve}</span>)}
                </div>
              )}
              <ul className="indicator-sources">
                {report.sources.map((source) => (
                  <li key={source.source}>
                    <span>{source.source}</span>
                    <span className={source.error ? "source-state failed" : "source-state"}>
                      {!source.enabled ? "Disabled" : !source.supported ? "Unsupported" : source.error ? "Unavailable" : "Checked"}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </article>
      </div>
    </section>
  );
}

function downloadCycloneDx(bom: Record<string, unknown>) {
  const blob = new Blob([JSON.stringify(bom, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "dependency-scan.cdx.json";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
