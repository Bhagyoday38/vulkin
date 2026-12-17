"use client";

import { useCallback, useEffect, useState } from "react";

import {
  getHealth,
  getLandscapeSummary,
  getRankedVulnerabilities,
  exportCveWorkbook,
  lookupCve,
  type CveIntel,
  type LandscapeSummary,
  type RankedVulnerability,
} from "@/lib/api";
import { CveDetails } from "@/components/cve-details";
import { CveLookup } from "@/components/cve-lookup";
import { Metric } from "@/components/metric";
import { VulnerabilityTable } from "@/components/vulnerability-table";
import { WebCliTools } from "@/components/web-cli-tools";

type ConnectionState = "checking" | "connected" | "offline";

export default function Home() {
  const [connection, setConnection] = useState<ConnectionState>("checking");
  const [summary, setSummary] = useState<LandscapeSummary | null>(null);
  const [ranked, setRanked] = useState<RankedVulnerability[]>([]);
  const [lookups, setLookups] = useState<CveIntel[]>([]);
  const [selectedCveId, setSelectedCveId] = useState<string | null>(null);
  const [lookupId, setLookupId] = useState("");
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupProgress, setLookupProgress] = useState("");
  const [exporting, setExporting] = useState<"search" | "database" | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  const [rankedError, setRankedError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(true);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const lookup = lookups.find((item) => item.cve_id === selectedCveId) ?? null;

  const refresh = useCallback(async (signal?: AbortSignal) => {
    const [healthResult, summaryResult, rankedResult] = await loadDashboard(signal);

    if (signal?.aborted) return;

    applyResults(
      healthResult,
      summaryResult,
      rankedResult,
      setConnection,
      setSummary,
      setSummaryError,
      setRanked,
      setRankedError,
      setLastUpdated,
      setRefreshing,
    );
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadDashboard(controller.signal).then(([healthResult, summaryResult, rankedResult]) => {
      if (controller.signal.aborted) return;
      applyResults(
        healthResult,
        summaryResult,
        rankedResult,
        setConnection,
        setSummary,
        setSummaryError,
        setRanked,
        setRankedError,
        setLastUpdated,
        setRefreshing,
      );
    });
    return () => controller.abort();
  }, []);

  async function searchCve(cveInput: string = lookupId) {
    const enteredIds = cveInput.trim().toUpperCase().split(/[\s,;]+/).filter(Boolean);
    const cveIds = Array.from(new Set(enteredIds));
    if (!cveIds.length || cveIds.some((id) => !/^CVE-\d{4}-\d{4,}$/.test(id))) {
      setLookupError("Enter valid CVE IDs separated by spaces, commas, or new lines.");
      return;
    }
    if (cveIds.length > 20) {
      setLookupError("Search up to 20 CVEs at a time.");
      return;
    }

    setLookupId(cveIds.join("\n"));
    setLookupError(null);
    setLookups([]);
    setSelectedCveId(null);
    setLookupLoading(true);
    setLookupProgress(`Preparing ${cveIds.length} ${cveIds.length === 1 ? "lookup" : "lookups"}…`);
    const results: CveIntel[] = [];
    const failures: string[] = [];
    for (const [index, cveId] of cveIds.entries()) {
      setLookupProgress(`Looking up ${cveId} · ${index + 1} of ${cveIds.length}`);
      try {
        const result = await lookupCve(cveId);
        results.push(result);
        setLookups([...results]);
        if (results.length === 1) setSelectedCveId(result.cve_id);
      } catch (error) {
        failures.push(`${cveId}: ${error instanceof Error ? error.message : "Lookup failed."}`);
      }
    }
    setLookupError(failures.length ? `Some lookups failed:\n${failures.join("\n")}` : null);
    setLookupProgress("");
    setLookupLoading(false);
  }

  async function downloadWorkbook(scope: "search" | "database") {
    setExporting(scope);
    setExportError(null);
    try {
      await exportCveWorkbook(scope === "search" ? lookups.map((item) => item.cve_id) : undefined);
    } catch (error) {
      setExportError(error instanceof Error ? error.message : "Excel export failed.");
    } finally {
      setExporting(null);
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#overview" aria-label="CVE Intel home">
          <span className="brand-mark" aria-hidden="true">CI</span>
          <span className="brand-name">CVE Intel</span>
        </a>

        <p className="nav-label">Workspace</p>
        <nav className="side-nav" aria-label="Main navigation">
          <a className="nav-item active" href="#overview"><span aria-hidden="true">◫</span> Overview</a>
          <a className="nav-item" href="#lookup"><span aria-hidden="true">⌕</span> CVE lookup</a>
          <a className="nav-item" href="#ranked"><span aria-hidden="true">≡</span> Priorities</a>
          <a className="nav-item" href="#tools"><span aria-hidden="true">⌘</span> CLI tools</a>
        </nav>

        <div className="sidebar-bottom">
          <div className="connection-card">
            <span className={`connection-dot ${connection}`} aria-hidden="true" />
            <div>
              <p className="connection-title">Intelligence API</p>
              <p className="connection-copy">
                {connection === "checking" ? "Checking connection" : connection === "connected" ? "Connected · no sign-in" : "API unavailable"}
              </p>
            </div>
          </div>
          <a className="docs-link" href="/api/backend/docs" target="_blank" rel="noreferrer">
            API documentation <span aria-hidden="true">↗</span>
          </a>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <p>Vulnerability management <span aria-hidden="true">/</span> Overview</p>
          <div className="topbar-actions">
            {lastUpdated && <span className="last-updated">Updated {lastUpdated}</span>}
            <button
              className="refresh-button"
              type="button"
              onClick={() => {
                setRefreshing(true);
                void refresh();
              }}
              disabled={refreshing}
            >
              <span aria-hidden="true" className={refreshing ? "refresh-icon spinning" : "refresh-icon"}>↻</span>
              {refreshing ? "Refreshing" : "Refresh"}
            </button>
          </div>
        </header>

        <div className="page-content">
          <section className="page-heading">
            <div>
              <p className="eyebrow">Local-first security workspace</p>
              <h1>Vulnerability intelligence</h1>
              <p className="page-description">Prioritize exposure with evidence from public intelligence sources.</p>
            </div>
            <span className="public-api-tag"><span aria-hidden="true">●</span> Local API · no browser key</span>
          </section>

          {connection === "offline" && (
            <div className="notice error-notice" role="alert">
              <strong>Can’t reach the API on port 8000.</strong>
              <span>Start the FastAPI service and its database, then refresh. The dashboard reads from the local API; it does not bypass access controls or call private sources directly.</span>
            </div>
          )}

          <section className="metrics-grid" aria-label="Vulnerability summary">
            <Metric label="Tracked CVEs" value={formatNumber(summary?.total_cves)} detail="In your local intelligence store" />
            <Metric label="Known exploited" value={formatNumber(summary?.kev_count)} detail="Listed in CISA KEV" tone="orange" />
            <Metric label="Critical priority" value={formatNumber(summary?.critical_count)} detail="Risk score of 90 or higher" tone="red" />
            <Metric label="Changes this week" value={formatNumber(summary?.recent_changes)} detail="Across tracked sources" tone="green" />
          </section>
          {summaryError && connection !== "offline" && <p className="inline-error" role="status">Summary unavailable: {summaryError}</p>}

          <section className="lookup-section" id="lookup">
            <CveLookup
              cveId={lookupId}
              error={lookupError}
              loading={lookupLoading}
              progress={lookupProgress}
              onCveIdChange={setLookupId}
              onSearch={() => void searchCve()}
            />
          </section>

          {lookup && (
            <section className="lookup-result panel" aria-live="polite">
              <div className="result-heading">
                <div>
                  <p className="eyebrow">Intelligence result</p>
                  <h2>{lookup.cve_id}</h2>
                </div>
                <span className={`priority-badge ${priorityClass(lookup.priority)}`}>{lookup.priority}</span>
              </div>
              <p className="result-summary">
                {lookup.summary ||
                  sourceDescription(lookup.sources.find((source) => source.source === "cvefeed.io")?.data) ||
                  "No English summary was returned by the queried sources."}
              </p>
              <div className="result-stats">
                <span><strong>{lookup.risk_score.toFixed(1)}</strong> Risk score</span>
                <span><strong>{lookup.cvss_score == null ? "—" : lookup.cvss_score.toFixed(1)}</strong> CVSS / 100</span>
                <span><strong>{lookup.epss_score == null ? "—" : `${(lookup.epss_score * 100).toFixed(2)}%`}</strong> EPSS</span>
                <span><strong>{lookup.is_kev ? "Yes" : "No"}</strong> CISA KEV</span>
                <span><strong>{lookup.confidence_score.toFixed(0)}%</strong> Confidence</span>
              </div>
              <CveDetails key={lookup.cve_id} intel={lookup} />
              <details className="source-details">
                <summary>Source evidence ({lookup.sources.length})</summary>
                <ul>
                  {lookup.sources.map((source) => (
                    <li key={source.source}>
                      <span className="source-name">{source.source}</span>
                      <span className={source.error ? "source-state failed" : "source-state"}>
                        {source.error ? "Unavailable" : source.data == null ? "No result" : "Responded"}
                      </span>
                      <span className="source-fetched">Fetched {new Date(source.fetched_at).toLocaleString()}</span>
                      {source.error && <span className="source-error">{source.error}</span>}
                    </li>
                  ))}
                </ul>
              </details>
            </section>
          )}

          <section className="panel export-panel" aria-label="Export CVE data">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Take your data with you</p>
                <h2>Excel export</h2>
              </div>
              <div className="export-actions">
                <button
                  className="secondary-button"
                  type="button"
                  disabled={!lookups.length || exporting !== null}
                  onClick={() => void downloadWorkbook("search")}
                >
                  {exporting === "search" ? "Preparing…" : `Export searched CVEs${lookups.length ? ` · ${lookups.length}` : ""}`}
                </button>
                <button
                  className="secondary-button"
                  type="button"
                  disabled={exporting !== null}
                  onClick={() => void downloadWorkbook("database")}
                >
                  {exporting === "database" ? "Preparing…" : "Export full database"}
                </button>
              </div>
            </div>
            {exportError && <p className="tool-error export-error" role="alert">{exportError}</p>}
          </section>

          {lookups.length > 0 && (
            <section className="panel search-results-panel" aria-label="CVE search results">
              <div className="panel-heading search-results-heading">
                <div>
                  <p className="eyebrow">Search results</p>
                  <h2>{lookups.length} CVE{lookups.length === 1 ? "" : "s"} found</h2>
                </div>
              </div>
              <div className="searched-cve-list">
                {lookups.map((item) => (
                  <button
                    className={item.cve_id === selectedCveId ? "searched-cve active" : "searched-cve"}
                    key={item.cve_id}
                    type="button"
                    aria-pressed={item.cve_id === selectedCveId}
                    onClick={() => setSelectedCveId(item.cve_id)}
                  >
                    <span>{item.cve_id}</span>
                    <span className={`priority-badge ${priorityClass(item.priority)}`}>{item.priority}</span>
                  </button>
                ))}
              </div>
            </section>
          )}

          <section className="panel ranked-panel" id="ranked">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Risk-ranked</p>
                <h2>Priority vulnerabilities</h2>
              </div>
              <span className="panel-count">{ranked.length} shown</span>
            </div>
            {rankedError ? (
              <div className="empty-state" role="status">
                <strong>Ranked list unavailable</strong>
                <span>{rankedError}</span>
              </div>
            ) : ranked.length > 0 ? (
              <VulnerabilityTable
                items={ranked}
                onSelectCve={(cveId) => void searchCve(cveId)}
              />
            ) : (
              <div className="empty-state" role="status">
                <strong>{refreshing ? "Loading vulnerability data…" : "No ranked vulnerabilities yet"}</strong>
                <span>Search for a CVE to begin collecting intelligence in your local store.</span>
              </div>
            )}
          </section>

          <WebCliTools />

          <footer className="page-footer">
            <span>Evidence stays attributed to its source and fetch time.</span>
            <span>Local API · REST</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function formatNumber(value: number | undefined): string {
  return value == null ? "—" : new Intl.NumberFormat().format(value);
}

function priorityClass(priority: string): string {
  return `priority-${priority.toLowerCase()}`;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unexpected API error";
}

function sourceDescription(value: unknown): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const description = "description" in value ? value.description : null;
  if (typeof description === "string" && description.trim()) {
    return description;
  }
  const title = "title" in value ? value.title : null;
  return typeof title === "string" && title.trim() ? title : null;
}

function loadDashboard(signal?: AbortSignal) {
  return Promise.allSettled([
    getHealth(signal),
    getLandscapeSummary(signal),
    getRankedVulnerabilities(signal),
  ]);
}

function applyResults(
  healthResult: PromiseSettledResult<{ status: string }>,
  summaryResult: PromiseSettledResult<LandscapeSummary>,
  rankedResult: PromiseSettledResult<RankedVulnerability[]>,
  setConnection: (value: ConnectionState) => void,
  setSummary: (value: LandscapeSummary | null) => void,
  setSummaryError: (value: string | null) => void,
  setRanked: (value: RankedVulnerability[]) => void,
  setRankedError: (value: string | null) => void,
  setLastUpdated: (value: string) => void,
  setRefreshing: (value: boolean) => void,
) {
  setConnection(healthResult.status === "fulfilled" ? "connected" : "offline");
  if (summaryResult.status === "fulfilled") {
    setSummary(summaryResult.value);
    setSummaryError(null);
  } else {
    setSummaryError(errorMessage(summaryResult.reason));
  }
  if (rankedResult.status === "fulfilled") {
    setRanked(rankedResult.value);
    setRankedError(null);
  } else {
    setRankedError(errorMessage(rankedResult.reason));
  }
  setLastUpdated(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
  setRefreshing(false);
}
