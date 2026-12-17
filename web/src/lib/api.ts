const API_PREFIX = "/api/backend";

export interface LandscapeSummary {
  total_cves: number;
  kev_count: number;
  critical_count: number;
  recent_changes: number;
  snapshots_last_7_days: number;
}

export interface RankedVulnerability {
  cve_id: string;
  risk_score: number;
  priority: string;
  confidence_score: number;
  patch_now: boolean;
  summary: string | null;
}

export interface IntelSource {
  source: string;
  fetched_at: string;
  data: Record<string, unknown> | unknown[] | null;
  raw_metadata: Record<string, unknown>;
  error: string | null;
}

export interface CveIntel {
  cve_id: string;
  summary: string | null;
  vendor: string | null;
  product: string | null;
  cvss_score: number | null;
  epss_score: number | null;
  is_kev: boolean;
  risk_score: number;
  priority: string;
  confidence_score: number;
  patch_now: boolean;
  fetched_at: string;
  sources: IntelSource[];
}

export interface RemediationRunbook {
  cve_id: string;
  product: string;
  current_version: string;
  os_distro: string;
  fixed_version: string | null;
  fixed_version_candidates: string[];
  advisories: { source: string; url: string }[];
  workarounds: string[];
  temporary_mitigations: string[];
  non_destructive_verification_commands: string[];
  rollback_notes: string;
  source_evidence: {
    source: string;
    fetched_at: string;
    data: Record<string, unknown> | unknown[] | null;
    error: string | null;
  }[];
  fetched_at: string;
}

export interface RemediationResponse {
  runbook: RemediationRunbook;
  markdown: string;
}

export interface DependencyScanResponse {
  scan: {
    summary: {
      packages: number;
      vulnerable_packages: number;
      findings: number;
    };
    findings: {
      cve_id: string | null;
      package: string;
      version: string;
      source: string;
      error: string | null;
    }[];
  };
  cyclonedx: Record<string, unknown>;
}

export interface IndicatorReport {
  indicator: string;
  indicator_type: string;
  investigated_at: string;
  reputation: {
    sources_with_matches: number;
    sources_queried: number;
    summary: string;
  };
  associated_cves: string[];
  sources: {
    source: string;
    enabled: boolean;
    supported: boolean;
    fetched_at: string;
    data: Record<string, unknown> | unknown[] | null;
    error: string | null;
  }[];
}

async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new Error("Could not connect to the API. Confirm the FastAPI server is running on port 8000.");
  }

  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const detail =
      typeof body === "object" && body !== null && "detail" in body
        ? String(body.detail)
        : response.statusText;
    throw new Error(`API returned ${response.status}: ${detail}`);
  }
  return body as T;
}

export function getHealth(signal?: AbortSignal) {
  return getJson<{ status: string }>("/health", signal);
}

export function getLandscapeSummary(signal?: AbortSignal) {
  return getJson<LandscapeSummary>("/api/v1/landscape/summary", signal);
}

export function getRankedVulnerabilities(signal?: AbortSignal) {
  return getJson<RankedVulnerability[]>("/api/v1/vulnerabilities/ranked?limit=8", signal);
}

export function lookupCve(cveId: string, signal?: AbortSignal) {
  return getJson<CveIntel>(`/api/v1/cve/${encodeURIComponent(cveId)}`, signal);
}

export async function exportCveWorkbook(cveIds?: string[]) {
  const query = new URLSearchParams();
  for (const id of cveIds ?? []) query.append("cve_ids", id);
  const suffix = query.size ? `?${query.toString()}` : "";
  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}/api/v1/cves/export.xlsx${suffix}`, {
      headers: { Accept: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" },
      cache: "no-store",
    });
  } catch {
    throw new Error("Could not connect to the API. Confirm the FastAPI server is running on port 8000.");
  }
  if (!response.ok) throw new Error(await responseError(response));

  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = "cve-intel.xlsx";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function scanDependencyFile(file: File): Promise<DependencyScanResponse> {
  const form = new FormData();
  form.append("file", file);
  return postForm<DependencyScanResponse>("/api/v1/scan/dependencies", form);
}

export function investigateIndicator(indicator: string) {
  return postJson<IndicatorReport>("/api/v1/investigate", { indicator });
}

export function getRemediationRunbook(
  input: { product: string; current_version: string; cve_id: string; os_distro: string },
  signal?: AbortSignal,
) {
  return postJson<RemediationResponse>("/api/v1/remediation/runbook", input, signal);
}

async function postJson<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new Error("Could not connect to the API. Confirm the FastAPI server is running on port 8000.");
  }

  const result: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(await responseError(response, result));
  }
  return result as T;
}

async function postForm<T>(path: string, form: FormData): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}`, {
      method: "POST",
      headers: { Accept: "application/json" },
      body: form,
      cache: "no-store",
    });
  } catch {
    throw new Error("Could not connect to the API. Confirm the FastAPI server is running on port 8000.");
  }
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) throw new Error(await responseError(response, body));
  return body as T;
}

async function responseError(response: Response, body?: unknown): Promise<string> {
  const result = body ?? await response.json().catch(() => null);
  const detail =
    typeof result === "object" && result !== null && "detail" in result
      ? String(result.detail)
      : response.statusText;
  return `API returned ${response.status}: ${detail}`;
}
