import {
  AlertTriangle,
  CheckCircle2,
  Database,
  ExternalLink,
  KeyRound,
  Loader2,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  checkDomainReputation,
  openExternalUrl,
  threatIntelListKeys,
} from "../lib/api";
import type {
  DnsQueryReport,
  DomainReputationReport,
  ThreatIntelKeySummary,
} from "../types/dns";
import { ThreatIntelKeysManager } from "./ThreatIntelKeysManager";

interface ReputationPanelProps {
  report: DnsQueryReport;
  onDeepScanIp: (ip: string) => void;
  onNotify: (msg: string) => void;
}

type RepSubTab = "scan" | "keys";

function computeDomainAgeDays(createdDate?: string | null): number | null {
  if (!createdDate) return null;
  const parsed = Date.parse(createdDate);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(0, Math.floor((Date.now() - parsed) / 86_400_000));
}

function verdictStyles(verdict: string): string {
  switch (verdict) {
    case "Clean":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    case "Caution":
      return "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300";
    case "Suspicious":
      return "border-orange-500/40 bg-orange-500/15 text-orange-700 dark:text-orange-300";
    default:
      return "border-rose-500/45 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  }
}

export function ReputationPanel({
  report,
  onDeepScanIp,
  onNotify,
}: ReputationPanelProps) {
  const [subTab, setSubTab] = useState<RepSubTab>("scan");
  const [repReport, setRepReport] = useState<DomainReputationReport | null>(
    null,
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedKeys, setSavedKeys] = useState<ThreatIntelKeySummary[]>([]);

  const loadKeys = useCallback(async () => {
    try {
      const list = await threatIntelListKeys();
      setSavedKeys(list);
    } catch {
      // Non-Tauri
    }
  }, []);

  const runScan = useCallback(
    async (forceRefreshFeeds = false) => {
      setLoading(true);
      setError(null);
      try {
        const ageDays = computeDomainAgeDays(report.whois?.created_date);
        const res = await checkDomainReputation(
          report.domain,
          ageDays,
          forceRefreshFeeds,
        );
        setRepReport(res);
      } catch (err) {
        setError(String(err));
      } finally {
        setLoading(false);
      }
    },
    [report.domain, report.whois?.created_date],
  );

  useEffect(() => {
    setRepReport(null);
    setError(null);
    void loadKeys();
  }, [report.domain, loadKeys]);

  const configuredCount = savedKeys.filter((k) => k.has_key).length;

  return (
    <div className="space-y-4">
      {/* Sub-tab Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface p-2">
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setSubTab("scan")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              subTab === "scan"
                ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                : "text-ink-muted hover:bg-surface-alt hover:text-ink"
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            Malware &amp; Phishing Reputation
          </button>
          <button
            type="button"
            onClick={() => setSubTab("keys")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              subTab === "keys"
                ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                : "text-ink-muted hover:bg-surface-alt hover:text-ink"
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" />
            API Keys &amp; Setup Guide ({configuredCount}/4)
          </button>
        </div>

        <span className="px-2 font-mono text-[11px] text-ink-muted">
          {report.domain}
        </span>
      </div>

      {subTab === "keys" && (
        <ThreatIntelKeysManager
          onKeysChanged={() => void loadKeys()}
          onNotify={onNotify}
        />
      )}

      {subTab === "scan" && (
        <div className="space-y-4">
          {/* Action Header */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface p-4">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Domain Malware, Phishing &amp; Abuse Reputation
              </h3>
              <p className="mt-0.5 text-xs text-ink-muted">
                Combines zero-key Security DNS filters (Quad9, Cloudflare, CleanBrowsing) + cached OpenPhish/URLhaus threat feeds + your configured BYOK threat APIs.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={loading}
                onClick={() => void runScan(true)}
                title="Force re-download OpenPhish & URLhaus feeds and re-scan"
                className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-50"
              >
                <Database className="h-3.5 w-3.5" />
                Refresh Feeds
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => void runScan(false)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                {loading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="h-3.5 w-3.5" />
                )}
                {loading
                  ? "Scanning Threat Intel..."
                  : repReport
                    ? "Re-run Reputation Scan"
                    : "Run Reputation Scan"}
              </button>
            </div>
          </div>

          {error && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          {!repReport && !loading && !error && (
            <div className="rounded-xl border border-dashed border-line bg-surface/60 px-6 py-12 text-center space-y-3">
              <ShieldCheck className="mx-auto h-10 w-10 text-sky-500/70" />
              <div className="text-sm font-semibold text-ink">
                Ready to check {report.domain} for malware &amp; phishing
              </div>
              <p className="mx-auto max-w-xl text-xs text-ink-muted">
                Zero-key checks (Quad9 9.9.9.9, Cloudflare 1.1.1.2, CleanBrowsing, OpenPhish, URLhaus, and urlscan.io) run immediately. Add optional free API keys for VirusTotal, Google Safe Browsing, and AbuseIPDB under{" "}
                <button
                  type="button"
                  onClick={() => setSubTab("keys")}
                  className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                >
                  API Keys &amp; Setup Guide
                </button>
                .
              </p>
              <button
                type="button"
                onClick={() => void runScan(false)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Scan Reputation Now
              </button>
            </div>
          )}

          {repReport && (
            <>
              {/* Hero Score & Breakdown */}
              <div className="rounded-xl border border-line bg-surface p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-center gap-4">
                    <div
                      className={`flex h-16 w-16 flex-col items-center justify-center rounded-xl border ${verdictStyles(repReport.verdict)}`}
                    >
                      <span className="font-mono text-2xl font-bold leading-none">
                        {repReport.score}
                      </span>
                      <span className="mt-1 text-[10px] font-semibold uppercase">
                        Grade {repReport.grade}
                      </span>
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded-full border px-2.5 py-0.5 text-xs font-bold ${verdictStyles(repReport.verdict)}`}
                        >
                          {repReport.verdict}
                        </span>
                        <span className="font-mono text-[11px] text-ink-muted">
                          Risk: {repReport.risk_level} · {repReport.latency_ms}ms
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-ink-secondary">
                        {repReport.domain_age_days !== null && (
                          <span>Domain age: {repReport.domain_age_days}d</span>
                        )}
                        {repReport.resolved_ips.length > 0 && (
                          <span className="font-mono">
                            IPs: {repReport.resolved_ips.join(", ")}
                          </span>
                        )}
                        {repReport.is_punycode && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                            Punycode (xn--)
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="space-y-2 border-t border-line pt-3">
                  {repReport.signals.map((sig, idx) => (
                    <div
                      key={idx}
                      className={`flex items-start justify-between gap-3 rounded-lg border px-3 py-2 text-xs ${
                        sig.severity === "critical" || sig.severity === "high"
                          ? "border-rose-500/35 bg-rose-500/10 text-rose-800 dark:text-rose-200"
                          : sig.severity === "medium" || sig.severity === "low"
                            ? "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                            : "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
                      }`}
                    >
                      <div>
                        <div className="font-semibold">
                          [{sig.source}] {sig.title}
                        </div>
                        <div className="mt-0.5 text-[11px] opacity-90">
                          {sig.detail}
                        </div>
                      </div>
                      {sig.score_delta !== 0 && (
                        <span className="shrink-0 font-mono text-[11px] font-bold">
                          {sig.score_delta}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Protective Security-DNS Filters */}
              <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
                <div className="text-xs font-semibold text-ink">
                  Protective Security-DNS Verdicts (Zero-Key)
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  {repReport.protective_dns.map((dns) => (
                    <div
                      key={dns.resolver_ip}
                      className={`rounded-lg border p-3 text-xs ${
                        dns.status === "blocked"
                          ? "border-rose-500/40 bg-rose-500/10"
                          : dns.status === "clean"
                            ? "border-emerald-500/30 bg-emerald-500/5"
                            : "border-line bg-surface-alt"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-ink">
                          {dns.resolver}
                        </span>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                            dns.status === "blocked"
                              ? "bg-rose-500/20 text-rose-700 dark:text-rose-300"
                              : dns.status === "clean"
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                : "bg-surface text-ink-muted"
                          }`}
                        >
                          {dns.status}
                        </span>
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-ink-muted">
                        {dns.resolver_ip} · {dns.latency_ms}ms
                      </div>
                      <div className="mt-1.5 text-[11px] text-ink-secondary">
                        {dns.detail}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Community Feeds */}
              <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
                <div className="text-xs font-semibold text-ink">
                  Open-Source Malware &amp; Phishing Feeds (Cached in SQLite)
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  {repReport.threat_feeds.map((feed) => (
                    <div
                      key={feed.feed}
                      className={`rounded-lg border p-3 text-xs ${
                        feed.status === "listed"
                          ? "border-rose-500/40 bg-rose-500/10"
                          : "border-line bg-surface-alt/60"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-ink">{feed.feed}</span>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                            feed.status === "listed"
                              ? "bg-rose-500/20 text-rose-700 dark:text-rose-300"
                              : feed.status === "clean"
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                : "bg-surface text-ink-muted"
                          }`}
                        >
                          {feed.status}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-ink-secondary">
                        {feed.detail}
                      </div>
                      {feed.feed_updated_at && (
                        <div className="mt-1 font-mono text-[10px] text-ink-muted">
                          Synced: {new Date(feed.feed_updated_at).toLocaleString()}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* BYOK Threat Intel 2x2 Grid */}
              <div className="grid gap-4 md:grid-cols-2">
                {/* VirusTotal */}
                <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">VirusTotal v3</span>
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                          repReport.virustotal.status === "malicious"
                            ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                            : repReport.virustotal.status === "clean"
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-surface-alt text-ink-muted"
                        }`}
                      >
                        {repReport.virustotal.status}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          void openExternalUrl(repReport.virustotal.portal_url)
                        }
                        title="Open in VirusTotal"
                        className="text-sky-600 hover:text-sky-500 dark:text-sky-400"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {!repReport.virustotal.configured ? (
                    <div className="space-y-2 rounded-lg border border-dashed border-line p-3 text-[11px] text-ink-muted">
                      <div>No VirusTotal API key saved yet.</div>
                      <button
                        type="button"
                        onClick={() => setSubTab("keys")}
                        className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                      >
                        Add Free VirusTotal API Key →
                      </button>
                    </div>
                  ) : repReport.virustotal.error ? (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300">
                      {repReport.virustotal.error}
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <div className="grid grid-cols-4 gap-2 text-center font-mono text-[11px]">
                        <div className="rounded bg-rose-500/10 p-1.5">
                          <div className="font-bold text-rose-700 dark:text-rose-300">
                            {repReport.virustotal.malicious}
                          </div>
                          <div className="text-[9px] text-ink-muted">Malicious</div>
                        </div>
                        <div className="rounded bg-amber-500/10 p-1.5">
                          <div className="font-bold text-amber-700 dark:text-amber-300">
                            {repReport.virustotal.suspicious}
                          </div>
                          <div className="text-[9px] text-ink-muted">Suspicious</div>
                        </div>
                        <div className="rounded bg-emerald-500/10 p-1.5">
                          <div className="font-bold text-emerald-700 dark:text-emerald-300">
                            {repReport.virustotal.harmless}
                          </div>
                          <div className="text-[9px] text-ink-muted">Harmless</div>
                        </div>
                        <div className="rounded bg-surface-alt p-1.5">
                          <div className="font-bold text-ink">
                            {repReport.virustotal.reputation ?? "—"}
                          </div>
                          <div className="text-[9px] text-ink-muted">Rep Score</div>
                        </div>
                      </div>
                      {repReport.virustotal.categories.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {repReport.virustotal.categories.map((c) => (
                            <span
                              key={c}
                              className="rounded border border-line bg-surface-alt px-1.5 py-0.5 text-[10px] text-ink-secondary"
                            >
                              {c}
                            </span>
                          ))}
                        </div>
                      )}
                      {repReport.virustotal.flagging_vendors.length > 0 && (
                        <div className="space-y-0.5 font-mono text-[10px] text-rose-700 dark:text-rose-300">
                          {repReport.virustotal.flagging_vendors.map((v, i) => (
                            <div key={i}>• {v}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Google Safe Browsing */}
                <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">
                      Google Safe Browsing v4
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                        repReport.google_safebrowsing.status === "malicious"
                          ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                          : repReport.google_safebrowsing.status === "clean"
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            : "bg-surface-alt text-ink-muted"
                      }`}
                    >
                      {repReport.google_safebrowsing.status}
                    </span>
                  </div>

                  {!repReport.google_safebrowsing.configured ? (
                    <div className="space-y-2 rounded-lg border border-dashed border-line p-3 text-[11px] text-ink-muted">
                      <div>No Google Safe Browsing API key saved yet.</div>
                      <button
                        type="button"
                        onClick={() => setSubTab("keys")}
                        className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                      >
                        Add Free Google Cloud API Key →
                      </button>
                    </div>
                  ) : repReport.google_safebrowsing.error ? (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300">
                      {repReport.google_safebrowsing.error}
                    </div>
                  ) : repReport.google_safebrowsing.threats.length === 0 ? (
                    <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-300">
                      <CheckCircle2 className="h-4 w-4" />
                      No Malware, Social Engineering, or Unwanted Software matches for HTTP/HTTPS origins.
                    </div>
                  ) : (
                    <div className="space-y-1.5 text-[11px] text-rose-700 dark:text-rose-300">
                      <div className="flex items-center gap-1.5 font-semibold">
                        <ShieldX className="h-4 w-4" />
                        Threats: {repReport.google_safebrowsing.threats.join(", ")}
                      </div>
                      {repReport.google_safebrowsing.matched_urls.map((u) => (
                        <div key={u} className="font-mono text-[10px]">
                          {u}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* AbuseIPDB */}
                <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">AbuseIPDB v2</span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                        repReport.abuseipdb.status === "malicious"
                          ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                          : repReport.abuseipdb.status === "caution"
                            ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            : repReport.abuseipdb.status === "clean"
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-surface-alt text-ink-muted"
                      }`}
                    >
                      {repReport.abuseipdb.status}
                    </span>
                  </div>

                  {!repReport.abuseipdb.configured ? (
                    <div className="space-y-2 rounded-lg border border-dashed border-line p-3 text-[11px] text-ink-muted">
                      <div>No AbuseIPDB API key saved yet.</div>
                      <button
                        type="button"
                        onClick={() => setSubTab("keys")}
                        className="font-semibold text-sky-600 hover:underline dark:text-sky-400"
                      >
                        Add Free AbuseIPDB API Key →
                      </button>
                    </div>
                  ) : repReport.abuseipdb.entries.length === 0 ? (
                    <div className="text-[11px] text-ink-muted">
                      {repReport.abuseipdb.error ?? "No public A records checked."}
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {repReport.abuseipdb.entries.map((entry) => (
                        <div
                          key={entry.ip}
                          className="rounded-lg border border-line bg-surface-alt p-2.5 text-[11px]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <button
                              type="button"
                              onClick={() => onDeepScanIp(entry.ip)}
                              className="inline-flex items-center gap-1 font-mono font-semibold text-sky-700 hover:underline dark:text-sky-300"
                            >
                              <Radar className="h-3 w-3" />
                              {entry.ip}
                            </button>
                            <span className="font-mono font-bold text-ink">
                              {entry.abuse_confidence_score}% confidence ·{" "}
                              {entry.total_reports} reports
                            </span>
                          </div>
                          {entry.error ? (
                            <div className="mt-1 text-amber-700 dark:text-amber-300">
                              {entry.error}
                            </div>
                          ) : (
                            <div className="mt-1 text-ink-muted">
                              {[entry.country_code, entry.isp, entry.usage_type]
                                .filter(Boolean)
                                .join(" · ")}
                              {entry.is_tor ? " · Tor Exit" : ""}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* urlscan.io */}
                <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">
                      urlscan.io Search{" "}
                      <span className="text-[10px] font-normal text-ink-muted">
                        ({repReport.urlscan.configured ? "API Key Active" : "Public Search"})
                      </span>
                    </span>
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                          repReport.urlscan.status === "malicious"
                            ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                            : repReport.urlscan.status === "clean"
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-surface-alt text-ink-muted"
                        }`}
                      >
                        {repReport.urlscan.status}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          void openExternalUrl(repReport.urlscan.portal_url)
                        }
                        title="Open in urlscan.io"
                        className="text-sky-600 hover:text-sky-500 dark:text-sky-400"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {repReport.urlscan.error ? (
                    <div className="text-[11px] text-amber-700 dark:text-amber-300">
                      <AlertTriangle className="mr-1 inline h-3.5 w-3.5" />
                      {repReport.urlscan.error}
                    </div>
                  ) : (
                    <div className="space-y-2 text-[11px] text-ink-secondary">
                      <div>
                        Total indexed scans:{" "}
                        <span className="font-mono font-bold text-ink">
                          {repReport.urlscan.total_scans}
                        </span>{" "}
                        · Malicious verdicts:{" "}
                        <span
                          className={`font-mono font-bold ${
                            repReport.urlscan.malicious_scans > 0
                              ? "text-rose-600 dark:text-rose-400"
                              : "text-emerald-600 dark:text-emerald-400"
                          }`}
                        >
                          {repReport.urlscan.malicious_scans}
                        </span>
                      </div>
                      {repReport.urlscan.tags.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {repReport.urlscan.tags.map((t) => (
                            <span
                              key={t}
                              className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-700 dark:text-rose-300"
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                      )}
                      {repReport.urlscan.recent_result_urls.length > 0 && (
                        <div className="space-y-1">
                          {repReport.urlscan.recent_result_urls.map((url) => (
                            <button
                              key={url}
                              type="button"
                              onClick={() => void openExternalUrl(url)}
                              className="flex items-center gap-1 truncate font-mono text-[10px] text-sky-600 hover:underline dark:text-sky-400"
                            >
                              <ExternalLink className="h-3 w-3 shrink-0" />
                              {url}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
