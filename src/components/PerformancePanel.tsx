import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Gauge,
  Info,
  Loader2,
  Play,
  Sparkles,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { getPerformanceHistory, runPerformanceAudit } from "../lib/api";
import type { PerfHistoryPoint, PerformanceAuditReport } from "../types/dns";

interface PerformancePanelProps {
  domain: string;
  initialReport?: PerformanceAuditReport;
  onResult: (report: PerformanceAuditReport) => void;
  onNotify: (msg: string) => void;
}

const PSI_KEY_STORAGE = "domain_tools_pagespeed_api_key_v1";

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function gradeBadgeClass(grade: string): string {
  switch (grade) {
    case "A":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    case "B":
      return "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300";
    case "C":
      return "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300";
    default:
      return "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  }
}

export function PerformancePanel({
  domain,
  initialReport,
  onResult,
  onNotify,
}: PerformancePanelProps) {
  const [report, setReport] = useState<PerformanceAuditReport | undefined>(
    initialReport,
  );
  const [history, setHistory] = useState<PerfHistoryPoint[]>([]);
  const [loading, setLoading] = useState(false);
  const [includePagespeed, setIncludePagespeed] = useState(false);
  const [apiKey, setApiKey] = useState(() => {
    try {
      return localStorage.getItem(PSI_KEY_STORAGE) ?? "";
    } catch {
      return "";
    }
  });

  useEffect(() => {
    setReport(initialReport);
  }, [initialReport, domain]);

  const loadHistory = useCallback(async (targetDomain: string) => {
    try {
      const pts = await getPerformanceHistory(targetDomain, 20);
      setHistory(pts);
    } catch {
      // Ignore outside Tauri
    }
  }, []);

  useEffect(() => {
    void loadHistory(domain);
  }, [domain, loadHistory]);

  const handleRun = async () => {
    if (!domain) return;
    setLoading(true);
    try {
      try {
        if (apiKey.trim()) {
          localStorage.setItem(PSI_KEY_STORAGE, apiKey.trim());
        } else {
          localStorage.removeItem(PSI_KEY_STORAGE);
        }
      } catch {
        // ignore storage errors
      }
      const res = await runPerformanceAudit(domain, includePagespeed, apiKey);
      setReport(res);
      onResult(res);
      await loadHistory(domain);
      if (res.error) {
        onNotify(`Performance audit error: ${res.error}`);
      } else {
        onNotify(
          `Performance audit for ${res.domain}: Grade ${res.grade} (${res.score}/100)`,
        );
      }
    } catch (err) {
      onNotify(`Performance audit failed: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header / Controls */}
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Gauge className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Performance, Asset Weight &amp; Core Web Vitals
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Measures HTML TTFB, compression, render-blocking scripts, top asset sizes, and optional Google PageSpeed Insights v5 (Mobile)
            </p>
          </div>
          <button
            type="button"
            onClick={handleRun}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            {report ? "Re-run Audit" : "Run Performance Audit"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-surface-alt/60 px-3 py-2 text-xs">
          <label className="inline-flex cursor-pointer items-center gap-2 text-ink-secondary">
            <input
              type="checkbox"
              checked={includePagespeed}
              onChange={(e) => setIncludePagespeed(e.target.checked)}
              className="accent-sky-500"
            />
            <span className="inline-flex items-center gap-1 font-medium text-ink">
              <Sparkles className="h-3.5 w-3.5 text-amber-500" />
              Include Google PageSpeed Insights v5 (Mobile)
            </span>
          </label>
          {includePagespeed && (
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder="Optional Google PSI API Key (blank = shared quota)"
              className="min-w-[260px] flex-1 rounded-md border border-line bg-surface px-2.5 py-1 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
          )}
        </div>
      </div>

      {report?.error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
          {report.error}
        </div>
      )}

      {!report ? (
        <div className="rounded-xl border border-dashed border-line bg-surface p-8 text-center text-xs text-ink-muted">
          Click <strong>Run Performance Audit</strong> above to analyze {domain}&rsquo;s TTFB, compression, render-blocking scripts, and external asset weights.
        </div>
      ) : (
        <>
          {/* KPI Summary */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[11px] font-medium text-ink-muted">
                Local Perf Score
              </div>
              <div className="mt-1.5 flex items-baseline gap-2">
                <span className="text-2xl font-bold text-ink">
                  {report.score}
                </span>
                <span className="text-xs text-ink-muted">/ 100</span>
                <span
                  className={`ml-auto rounded-md border px-2 py-0.5 font-mono text-xs font-bold ${gradeBadgeClass(report.grade)}`}
                >
                  {report.grade}
                </span>
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[11px] font-medium text-ink-muted">
                TTFB / Total Fetch
              </div>
              <div className="mt-1.5 text-xl font-semibold text-ink">
                {report.ttfb_ms} ms
              </div>
              <div className="text-[11px] text-ink-muted">
                Total: {report.total_fetch_ms} ms ({report.http_version})
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[11px] font-medium text-ink-muted">
                HTML Document
              </div>
              <div className="mt-1.5 text-xl font-semibold text-ink">
                {formatBytes(report.html_bytes)}
              </div>
              <div className="text-[11px] text-ink-muted">
                Encoding: {report.html_encoding ?? "none"}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[11px] font-medium text-ink-muted">
                Sampled Assets ({report.assets.length})
              </div>
              <div className="mt-1.5 text-xl font-semibold text-ink">
                {formatBytes(report.total_sampled_asset_bytes)}
              </div>
              <div className="text-[11px] text-ink-muted">
                {report.script_count} JS · {report.stylesheet_count} CSS ·{" "}
                {report.image_count} IMG
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[11px] font-medium text-ink-muted">
                Blocking &amp; Layout Risk
              </div>
              <div className="mt-1.5 text-xl font-semibold text-ink">
                {report.blocking_script_count} blocking JS
              </div>
              <div className="text-[11px] text-ink-muted">
                {report.images_missing_dimensions} img missing W/H
              </div>
            </div>
          </div>

          {/* Google PageSpeed Insights v5 Card */}
          {report.pagespeed && (
            <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-xs font-semibold text-ink">
                  <Sparkles className="h-3.5 w-3.5 text-amber-500" />
                  Google PageSpeed Insights (Mobile)
                </h3>
                <a
                  href={`https://pagespeed.web.dev/analysis?url=${encodeURIComponent(report.final_url || `https://${report.domain}`)}`}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-[11px] text-sky-600 hover:underline dark:text-sky-400"
                >
                  Open in PageSpeed Web
                  <ExternalLink className="h-3 w-3" />
                </a>
              </div>

              {report.pagespeed.error ? (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
                  PageSpeed Insights: {report.pagespeed.error}
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    {[
                      {
                        label: "Performance",
                        val: report.pagespeed.performance_score,
                      },
                      {
                        label: "Accessibility",
                        val: report.pagespeed.accessibility_score,
                      },
                      {
                        label: "Best Practices",
                        val: report.pagespeed.best_practices_score,
                      },
                      { label: "SEO", val: report.pagespeed.seo_score },
                    ].map((cat) => (
                      <div
                        key={cat.label}
                        className="rounded-lg border border-line bg-surface-alt/60 p-2.5 text-center"
                      >
                        <div className="text-[11px] text-ink-muted">
                          {cat.label}
                        </div>
                        <div
                          className={`mt-1 text-xl font-bold ${
                            (cat.val ?? 0) >= 90
                              ? "text-emerald-600 dark:text-emerald-400"
                              : (cat.val ?? 0) >= 50
                                ? "text-amber-600 dark:text-amber-400"
                                : "text-rose-600 dark:text-rose-400"
                          }`}
                        >
                          {cat.val ?? "—"}
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-6">
                    {[
                      {
                        label: "LCP",
                        val:
                          report.pagespeed.lcp_ms != null
                            ? `${(report.pagespeed.lcp_ms / 1000).toFixed(2)} s`
                            : "—",
                      },
                      {
                        label: "CLS",
                        val:
                          report.pagespeed.cls != null
                            ? report.pagespeed.cls.toFixed(3)
                            : "—",
                      },
                      {
                        label: "INP (CrUX)",
                        val:
                          report.pagespeed.inp_ms != null
                            ? `${Math.round(report.pagespeed.inp_ms)} ms`
                            : "—",
                      },
                      {
                        label: "FCP",
                        val:
                          report.pagespeed.fcp_ms != null
                            ? `${(report.pagespeed.fcp_ms / 1000).toFixed(2)} s`
                            : "—",
                      },
                      {
                        label: "TBT",
                        val:
                          report.pagespeed.tbt_ms != null
                            ? `${Math.round(report.pagespeed.tbt_ms)} ms`
                            : "—",
                      },
                      {
                        label: "Origin TTFB",
                        val:
                          report.pagespeed.ttfb_ms != null
                            ? `${Math.round(report.pagespeed.ttfb_ms)} ms`
                            : "—",
                      },
                    ].map((m) => (
                      <div
                        key={m.label}
                        className="rounded-lg border border-line bg-surface px-2.5 py-2"
                      >
                        <div className="text-[10px] font-medium text-ink-muted">
                          {m.label}
                        </div>
                        <div className="mt-0.5 font-mono text-xs font-semibold text-ink">
                          {m.val}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Findings */}
          <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5">
            <h3 className="text-xs font-semibold text-ink">
              Diagnostics &amp; Recommendations
            </h3>
            <div className="grid gap-2 sm:grid-cols-2">
              {report.findings.map((f) => (
                <div
                  key={f.id}
                  className="flex items-start gap-2.5 rounded-lg border border-line bg-surface-alt/40 p-2.5 text-xs"
                >
                  {f.severity === "pass" ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                  ) : f.severity === "warn" || f.severity === "fail" ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                  ) : (
                    <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
                  )}
                  <div>
                    <div className="font-medium text-ink">{f.title}</div>
                    <div className="mt-0.5 text-[11px] text-ink-muted">
                      {f.detail}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Sampled Asset Breakdown */}
          <div className="overflow-hidden rounded-xl border border-line bg-surface">
            <div className="border-b border-line bg-surface-alt px-4 py-2.5 text-xs font-semibold text-ink">
              Sampled External Assets (Top {report.assets.length} by Header Probe)
            </div>
            {report.assets.length === 0 ? (
              <div className="p-4 text-xs text-ink-muted">
                No external stylesheet, script, font, or image URLs were discovered in the HTML.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-surface-alt/50 text-[11px] text-ink-muted">
                    <tr>
                      <th className="px-3 py-2">Type</th>
                      <th className="px-3 py-2">Asset URL</th>
                      <th className="px-3 py-2 text-right">Size</th>
                      <th className="px-3 py-2">Encoding</th>
                      <th className="px-3 py-2">Cache-Control</th>
                      <th className="px-3 py-2">Flags</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {report.assets.map((asset) => (
                      <tr key={asset.url} className="hover:bg-surface-alt/40">
                        <td className="px-3 py-2 font-mono text-[11px] uppercase text-ink-secondary">
                          {asset.kind}
                        </td>
                        <td className="max-w-xs truncate px-3 py-2 font-mono text-[11px] text-ink">
                          {asset.url}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-[11px] text-ink">
                          {formatBytes(asset.size_bytes)}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-ink-muted">
                          {asset.content_encoding ?? "—"}
                        </td>
                        <td className="max-w-[180px] truncate px-3 py-2 font-mono text-[11px] text-ink-muted">
                          {asset.cache_control ?? "—"}
                        </td>
                        <td className="px-3 py-2">
                          {asset.render_blocking && (
                            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                              blocking
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* SQLite Trend History */}
          {history.length > 0 && (
            <div className="rounded-xl border border-line bg-surface p-4 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-ink">
                  Saved Audit History ({history.length} run{history.length === 1 ? "" : "s"})
                </span>
                <span className="text-[11px] text-ink-muted">
                  Stored locally in SQLite
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                {history.slice(-8).map((pt) => (
                  <div
                    key={pt.id}
                    className="rounded-lg border border-line bg-surface-alt/50 px-2.5 py-1.5 text-[11px]"
                  >
                    <div className="font-semibold text-ink">
                      Score {pt.score}/100 · {pt.ttfb_ms} ms
                    </div>
                    <div className="text-[10px] text-ink-muted">
                      {new Date(pt.checked_at).toLocaleString()}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
