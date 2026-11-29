import {
  AlertCircle,
  ExternalLink,
  FileCode2,
  MousePointerClick,
  RefreshCw,
  Search,
  TrendingUp,
} from "lucide-react";
import { useEffect, useState } from "react";
import {
  analyticsFetchGscReport,
  analyticsSaveGscSiteUrl,
} from "../lib/analyticsApi";
import type {
  AnalyticsDomainConfigSummary,
  GscReport,
} from "../types/analytics";

interface SearchConsoleTabProps {
  config: AnalyticsDomainConfigSummary;
  onNotify: (msg: string) => void;
}

export function SearchConsoleTab({ config, onNotify }: SearchConsoleTabProps) {
  const [days, setDays] = useState<number>(28);
  const [siteUrlInput, setSiteUrlInput] = useState<string>(
    config.gsc_site_url ?? "",
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<GscReport | null>(null);
  const [searchFilter, setSearchFilter] = useState("");

  useEffect(() => {
    setSiteUrlInput(config.gsc_site_url ?? "");
    setReport(null);
    setError(null);
  }, [config.domain, config.gsc_site_url]);

  const loadGsc = async (forceRefresh: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const res = await analyticsFetchGscReport(
        config.domain,
        days,
        siteUrlInput.trim() || null,
        forceRefresh,
      );
      setReport(res);
      if (res.site_url && !siteUrlInput) {
        setSiteUrlInput(res.site_url);
      }
      if (res.warning) {
        onNotify(`Loaded cached Search Console data (${res.warning})`);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadGsc(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [config.domain, days]);

  const filterLower = searchFilter.trim().toLowerCase();
  const filteredQueries = (report?.top_queries ?? []).filter((q) =>
    !filterLower ? true : q.query.toLowerCase().includes(filterLower),
  );
  const filteredPages = (report?.top_pages ?? []).filter((p) =>
    !filterLower ? true : p.page.toLowerCase().includes(filterLower),
  );

  const maxDailyClicks = Math.max(
    1,
    ...(report?.daily.map((d) => d.clicks) ?? [1]),
  );

  return (
    <div className="space-y-4">
      {/* Controls */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {[7, 28, 90].map((d) => (
              <button
                key={d}
                type="button"
                onClick={() => setDays(d)}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                  days === d
                    ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                    : "bg-surface-alt text-ink-muted hover:text-ink"
                }`}
              >
                Last {d} Days
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={siteUrlInput}
              onChange={(e) => setSiteUrlInput(e.target.value)}
              placeholder={`sc-domain:${config.domain} or https://${config.domain}/`}
              className="w-60 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                await analyticsSaveGscSiteUrl(
                  config.domain,
                  siteUrlInput.trim() || null,
                );
                void loadGsc(true);
              }}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              />
              {loading ? "Loading..." : "Refresh GSC"}
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-900 dark:text-amber-100">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
          <div>
            <div className="font-semibold">
              Google Search Console Access Required
            </div>
            <div className="mt-1">{error}</div>
            <div className="mt-1.5 text-[11px] opacity-90">
              Add <code className="font-mono">{config.client_email}</code> as a
              Restricted/Full user in{" "}
              <strong>Google Search Console → Settings → Users and permissions</strong>{" "}
              for <code className="font-mono">sc-domain:{config.domain}</code>{" "}
              or <code className="font-mono">https://{config.domain}/</code>.
            </div>
          </div>
        </div>
      )}

      {report && (
        <>
          {/* KPI Strip */}
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>Total Search Clicks</span>
                <MousePointerClick className="h-4 w-4 text-sky-500" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-ink">
                {report.total_clicks.toLocaleString()}
              </div>
              <div className="mt-1 font-mono text-[11px] text-ink-muted">
                {report.start_date} → {report.end_date}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>Total Impressions</span>
                <TrendingUp className="h-4 w-4 text-violet-500" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-ink">
                {report.total_impressions.toLocaleString()}
              </div>
              <div className="mt-1 text-[11px] text-ink-muted">
                Property: {report.site_url}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="text-xs text-ink-muted">Average CTR</div>
              <div className="mt-2 font-mono text-2xl font-bold text-emerald-600 dark:text-emerald-400">
                {(report.avg_ctr * 100).toFixed(2)}%
              </div>
              <div className="mt-1 text-[11px] text-ink-muted">
                {report.from_cache ? "Cached from SQLite" : "Fresh from Google API"}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="text-xs text-ink-muted">Average Position</div>
              <div className="mt-2 font-mono text-2xl font-bold text-amber-600 dark:text-amber-400">
                {report.avg_position.toFixed(1)}
              </div>
              <div className="mt-1 text-[11px] text-ink-muted">
                Across {report.top_queries.length} top queries
              </div>
            </div>
          </div>

          {/* Daily Trend Bar Strip */}
          {report.daily.length > 0 && (
            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="mb-2 flex items-center justify-between text-xs">
                <span className="font-semibold text-ink">
                  Daily Organic Clicks Trend
                </span>
                <span className="font-mono text-[11px] text-ink-muted">
                  Peak {maxDailyClicks} clicks/day
                </span>
              </div>
              <div className="flex h-28 items-end gap-1 overflow-x-auto">
                {report.daily.map((pt) => {
                  const pct = Math.max(
                    4,
                    Math.round((pt.clicks / maxDailyClicks) * 100),
                  );
                  return (
                    <div
                      key={pt.date}
                      title={`${pt.date}: ${pt.clicks} clicks, ${pt.impressions} impressions (pos ${pt.position.toFixed(1)})`}
                      className="flex min-w-[10px] flex-1 flex-col items-center justify-end"
                      style={{ height: "100%" }}
                    >
                      <div
                        className="w-full rounded-t bg-sky-500/80 hover:bg-sky-400"
                        style={{ height: `${pct}%` }}
                      />
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Filter */}
          <div className="relative max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-muted" />
            <input
              type="text"
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              placeholder="Filter queries or landing URLs..."
              className="w-full rounded-lg border border-line-strong bg-surface py-1.5 pl-8 pr-3 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
          </div>

          {/* Queries & Landing Pages Tables */}
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-line bg-surface">
              <div className="border-b border-line bg-surface-alt px-4 py-2.5 text-xs font-semibold text-ink">
                Top Search Queries ({filteredQueries.length})
              </div>
              <div className="max-h-80 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-surface-alt/60 text-[10px] uppercase text-ink-muted">
                    <tr>
                      <th className="px-3 py-2">Query</th>
                      <th className="px-2 py-2 text-right">Clicks</th>
                      <th className="px-2 py-2 text-right">Impr</th>
                      <th className="px-2 py-2 text-right">CTR</th>
                      <th className="px-3 py-2 text-right">Pos</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {filteredQueries.map((q) => (
                      <tr key={q.query} className="hover:bg-surface-alt/50">
                        <td className="max-w-[210px] truncate px-3 py-2 font-medium text-ink">
                          {q.query}
                        </td>
                        <td className="px-2 py-2 text-right font-mono font-semibold text-sky-600 dark:text-sky-400">
                          {q.clicks}
                        </td>
                        <td className="px-2 py-2 text-right font-mono text-ink-secondary">
                          {q.impressions}
                        </td>
                        <td className="px-2 py-2 text-right font-mono text-ink-muted">
                          {(q.ctr * 100).toFixed(1)}%
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-ink-muted">
                          {q.position.toFixed(1)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface">
              <div className="border-b border-line bg-surface-alt px-4 py-2.5 text-xs font-semibold text-ink">
                Top Landing Pages ({filteredPages.length})
              </div>
              <div className="max-h-80 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-surface-alt/60 text-[10px] uppercase text-ink-muted">
                    <tr>
                      <th className="px-3 py-2">Page URL</th>
                      <th className="px-2 py-2 text-right">Clicks</th>
                      <th className="px-2 py-2 text-right">Impr</th>
                      <th className="px-3 py-2 text-right">Pos</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {filteredPages.map((pg) => (
                      <tr key={pg.page} className="hover:bg-surface-alt/50">
                        <td
                          className="max-w-[230px] truncate px-3 py-2 font-mono text-[11px] text-ink"
                          title={pg.page}
                        >
                          {pg.page}
                        </td>
                        <td className="px-2 py-2 text-right font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                          {pg.clicks}
                        </td>
                        <td className="px-2 py-2 text-right font-mono text-ink-secondary">
                          {pg.impressions}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-ink-muted">
                          {pg.position.toFixed(1)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Sitemaps Table */}
          {report.sitemaps.length > 0 && (
            <div className="rounded-xl border border-line bg-surface">
              <div className="flex items-center gap-2 border-b border-line bg-surface-alt px-4 py-2.5 text-xs font-semibold text-ink">
                <FileCode2 className="h-3.5 w-3.5 text-emerald-500" />
                Submitted Sitemaps ({report.sitemaps.length})
              </div>
              <div className="divide-y divide-line">
                {report.sitemaps.map((sm) => (
                  <div
                    key={sm.path}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
                  >
                    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-ink">
                      <ExternalLink className="h-3 w-3 text-ink-muted" />
                      {sm.path}
                    </span>
                    <div className="flex items-center gap-3 font-mono text-[11px] text-ink-muted">
                      <span>{sm.errors} errors</span>
                      <span>{sm.warnings} warnings</span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                          sm.is_pending
                            ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        }`}
                      >
                        {sm.is_pending ? "Pending" : "Processed"}
                      </span>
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
