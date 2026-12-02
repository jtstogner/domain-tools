import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart3,
  Bell,
  Bookmark,
  CalendarClock,
  Command,
  Copy,
  Database,
  Globe2,
  ListChecks,
  Lock,
  Network,
  Radar,
  RefreshCw,
  Search,
  Webhook,
  Wrench,
} from "lucide-react";
import { useMemo, useState } from "react";
import { copyToClipboard } from "../lib/api";
import { listCachedReports } from "../lib/domainCache";
import { collectRenewalItems } from "../lib/icsExport";
import {
  filterAlertableDrifts,
  type WatchlistAlertEvent,
  type WatchlistEntry,
  type WatchlistSettings,
} from "../lib/watchlist";
import type {
  AnalyticsDomainConfigSummary,
  AnalyticsRealtimeSnapshot,
} from "../types/analytics";
import type { HistoryEntry, PublicIpInfo } from "../types/dns";

export interface HomeDashboardPanelProps {
  onInspectDomain: (domain: string) => void;
  onDeepScanIp: (ip: string) => void;
  onSwitchWorkspace: (
    ws:
      | "inspector"
      | "watchlist"
      | "analytics"
      | "ip-scan"
      | "bulk"
      | "monitor"
      | "utilities",
  ) => void;
  onOpenAnalyticsDomain: (domain: string) => void;
  watchlist: WatchlistEntry[];
  watchlistSettings?: WatchlistSettings;
  watchlistAlerts: WatchlistAlertEvent[];
  analyticsDomains: AnalyticsDomainConfigSummary[];
  analyticsSnapshots: Record<string, AnalyticsRealtimeSnapshot>;
  history: HistoryEntry[];
  cacheCount: number;
  onOpenCommandPalette: () => void;
  onOpenWebhooks: () => void;
  onOpenBackupSchedules?: () => void;
  publicIp?: PublicIpInfo | null;
  publicIpLoading?: boolean;
  onRefreshPublicIp?: () => void;
  onNotify?: (msg: string) => void;
}

function isIpInput(raw: string): boolean {
  const clean = raw.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
  if (clean.includes(":") && /^[0-9a-fA-F:]+$/.test(clean)) return true;
  return false;
}

export function HomeDashboardPanel({
  onInspectDomain,
  onDeepScanIp,
  onSwitchWorkspace,
  onOpenAnalyticsDomain,
  watchlist,
  watchlistSettings,
  watchlistAlerts,
  analyticsDomains,
  analyticsSnapshots,
  history,
  cacheCount,
  onOpenCommandPalette,
  onOpenWebhooks,
  onOpenBackupSchedules,
  publicIp,
  publicIpLoading,
  onRefreshPublicIp,
  onNotify,
}: HomeDashboardPanelProps) {
  const [omnibox, setOmnibox] = useState("");

  const renewals = useMemo(() => {
    const cached = listCachedReports();
    return collectRenewalItems(watchlist, cached);
  }, [watchlist]);

  const expiringSoon = useMemo(
    () => renewals.filter((r) => r.daysRemaining <= 30),
    [renewals],
  );

  const totalDrifts = useMemo(
    () =>
      watchlist.reduce(
        (sum, w) =>
          sum + filterAlertableDrifts(w.drifts, w, watchlistSettings).length,
        0,
      ),
    [watchlist, watchlistSettings],
  );

  const unreadAlerts = useMemo(
    () => watchlistAlerts.filter((a) => !a.read),
    [watchlistAlerts],
  );

  const liveGa4Total = useMemo(
    () =>
      Object.values(analyticsSnapshots).reduce(
        (sum, snap) => sum + (snap?.active_users ?? 0),
        0,
      ),
    [analyticsSnapshots],
  );

  const handleOmniboxSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = omnibox.trim();
    if (!clean) return;
    if (isIpInput(clean)) {
      onDeepScanIp(clean);
    } else {
      const normalized = clean
        .replace(/^https?:\/\//i, "")
        .replace(/\/.*$/, "")
        .toLowerCase();
      onInspectDomain(normalized);
    }
  };

  return (
    <div className="space-y-5">
      {/* Hero Omnibox */}
      <div className="rounded-xl border border-line bg-surface p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-ink">
              Domain Tools Command Center
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Jump directly to DNS inspection, IP deep scan, watchlist drift, renewals, or live GA4 traffic
            </p>
          </div>
          <div className="flex items-center gap-2">
            {onOpenBackupSchedules && (
              <button
                type="button"
                onClick={onOpenBackupSchedules}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
              >
                <CalendarClock className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                Backup &amp; Schedules
              </button>
            )}
            <button
              type="button"
              onClick={onOpenWebhooks}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
            >
              <Webhook className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
              Webhooks
            </button>
            <button
              type="button"
              onClick={onOpenCommandPalette}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
            >
              <Command className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
              Palette
              <span className="rounded bg-surface px-1 py-0.2 font-mono text-[10px] text-ink-muted">
                Ctrl+K
              </span>
            </button>
          </div>
        </div>

        <form onSubmit={handleOmniboxSubmit} className="mt-4 flex flex-wrap gap-2">
          <div className="relative min-w-[240px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-muted" />
            <input
              type="text"
              value={omnibox}
              onChange={(e) => setOmnibox(e.target.value)}
              placeholder="Enter any domain (example.com) or IPv4/IPv6 (1.1.1.1)..."
              className="w-full rounded-lg border border-line bg-surface-alt py-2 pl-9 pr-3 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
          >
            {isIpInput(omnibox) ? "Deep Scan IP" : "Inspect Domain"}
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </form>

        <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2.5 border-t border-line pt-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-ink-secondary">
              <Network className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
              My Public IP
            </span>

            {publicIp?.ipv4 && (
              <button
                type="button"
                onClick={() => {
                  if (!publicIp.ipv4) return;
                  void copyToClipboard(publicIp.ipv4);
                  onNotify?.(`Copied public IPv4 ${publicIp.ipv4}`);
                }}
                title="Copy public IPv4 address"
                className="inline-flex items-center gap-1.5 rounded-md border border-line bg-surface-alt px-2 py-0.5 font-mono text-[11px] font-medium text-ink transition hover:border-sky-500/40"
              >
                <span>{publicIp.ipv4}</span>
                <Copy className="h-3 w-3 text-ink-muted" />
              </button>
            )}

            {publicIp?.ipv6 && (
              <button
                type="button"
                onClick={() => {
                  if (!publicIp.ipv6) return;
                  void copyToClipboard(publicIp.ipv6);
                  onNotify?.(`Copied public IPv6 ${publicIp.ipv6}`);
                }}
                title="Copy public IPv6 address"
                className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-line bg-surface-alt px-2 py-0.5 font-mono text-[11px] font-medium text-ink transition hover:border-sky-500/40"
              >
                <span className="shrink-0 rounded bg-surface px-1 text-[9px] font-sans uppercase text-ink-muted">
                  IPv6
                </span>
                <span className="break-all text-left">{publicIp.ipv6}</span>
                <Copy className="h-3 w-3 shrink-0 text-ink-muted" />
              </button>
            )}

            {publicIp?.primary_ip ? (
              <span className="text-[11px] text-ink-muted">
                {[
                  publicIp.asn ? `AS${publicIp.asn}` : null,
                  publicIp.isp ?? publicIp.org,
                  [publicIp.city, publicIp.region, publicIp.country_code || publicIp.country]
                    .filter(Boolean)
                    .join(", "),
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            ) : (
              <span className="text-[11px] text-ink-muted">
                {publicIpLoading
                  ? "Detecting your public IP..."
                  : publicIp?.error ?? "Unable to detect public IP"}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {publicIp?.primary_ip && (
              <button
                type="button"
                onClick={() => onDeepScanIp(publicIp.primary_ip!)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary transition hover:border-sky-500/40 hover:text-ink"
              >
                <Radar className="h-3 w-3 text-sky-600 dark:text-sky-400" />
                Deep Scan My IP
              </button>
            )}
            {onRefreshPublicIp && (
              <button
                type="button"
                onClick={onRefreshPublicIp}
                disabled={publicIpLoading}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary transition hover:border-sky-500/40 hover:text-ink disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3 w-3 ${publicIpLoading ? "animate-spin" : ""}`}
                />
                Refresh
              </button>
            )}
          </div>
        </div>
      </div>

      {/* 4 KPI Cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={() => onSwitchWorkspace("watchlist")}
          className="rounded-xl border border-line bg-surface p-4 text-left transition hover:border-sky-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-ink-muted">
            <span>Watched Domains</span>
            <Bookmark className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-ink">
            {watchlist.length}
          </div>
          <div className="mt-0.5 text-[11px] text-ink-muted">
            {totalDrifts > 0
              ? `${totalDrifts} active drift finding(s)`
              : "All watched snapshots clean"}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onSwitchWorkspace("analytics")}
          className="rounded-xl border border-line bg-surface p-4 text-left transition hover:border-sky-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-ink-muted">
            <span>Live GA4 Visitors</span>
            <BarChart3 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-ink">
            {liveGa4Total}
          </div>
          <div className="mt-0.5 text-[11px] text-ink-muted">
            Across {analyticsDomains.length} configured site(s)
          </div>
        </button>

        <button
          type="button"
          onClick={() => onSwitchWorkspace("watchlist")}
          className="rounded-xl border border-line bg-surface p-4 text-left transition hover:border-sky-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-ink-muted">
            <span>Expiring Within 30d</span>
            <CalendarClock className="h-4 w-4 text-amber-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-ink">
            {expiringSoon.length}
          </div>
          <div className="mt-0.5 text-[11px] text-ink-muted">
            {renewals.length} tracked SSL &amp; domain expiry dates
          </div>
        </button>

        <button
          type="button"
          onClick={() => onSwitchWorkspace("watchlist")}
          className="rounded-xl border border-line bg-surface p-4 text-left transition hover:border-sky-500/40"
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-ink-muted">
            <span>Unread Alerts &amp; Cache</span>
            <Bell className="h-4 w-4 text-violet-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-ink">
            {unreadAlerts.length}
          </div>
          <div className="mt-0.5 text-[11px] text-ink-muted">
            {cacheCount} cached domain report(s)
          </div>
        </button>
      </div>

      {/* Live GA4 Strip */}
      {analyticsDomains.length > 0 && (
        <div className="rounded-xl border border-line bg-surface p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Activity className="h-3.5 w-3.5 text-emerald-500" />
              Live Analytics Sites
            </h3>
            <button
              type="button"
              onClick={() => onSwitchWorkspace("analytics")}
              className="text-[11px] text-sky-600 hover:underline dark:text-sky-400"
            >
              Open Analytics →
            </button>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {analyticsDomains.map((d) => {
              const snap = analyticsSnapshots[d.domain];
              return (
                <button
                  key={d.domain}
                  type="button"
                  onClick={() => onOpenAnalyticsDomain(d.domain)}
                  className="flex items-center justify-between rounded-lg border border-line bg-surface-alt/60 px-3 py-2 text-left transition hover:border-sky-500/40"
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-ink">
                      {d.display_name || d.domain}
                    </div>
                    <div className="truncate font-mono text-[10px] text-ink-muted">
                      {d.domain}
                    </div>
                  </div>
                  <div className="ml-2 text-right">
                    <div className="font-mono text-sm font-bold text-emerald-600 dark:text-emerald-400">
                      {snap?.active_users ?? 0}
                    </div>
                    <div className="text-[9px] uppercase text-ink-muted">
                      live
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Upcoming Expirations & Recent Alerts */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-line bg-surface p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Lock className="h-3.5 w-3.5 text-amber-500" />
              Upcoming SSL &amp; Domain Expirations
            </h3>
            <button
              type="button"
              onClick={() => onSwitchWorkspace("watchlist")}
              className="text-[11px] text-sky-600 hover:underline dark:text-sky-400"
            >
              Calendar →
            </button>
          </div>
          {renewals.length === 0 ? (
            <div className="rounded-lg border border-dashed border-line p-4 text-center text-xs text-ink-muted">
              Inspect or watch domains to track upcoming TLS certificate and domain registration expirations.
            </div>
          ) : (
            <div className="space-y-1.5">
              {renewals.slice(0, 6).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onInspectDomain(item.domain)}
                  className="flex w-full items-center justify-between rounded-lg border border-line bg-surface-alt/40 px-3 py-2 text-left text-xs hover:border-sky-500/40"
                >
                  <div className="min-w-0">
                    <span className="font-medium text-ink">{item.domain}</span>
                    <span className="ml-2 rounded bg-surface px-1.5 py-0.5 text-[10px] uppercase text-ink-muted">
                      {item.kind === "ssl" ? "SSL" : "WHOIS"}
                    </span>
                  </div>
                  <span
                    className={`font-mono text-[11px] font-semibold ${
                      item.daysRemaining <= 14
                        ? "text-rose-600 dark:text-rose-400"
                        : item.daysRemaining <= 30
                          ? "text-amber-600 dark:text-amber-400"
                          : "text-emerald-600 dark:text-emerald-400"
                    }`}
                  >
                    {item.daysRemaining}d · {item.dateKey}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-line bg-surface p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-ink">
              <AlertTriangle className="h-3.5 w-3.5 text-amber-500" />
              Recent Watchlist Alerts
            </h3>
            <button
              type="button"
              onClick={() => onSwitchWorkspace("watchlist")}
              className="text-[11px] text-sky-600 hover:underline dark:text-sky-400"
            >
              Manage →
            </button>
          </div>
          {watchlistAlerts.length === 0 ? (
            <div className="rounded-lg border border-dashed border-line p-4 text-center text-xs text-ink-muted">
              No configuration drift alerts recorded yet.
            </div>
          ) : (
            <div className="space-y-1.5">
              {watchlistAlerts.slice(0, 5).map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => onInspectDomain(alert.domain)}
                  className="flex w-full items-start justify-between gap-2 rounded-lg border border-line bg-surface-alt/40 px-3 py-2 text-left text-xs hover:border-sky-500/40"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono font-semibold text-ink">
                        {alert.domain}
                      </span>
                      {!alert.read && (
                        <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                      )}
                    </div>
                    <div className="truncate text-[11px] text-ink-muted">
                      {alert.drifts[0]?.message ?? "Configuration drift"}
                    </div>
                  </div>
                  <span className="shrink-0 text-[10px] text-ink-muted">
                    {new Date(alert.detectedAt).toLocaleDateString()}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Lookups + Workspace Shortcuts */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-xl border border-line bg-surface p-4">
          <div className="mb-2.5 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-ink">
              <Database className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
              Recent Domain Lookups
            </h3>
          </div>
          {history.length === 0 ? (
            <div className="text-xs text-ink-muted">
              Run your first lookup from the Omnibox above.
            </div>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {history.slice(0, 14).map((h) => (
                <button
                  key={h.domain}
                  type="button"
                  onClick={() => onInspectDomain(h.domain)}
                  className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink"
                >
                  <Globe2 className="h-3 w-3 text-sky-600 dark:text-sky-400" />
                  {h.domain}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-line bg-surface p-4">
          <h3 className="mb-2.5 text-xs font-semibold text-ink">
            Quick Workspace Launchers
          </h3>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {(
              [
                ["inspector", "Domain Inspector", Globe2],
                ["ip-scan", "IP Deep Scan", Radar],
                ["bulk", "Bulk & Compare", ListChecks],
                ["watchlist", "Fleet & Watchlist", Bookmark],
                ["analytics", "GA4 & GSC", BarChart3],
                ["utilities", "Utilities", Wrench],
              ] as const
            ).map(([wsId, label, Icon]) => (
              <button
                key={wsId}
                type="button"
                onClick={() => onSwitchWorkspace(wsId)}
                className="flex items-center gap-2 rounded-lg border border-line bg-surface-alt/60 px-3 py-2 text-xs font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
              >
                <Icon className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
