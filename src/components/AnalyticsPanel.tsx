import {
  Activity,
  AlertCircle,
  BarChart3,
  Bell,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Database,
  Download,
  ExternalLink,
  FileJson,
  Flag,
  Globe2,
  KeyRound,
  Laptop,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Smartphone,
  Star,
  Tablet,
  Trash2,
  Upload,
  UserCheck,
  UserPlus,
  Users,
  Volume2,
  VolumeX,
} from "lucide-react";
import { type ChangeEvent, useEffect, useMemo, useRef, useState } from "react";
import {
  analyticsClearAlerts,
  analyticsDeleteDomain,
  analyticsFetchDailyActivity,
  analyticsSaveDomain,
  analyticsSetFlaggedPages,
  analyticsTestConnection,
  formatDailyActivityCsv,
  formatEngagement,
  formatVisitorLocationLabel,
  playFlaggedPageChime,
  playNewVisitorChime,
  playReturningVisitorChime,
} from "../lib/analyticsApi";
import { saveExport } from "../lib/api";
import {
  getSystemNotificationPermission,
  loadSystemNotificationPrefs,
  requestSystemNotificationPermission,
  saveSystemNotificationPrefs,
  sendNativeNotification,
  SYSTEM_NOTIF_PREFS_EVENT,
  type SystemNotificationPermission,
  type SystemNotificationPrefs,
} from "../lib/notifications";
import type {
  AnalyticsAlertRecord,
  AnalyticsConnectionTestResult,
  AnalyticsDailyActivityResponse,
  AnalyticsDailySummaryRow,
  AnalyticsDateRange,
  AnalyticsDomainConfigSummary,
  AnalyticsRealtimeSnapshot,
  AnalyticsVisitorProfile,
} from "../types/analytics";
import { AnalyticsGeoMap } from "./AnalyticsGeoMap";
import { SearchConsoleTab } from "./SearchConsoleTab";

type AnalyticsSubTab = "live" | "daily" | "gsc" | "alerts" | "settings";
type VisitorFilter = "all" | "live" | "new" | "returning";
type DailyViewMode = "visitors" | "pages";

interface AnalyticsPanelProps {
  domains: AnalyticsDomainConfigSummary[];
  selectedDomain: string | null;
  onSelectDomain: (domain: string) => void;
  lockedDomain?: string;
  snapshotsByDomain: Record<string, AnalyticsRealtimeSnapshot>;
  pollingEnabled: boolean;
  onTogglePolling: () => void;
  syncingAll: boolean;
  onSyncAll: () => void;
  onPollDomainNow: (domain: string, forceRefresh?: boolean) => Promise<void>;
  onDomainsChanged: () => Promise<void>;
  alerts: AnalyticsAlertRecord[];
  onRefreshAlerts: () => Promise<void>;
  onOpenInInspector?: (domain: string) => void;
  onNotify: (message: string) => void;
}

const DATE_RANGE_OPTIONS: { id: AnalyticsDateRange; label: string }[] = [
  { id: "today", label: "Today" },
  { id: "yesterday", label: "Yesterday" },
  { id: "7daysAgo", label: "7 Days" },
  { id: "30daysAgo", label: "30 Days" },
  { id: "all", label: "All Saved" },
];

function formatRelativeIso(iso: string | null): string {
  if (!iso) return "Never";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return new Date(ts).toLocaleDateString();
}

function DailyTrendChart({ rows }: { rows: AnalyticsDailySummaryRow[] }) {
  if (rows.length === 0) return null;
  const recent = rows.slice(-14);
  const maxVisitors = Math.max(
    1,
    ...recent.map((r) => r.new_visitors + r.returning_visitors),
  );

  return (
    <div className="rounded-xl border border-line bg-surface p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <BarChart3 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          <span className="text-xs font-semibold text-ink">
            Saved Daily Visitor Trend (SQLite)
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-ink-muted">
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
            New
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2.5 w-2.5 rounded-sm bg-orange-500" />
            Returning
          </span>
        </div>
      </div>

      <div className="flex h-36 items-end gap-2 overflow-x-auto pb-1">
        {recent.map((row) => {
          const total = row.new_visitors + row.returning_visitors;
          const totalPct = Math.max(4, Math.round((total / maxVisitors) * 100));
          const newPct = total > 0 ? (row.new_visitors / total) * 100 : 0;
          const retPct = total > 0 ? 100 - newPct : 0;
          const shortDate = row.activity_date.slice(5);
          return (
            <div
              key={row.activity_date}
              className="flex min-w-[44px] flex-1 flex-col items-center gap-1"
              title={`${row.activity_date}: ${row.new_visitors} new, ${row.returning_visitors} returning (${row.total_views} views)`}
            >
              <span className="font-mono text-[10px] font-semibold text-ink-secondary">
                {total}
              </span>
              <div className="flex h-24 w-full max-w-[34px] items-end justify-center rounded-md bg-surface-alt/70 p-0.5">
                <div
                  className="flex w-full flex-col overflow-hidden rounded-sm"
                  style={{ height: `${totalPct}%` }}
                >
                  {row.returning_visitors > 0 && (
                    <div
                      className="w-full bg-orange-500"
                      style={{ height: `${retPct}%` }}
                    />
                  )}
                  {row.new_visitors > 0 && (
                    <div
                      className="w-full bg-emerald-500"
                      style={{ height: `${newPct}%` }}
                    />
                  )}
                </div>
              </div>
              <span className="font-mono text-[10px] text-ink-muted">
                {shortDate}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function AnalyticsPanel({
  domains,
  selectedDomain,
  onSelectDomain,
  lockedDomain,
  snapshotsByDomain,
  pollingEnabled,
  onTogglePolling,
  syncingAll,
  onSyncAll,
  onPollDomainNow,
  onDomainsChanged,
  alerts,
  onRefreshAlerts,
  onOpenInInspector,
  onNotify,
}: AnalyticsPanelProps) {
  const effectiveDomain = useMemo(() => {
    if (lockedDomain) {
      return (
        domains.find(
          (d) => d.domain.toLowerCase() === lockedDomain.toLowerCase(),
        )?.domain ?? lockedDomain
      );
    }
    return (
      selectedDomain &&
      domains.some((d) => d.domain.toLowerCase() === selectedDomain.toLowerCase())
        ? selectedDomain
        : domains[0]?.domain ?? null
    );
  }, [lockedDomain, selectedDomain, domains]);

  const activeConfig = useMemo(
    () =>
      effectiveDomain
        ? domains.find(
            (d) => d.domain.toLowerCase() === effectiveDomain.toLowerCase(),
          ) ?? null
        : null,
    [domains, effectiveDomain],
  );

  const [subTab, setSubTab] = useState<AnalyticsSubTab>(() =>
    domains.length === 0 && !lockedDomain ? "settings" : "live",
  );
  const [pollingNow, setPollingNow] = useState(false);

  // Daily Activity state
  const [dateRange, setDateRange] = useState<AnalyticsDateRange>("today");
  const [visitorFilter, setVisitorFilter] = useState<VisitorFilter>("all");
  const [dailyViewMode, setDailyViewMode] = useState<DailyViewMode>("visitors");
  const [dailySearch, setDailySearch] = useState("");
  const [dailyLoading, setDailyLoading] = useState(false);
  const [dailyData, setDailyData] =
    useState<AnalyticsDailyActivityResponse | null>(null);
  const [expandedVisitors, setExpandedVisitors] = useState<Set<string>>(
    () => new Set(),
  );

  // Alerts & Flagged pages state
  const [newFlagInput, setNewFlagInput] = useState("");
  const [alertsScopeAll, setAlertsScopeAll] = useState(false);
  const [sysNotifPrefs, setSysNotifPrefs] = useState<SystemNotificationPrefs>(
    loadSystemNotificationPrefs,
  );
  const [sysNotifPerm, setSysNotifPerm] =
    useState<SystemNotificationPermission>("default");

  useEffect(() => {
    let active = true;
    void getSystemNotificationPermission().then((perm) => {
      if (active) setSysNotifPerm(perm);
    });
    const onPrefsChanged = () => {
      setSysNotifPrefs(loadSystemNotificationPrefs());
    };
    window.addEventListener(SYSTEM_NOTIF_PREFS_EVENT, onPrefsChanged);
    return () => {
      active = false;
      window.removeEventListener(SYSTEM_NOTIF_PREFS_EVENT, onPrefsChanged);
    };
  }, []);

  const updateSysNotifPrefs = (next: SystemNotificationPrefs) => {
    setSysNotifPrefs(next);
    saveSystemNotificationPrefs(next);
  };

  // Settings form state
  const [editingOriginalDomain, setEditingOriginalDomain] = useState<
    string | null
  >(null);
  const [formDomain, setFormDomain] = useState(lockedDomain ?? "");
  const [formPropertyId, setFormPropertyId] = useState("");
  const [formDisplayName, setFormDisplayName] = useState("");
  const [formCredentialsJson, setFormCredentialsJson] = useState("");
  const [formEnabled, setFormEnabled] = useState(true);
  const [formPollSeconds, setFormPollSeconds] = useState(20);
  const [formDailyMinutes, setFormDailyMinutes] = useState(15);
  const [formSoundAlerts, setFormSoundAlerts] = useState(true);
  const [deleteWithHistory, setDeleteWithHistory] = useState(false);
  const [testingConn, setTestingConn] = useState(false);
  const [testResult, setTestResult] =
    useState<AnalyticsConnectionTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const activeSnapshot = activeConfig
    ? snapshotsByDomain[activeConfig.domain] ?? null
    : null;

  // Populate settings form when lockedDomain has no config yet
  useEffect(() => {
    if (lockedDomain && !activeConfig && !editingOriginalDomain) {
      setFormDomain(lockedDomain);
    }
  }, [lockedDomain, activeConfig, editingOriginalDomain]);

  // Load daily activity from SQLite + GA4 whenever switching to Daily tab or changing domain/dateRange
  const loadDailyActivity = async (forceRefresh: boolean) => {
    if (!activeConfig) return;
    setDailyLoading(true);
    try {
      const resp = await analyticsFetchDailyActivity(
        activeConfig.domain,
        dateRange,
        forceRefresh,
      );
      setDailyData(resp);
      if (forceRefresh) {
        await onDomainsChanged();
      }
    } catch (err) {
      onNotify(`Daily activity load failed: ${String(err)}`);
    } finally {
      setDailyLoading(false);
    }
  };

  useEffect(() => {
    if (subTab === "daily" && activeConfig) {
      void loadDailyActivity(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab, activeConfig?.domain, dateRange]);

  const startNewDomainForm = (prefillDomain = "") => {
    setEditingOriginalDomain(null);
    setFormDomain(prefillDomain);
    setFormPropertyId("");
    setFormDisplayName("");
    setFormCredentialsJson("");
    setFormEnabled(true);
    setFormPollSeconds(20);
    setFormDailyMinutes(15);
    setFormSoundAlerts(true);
    setTestResult(null);
    setTestError(null);
    setSettingsError(null);
  };

  const loadDomainIntoForm = (cfg: AnalyticsDomainConfigSummary) => {
    setEditingOriginalDomain(cfg.domain);
    setFormDomain(cfg.domain);
    setFormPropertyId(cfg.property_id);
    setFormDisplayName(cfg.display_name);
    setFormCredentialsJson("");
    setFormEnabled(cfg.enabled);
    setFormPollSeconds(cfg.poll_interval_seconds);
    setFormDailyMinutes(cfg.daily_sync_minutes);
    setFormSoundAlerts(cfg.sound_alerts);
    setTestResult(null);
    setTestError(null);
    setSettingsError(null);
  };

  const handleJsonFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      setFormCredentialsJson(text);
      onNotify(`Loaded ${file.name}`);
    };
    reader.readAsText(file);
    e.target.value = "";
  };

  const handleTestConnection = async () => {
    setTestingConn(true);
    setTestResult(null);
    setTestError(null);
    try {
      const res = await analyticsTestConnection(
        formDomain.trim() || "domain.local",
        formPropertyId.trim(),
        formCredentialsJson.trim(),
      );
      setTestResult(res);
      onNotify(res.message);
    } catch (err) {
      setTestError(String(err));
    } finally {
      setTestingConn(false);
    }
  };

  const handleSaveSettings = async () => {
    setSavingSettings(true);
    setSettingsError(null);
    try {
      const saved = await analyticsSaveDomain({
        domain: formDomain.trim(),
        property_id: formPropertyId.trim(),
        display_name: formDisplayName.trim() || null,
        credentials_json: formCredentialsJson.trim(),
        enabled: formEnabled,
        poll_interval_seconds: Math.max(5, Math.min(3600, formPollSeconds)),
        daily_sync_minutes: Math.max(1, Math.min(1440, formDailyMinutes)),
        sound_alerts: formSoundAlerts,
      });
      await onDomainsChanged();
      onSelectDomain(saved.domain);
      setEditingOriginalDomain(saved.domain);
      setFormCredentialsJson("");
      onNotify(`Saved analytics config for ${saved.domain}`);
      // Kick off an immediate poll & initial daily sync in the background
      void onPollDomainNow(saved.domain, true);
      setSubTab("live");
    } catch (err) {
      setSettingsError(String(err));
    } finally {
      setSavingSettings(false);
    }
  };

  const handleDeleteDomain = async (domainToDelete: string) => {
    try {
      await analyticsDeleteDomain(domainToDelete, deleteWithHistory);
      await onDomainsChanged();
      await onRefreshAlerts();
      if (editingOriginalDomain === domainToDelete) {
        startNewDomainForm(lockedDomain ?? "");
      }
      onNotify(
        `Removed ${domainToDelete}${deleteWithHistory ? " & history" : ""}`,
      );
    } catch (err) {
      onNotify(`Delete failed: ${String(err)}`);
    }
  };

  const handleToggleFlagPage = async (pageTitle: string) => {
    if (!activeConfig) return;
    const clean = pageTitle.trim();
    if (!clean) return;
    const exists = activeConfig.flagged_pages.some(
      (p) => p.toLowerCase() === clean.toLowerCase(),
    );
    const nextPages = exists
      ? activeConfig.flagged_pages.filter(
          (p) => p.toLowerCase() !== clean.toLowerCase(),
        )
      : [...activeConfig.flagged_pages, clean];
    try {
      await analyticsSetFlaggedPages(activeConfig.domain, nextPages);
      await onDomainsChanged();
      onNotify(
        exists
          ? `Unflagged "${clean}"`
          : `Flagged "${clean}" for arrival alerts`,
      );
    } catch (err) {
      onNotify(`Failed updating flagged pages: ${String(err)}`);
    }
  };

  const handleAddCustomFlag = async () => {
    const clean = newFlagInput.trim();
    if (!clean || !activeConfig) return;
    setNewFlagInput("");
    if (
      activeConfig.flagged_pages.some(
        (p) => p.toLowerCase() === clean.toLowerCase(),
      )
    ) {
      return;
    }
    try {
      await analyticsSetFlaggedPages(activeConfig.domain, [
        ...activeConfig.flagged_pages,
        clean,
      ]);
      await onDomainsChanged();
      onNotify(`Flagged "${clean}"`);
    } catch (err) {
      onNotify(`Failed saving flag: ${String(err)}`);
    }
  };

  const filteredProfiles = useMemo(() => {
    const list = dailyData?.profiles ?? [];
    const q = dailySearch.trim().toLowerCase();
    return list.filter((p) => {
      if (visitorFilter === "live" && !p.is_live_now) return false;
      if (visitorFilter === "new" && p.user_type !== "new") return false;
      if (visitorFilter === "returning" && p.user_type !== "returning")
        return false;
      if (!q) return true;
      const loc = `${p.city} ${p.country_id}`.toLowerCase();
      const dev = `${p.device_category} ${p.operating_system}`.toLowerCase();
      const pages = p.steps
        .map((s) => `${s.page_title} ${s.short_page} ${s.page_path}`)
        .join(" ")
        .toLowerCase();
      return loc.includes(q) || dev.includes(q) || pages.includes(q);
    });
  }, [dailyData, visitorFilter, dailySearch]);

  const dailyCounts = useMemo(() => {
    const list = dailyData?.profiles ?? [];
    let newCount = 0;
    let retCount = 0;
    let liveCount = 0;
    let views = 0;
    let engagementSec = 0;
    for (const p of list) {
      if (p.user_type === "returning") retCount += p.active_users;
      else newCount += p.active_users;
      if (p.is_live_now) liveCount += 1;
      views += p.total_views;
      engagementSec += p.total_engagement_seconds;
    }
    return {
      cohorts: list.length,
      newUsers: newCount,
      returningUsers: retCount,
      liveCohorts: liveCount,
      views,
      engagementSec,
    };
  }, [dailyData]);

  // Aggregate By Page view from filtered profiles
  const aggregatedPages = useMemo(() => {
    const map = new Map<
      string,
      {
        key: string;
        title: string;
        path: string;
        views: number;
        events: number;
        engagement: number;
        visitors: AnalyticsVisitorProfile[];
      }
    >();
    for (const prof of filteredProfiles) {
      for (const step of prof.steps) {
        const label = step.short_page || step.page_title || step.page_path;
        const mapKey = `${label}|${step.page_path}`;
        let entry = map.get(mapKey);
        if (!entry) {
          entry = {
            key: mapKey,
            title: label,
            path: step.page_path,
            views: 0,
            events: 0,
            engagement: 0,
            visitors: [],
          };
          map.set(mapKey, entry);
        }
        entry.views += step.views;
        entry.events += step.events;
        entry.engagement += step.engagement_seconds;
        if (!entry.visitors.some((v) => v.visitor_id === prof.visitor_id)) {
          entry.visitors.push(prof);
        }
      }
    }
    return Array.from(map.values()).sort((a, b) => b.views - a.views);
  }, [filteredProfiles]);

  // Quick-flag candidates gathered from live snapshot + daily pages
  const suggestedFlagPages = useMemo(() => {
    const set = new Set<string>();
    for (const tp of activeSnapshot?.top_pages ?? []) {
      const label = (tp.short_page || tp.page_title).trim();
      if (label) set.add(label);
    }
    for (const prof of dailyData?.profiles ?? []) {
      for (const st of prof.steps) {
        const label = (st.short_page || st.page_title).trim();
        if (label) set.add(label);
      }
    }
    return Array.from(set).slice(0, 24);
  }, [activeSnapshot, dailyData]);

  const visibleAlerts = useMemo(() => {
    if (alertsScopeAll || !activeConfig) return alerts;
    return alerts.filter(
      (a) => a.domain.toLowerCase() === activeConfig.domain.toLowerCase(),
    );
  }, [alerts, alertsScopeAll, activeConfig]);

  const deviceEntries = useMemo(() => {
    const map = activeSnapshot?.by_device ?? {};
    const total = Object.values(map).reduce((a, b) => a + b, 0);
    return {
      total,
      items: Object.entries(map).sort((a, b) => b[1] - a[1]),
    };
  }, [activeSnapshot]);

  const handleExportCsv = async () => {
    if (!dailyData || dailyData.profiles.length === 0) return;
    const csv = formatDailyActivityCsv(dailyData.profiles);
    const saved = await saveExport(
      `${dailyData.domain}-analytics-${dailyData.start_date}.csv`,
      "csv",
      csv,
    );
    if (saved) onNotify("Saved analytics CSV");
  };

  const handleExportJson = async () => {
    if (!dailyData) return;
    const saved = await saveExport(
      `${dailyData.domain}-analytics-${dailyData.start_date}.json`,
      "json",
      JSON.stringify(dailyData, null, 2),
    );
    if (saved) onNotify("Saved analytics JSON");
  };

  const flaggedLower = useMemo(
    () =>
      new Set(
        (activeConfig?.flagged_pages ?? [])
          .map((p) => p.trim().toLowerCase())
          .filter(Boolean),
      ),
    [activeConfig],
  );

  return (
    <div className="space-y-4">
      {/* Top Bar: Title + Multi-Domain Switcher + Live Controls + Sub-Tabs */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 ring-1 ring-emerald-500/30">
              <BarChart3 className="h-4.5 w-4.5 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-ink">
                  Google Analytics 4 Reporting
                </h2>
                {activeConfig && (
                  <span className="rounded-full bg-surface-alt px-2 py-0.5 font-mono text-[11px] text-ink-secondary ring-1 ring-line">
                    Property {activeConfig.property_id}
                  </span>
                )}
                {activeSnapshot?.from_cache && (
                  <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
                    Cached snapshot
                  </span>
                )}
              </div>
              <p className="text-xs text-ink-muted">
                {activeConfig
                  ? `${activeConfig.display_name} • Service account: ${activeConfig.client_email}`
                  : lockedDomain
                    ? `Configure GA4 credentials for ${lockedDomain} to start live & daily visitor tracking.`
                    : "Track multiple domains with per-domain Google Service Account JSON & persistent SQLite history."}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {!lockedDomain && domains.length > 0 && (
              <select
                value={activeConfig?.domain ?? ""}
                onChange={(e) => onSelectDomain(e.target.value)}
                aria-label="Tracked GA4 Domain"
                className="rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink focus:border-sky-500 focus:outline-none"
              >
                {domains.map((d) => {
                  const snap = snapshotsByDomain[d.domain];
                  const activeStr = snap ? ` (${snap.active_users} live)` : "";
                  return (
                    <option key={d.domain} value={d.domain}>
                      {d.domain}
                      {activeStr}
                    </option>
                  );
                })}
              </select>
            )}

            {activeConfig && onOpenInInspector && !lockedDomain && (
              <button
                type="button"
                onClick={() => onOpenInInspector(activeConfig.domain)}
                className="inline-flex items-center gap-1 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Inspect Domain
              </button>
            )}

            {activeConfig && (
              <button
                type="button"
                disabled={pollingNow}
                onClick={async () => {
                  setPollingNow(true);
                  try {
                    await onPollDomainNow(activeConfig.domain, true);
                  } finally {
                    setPollingNow(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${pollingNow ? "animate-spin" : ""}`}
                />
                Poll Now
              </button>
            )}

            {domains.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={onTogglePolling}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                    pollingEnabled
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "border-line-strong bg-surface-alt text-ink-muted hover:text-ink"
                  }`}
                >
                  {pollingEnabled ? (
                    <Pause className="h-3.5 w-3.5" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {pollingEnabled ? "Live Poll On" : "Poll Paused"}
                </button>

                <button
                  type="button"
                  disabled={syncingAll}
                  onClick={onSyncAll}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
                >
                  <Database
                    className={`h-3.5 w-3.5 ${syncingAll ? "animate-pulse" : ""}`}
                  />
                  {syncingAll ? "Syncing..." : "Sync All Daily DB"}
                </button>
              </>
            )}
          </div>
        </div>

        {/* Sub-navigation */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
          <div className="flex flex-wrap items-center gap-1">
            {(
              [
                ["live", "Live & Map", Activity],
                ["daily", "Daily Activity", Users],
                ["gsc", "Search Console", Search],
                ["alerts", "Alerts & Flagged Pages", Bell],
                ["settings", "Settings & Auth JSON", Settings],
              ] as const
            ).map(([id, label, Icon]) => {
              const active = subTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setSubTab(id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                      : "text-ink-muted hover:bg-surface-alt hover:text-ink"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                  {id === "live" && activeSnapshot && (
                    <span className="rounded-full bg-emerald-500/20 px-1.5 py-0.2 font-mono text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
                      {activeSnapshot.active_users}
                    </span>
                  )}
                  {id === "alerts" && visibleAlerts.length > 0 && (
                    <span className="rounded-full bg-amber-500/20 px-1.5 py-0.2 font-mono text-[10px] font-bold text-amber-700 dark:text-amber-300">
                      {visibleAlerts.length}
                    </span>
                  )}
                  {id === "settings" && (
                    <span className="rounded-full bg-surface-alt px-1.5 py-0.2 font-mono text-[10px] text-ink-secondary">
                      {domains.length}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {activeConfig?.last_error && (
            <div className="flex items-center gap-1.5 text-[11px] text-rose-600 dark:text-rose-400">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              <span className="max-w-md truncate" title={activeConfig.last_error}>
                {activeConfig.last_error}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Empty / Unconfigured Domain CTA (for live/daily/alerts subtabs) */}
      {subTab !== "settings" && !activeConfig && (
        <div className="rounded-xl border border-dashed border-line bg-surface px-6 py-14 text-center">
          <KeyRound className="mx-auto h-10 w-10 text-ink-muted/60" />
          <h3 className="mt-3 text-base font-semibold text-ink">
            {lockedDomain
              ? `No GA4 configuration for ${lockedDomain}`
              : "No Domains Configured Yet"}
          </h3>
          <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-ink-muted">
            Paste a Google Service Account JSON file and numeric GA4 Property ID
            for each domain you want to track. Credentials and daily visitor
            activity are stored locally in SQLite.
          </p>
          <button
            type="button"
            onClick={() => {
              startNewDomainForm(lockedDomain ?? "");
              setSubTab("settings");
            }}
            className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
          >
            <Plus className="h-3.5 w-3.5" />
            {lockedDomain
              ? `Configure GA4 for ${lockedDomain}`
              : "Add Domain & Auth JSON"}
          </button>
        </div>
      )}

      {/* ================================================================ */}
      {/* TAB 1: LIVE & MAP                                                 */}
      {/* ================================================================ */}
      {subTab === "live" && activeConfig && (
        <div className="space-y-4">
          {/* KPI Cards */}
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>Active Users (30m)</span>
                <Activity className="h-4 w-4 text-emerald-500" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-ink">
                  {activeSnapshot?.active_users ?? "—"}
                </span>
                {activeSnapshot?.active_users_5m != null && (
                  <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                    {activeSnapshot.active_users_5m} in 5m
                  </span>
                )}
              </div>
              <div className="mt-1 text-[11px] text-ink-muted">
                Updated {formatRelativeIso(activeSnapshot?.fetched_at ?? null)}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>Live New vs Returning (30m)</span>
                <Users className="h-4 w-4 text-sky-500" />
              </div>
              <div className="mt-2 flex items-baseline gap-3">
                <span className="inline-flex items-center gap-1 font-mono text-lg font-bold text-emerald-600 dark:text-emerald-400">
                  <UserPlus className="h-4 w-4" />
                  {activeSnapshot?.new_users_30m ?? "—"}
                </span>
                <span className="inline-flex items-center gap-1 font-mono text-lg font-bold text-orange-600 dark:text-orange-400">
                  <UserCheck className="h-4 w-4" />
                  {activeSnapshot?.returning_users_30m ?? "—"}
                </span>
              </div>
              <div className="mt-1 text-[11px] text-ink-muted">
                {activeSnapshot
                  ? `${activeSnapshot.first_visit_events_30m} first_visit • ${activeSnapshot.returning_session_events_30m} returning sessions`
                  : "Waiting for initial poll"}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>Today Intraday Totals</span>
                <Clock className="h-4 w-4 text-orange-500" />
              </div>
              <div className="mt-2 flex items-baseline gap-3">
                <span className="font-mono text-lg font-bold text-emerald-600 dark:text-emerald-400">
                  {activeSnapshot?.today_new_users ?? "—"} new
                </span>
                <span className="font-mono text-lg font-bold text-orange-600 dark:text-orange-400">
                  {activeSnapshot?.today_returning_users ?? "—"} ret
                </span>
              </div>
              <div className="mt-1 text-[11px] text-ink-muted">
                Daily sync every {activeConfig.daily_sync_minutes}m
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>GA4 API Quota &amp; Devices</span>
                <Database className="h-4 w-4 text-indigo-500" />
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <span className="rounded bg-surface-alt px-2 py-0.5 font-mono text-xs font-semibold text-ink">
                  {activeSnapshot?.remaining_hourly_tokens != null
                    ? `${activeSnapshot.remaining_hourly_tokens}/hr`
                    : "Quota —"}
                </span>
                <span className="rounded bg-surface-alt px-2 py-0.5 font-mono text-xs text-ink-secondary">
                  {activeSnapshot?.remaining_daily_tokens != null
                    ? `${activeSnapshot.remaining_daily_tokens}/day`
                    : "Daily —"}
                </span>
                {activeSnapshot?.low_quota_mode && (
                  <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                    Quota Saver
                  </span>
                )}
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
                {deviceEntries.items.length === 0 ? (
                  <span>No active device breakdown</span>
                ) : (
                  deviceEntries.items.map(([cat, count]) => (
                    <span key={cat} className="inline-flex items-center gap-1">
                      {cat === "desktop" ? (
                        <Laptop className="h-3 w-3" />
                      ) : cat === "mobile" ? (
                        <Smartphone className="h-3 w-3" />
                      ) : (
                        <Tablet className="h-3 w-3" />
                      )}
                      {cat}: {count}
                    </span>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Geo Map & Legend */}
          <AnalyticsGeoMap
            locations={activeSnapshot?.locations ?? []}
            flaggedPages={activeConfig.flagged_pages}
            onToggleFlagPage={(page) => void handleToggleFlagPage(page)}
          />

          {/* Top Active Pages */}
          <div className="rounded-xl border border-line bg-surface">
            <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2.5">
              <span className="text-xs font-semibold text-ink">
                Top Active Pages (30m Realtime)
              </span>
              <span className="text-[11px] text-ink-muted">
                Click star to toggle page-arrival alert
              </span>
            </div>
            {!activeSnapshot || activeSnapshot.top_pages.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-ink-muted">
                No page hits recorded in the current 30-minute window.
              </div>
            ) : (
              <div className="divide-y divide-line">
                {activeSnapshot.top_pages.map((tp) => {
                  const label = tp.short_page || tp.page_title;
                  const isFlagged =
                    flaggedLower.has(label.toLowerCase()) ||
                    flaggedLower.has(tp.page_title.toLowerCase());
                  return (
                    <div
                      key={tp.page_title}
                      className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-ink">
                          {label}
                        </div>
                        {tp.page_title !== label && (
                          <div className="truncate text-[11px] text-ink-muted">
                            {tp.page_title}
                          </div>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-2.5">
                        <span className="rounded-full bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-700 dark:text-sky-300">
                          {tp.active_users} active
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleToggleFlagPage(label)}
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium transition ${
                            isFlagged
                              ? "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                              : "border-line-strong bg-surface-alt text-ink-muted hover:text-ink"
                          }`}
                        >
                          <Star
                            className={`h-3 w-3 ${
                              isFlagged ? "fill-amber-400 text-amber-500" : ""
                            }`}
                          />
                          {isFlagged ? "Flagged" : "Flag"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ================================================================ */}
      {/* TAB 2: DAILY ACTIVITY & SQLITE DB HISTORY                         */}
      {/* ================================================================ */}
      {subTab === "daily" && activeConfig && (
        <div className="space-y-4">
          {/* Controls */}
          <div className="rounded-xl border border-line bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {DATE_RANGE_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setDateRange(opt.id)}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                      dateRange === opt.id
                        ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                        : "bg-surface-alt text-ink-muted hover:text-ink"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={dailyLoading}
                  onClick={() => void loadDailyActivity(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink disabled:opacity-50"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${dailyLoading ? "animate-spin" : ""}`}
                  />
                  Sync &amp; Save to DB
                </button>
                <button
                  type="button"
                  disabled={!dailyData || dailyData.profiles.length === 0}
                  onClick={() => void handleExportCsv()}
                  className="inline-flex items-center gap-1 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-40"
                >
                  <Download className="h-3.5 w-3.5" />
                  CSV
                </button>
                <button
                  type="button"
                  disabled={!dailyData}
                  onClick={() => void handleExportJson()}
                  className="inline-flex items-center gap-1 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-40"
                >
                  <FileJson className="h-3.5 w-3.5" />
                  JSON
                </button>
              </div>
            </div>

            {dailyData?.from_db_only && (
              <div className="mt-3 flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-800 dark:text-amber-200">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <div>
                  Showing saved SQLite history (GA4 live query failed:{" "}
                  {dailyData.warning || "unavailable"}).
                </div>
              </div>
            )}

            {/* KPI Strip + Filter & View Mode */}
            <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-line pt-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-md bg-surface-alt px-2 py-1 font-mono text-ink-secondary">
                  {dailyCounts.cohorts} cohorts
                </span>
                <span className="rounded-md bg-emerald-500/15 px-2 py-1 font-mono font-semibold text-emerald-700 dark:text-emerald-300">
                  {dailyCounts.newUsers} new
                </span>
                <span className="rounded-md bg-orange-500/15 px-2 py-1 font-mono font-semibold text-orange-700 dark:text-orange-300">
                  {dailyCounts.returningUsers} returning
                </span>
                <span className="rounded-md bg-surface-alt px-2 py-1 font-mono text-ink-secondary">
                  {dailyCounts.views} views •{" "}
                  {formatEngagement(dailyCounts.engagementSec, 0)}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded-lg border border-line bg-surface-alt p-0.5 text-xs">
                  {(
                    [
                      ["all", "All"],
                      ["live", `Live (${dailyCounts.liveCohorts})`],
                      ["new", "New"],
                      ["returning", "Returning"],
                    ] as const
                  ).map(([fid, label]) => (
                    <button
                      key={fid}
                      type="button"
                      onClick={() => setVisitorFilter(fid)}
                      className={`rounded-md px-2 py-0.5 font-medium transition ${
                        visitorFilter === fid
                          ? "bg-surface text-ink shadow-sm ring-1 ring-line"
                          : "text-ink-muted hover:text-ink"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="inline-flex rounded-lg border border-line bg-surface-alt p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setDailyViewMode("visitors")}
                    className={`rounded-md px-2 py-0.5 font-medium transition ${
                      dailyViewMode === "visitors"
                        ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                        : "text-ink-muted hover:text-ink"
                    }`}
                  >
                    By Visitor
                  </button>
                  <button
                    type="button"
                    onClick={() => setDailyViewMode("pages")}
                    className={`rounded-md px-2 py-0.5 font-medium transition ${
                      dailyViewMode === "pages"
                        ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                        : "text-ink-muted hover:text-ink"
                    }`}
                  >
                    By Page
                  </button>
                </div>

                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-muted" />
                  <input
                    type="text"
                    value={dailySearch}
                    onChange={(e) => setDailySearch(e.target.value)}
                    placeholder="Filter city, OS, page..."
                    className="w-44 rounded-lg border border-line-strong bg-surface-alt py-1 pl-8 pr-2.5 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Daily Trend Bar Chart */}
          {dailyData && dailyData.daily_summaries.length > 0 && (
            <DailyTrendChart rows={dailyData.daily_summaries} />
          )}

          {/* Profiles or Aggregated Pages List */}
          {dailyLoading && !dailyData ? (
            <div className="rounded-xl border border-line bg-surface px-6 py-12 text-center text-xs text-ink-muted">
              Loading saved &amp; live GA4 visitor activity...
            </div>
          ) : dailyViewMode === "visitors" ? (
            filteredProfiles.length === 0 ? (
              <div className="rounded-xl border border-line bg-surface px-6 py-10 text-center text-xs text-ink-muted">
                No visitor sessions matched the selected range and filters.
              </div>
            ) : (
              <div className="space-y-2.5">
                {filteredProfiles.map((prof) => {
                  const isRet = prof.user_type === "returning";
                  const expanded = expandedVisitors.has(prof.visitor_id);
                  const hasFlagged = prof.steps.some(
                    (s) =>
                      flaggedLower.has(s.short_page.toLowerCase()) ||
                      flaggedLower.has(s.page_title.toLowerCase()) ||
                      flaggedLower.has(s.page_path.toLowerCase()),
                  );
                  const deviceLabel = prof.operating_system
                    ? `${prof.operating_system} ${prof.device_category}`
                    : prof.device_category || "Device";

                  return (
                    <div
                      key={prof.visitor_id}
                      className={`rounded-xl border bg-surface p-3.5 transition ${
                        hasFlagged
                          ? "border-amber-400/70"
                          : prof.is_live_now
                            ? isRet
                              ? "border-orange-500/60"
                              : "border-emerald-500/60"
                            : "border-line"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedVisitors((prev) => {
                                const next = new Set(prev);
                                if (next.has(prof.visitor_id))
                                  next.delete(prof.visitor_id);
                                else next.add(prof.visitor_id);
                                return next;
                              })
                            }
                            className="rounded p-0.5 text-ink-muted hover:bg-surface-alt hover:text-ink"
                          >
                            {expanded ? (
                              <ChevronDown className="h-4 w-4" />
                            ) : (
                              <ChevronRight className="h-4 w-4" />
                            )}
                          </button>

                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                              isRet
                                ? "bg-orange-500/20 text-orange-700 dark:text-orange-300"
                                : "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                            }`}
                          >
                            {isRet ? "Returning" : "New"}
                          </span>

                          {prof.is_live_now && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
                              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-500" />
                              LIVE
                            </span>
                          )}

                          {hasFlagged && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/20 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                              <Flag className="h-2.5 w-2.5" />
                              Flagged Hit
                            </span>
                          )}

                          <span className="text-xs font-semibold text-ink">
                            {formatVisitorLocationLabel(
                              prof.city,
                              prof.country_id,
                            )}
                          </span>

                          <span className="text-[11px] text-ink-muted">
                            • {deviceLabel}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-ink-muted">
                          <span>
                            {prof.active_users} user
                            {prof.active_users === 1 ? "" : "s"}
                          </span>
                          <span>•</span>
                          <span>{prof.total_views} views</span>
                          <span>•</span>
                          <span>
                            {formatEngagement(
                              prof.total_engagement_seconds,
                              prof.total_events,
                            )}
                          </span>
                          {prof.last_seen && (
                            <>
                              <span>•</span>
                              <span className="text-ink-secondary">
                                {prof.first_seen &&
                                prof.first_seen !== prof.last_seen
                                  ? `${prof.first_seen} → ${prof.last_seen}`
                                  : prof.last_seen}
                              </span>
                            </>
                          )}
                        </div>
                      </div>

                      {/* Compact pill trail when collapsed */}
                      {!expanded && prof.steps.length > 0 && (
                        <div className="mt-2 flex flex-wrap items-center gap-1.5 pl-6">
                          {prof.steps.slice(0, 6).map((st, idx) => {
                            const label = st.short_page || st.page_title;
                            const stepFlagged =
                              flaggedLower.has(label.toLowerCase()) ||
                              flaggedLower.has(st.page_title.toLowerCase());
                            return (
                              <button
                                key={`${st.raw_minute}-${st.page_path}-${idx}`}
                                type="button"
                                onClick={() => void handleToggleFlagPage(label)}
                                title={`Click to ${stepFlagged ? "unflag" : "flag"} "${label}" (${st.page_path})`}
                                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] transition ${
                                  stepFlagged
                                    ? "border-amber-500/50 bg-amber-500/15 font-semibold text-amber-700 dark:text-amber-300"
                                    : "border-line bg-surface-alt text-ink-secondary hover:border-sky-500/40"
                                }`}
                              >
                                <span className="font-mono text-[10px] text-ink-muted">
                                  {st.timestamp_str}
                                </span>
                                <span>{label}</span>
                              </button>
                            );
                          })}
                          {prof.steps.length > 6 && (
                            <button
                              type="button"
                              onClick={() =>
                                setExpandedVisitors((prev) => {
                                  const next = new Set(prev);
                                  next.add(prof.visitor_id);
                                  return next;
                                })
                              }
                              className="text-[11px] font-medium text-sky-600 hover:underline dark:text-sky-400"
                            >
                              +{prof.steps.length - 6} more steps
                            </button>
                          )}
                        </div>
                      )}

                      {/* Detailed chronological steps when expanded */}
                      {expanded && prof.steps.length > 0 && (
                        <div className="mt-3 space-y-1.5 border-t border-line pt-2.5 pl-6">
                          {prof.steps.map((st, idx) => {
                            const label = st.short_page || st.page_title;
                            const stepFlagged =
                              flaggedLower.has(label.toLowerCase()) ||
                              flaggedLower.has(st.page_title.toLowerCase());
                            return (
                              <div
                                key={`${st.raw_minute}-${st.page_path}-${idx}`}
                                className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-1.5 text-xs ${
                                  stepFlagged
                                    ? "border-amber-500/50 bg-amber-500/10"
                                    : "border-line bg-surface-alt/70"
                                }`}
                              >
                                <div className="flex min-w-0 items-center gap-2.5">
                                  <span className="shrink-0 font-mono text-[11px] text-ink-muted">
                                    {st.timestamp_str}
                                  </span>
                                  <span className="truncate font-medium text-ink">
                                    {label}
                                  </span>
                                  <span className="truncate font-mono text-[11px] text-ink-muted">
                                    {st.page_path}
                                  </span>
                                  {st.is_live_realtime && (
                                    <span className="rounded bg-emerald-500/20 px-1.5 py-0.2 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                                      Live
                                    </span>
                                  )}
                                </div>
                                <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] text-ink-muted">
                                  <span>{st.views} views</span>
                                  <span>{st.events} events</span>
                                  <span>{st.engagement_seconds}s</span>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void handleToggleFlagPage(label)
                                    }
                                    className="text-ink-muted hover:text-amber-500"
                                    title={stepFlagged ? "Unflag" : "Flag"}
                                  >
                                    <Star
                                      className={`h-3.5 w-3.5 ${
                                        stepFlagged
                                          ? "fill-amber-400 text-amber-500"
                                          : ""
                                      }`}
                                    />
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )
          ) : aggregatedPages.length === 0 ? (
            <div className="rounded-xl border border-line bg-surface px-6 py-10 text-center text-xs text-ink-muted">
              No page activity recorded for this range.
            </div>
          ) : (
            <div className="divide-y divide-line rounded-xl border border-line bg-surface">
              {aggregatedPages.map((pg) => {
                const isFlagged = flaggedLower.has(pg.title.toLowerCase());
                return (
                  <div
                    key={pg.key}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-ink">
                          {pg.title}
                        </span>
                        <span className="font-mono text-[11px] text-ink-muted">
                          {pg.path}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {pg.visitors.slice(0, 6).map((v) => (
                          <span
                            key={v.visitor_id}
                            className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                              v.user_type === "returning"
                                ? "bg-orange-500/15 text-orange-700 dark:text-orange-300"
                                : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            }`}
                          >
                            {v.user_type === "returning" ? "Ret" : "New"} •{" "}
                            {formatVisitorLocationLabel(v.city, v.country_id)}
                          </span>
                        ))}
                        {pg.visitors.length > 6 && (
                          <span className="text-[11px] text-ink-muted">
                            +{pg.visitors.length - 6} cohorts
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] text-ink-muted">
                      <span>{pg.views} views</span>
                      <span>{pg.events} events</span>
                      <span>{pg.engagement}s</span>
                      <button
                        type="button"
                        onClick={() => void handleToggleFlagPage(pg.title)}
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 font-sans text-[11px] font-medium transition ${
                          isFlagged
                            ? "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            : "border-line-strong bg-surface-alt text-ink-muted hover:text-ink"
                        }`}
                      >
                        <Star
                          className={`h-3 w-3 ${
                            isFlagged ? "fill-amber-400 text-amber-500" : ""
                          }`}
                        />
                        {isFlagged ? "Flagged" : "Flag"}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* ================================================================ */}
      {/* TAB 2.5: GOOGLE SEARCH CONSOLE                                    */}
      {/* ================================================================ */}
      {subTab === "gsc" && activeConfig && (
        <SearchConsoleTab config={activeConfig} onNotify={onNotify} />
      )}

      {/* ================================================================ */}
      {/* TAB 3: ALERTS & FLAGGED PAGES                                     */}
      {/* ================================================================ */}
      {subTab === "alerts" && activeConfig && (
        <div className="grid gap-4 lg:grid-cols-2">
          {/* Left column: Chime controls + Flagged Pages */}
          <div className="space-y-4">
            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  {activeConfig.sound_alerts ? (
                    <Volume2 className="h-4 w-4 text-emerald-500" />
                  ) : (
                    <VolumeX className="h-4 w-4 text-ink-muted" />
                  )}
                  <span className="text-xs font-semibold text-ink">
                    Audible Visitor &amp; Page Arrival Chimes
                  </span>
                </div>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    activeConfig.sound_alerts
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "bg-surface-alt text-ink-muted"
                  }`}
                >
                  {activeConfig.sound_alerts ? "Sound Enabled" : "Muted"}
                </span>
              </div>
              <p className="mt-1 text-xs text-ink-muted">
                Distinct Web Audio chimes play when new visitors, returning
                visitors, or flagged-page hits arrive while polling.
              </p>

              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => playNewVisitorChime()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-700 hover:bg-emerald-500/25 dark:text-emerald-300"
                >
                  <Volume2 className="h-3.5 w-3.5" />
                  Test New Visitor Chime
                </button>
                <button
                  type="button"
                  onClick={() => playReturningVisitorChime()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-orange-500/40 bg-orange-500/15 px-3 py-1.5 text-xs font-semibold text-orange-700 hover:bg-orange-500/25 dark:text-orange-300"
                >
                  <Volume2 className="h-3.5 w-3.5" />
                  Test Returning Boomerang
                </button>
                <button
                  type="button"
                  onClick={() => playFlaggedPageChime()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-700 hover:bg-amber-500/25 dark:text-amber-300"
                >
                  <Volume2 className="h-3.5 w-3.5" />
                  Test Flagged Page Fanfare
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Bell className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                  <span className="text-xs font-semibold text-ink">
                    Native System Notifications (OS)
                  </span>
                </div>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    sysNotifPerm === "granted" && sysNotifPrefs.enabled
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : sysNotifPerm === "denied"
                        ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                        : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                  }`}
                >
                  {sysNotifPerm === "granted"
                    ? sysNotifPrefs.enabled
                      ? "Granted · Active"
                      : "Granted · Paused"
                    : sysNotifPerm === "denied"
                      ? "Blocked by OS"
                      : sysNotifPerm === "unavailable"
                        ? "Unavailable"
                        : "Permission Needed"}
                </span>
              </div>
              <p className="text-xs text-ink-muted">
                Push real OS banners (Linux/macOS/Windows) even when minimized to tray. Choose which event streams trigger native alerts:
              </p>

              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    updateSysNotifPrefs({
                      ...sysNotifPrefs,
                      enabled: !sysNotifPrefs.enabled,
                    })
                  }
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                    sysNotifPrefs.enabled
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "border-line bg-surface-alt text-ink-muted"
                  }`}
                >
                  Master: {sysNotifPrefs.enabled ? "On" : "Off"}
                </button>
                {(
                  [
                    ["flaggedPages", "Flagged Page Hits"],
                    ["ga4Visitors", "New & Returning Visitors"],
                    ["watchlistDrift", "Watchlist Drift"],
                    ["uptimeOutages", "Live Monitor Outages"],
                  ] as const
                ).map(([key, label]) => {
                  const active = sysNotifPrefs.enabled && sysNotifPrefs[key];
                  return (
                    <button
                      key={key}
                      type="button"
                      disabled={!sysNotifPrefs.enabled}
                      onClick={() =>
                        updateSysNotifPrefs({
                          ...sysNotifPrefs,
                          [key]: !sysNotifPrefs[key],
                        })
                      }
                      className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition disabled:opacity-45 ${
                        active
                          ? "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300"
                          : "border-line bg-surface-alt text-ink-muted hover:text-ink"
                      }`}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                {sysNotifPerm !== "granted" && (
                  <button
                    type="button"
                    onClick={() => {
                      void requestSystemNotificationPermission().then((p) => {
                        setSysNotifPerm(p);
                        onNotify(
                          p === "granted"
                            ? "OS notification permission granted"
                            : `Notification permission: ${p}`,
                        );
                      });
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
                  >
                    <Bell className="h-3.5 w-3.5" />
                    Enable OS Notifications
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    void sendNativeNotification({
                      category: "test",
                      title: `${activeConfig.domain} — Test OS Notification`,
                      body: "Native system notifications are working for flagged pages, drift alerts, and outages.",
                    }).then(async (sent) => {
                      const perm = await getSystemNotificationPermission();
                      setSysNotifPerm(perm);
                      onNotify(
                        sent
                          ? "Sent native OS test notification"
                          : "Notification blocked or unavailable on this OS",
                      );
                    });
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
                >
                  <Bell className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                  Send Test OS Notification
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Flag className="h-4 w-4 text-amber-500" />
                  <span className="text-xs font-semibold text-ink">
                    Flagged Alert Pages for {activeConfig.domain}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-ink-muted">
                  {activeConfig.flagged_pages.length} active
                </span>
              </div>
              <p className="mt-1 text-xs text-ink-muted">
                Enter a page title or path (e.g., <code className="font-mono">Checkout</code> or{" "}
                <code className="font-mono">/pricing</code>) to trigger golden fanfare alerts.
              </p>

              <div className="mt-3 flex gap-2">
                <input
                  type="text"
                  value={newFlagInput}
                  onChange={(e) => setNewFlagInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleAddCustomFlag();
                    }
                  }}
                  placeholder="Page title or /path..."
                  className="min-w-0 flex-1 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => void handleAddCustomFlag()}
                  className="inline-flex items-center gap-1 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Flag
                </button>
              </div>

              {activeConfig.flagged_pages.length > 0 && (
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {activeConfig.flagged_pages.map((fp) => (
                    <span
                      key={fp}
                      className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-amber-800 dark:text-amber-200"
                    >
                      <Star className="h-3 w-3 fill-amber-400 text-amber-500" />
                      {fp}
                      <button
                        type="button"
                        onClick={() => void handleToggleFlagPage(fp)}
                        className="ml-0.5 text-amber-700 hover:text-rose-600 dark:text-amber-300"
                        title="Remove flag"
                      >
                        ×
                      </button>
                    </span>
                  ))}
                </div>
              )}

              {suggestedFlagPages.length > 0 && (
                <div className="mt-4 border-t border-line pt-3">
                  <div className="mb-2 text-[11px] font-medium text-ink-muted">
                    Quick-flag from recently viewed pages:
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {suggestedFlagPages.map((pg) => {
                      const already = flaggedLower.has(pg.toLowerCase());
                      return (
                        <button
                          key={pg}
                          type="button"
                          onClick={() => void handleToggleFlagPage(pg)}
                          className={`rounded-md border px-2 py-1 text-[11px] transition ${
                            already
                              ? "border-amber-500/50 bg-amber-500/15 font-semibold text-amber-700 dark:text-amber-300"
                              : "border-line bg-surface-alt text-ink-secondary hover:border-amber-500/40"
                          }`}
                        >
                          {already ? "★ " : "+ "}
                          {pg}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Right column: Persistent Alert Log */}
          <div className="rounded-xl border border-line bg-surface">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-alt px-4 py-2.5">
              <div className="flex items-center gap-2">
                <Bell className="h-4 w-4 text-sky-500" />
                <span className="text-xs font-semibold text-ink">
                  Visitor Arrival &amp; Flag Alert Log
                </span>
              </div>
              <div className="flex items-center gap-2 text-[11px]">
                {!lockedDomain && (
                  <button
                    type="button"
                    onClick={() => setAlertsScopeAll((v) => !v)}
                    className="rounded border border-line-strong bg-surface px-2 py-0.5 font-medium text-ink-secondary hover:text-ink"
                  >
                    {alertsScopeAll
                      ? "Showing All Domains"
                      : `Only ${activeConfig.domain}`}
                  </button>
                )}
                {visibleAlerts.length > 0 && (
                  <button
                    type="button"
                    onClick={async () => {
                      await analyticsClearAlerts(
                        alertsScopeAll ? null : activeConfig.domain,
                      );
                      await onRefreshAlerts();
                      onNotify("Cleared analytics alert log");
                    }}
                    className="text-ink-muted hover:text-rose-600 dark:hover:text-rose-300"
                  >
                    Clear
                  </button>
                )}
              </div>
            </div>

            {visibleAlerts.length === 0 ? (
              <div className="px-4 py-12 text-center text-xs text-ink-muted">
                No arrival or flagged-page alerts recorded yet.
              </div>
            ) : (
              <div className="max-h-[460px] divide-y divide-line overflow-y-auto">
                {visibleAlerts.map((evt) => (
                  <div key={evt.id} className="px-4 py-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                            evt.alert_type === "flagged_page"
                              ? "bg-amber-500/20 text-amber-700 dark:text-amber-300"
                              : evt.alert_type === "returning"
                                ? "bg-orange-500/20 text-orange-700 dark:text-orange-300"
                                : "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                          }`}
                        >
                          {evt.alert_type === "flagged_page"
                            ? "Flagged"
                            : evt.alert_type === "returning"
                              ? "Returning"
                              : "New"}
                        </span>
                        <span className="font-semibold text-ink">
                          {evt.message}
                        </span>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-ink-muted">
                        {formatRelativeIso(evt.created_at)}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center gap-2 text-[11px] text-ink-muted">
                      <span className="font-mono">{evt.domain}</span>
                      {evt.page_title && (
                        <>
                          <span>•</span>
                          <span className="truncate">{evt.page_title}</span>
                        </>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ================================================================ */}
      {/* TAB 4: SETTINGS & SERVICE ACCOUNT JSON                            */}
      {/* ================================================================ */}
      {subTab === "settings" && (
        <div className="grid gap-4 lg:grid-cols-12">
          {/* Left: Configured domains list */}
          <div className="space-y-3 lg:col-span-5">
            <div className="rounded-xl border border-line bg-surface">
              <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2.5">
                <span className="text-xs font-semibold text-ink">
                  Tracked Domains ({domains.length})
                </span>
                <button
                  type="button"
                  onClick={() => startNewDomainForm(lockedDomain ?? "")}
                  className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
                >
                  <Plus className="h-3 w-3" />
                  Add Domain
                </button>
              </div>

              {domains.length === 0 ? (
                <div className="px-4 py-10 text-center text-xs text-ink-muted">
                  No domains stored in the analytics database yet. Add one using
                  the form on the right.
                </div>
              ) : (
                <div className="divide-y divide-line">
                  {domains.map((cfg) => {
                    const isSelectedForEdit =
                      editingOriginalDomain?.toLowerCase() ===
                      cfg.domain.toLowerCase();
                    const snap = snapshotsByDomain[cfg.domain];
                    return (
                      <div
                        key={cfg.domain}
                        onClick={() => {
                          onSelectDomain(cfg.domain);
                          loadDomainIntoForm(cfg);
                        }}
                        className={`cursor-pointer px-4 py-3 text-xs transition ${
                          isSelectedForEdit
                            ? "bg-sky-500/10"
                            : "hover:bg-surface-alt/70"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <Globe2 className="h-3.5 w-3.5 shrink-0 text-sky-500" />
                            <span className="truncate font-semibold text-ink">
                              {cfg.domain}
                            </span>
                            {!cfg.enabled && (
                              <span className="rounded bg-surface-alt px-1.5 py-0.5 text-[10px] text-ink-muted">
                                Paused
                              </span>
                            )}
                          </div>
                          {snap && (
                            <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
                              {snap.active_users} live
                            </span>
                          )}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
                          <span className="font-mono">
                            ID: {cfg.property_id}
                          </span>
                          <span>•</span>
                          <span className="truncate">{cfg.client_email}</span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-[10px] text-ink-muted">
                          <span>
                            Poll {cfg.poll_interval_seconds}s • Daily{" "}
                            {cfg.daily_sync_minutes}m
                          </span>
                          <span>
                            Daily sync: {formatRelativeIso(cfg.last_daily_sync_at)}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Right: Add / Edit Domain & Service Account JSON Form */}
          <div className="rounded-xl border border-line bg-surface p-4 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
              <div>
                <h3 className="text-xs font-semibold text-ink">
                  {editingOriginalDomain
                    ? `Edit Configuration: ${editingOriginalDomain}`
                    : "Configure New Tracked Domain"}
                </h3>
                <p className="text-[11px] text-ink-muted">
                  Grant <code className="font-mono">Viewer</code> role in GA4
                  Property Access Management to the service account email in your
                  JSON file.
                </p>
              </div>
              {editingOriginalDomain && (
                <div className="flex items-center gap-2">
                  <label className="inline-flex items-center gap-1.5 text-[11px] text-ink-muted">
                    <input
                      type="checkbox"
                      checked={deleteWithHistory}
                      onChange={(e) => setDeleteWithHistory(e.target.checked)}
                      className="rounded border-line-strong"
                    />
                    Wipe SQLite history
                  </label>
                  <button
                    type="button"
                    onClick={() => void handleDeleteDomain(editingOriginalDomain)}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-500/20 dark:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete
                  </button>
                </div>
              )}
            </div>

            <div className="mt-4 space-y-3.5 text-xs">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block font-medium text-ink-secondary">
                    Domain Name
                  </label>
                  <input
                    type="text"
                    value={formDomain}
                    disabled={Boolean(lockedDomain && !editingOriginalDomain)}
                    onChange={(e) => setFormDomain(e.target.value)}
                    placeholder="example.com"
                    className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none disabled:opacity-60"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-medium text-ink-secondary">
                    GA4 Numeric Property ID
                  </label>
                  <input
                    type="text"
                    value={formPropertyId}
                    onChange={(e) => setFormPropertyId(e.target.value)}
                    placeholder="123456789"
                    className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div className="sm:col-span-1">
                  <label className="mb-1 block font-medium text-ink-secondary">
                    Display Name (Optional)
                  </label>
                  <input
                    type="text"
                    value={formDisplayName}
                    onChange={(e) => setFormDisplayName(e.target.value)}
                    placeholder="Auto from project_id"
                    className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-medium text-ink-secondary">
                    Live Poll Interval (sec)
                  </label>
                  <input
                    type="number"
                    min={5}
                    max={3600}
                    value={formPollSeconds}
                    onChange={(e) =>
                      setFormPollSeconds(Number(e.target.value) || 20)
                    }
                    className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-medium text-ink-secondary">
                    Daily DB Sync (min)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={1440}
                    value={formDailyMinutes}
                    onChange={(e) =>
                      setFormDailyMinutes(Number(e.target.value) || 15)
                    }
                    className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="font-medium text-ink-secondary">
                    Google Service Account JSON Contents
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".json,application/json"
                      onChange={handleJsonFileUpload}
                      className="hidden"
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-1 rounded border border-line-strong bg-surface-alt px-2 py-0.5 text-[11px] font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
                    >
                      <Upload className="h-3 w-3" />
                      Load .json File
                    </button>
                  </div>
                </div>
                <textarea
                  rows={7}
                  value={formCredentialsJson}
                  onChange={(e) => setFormCredentialsJson(e.target.value)}
                  spellCheck={false}
                  placeholder={
                    editingOriginalDomain
                      ? "Stored securely in SQLite. Leave blank to keep existing Service Account JSON, or paste a new JSON key to replace it."
                      : '{\n  "type": "service_account",\n  "project_id": "...",\n  "private_key": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\\n",\n  "client_email": "...@....iam.gserviceaccount.com"\n}'
                  }
                  className="w-full rounded-lg border border-line-strong bg-surface-alt p-3 font-mono text-[11px] leading-relaxed text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="flex flex-wrap items-center gap-5">
                <label className="inline-flex items-center gap-2 text-xs text-ink-secondary">
                  <input
                    type="checkbox"
                    checked={formEnabled}
                    onChange={(e) => setFormEnabled(e.target.checked)}
                    className="rounded border-line-strong"
                  />
                  Enable live polling &amp; daily SQLite syncing
                </label>

                <label className="inline-flex items-center gap-2 text-xs text-ink-secondary">
                  <input
                    type="checkbox"
                    checked={formSoundAlerts}
                    onChange={(e) => setFormSoundAlerts(e.target.checked)}
                    className="rounded border-line-strong"
                  />
                  Play arrival &amp; flagged-page sound chimes
                </label>
              </div>

              {testResult && (
                <div className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-800 dark:text-emerald-200">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                  <div>
                    <div className="font-semibold">{testResult.message}</div>
                    <div className="mt-0.5 text-[11px] opacity-90">
                      Service Account: {testResult.client_email}
                      {testResult.remaining_hourly_tokens != null &&
                        ` • Quota: ${testResult.remaining_hourly_tokens}/hr`}
                    </div>
                  </div>
                </div>
              )}

              {(testError || settingsError) && (
                <div className="flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-800 dark:text-rose-200">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                  <div>{settingsError || testError}</div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-line pt-3">
                <button
                  type="button"
                  disabled={testingConn || !formPropertyId.trim()}
                  onClick={() => void handleTestConnection()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink disabled:opacity-50"
                >
                  <Activity
                    className={`h-3.5 w-3.5 ${testingConn ? "animate-spin" : ""}`}
                  />
                  {testingConn ? "Testing..." : "Test Connection"}
                </button>
                <button
                  type="button"
                  disabled={
                    savingSettings ||
                    !formDomain.trim() ||
                    !formPropertyId.trim()
                  }
                  onClick={() => void handleSaveSettings()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
                >
                  <Database className="h-3.5 w-3.5" />
                  {savingSettings ? "Saving..." : "Save to Database"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
