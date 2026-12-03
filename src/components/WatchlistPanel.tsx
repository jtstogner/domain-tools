import {
  AlertTriangle,
  ArrowUpRight,
  Bell,
  BellOff,
  Bookmark,
  Calendar,
  CheckCircle2,
  Clock,
  Download,
  FileSpreadsheet,
  FileText,
  Filter,
  FolderKanban,
  History,
  Loader2,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  Upload,
  Volume2,
  VolumeX,
} from "lucide-react";
import { type ChangeEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ledgerClearEvents, ledgerListEvents, saveExport } from "../lib/api";
import { FleetSearchPanel } from "./FleetSearchPanel";
import { PortfoliosPanel } from "./PortfoliosPanel";
import { RenewalCalendarPanel } from "./RenewalCalendarPanel";
import { formatRelativeAge } from "../lib/domainCache";
import { loadPortfolios, savePortfolios } from "../lib/portfolios";
import {
  getSystemNotificationPermission,
  loadSystemNotificationPrefs,
  requestSystemNotificationPermission,
  saveSystemNotificationPrefs,
  sendNativeNotification,
  SYSTEM_NOTIF_PREFS_EVENT,
  type SystemNotificationPermission,
} from "../lib/notifications";
import { parseRegistrarImportText } from "../lib/registrarImport";
import {
  computeDrifts,
  driftEventType,
  filterAlertableDrifts,
  formatCountdown,
  formatMaintenanceRemaining,
  getDriftMuteSource,
  getEffectiveIntervalMinutes,
  getNextCheckTimestamp,
  isInMaintenance,
  normalizeWatchDomain,
  playAlertChime,
  WATCH_EVENT_OPTIONS,
  WATCHLIST_INTERVAL_OPTIONS,
  type WatchEventType,
  type WatchlistAlertEvent,
  type WatchlistEntry,
  type WatchlistIntervalMinutes,
  type WatchlistSettings,
} from "../lib/watchlist";
import type { ChangeLedgerEntry } from "../types/dns";

interface WatchlistPanelProps {
  entries: WatchlistEntry[];
  settings: WatchlistSettings;
  alerts: WatchlistAlertEvent[];
  checking: boolean;
  checkingDomains: string[];
  onUpdateEntries: (next: WatchlistEntry[]) => void;
  onUpdateSettings: (next: WatchlistSettings) => void;
  onAddDomains: (domains: string[]) => void;
  onCheckDomains: (domains: string[]) => void;
  onMarkAlertRead: (id: string) => void;
  onMarkAllAlertsRead: () => void;
  onClearAlerts: () => void;
  onInspectDomain: (domain: string) => void;
  onNotify: (msg: string) => void;
}

type WatchlistSubTab = "domains" | "ledger" | "calendar" | "portfolios" | "fleet" | "alerts";

function parseDomainsInput(raw: string): string[] {
  const parts = raw
    .split(/[\n,;\s]+/)
    .map(normalizeWatchDomain)
    .filter((d) => d.length > 0 && d.includes("."));
  return Array.from(new Set(parts));
}

export function WatchlistPanel({
  entries,
  settings,
  alerts,
  checking,
  checkingDomains,
  onUpdateEntries,
  onUpdateSettings,
  onAddDomains,
  onCheckDomains,
  onMarkAlertRead,
  onMarkAllAlertsRead,
  onClearAlerts,
  onInspectDomain,
  onNotify,
}: WatchlistPanelProps) {
  const [subTab, setSubTab] = useState<WatchlistSubTab>("domains");
  const [newDomain, setNewDomain] = useState("");
  const [showBulkAdd, setShowBulkAdd] = useState(false);
  const [bulkText, setBulkText] = useState("");
  const [editingNoteDomain, setEditingNoteDomain] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [showGlobalMutes, setShowGlobalMutes] = useState(false);
  const [muteEditorDomain, setMuteEditorDomain] = useState<string | null>(null);
  const [alertFilter, setAlertFilter] = useState<"all" | "unread">("all");

  // Persistent Change Ledger state
  const [ledgerEntries, setLedgerEntries] = useState<ChangeLedgerEntry[]>([]);
  const [ledgerLoading, setLedgerLoading] = useState(false);
  const [ledgerSearch, setLedgerSearch] = useState("");
  const [ledgerTypeFilter, setLedgerTypeFilter] = useState("all");

  // Registrar CSV / BIND Zone Importer state
  const [showCsvImport, setShowCsvImport] = useState(false);
  const [csvImportText, setCsvImportText] = useState("");
  const [csvTarget, setCsvTarget] = useState<"watchlist" | "portfolio" | "both">(
    "both",
  );
  const [csvPortfolioName, setCsvPortfolioName] = useState("Imported Portfolio");
  const csvFileRef = useRef<HTMLInputElement>(null);

  const [notifPerm, setNotifPerm] =
    useState<SystemNotificationPermission>("default");

  const importRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let active = true;
    const refreshPerm = () => {
      void getSystemNotificationPermission().then((p) => {
        if (active) setNotifPerm(p);
      });
    };
    refreshPerm();
    window.addEventListener(SYSTEM_NOTIF_PREFS_EVENT, refreshPerm);
    return () => {
      active = false;
      window.removeEventListener(SYSTEM_NOTIF_PREFS_EVENT, refreshPerm);
    };
  }, []);

  const refreshLedger = useCallback(async () => {
    setLedgerLoading(true);
    try {
      const rows = await ledgerListEvents(null, ledgerTypeFilter, 300);
      setLedgerEntries(rows);
    } catch {
      // Ignore outside Tauri
    } finally {
      setLedgerLoading(false);
    }
  }, [ledgerTypeFilter]);

  useEffect(() => {
    if (subTab === "ledger") {
      void refreshLedger();
    }
  }, [subTab, refreshLedger]);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseDomainsInput(newDomain);
    if (parsed.length === 0) {
      onNotify("Enter a valid domain name (e.g. example.com)");
      return;
    }
    onAddDomains(parsed);
    setNewDomain("");
  };

  const handleBulkAdd = () => {
    const parsed = parseDomainsInput(bulkText);
    if (parsed.length === 0) {
      onNotify("Paste one or more valid domains");
      return;
    }
    onAddDomains(parsed);
    setBulkText("");
    setShowBulkAdd(false);
  };

  const handleAcceptBaseline = (domain: string) => {
    const updated = entries.map((e) => {
      if (e.domain !== domain || !e.latest) return e;
      return {
        ...e,
        baseline: e.latest,
        lastNotifiedDriftKeys: [],
        drifts: computeDrifts(e.latest, e.latest),
      };
    });
    onUpdateEntries(updated);
    onNotify(`Updated baseline for ${domain}`);
  };

  const handleTogglePause = (domain: string) => {
    const updated = entries.map((e) =>
      e.domain === domain ? { ...e, paused: !e.paused } : e,
    );
    onUpdateEntries(updated);
  };

  const handleEntryIntervalChange = (
    domain: string,
    rawVal: string,
  ) => {
    const intervalMinutes =
      rawVal === "global" ? null : Number.parseInt(rawVal, 10);
    const updated = entries.map((e) =>
      e.domain === domain ? { ...e, intervalMinutes } : e,
    );
    onUpdateEntries(updated);
  };

  const handleSaveNote = (domain: string) => {
    const trimmed = noteDraft.trim();
    const updated = entries.map((e) =>
      e.domain === domain ? { ...e, notes: trimmed || undefined } : e,
    );
    onUpdateEntries(updated);
    setEditingNoteDomain(null);
    onNotify(trimmed ? `Saved note for ${domain}` : `Cleared note for ${domain}`);
  };

  const handleRemove = (domain: string) => {
    onUpdateEntries(entries.filter((e) => e.domain !== domain));
    onNotify(`Removed ${domain} from Watchlist`);
  };

  const handleToggleGlobalMute = (evType: WatchEventType) => {
    const current = settings.mutedEvents ?? [];
    const exists = current.includes(evType);
    const next = exists
      ? current.filter((x) => x !== evType)
      : [...current, evType];
    onUpdateSettings({ ...settings, mutedEvents: next });
    const meta = WATCH_EVENT_OPTIONS.find((o) => o.id === evType);
    onNotify(
      exists
        ? `Unmuted global alerts for ${meta?.shortLabel ?? evType}`
        : `Muted global alerts for ${meta?.shortLabel ?? evType}`,
    );
  };

  const handleToggleDomainMute = (domain: string, evType: WatchEventType) => {
    let added = false;
    const updated = entries.map((e) => {
      if (e.domain !== domain) return e;
      const cur = e.mutedEvents ?? [];
      const exists = cur.includes(evType);
      added = !exists;
      const next = exists ? cur.filter((x) => x !== evType) : [...cur, evType];
      return {
        ...e,
        mutedEvents: next.length > 0 ? next : undefined,
      };
    });
    onUpdateEntries(updated);
    const meta = WATCH_EVENT_OPTIONS.find((o) => o.id === evType);
    onNotify(
      added
        ? `Muted ${meta?.shortLabel ?? evType} alerts for ${domain}`
        : `Unmuted ${meta?.shortLabel ?? evType} alerts for ${domain}`,
    );
  };

  const handleResetDomainMutes = (domain: string) => {
    onUpdateEntries(
      entries.map((e) =>
        e.domain === domain ? { ...e, mutedEvents: undefined } : e,
      ),
    );
    onNotify(`Cleared event mutes for ${domain}`);
  };

  const handleSetMaintenance = (domain: string, hours: number | null) => {
    const maintenanceUntil =
      hours && hours > 0
        ? new Date(Date.now() + hours * 3600 * 1000).toISOString()
        : null;
    onUpdateEntries(
      entries.map((e) =>
        e.domain === domain
          ? {
              ...e,
              maintenanceUntil,
              maintenanceReason: maintenanceUntil ? `Snoozed ${hours}h` : null,
            }
          : e,
      ),
    );
    onNotify(
      maintenanceUntil
        ? `Snoozed Watchlist & Monitor alerts for ${domain} (${hours}h)`
        : `Ended maintenance window for ${domain}`,
    );
  };

  const parsedCsvCandidates = useMemo(
    () => parseRegistrarImportText(csvImportText),
    [csvImportText],
  );

  const handleCsvFileSelect = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const text = await file.text();
    setCsvImportText(text);
    setShowCsvImport(true);
  };

  const handleApplyCsvImport = () => {
    if (parsedCsvCandidates.length === 0) {
      onNotify("No valid domains found in CSV / Zone input");
      return;
    }
    const domains = parsedCsvCandidates.map((c) => c.domain);
    if (csvTarget === "watchlist" || csvTarget === "both") {
      onAddDomains(domains);
    }
    if (csvTarget === "portfolio" || csvTarget === "both") {
      const portfolios = loadPortfolios();
      const now = new Date().toISOString();
      const targetName = csvPortfolioName.trim() || "Imported Portfolio";
      const existing = portfolios.find(
        (p) => p.name.toLowerCase() === targetName.toLowerCase(),
      );
      if (existing) {
        const merged = Array.from(new Set([...existing.domains, ...domains]));
        savePortfolios(
          portfolios.map((p) =>
            p.id === existing.id ? { ...p, domains: merged, updatedAt: now } : p,
          ),
        );
      } else {
        savePortfolios([
          {
            id: `pf-${Date.now()}`,
            name: targetName,
            clientName: "",
            notes: "Imported from registrar CSV / zone list",
            domains,
            createdAt: now,
            updatedAt: now,
          },
          ...portfolios,
        ]);
      }
    }
    onNotify(`Imported ${domains.length} domain(s)`);
    setCsvImportText("");
    setShowCsvImport(false);
  };

  const handleEnableAlerts = async () => {
    const perm = await requestSystemNotificationPermission();
    setNotifPerm(perm);
    if (perm === "granted") {
      onUpdateSettings({ ...settings, desktopNotifications: true });
      const sysPrefs = loadSystemNotificationPrefs();
      saveSystemNotificationPrefs({
        ...sysPrefs,
        enabled: true,
        watchlistDrift: true,
      });
      onNotify("Native OS drift alerts enabled");
    } else if (perm === "unavailable") {
      onNotify("System notifications are unavailable in this runtime");
    } else {
      onNotify(`Notification permission: ${perm}`);
    }
  };

  const handleTestNotification = async () => {
    const sent = await sendNativeNotification({
      category: "test",
      title: "Domain Tools — Test Notification",
      body: "Native system notifications are active for Watchlist drift, flagged pages, and outages.",
    });
    const perm = await getSystemNotificationPermission();
    setNotifPerm(perm);
    if (sent) {
      onNotify("Sent native system test notification");
    } else {
      onNotify("Notification permission denied or unavailable on this OS");
    }
  };

  const handleExportWatchlist = async () => {
    const json = JSON.stringify(entries, null, 2);
    const saved = await saveExport("domain-watchlist.json", "json", json);
    if (saved) onNotify("Exported watchlist backup");
  };

  const handleImportJson = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        const existingSet = new Set(entries.map((x) => x.domain));
        const incoming: WatchlistEntry[] = [];
        for (const item of parsed) {
          if (item && typeof item.domain === "string") {
            const d = normalizeWatchDomain(item.domain);
            if (d && !existingSet.has(d)) {
              existingSet.add(d);
              incoming.push({
                domain: d,
                addedAt: item.addedAt || new Date().toISOString(),
                notes: typeof item.notes === "string" ? item.notes : undefined,
                paused: Boolean(item.paused),
                intervalMinutes:
                  typeof item.intervalMinutes === "number"
                    ? item.intervalMinutes
                    : null,
                mutedEvents: Array.isArray(item.mutedEvents)
                  ? item.mutedEvents
                  : undefined,
                lastCheckedAt: item.lastCheckedAt ?? null,
                baseline: item.baseline ?? null,
                latest: item.latest ?? null,
                drifts: Array.isArray(item.drifts) ? item.drifts : [],
              });
            }
          }
        }
        if (incoming.length > 0) {
          onUpdateEntries([...incoming, ...entries]);
          onNotify(`Imported ${incoming.length} domain(s) into Watchlist`);
        } else {
          onNotify("No new domains found in JSON file");
        }
      }
    } catch {
      onNotify("Invalid watchlist JSON file");
    } finally {
      e.target.value = "";
    }
  };

  const totalAlerts = entries.reduce((acc, e) => acc + e.drifts.length, 0);
  const unreadAlertsCount = alerts.filter((a) => !a.read).length;

  const expiringDomains = entries.filter(
    (e) =>
      e.latest?.domainDaysRemaining !== null &&
      e.latest?.domainDaysRemaining !== undefined &&
      e.latest.domainDaysRemaining <= 30,
  ).length;
  const expiringSsl = entries.filter(
    (e) =>
      e.latest?.sslDaysRemaining !== null &&
      e.latest?.sslDaysRemaining !== undefined &&
      e.latest.sslDaysRemaining <= 14,
  ).length;

  const nextAutoCheckSummary = useMemo(() => {
    if (!settings.autoCheckEnabled) return "Auto-check paused globally";
    const activeEntries = entries.filter((e) => !e.paused);
    if (activeEntries.length === 0) return "No active domains scheduled";
    const nextTimes = activeEntries
      .map((e) => getNextCheckTimestamp(e, settings))
      .filter((t): t is number => t !== null);
    if (nextTimes.length === 0) return "Scheduled";
    const earliest = Math.min(...nextTimes);
    return `Next auto-check ${formatCountdown(earliest)}`;
  }, [entries, settings]);

  const filteredAlerts = useMemo(() => {
    if (alertFilter === "unread") {
      return alerts.filter((a) => !a.read);
    }
    return alerts;
  }, [alerts, alertFilter]);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface p-4">
        <div className="flex items-center gap-2.5">
          <Bookmark className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          <div>
            <h2 className="text-sm font-semibold text-ink">
              Domain Watchlist &amp; Periodic Monitoring
            </h2>
            <p className="text-xs text-ink-muted">
              Saves domains locally, periodically checks DNS/SSL/WHOIS/HTTP for changes, and alerts you on drift.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={importRef}
            type="file"
            accept=".json,application/json"
            onChange={(e) => void handleImportJson(e)}
            className="hidden"
          />
          <input
            ref={csvFileRef}
            type="file"
            accept=".csv,.tsv,.txt,.zone"
            onChange={(e) => void handleCsvFileSelect(e)}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => setShowCsvImport((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            Import CSV / Zone
          </button>
          <button
            type="button"
            onClick={() => importRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
          >
            <Upload className="h-3.5 w-3.5" />
            Import
          </button>
          <button
            type="button"
            disabled={entries.length === 0}
            onClick={() => void handleExportWatchlist()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            Export
          </button>
          <button
            type="button"
            disabled={checking || entries.length === 0}
            onClick={() => onCheckDomains(entries.map((e) => e.domain))}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${checking ? "animate-spin" : ""}`} />
            {checking
              ? `Checking (${checkingDomains.length})...`
              : "Check All Now"}
          </button>
        </div>
      </div>

      {/* Periodic Scheduler & Alert Preferences Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface p-3.5 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-ink">
            <input
              type="checkbox"
              checked={settings.autoCheckEnabled}
              onChange={(e) =>
                onUpdateSettings({
                  ...settings,
                  autoCheckEnabled: e.target.checked,
                })
              }
              className="rounded border-line-strong"
            />
            <span>Periodic Auto-Check</span>
          </label>

          <select
            value={settings.intervalMinutes}
            disabled={!settings.autoCheckEnabled}
            onChange={(e) =>
              onUpdateSettings({
                ...settings,
                intervalMinutes: Number(e.target.value) as WatchlistIntervalMinutes,
              })
            }
            className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1 font-mono text-xs text-ink disabled:opacity-50"
          >
            {WATCHLIST_INTERVAL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <label className="inline-flex cursor-pointer items-center gap-1.5 text-ink-secondary">
            <input
              type="checkbox"
              checked={settings.checkOnStartup}
              onChange={(e) =>
                onUpdateSettings({
                  ...settings,
                  checkOnStartup: e.target.checked,
                })
              }
            />
            Check on startup
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
              checking
                ? "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300"
                : settings.autoCheckEnabled
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                  : "border-line bg-surface-alt text-ink-muted"
            }`}
          >
            <Clock className="h-3 w-3" />
            {checking ? "Running scheduled check..." : nextAutoCheckSummary}
          </span>

          <button
            type="button"
            onClick={() => {
              if (notifPerm !== "granted") {
                void handleEnableAlerts();
              } else {
                const nextDesktop = !settings.desktopNotifications;
                onUpdateSettings({
                  ...settings,
                  desktopNotifications: nextDesktop,
                });
                const sysPrefs = loadSystemNotificationPrefs();
                saveSystemNotificationPrefs({
                  ...sysPrefs,
                  watchlistDrift: nextDesktop,
                });
              }
            }}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
              notifPerm === "granted" && settings.desktopNotifications
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : "border-line-strong bg-surface-alt text-ink-secondary hover:text-ink"
            }`}
          >
            {notifPerm === "granted" && settings.desktopNotifications ? (
              <Bell className="h-3 w-3" />
            ) : (
              <BellOff className="h-3 w-3" />
            )}
            {notifPerm === "granted"
              ? settings.desktopNotifications
                ? "OS Alerts: On"
                : "OS Alerts: Off"
              : notifPerm === "denied"
                ? "Notifications Blocked"
                : "Enable OS Alerts"}
          </button>

          <button
            type="button"
            onClick={() => void handleTestNotification()}
            title="Send a test native OS notification"
            className="inline-flex items-center gap-1 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary transition hover:border-sky-500/40 hover:text-ink"
          >
            <Bell className="h-3 w-3 text-sky-600 dark:text-sky-400" />
            Test
          </button>

          <button
            type="button"
            onClick={() => {
              const nextSound = !settings.soundAlerts;
              onUpdateSettings({ ...settings, soundAlerts: nextSound });
              if (nextSound) playAlertChime();
            }}
            title="Toggle audible alert chime when changes are detected"
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
              settings.soundAlerts
                ? "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300"
                : "border-line-strong bg-surface-alt text-ink-muted hover:text-ink"
            }`}
          >
            {settings.soundAlerts ? (
              <Volume2 className="h-3 w-3" />
            ) : (
              <VolumeX className="h-3 w-3" />
            )}
            Chime {settings.soundAlerts ? "On" : "Off"}
          </button>

          <button
            type="button"
            onClick={() => setShowGlobalMutes((v) => !v)}
            title="Configure global notification mutes across all watched domains"
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
              (settings.mutedEvents?.length ?? 0) > 0
                ? "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                : showGlobalMutes
                  ? "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300"
                  : "border-line-strong bg-surface-alt text-ink-secondary hover:text-ink"
            }`}
          >
            <BellOff className="h-3 w-3" />
            <span>Muted Events</span>
            {(settings.mutedEvents?.length ?? 0) > 0 && (
              <span className="rounded-full bg-amber-500/25 px-1.5 py-0.2 font-mono text-[10px] font-bold">
                {settings.mutedEvents?.length}
              </span>
            )}
          </button>
        </div>
      </div>

      {showGlobalMutes && (
        <div className="rounded-xl border border-line bg-surface p-3.5 text-xs space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-semibold text-ink">
                Global Watch Event Mutes
              </div>
              <div className="text-[11px] text-ink-muted">
                Silenced event types won&apos;t trigger Alert History, desktop notifications, chimes, or badge counts for any watched domain (drift details stay visible on cards).
              </div>
            </div>
            {(settings.mutedEvents?.length ?? 0) > 0 && (
              <button
                type="button"
                onClick={() => {
                  onUpdateSettings({ ...settings, mutedEvents: [] });
                  onNotify("Cleared all global watch event mutes");
                }}
                className="rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
              >
                Clear All ({settings.mutedEvents?.length})
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {WATCH_EVENT_OPTIONS.map((opt) => {
              const muted = Boolean(settings.mutedEvents?.includes(opt.id));
              return (
                <button
                  key={opt.id}
                  type="button"
                  title={opt.description}
                  onClick={() => handleToggleGlobalMute(opt.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                    muted
                      ? "border-amber-500/45 bg-amber-500/15 text-amber-800 dark:text-amber-200"
                      : "border-line bg-surface-alt text-ink-secondary hover:border-sky-500/40 hover:text-ink"
                  }`}
                >
                  {muted && <BellOff className="h-3 w-3 shrink-0" />}
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {showCsvImport && (
        <div className="space-y-3 rounded-xl border border-line bg-surface p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-semibold text-ink">
                Registrar CSV / BIND Zone Domain Importer
              </div>
              <div className="text-[11px] text-ink-muted">
                Supports registrar CSV exports (Cloudflare, GoDaddy, Namecheap, Route 53), BIND zone files (<span className="font-mono">$ORIGIN</span> / <span className="font-mono">SOA</span>), or plain domain lists.
              </div>
            </div>
            <button
              type="button"
              onClick={() => csvFileRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
            >
              <Upload className="h-3 w-3" />
              Load .csv / .zone file
            </button>
          </div>
          <textarea
            rows={4}
            value={csvImportText}
            onChange={(e) => setCsvImportText(e.target.value)}
            placeholder={"domain,registrar,expiry\nexample.com,Cloudflare,2027-04-10\nacme.org,Namecheap,2026-12-30"}
            className="w-full rounded-lg border border-line-strong bg-canvas p-2.5 font-mono text-[11px] text-ink focus:border-sky-500 focus:outline-none"
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={csvTarget}
                onChange={(e) =>
                  setCsvTarget(e.target.value as "watchlist" | "portfolio" | "both")
                }
                className="rounded-md border border-line bg-canvas px-2.5 py-1 text-[11px] text-ink"
              >
                <option value="both">Add to Watchlist &amp; Portfolio</option>
                <option value="watchlist">Watchlist Only</option>
                <option value="portfolio">Portfolio Only</option>
              </select>
              {(csvTarget === "portfolio" || csvTarget === "both") && (
                <input
                  type="text"
                  value={csvPortfolioName}
                  onChange={(e) => setCsvPortfolioName(e.target.value)}
                  placeholder="Portfolio name"
                  className="rounded-md border border-line bg-canvas px-2.5 py-1 text-[11px] text-ink"
                />
              )}
              <span className="text-[11px] text-ink-muted">
                Detected {parsedCsvCandidates.length} valid domain(s)
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setShowCsvImport(false)}
                className="rounded-md px-2.5 py-1 text-[11px] text-ink-muted hover:text-ink"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={parsedCsvCandidates.length === 0}
                onClick={handleApplyCsvImport}
                className="rounded-lg bg-sky-600 px-3.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:opacity-40"
              >
                Import {parsedCsvCandidates.length} Domain(s)
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Add Domain Form & Summary */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-5">
        <div className="space-y-2 rounded-xl border border-line bg-surface p-3 lg:col-span-2">
          <form onSubmit={handleAdd} className="flex items-center gap-2">
            <input
              type="text"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              placeholder="Add domain(s) to watch (e.g. example.com)"
              className="flex-1 rounded-lg border border-line-strong bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted/70 focus:border-sky-500 focus:outline-none"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
            >
              <Plus className="h-3.5 w-3.5" />
              Watch
            </button>
            <button
              type="button"
              onClick={() => setShowBulkAdd((v) => !v)}
              className="rounded-lg border border-line bg-surface-alt px-2 py-1.5 text-[11px] text-ink-secondary hover:text-ink"
            >
              Bulk
            </button>
          </form>

          {showBulkAdd && (
            <div className="space-y-2 border-t border-line pt-2">
              <textarea
                rows={3}
                value={bulkText}
                onChange={(e) => setBulkText(e.target.value)}
                placeholder="Paste multiple domains separated by newlines, commas, or spaces..."
                className="w-full rounded-lg border border-line-strong bg-canvas p-2 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowBulkAdd(false)}
                  className="rounded-md px-2.5 py-1 text-[11px] text-ink-muted hover:text-ink"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleBulkAdd}
                  className="rounded-md bg-sky-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
                >
                  Add All &amp; Capture Baseline
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Watched Domains</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-ink">
            {entries.length}
          </div>
        </div>
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Active Drift Alerts</div>
          <div
            className={`mt-0.5 font-mono text-lg font-bold ${
              totalAlerts > 0
                ? "text-rose-700 dark:text-rose-300"
                : "text-emerald-700 dark:text-emerald-300"
            }`}
          >
            {totalAlerts}
          </div>
        </div>
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Expiring (WHOIS / SSL)</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-amber-700 dark:text-amber-300">
            {expiringDomains} / {expiringSsl}
          </div>
        </div>
      </div>

      {/* Sub-tab switcher */}
      <div className="flex items-center gap-1 border-b border-line pb-2">
        <button
          type="button"
          onClick={() => setSubTab("domains")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            subTab === "domains"
              ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-ink-muted hover:bg-surface-alt hover:text-ink"
          }`}
        >
          <Bookmark className="h-3.5 w-3.5" />
          Watched Domains ({entries.length})
        </button>
        <button
          type="button"
          onClick={() => setSubTab("ledger")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            subTab === "ledger"
              ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-ink-muted hover:bg-surface-alt hover:text-ink"
          }`}
        >
          <FileText className="h-3.5 w-3.5" />
          Change Ledger
        </button>
        <button
          type="button"
          onClick={() => setSubTab("calendar")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            subTab === "calendar"
              ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-ink-muted hover:bg-surface-alt hover:text-ink"
          }`}
        >
          <Calendar className="h-3.5 w-3.5" />
          Renewal Calendar
        </button>
        <button
          type="button"
          onClick={() => setSubTab("portfolios")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            subTab === "portfolios"
              ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-ink-muted hover:bg-surface-alt hover:text-ink"
          }`}
        >
          <FolderKanban className="h-3.5 w-3.5" />
          Portfolios
        </button>
        <button
          type="button"
          onClick={() => setSubTab("fleet")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            subTab === "fleet"
              ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-ink-muted hover:bg-surface-alt hover:text-ink"
          }`}
        >
          <Filter className="h-3.5 w-3.5" />
          Fleet Search
        </button>
        <button
          type="button"
          onClick={() => setSubTab("alerts")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            subTab === "alerts"
              ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
              : "text-ink-muted hover:bg-surface-alt hover:text-ink"
          }`}
        >
          <History className="h-3.5 w-3.5" />
          Alert History ({alerts.length})
          {unreadAlertsCount > 0 && (
            <span className="rounded-full bg-rose-500/20 px-1.5 py-0.2 font-mono text-[10px] font-bold text-rose-700 dark:text-rose-300">
              {unreadAlertsCount}
            </span>
          )}
        </button>
      </div>

      {/* Sub-Tab 1: Watched Domains */}
      {subTab === "domains" &&
        (entries.length === 0 ? (
          <div className="rounded-xl border border-dashed border-line bg-surface/60 px-6 py-12 text-center text-xs text-ink-muted">
            No domains in your watchlist yet. Add a domain above or click{" "}
            <span className="font-semibold text-ink">Watch</span> while inspecting
            any domain, in Recent Lookups, or in Bulk Checker.
          </div>
        ) : (
          <div className="space-y-3">
            {entries.map((entry) => {
              const snap = entry.latest ?? entry.baseline;
              const activeDrifts = filterAlertableDrifts(
                entry.drifts,
                entry,
                settings,
              );
              const hasDrifts = entry.drifts.length > 0;
              const hasActiveDrifts = activeDrifts.length > 0;
              const domainMuteCount = entry.mutedEvents?.length ?? 0;
              const isMuteEditorOpen = muteEditorDomain === entry.domain;
              const isCheckingThis = checking && checkingDomains.includes(entry.domain);
              const nextCheckMs = getNextCheckTimestamp(entry, settings);
              const lastCheckedRaw = entry.lastCheckedAt ?? snap?.capturedAt ?? null;
              const lastCheckedTs = lastCheckedRaw ? Date.parse(lastCheckedRaw) : NaN;
              const effectiveInterval = getEffectiveIntervalMinutes(entry, settings);

              return (
                <div
                  key={entry.domain}
                  className={`rounded-xl border bg-surface p-4 ${
                    entry.paused
                      ? "border-line opacity-80"
                      : hasActiveDrifts
                        ? "border-amber-500/40"
                        : "border-line"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onInspectDomain(entry.domain)}
                        className="font-mono text-sm font-semibold text-sky-700 hover:underline dark:text-sky-300"
                      >
                        {entry.domain}
                      </button>

                      {entry.paused && (
                        <span className="rounded-full border border-line bg-surface-alt px-2 py-0.5 text-[10px] font-semibold uppercase text-ink-muted">
                          Paused
                        </span>
                      )}

                      {isInMaintenance(entry) && entry.maintenanceUntil && (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                          <Clock className="h-3 w-3" />
                          Maintenance · {formatMaintenanceRemaining(entry.maintenanceUntil)}
                          <button
                            type="button"
                            onClick={() => handleSetMaintenance(entry.domain, null)}
                            className="ml-0.5 rounded bg-surface/80 px-1 text-[9px] hover:text-ink"
                          >
                            End
                          </button>
                        </span>
                      )}

                      {hasActiveDrifts ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-700 dark:text-amber-300">
                          <AlertTriangle className="h-3 w-3" />
                          {activeDrifts.length} Alert{activeDrifts.length === 1 ? "" : "s"}
                          {hasDrifts && activeDrifts.length < entry.drifts.length
                            ? ` (${entry.drifts.length - activeDrifts.length} muted)`
                            : ""}
                        </span>
                      ) : hasDrifts ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-line bg-surface-alt px-2 py-0.5 text-[11px] font-medium text-ink-muted">
                          <BellOff className="h-3 w-3" />
                          {entry.drifts.length} Muted
                        </span>
                      ) : snap ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" />
                          Matches Baseline
                        </span>
                      ) : (
                        <span className="rounded-full border border-line bg-surface-alt px-2 py-0.5 text-[11px] text-ink-muted">
                          Capturing Baseline...
                        </span>
                      )}

                      {snap?.healthGrade && (
                        <span className="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[11px] font-semibold text-ink">
                          Grade {snap.healthGrade}
                        </span>
                      )}

                      {nextCheckMs !== null && (
                        <span className="font-mono text-[10px] text-ink-muted">
                          Next: {formatCountdown(nextCheckMs)}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <select
                        value={entry.intervalMinutes ?? "global"}
                        onChange={(e) =>
                          handleEntryIntervalChange(entry.domain, e.target.value)
                        }
                        title="Check frequency for this domain"
                        className="rounded-md border border-line-strong bg-canvas px-2 py-1 font-mono text-[11px] text-ink-secondary"
                      >
                        <option value="global">
                          Global ({settings.intervalMinutes}m)
                        </option>
                        {WATCHLIST_INTERVAL_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.shortLabel}
                          </option>
                        ))}
                      </select>

                      <button
                        type="button"
                        onClick={() => handleTogglePause(entry.domain)}
                        title={
                          entry.paused
                            ? "Resume periodic checks"
                            : "Pause periodic checks for this domain"
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface-alt px-2 py-1 text-[11px] text-ink-secondary hover:text-ink"
                      >
                        {entry.paused ? (
                          <>
                            <Play className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                            Resume
                          </>
                        ) : (
                          <>
                            <Pause className="h-3 w-3" />
                            Pause
                          </>
                        )}
                      </button>

                      <button
                        type="button"
                        onClick={() =>
                          setMuteEditorDomain((cur) =>
                            cur === entry.domain ? null : entry.domain,
                          )
                        }
                        title="Mute specific watch events for this domain"
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium transition ${
                          domainMuteCount > 0
                            ? "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            : isMuteEditorOpen
                              ? "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300"
                              : "border-line-strong bg-surface-alt text-ink-secondary hover:text-ink"
                        }`}
                      >
                        <BellOff className="h-3 w-3" />
                        <span>Mute</span>
                        {domainMuteCount > 0 && (
                          <span className="rounded-full bg-amber-500/25 px-1 font-mono text-[10px] font-bold">
                            {domainMuteCount}
                          </span>
                        )}
                      </button>

                      <select
                        value=""
                        onChange={(e) => {
                          const v = e.target.value;
                          if (!v) return;
                          if (v === "clear") {
                            handleSetMaintenance(entry.domain, null);
                          } else {
                            handleSetMaintenance(entry.domain, Number.parseInt(v, 10));
                          }
                        }}
                        title="Temporary maintenance snooze (silences alerts & webhooks until window expires)"
                        className="rounded-md border border-line-strong bg-surface-alt px-2 py-1 text-[11px] text-ink-secondary"
                      >
                        <option value="">Snooze</option>
                        <option value="1">1h Maint.</option>
                        <option value="4">4h Maint.</option>
                        <option value="24">24h Maint.</option>
                        {isInMaintenance(entry) && <option value="clear">End Maint.</option>}
                      </select>

                      <button
                        type="button"
                        disabled={checking}
                        onClick={() => onCheckDomains([entry.domain])}
                        className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink disabled:opacity-40"
                      >
                        <RefreshCw
                          className={`h-3 w-3 ${isCheckingThis ? "animate-spin" : ""}`}
                        />
                        {isCheckingThis ? "Checking..." : "Check Now"}
                      </button>

                      {entry.latest && hasDrifts && (
                        <button
                          type="button"
                          onClick={() => handleAcceptBaseline(entry.domain)}
                          className="rounded-md border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 dark:text-sky-300"
                        >
                          Accept Baseline
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => onInspectDomain(entry.domain)}
                        className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink"
                      >
                        Inspect
                        <ArrowUpRight className="h-3 w-3" />
                      </button>

                      <button
                        type="button"
                        onClick={() => handleRemove(entry.domain)}
                        title="Remove from watchlist"
                        className="rounded-md border border-line-strong bg-surface-alt p-1 text-ink-muted hover:text-rose-600 dark:hover:text-rose-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {/* Inline Notes */}
                  <div className="mt-2 flex items-center gap-2 text-[11px]">
                    {editingNoteDomain === entry.domain ? (
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          handleSaveNote(entry.domain);
                        }}
                        className="flex flex-1 items-center gap-1.5"
                      >
                        <input
                          type="text"
                          value={noteDraft}
                          onChange={(e) => setNoteDraft(e.target.value)}
                          placeholder="Add note (e.g. Prod API, primary mail domain)..."
                          autoFocus
                          className="flex-1 rounded border border-line-strong bg-canvas px-2 py-0.5 text-[11px] text-ink focus:border-sky-500 focus:outline-none"
                        />
                        <button
                          type="submit"
                          className="rounded bg-sky-600 px-2 py-0.5 text-[11px] font-medium text-white dark:bg-sky-500 dark:text-slate-950"
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingNoteDomain(null)}
                          className="px-1.5 py-0.5 text-[11px] text-ink-muted hover:text-ink"
                        >
                          Cancel
                        </button>
                      </form>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setEditingNoteDomain(entry.domain);
                          setNoteDraft(entry.notes ?? "");
                        }}
                        className="inline-flex items-center gap-1 text-ink-muted hover:text-ink"
                      >
                        <FileText className="h-3 w-3" />
                        {entry.notes ? (
                          <span className="text-ink-secondary">{entry.notes}</span>
                        ) : (
                          <span className="italic">Add note...</span>
                        )}
                      </button>
                    )}
                    <span className="ml-auto font-mono text-[10px] text-ink-muted">
                      Interval: {effectiveInterval}m
                    </span>
                  </div>

                  {snap && (
                    <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-6">
                      <div className="rounded-lg border border-line bg-canvas px-2.5 py-1.5">
                        <div className="text-ink-muted">A / AAAA</div>
                        <div className="truncate font-mono text-ink">
                          {snap.aRecords.length > 0 ? snap.aRecords.join(", ") : "—"}
                          {snap.aaaaRecords && snap.aaaaRecords.length > 0
                            ? ` (+${snap.aaaaRecords.length} v6)`
                            : ""}
                        </div>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas px-2.5 py-1.5">
                        <div className="text-ink-muted">NS / MX</div>
                        <div className="truncate font-mono text-ink">
                          {snap.nsCount} NS · {snap.mxCount} MX
                        </div>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas px-2.5 py-1.5">
                        <div className="text-ink-muted">HTTP</div>
                        <div className="font-mono text-ink">
                          {snap.httpStatus != null ? `HTTP ${snap.httpStatus}` : "—"}
                        </div>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas px-2.5 py-1.5">
                        <div className="text-ink-muted">SSL Expiry</div>
                        <div className="font-mono text-ink">
                          {snap.sslDaysRemaining !== null
                            ? `${snap.sslDaysRemaining}d`
                            : "N/A"}
                        </div>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas px-2.5 py-1.5">
                        <div className="text-ink-muted">WHOIS Expiry</div>
                        <div className="font-mono text-ink">
                          {snap.domainDaysRemaining !== null
                            ? `${snap.domainDaysRemaining}d`
                            : "N/A"}
                        </div>
                      </div>
                      <div className="rounded-lg border border-line bg-canvas px-2.5 py-1.5">
                        <div className="text-ink-muted">Last Checked</div>
                        <div className="font-mono text-ink">
                          {Number.isFinite(lastCheckedTs)
                            ? formatRelativeAge(lastCheckedTs)
                            : "—"}
                        </div>
                      </div>
                    </div>
                  )}

                  {isMuteEditorOpen && (
                    <div className="mt-2.5 rounded-lg border border-line bg-canvas p-3 text-xs space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-ink">
                          Muted Watch Events for {entry.domain}
                        </span>
                        {domainMuteCount > 0 && (
                          <button
                            type="button"
                            onClick={() => handleResetDomainMutes(entry.domain)}
                            className="text-[11px] font-medium text-sky-600 hover:underline dark:text-sky-400"
                          >
                            Reset Domain Mutes
                          </button>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {WATCH_EVENT_OPTIONS.map((opt) => {
                          const mutedGlobally = Boolean(
                            settings.mutedEvents?.includes(opt.id),
                          );
                          const mutedHere = Boolean(
                            entry.mutedEvents?.includes(opt.id),
                          );
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              disabled={mutedGlobally}
                              title={
                                mutedGlobally
                                  ? "Muted globally in Watchlist settings"
                                  : opt.description
                              }
                              onClick={() =>
                                handleToggleDomainMute(entry.domain, opt.id)
                              }
                              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium transition ${
                                mutedGlobally
                                  ? "cursor-not-allowed border-line bg-surface-alt text-ink-muted opacity-70"
                                  : mutedHere
                                    ? "border-amber-500/45 bg-amber-500/15 text-amber-800 dark:text-amber-200"
                                    : "border-line bg-surface text-ink-secondary hover:border-sky-500/40 hover:text-ink"
                              }`}
                            >
                              {(mutedGlobally || mutedHere) && (
                                <BellOff className="h-2.5 w-2.5 shrink-0" />
                              )}
                              <span>{opt.shortLabel}</span>
                              {mutedGlobally && (
                                <span className="rounded bg-surface px-1 text-[9px] uppercase text-ink-muted">
                                  Global
                                </span>
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {hasDrifts && (
                    <div
                      className={`mt-3 space-y-1.5 rounded-lg border p-2.5 text-xs ${
                        hasActiveDrifts
                          ? "border-amber-500/30 bg-amber-500/10"
                          : "border-line bg-canvas"
                      }`}
                    >
                      {entry.drifts.map((d, idx) => {
                        const muteSource = getDriftMuteSource(
                          d,
                          entry,
                          settings,
                        );
                        const evType = driftEventType(d);
                        return (
                          <div
                            key={idx}
                            className={`flex flex-wrap items-center justify-between gap-2 ${
                              muteSource
                                ? "text-ink-muted opacity-75"
                                : d.severity === "critical"
                                  ? "font-medium text-rose-800 dark:text-rose-200"
                                  : "text-amber-900 dark:text-amber-200"
                            }`}
                          >
                            <div className="min-w-0 flex-1">
                              • <span className="font-semibold">[{d.field}]</span>{" "}
                              {d.message}
                              {muteSource && (
                                <span className="ml-2 rounded border border-line bg-surface px-1.5 py-0.2 text-[10px] font-medium text-ink-muted">
                                  {muteSource === "global"
                                    ? "Muted globally"
                                    : "Muted for domain"}
                                </span>
                              )}
                            </div>
                            {evType && muteSource !== "global" && (
                              <button
                                type="button"
                                onClick={() =>
                                  handleToggleDomainMute(entry.domain, evType)
                                }
                                title={
                                  muteSource === "domain"
                                    ? "Unmute this event type for this domain"
                                    : "Mute notifications for this event type on this domain"
                                }
                                className="inline-flex shrink-0 items-center gap-1 rounded border border-line bg-surface/80 px-2 py-0.5 text-[10px] font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
                              >
                                <BellOff className="h-2.5 w-2.5" />
                                {muteSource === "domain" ? "Unmute" : "Mute"}
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ))}

      {/* Sub-Tab 2: Renewal & SSL Calendar */}
      {subTab === "calendar" && (
        <RenewalCalendarPanel
          watchlistEntries={entries}
          onInspectDomain={onInspectDomain}
          onNotify={onNotify}
        />
      )}

      {/* Persistent Change History Ledger (SQLite) */}
      {subTab === "ledger" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={ledgerSearch}
                onChange={(e) => setLedgerSearch(e.target.value)}
                placeholder="Filter domain or message..."
                className="rounded-lg border border-line bg-canvas px-3 py-1 text-xs text-ink"
              />
              <select
                value={ledgerTypeFilter}
                onChange={(e) => setLedgerTypeFilter(e.target.value)}
                className="rounded-lg border border-line bg-canvas px-2.5 py-1 text-xs text-ink"
              >
                <option value="all">All Event Types</option>
                {WATCH_EVENT_OPTIONS.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.shortLabel}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void refreshLedger()}
                disabled={ledgerLoading}
                className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink"
              >
                {ledgerLoading ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <RefreshCw className="h-3 w-3" />
                )}
                Refresh
              </button>
              <button
                type="button"
                disabled={ledgerEntries.length === 0}
                onClick={() => {
                  const csv = [
                    ["Timestamp", "Domain", "Event Type", "Field", "Severity", "Source", "Muted", "Message"].join(","),
                    ...ledgerEntries.map((r) =>
                      [
                        r.detected_at,
                        r.domain,
                        r.event_type,
                        `"${r.field}"`,
                        r.severity,
                        r.source,
                        r.muted ? "yes" : "no",
                        `"${r.message.replace(/"/g, '""')}"`,
                      ].join(","),
                    ),
                  ].join("\n");
                  void saveExport("change-ledger.csv", "csv", csv).then((ok) => {
                    if (ok) onNotify("Exported change-ledger.csv");
                  });
                }}
                className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink disabled:opacity-40"
              >
                <Download className="h-3 w-3" />
                CSV
              </button>
              <button
                type="button"
                disabled={ledgerEntries.length === 0}
                onClick={() => {
                  void ledgerClearEvents(null).then(() => {
                    setLedgerEntries([]);
                    onNotify("Cleared change ledger");
                  });
                }}
                className="rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-muted hover:text-rose-600 disabled:opacity-40 dark:hover:text-rose-300"
              >
                Clear
              </button>
            </div>
          </div>

          {(() => {
            const q = ledgerSearch.trim().toLowerCase();
            const rows = q
              ? ledgerEntries.filter(
                  (r) =>
                    r.domain.toLowerCase().includes(q) ||
                    r.message.toLowerCase().includes(q) ||
                    r.field.toLowerCase().includes(q),
                )
              : ledgerEntries;
            if (rows.length === 0) {
              return (
                <div className="rounded-xl border border-dashed border-line bg-surface/60 px-6 py-12 text-center text-xs text-ink-muted">
                  No change events recorded yet. Detected Watchlist and Inspector configuration drifts are automatically logged here in SQLite.
                </div>
              );
            }
            return (
              <div className="overflow-x-auto rounded-xl border border-line bg-surface">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-surface-alt text-[11px] uppercase text-ink-muted">
                    <tr>
                      <th className="px-3 py-2">When</th>
                      <th className="px-3 py-2">Domain</th>
                      <th className="px-3 py-2">Field</th>
                      <th className="px-3 py-2">Detail</th>
                      <th className="px-3 py-2">Source</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {rows.map((r) => (
                      <tr key={r.id} className="hover:bg-surface-alt/50">
                        <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-ink-muted">
                          {new Date(r.detected_at).toLocaleString()}
                        </td>
                        <td className="px-3 py-2">
                          <button
                            type="button"
                            onClick={() => onInspectDomain(r.domain)}
                            className="font-mono font-semibold text-sky-700 hover:underline dark:text-sky-300"
                          >
                            {r.domain}
                          </button>
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              r.muted
                                ? "bg-surface-alt text-ink-muted"
                                : r.severity === "critical"
                                  ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                                  : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                            }`}
                          >
                            {r.field}
                            {r.muted ? " (muted)" : ""}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-[11px] text-ink">
                          {r.message}
                        </td>
                        <td className="px-3 py-2 font-mono text-[10px] uppercase text-ink-muted">
                          {r.source}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          })()}
        </div>
      )}

      {/* Sub-Tab 3: Alert History */}
      {subTab === "alerts" && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface p-3 text-xs">
            <div className="flex items-center gap-1.5">
              {(
                [
                  ["all", `All (${alerts.length})`],
                  ["unread", `Unread (${unreadAlertsCount})`],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setAlertFilter(id)}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    alertFilter === id
                      ? "bg-surface-alt text-ink ring-1 ring-line"
                      : "text-ink-muted hover:text-ink"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              {unreadAlertsCount > 0 && (
                <button
                  type="button"
                  onClick={onMarkAllAlertsRead}
                  className="rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
                >
                  Mark All Read
                </button>
              )}
              {alerts.length > 0 && (
                <button
                  type="button"
                  onClick={onClearAlerts}
                  className="rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-muted hover:text-rose-600 dark:hover:text-rose-300"
                >
                  Clear History
                </button>
              )}
            </div>
          </div>

          {filteredAlerts.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line bg-surface/60 px-6 py-12 text-center text-xs text-ink-muted">
              No change alerts recorded yet. When a watched domain drifts from its baseline, alerts appear here.
            </div>
          ) : (
            <div className="space-y-2">
              {filteredAlerts.map((evt) => (
                <div
                  key={evt.id}
                  onClick={() => {
                    if (!evt.read) onMarkAlertRead(evt.id);
                  }}
                  className={`rounded-xl border p-3.5 text-xs transition ${
                    evt.read
                      ? "border-line bg-surface"
                      : "border-amber-500/40 bg-amber-500/[0.06]"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {!evt.read && (
                        <span className="h-2 w-2 rounded-full bg-rose-500" />
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          onMarkAlertRead(evt.id);
                          onInspectDomain(evt.domain);
                        }}
                        className="font-mono text-sm font-semibold text-sky-700 hover:underline dark:text-sky-300"
                      >
                        {evt.domain}
                      </button>
                      <span className="rounded border border-line bg-surface-alt px-1.5 py-0.5 font-mono text-[10px] uppercase text-ink-muted">
                        {evt.source}
                      </span>
                      <span className="text-[11px] text-ink-muted">
                        {formatRelativeAge(Date.parse(evt.detectedAt))} ·{" "}
                        {new Date(evt.detectedAt).toLocaleString()}
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        onMarkAlertRead(evt.id);
                        onInspectDomain(evt.domain);
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink"
                    >
                      Inspect Domain
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  </div>

                  <div className="mt-2 space-y-1">
                    {evt.drifts.map((d, i) => (
                      <div
                        key={i}
                        className={
                          d.severity === "critical"
                            ? "font-medium text-rose-700 dark:text-rose-300"
                            : "text-amber-800 dark:text-amber-200"
                        }
                      >
                        • <span className="font-semibold">[{d.field}]</span> {d.message}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {subTab === "portfolios" && (
        <PortfoliosPanel
          onInspectDomain={onInspectDomain}
          onNotify={onNotify}
        />
      )}
      {subTab === "fleet" && (
        <FleetSearchPanel
          watchlist={entries}
          onInspectDomain={onInspectDomain}
          onNotify={onNotify}
        />
      )}
    </div>
  );
}
