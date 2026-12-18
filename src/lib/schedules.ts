export type AuditScheduleCadence = "daily" | "weekly" | "monthly";

export interface ScheduledAuditJob {
  id: string;
  domain: string;
  cadence: AuditScheduleCadence;
  archiveDir: string;
  format: "html" | "md";
  notifyWebhook: boolean;
  enabled: boolean;
  lastRunAt: string | null;
  lastSavedPath: string | null;
  lastError: string | null;
}

const SCHEDULES_KEY = "domain_tools_schedules_v1";

export function loadSchedules(): ScheduledAuditJob[] {
  try {
    const raw = localStorage.getItem(SCHEDULES_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveSchedules(list: ScheduledAuditJob[]): void {
  try {
    localStorage.setItem(SCHEDULES_KEY, JSON.stringify(list));
  } catch {
    // ignore storage errors
  }
}

export function cadenceIntervalMs(cadence: AuditScheduleCadence): number {
  switch (cadence) {
    case "daily":
      return 24 * 60 * 60 * 1000;
    case "weekly":
      return 7 * 24 * 60 * 60 * 1000;
    case "monthly":
      return 30 * 24 * 60 * 60 * 1000;
  }
}

export function isScheduleDue(
  job: ScheduledAuditJob,
  nowMs = Date.now(),
): boolean {
  if (!job.enabled || !job.domain.trim()) return false;
  if (!job.lastRunAt) return true;
  const lastMs = Date.parse(job.lastRunAt);
  if (Number.isNaN(lastMs)) return true;
  return nowMs - lastMs >= cadenceIntervalMs(job.cadence);
}

const BACKUP_LOCAL_KEYS = [
  "domain_tools_watchlist_v1",
  "domain_tools_watchlist_settings_v1",
  "domain_tools_portfolios_v1",
  "domain_tools_schedules_v1",
  "domain_tools_client_branding_v1",
  "domain_tools_history_v1",
  "domain_tools_theme_v1",
  "domain_tools_minimize_to_tray_v1",
  "domain_tools_tab_prefs_v1",
  "domain_tools_system_notifications_v1",
  "domain_tools_map_style_v1",
] as const;

export function collectBackupLocalState(): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of BACKUP_LOCAL_KEYS) {
    try {
      const val = localStorage.getItem(key);
      if (val !== null) {
        try {
          out[key] = JSON.parse(val);
        } catch {
          out[key] = val;
        }
      }
    } catch {
      // ignore storage errors
    }
  }
  return out;
}

export function restoreBackupLocalState(
  state: Record<string, unknown>,
): number {
  let restored = 0;
  for (const key of BACKUP_LOCAL_KEYS) {
    if (!(key in state)) continue;
    try {
      const val = state[key];
      localStorage.setItem(
        key,
        typeof val === "string" ? val : JSON.stringify(val),
      );
      restored += 1;
    } catch {
      // ignore
    }
  }
  return restored;
}
