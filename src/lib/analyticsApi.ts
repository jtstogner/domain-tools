import { invoke } from "@tauri-apps/api/core";
import type {
  AnalyticsAlertRecord,
  AnalyticsConnectionTestResult,
  AnalyticsDailyActivityResponse,
  AnalyticsDomainConfigInput,
  AnalyticsDomainConfigSummary,
  AnalyticsDomainSyncStatus,
  AnalyticsPollResult,
  AnalyticsRealtimeSnapshot,
  AnalyticsVisitorProfile,
  GscReport,
} from "../types/analytics";

export async function analyticsListDomains(): Promise<
  AnalyticsDomainConfigSummary[]
> {
  return invoke<AnalyticsDomainConfigSummary[]>("analytics_list_domains");
}

export async function analyticsSaveDomain(
  input: AnalyticsDomainConfigInput,
): Promise<AnalyticsDomainConfigSummary> {
  return invoke<AnalyticsDomainConfigSummary>("analytics_save_domain", {
    input,
  });
}

export async function analyticsDeleteDomain(
  domain: string,
  deleteHistory: boolean,
): Promise<void> {
  return invoke<void>("analytics_delete_domain", {
    domain,
    deleteHistory,
  });
}

export async function analyticsTestConnection(
  domain: string,
  propertyId: string,
  credentialsJson: string,
): Promise<AnalyticsConnectionTestResult> {
  return invoke<AnalyticsConnectionTestResult>("analytics_test_connection", {
    domain,
    propertyId,
    credentialsJson,
  });
}

export async function analyticsFetchRealtime(
  domain: string,
  forceRefresh = false,
): Promise<AnalyticsPollResult> {
  return invoke<AnalyticsPollResult>("analytics_fetch_realtime", {
    domain,
    forceRefresh,
  });
}

export async function analyticsFetchDailyActivity(
  domain: string,
  startDate = "today",
  forceRefresh = false,
): Promise<AnalyticsDailyActivityResponse> {
  return invoke<AnalyticsDailyActivityResponse>(
    "analytics_fetch_daily_activity",
    {
      domain,
      startDate,
      forceRefresh,
    },
  );
}

export async function analyticsSyncAllDaily(): Promise<
  AnalyticsDomainSyncStatus[]
> {
  return invoke<AnalyticsDomainSyncStatus[]>("analytics_sync_all_daily");
}

export async function analyticsSetFlaggedPages(
  domain: string,
  pages: string[],
): Promise<string[]> {
  return invoke<string[]>("analytics_set_flagged_pages", {
    domain,
    pages,
  });
}

export async function analyticsListAlerts(
  domain?: string | null,
  limit = 100,
): Promise<AnalyticsAlertRecord[]> {
  return invoke<AnalyticsAlertRecord[]>("analytics_list_alerts", {
    domain: domain?.trim() || null,
    limit,
  });
}

export async function analyticsClearAlerts(
  domain?: string | null,
): Promise<void> {
  return invoke<void>("analytics_clear_alerts", {
    domain: domain?.trim() || null,
  });
}

export async function analyticsGetCachedSnapshot(
  domain: string,
): Promise<AnalyticsRealtimeSnapshot | null> {
  return invoke<AnalyticsRealtimeSnapshot | null>(
    "analytics_get_cached_snapshot",
    { domain },
  );
}

export async function analyticsFetchGscReport(
  domain: string,
  days = 28,
  siteUrlOverride?: string | null,
  forceRefresh = false,
): Promise<GscReport> {
  return invoke<GscReport>("analytics_fetch_gsc_report", {
    domain,
    days,
    siteUrlOverride: siteUrlOverride?.trim() || null,
    forceRefresh,
  });
}

export async function analyticsSaveGscSiteUrl(
  domain: string,
  siteUrl: string | null,
): Promise<void> {
  return invoke<void>("analytics_save_gsc_site_url", {
    domain,
    siteUrl: siteUrl?.trim() || null,
  });
}

// ---------------------------------------------------------------------------
// Distinct Web Audio Chimes (modeled on nrs_live_analytics/sound_alerts.py)
// ---------------------------------------------------------------------------

let sharedAudioCtx: AudioContext | null = null;

function getAudioContext(): AudioContext | null {
  if (typeof window === "undefined") return null;
  const Ctor =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext })
      .webkitAudioContext;
  if (!Ctor) return null;
  if (!sharedAudioCtx) {
    sharedAudioCtx = new Ctor();
  }
  if (sharedAudioCtx.state === "suspended") {
    void sharedAudioCtx.resume().catch(() => {});
  }
  return sharedAudioCtx;
}

/** Bright ascending crystal bell chime (C5 -> E5 -> C6 + G5) for new visitors. */
export function playNewVisitorChime(): void {
  try {
    const ctx = getAudioContext();
    if (!ctx) return;
    const now = ctx.currentTime;
    const notes: [number, number, number, number][] = [
      [0.0, 0.26, 523.25, 0.12], // C5
      [0.11, 0.28, 659.25, 0.13], // E5
      [0.22, 0.45, 1046.5, 0.15], // C6
      [0.22, 0.45, 783.99, 0.08], // G5 harmony
    ];
    for (const [offset, dur, freq, gainPeak] of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(freq, now + offset);
      gain.gain.setValueAtTime(0.0001, now + offset);
      gain.gain.exponentialRampToValueAtTime(gainPeak, now + offset + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + dur + 0.02);
    }
  } catch {
    // Ignore blocked Web Audio errors
  }
}

/** Distinctive 'Boomerang' motif (high -> low -> sweeping return) for returning visitors. */
export function playReturningVisitorChime(): void {
  try {
    const ctx = getAudioContext();
    if (!ctx) return;
    const now = ctx.currentTime;

    const scheduleGlide = (
      offset: number,
      dur: number,
      fStart: number,
      fEnd: number,
      type: OscillatorType,
      peak: number,
    ) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(fStart, now + offset);
      osc.frequency.exponentialRampToValueAtTime(fEnd, now + offset + dur * 0.55);
      gain.gain.setValueAtTime(0.0001, now + offset);
      gain.gain.exponentialRampToValueAtTime(peak, now + offset + 0.01);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + dur + 0.02);
    };

    scheduleGlide(0.0, 0.13, 739.99, 554.37, "triangle", 0.14);
    scheduleGlide(0.12, 0.16, 220.0, 220.0, "triangle", 0.15);
    scheduleGlide(0.27, 0.12, 554.37, 659.25, "triangle", 0.12);
    scheduleGlide(0.39, 0.42, 659.25, 880.0, "sine", 0.15);
    scheduleGlide(0.39, 0.42, 1108.73, 1108.73, "sine", 0.07);
  } catch {
    // Ignore blocked Web Audio errors
  }
}

/** Distinct 3-note golden fanfare chime when a flagged page is viewed. */
export function playFlaggedPageChime(): void {
  try {
    const ctx = getAudioContext();
    if (!ctx) return;
    const now = ctx.currentTime;
    const notes: [number, number, number][] = [
      [0.0, 0.18, 783.99], // G5
      [0.14, 0.18, 987.77], // B5
      [0.28, 0.45, 1318.51], // E6
    ];
    for (const [offset, dur, freq] of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(freq, now + offset);
      gain.gain.setValueAtTime(0.0001, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.16, now + offset + 0.012);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + dur + 0.02);
    }
  } catch {
    // Ignore blocked Web Audio errors
  }
}

export function sendAnalyticsDesktopNotification(
  title: string,
  body: string,
  onClick?: () => void,
): void {
  if (typeof window === "undefined" || !("Notification" in window)) return;
  const trigger = () => {
    try {
      const n = new Notification(title, { body });
      if (onClick) {
        n.onclick = () => {
          window.focus();
          onClick();
        };
      }
    } catch {
      // Ignore notification errors
    }
  };

  if (Notification.permission === "granted") {
    trigger();
  } else if (Notification.permission === "default") {
    void Notification.requestPermission()
      .then((perm) => {
        if (perm === "granted") trigger();
      })
      .catch(() => {});
  }
}

export function formatEngagement(seconds: number, events: number): string {
  if (seconds <= 0) return `${events} events`;
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return mins > 0 ? `${mins}m ${secs}s engaged` : `${secs}s engaged`;
}

export function formatLocationDisplay(
  city: string,
  country: string,
  countryId: string,
): string {
  const clean = (city || "").trim();
  if (clean && !["(not set)", "not set"].includes(clean.toLowerCase())) {
    if (countryId === "US") return `${clean}, US`;
    return `${clean}, ${country || countryId}`;
  }
  return country || countryId || "Unknown";
}

export function formatVisitorLocationLabel(
  city: string,
  countryId: string,
): string {
  const clean = (city || "").trim();
  if (clean && !["(not set)", "not set"].includes(clean.toLowerCase())) {
    return countryId ? `${clean}, ${countryId}` : clean;
  }
  return countryId ? `Unspecified (${countryId})` : "Unknown";
}

export function formatDailyActivityCsv(
  profiles: AnalyticsVisitorProfile[],
): string {
  const esc = (v: string | number) => {
    const s = String(v ?? "");
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const header = [
    "domain",
    "property_id",
    "visitor_id",
    "user_type",
    "city",
    "country_id",
    "device",
    "os",
    "active_users",
    "total_views",
    "total_events",
    "engagement_seconds",
    "first_seen",
    "last_seen",
    "is_live_now",
    "pages_visited",
  ].join(",");

  const rows = profiles.map((p) => {
    const pages = p.steps
      .map((s) => `${s.timestamp_str} ${s.short_page || s.page_title} (${s.page_path})`)
      .join(" -> ");
    return [
      p.domain,
      p.property_id,
      p.visitor_id,
      p.user_type,
      p.city,
      p.country_id,
      p.device_category,
      p.operating_system,
      p.active_users,
      p.total_views,
      p.total_events,
      p.total_engagement_seconds,
      p.first_seen,
      p.last_seen,
      p.is_live_now ? "yes" : "no",
      pages,
    ]
      .map(esc)
      .join(",");
  });

  return [header, ...rows].join("\n");
}
