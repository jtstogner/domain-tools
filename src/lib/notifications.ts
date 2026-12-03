import { invoke } from "@tauri-apps/api/core";

export type SystemNotificationCategory =
  | "watchlistDrift"
  | "flaggedPages"
  | "ga4Visitors"
  | "uptimeOutages";

export interface SystemNotificationPrefs {
  enabled: boolean;
  watchlistDrift: boolean;
  flaggedPages: boolean;
  ga4Visitors: boolean;
  uptimeOutages: boolean;
}

export type SystemNotificationPermission =
  | "granted"
  | "denied"
  | "default"
  | "unavailable";

export const SYSTEM_NOTIFICATION_PREFS_KEY =
  "domain_tools_system_notifications_v1";
export const SYSTEM_NOTIF_PREFS_EVENT = "domain-tools-notif-prefs-changed";

const DEFAULT_PREFS: SystemNotificationPrefs = {
  enabled: true,
  watchlistDrift: true,
  flaggedPages: true,
  ga4Visitors: true,
  uptimeOutages: true,
};

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function loadSystemNotificationPrefs(): SystemNotificationPrefs {
  try {
    const raw = localStorage.getItem(SYSTEM_NOTIFICATION_PREFS_KEY);
    if (!raw) return { ...DEFAULT_PREFS };
    const parsed = JSON.parse(raw) as Partial<SystemNotificationPrefs>;
    return {
      enabled:
        typeof parsed.enabled === "boolean"
          ? parsed.enabled
          : DEFAULT_PREFS.enabled,
      watchlistDrift:
        typeof parsed.watchlistDrift === "boolean"
          ? parsed.watchlistDrift
          : DEFAULT_PREFS.watchlistDrift,
      flaggedPages:
        typeof parsed.flaggedPages === "boolean"
          ? parsed.flaggedPages
          : DEFAULT_PREFS.flaggedPages,
      ga4Visitors:
        typeof parsed.ga4Visitors === "boolean"
          ? parsed.ga4Visitors
          : DEFAULT_PREFS.ga4Visitors,
      uptimeOutages:
        typeof parsed.uptimeOutages === "boolean"
          ? parsed.uptimeOutages
          : DEFAULT_PREFS.uptimeOutages,
    };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

export function saveSystemNotificationPrefs(
  prefs: SystemNotificationPrefs,
): void {
  try {
    localStorage.setItem(SYSTEM_NOTIFICATION_PREFS_KEY, JSON.stringify(prefs));
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent(SYSTEM_NOTIF_PREFS_EVENT));
    }
  } catch {
    // Ignore storage quota errors
  }
}

function normalizePermissionState(
  raw: string | undefined,
): SystemNotificationPermission {
  if (raw === "granted" || raw === "denied" || raw === "default") {
    return raw;
  }
  return "unavailable";
}

export async function getSystemNotificationPermission(): Promise<SystemNotificationPermission> {
  if (isTauriRuntime()) {
    try {
      const state = await invoke<string>("notification_permission_state");
      return normalizePermissionState(state);
    } catch {
      return "unavailable";
    }
  }
  if (typeof window === "undefined" || !("Notification" in window)) {
    return "unavailable";
  }
  return normalizePermissionState(window.Notification.permission);
}

export async function requestSystemNotificationPermission(): Promise<SystemNotificationPermission> {
  if (isTauriRuntime()) {
    try {
      const state = await invoke<string>("notification_request_permission");
      return normalizePermissionState(state);
    } catch {
      return "unavailable";
    }
  }
  if (typeof window === "undefined" || !("Notification" in window)) {
    return "unavailable";
  }
  try {
    const perm = await window.Notification.requestPermission();
    return normalizePermissionState(perm);
  } catch {
    return "unavailable";
  }
}

export async function sendNativeNotification(opts: {
  category?: SystemNotificationCategory | "test";
  title: string;
  body: string;
  onClick?: () => void;
}): Promise<boolean> {
  if (opts.category && opts.category !== "test") {
    const prefs = loadSystemNotificationPrefs();
    if (!prefs.enabled || !prefs[opts.category]) {
      return false;
    }
  }

  if (isTauriRuntime()) {
    try {
      return await invoke<boolean>("send_system_notification", {
        title: opts.title,
        body: opts.body,
      });
    } catch {
      return false;
    }
  }

  if (typeof window === "undefined" || !("Notification" in window)) {
    return false;
  }

  const triggerWeb = (): boolean => {
    try {
      const n = new window.Notification(opts.title, { body: opts.body });
      if (opts.onClick) {
        n.onclick = () => {
          try {
            window.focus();
          } catch {
            // Ignore focus errors
          }
          opts.onClick?.();
        };
      }
      return true;
    } catch {
      return false;
    }
  };

  if (window.Notification.permission === "granted") {
    return triggerWeb();
  }
  if (window.Notification.permission === "default") {
    try {
      const perm = await window.Notification.requestPermission();
      if (perm === "granted") {
        return triggerWeb();
      }
    } catch {
      return false;
    }
  }
  return false;
}
