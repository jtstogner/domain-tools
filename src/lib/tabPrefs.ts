export interface InspectorTabMeta {
  id: string;
  label: string;
}

export const ALL_INSPECTOR_TABS: InspectorTabMeta[] = [
  { id: "records", label: "Records" },
  { id: "propagation", label: "Propagation & Geo" },
  { id: "trace", label: "Trace" },
  { id: "security", label: "Security" },
  { id: "tls", label: "SSL / TLS" },
  { id: "network", label: "Network & Map" },
  { id: "redirects", label: "Redirects" },
  { id: "health", label: "Health" },
  { id: "reputation", label: "Reputation" },
  { id: "subdomains", label: "Subdomains" },
  { id: "typosquat", label: "Lookalikes" },
  { id: "ports", label: "Ports" },
  { id: "whois", label: "WHOIS & Transfer" },
  { id: "website", label: "Website" },
  { id: "seo", label: "SEO & Social" },
  { id: "performance", label: "Perf" },
  { id: "site-audit", label: "Site Audit" },
  { id: "analytics", label: "Analytics" },
  { id: "diff", label: "DNS Diff & Cutover" },
  { id: "zone", label: "Zone & Sync" },
  { id: "admin-ops", label: "Admin Ops" },
];

export type TabPresetId = "all" | "agency" | "secops" | "email_dns" | "custom";

export interface TabPreferences {
  preset: TabPresetId;
  hiddenTabs: string[];
}

export const TAB_PRESETS: {
  id: Exclude<TabPresetId, "custom">;
  label: string;
  description: string;
  visibleTabs: string[];
}[] = [
  {
    id: "all",
    label: "All Tools",
    description: "Show every inspector tab",
    visibleTabs: ALL_INSPECTOR_TABS.map((t) => t.id),
  },
  {
    id: "agency",
    label: "Agency & Client Audit",
    description: "Health, Site Audit, SEO, Performance, Analytics & Records",
    visibleTabs: [
      "records",
      "health",
      "reputation",
      "website",
      "seo",
      "performance",
      "site-audit",
      "analytics",
      "tls",
      "security",
      "whois",
      "admin-ops",
    ],
  },
  {
    id: "secops",
    label: "Infra & SecOps",
    description: "Security, TLS, Network Map, Subdomains, Lookalikes, Ports, Site Audit",
    visibleTabs: [
      "records",
      "propagation",
      "trace",
      "security",
      "tls",
      "network",
      "redirects",
      "health",
      "reputation",
      "subdomains",
      "typosquat",
      "ports",
      "whois",
      "site-audit",
      "admin-ops",
    ],
  },
  {
    id: "email_dns",
    label: "DNS & Mail Ops",
    description: "Records, Propagation, Geo-DNS, Trace, Security, Diff/Cutover & Zone Sync",
    visibleTabs: [
      "records",
      "propagation",
      "trace",
      "security",
      "health",
      "whois",
      "diff",
      "zone",
      "admin-ops",
    ],
  },
];

const TAB_PREFS_KEY = "domain_tools_tab_prefs_v1";

export function loadTabPrefs(): TabPreferences {
  try {
    const raw = localStorage.getItem(TAB_PREFS_KEY);
    if (!raw) return { preset: "all", hiddenTabs: [] };
    const parsed = JSON.parse(raw) as Partial<TabPreferences>;
    return {
      preset:
        parsed.preset &&
        ["all", "agency", "secops", "email_dns", "custom"].includes(parsed.preset)
          ? parsed.preset
          : "all",
      hiddenTabs: Array.isArray(parsed.hiddenTabs)
        ? parsed.hiddenTabs.filter((x): x is string => typeof x === "string")
        : [],
    };
  } catch {
    return { preset: "all", hiddenTabs: [] };
  }
}

export function saveTabPrefs(prefs: TabPreferences): void {
  try {
    localStorage.setItem(TAB_PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore
  }
}

export function applyTabPreset(presetId: Exclude<TabPresetId, "custom">): TabPreferences {
  const def = TAB_PRESETS.find((p) => p.id === presetId) ?? TAB_PRESETS[0];
  const visible = new Set(def.visibleTabs);
  const hiddenTabs = ALL_INSPECTOR_TABS.filter((t) => !visible.has(t.id)).map(
    (t) => t.id,
  );
  return { preset: presetId, hiddenTabs };
}

export function isTabVisible(prefs: TabPreferences, tabId: string, activeTab: string): boolean {
  if (tabId === activeTab) return true;
  return !prefs.hiddenTabs.includes(tabId);
}
