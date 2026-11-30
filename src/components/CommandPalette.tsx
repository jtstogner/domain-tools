import {
  Activity,
  BarChart3,
  Bookmark,
  CalendarClock,
  ClipboardCheck,
  Command,
  FileDiff,
  Gauge,
  Globe2,
  Layers,
  LayoutDashboard,
  ListChecks,
  Minimize2,
  Radar,
  Radio,
  RefreshCw,
  Search,
  SearchCheck,
  Shield,
  SunMoon,
  Trash2,
  Webhook,
  Wrench,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

export interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  onInspectDomain: (domain: string) => void;
  onDeepScanIp: (ip: string) => void;
  onSwitchWorkspace: (ws: string) => void;
  onSelectInspectorTab: (tab: string) => void;
  hasReport: boolean;
  recentDomains: string[];
  watchlistDomains: string[];
  analyticsDomains: string[];
  onToggleTheme: () => void;
  onToggleTray: () => void;
  onOpenWebhooks: () => void;
  onOpenBackupSchedules?: () => void;
  onSyncAnalytics: () => void;
  onClearCache: () => void;
  onCheckUpdates?: () => void;
}

interface PaletteItem {
  id: string;
  section: string;
  title: string;
  subtitle?: string;
  keywords?: string;
  icon: typeof Command;
  run: () => void;
}

function isIpLike(value: string): boolean {
  const clean = value.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
  if (clean.includes(":") && /^[0-9a-fA-F:]+$/.test(clean)) return true;
  return false;
}

function isDomainLike(value: string): boolean {
  const clean = value
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "");
  return (
    clean.length >= 3 &&
    !clean.includes(" ") &&
    clean.includes(".") &&
    !isIpLike(clean)
  );
}

export function CommandPalette({
  isOpen,
  onClose,
  onInspectDomain,
  onDeepScanIp,
  onSwitchWorkspace,
  onSelectInspectorTab,
  hasReport,
  recentDomains,
  watchlistDomains,
  analyticsDomains,
  onToggleTheme,
  onToggleTray,
  onOpenWebhooks,
  onOpenBackupSchedules,
  onSyncAnalytics,
  onClearCache,
  onCheckUpdates,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (isOpen) {
      setQuery("");
      setSelectedIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [isOpen]);

  const allItems = useMemo<PaletteItem[]>(() => {
    const items: PaletteItem[] = [];
    const q = query.trim();

    if (isIpLike(q)) {
      items.push({
        id: `omnibox-ip-${q}`,
        section: "Quick Launch",
        title: `Deep Scan IP ${q}`,
        subtitle: "Open IP Deep Scan workspace with rDNS, BGP, geo, and port posture",
        keywords: `ip scan ${q}`,
        icon: Radar,
        run: () => onDeepScanIp(q),
      });
    } else if (isDomainLike(q)) {
      const cleanDomain = q
        .replace(/^https?:\/\//i, "")
        .replace(/\/.*$/, "")
        .toLowerCase();
      items.push({
        id: `omnibox-domain-${cleanDomain}`,
        section: "Quick Launch",
        title: `Inspect domain ${cleanDomain}`,
        subtitle: "Run full DNS, SSL/TLS, health, and WHOIS inspection",
        keywords: `lookup query inspect ${cleanDomain}`,
        icon: Globe2,
        run: () => onInspectDomain(cleanDomain),
      });
    }

    const workspaces: [string, string, string, typeof Command][] = [
      ["home", "Workspace: Home Dashboard", "Overview KPIs, expirations, alerts & omnibox", LayoutDashboard],
      ["inspector", "Workspace: Domain Inspector", "DNS records, health, TLS, WHOIS, SEO & perf", Globe2],
      ["ip-scan", "Workspace: IP Deep Scan", "IPv4/IPv6 rDNS, BGP prefix, RPKI, Shodan InternetDB", Radar],
      ["watchlist", "Workspace: Watchlist & Calendar", "Monitored domains, drift alerts, expiry calendar", Bookmark],
      ["bulk", "Workspace: Bulk Checker", "Multi-domain batch DNS/SSL/expiry table", ListChecks],
      ["monitor", "Workspace: Live Monitor", "Real-time probe stream & SQLite SLA history", Radio],
      ["analytics", "Workspace: Analytics & GSC", "Google Analytics 4 realtime/daily & Search Console", BarChart3],
      ["utilities", "Workspace: Utilities", "CIDR, DMARC/SPF builders, PEM decoder, DNSBL, robots.txt", Wrench],
    ];
    for (const [id, title, subtitle, icon] of workspaces) {
      items.push({
        id: `ws-${id}`,
        section: "Workspaces",
        title,
        subtitle,
        keywords: `${id} ${title} ${subtitle}`,
        icon,
        run: () => onSwitchWorkspace(id),
      });
    }

    if (hasReport) {
      const tabs: [string, string, typeof Command][] = [
        ["records", "Tab: DNS Records", Globe2],
        ["propagation", "Tab: Propagation & Global Geo-DNS (ECS)", Globe2],
        ["trace", "Tab: DNS Delegation Trace", Activity],
        ["network", "Tab: Network, RPKI & Topology Map", Activity],
        ["whois", "Tab: WHOIS & Registrar Transfer Readiness", Globe2],
        ["health", "Tab: Domain Health & Remediation", Shield],
        ["security", "Tab: Email Security (SPF/DKIM/DMARC/BIMI)", Shield],
        ["tls", "Tab: TLS & Certificates", Activity],
        ["website", "Tab: Website Stack & Cookies", Layers],
        ["seo", "Tab: SEO & Social Preview", SearchCheck],
        ["performance", "Tab: Performance & PageSpeed", Gauge],
        ["site-audit", "Tab: Site Audit (Links, WCAG, Privacy, SRI, CSP, .well-known)", ClipboardCheck],
        ["analytics", "Tab: Site Analytics", BarChart3],
        ["diff", "Tab: DNS Diff & Migration Cutover Watcher", FileDiff],
        ["zone", "Tab: Zone / IaC Export & Provider Zone Sync", Layers],
      ];
      for (const [id, title, icon] of tabs) {
        items.push({
          id: `tab-${id}`,
          section: "Current Domain Tabs",
          title,
          keywords: `${id} tab inspector`,
          icon,
          run: () => onSelectInspectorTab(id),
        });
      }
    }

    items.push(
      {
        id: "act-fleet-search",
        section: "Actions",
        title: "Open Cross-Fleet Domain Search & Filters",
        subtitle: "Find all domains across Watchlist, Portfolios, and Cache",
        keywords: "fleet search filter dmarc ssl portfolio",
        icon: Search,
        run: () => onSwitchWorkspace("watchlist"),
      },
      {
        id: "act-webhooks",
        section: "Actions",
        title: "Configure Webhook Alerts",
        subtitle: "Slack, Discord, Microsoft Teams, ntfy, or JSON endpoints",
        keywords: "webhooks alerts slack discord teams ntfy",
        icon: Webhook,
        run: onOpenWebhooks,
      },
      {
        id: "act-sync-ga4",
        section: "Actions",
        title: "Sync All GA4 Daily Activity",
        subtitle: "Persist daily metrics & visitor rollups into SQLite",
        keywords: "ga4 sync analytics sqlite",
        icon: RefreshCw,
        run: onSyncAnalytics,
      },
      {
        id: "act-theme",
        section: "Actions",
        title: "Cycle Color Theme (System / Light / Dark)",
        subtitle: "Switch application theme preference",
        keywords: "dark light system theme appearance",
        icon: SunMoon,
        run: onToggleTheme,
      },
      {
        id: "act-tray",
        section: "Actions",
        title: "Toggle Minimize to System Tray",
        subtitle: "Keep monitoring running in the background when window closes",
        keywords: "tray minimize window close",
        icon: Minimize2,
        run: onToggleTray,
      },
      {
        id: "act-clear-cache",
        section: "Actions",
        title: "Clear Local Inspection Cache",
        subtitle: "Remove cached IndexedDB domain & IP reports",
        keywords: "cache clear reset indexeddb",
        icon: Trash2,
        run: onClearCache,
      },
    );

    if (onOpenBackupSchedules) {
      items.push({
        id: "act-backup-schedules",
        section: "Actions",
        title: "Scheduled Audits & Encrypted Backup",
        subtitle: "Configure automated report archiving or export/restore .dtbackup",
        keywords: "backup restore schedule archive export encrypted",
        icon: CalendarClock,
        run: onOpenBackupSchedules,
      });
    }

    if (onCheckUpdates) {
      items.push({
        id: "act-updates",
        section: "Actions",
        title: "Check for App Updates",
        subtitle: "Query GitHub Releases for newer Domain Tools installers",
        keywords: "update version release github",
        icon: RefreshCw,
        run: onCheckUpdates,
      });
    }

    const seenDomains = new Set<string>();
    for (const d of watchlistDomains) {
      const clean = d.trim();
      if (!clean || seenDomains.has(`w:${clean}`)) continue;
      seenDomains.add(`w:${clean}`);
      items.push({
        id: `watch-${clean}`,
        section: "Watched Domains",
        title: clean,
        subtitle: "Inspect watched domain",
        keywords: `watchlist ${clean}`,
        icon: Bookmark,
        run: () => onInspectDomain(clean),
      });
    }

    for (const d of analyticsDomains) {
      const clean = d.trim();
      if (!clean || seenDomains.has(`a:${clean}`)) continue;
      seenDomains.add(`a:${clean}`);
      items.push({
        id: `ga4-${clean}`,
        section: "GA4 Sites",
        title: clean,
        subtitle: "Inspect GA4 tracked domain",
        keywords: `analytics ga4 ${clean}`,
        icon: BarChart3,
        run: () => onInspectDomain(clean),
      });
    }

    for (const d of recentDomains.slice(0, 8)) {
      const clean = d.trim();
      if (!clean || seenDomains.has(`r:${clean}`)) continue;
      seenDomains.add(`r:${clean}`);
      items.push({
        id: `recent-${clean}`,
        section: "Recent Lookups",
        title: clean,
        subtitle: isIpLike(clean) ? "Deep Scan IP" : "Open domain report",
        keywords: `recent history ${clean}`,
        icon: isIpLike(clean) ? Radar : Globe2,
        run: () =>
          isIpLike(clean) ? onDeepScanIp(clean) : onInspectDomain(clean),
      });
    }

    return items;
  }, [
    query,
    hasReport,
    recentDomains,
    watchlistDomains,
    analyticsDomains,
    onDeepScanIp,
    onInspectDomain,
    onSwitchWorkspace,
    onSelectInspectorTab,
    onOpenWebhooks,
    onOpenBackupSchedules,
    onSyncAnalytics,
    onToggleTheme,
    onToggleTray,
    onClearCache,
    onCheckUpdates,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems.slice(0, 18);
    const terms = q.split(/\s+/).filter(Boolean);
    return allItems
      .filter((item) => {
        const hay =
          `${item.section} ${item.title} ${item.subtitle ?? ""} ${item.keywords ?? ""}`.toLowerCase();
        return terms.every((t) => hay.includes(t));
      })
      .slice(0, 20);
  }, [allItems, query]);

  useEffect(() => {
    setSelectedIndex((idx) =>
      filtered.length === 0 ? 0 : Math.min(idx, filtered.length - 1),
    );
  }, [filtered.length]);

  if (!isOpen) return null;

  const executeItem = (item: PaletteItem) => {
    onClose();
    item.run();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (filtered.length > 0) {
        setSelectedIndex((i) => (i + 1) % filtered.length);
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (filtered.length > 0) {
        setSelectedIndex((i) => (i - 1 + filtered.length) % filtered.length);
      }
    } else if (e.key === "Enter" && filtered[selectedIndex]) {
      e.preventDefault();
      executeItem(filtered[selectedIndex]);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-20 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-xl border border-line bg-surface shadow-2xl"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="flex items-center gap-2.5 border-b border-line bg-surface-alt px-4 py-3">
          <Search className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder="Type a command, workspace, domain (example.com), or IP..."
            className="flex-1 bg-transparent text-xs text-ink placeholder:text-ink-muted focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded p-1 text-ink-muted hover:text-ink"
            aria-label="Close command palette"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="max-h-[60vh] overflow-y-auto p-2">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-ink-muted">
              No matching commands, workspaces, or domains.
            </div>
          ) : (
            <div className="space-y-1">
              {filtered.map((item, idx) => {
                const Icon = item.icon;
                const active = idx === selectedIndex;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onMouseEnter={() => setSelectedIndex(idx)}
                    onClick={() => executeItem(item)}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left transition ${
                      active
                        ? "bg-sky-500/15 text-ink ring-1 ring-sky-500/30"
                        : "text-ink-secondary hover:bg-surface-alt"
                    }`}
                  >
                    <Icon
                      className={`h-4 w-4 shrink-0 ${
                        active ? "text-sky-600 dark:text-sky-400" : "text-ink-muted"
                      }`}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-xs font-medium text-ink">
                        {item.title}
                      </div>
                      {item.subtitle && (
                        <div className="truncate text-[11px] text-ink-muted">
                          {item.subtitle}
                        </div>
                      )}
                    </div>
                    <span className="shrink-0 rounded border border-line bg-surface-alt px-1.5 py-0.5 text-[10px] text-ink-muted">
                      {item.section}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-line bg-surface-alt/60 px-4 py-2 text-[10px] text-ink-muted">
          <span>↑↓ Navigate · ↵ Run · Esc Close</span>
          <span className="font-mono">Ctrl+K / ⌘K</span>
        </div>
      </div>
    </div>
  );
}
