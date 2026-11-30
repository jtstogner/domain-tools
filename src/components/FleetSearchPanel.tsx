import {
  ArrowUpRight,
  Download,
  Filter,
  FolderPlus,
  Search,
  Sparkles,
} from "lucide-react";
import { useMemo, useState } from "react";
import { saveExport } from "../lib/api";
import { listCachedReports } from "../lib/domainCache";
import { loadPortfolios, savePortfolios } from "../lib/portfolios";
import type { WatchlistEntry } from "../lib/watchlist";

interface FleetSearchPanelProps {
  watchlist: WatchlistEntry[];
  onInspectDomain: (domain: string) => void;
  onNotify: (msg: string) => void;
}

type QuickChipId =
  | "dmarc_not_reject"
  | "missing_spf"
  | "dnssec_unsigned"
  | "ssl_30d"
  | "domain_60d"
  | "health_under_70"
  | "risky_ports"
  | "has_drift"
  | "outdated_tech";

interface FleetRow {
  domain: string;
  sources: string[];
  healthScore: number | null;
  healthGrade: string | null;
  spfStatus: string;
  dmarcPolicy: string | null;
  dmarcStatus: string;
  dnssecStatus: string;
  sslDaysRemaining: number | null;
  domainDaysRemaining: number | null;
  registrar: string | null;
  providerHint: string;
  openPorts: number[];
  techs: string[];
  hasDrift: boolean;
  hasOutdatedLib: boolean;
}

const QUICK_CHIPS: { id: QuickChipId; label: string }[] = [
  { id: "dmarc_not_reject", label: "DMARC != reject" },
  { id: "missing_spf", label: "Missing / Fail SPF" },
  { id: "dnssec_unsigned", label: "DNSSEC Unsigned" },
  { id: "ssl_30d", label: "SSL < 30d" },
  { id: "domain_60d", label: "Domain < 60d" },
  { id: "health_under_70", label: "Health < 70" },
  { id: "risky_ports", label: "Risky Ports (21/22/23/3389)" },
  { id: "has_drift", label: "Watchlist Drift" },
  { id: "outdated_tech", label: "Outdated JS / jQuery" },
];

export function FleetSearchPanel({
  watchlist,
  onInspectDomain,
  onNotify,
}: FleetSearchPanelProps) {
  const [query, setQuery] = useState("");
  const [activeChips, setActiveChips] = useState<QuickChipId[]>([]);
  const [providerFilter, setProviderFilter] = useState<string>("all");
  const [portfolios, setPortfolios] = useState(loadPortfolios);

  const fleetRows = useMemo<FleetRow[]>(() => {
    const cached = listCachedReports();
    const cachedMap = new Map(
      cached.map((c) => [c.domain.toLowerCase(), c]),
    );
    const watchMap = new Map(
      watchlist.map((w) => [w.domain.toLowerCase(), w]),
    );
    const portfolioMap = new Map<string, string[]>();
    for (const p of portfolios) {
      for (const d of p.domains) {
        const key = d.toLowerCase();
        const list = portfolioMap.get(key) ?? [];
        list.push(p.name);
        portfolioMap.set(key, list);
      }
    }

    const allDomains = new Set<string>([
      ...cachedMap.keys(),
      ...watchMap.keys(),
      ...portfolioMap.keys(),
    ]);

    return Array.from(allDomains)
      .sort()
      .map((dom) => {
        const c = cachedMap.get(dom);
        const w = watchMap.get(dom);
        const wSnap = w?.latest ?? w?.baseline ?? null;
        const pNames = portfolioMap.get(dom) ?? [];

        const sources: string[] = [];
        if (w) sources.push("Watchlist");
        if (c) sources.push("Cached");
        for (const pn of pNames) sources.push(`Portfolio: ${pn}`);

        const r = c?.report;
        const openPorts = r
          ? r.ports.ports.filter((p) => p.status === "open").map((p) => p.port)
          : [];
        const techs = r
          ? r.website.technologies.map((t) =>
              t.version ? `${t.name} ${t.version}` : t.name,
            )
          : [];

        const nsJoined = [
          ...(r?.resolvers.find((res) => res.status === "ok")?.results.find((x) => x.record_type === "NS")?.records.map((rec) => rec.value) ?? []),
          ...(wSnap?.nsRecords ?? []),
        ]
          .join(" ")
          .toLowerCase();
        const cdnJoined = r?.network.ips.map((i) => i.provider_name ?? i.as_org ?? "").join(" ").toLowerCase() ?? "";

        let providerHint = "Other";
        if (nsJoined.includes("cloudflare") || cdnJoined.includes("cloudflare")) {
          providerHint = "Cloudflare";
        } else if (nsJoined.includes("awsdns") || cdnJoined.includes("amazon")) {
          providerHint = "AWS / Route 53";
        } else if (nsJoined.includes("digitalocean")) {
          providerHint = "DigitalOcean";
        } else if (nsJoined.includes("vercel") || cdnJoined.includes("vercel")) {
          providerHint = "Vercel";
        } else if (nsJoined.includes("googledomains") || cdnJoined.includes("google")) {
          providerHint = "Google Cloud";
        }

        const hasOutdatedLib =
          Boolean(
            c?.subResults.compliance &&
              c.subResults.compliance.sri.outdated_count > 0,
          ) || techs.some((t) => /jquery/i.test(t));

        return {
          domain: dom,
          sources,
          healthScore: r?.health.score ?? wSnap?.healthScore ?? null,
          healthGrade: r?.health.grade ?? wSnap?.healthGrade ?? null,
          spfStatus: r?.security.spf.status ?? wSnap?.spfStatus ?? "unknown",
          dmarcPolicy: r?.security.dmarc.policy ?? null,
          dmarcStatus: r?.security.dmarc.status ?? wSnap?.dmarcStatus ?? "unknown",
          dnssecStatus:
            r?.security.dnssec.status ?? wSnap?.dnssecStatus ?? "unknown",
          sslDaysRemaining:
            r?.tls.days_remaining ?? wSnap?.sslDaysRemaining ?? null,
          domainDaysRemaining:
            r?.whois.days_until_expiry ?? wSnap?.domainDaysRemaining ?? null,
          registrar: r?.whois.registrar ?? wSnap?.registrar ?? null,
          providerHint,
          openPorts,
          techs,
          hasDrift: (w?.drifts.length ?? 0) > 0,
          hasOutdatedLib,
        };
      });
  }, [watchlist, portfolios]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return fleetRows.filter((row) => {
      if (providerFilter !== "all" && row.providerHint !== providerFilter) {
        return false;
      }
      if (q) {
        const hay = `${row.domain} ${row.registrar ?? ""} ${row.providerHint} ${row.techs.join(" ")} ${row.sources.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      for (const chip of activeChips) {
        if (chip === "dmarc_not_reject") {
          if (row.dmarcPolicy?.toLowerCase() === "reject") return false;
        } else if (chip === "missing_spf") {
          if (row.spfStatus === "pass") return false;
        } else if (chip === "dnssec_unsigned") {
          if (row.dnssecStatus === "pass") return false;
        } else if (chip === "ssl_30d") {
          if (row.sslDaysRemaining == null || row.sslDaysRemaining >= 30) {
            return false;
          }
        } else if (chip === "domain_60d") {
          if (row.domainDaysRemaining == null || row.domainDaysRemaining >= 60) {
            return false;
          }
        } else if (chip === "health_under_70") {
          if (row.healthScore == null || row.healthScore >= 70) return false;
        } else if (chip === "risky_ports") {
          if (!row.openPorts.some((p) => [21, 22, 23, 3389, 3306].includes(p))) {
            return false;
          }
        } else if (chip === "has_drift") {
          if (!row.hasDrift) return false;
        } else if (chip === "outdated_tech") {
          if (!row.hasOutdatedLib) return false;
        }
      }
      return true;
    });
  }, [fleetRows, query, activeChips, providerFilter]);

  const toggleChip = (id: QuickChipId) => {
    setActiveChips((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  };

  const handleSaveAsPortfolio = () => {
    if (filtered.length === 0) return;
    const name = `Filtered (${activeChips.length > 0 ? activeChips.join(", ") : query || "All"})`;
    const now = new Date().toISOString();
    const next = [
      {
        id: `pf-${Date.now()}`,
        name: name.slice(0, 48),
        clientName: "Fleet Query",
        notes: `Created from Fleet Search (${filtered.length} domains)`,
        domains: filtered.map((f) => f.domain),
        createdAt: now,
        updatedAt: now,
      },
      ...portfolios,
    ];
    savePortfolios(next);
    setPortfolios(next);
    onNotify(`Created portfolio with ${filtered.length} domain(s)`);
  };

  const handleExportCsv = async () => {
    const header = [
      "domain",
      "health_score",
      "health_grade",
      "provider",
      "registrar",
      "spf",
      "dmarc",
      "dmarc_policy",
      "dnssec",
      "ssl_days_left",
      "domain_days_left",
      "open_ports",
      "techs",
    ].join(",");
    const rows = filtered.map((r) =>
      [
        r.domain,
        r.healthScore ?? "",
        r.healthGrade ?? "",
        `"${r.providerHint}"`,
        `"${(r.registrar ?? "").replace(/"/g, '""')}"`,
        r.spfStatus,
        r.dmarcStatus,
        r.dmarcPolicy ?? "",
        r.dnssecStatus,
        r.sslDaysRemaining ?? "",
        r.domainDaysRemaining ?? "",
        `"${r.openPorts.join(";")}"`,
        `"${r.techs.join(";")}"`,
      ].join(","),
    );
    const saved = await saveExport(
      `fleet-search-${Date.now()}.csv`,
      "csv",
      [header, ...rows].join("\n") + "\n",
    );
    if (saved) onNotify("Exported filtered fleet CSV");
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Filter className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Cross-Fleet Search &amp; Inventory ({fleetRows.length} known domains)
            </h3>
            <p className="text-[11px] text-ink-muted">
              Query across Watchlist, Client Portfolios, and locally cached Domain Inspector reports (&quot;Find all domains where...&quot;).
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={handleSaveAsPortfolio}
              className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-50"
            >
              <FolderPlus className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
              Save Matching ({filtered.length}) to Portfolio
            </button>
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={() => void handleExportCsv()}
              className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              CSV
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-muted" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search domain, registrar, tech stack (WordPress, Next.js), or portfolio..."
              className="w-full rounded-lg border border-line-strong bg-canvas py-1.5 pl-8 pr-3 text-xs text-ink"
            />
          </div>
          <select
            value={providerFilter}
            onChange={(e) => setProviderFilter(e.target.value)}
            className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 text-xs text-ink"
          >
            <option value="all">All DNS/CDN Providers</option>
            <option value="Cloudflare">Cloudflare</option>
            <option value="AWS / Route 53">AWS / Route 53</option>
            <option value="DigitalOcean">DigitalOcean</option>
            <option value="Vercel">Vercel</option>
            <option value="Google Cloud">Google Cloud</option>
            <option value="Other">Other</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 text-[11px] text-ink-muted">
            <Sparkles className="h-3 w-3 text-sky-500" />
            Quick Filters:
          </span>
          {QUICK_CHIPS.map((chip) => {
            const active = activeChips.includes(chip.id);
            return (
              <button
                key={chip.id}
                type="button"
                onClick={() => toggleChip(chip.id)}
                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                  active
                    ? "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300"
                    : "border-line bg-surface-alt text-ink-muted hover:text-ink"
                }`}
              >
                {chip.label}
              </button>
            );
          })}
          {activeChips.length > 0 && (
            <button
              type="button"
              onClick={() => setActiveChips([])}
              className="text-[11px] text-sky-600 hover:underline dark:text-sky-400"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-dashed border-line bg-surface/60 px-6 py-10 text-center text-xs text-ink-muted">
          No domains match the current filter combination. Inspect more domains or add sites to your Watchlist to expand the inventory.
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-line bg-surface">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-line bg-surface-alt text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                <th className="px-3.5 py-2.5">Domain</th>
                <th className="px-3.5 py-2.5">Health</th>
                <th className="px-3.5 py-2.5">Provider / Registrar</th>
                <th className="px-3.5 py-2.5">SPF / DMARC / DNSSEC</th>
                <th className="px-3.5 py-2.5">SSL / Domain Expiry</th>
                <th className="px-3.5 py-2.5">Ports &amp; Stack</th>
                <th className="px-3.5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {filtered.map((row) => (
                <tr key={row.domain} className="hover:bg-surface-alt/50">
                  <td className="px-3.5 py-2.5">
                    <div className="font-mono font-semibold text-ink">{row.domain}</div>
                    <div className="text-[10px] text-ink-muted">
                      {row.sources.join(" · ")}
                    </div>
                  </td>
                  <td className="px-3.5 py-2.5 font-mono">
                    {row.healthScore != null ? (
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                          row.healthScore >= 85
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            : row.healthScore >= 70
                              ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                              : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                        }`}
                      >
                        {row.healthGrade} · {row.healthScore}
                      </span>
                    ) : (
                      <span className="text-ink-muted">—</span>
                    )}
                  </td>
                  <td className="px-3.5 py-2.5 text-[11px]">
                    <div className="font-medium text-ink">{row.providerHint}</div>
                    <div className="max-w-[160px] truncate text-ink-muted">
                      {row.registrar ?? "—"}
                    </div>
                  </td>
                  <td className="px-3.5 py-2.5 font-mono text-[11px] text-ink-secondary">
                    {row.spfStatus} / {row.dmarcPolicy ? `p=${row.dmarcPolicy}` : row.dmarcStatus} / {row.dnssecStatus}
                  </td>
                  <td className="px-3.5 py-2.5 font-mono text-[11px] text-ink-secondary">
                    <div>
                      SSL:{" "}
                      {row.sslDaysRemaining != null
                        ? `${row.sslDaysRemaining}d`
                        : "—"}
                    </div>
                    <div>
                      WHOIS:{" "}
                      {row.domainDaysRemaining != null
                        ? `${row.domainDaysRemaining}d`
                        : "—"}
                    </div>
                  </td>
                  <td className="max-w-[180px] truncate px-3.5 py-2.5 text-[11px] text-ink-muted">
                    {row.openPorts.length > 0 ? `Ports: ${row.openPorts.join(", ")}` : "No open ports"}{" "}
                    {row.techs.length > 0 ? `· ${row.techs.slice(0, 2).join(", ")}` : ""}
                  </td>
                  <td className="px-3.5 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => onInspectDomain(row.domain)}
                      className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink"
                    >
                      Inspect
                      <ArrowUpRight className="h-3 w-3" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
