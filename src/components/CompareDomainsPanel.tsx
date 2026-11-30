import { Download, Loader2, Play, Scale } from "lucide-react";
import { useState } from "react";
import {
  inspectSeo,
  queryDomain,
  runPerformanceAudit,
  saveExport,
} from "../lib/api";
import { computeSocialMediaScore } from "../lib/export";
import type {
  DnsQueryReport,
  PerformanceAuditReport,
  SeoAuditReport,
} from "../types/dns";

interface ComparedSite {
  domain: string;
  dns: DnsQueryReport;
  seo: SeoAuditReport | null;
  perf: PerformanceAuditReport | null;
  socialScore: number | null;
}

interface CompareDomainsPanelProps {
  onInspectDomain: (domain: string) => void;
  onNotify: (msg: string) => void;
}

export function CompareDomainsPanel({
  onInspectDomain,
  onNotify,
}: CompareDomainsPanelProps) {
  const [input, setInput] = useState("cloudflare.com, fastly.com, akamai.com");
  const [loading, setLoading] = useState(false);
  const [rows, setRows] = useState<ComparedSite[]>([]);

  const handleCompare = async (e: React.FormEvent) => {
    e.preventDefault();
    const list = Array.from(
      new Set(
        input
          .split(/[\n,;\s]+/)
          .map((s) =>
            s
              .trim()
              .replace(/^https?:\/\//i, "")
              .replace(/\/.*$/, "")
              .toLowerCase(),
          )
          .filter((s) => s.includes(".")),
      ),
    ).slice(0, 4);

    if (list.length < 2) {
      onNotify("Enter at least 2 domains (up to 4) to compare");
      return;
    }

    setLoading(true);
    try {
      const results = await Promise.all(
        list.map(async (d): Promise<ComparedSite> => {
          const [dns, seo, perf] = await Promise.all([
            queryDomain({
              domain: d,
              record_types: ["A", "AAAA", "MX", "NS", "TXT"],
              resolvers: ["cloudflare"],
              custom_resolver: null,
              dkim_selectors: [],
            }),
            inspectSeo(d).catch(() => null),
            runPerformanceAudit(d, false).catch(() => null),
          ]);
          const socialScore =
            seo && !seo.error ? computeSocialMediaScore(seo).score : null;
          return { domain: d, dns, seo, perf, socialScore };
        }),
      );
      setRows(results);
      onNotify(`Compared ${results.length} domains`);
    } catch (err) {
      onNotify(`Comparison failed: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const handleExportMd = async () => {
    if (rows.length === 0) return;
    const header = `| Metric | ${rows.map((r) => r.domain).join(" | ")} |`;
    const sep = `| --- | ${rows.map(() => "---").join(" | ")} |`;
    const metricRow = (label: string, fn: (r: ComparedSite) => string) =>
      `| ${label} | ${rows.map(fn).join(" | ")} |`;

    const md = [
      `# Side-by-Side Domain Benchmark`,
      "",
      header,
      sep,
      metricRow("Domain Health", (r) => `${r.dns.health.grade} (${r.dns.health.score}/100)`),
      metricRow("Email Auth (SPF / DMARC / DNSSEC)", (r) => `${r.dns.security.spf.status} / ${r.dns.security.dmarc.status} / ${r.dns.security.dnssec.status}`),
      metricRow("Open Ports", (r) => `${r.dns.ports.open_count}/${r.dns.ports.total_checked}`),
      metricRow("Social Media Score", (r) => (r.socialScore != null ? `${r.socialScore}/100` : "—")),
      metricRow("SEO Score", (r) => (r.seo && !r.seo.error ? `${r.seo.grade} (${r.seo.score}/100)` : "—")),
      metricRow("Perf Score / TTFB", (r) => (r.perf && !r.perf.error ? `${r.perf.grade} (${r.perf.score}/100 · ${r.perf.ttfb_ms}ms)` : "—")),
      metricRow("HTTP/3", (r) => (r.dns.website.http3_supported ? "Yes" : "No")),
    ].join("\n");

    const ok = await saveExport("domain-comparison.md", "md", md);
    if (ok) onNotify("Saved domain-comparison.md");
  };

  return (
    <div className="space-y-4">
      <form
        onSubmit={handleCompare}
        className="rounded-xl border border-line bg-surface p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Scale className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Side-by-Side Peer &amp; Competitor Comparison (2–4 Domains)
            </h2>
            <p className="text-xs text-ink-muted">
              Benchmarks Health Grade, Security Posture, Open Ports, Social &amp; SEO Score, TTFB, and HTTP/3 in parallel.
            </p>
          </div>
          {rows.length > 0 && (
            <button
              type="button"
              onClick={() => void handleExportMd()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs text-ink-secondary hover:text-ink"
            >
              <Download className="h-3.5 w-3.5" />
              Export .md
            </button>
          )}
        </div>

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="domain1.com, domain2.com, domain3.com"
            className="min-w-[260px] flex-1 rounded-lg border border-line bg-surface-alt px-3 py-2 text-xs text-ink focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            Compare Domains
          </button>
        </div>
      </form>

      {rows.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-line bg-surface">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-line bg-surface-alt text-ink-secondary">
              <tr>
                <th className="px-4 py-3">Benchmark Metric</th>
                {rows.map((r) => (
                  <th key={r.domain} className="px-4 py-3">
                    <button
                      type="button"
                      onClick={() => onInspectDomain(r.domain)}
                      className="font-mono font-bold text-sky-600 hover:underline dark:text-sky-400"
                    >
                      {r.domain}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">Overall Health</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 font-semibold text-ink">
                    {r.dns.health.grade} · {r.dns.health.score}/100
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">SPF / DMARC / DNSSEC</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 font-mono text-[11px] text-ink">
                    {r.dns.security.spf.status} · {r.dns.security.dmarc.status} · {r.dns.security.dnssec.status}
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">Open Ports</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 font-mono text-ink">
                    {r.dns.ports.open_count} / {r.dns.ports.total_checked}
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">Social Media Score</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 font-semibold text-ink">
                    {r.socialScore != null ? `${r.socialScore}/100` : "—"}
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">SEO Score</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 font-semibold text-ink">
                    {r.seo && !r.seo.error ? `${r.seo.grade} · ${r.seo.score}/100` : "—"}
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">Performance / TTFB</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 font-mono text-ink">
                    {r.perf && !r.perf.error ? `${r.perf.grade} (${r.perf.score}) · ${r.perf.ttfb_ms}ms` : "—"}
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">HTTP/3 &amp; CDN</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 text-ink-secondary">
                    {r.dns.website.http3_supported ? "HTTP/3" : "HTTP/2"} · {r.dns.network.cdn_detected ?? "Direct"}
                  </td>
                ))}
              </tr>
              <tr>
                <td className="px-4 py-2.5 font-medium text-ink-muted">Tech Stack</td>
                {rows.map((r) => (
                  <td key={r.domain} className="px-4 py-2.5 text-[11px] text-ink-muted">
                    {r.dns.website.technologies.slice(0, 4).map((t) => t.name).join(", ") || "—"}
                  </td>
                ))}
              </tr>
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
