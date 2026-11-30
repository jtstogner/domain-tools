import {
  Accessibility,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Eye,
  FileCheck2,
  Link2,
  Loader2,
  Play,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useState } from "react";
import {
  copyToClipboard,
  crawlSiteLinks,
  inspectWellKnown,
  runSiteComplianceAudit,
} from "../lib/api";
import type {
  LinkCrawlReport,
  SiteComplianceReport,
  WellKnownPolicyReport,
} from "../types/dns";

interface SiteAuditPanelProps {
  domain: string;
  initialCrawl?: LinkCrawlReport;
  initialCompliance?: SiteComplianceReport;
  initialWellKnown?: WellKnownPolicyReport;
  onCrawlResult: (res: LinkCrawlReport) => void;
  onComplianceResult: (res: SiteComplianceReport) => void;
  onWellKnownResult?: (res: WellKnownPolicyReport) => void;
  onNotify: (msg: string) => void;
}

type AuditSubView =
  | "overview"
  | "links"
  | "a11y"
  | "privacy"
  | "sri_csp"
  | "wellknown";

function gradePill(grade: string): string {
  switch (grade) {
    case "A":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    case "B":
      return "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300";
    case "C":
      return "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300";
    default:
      return "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  }
}

export function SiteAuditPanel({
  domain,
  initialCrawl,
  initialCompliance,
  initialWellKnown,
  onCrawlResult,
  onComplianceResult,
  onWellKnownResult,
  onNotify,
}: SiteAuditPanelProps) {
  const [subView, setSubView] = useState<AuditSubView>("overview");
  const [crawl, setCrawl] = useState<LinkCrawlReport | undefined>(initialCrawl);
  const [compliance, setCompliance] = useState<SiteComplianceReport | undefined>(
    initialCompliance,
  );
  const [wellKnown, setWellKnown] = useState<WellKnownPolicyReport | undefined>(
    initialWellKnown,
  );
  const [maxLinks, setMaxLinks] = useState(35);
  const [computeSri, setComputeSri] = useState(true);
  const [loading, setLoading] = useState(false);
  const [linkFilter, setLinkFilter] = useState<
    "all" | "broken" | "redirect" | "mixed_content"
  >("all");

  useEffect(() => {
    setCrawl(initialCrawl);
    setCompliance(initialCompliance);
    setWellKnown(initialWellKnown);
  }, [domain, initialCrawl, initialCompliance, initialWellKnown]);

  const handleRunAll = async () => {
    if (!domain) return;
    setLoading(true);
    try {
      const [cRes, compRes, wkRes] = await Promise.all([
        crawlSiteLinks(domain, maxLinks),
        runSiteComplianceAudit(domain, computeSri),
        inspectWellKnown(domain),
      ]);
      setCrawl(cRes);
      setCompliance(compRes);
      setWellKnown(wkRes);
      onCrawlResult(cRes);
      onComplianceResult(compRes);
      onWellKnownResult?.(wkRes);
      onNotify(
        `Site audit complete for ${domain}: Compliance ${compRes.overall_grade} · Links ${cRes.grade} · Policy ${wkRes.grade}`,
      );
    } catch (err) {
      onNotify(`Site audit failed: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const filteredLinks = (crawl?.links ?? []).filter((l) =>
    linkFilter === "all" ? true : l.state === linkFilter,
  );

  const renderFindings = (
    items: { id: string; severity: string; title: string; detail: string; snippet?: string | null }[],
  ) => (
    <div className="space-y-2">
      {items.map((f) => (
        <div
          key={f.id}
          className="rounded-lg border border-line bg-surface-alt/40 p-3 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 font-semibold text-ink">
              {f.severity === "pass" ? (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <AlertTriangle
                  className={`h-3.5 w-3.5 ${
                    f.severity === "fail" ? "text-rose-500" : "text-amber-500"
                  }`}
                />
              )}
              {f.title}
            </span>
            <span className="rounded bg-surface px-1.5 py-0.5 text-[10px] uppercase text-ink-muted">
              {f.severity}
            </span>
          </div>
          <p className="mt-1 text-[11px] text-ink-muted">{f.detail}</p>
          {f.snippet && (
            <div className="mt-2 flex items-start justify-between gap-2 rounded-md border border-line bg-canvas p-2 font-mono text-[11px] text-ink">
              <pre className="overflow-x-auto whitespace-pre-wrap">{f.snippet}</pre>
              <button
                type="button"
                onClick={() => {
                  void copyToClipboard(f.snippet!);
                  onNotify("Copied remediation snippet");
                }}
                className="shrink-0 rounded p-1 text-ink-muted hover:text-ink"
                title="Copy snippet"
              >
                <Copy className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      ))}
    </div>
  );

  return (
    <div className="space-y-4">
      {/* Control Banner */}
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <ClipboardCheck className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Deep Site Audit: Broken Links, Accessibility, Privacy, SRI &amp; CSP
            </h2>
            <p className="mt-0.5 text-xs text-ink-muted">
              Spiders links &amp; redirects, checks WCAG 2.1 AA markup, catalogs third-party trackers &amp; CMPs, verifies SRI hashes, and drafts a starter CSP policy.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void handleRunAll()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            {crawl || compliance ? "Re-run Full Site Audit" : "Run Full Site Audit"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-ink-secondary">
          <label className="inline-flex items-center gap-2">
            <span>Max links to crawl:</span>
            <select
              value={maxLinks}
              onChange={(e) => setMaxLinks(Number(e.target.value))}
              className="rounded-md border border-line bg-surface-alt px-2 py-1 text-xs text-ink"
            >
              <option value={20}>20 links</option>
              <option value={35}>35 links</option>
              <option value={60}>60 links</option>
              <option value={80}>80 links</option>
            </select>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2">
            <input
              type="checkbox"
              checked={computeSri}
              onChange={(e) => setComputeSri(e.target.checked)}
              className="accent-sky-500"
            />
            Compute SHA-384 SRI hashes for third-party scripts/CSS
          </label>
        </div>
      </div>

      {!crawl && !compliance && !wellKnown ? (
        <div className="rounded-xl border border-dashed border-line bg-surface p-8 text-center text-xs text-ink-muted">
          Click <strong>Run Full Site Audit</strong> above to run the Broken Link Spider, WCAG Accessibility check, Privacy &amp; Tracker audit, SRI/CSP generator, and .well-known / AI Bot Policy inspector for {domain}.
        </div>
      ) : (
        <>
          {/* Sub-view pills */}
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ["overview", "Overview", ClipboardCheck],
                ["links", `Broken Links (${crawl?.total_checked ?? 0})`, Link2],
                ["a11y", `Accessibility (${compliance?.accessibility.grade ?? "—"})`, Accessibility],
                ["privacy", `Privacy (${compliance?.privacy.grade ?? "—"})`, Eye],
                ["sri_csp", `SRI & CSP (${compliance?.csp.grade ?? "—"})`, Shield],
                ["wellknown", `.well-known & AI Bots (${wellKnown?.grade ?? "—"})`, FileCheck2],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                onClick={() => setSubView(id)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  subView === id
                    ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                    : "border border-line bg-surface text-ink-muted hover:text-ink"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
              </button>
            ))}
          </div>

          {subView === "overview" && (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {crawl && (
                <button
                  type="button"
                  onClick={() => setSubView("links")}
                  className="rounded-xl border border-line bg-surface p-4 text-left hover:border-sky-500/40"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-ink-muted">Broken Links</span>
                    <span className={`rounded border px-1.5 py-0.5 font-mono text-xs font-bold ${gradePill(crawl.grade)}`}>
                      {crawl.grade}
                    </span>
                  </div>
                  <div className="mt-2 text-2xl font-bold text-ink">{crawl.score}/100</div>
                  <div className="mt-1 text-[11px] text-ink-muted">
                    {crawl.broken_count} broken · {crawl.redirect_count} redirects · {crawl.mixed_content_count} mixed
                  </div>
                </button>
              )}

              {compliance && (
                <>
                  <button
                    type="button"
                    onClick={() => setSubView("a11y")}
                    className="rounded-xl border border-line bg-surface p-4 text-left hover:border-sky-500/40"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-medium text-ink-muted">Accessibility (WCAG)</span>
                      <span className={`rounded border px-1.5 py-0.5 font-mono text-xs font-bold ${gradePill(compliance.accessibility.grade)}`}>
                        {compliance.accessibility.grade}
                      </span>
                    </div>
                    <div className="mt-2 text-2xl font-bold text-ink">{compliance.accessibility.score}/100</div>
                    <div className="mt-1 text-[11px] text-ink-muted">
                      {compliance.accessibility.images_missing_alt} missing alt · {compliance.accessibility.inputs_missing_label} unlabeled inputs
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setSubView("privacy")}
                    className="rounded-xl border border-line bg-surface p-4 text-left hover:border-sky-500/40"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-medium text-ink-muted">Privacy &amp; Trackers</span>
                      <span className={`rounded border px-1.5 py-0.5 font-mono text-xs font-bold ${gradePill(compliance.privacy.grade)}`}>
                        {compliance.privacy.grade}
                      </span>
                    </div>
                    <div className="mt-2 text-2xl font-bold text-ink">{compliance.privacy.score}/100</div>
                    <div className="mt-1 text-[11px] text-ink-muted">
                      {compliance.privacy.trackers.length} tracker(s) · CMP: {compliance.privacy.cmp_detected ?? "None"}
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setSubView("sri_csp")}
                    className="rounded-xl border border-line bg-surface p-4 text-left hover:border-sky-500/40"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-medium text-ink-muted">SRI &amp; CSP Posture</span>
                      <span className={`rounded border px-1.5 py-0.5 font-mono text-xs font-bold ${gradePill(compliance.csp.grade)}`}>
                        {compliance.sri.grade}/{compliance.csp.grade}
                      </span>
                    </div>
                    <div className="mt-2 text-2xl font-bold text-ink">
                      {compliance.sri.score}/{compliance.csp.score}
                    </div>
                    <div className="mt-1 text-[11px] text-ink-muted">
                      {compliance.sri.missing_sri_count} missing SRI · {compliance.sri.outdated_count} outdated libs
                    </div>
                  </button>
                </>
              )}

              {wellKnown && (
                <button
                  type="button"
                  onClick={() => setSubView("wellknown")}
                  className="rounded-xl border border-line bg-surface p-4 text-left hover:border-sky-500/40 sm:col-span-2 lg:col-span-4"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] font-medium text-ink-muted">
                      .well-known &amp; AI Crawler Policy (security.txt, ads.txt, llms.txt, robots.txt)
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 font-mono text-xs font-bold ${gradePill(wellKnown.grade)}`}>
                      {wellKnown.grade} ({wellKnown.score}/100)
                    </span>
                  </div>
                  <div className="mt-1.5 text-[11px] text-ink-secondary">
                    security.txt: {wellKnown.security_txt.found ? "Present" : "Missing"} · Policy files found: {wellKnown.files.filter((f) => f.found).length}/{wellKnown.files.length} · AI crawlers blocked: {wellKnown.ai_bots.filter((b) => b.status === "blocked").length}/{wellKnown.ai_bots.length}
                  </div>
                </button>
              )}
            </div>
          )}

          {subView === "links" && crawl && (
            <div className="space-y-3">
              {renderFindings(
                crawl.findings.map((f) => ({ ...f, snippet: null })),
              )}
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                {(
                  [
                    ["all", `All (${crawl.links.length})`],
                    ["broken", `Broken (${crawl.broken_count})`],
                    ["mixed_content", `Mixed (${crawl.mixed_content_count})`],
                    ["redirect", `Redirects (${crawl.redirect_count})`],
                  ] as const
                ).map(([fId, lbl]) => (
                  <button
                    key={fId}
                    type="button"
                    onClick={() => setLinkFilter(fId)}
                    className={`rounded-md px-2.5 py-1 text-[11px] font-medium ${
                      linkFilter === fId
                        ? "bg-sky-600 text-white"
                        : "border border-line bg-surface text-ink-secondary hover:text-ink"
                    }`}
                  >
                    {lbl}
                  </button>
                ))}
              </div>
              <div className="overflow-x-auto rounded-xl border border-line bg-surface">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-surface-alt text-[11px] text-ink-muted">
                    <tr>
                      <th className="px-3 py-2">State</th>
                      <th className="px-3 py-2">Status</th>
                      <th className="px-3 py-2">Scope</th>
                      <th className="px-3 py-2">URL</th>
                      <th className="px-3 py-2 text-right">Hops / ms</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {filteredLinks.map((item) => (
                      <tr key={item.url} className="hover:bg-surface-alt/40">
                        <td className="px-3 py-2 font-mono text-[10px] uppercase">
                          <span
                            className={`rounded px-1.5 py-0.5 font-semibold ${
                              item.state === "ok"
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                : item.state === "redirect"
                                  ? "bg-sky-500/15 text-sky-700 dark:text-sky-300"
                                  : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                            }`}
                          >
                            {item.state}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px]">
                          {item.status_code ?? "ERR"}
                        </td>
                        <td className="px-3 py-2 text-[11px] text-ink-muted">
                          {item.internal ? "Internal" : "External"} ({item.source_type})
                        </td>
                        <td className="max-w-md truncate px-3 py-2 font-mono text-[11px] text-ink">
                          {item.url}
                          {item.final_url && item.final_url !== item.url && (
                            <div className="truncate text-[10px] text-ink-muted">
                              → {item.final_url}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-[11px] text-ink-muted">
                          {item.redirect_hops}h · {item.latency_ms}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {subView === "a11y" && compliance && (
            <div className="space-y-3">
              <div className="grid gap-2.5 sm:grid-cols-4 text-xs">
                <div className="rounded-lg border border-line bg-surface p-3">
                  <div className="text-[11px] text-ink-muted">Lang &amp; Landmark</div>
                  <div className="mt-1 font-semibold text-ink">
                    lang={compliance.accessibility.html_lang ?? "missing"} · main={compliance.accessibility.has_main_landmark ? "yes" : "no"}
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface p-3">
                  <div className="text-[11px] text-ink-muted">Missing Image Alt</div>
                  <div className="mt-1 font-semibold text-ink">
                    {compliance.accessibility.images_missing_alt} / {compliance.accessibility.images_total}
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface p-3">
                  <div className="text-[11px] text-ink-muted">Unlabeled Inputs</div>
                  <div className="mt-1 font-semibold text-ink">
                    {compliance.accessibility.inputs_missing_label} / {compliance.accessibility.inputs_total}
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface p-3">
                  <div className="text-[11px] text-ink-muted">Pinch-Zoom / Empty</div>
                  <div className="mt-1 font-semibold text-ink">
                    {compliance.accessibility.zoom_disabled ? "Blocked" : "Allowed"} · {compliance.accessibility.empty_links_or_buttons} empty
                  </div>
                </div>
              </div>
              {renderFindings(compliance.accessibility.findings)}
            </div>
          )}

          {subView === "privacy" && compliance && (
            <div className="space-y-3">
              <div className="rounded-xl border border-line bg-surface p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-ink">
                    Detected Trackers &amp; Scripts ({compliance.privacy.trackers.length})
                  </span>
                  <span className="text-[11px] text-ink-muted">
                    CMP: {compliance.privacy.cmp_detected ?? "None detected"} · Pre-consent Set-Cookie headers: {compliance.privacy.pre_consent_cookie_count}
                  </span>
                </div>
                {compliance.privacy.trackers.length === 0 ? (
                  <p className="text-xs text-emerald-600 dark:text-emerald-400">
                    No common marketing/ad trackers detected on initial load.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {compliance.privacy.trackers.map((t) => (
                      <div
                        key={t.name}
                        className="rounded-lg border border-line bg-surface-alt px-2.5 py-1.5 text-xs"
                      >
                        <div className="font-semibold text-ink">{t.name}</div>
                        <div className="text-[10px] text-ink-muted">
                          {t.category} · {t.domain}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              {renderFindings(compliance.privacy.findings)}
            </div>
          )}

          {subView === "sri_csp" && compliance && (
            <div className="space-y-4">
              {/* Starter CSP */}
              <div className="rounded-xl border border-line bg-surface p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                    <ShieldCheck className="h-4 w-4 text-sky-500" />
                    Generated Starter Content-Security-Policy-Report-Only
                  </h3>
                  <button
                    type="button"
                    onClick={() => {
                      void copyToClipboard(
                        `Content-Security-Policy-Report-Only: ${compliance.csp.suggested_csp}`,
                      );
                      onNotify("Copied starter CSP header");
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink"
                  >
                    <Copy className="h-3 w-3" />
                    Copy Header
                  </button>
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-line bg-canvas p-3 font-mono text-[11px] text-ink">
                  Content-Security-Policy-Report-Only: {compliance.csp.suggested_csp}
                </pre>
              </div>

              {renderFindings([...compliance.csp.findings, ...compliance.sri.findings])}

              {/* SRI Table */}
              {compliance.sri.resources.length > 0 && (
                <div className="overflow-x-auto rounded-xl border border-line bg-surface">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-line bg-surface-alt text-[11px] text-ink-muted">
                      <tr>
                        <th className="px-3 py-2">Type</th>
                        <th className="px-3 py-2">Third-Party URL</th>
                        <th className="px-3 py-2">SRI</th>
                        <th className="px-3 py-2">Library Health</th>
                        <th className="px-3 py-2 text-right">Copy Fixed Tag</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line">
                      {compliance.sri.resources.map((res) => (
                        <tr key={res.url}>
                          <td className="px-3 py-2 font-mono text-[11px] uppercase text-ink-muted">
                            {res.kind}
                          </td>
                          <td className="max-w-xs truncate px-3 py-2 font-mono text-[11px] text-ink">
                            {res.url}
                          </td>
                          <td className="px-3 py-2">
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                                res.has_integrity
                                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                  : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                              }`}
                            >
                              {res.has_integrity ? "Present" : "Missing"}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-[11px] text-rose-600 dark:text-rose-400">
                            {res.outdated_library ?? "OK"}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {res.suggested_tag && (
                              <button
                                type="button"
                                onClick={() => {
                                  void copyToClipboard(res.suggested_tag!);
                                  onNotify("Copied SRI-hardened HTML tag");
                                }}
                                className="inline-flex items-center gap-1 rounded border border-line bg-surface-alt px-2 py-0.5 text-[11px] hover:border-sky-500/50"
                              >
                                <Copy className="h-3 w-3" />
                                Copy SRI Tag
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {subView === "wellknown" && wellKnown && (
            <div className="space-y-4">
              {/* RFC 9116 security.txt summary */}
              <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-xs font-semibold text-ink">
                      RFC 9116 security.txt &amp; Policy Endpoints ({wellKnown.grade} · {wellKnown.score}/100)
                    </h3>
                    <p className="text-[11px] text-ink-muted">
                      Origin: {wellKnown.final_origin}
                    </p>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                      wellKnown.security_txt.found &&
                      !wellKnown.security_txt.expired
                        ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                    }`}
                  >
                    {wellKnown.security_txt.found
                      ? wellKnown.security_txt.expired
                        ? "security.txt Expired"
                        : wellKnown.security_txt.pgp_signed
                          ? "security.txt PGP Signed"
                          : "security.txt Present"
                      : "security.txt Missing"}
                  </span>
                </div>

                {wellKnown.security_txt.contacts.length > 0 && (
                  <div className="text-[11px] text-ink-secondary">
                    Contacts:{" "}
                    <span className="font-mono text-ink">
                      {wellKnown.security_txt.contacts.join(", ")}
                    </span>
                  </div>
                )}

                {wellKnown.security_txt.issues.length > 0 && (
                  <ul className="space-y-0.5 text-[11px] text-amber-700 dark:text-amber-300">
                    {wellKnown.security_txt.issues.map((iss, idx) => (
                      <li key={idx}>• {iss}</li>
                    ))}
                  </ul>
                )}
              </div>

              {/* .well-known & policy files grid */}
              <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                {wellKnown.files.map((f) => (
                  <div
                    key={f.path}
                    className="rounded-xl border border-line bg-surface p-3.5 text-xs space-y-1.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-semibold text-ink">{f.label}</div>
                        <div className="font-mono text-[10px] text-ink-muted">
                          {f.path}
                        </div>
                      </div>
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          f.found
                            ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            : "bg-surface-alt text-ink-muted"
                        }`}
                      >
                        {f.found ? `HTTP ${f.status_code ?? 200}` : "Missing"}
                      </span>
                    </div>
                    <p className="text-[11px] text-ink-secondary">{f.summary}</p>
                    {f.issues.map((iss, i) => (
                      <p key={i} className="text-[11px] text-amber-700 dark:text-amber-300">
                        • {iss}
                      </p>
                    ))}
                  </div>
                ))}
              </div>

              {/* AI Bot Policy Table */}
              <div className="overflow-hidden rounded-xl border border-line bg-surface">
                <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2.5 text-xs">
                  <span className="flex items-center gap-1.5 font-semibold text-ink">
                    <Bot className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    AI Crawler Policies (robots.txt)
                  </span>
                  <span className="text-[11px] text-ink-muted">
                    {wellKnown.robots_found
                      ? "Parsed from /robots.txt"
                      : "No /robots.txt found"}
                  </span>
                </div>
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-line bg-canvas text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                      <th className="px-4 py-2">Crawler User-Agent</th>
                      <th className="px-4 py-2">Vendor / Purpose</th>
                      <th className="px-4 py-2">Policy Status</th>
                      <th className="px-4 py-2">Matched Directive</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {wellKnown.ai_bots.map((b) => (
                      <tr key={b.bot} className="hover:bg-surface-alt/50">
                        <td className="px-4 py-2 font-mono font-semibold text-ink">
                          {b.bot}
                        </td>
                        <td className="px-4 py-2 text-ink-secondary">
                          {b.vendor}
                        </td>
                        <td className="px-4 py-2">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                              b.status === "blocked"
                                ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                                : b.status === "allowed"
                                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                  : "bg-surface-alt text-ink-muted"
                            }`}
                          >
                            {b.status}
                          </span>
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-ink-muted">
                          {b.matched_rule ?? "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
