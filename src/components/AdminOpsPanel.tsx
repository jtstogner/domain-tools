import {
  AlertTriangle,
  ArrowRight,
  ClipboardCheck,
  Copy,
  Database,
  ExternalLink,
  Layers,
  Loader2,
  Play,
  RefreshCw,
  Server,
  Terminal,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  checkLocalHostsSplitDns,
  copyToClipboard,
  domainNotesDelete,
  domainNotesGet,
  domainNotesSave,
  openExternalUrl,
  probeHostOverride,
  runAuthoritativeAudit,
} from "../lib/api";
import { detectConnectedSaas, type SaasCategory } from "../lib/saasInventory";
import type {
  AuthoritativeAuditReport,
  DnsQueryReport,
  DomainNoteRecord,
  LocalHostsSplitDnsReport,
  StagingComparisonReport,
} from "../types/dns";

interface AdminOpsPanelProps {
  report: DnsQueryReport;
  onDeepScanIp: (ip: string) => void;
  onNotify: (msg: string) => void;
}

type AdminSubTab = "saas" | "ns-audit" | "staging" | "hosts-dns" | "notes";

export function AdminOpsPanel({
  report,
  onDeepScanIp,
  onNotify,
}: AdminOpsPanelProps) {
  const [subTab, setSubTab] = useState<AdminSubTab>("saas");

  // Connected SaaS filters
  const [saasCategory, setSaasCategory] = useState<"all" | SaasCategory>("all");
  const [showRawEvidence, setShowRawEvidence] = useState(false);

  // Authoritative NS / AXFR Audit state
  const [nsAudit, setNsAudit] = useState<AuthoritativeAuditReport | null>(null);
  const [nsLoading, setNsLoading] = useState(false);
  const [nsError, setNsError] = useState<string | null>(null);

  // Staging (--resolve) Probe state
  const [stagingIp, setStagingIp] = useState("");
  const [stagingPath, setStagingPath] = useState("/");
  const [stagingScheme, setStagingScheme] = useState<"https" | "http">("https");
  const [compareLive, setCompareLive] = useState(true);
  const [stagingLoading, setStagingLoading] = useState(false);
  const [stagingReport, setStagingReport] =
    useState<StagingComparisonReport | null>(null);
  const [stagingError, setStagingError] = useState<string | null>(null);

  // Hosts & Split-Horizon DNS state
  const [hostsReport, setHostsReport] =
    useState<LocalHostsSplitDnsReport | null>(null);
  const [hostsLoading, setHostsLoading] = useState(false);
  const [hostsError, setHostsError] = useState<string | null>(null);

  // Domain Admin CMDB Notes state
  const [owner, setOwner] = useState("");
  const [technicalContact, setTechnicalContact] = useState("");
  const [registrarAccount, setRegistrarAccount] = useState("");
  const [hostingProvider, setHostingProvider] = useState("");
  const [panelUrl, setPanelUrl] = useState("");
  const [autoRenew, setAutoRenew] = useState(true);
  const [tagsInput, setTagsInput] = useState("");
  const [notesText, setNotesText] = useState("");
  const [notesUpdatedAt, setNotesUpdatedAt] = useState<string | null>(null);
  const [notesSaving, setNotesSaving] = useState(false);
  const [notesLoading, setNotesLoading] = useState(false);

  // Reset per-domain dynamic reports and load saved CMDB notes when domain changes
  useEffect(() => {
    setNsAudit(null);
    setNsError(null);
    setStagingReport(null);
    setStagingError(null);
    setHostsReport(null);
    setHostsError(null);

    const aRecord =
      report.resolvers
        .find((r) => r.status === "ok")
        ?.results.find((rr) => rr.record_type === "A")?.records?.[0]?.value ?? "";
    setStagingIp(aRecord);

    let active = true;
    setNotesLoading(true);
    void domainNotesGet(report.domain)
      .then((rec: DomainNoteRecord | null) => {
        if (!active) return;
        if (rec) {
          setOwner(rec.owner);
          setTechnicalContact(rec.technical_contact);
          setRegistrarAccount(rec.registrar_account);
          setHostingProvider(rec.hosting_provider);
          setPanelUrl(rec.panel_url);
          setAutoRenew(rec.auto_renew);
          setTagsInput(rec.tags.join(", "));
          setNotesText(rec.notes);
          setNotesUpdatedAt(rec.updated_at);
        } else {
          setOwner("");
          setTechnicalContact("");
          setRegistrarAccount(report.whois?.registrar ?? "");
          setHostingProvider(
            report.network?.cdn_detected ??
              report.network?.ips?.[0]?.as_org ??
              "",
          );
          setPanelUrl("");
          setAutoRenew(true);
          setTagsInput("");
          setNotesText("");
          setNotesUpdatedAt(null);
        }
      })
      .catch(() => {
        if (!active) return;
        setNotesUpdatedAt(null);
      })
      .finally(() => {
        if (active) setNotesLoading(false);
      });

    return () => {
      active = false;
    };
  }, [report.domain, report.network, report.resolvers, report.whois?.registrar]);

  const saasMatches = useMemo(() => detectConnectedSaas(report), [report]);
  const filteredSaas = useMemo(() => {
    if (saasCategory === "all") return saasMatches;
    return saasMatches.filter((m) => m.category === saasCategory);
  }, [saasMatches, saasCategory]);

  const handleRunNsAudit = async () => {
    setNsLoading(true);
    setNsError(null);
    try {
      const res = await runAuthoritativeAudit(report.domain);
      setNsAudit(res);
    } catch (err) {
      setNsError(String(err));
    } finally {
      setNsLoading(false);
    }
  };

  const handleRunStaging = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!stagingIp.trim()) {
      onNotify("Enter a candidate staging IPv4 or IPv6 address");
      return;
    }
    setStagingLoading(true);
    setStagingError(null);
    try {
      const res = await probeHostOverride(
        report.domain,
        stagingIp.trim(),
        stagingPath.trim() || "/",
        stagingScheme,
        compareLive,
      );
      setStagingReport(res);
    } catch (err) {
      setStagingError(String(err));
    } finally {
      setStagingLoading(false);
    }
  };

  const handleRunHostsCheck = async () => {
    setHostsLoading(true);
    setHostsError(null);
    try {
      const res = await checkLocalHostsSplitDns(report.domain);
      setHostsReport(res);
    } catch (err) {
      setHostsError(String(err));
    } finally {
      setHostsLoading(false);
    }
  };

  const handleSaveNotes = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotesSaving(true);
    try {
      const tags = tagsInput
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      const saved = await domainNotesSave({
        domain: report.domain,
        owner,
        technical_contact: technicalContact,
        registrar_account: registrarAccount,
        hosting_provider: hostingProvider,
        panel_url: panelUrl,
        auto_renew: autoRenew,
        tags,
        notes: notesText,
      });
      setNotesUpdatedAt(saved.updated_at);
      onNotify(`Saved admin notes for ${report.domain}`);
    } catch (err) {
      onNotify(`Failed saving notes: ${String(err)}`);
    } finally {
      setNotesSaving(false);
    }
  };

  const handleDeleteNotes = async () => {
    try {
      await domainNotesDelete(report.domain);
      setOwner("");
      setTechnicalContact("");
      setRegistrarAccount("");
      setHostingProvider("");
      setPanelUrl("");
      setAutoRenew(true);
      setTagsInput("");
      setNotesText("");
      setNotesUpdatedAt(null);
      onNotify(`Cleared saved CMDB notes for ${report.domain}`);
    } catch (err) {
      onNotify(`Failed clearing notes: ${String(err)}`);
    }
  };

  return (
    <div className="space-y-4">
      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface p-2">
        <div className="flex flex-wrap items-center gap-1">
          {(
            [
              ["saas", `Connected SaaS (${saasMatches.length})`, Layers],
              ["ns-audit", "NS & AXFR Audit", Server],
              ["staging", "Staging (--resolve)", ArrowRight],
              ["hosts-dns", "Hosts & Split-DNS", Terminal],
              ["notes", "Notes & CMDB", Database],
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
              </button>
            );
          })}
        </div>
        <div className="px-2 font-mono text-[11px] text-ink-muted">
          {report.domain}
        </div>
      </div>

      {/* 1. Connected SaaS Inventory */}
      {subTab === "saas" && (
        <div className="space-y-3 rounded-xl border border-line bg-surface p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Connected SaaS &amp; Verification Inventory
              </h3>
              <p className="text-xs text-ink-muted">
                Decoded from TXT verification tokens, SPF includes, MX hosts, CNAME targets, and NS records.
              </p>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-ink-secondary">
              <input
                type="checkbox"
                checked={showRawEvidence}
                onChange={(e) => setShowRawEvidence(e.target.checked)}
                className="rounded border-line accent-sky-600"
              />
              Show raw DNS evidence
            </label>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                "all",
                "Identity & Verification",
                "Email & Marketing",
                "Cloud & CDN",
                "CRM, Support & Analytics",
                "DNS & Hosting",
              ] as const
            ).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setSaasCategory(cat)}
                className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition ${
                  saasCategory === cat
                    ? "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300"
                    : "border-line bg-surface-alt text-ink-muted hover:text-ink"
                }`}
              >
                {cat === "all" ? `All (${saasMatches.length})` : cat}
              </button>
            ))}
          </div>

          {filteredSaas.length === 0 ? (
            <div className="rounded-lg border border-dashed border-line p-6 text-center text-xs text-ink-muted">
              No matching third-party SaaS signatures detected in queried records.
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {filteredSaas.map((svc) => (
                <div
                  key={svc.id}
                  className="rounded-lg border border-line bg-surface-alt/60 p-3.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-xs font-semibold text-ink">
                      {svc.name}
                    </div>
                    <span className="shrink-0 rounded bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:text-sky-300">
                      {svc.confidence}
                    </span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px] text-ink-muted">
                    <span>{svc.category}</span>
                    <span>·</span>
                    <span className="font-mono">{svc.recordTypes.join(", ")}</span>
                  </div>
                  {showRawEvidence && svc.evidence.length > 0 && (
                    <div className="mt-2 space-y-1 border-t border-line/70 pt-2 font-mono text-[10px] text-ink-secondary">
                      {svc.evidence.map((ev, i) => (
                        <div key={i} className="break-all">
                          {ev}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 2. Authoritative NS & AXFR Audit */}
      {subTab === "ns-audit" && (
        <div className="space-y-4 rounded-xl border border-line bg-surface p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Authoritative Nameserver &amp; Delegation Audit
              </h3>
              <p className="text-xs text-ink-muted">
                Queries every authoritative NS directly over UDP/53 and TCP/53 to verify AA authority, SOA serial sync, /24 diversity, and AXFR zone transfer restrictions.
              </p>
            </div>
            <button
              type="button"
              disabled={nsLoading}
              onClick={() => void handleRunNsAudit()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {nsLoading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              {nsLoading ? "Auditing NS..." : "Run Authoritative Audit"}
            </button>
          </div>

          {nsError && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
              {nsError}
            </div>
          )}

          {nsAudit && (
            <div className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-5">
                <div className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="text-[10px] uppercase text-ink-muted">Grade</div>
                  <div className="mt-1 text-xl font-bold text-ink">{nsAudit.grade}</div>
                </div>
                <div className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="text-[10px] uppercase text-ink-muted">SOA Serials</div>
                  <div className="mt-1 font-mono text-xs font-semibold text-ink">
                    {nsAudit.soa_consistent
                      ? `Synced (${nsAudit.serial_min ?? "n/a"})`
                      : `Skew (${nsAudit.serial_min ?? "?"}–${nsAudit.serial_max ?? "?"})`}
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="text-[10px] uppercase text-ink-muted">AXFR Leaks</div>
                  <div
                    className={`mt-1 text-sm font-bold ${
                      nsAudit.axfr_vulnerable_count > 0
                        ? "text-rose-600 dark:text-rose-400"
                        : "text-emerald-600 dark:text-emerald-400"
                    }`}
                  >
                    {nsAudit.axfr_vulnerable_count === 0
                      ? "0 (Safe)"
                      : `${nsAudit.axfr_vulnerable_count} Open!`}
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="text-[10px] uppercase text-ink-muted">TCP / Lame</div>
                  <div className="mt-1 text-xs font-semibold text-ink">
                    {nsAudit.tcp_failure_count} TCP fail · {nsAudit.lame_count} lame
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="text-[10px] uppercase text-ink-muted">IPv4 Diversity</div>
                  <div className="mt-1 text-xs font-semibold text-ink">
                    {nsAudit.unique_subnets} /24 subnet(s)
                  </div>
                </div>
              </div>

              {nsAudit.issues.length > 0 && (
                <div className="space-y-2">
                  {nsAudit.issues.map((iss, idx) => (
                    <div
                      key={idx}
                      className={`rounded-lg border p-3 text-xs ${
                        iss.severity === "critical"
                          ? "border-rose-500/40 bg-rose-500/10 text-rose-800 dark:text-rose-200"
                          : iss.severity === "warning"
                            ? "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                            : "border-sky-500/30 bg-sky-500/10 text-sky-800 dark:text-sky-200"
                      }`}
                    >
                      <div className="font-semibold">{iss.title}</div>
                      <div className="mt-0.5 text-[11px] opacity-90">{iss.detail}</div>
                    </div>
                  ))}
                </div>
              )}

              <div className="overflow-x-auto rounded-lg border border-line">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-line bg-surface-alt text-[11px] uppercase text-ink-muted">
                    <tr>
                      <th className="px-3 py-2">Nameserver</th>
                      <th className="px-3 py-2">IP (/24)</th>
                      <th className="px-3 py-2">UDP / AA</th>
                      <th className="px-3 py-2">TCP/53</th>
                      <th className="px-3 py-2">SOA Serial</th>
                      <th className="px-3 py-2">AXFR</th>
                      <th className="px-3 py-2 text-right">RTT</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {nsAudit.nameservers.map((ns) => (
                      <tr key={`${ns.nameserver}-${ns.ip}`} className="hover:bg-surface-alt/50">
                        <td className="px-3 py-2 font-mono font-medium text-ink">
                          {ns.nameserver}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-ink-secondary">
                          <button
                            type="button"
                            onClick={() => onDeepScanIp(ns.ip)}
                            className="hover:text-sky-600 hover:underline dark:hover:text-sky-400"
                          >
                            {ns.ip}
                          </button>
                          {ns.subnet_24 && (
                            <span className="ml-1 text-[10px] text-ink-muted">
                              ({ns.subnet_24})
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                              ns.reachable_udp && ns.authoritative_aa
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                            }`}
                          >
                            {ns.reachable_udp
                              ? `${ns.rcode}${ns.authoritative_aa ? " · AA" : " · non-AA"}`
                              : "Unreachable"}
                          </span>
                        </td>
                        <td className="px-3 py-2">
                          {ns.reachable_tcp ? (
                            <span className="text-emerald-600 dark:text-emerald-400">OK</span>
                          ) : (
                            <span className="text-rose-600 dark:text-rose-400">Blocked</span>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-ink">
                          {ns.soa_serial ?? "—"}
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                              ns.axfr_status === "vulnerable"
                                ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                                : ns.axfr_status === "refused"
                                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                  : "bg-surface-alt text-ink-muted"
                            }`}
                          >
                            {ns.axfr_status === "vulnerable"
                              ? `VULNERABLE (${ns.axfr_record_count})`
                              : ns.axfr_status}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-[11px] text-ink-muted">
                          {ns.latency_ms}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 3. Staging / Host-Override Probe */}
      {subTab === "staging" && (
        <div className="space-y-4 rounded-xl border border-line bg-surface p-5">
          <div>
            <h3 className="text-sm font-semibold text-ink">
              Staging / Origin Host-Override Probe (curl --resolve)
            </h3>
            <p className="text-xs text-ink-muted">
              Send HTTPS/HTTP requests directly to a candidate staging IP with SNI &amp; Host header set to <span className="font-mono">{report.domain}</span> before changing DNS.
            </p>
          </div>

          <form onSubmit={handleRunStaging} className="grid gap-3 sm:grid-cols-12">
            <div className="sm:col-span-4">
              <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                Staging / Target IP
              </label>
              <input
                type="text"
                value={stagingIp}
                onChange={(e) => setStagingIp(e.target.value)}
                placeholder="e.g. 203.0.113.10"
                className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                Scheme
              </label>
              <select
                value={stagingScheme}
                onChange={(e) => setStagingScheme(e.target.value as "https" | "http")}
                className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink"
              >
                <option value="https">HTTPS</option>
                <option value="http">HTTP</option>
              </select>
            </div>
            <div className="sm:col-span-4">
              <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                Request Path
              </label>
              <input
                type="text"
                value={stagingPath}
                onChange={(e) => setStagingPath(e.target.value)}
                placeholder="/"
                className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
            </div>
            <div className="flex items-end sm:col-span-2">
              <button
                type="submit"
                disabled={stagingLoading}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                {stagingLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                Probe
              </button>
            </div>
          </form>

          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
            <input
              type="checkbox"
              checked={compareLive}
              onChange={(e) => setCompareLive(e.target.checked)}
              className="rounded border-line accent-sky-600"
            />
            Compare side-by-side against current Live DNS origin
          </label>

          {stagingError && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
              {stagingError}
            </div>
          )}

          {stagingReport && (
            <div className="space-y-4">
              {stagingReport.warnings.length > 0 && (
                <div className="space-y-1.5">
                  {stagingReport.warnings.map((w, i) => (
                    <div
                      key={i}
                      className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
                    >
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                      {w}
                    </div>
                  ))}
                </div>
              )}

              <div className="grid gap-3 md:grid-cols-2">
                {[stagingReport.staging, stagingReport.live]
                  .filter((ep): ep is NonNullable<typeof ep> => Boolean(ep))
                  .map((ep) => (
                    <div
                      key={ep.label}
                      className="rounded-lg border border-line bg-surface-alt/60 p-4 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-ink">
                          {ep.label}
                          {ep.target_ip ? ` (${ep.target_ip})` : " (Live DNS)"}
                        </span>
                        <span
                          className={`rounded px-2 py-0.5 font-mono text-[11px] font-bold ${
                            ep.http_status && ep.http_status < 400
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                          }`}
                        >
                          {ep.http_status ?? "ERR"} · {ep.ttfb_ms}ms
                        </span>
                      </div>
                      <div className="mt-2 space-y-1 text-[11px] text-ink-secondary">
                        <div>
                          Final URL: <span className="font-mono text-ink">{ep.final_url}</span>
                        </div>
                        <div>
                          Body SHA-256:{" "}
                          <span className="font-mono text-ink">
                            {ep.body_sha256 ? `${ep.body_sha256.slice(0, 16)}…` : "—"} ({ep.body_bytes} B)
                          </span>
                        </div>
                        {ep.tls_valid !== null && (
                          <div>
                            TLS:{" "}
                            <span
                              className={
                                ep.tls_valid && ep.tls_hostname_match
                                  ? "text-emerald-600 dark:text-emerald-400"
                                  : "text-amber-600 dark:text-amber-400"
                              }
                            >
                              {ep.tls_valid ? "Chain OK" : "Invalid Chain"} ·{" "}
                              {ep.tls_hostname_match ? "SAN Match" : "SAN Mismatch"}
                              {ep.tls_issuer ? ` · ${ep.tls_issuer}` : ""}
                              {ep.tls_days_remaining !== null
                                ? ` (${ep.tls_days_remaining}d)`
                                : ""}
                            </span>
                          </div>
                        )}
                        {ep.error && (
                          <div className="text-rose-600 dark:text-rose-400">{ep.error}</div>
                        )}
                      </div>
                    </div>
                  ))}
              </div>

              {stagingReport.header_diffs.length > 0 && (
                <div className="overflow-x-auto rounded-lg border border-line">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-line bg-surface-alt text-[11px] uppercase text-ink-muted">
                      <tr>
                        <th className="px-3 py-2">Header</th>
                        <th className="px-3 py-2">Live Value</th>
                        <th className="px-3 py-2">Staging Value</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line font-mono text-[11px]">
                      {stagingReport.header_diffs.map((d) => (
                        <tr key={d.name}>
                          <td className="px-3 py-2 font-semibold text-ink">{d.name}</td>
                          <td className="px-3 py-2 text-ink-secondary">{d.live_value ?? "—"}</td>
                          <td className="px-3 py-2 text-sky-700 dark:text-sky-300">
                            {d.staging_value ?? "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 4. Local Hosts File & Split-Horizon Detector */}
      {subTab === "hosts-dns" && (
        <div className="space-y-4 rounded-xl border border-line bg-surface p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Local <span className="font-mono">hosts</span> File &amp; Split-Horizon DNS Check
              </h3>
              <p className="text-xs text-ink-muted">
                Inspects local <span className="font-mono">/etc/hosts</span> or Windows <span className="font-mono">hosts</span> entries and compares your OS System DNS resolver against Cloudflare &amp; Google public DNS.
              </p>
            </div>
            <button
              type="button"
              disabled={hostsLoading}
              onClick={() => void handleRunHostsCheck()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {hostsLoading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              {hostsLoading ? "Checking..." : "Check Local Hosts & Split-DNS"}
            </button>
          </div>

          {hostsError && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
              {hostsError}
            </div>
          )}

          {hostsReport && (
            <div className="space-y-4">
              <div
                className={`rounded-lg border p-3 text-xs ${
                  hostsReport.status === "consistent"
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                }`}
              >
                <div className="font-semibold">{hostsReport.summary}</div>
                <div className="mt-1 text-[11px] opacity-90">
                  Hosts file: <span className="font-mono">{hostsReport.hosts_file_path}</span>
                  {!hostsReport.hosts_file_readable && hostsReport.hosts_file_error
                    ? ` (${hostsReport.hosts_file_error})`
                    : ""}
                </div>
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                {[
                  ["System DNS", hostsReport.system_a, hostsReport.system_aaaa],
                  ["Cloudflare (1.1.1.1)", hostsReport.cloudflare_a, hostsReport.cloudflare_aaaa],
                  ["Google (8.8.8.8)", hostsReport.google_a, hostsReport.google_aaaa],
                ].map(([label, v4, v6]) => (
                  <div key={String(label)} className="rounded-lg border border-line bg-surface-alt p-3 text-xs">
                    <div className="font-semibold text-ink">{label}</div>
                    <div className="mt-1.5 font-mono text-[11px] text-ink-secondary">
                      <div>A: {(v4 as string[]).length ? (v4 as string[]).join(", ") : "—"}</div>
                      <div>AAAA: {(v6 as string[]).length ? (v6 as string[]).join(", ") : "—"}</div>
                    </div>
                  </div>
                ))}
              </div>

              {hostsReport.matching_entries.length > 0 && (
                <div className="rounded-lg border border-line bg-surface-alt p-3">
                  <div className="mb-2 text-xs font-semibold text-ink">
                    Matching Hosts File Lines
                  </div>
                  <div className="space-y-1 font-mono text-[11px]">
                    {hostsReport.matching_entries.map((entry) => (
                      <div key={entry.line_number} className="flex items-center gap-2">
                        <span className="text-ink-muted">L{entry.line_number}:</span>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] ${
                            entry.commented
                              ? "bg-surface text-ink-muted"
                              : "bg-amber-500/20 text-amber-700 dark:text-amber-300"
                          }`}
                        >
                          {entry.commented ? "commented" : "ACTIVE"}
                        </span>
                        <span className="text-ink">{entry.raw_line}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-canvas px-3.5 py-2.5 text-xs">
                <div className="flex items-center gap-2">
                  <span className="text-ink-muted">
                    Flush DNS cache ({hostsReport.os_platform}):
                  </span>
                  <code className="font-mono text-ink">{hostsReport.flush_command}</code>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void copyToClipboard(hostsReport.flush_command);
                    onNotify("Copied DNS flush command");
                  }}
                  className="inline-flex items-center gap-1 rounded border border-line bg-surface-alt px-2 py-1 text-[11px] text-ink-secondary hover:text-ink"
                >
                  <Copy className="h-3 w-3" />
                  Copy
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 5. Domain Admin CMDB Notes */}
      {subTab === "notes" && (
        <form
          onSubmit={handleSaveNotes}
          className="space-y-4 rounded-xl border border-line bg-surface p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Domain Admin Notes &amp; Lightweight CMDB (SQLite)
              </h3>
              <p className="text-xs text-ink-muted">
                Saved locally to SQLite and automatically included in encrypted <span className="font-mono">.dtbackup</span> archives.
              </p>
            </div>
            {notesUpdatedAt && (
              <span className="text-[11px] text-ink-muted">
                Last saved {new Date(notesUpdatedAt).toLocaleString()}
              </span>
            )}
          </div>

          {notesLoading ? (
            <div className="py-6 text-center text-xs text-ink-muted">
              Loading saved metadata...
            </div>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                    Owner / Client
                  </label>
                  <input
                    type="text"
                    value={owner}
                    onChange={(e) => setOwner(e.target.value)}
                    placeholder="e.g. Acme Corp · Marketing"
                    className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                    Technical Contact / Escalation
                  </label>
                  <input
                    type="text"
                    value={technicalContact}
                    onChange={(e) => setTechnicalContact(e.target.value)}
                    placeholder="e.g. ops@acme.com / +1-555-0100"
                    className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                    Registrar Account / Tenant
                  </label>
                  <input
                    type="text"
                    value={registrarAccount}
                    onChange={(e) => setRegistrarAccount(e.target.value)}
                    placeholder="e.g. Cloudflare Enterprise (ops@agency.com)"
                    className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                    Hosting / Origin Provider
                  </label>
                  <input
                    type="text"
                    value={hostingProvider}
                    onChange={(e) => setHostingProvider(e.target.value)}
                    placeholder="e.g. AWS us-east-1 ALB + Vercel"
                    className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                    Control Panel / Repo URL
                  </label>
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={panelUrl}
                      onChange={(e) => setPanelUrl(e.target.value)}
                      placeholder="https://dash.cloudflare.com/..."
                      className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
                    />
                    {panelUrl.trim().startsWith("http") && (
                      <button
                        type="button"
                        onClick={() => void openExternalUrl(panelUrl.trim())}
                        title="Open panel URL"
                        className="rounded-lg border border-line bg-surface-alt px-2.5 text-ink-secondary hover:text-ink"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                    Tags (comma-separated)
                  </label>
                  <input
                    type="text"
                    value={tagsInput}
                    onChange={(e) => setTagsInput(e.target.value)}
                    placeholder="production, ecommerce, pci"
                    className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
                <input
                  type="checkbox"
                  checked={autoRenew}
                  onChange={(e) => setAutoRenew(e.target.checked)}
                  className="rounded border-line accent-sky-600"
                />
                Domain registrar auto-renew verified active
              </label>

              <div>
                <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                  Runbook / Operational Notes
                </label>
                <textarea
                  rows={4}
                  value={notesText}
                  onChange={(e) => setNotesText(e.target.value)}
                  placeholder="Deployment notes, custom DKIM selectors, webhook dependencies, escalation steps..."
                  className="w-full rounded-lg border border-line bg-canvas p-3 text-xs text-ink focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="submit"
                  disabled={notesSaving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
                >
                  {notesSaving ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ClipboardCheck className="h-3.5 w-3.5" />
                  )}
                  Save Admin Metadata
                </button>
                {notesUpdatedAt && (
                  <button
                    type="button"
                    onClick={() => void handleDeleteNotes()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs text-rose-600 hover:border-rose-500/40 dark:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete Record
                  </button>
                )}
              </div>
            </>
          )}
        </form>
      )}
    </div>
  );
}
