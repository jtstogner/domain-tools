import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  History,
  Info,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  copyToClipboard,
  fetchCtHistory,
  inspectTls,
  runTlsDeepAudit,
} from "../lib/api";
import type {
  CtHistoryReport,
  TlsDeepAuditReport,
  TlsReport,
} from "../types/dns";

interface TlsPanelProps {
  tls: TlsReport;
  defaultHost: string;
  initialCtHistory?: CtHistoryReport | null;
  onCtHistoryResult?: (report: CtHistoryReport) => void;
  onNotify: (msg: string) => void;
}

const PORT_PRESETS = [
  { label: "HTTPS (443)", port: 443, starttls: "none" },
  { label: "HTTPS Alt (8443)", port: 8443, starttls: "none" },
  { label: "SMTPS (465)", port: 465, starttls: "none" },
  { label: "SMTP (587 STARTTLS)", port: 587, starttls: "smtp" },
  { label: "SMTP (25 STARTTLS)", port: 25, starttls: "smtp" },
  { label: "IMAPS (993)", port: 993, starttls: "none" },
];

export function TlsPanel({
  tls,
  defaultHost,
  initialCtHistory,
  onCtHistoryResult,
  onNotify,
}: TlsPanelProps) {
  const [subTab, setSubTab] = useState<"live" | "audit" | "ct">("live");
  const [activeReport, setActiveReport] = useState<TlsReport>(tls);
  const [probeHost, setProbeHost] = useState(tls.host || defaultHost);
  const [probePort, setProbePort] = useState(String(tls.port || 443));
  const [probeStarttls, setProbeStarttls] = useState(tls.starttls ?? "auto");
  const [probing, setProbing] = useState(false);

  const [auditLoading, setAuditLoading] = useState(false);
  const [auditReport, setAuditReport] = useState<TlsDeepAuditReport | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [ctLoading, setCtLoading] = useState(false);
  const [ctReport, setCtReport] = useState<CtHistoryReport | null>(
    () => initialCtHistory ?? null,
  );
  const [ctError, setCtError] = useState<string | null>(null);
  const [ctFilter, setCtFilter] = useState<"all" | "active" | "expired" | "wildcard">("all");
  const [ctSearch, setCtSearch] = useState("");

  useEffect(() => {
    setActiveReport(tls);
    setProbeHost(tls.host || defaultHost);
    setProbePort(String(tls.port || 443));
    setProbeStarttls(tls.starttls ?? "auto");
  }, [tls, defaultHost]);

  useEffect(() => {
    setCtReport(initialCtHistory ?? null);
    setCtError(null);
    setAuditReport(null);
    setAuditError(null);
  }, [defaultHost, initialCtHistory]);

  const handleProbe = async (hostVal?: string, portVal?: number, stls?: string) => {
    const h = (hostVal ?? probeHost).trim();
    const p = portVal ?? (Number.parseInt(probePort, 10) || 443);
    const mode = stls ?? probeStarttls;
    if (!h) return;
    setProbing(true);
    try {
      const res = await inspectTls(h, p, mode);
      setActiveReport(res);
    } catch (err) {
      onNotify(`TLS probe failed: ${String(err)}`);
    } finally {
      setProbing(false);
    }
  };

  const handleLoadCt = async () => {
    setCtLoading(true);
    setCtError(null);
    try {
      const res = await fetchCtHistory(defaultHost);
      setCtReport(res);
      onCtHistoryResult?.(res);
    } catch (err) {
      setCtError(String(err));
    } finally {
      setCtLoading(false);
    }
  };

  const handleLoadAudit = async () => {
    const h = probeHost.trim() || defaultHost;
    const p = Number.parseInt(probePort, 10) || 443;
    setAuditLoading(true);
    setAuditError(null);
    try {
      const res = await runTlsDeepAudit(h, p);
      setAuditReport(res);
    } catch (err) {
      setAuditError(String(err));
    } finally {
      setAuditLoading(false);
    }
  };

  const filteredCtEntries = useMemo(() => {
    if (!ctReport) return [];
    const needle = ctSearch.trim().toLowerCase();
    return ctReport.entries.filter((e) => {
      if (ctFilter === "active" && e.is_expired) return false;
      if (ctFilter === "expired" && !e.is_expired) return false;
      if (ctFilter === "wildcard" && !e.is_wildcard) return false;
      if (needle) {
        const hit =
          e.common_name.toLowerCase().includes(needle) ||
          e.issuer_org.toLowerCase().includes(needle) ||
          e.sans.some((s) => s.toLowerCase().includes(needle));
        if (!hit) return false;
      }
      return true;
    });
  }, [ctReport, ctFilter, ctSearch]);

  const statusTone =
    activeReport.status === "ok"
      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
      : activeReport.status === "warning"
        ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
        : "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300";

  const copyText = (val: string, label: string) => {
    void copyToClipboard(val);
    onNotify(`Copied ${label}`);
  };

  return (
    <div className="space-y-4">
      {/* Sub-tab Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center rounded-lg border border-line bg-surface-alt p-0.5">
          <button
            type="button"
            onClick={() => setSubTab("live")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === "live"
                ? "bg-surface text-ink shadow-sm ring-1 ring-line"
                : "text-ink-muted hover:text-ink"
            }`}
          >
            <Lock className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
            Live Certificate
          </button>
          <button
            type="button"
            onClick={() => setSubTab("audit")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === "audit"
                ? "bg-surface text-ink shadow-sm ring-1 ring-line"
                : "text-ink-muted hover:text-ink"
            }`}
          >
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            Protocol &amp; Revocation
          </button>
          <button
            type="button"
            onClick={() => setSubTab("ct")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
              subTab === "ct"
                ? "bg-surface text-ink shadow-sm ring-1 ring-line"
                : "text-ink-muted hover:text-ink"
            }`}
          >
            <History className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
            CT History &amp; CAA Cross-Check
          </button>
        </div>
      </div>

      {subTab === "audit" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface p-4">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                TLS Protocol Matrix &amp; OCSP / CRL Revocation Audit
              </h3>
              <p className="mt-0.5 text-xs text-ink-muted">
                Probes TLS 1.0, 1.1, 1.2, and 1.3 handshake support, OCSP stapling extension, leaf key strength, and live AIA OCSP / CRL responder reachability.
              </p>
            </div>
            <button
              type="button"
              disabled={auditLoading}
              onClick={() => void handleLoadAudit()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${auditLoading ? "animate-spin" : ""}`}
              />
              {auditLoading
                ? "Probing TLS..."
                : auditReport
                  ? "Re-run TLS Audit"
                  : "Run Protocol & Revocation Audit"}
            </button>
          </div>

          {auditError && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-800 dark:text-rose-200">
              {auditError}
            </div>
          )}

          {auditReport && (
            <div className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Protocol Grade</div>
                  <div className="mt-1 text-2xl font-bold text-ink">
                    {auditReport.grade}
                  </div>
                  <div className="font-mono text-[10px] text-ink-muted">
                    {auditReport.resolved_ip ?? auditReport.host}:{auditReport.port}
                  </div>
                </div>
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">OCSP Stapling</div>
                  <div className="mt-1 text-sm font-bold text-ink">
                    {auditReport.ocsp_stapling_supported === true
                      ? "Stapled / Supported"
                      : auditReport.ocsp_stapling_supported === false
                        ? "Not Advertised"
                        : "Inconclusive"}
                  </div>
                  <div className="truncate text-[10px] text-ink-muted">
                    {auditReport.ocsp_stapling_detail}
                  </div>
                </div>
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Leaf Key &amp; Sig</div>
                  <div className="mt-1 font-mono text-xs font-bold text-ink">
                    {auditReport.leaf_key_algorithm ?? "—"}{" "}
                    {auditReport.leaf_key_bits ? `${auditReport.leaf_key_bits}b` : ""}
                  </div>
                  <div className="truncate font-mono text-[10px] text-ink-muted">
                    {auditReport.leaf_signature_algorithm ?? "—"}
                  </div>
                </div>
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Chain Min Expiry</div>
                  <div className="mt-1 font-mono text-lg font-bold text-ink">
                    {auditReport.chain_min_days_remaining !== null
                      ? `${auditReport.chain_min_days_remaining}d`
                      : "—"}
                  </div>
                  <div className="text-[10px] text-ink-muted">
                    Across leaf &amp; intermediates
                  </div>
                </div>
              </div>

              {/* 4 Protocol Cards */}
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {auditReport.protocols.map((p) => (
                  <div
                    key={p.version}
                    className={`rounded-xl border p-3.5 ${
                      p.deprecated && p.supported
                        ? "border-rose-500/40 bg-rose-500/10"
                        : p.supported
                          ? "border-emerald-500/35 bg-emerald-500/10"
                          : "border-line bg-surface"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-ink">
                        {p.version}
                      </span>
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                          p.deprecated && p.supported
                            ? "bg-rose-500/20 text-rose-700 dark:text-rose-300"
                            : p.supported
                              ? "bg-emerald-500/20 text-emerald-700 dark:text-emerald-300"
                              : "bg-surface-alt text-ink-muted"
                        }`}
                      >
                        {p.deprecated
                          ? p.supported
                            ? "ENABLED (LEGACY)"
                            : "Disabled (Safe)"
                          : p.supported
                            ? "Supported"
                            : "Unsupported"}
                      </span>
                    </div>
                    <div className="mt-1.5 truncate font-mono text-[10px] text-ink-secondary" title={p.detail}>
                      {p.negotiated_cipher ?? p.detail}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-ink-muted">
                      {p.latency_ms} ms
                    </div>
                  </div>
                ))}
              </div>

              {auditReport.revocation_endpoints.length > 0 && (
                <div className="rounded-xl border border-line bg-surface p-4">
                  <div className="mb-2 text-xs font-semibold text-ink">
                    Certificate AIA OCSP &amp; CRL Distribution Points
                  </div>
                  <div className="space-y-1.5 text-xs">
                    {auditReport.revocation_endpoints.map((ep, idx) => (
                      <div
                        key={idx}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-surface-alt px-3 py-2"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="rounded bg-surface px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-700 dark:text-sky-300">
                            {ep.kind}
                          </span>
                          <span className="truncate font-mono text-[11px] text-ink">
                            {ep.url}
                          </span>
                        </div>
                        <span
                          className={`font-mono text-[11px] font-semibold ${
                            ep.reachable
                              ? "text-emerald-600 dark:text-emerald-400"
                              : "text-rose-600 dark:text-rose-400"
                          }`}
                        >
                          {ep.reachable
                            ? `HTTP ${ep.http_status ?? "OK"} · ${ep.latency_ms}ms`
                            : ep.error ?? "Unreachable"}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {auditReport.findings.length > 0 && (
                <div className="space-y-2">
                  {auditReport.findings.map((f, i) => (
                    <div
                      key={i}
                      className={`rounded-xl border p-3 text-xs ${
                        f.severity === "critical"
                          ? "border-rose-500/40 bg-rose-500/10 text-rose-800 dark:text-rose-200"
                          : f.severity === "warning"
                            ? "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                            : "border-sky-500/30 bg-sky-500/10 text-sky-800 dark:text-sky-200"
                      }`}
                    >
                      <div className="font-semibold">{f.title}</div>
                      <div className="mt-0.5 text-[11px] opacity-90">{f.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {subTab === "ct" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface p-4">
            <div>
              <h3 className="text-sm font-semibold text-ink">
                Certificate Transparency (CT) Log History
              </h3>
              <p className="mt-0.5 text-xs text-ink-muted">
                Fetches issued certificates from crt.sh and cross-checks active issuers against DNS CAA records.
              </p>
            </div>
            <button
              type="button"
              disabled={ctLoading}
              onClick={() => void handleLoadCt()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${ctLoading ? "animate-spin" : ""}`} />
              {ctLoading ? "Querying crt.sh..." : ctReport ? "Refresh CT Logs" : "Load CT History (crt.sh)"}
            </button>
          </div>

          {ctError && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-800 dark:text-rose-200">
              {ctError}
            </div>
          )}

          {ctReport?.error && (
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-900 dark:text-amber-200">
              {ctReport.error}
            </div>
          )}

          {ctReport && !ctReport.error && (
            <>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Logged Certs</div>
                  <div className="mt-1 font-mono text-xl font-bold text-ink">
                    {ctReport.total_certs}
                  </div>
                </div>
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Active (Unexpired)</div>
                  <div className="mt-1 font-mono text-xl font-bold text-emerald-700 dark:text-emerald-300">
                    {ctReport.active_certs}
                  </div>
                </div>
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Expired</div>
                  <div className="mt-1 font-mono text-xl font-bold text-ink-secondary">
                    {ctReport.expired_certs}
                  </div>
                </div>
                <div className="rounded-xl border border-line bg-surface p-3.5">
                  <div className="text-[11px] text-ink-muted">Wildcard Certs</div>
                  <div className="mt-1 font-mono text-xl font-bold text-violet-700 dark:text-violet-300">
                    {ctReport.wildcard_certs}
                  </div>
                </div>
              </div>

              {ctReport.unauthorized_issuers.length > 0 ? (
                <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-900 dark:text-rose-200">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
                  <div>
                    <span className="font-semibold">CAA Policy Mismatch:</span> Active certificate(s) were issued by{" "}
                    <span className="font-mono font-semibold">{ctReport.unauthorized_issuers.join(", ")}</span>, which does not match current DNS CAA records ({ctReport.caa_records.join(", ")}).
                  </div>
                </div>
              ) : ctReport.caa_records.length === 0 ? (
                <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-900 dark:text-amber-200">
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                  <div>
                    No CAA records published on <span className="font-mono">{ctReport.domain}</span>. Any Certificate Authority can issue certificates until CAA records are added.
                  </div>
                </div>
              ) : (
                <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3.5 text-xs text-emerald-900 dark:text-emerald-200">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  <div>
                    All active CT issuers align with published CAA records:{" "}
                    <span className="font-mono">{ctReport.caa_records.join(" | ")}</span>
                  </div>
                </div>
              )}

              {ctReport.issuers.length > 0 && (
                <div className="rounded-xl border border-line bg-surface p-4">
                  <div className="mb-2 text-xs font-semibold text-ink">
                    Certificate Authorities ({ctReport.issuers.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {ctReport.issuers.map((iss) => (
                      <span
                        key={iss.issuer_org}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs ${
                          iss.caa_authorized === false && iss.active_certs > 0
                            ? "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                            : iss.caa_authorized === true
                              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                              : "border-line bg-canvas text-ink-secondary"
                        }`}
                      >
                        <span className="font-medium">{iss.issuer_org}</span>
                        <span className="font-mono text-[11px] opacity-80">
                          {iss.active_certs} active / {iss.total_certs} total
                        </span>
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface p-3">
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ["all", `All (${ctReport.total_certs})`],
                      ["active", `Active (${ctReport.active_certs})`],
                      ["expired", `Expired (${ctReport.expired_certs})`],
                      ["wildcard", `Wildcards (${ctReport.wildcard_certs})`],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setCtFilter(id)}
                      className={`rounded-md border px-2.5 py-1 text-xs font-medium transition ${
                        ctFilter === id
                          ? "border-sky-500/60 bg-sky-500/15 text-sky-700 dark:text-sky-300"
                          : "border-line bg-canvas text-ink-muted hover:text-ink"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="relative w-full sm:w-64">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-muted" />
                  <input
                    type="text"
                    value={ctSearch}
                    onChange={(e) => setCtSearch(e.target.value)}
                    placeholder="Search CN, SAN, or issuer..."
                    className="w-full rounded-lg border border-line-strong bg-canvas py-1.5 pl-8 pr-3 text-xs text-ink placeholder:text-ink-muted/70 focus:border-sky-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="overflow-x-auto rounded-xl border border-line bg-surface">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-line bg-surface-alt text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                      <th className="px-4 py-2.5">Common Name / SANs</th>
                      <th className="px-4 py-2.5">Issuer</th>
                      <th className="px-4 py-2.5">Issued</th>
                      <th className="px-4 py-2.5">Expires</th>
                      <th className="px-4 py-2.5">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {filteredCtEntries.map((e, idx) => (
                      <tr key={`${e.id}-${e.serial_number}-${idx}`} className="hover:bg-surface-alt/70">
                        <td className="px-4 py-2.5 align-top">
                          <div className="font-mono font-medium text-ink">
                            {e.common_name || e.sans[0] || "—"}
                          </div>
                          {e.sans.length > 0 && (
                            <div className="mt-0.5 max-w-md truncate font-mono text-[10px] text-ink-muted" title={e.sans.join(", ")}>
                              SANs ({e.sans.length}): {e.sans.slice(0, 4).join(", ")}
                              {e.sans.length > 4 ? ` +${e.sans.length - 4}` : ""}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5 align-top text-ink-secondary">
                          {e.issuer_org}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 align-top font-mono text-[11px] text-ink-muted">
                          {e.not_before.slice(0, 10)}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 align-top font-mono text-[11px] text-ink-muted">
                          {e.not_after.slice(0, 10)}
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 align-top">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                              e.is_expired
                                ? "border-line bg-surface-alt text-ink-muted"
                                : "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                            }`}
                          >
                            {e.is_expired ? "Expired" : "Active"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {subTab === "live" && (
        <>
          {/* Custom Host / Port / STARTTLS Probe Bar */}
          <div className="rounded-xl border border-line bg-surface p-4">
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-[180px] flex-1">
                <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                  Target Host (e.g. apex, mail.domain.com)
                </label>
                <input
                  type="text"
                  value={probeHost}
                  onChange={(e) => setProbeHost(e.target.value)}
                  className="w-full rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink outline-none focus:border-sky-500"
                  placeholder={defaultHost}
                />
              </div>

              <div className="w-24">
                <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                  Port
                </label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={probePort}
                  onChange={(e) => setProbePort(e.target.value)}
                  className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink outline-none focus:border-sky-500"
                />
              </div>

              <div className="w-32">
                <label className="mb-1 block text-[11px] font-medium text-ink-muted">
                  STARTTLS
                </label>
                <select
                  value={probeStarttls}
                  onChange={(e) => setProbeStarttls(e.target.value)}
                  className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink outline-none focus:border-sky-500"
                >
                  <option value="auto">Auto</option>
                  <option value="none">Direct TLS</option>
                  <option value="smtp">SMTP STARTTLS</option>
                  <option value="imap">IMAP STARTTLS</option>
                </select>
              </div>

              <button
                type="button"
                disabled={probing}
                onClick={() => void handleProbe()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${probing ? "animate-spin" : ""}`} />
                {probing ? "Inspecting..." : "Inspect TLS"}
              </button>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-ink-muted">Quick Presets:</span>
              {PORT_PRESETS.map((p) => (
                <button
                  key={p.port}
                  type="button"
                  onClick={() => {
                    setProbePort(String(p.port));
                    setProbeStarttls(p.starttls);
                    void handleProbe(probeHost, p.port, p.starttls);
                  }}
                  className="rounded-md border border-line bg-surface-alt px-2 py-0.5 text-[11px] text-ink-secondary transition hover:border-sky-500/40 hover:text-ink"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          {/* Summary Banner */}
          <div className={`rounded-xl border p-4 ${statusTone}`}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                {activeReport.status === "ok" ? (
                  <ShieldCheck className="h-5 w-5 shrink-0" />
                ) : activeReport.status === "warning" ? (
                  <AlertTriangle className="h-5 w-5 shrink-0" />
                ) : (
                  <ShieldAlert className="h-5 w-5 shrink-0" />
                )}
                <div>
                  <div className="text-sm font-semibold">
                    {activeReport.host}:{activeReport.port}
                    {activeReport.starttls ? ` (${activeReport.starttls.toUpperCase()} STARTTLS)` : ""}
                  </div>
                  <div className="text-xs opacity-90">
                    {activeReport.error
                      ? activeReport.error
                      : activeReport.verification_error
                        ? `Verification issue: ${activeReport.verification_error}`
                        : activeReport.hostname_match
                          ? "Trusted certificate chain and valid hostname match"
                          : "Certificate hostname does not match queried domain"}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                {activeReport.protocol_version && (
                  <span className="rounded-md border border-current/25 bg-surface/70 px-2 py-0.5 text-ink">
                    {activeReport.protocol_version}
                  </span>
                )}
                {activeReport.days_remaining != null && (
                  <span className="rounded-md border border-current/25 bg-surface/70 px-2 py-0.5 font-semibold text-ink">
                    {activeReport.days_remaining > 0
                      ? `${activeReport.days_remaining}d left`
                      : `Expired (${Math.abs(activeReport.days_remaining)}d ago)`}
                  </span>
                )}
                <span className="rounded-md border border-current/25 bg-surface/70 px-2 py-0.5 text-ink">
                  {activeReport.handshake_ms}ms
                </span>
              </div>
            </div>

            {!activeReport.error && (
              <div className="mt-3 grid grid-cols-1 gap-2 border-t border-current/15 pt-3 text-xs sm:grid-cols-3">
                <div className="flex items-center gap-1.5">
                  {activeReport.chain_valid ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5 text-rose-600 dark:text-rose-400" />
                  )}
                  <span>Chain Trust: {activeReport.chain_valid ? "Valid" : "Untrusted"}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {activeReport.hostname_match ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5 text-rose-600 dark:text-rose-400" />
                  )}
                  <span>Hostname Match: {activeReport.hostname_match ? "Match" : "Mismatch"}</span>
                </div>
                <div className="truncate font-mono text-[11px]">
                  Cipher: {activeReport.cipher_suite ?? "N/A"}
                </div>
              </div>
            )}
          </div>

          {/* Certificate Chain Cards */}
          {activeReport.certificates.length > 0 && (
            <div className="space-y-3">
              <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                Certificate Chain ({activeReport.certificates.length})
              </div>
              {activeReport.certificates.map((cert, idx) => {
                const roleLabel =
                  idx === 0
                    ? "Leaf Certificate"
                    : cert.is_self_signed
                      ? "Root Certificate"
                      : "Intermediate CA";
                const expiryTone =
                  cert.days_remaining <= 0
                    ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                    : cert.days_remaining <= 30
                      ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                      : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";

                return (
                  <div
                    key={`${cert.sha256_fingerprint}-${idx}`}
                    className="rounded-xl border border-line bg-surface p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-2.5">
                      <div className="flex items-center gap-2">
                        <Lock className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                        <span className="text-xs font-semibold text-ink">
                          #{idx + 1} {roleLabel}
                        </span>
                        {cert.common_name && (
                          <span className="rounded bg-surface-alt px-2 py-0.5 font-mono text-xs text-ink">
                            {cert.common_name}
                          </span>
                        )}
                        {cert.is_ca && (
                          <span className="rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 dark:text-sky-300">
                            CA
                          </span>
                        )}
                      </div>
                      <span className={`rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold ${expiryTone}`}>
                        {cert.days_remaining}d remaining
                      </span>
                    </div>

                    <div className="mt-3 grid grid-cols-1 gap-x-6 gap-y-2 text-xs md:grid-cols-2">
                      <div>
                        <div className="text-[11px] text-ink-muted">Subject</div>
                        <div className="break-all font-mono text-[11px] text-ink">
                          {cert.subject}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-ink-muted">Issuer</div>
                        <div className="break-all font-mono text-[11px] text-ink">
                          {cert.issuer}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-ink-muted">Validity Period</div>
                        <div className="font-mono text-[11px] text-ink-secondary">
                          {new Date(cert.not_before).toLocaleDateString()} →{" "}
                          {new Date(cert.not_after).toLocaleDateString()}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-ink-muted">Key &amp; Signature</div>
                        <div className="flex items-center gap-1.5 font-mono text-[11px] text-ink-secondary">
                          <KeyRound className="h-3 w-3 text-ink-muted" />
                          {cert.public_key_algorithm}
                          {cert.public_key_bits ? ` ${cert.public_key_bits}-bit` : ""} •{" "}
                          {cert.signature_algorithm}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-ink-muted">Serial Number</div>
                        <div className="truncate font-mono text-[11px] text-ink-secondary">
                          {cert.serial_hex}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-ink-muted">SHA-256 Fingerprint</div>
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-mono text-[11px] text-ink-secondary">
                            {cert.sha256_fingerprint}
                          </span>
                          <button
                            type="button"
                            onClick={() => copyText(cert.sha256_fingerprint, "SHA-256 fingerprint")}
                            className="shrink-0 rounded p-1 text-ink-muted hover:bg-surface-alt hover:text-ink"
                            title="Copy fingerprint"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        </div>
                      </div>
                    </div>

                    {cert.sans.length > 0 && (
                      <div className="mt-3 border-t border-line pt-2.5">
                        <div className="mb-1.5 text-[11px] text-ink-muted">
                          Subject Alternative Names ({cert.sans.length})
                        </div>
                        <div className="flex max-h-28 flex-wrap gap-1.5 overflow-y-auto">
                          {cert.sans.map((san) => (
                            <span
                              key={san}
                              className="rounded-md border border-line bg-surface-alt px-2 py-0.5 font-mono text-[11px] text-ink-secondary"
                            >
                              {san}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
