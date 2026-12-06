import {
  Download,
  FileBadge,
  Loader2,
  Printer,
  RefreshCw,
  Upload,
  X,
} from "lucide-react";
import { type ChangeEvent, useEffect, useMemo, useRef, useState } from "react";
import {
  checkDomainReputation,
  computeDomainAgeDays,
  inspectSeo,
  saveExport,
  threatIntelListKeys,
} from "../lib/api";
import {
  type ClientReportBranding,
  computeSocialMediaScore,
  formatExecutiveClientHtml,
  loadClientBranding,
  saveClientBranding,
} from "../lib/export";
import type {
  DnsQueryReport,
  DomainReputationReport,
  LinkCrawlReport,
  PerformanceAuditReport,
  SeoAuditReport,
  SiteComplianceReport,
} from "../types/dns";

interface ClientReportModalProps {
  report: DnsQueryReport;
  seoReport?: SeoAuditReport | null;
  perfReport?: PerformanceAuditReport | null;
  complianceReport?: SiteComplianceReport | null;
  crawlReport?: LinkCrawlReport | null;
  reputationReport?: DomainReputationReport | null;
  onSeoLoaded?: (seo: SeoAuditReport) => void;
  onReputationLoaded?: (rep: DomainReputationReport) => void;
  onClose: () => void;
  onNotify: (msg: string) => void;
}

export function ClientReportModal({
  report,
  seoReport,
  perfReport,
  complianceReport,
  crawlReport,
  reputationReport,
  onSeoLoaded,
  onReputationLoaded,
  onClose,
  onNotify,
}: ClientReportModalProps) {
  const [branding, setBranding] =
    useState<ClientReportBranding>(loadClientBranding);
  const [liveSeo, setLiveSeo] = useState<SeoAuditReport | null>(
    seoReport ?? null,
  );
  const [loadingSeo, setLoadingSeo] = useState(false);
  const [liveReputation, setLiveReputation] =
    useState<DomainReputationReport | null>(reputationReport ?? null);
  const [loadingReputation, setLoadingReputation] = useState(false);
  const [configuredKeyCount, setConfiguredKeyCount] = useState(0);
  const fetchedDomainRef = useRef<string | null>(seoReport ? report.domain : null);
  const repFetchedDomainRef = useRef<string | null>(
    reputationReport ? report.domain : null,
  );
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const logoInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (seoReport) {
      setLiveSeo(seoReport);
      fetchedDomainRef.current = report.domain;
    }
  }, [seoReport, report.domain]);

  useEffect(() => {
    if (reputationReport) {
      setLiveReputation(reputationReport);
      repFetchedDomainRef.current = report.domain;
    } else {
      setLiveReputation(null);
      repFetchedDomainRef.current = null;
    }
  }, [reputationReport, report.domain]);

  const fetchReputationNow = async () => {
    if (!report.domain || loadingReputation) return;
    setLoadingReputation(true);
    try {
      const res = await checkDomainReputation(
        report.domain,
        computeDomainAgeDays(report.whois?.created_date),
        false,
      );
      setLiveReputation(res);
      repFetchedDomainRef.current = report.domain;
      onReputationLoaded?.(res);
    } catch {
      // Non-fatal in report modal
    } finally {
      setLoadingReputation(false);
    }
  };

  useEffect(() => {
    let active = true;
    threatIntelListKeys()
      .then((keys) => {
        if (!active) return;
        const count = keys.filter((k) => k.has_key).length;
        setConfiguredKeyCount(count);
        if (
          count > 0 &&
          !reputationReport &&
          report.domain &&
          repFetchedDomainRef.current !== report.domain
        ) {
          repFetchedDomainRef.current = report.domain;
          void fetchReputationNow();
        }
      })
      .catch(() => {
        if (active) setConfiguredKeyCount(0);
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report.domain, reputationReport]);

  const fetchSeoNow = async () => {
    if (!report.domain || loadingSeo) return;
    setLoadingSeo(true);
    try {
      const res = await inspectSeo(report.domain);
      setLiveSeo(res);
      fetchedDomainRef.current = report.domain;
      onSeoLoaded?.(res);
    } catch {
      // Keep non-fatal if SEO scan is unreachable
    } finally {
      setLoadingSeo(false);
    }
  };

  useEffect(() => {
    if (
      !seoReport &&
      report.domain &&
      fetchedDomainRef.current !== report.domain
    ) {
      fetchedDomainRef.current = report.domain;
      void fetchSeoNow();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report.domain, seoReport]);

  const updateBranding = (patch: Partial<ClientReportBranding>) => {
    setBranding((prev) => {
      const next = { ...prev, ...patch };
      saveClientBranding(next);
      return next;
    });
  };

  const socialSummary = useMemo(
    () => (liveSeo && !liveSeo.error ? computeSocialMediaScore(liveSeo) : null),
    [liveSeo],
  );

  const html = useMemo(
    () =>
      formatExecutiveClientHtml(
        report,
        branding,
        liveSeo,
        perfReport,
        complianceReport,
        crawlReport,
        liveReputation,
      ),
    [
      report,
      branding,
      liveSeo,
      perfReport,
      complianceReport,
      crawlReport,
      liveReputation,
    ],
  );

  const handleLogoUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      onNotify("Logo image must be under 512 KB");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        updateBranding({ logoDataUrl: reader.result });
        onNotify("Updated agency logo");
      }
    };
    reader.readAsDataURL(file);
    e.target.value = "";
  };

  const handleSaveHtml = async () => {
    const filename = `${report.domain}-executive-report.html`;
    const ok = await saveExport(filename, "html", html);
    if (ok) onNotify(`Saved ${filename}`);
  };

  const handlePrintPdf = () => {
    try {
      const win = iframeRef.current?.contentWindow;
      if (win) {
        win.focus();
        win.print();
      }
    } catch {
      onNotify("Use Save HTML and print from browser if print dialog is blocked");
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
      <div className="flex h-[88vh] w-full max-w-6xl flex-col overflow-hidden rounded-2xl border border-line-strong bg-surface shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-line bg-surface-alt px-5 py-3">
          <div className="flex items-center gap-2.5">
            <FileBadge className="h-4.5 w-4.5 text-sky-600 dark:text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Branded Client Audit Report — {report.domain}
              </h2>
              <p className="text-[11px] text-ink-muted">
                Customize branding and export as standalone HTML or Print / Save as PDF.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handlePrintPdf}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink"
            >
              <Printer className="h-3.5 w-3.5" />
              Print / Save PDF
            </button>
            <button
              type="button"
              onClick={() => void handleSaveHtml()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
            >
              <Download className="h-3.5 w-3.5" />
              Save HTML
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-ink-muted hover:bg-surface hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="grid min-h-0 flex-1 lg:grid-cols-12">
          {/* Controls */}
          <div className="space-y-3 overflow-y-auto border-r border-line p-4 text-xs lg:col-span-4">
            <div>
              <label className="mb-1 block font-medium text-ink-secondary">
                Agency / Team Name
              </label>
              <input
                type="text"
                value={branding.agencyName}
                onChange={(e) => updateBranding({ agencyName: e.target.value })}
                className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium text-ink-secondary">
                Report Subtitle / Tagline
              </label>
              <input
                type="text"
                value={branding.agencyTagline}
                onChange={(e) =>
                  updateBranding({ agencyTagline: e.target.value })
                }
                className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="mb-1 block font-medium text-ink-secondary">
                  Prepared For (Client)
                </label>
                <input
                  type="text"
                  value={branding.clientName}
                  onChange={(e) =>
                    updateBranding({ clientName: e.target.value })
                  }
                  placeholder="Acme Corp"
                  className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block font-medium text-ink-secondary">
                  Accent Color
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="color"
                    value={branding.accentColor}
                    onChange={(e) =>
                      updateBranding({ accentColor: e.target.value })
                    }
                    className="h-8 w-10 cursor-pointer rounded border border-line-strong bg-transparent"
                  />
                  <span className="font-mono text-[11px] text-ink-muted">
                    {branding.accentColor}
                  </span>
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1 block font-medium text-ink-secondary">
                Agency Website / Contact
              </label>
              <input
                type="text"
                value={branding.agencyWebsite}
                onChange={(e) =>
                  updateBranding({ agencyWebsite: e.target.value })
                }
                placeholder="https://agency.example"
                className="w-full rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1 block font-medium text-ink-secondary">
                Logo Image
              </label>
              <div className="flex items-center gap-2">
                <input
                  ref={logoInputRef}
                  type="file"
                  accept="image/*"
                  onChange={handleLogoUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => logoInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-2.5 py-1.5 text-xs text-ink-secondary hover:text-ink"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Upload Logo
                </button>
                {branding.logoDataUrl && (
                  <button
                    type="button"
                    onClick={() => updateBranding({ logoDataUrl: null })}
                    className="text-[11px] text-rose-600 hover:underline dark:text-rose-400"
                  >
                    Remove
                  </button>
                )}
              </div>
            </div>

            <div>
              <label className="mb-1 block font-medium text-ink-secondary">
                Executive Summary Note
              </label>
              <textarea
                rows={3}
                value={branding.executiveNotes}
                onChange={(e) =>
                  updateBranding({ executiveNotes: e.target.value })
                }
                className="w-full rounded-lg border border-line-strong bg-surface-alt p-2.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div className="rounded-lg border border-line bg-surface-alt/60 p-2.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-ink">Social &amp; SEO Metrics</div>
                  <div className="text-[11px] text-ink-muted">
                    {loadingSeo
                      ? "Scanning SEO & social tags..."
                      : socialSummary
                        ? `Social ${socialSummary.grade} (${socialSummary.score}/100) · SEO ${liveSeo?.grade} (${liveSeo?.score}/100)`
                        : "Not scanned yet"}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={loadingSeo}
                  onClick={() => void fetchSeoNow()}
                  className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface px-2 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink disabled:opacity-60"
                >
                  {loadingSeo ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3 w-3" />
                  )}
                  {liveSeo ? "Refresh" : "Scan"}
                </button>
              </div>
            </div>

            <div className="rounded-lg border border-line bg-surface-alt/60 p-2.5">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-ink">
                    Domain Reputation &amp; Threat Intel
                  </div>
                  <div className="text-[11px] text-ink-muted">
                    {loadingReputation
                      ? "Scanning protective DNS & threat intel..."
                      : liveReputation
                        ? `${liveReputation.grade} (${liveReputation.score}/100) · ${liveReputation.verdict}`
                        : configuredKeyCount > 0
                          ? `${configuredKeyCount} BYOK key${configuredKeyCount === 1 ? "" : "s"} configured`
                          : "Not scanned yet (zero-key checks available)"}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={loadingReputation}
                  onClick={() => void fetchReputationNow()}
                  className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface px-2 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink disabled:opacity-60"
                >
                  {loadingReputation ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3 w-3" />
                  )}
                  {liveReputation ? "Refresh" : "Scan"}
                </button>
              </div>
            </div>

            <div className="space-y-1.5 border-t border-line pt-3">
              <div className="font-medium text-ink-secondary">
                Included Sections
              </div>
              {(
                [
                  ["includeHealthBreakdown", "All Health Metrics & Checks"],
                  ["includePorts", "Open Ports & Attack Surface"],
                  ["includeSecurity", "Email Auth & Security"],
                  ["includeReputation", "Domain Reputation & Threat Intel"],
                  ["includeTls", "SSL/TLS & Network"],
                  ["includeSeo", "Social Media & SEO Scoring"],
                  ["includePerformance", "Performance (if audited)"],
                  ["includeDnsSummary", "DNS Records Snapshot"],
                  ["includeRemediation", "How to Improve Suggestions"],
                ] as const
              ).map(([field, label]) => (
                <label
                  key={field}
                  className="flex items-center gap-2 text-ink-secondary"
                >
                  <input
                    type="checkbox"
                    checked={branding[field]}
                    onChange={(e) =>
                      updateBranding({ [field]: e.target.checked })
                    }
                    className="rounded border-line-strong"
                  />
                  {label}
                </label>
              ))}
            </div>
          </div>

          {/* Live Preview */}
          <div className="min-h-0 bg-slate-200 p-4 lg:col-span-8 dark:bg-slate-900">
            <iframe
              ref={iframeRef}
              title="Client Audit Preview"
              srcDoc={html}
              className="h-full w-full rounded-xl border border-line-strong bg-white shadow-lg"
            />
          </div>
        </div>
      </div>
    </div>
  );
}
