import {
  CheckSquare,
  ChevronDown,
  Copy,
  Download,
  FileBadge,
  FileCode2,
  FileJson,
  FileSpreadsheet,
  FileText,
  Globe,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type {
  DnsQueryReport,
  DomainReputationReport,
  PerformanceAuditReport,
  SeoAuditReport,
} from "../types/dns";
import {
  copyToClipboard,
  fetchReputationIfConfigured,
  saveExport,
} from "../lib/api";
import {
  formatAsAuditHtml,
  formatAsAuditMarkdown,
  formatAsCsv,
  formatAsJson,
  formatAsZoneFile,
} from "../lib/export";

interface ExportMenuProps {
  report: DnsQueryReport;
  selectedResolverId: string;
  seoReport?: SeoAuditReport | null;
  perfReport?: PerformanceAuditReport | null;
  reputationReport?: DomainReputationReport | null;
  onReputationLoaded?: (rep: DomainReputationReport) => void;
  onOpenClientReport?: () => void;
  onOpenTicketExport?: () => void;
  onNotify: (msg: string) => void;
}

export function ExportMenu({
  report,
  selectedResolverId,
  seoReport,
  perfReport,
  reputationReport,
  onReputationLoaded,
  onOpenClientReport,
  onOpenTicketExport,
  onNotify,
}: ExportMenuProps) {
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  const resolveReputation = async (): Promise<DomainReputationReport | null> => {
    if (reputationReport) return reputationReport;
    const fetched = await fetchReputationIfConfigured(
      report.domain,
      report.whois?.created_date,
    );
    if (fetched) onReputationLoaded?.(fetched);
    return fetched;
  };

  const handleSave = async (ext: "json" | "csv" | "zone" | "md" | "html") => {
    setOpen(false);
    const rep =
      ext === "md" || ext === "html" ? await resolveReputation() : null;
    const content =
      ext === "json"
        ? formatAsJson(report)
        : ext === "csv"
          ? formatAsCsv(report)
          : ext === "zone"
            ? formatAsZoneFile(report, selectedResolverId)
            : ext === "md"
              ? formatAsAuditMarkdown(report, seoReport, perfReport, rep)
              : formatAsAuditHtml(report, seoReport, perfReport, rep);

    const filename =
      ext === "md"
        ? `${report.domain}-audit.md`
        : ext === "html"
          ? `${report.domain}-audit.html`
          : `${report.domain}.${ext}`;

    try {
      const saved = await saveExport(filename, ext, content);
      if (saved) {
        onNotify(`Saved ${filename}`);
      }
    } catch (err) {
      onNotify(`Export failed: ${String(err)}`);
    }
  };

  const handleCopy = async (kind: "zone" | "json" | "md") => {
    setOpen(false);
    const rep = kind === "md" ? await resolveReputation() : null;
    const content =
      kind === "zone"
        ? formatAsZoneFile(report, selectedResolverId)
        : kind === "md"
          ? formatAsAuditMarkdown(report, seoReport, perfReport, rep)
          : formatAsJson(report);
    await copyToClipboard(content);
    onNotify(
      kind === "zone"
        ? "Copied zone output"
        : kind === "md"
          ? "Copied Markdown audit"
          : "Copied JSON report",
    );
  };

  return (
    <div ref={menuRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary transition hover:border-sky-500/50 hover:text-ink"
      >
        <Download className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
        Export
        <ChevronDown className="h-3.5 w-3.5 text-ink-muted" />
      </button>

      {open && (
        <div className="absolute right-0 z-30 mt-1.5 w-64 overflow-hidden rounded-xl border border-line-strong bg-surface py-1 shadow-xl shadow-slate-900/10 dark:shadow-black/50">
          {onOpenClientReport && (
            <>
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  onOpenClientReport();
                }}
                className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs font-semibold text-sky-700 hover:bg-surface-alt dark:text-sky-300"
              >
                <FileBadge className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                Branded Client Report (HTML / PDF)...
              </button>
              {onOpenTicketExport && (
                <button
                  type="button"
                  onClick={() => {
                    setOpen(false);
                    onOpenTicketExport();
                  }}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs font-medium text-ink-secondary hover:bg-surface-alt hover:text-ink"
                >
                  <CheckSquare className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                  Export Issues / Tickets (GitHub, Jira, CSV)...
                </button>
              )}
              <div className="my-1 border-t border-line" />
            </>
          )}
          <button
            type="button"
            onClick={() => handleSave("md")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <FileText className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
            Audit Report (.md)
          </button>
          <button
            type="button"
            onClick={() => handleSave("html")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <Globe className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            Audit Report (.html)
          </button>
          <div className="my-1 border-t border-line" />
          <button
            type="button"
            onClick={() => handleSave("json")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <FileJson className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
            Save as JSON (.json)
          </button>
          <button
            type="button"
            onClick={() => handleSave("csv")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            Save as CSV (.csv)
          </button>
          <button
            type="button"
            onClick={() => handleSave("zone")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <FileCode2 className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
            Save Zone File (.zone)
          </button>
          <div className="my-1 border-t border-line" />
          <button
            type="button"
            onClick={() => handleCopy("md")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <Copy className="h-3.5 w-3.5 text-ink-muted" />
            Copy Markdown Audit
          </button>
          <button
            type="button"
            onClick={() => handleCopy("zone")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <Copy className="h-3.5 w-3.5 text-ink-muted" />
            Copy Zone Output
          </button>
          <button
            type="button"
            onClick={() => handleCopy("json")}
            className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left text-xs text-ink-secondary hover:bg-surface-alt hover:text-ink"
          >
            <Copy className="h-3.5 w-3.5 text-ink-muted" />
            Copy JSON Report
          </button>
        </div>
      )}
    </div>
  );
}
