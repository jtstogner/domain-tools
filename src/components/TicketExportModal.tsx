import { CheckSquare, Copy, Download, X } from "lucide-react";
import { useMemo, useState } from "react";
import { copyToClipboard, saveExport } from "../lib/api";
import {
  buildImprovementSuggestions,
  formatActionPlanCsv,
  formatTicketsAsGitHubMarkdown,
  formatTicketsAsJiraMarkdown,
  formatTicketsAsLinearMarkdown,
  type SuggestionOwnerRole,
} from "../lib/export";
import type {
  DnsQueryReport,
  DomainReputationReport,
  LinkCrawlReport,
  PerformanceAuditReport,
  SeoAuditReport,
  SiteComplianceReport,
} from "../types/dns";

interface TicketExportModalProps {
  report: DnsQueryReport;
  seoReport?: SeoAuditReport | null;
  perfReport?: PerformanceAuditReport | null;
  complianceReport?: SiteComplianceReport | null;
  crawlReport?: LinkCrawlReport | null;
  reputationReport?: DomainReputationReport | null;
  onClose: () => void;
  onNotify: (msg: string) => void;
}

type TicketFormat = "github" | "jira" | "linear" | "csv";

const ALL_ROLES: SuggestionOwnerRole[] = [
  "DNS Admin",
  "Security / Infra",
  "Web Dev",
  "Marketing / SEO",
];

export function TicketExportModal({
  report,
  seoReport,
  perfReport,
  complianceReport,
  crawlReport,
  reputationReport,
  onClose,
  onNotify,
}: TicketExportModalProps) {
  const [format, setFormat] = useState<TicketFormat>("github");
  const [selectedRoles, setSelectedRoles] =
    useState<SuggestionOwnerRole[]>(ALL_ROLES);

  const suggestions = useMemo(
    () =>
      buildImprovementSuggestions(
        report,
        seoReport,
        perfReport,
        complianceReport,
        crawlReport,
        reputationReport,
      ),
    [
      report,
      seoReport,
      perfReport,
      complianceReport,
      crawlReport,
      reputationReport,
    ],
  );

  const output = useMemo(() => {
    switch (format) {
      case "github":
        return formatTicketsAsGitHubMarkdown(
          report.domain,
          suggestions,
          selectedRoles,
        );
      case "jira":
        return formatTicketsAsJiraMarkdown(
          report.domain,
          suggestions,
          selectedRoles,
        );
      case "linear":
        return formatTicketsAsLinearMarkdown(
          report.domain,
          suggestions,
          selectedRoles,
        );
      case "csv":
        return formatActionPlanCsv(report.domain, suggestions, selectedRoles);
    }
  }, [format, report.domain, suggestions, selectedRoles]);

  const toggleRole = (role: SuggestionOwnerRole) => {
    setSelectedRoles((prev) =>
      prev.includes(role) ? prev.filter((r) => r !== role) : [...prev, role],
    );
  };

  const handleSave = async () => {
    const ext = format === "csv" ? "csv" : "md";
    const filename = `${report.domain}-tickets-${format}.${ext}`;
    const saved = await saveExport(filename, ext, output);
    if (saved) onNotify(`Saved ${filename}`);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-xs">
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-line bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <div className="flex items-center gap-2">
            <CheckSquare className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Actionable Ticket &amp; Checklist Exporter
              </h2>
              <p className="text-[11px] text-ink-muted">
                {suggestions.length} findings across {report.domain} grouped by owner team.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-ink-muted hover:bg-surface-alt hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-3 border-b border-line bg-surface-alt/40 px-5 py-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ["github", "GitHub Issues (.md)"],
                ["linear", "Linear Sprint (.md)"],
                ["jira", "Jira Markup"],
                ["csv", "Client Action Plan (.csv)"],
              ] as const
            ).map(([id, lbl]) => (
              <button
                key={id}
                type="button"
                onClick={() => setFormat(id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  format === id
                    ? "bg-sky-600 text-white dark:bg-sky-500 dark:text-slate-950"
                    : "border border-line bg-surface text-ink-secondary hover:text-ink"
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-[11px] font-medium text-ink-muted">
              Include Owner Roles:
            </span>
            {ALL_ROLES.map((role) => {
              const active = selectedRoles.includes(role);
              return (
                <button
                  key={role}
                  type="button"
                  onClick={() => toggleRole(role)}
                  className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition ${
                    active
                      ? "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300"
                      : "border-line bg-surface text-ink-muted"
                  }`}
                >
                  {role}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          <pre className="whitespace-pre-wrap rounded-xl border border-line bg-canvas p-4 font-mono text-[11px] leading-relaxed text-ink">
            {output}
          </pre>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-line px-5 py-3">
          <button
            type="button"
            onClick={async () => {
              await copyToClipboard(output);
              onNotify("Copied remediation tickets to clipboard");
            }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface-alt px-3.5 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
          >
            <Copy className="h-3.5 w-3.5" />
            Copy to Clipboard
          </button>
          <button
            type="button"
            onClick={() => void handleSave()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
          >
            <Download className="h-3.5 w-3.5" />
            Save File
          </button>
        </div>
      </div>
    </div>
  );
}
