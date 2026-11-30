import { ArrowRightLeft, Download, History, Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  auditDeleteSnapshot,
  auditListSnapshots,
  auditSaveSnapshot,
  saveExport,
} from "../lib/api";
import {
  computeSocialMediaScore,
  formatBeforeAfterProgressHtml,
  loadClientBranding,
} from "../lib/export";
import type {
  AuditSnapshotRecord,
  DnsQueryReport,
  PerformanceAuditReport,
  SeoAuditReport,
  SiteComplianceReport,
} from "../types/dns";

interface AuditHistorySectionProps {
  report: DnsQueryReport;
  seoReport?: SeoAuditReport | null;
  perfReport?: PerformanceAuditReport | null;
  complianceReport?: SiteComplianceReport | null;
  onNotify: (msg: string) => void;
}

export function AuditHistorySection({
  report,
  seoReport,
  perfReport,
  complianceReport,
  onNotify,
}: AuditHistorySectionProps) {
  const [snapshots, setSnapshots] = useState<AuditSnapshotRecord[]>([]);
  const [beforeId, setBeforeId] = useState<number | null>(null);
  const [afterId, setAfterId] = useState<number | null>(null);

  const loadList = useCallback(async () => {
    try {
      const list = await auditListSnapshots(report.domain, 40);
      setSnapshots(list);
      if (list.length >= 2) {
        setAfterId((prev) => prev ?? list[0].id);
        setBeforeId((prev) => prev ?? list[list.length - 1].id);
      }
    } catch {
      // Ignore outside Tauri
    }
  }, [report.domain]);

  useEffect(() => {
    setBeforeId(null);
    setAfterId(null);
    void loadList();
  }, [loadList]);

  const handleSaveSnapshot = async () => {
    try {
      const social =
        seoReport && !seoReport.error ? computeSocialMediaScore(seoReport) : null;
      await auditSaveSnapshot({
        domain: report.domain,
        health_score: report.health.score,
        health_grade: report.health.grade,
        open_ports_count: report.ports.open_count,
        social_score: social ? social.score : null,
        seo_score: seoReport && !seoReport.error ? seoReport.score : null,
        perf_score: perfReport && !perfReport.error ? perfReport.score : null,
        a11y_score:
          complianceReport && !complianceReport.error
            ? complianceReport.accessibility.score
            : null,
        privacy_score:
          complianceReport && !complianceReport.error
            ? complianceReport.privacy.score
            : null,
        category_scores_json: "{}",
        summary_json: JSON.stringify({ summary: report.health.summary }),
      });
      await loadList();
      onNotify(`Saved audit snapshot for ${report.domain} to SQLite`);
    } catch (err) {
      onNotify(`Failed saving snapshot: ${String(err)}`);
    }
  };

  const beforeSnap = snapshots.find((s) => s.id === beforeId);
  const afterSnap = snapshots.find((s) => s.id === afterId);

  const handleExportBeforeAfter = async () => {
    if (!beforeSnap || !afterSnap) return;
    const html = formatBeforeAfterProgressHtml(
      report.domain,
      beforeSnap,
      afterSnap,
      loadClientBranding(),
    );
    const saved = await saveExport(
      `${report.domain}-progress-report.html`,
      "html",
      html,
    );
    if (saved) onNotify("Exported Before vs. After progress report");
  };

  return (
    <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          <div>
            <h3 className="text-xs font-semibold text-ink">
              Audit History &amp; Before / After Progress ({snapshots.length})
            </h3>
            <p className="text-[11px] text-ink-muted">
              Saved snapshots in SQLite to track remediation score improvements over time
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void handleSaveSnapshot()}
          className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-xs font-medium text-ink-secondary hover:border-sky-500/50 hover:text-ink"
        >
          <Plus className="h-3.5 w-3.5 text-sky-500" />
          Save Snapshot Now
        </button>
      </div>

      {snapshots.length >= 2 && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-surface-alt/50 p-2.5 text-xs">
          <ArrowRightLeft className="h-3.5 w-3.5 text-sky-500" />
          <span className="text-ink-muted">Before:</span>
          <select
            value={beforeId ?? ""}
            onChange={(e) => setBeforeId(Number(e.target.value))}
            className="rounded border border-line bg-surface px-2 py-1 text-[11px] text-ink"
          >
            {snapshots.map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.captured_at).toLocaleString()} — {s.health_grade} ({s.health_score})
              </option>
            ))}
          </select>
          <span className="text-ink-muted">After:</span>
          <select
            value={afterId ?? ""}
            onChange={(e) => setAfterId(Number(e.target.value))}
            className="rounded border border-line bg-surface px-2 py-1 text-[11px] text-ink"
          >
            {snapshots.map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.captured_at).toLocaleString()} — {s.health_grade} ({s.health_score})
              </option>
            ))}
          </select>
          {beforeSnap && afterSnap && (
            <>
              <span
                className={`ml-1 font-mono text-xs font-bold ${
                  afterSnap.health_score - beforeSnap.health_score >= 0
                    ? "text-emerald-600 dark:text-emerald-400"
                    : "text-rose-600 dark:text-rose-400"
                }`}
              >
                {afterSnap.health_score - beforeSnap.health_score >= 0 ? "+" : ""}
                {afterSnap.health_score - beforeSnap.health_score} pts
              </span>
              <button
                type="button"
                onClick={() => void handleExportBeforeAfter()}
                className="ml-auto inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-sky-500"
              >
                <Download className="h-3 w-3" />
                Export Progress (.html)
              </button>
            </>
          )}
        </div>
      )}

      {snapshots.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {snapshots.slice(0, 8).map((s) => (
            <div
              key={s.id}
              className="flex items-center gap-2 rounded-lg border border-line bg-surface-alt/40 px-2.5 py-1.5 text-[11px]"
            >
              <div>
                <div className="font-semibold text-ink">
                  {s.health_grade} ({s.health_score}/100) · Ports {s.open_ports_count}
                </div>
                <div className="text-[10px] text-ink-muted">
                  {new Date(s.captured_at).toLocaleString()}
                </div>
              </div>
              <button
                type="button"
                onClick={async () => {
                  await auditDeleteSnapshot(s.id);
                  await loadList();
                }}
                className="rounded p-1 text-ink-muted hover:text-rose-500"
                title="Delete snapshot"
              >
                <Trash2 className="h-3 w-3" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
