import { Download, FolderKanban, Loader2, Play, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { runBulkCheck, saveExport } from "../lib/api";
import {
  formatPortfolioExecutiveHtml,
  loadClientBranding,
} from "../lib/export";
import {
  type ClientPortfolio,
  loadPortfolios,
  savePortfolios,
} from "../lib/portfolios";
import type { BulkDomainResult } from "../types/dns";

interface PortfoliosPanelProps {
  onInspectDomain: (domain: string) => void;
  onNotify: (msg: string) => void;
}

export function PortfoliosPanel({
  onInspectDomain,
  onNotify,
}: PortfoliosPanelProps) {
  const [portfolios, setPortfolios] = useState<ClientPortfolio[]>(loadPortfolios);
  const [name, setName] = useState("");
  const [clientName, setClientName] = useState("");
  const [domainsInput, setDomainsInput] = useState("");
  const [runningId, setRunningId] = useState<string | null>(null);
  const [resultsById, setResultsById] = useState<
    Record<string, BulkDomainResult[]>
  >({});

  const persist = (next: ClientPortfolio[]) => {
    setPortfolios(next);
    savePortfolios(next);
  };

  const handleCreate = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanDomains = Array.from(
      new Set(
        domainsInput
          .split(/[\n,;\s]+/)
          .map((s) => s.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
          .filter((s) => s.includes(".")),
      ),
    );
    if (!name.trim() || cleanDomains.length === 0) {
      onNotify("Portfolio name and at least 1 valid domain are required");
      return;
    }
    const now = new Date().toISOString();
    const item: ClientPortfolio = {
      id: `pf-${Date.now()}`,
      name: name.trim(),
      clientName: clientName.trim(),
      notes: "",
      domains: cleanDomains,
      createdAt: now,
      updatedAt: now,
    };
    persist([item, ...portfolios]);
    setName("");
    setClientName("");
    setDomainsInput("");
    onNotify(`Created portfolio "${item.name}" (${cleanDomains.length} domains)`);
  };

  const handleAuditPortfolio = async (pf: ClientPortfolio) => {
    setRunningId(pf.id);
    try {
      const res = await runBulkCheck(pf.domains);
      setResultsById((prev) => ({ ...prev, [pf.id]: res }));
      onNotify(`Audited ${res.length} domain(s) in "${pf.name}"`);
    } catch (err) {
      onNotify(`Portfolio audit failed: ${String(err)}`);
    } finally {
      setRunningId(null);
    }
  };

  const handleExportRollup = async (pf: ClientPortfolio) => {
    const res = resultsById[pf.id];
    if (!res || res.length === 0) return;
    const html = formatPortfolioExecutiveHtml(
      pf.name,
      pf.clientName,
      res,
      loadClientBranding(),
    );
    const saved = await saveExport(
      `${pf.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-rollup.html`,
      "html",
      html,
    );
    if (saved) onNotify(`Exported executive rollup for "${pf.name}"`);
  };

  return (
    <div className="space-y-4">
      <form
        onSubmit={handleCreate}
        className="rounded-xl border border-line bg-surface p-4 space-y-3"
      >
        <div className="flex items-center gap-2">
          <FolderKanban className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          <div>
            <h2 className="text-sm font-semibold text-ink">
              Client Portfolios &amp; Multi-Domain Executive Rollups
            </h2>
            <p className="text-xs text-ink-muted">
              Group domains by client or environment to run one-click portfolio audits and export printable rollups.
            </p>
          </div>
        </div>

        <div className="grid gap-2.5 sm:grid-cols-2">
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Portfolio name (e.g. Acme Production Fleet)"
            className="rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
          />
          <input
            type="text"
            value={clientName}
            onChange={(e) => setClientName(e.target.value)}
            placeholder="Client / Owner name (optional)"
            className="rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={domainsInput}
            onChange={(e) => setDomainsInput(e.target.value)}
            placeholder="Domains (comma-separated, e.g. acme.com, api.acme.com, docs.acme.com)"
            className="min-w-[260px] flex-1 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
          >
            <Plus className="h-3.5 w-3.5" />
            Save Portfolio
          </button>
        </div>
      </form>

      {portfolios.length === 0 ? (
        <div className="rounded-xl border border-dashed border-line bg-surface p-8 text-center text-xs text-ink-muted">
          No client portfolios created yet. Add one above to group and audit multi-domain fleets together.
        </div>
      ) : (
        <div className="space-y-3">
          {portfolios.map((pf) => {
            const results = resultsById[pf.id];
            const isRunning = runningId === pf.id;
            return (
              <div
                key={pf.id}
                className="rounded-xl border border-line bg-surface p-4 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-ink">
                        {pf.name}
                      </span>
                      {pf.clientName && (
                        <span className="rounded bg-surface-alt px-2 py-0.5 text-[11px] text-ink-muted">
                          {pf.clientName}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {pf.domains.map((d) => (
                        <button
                          key={d}
                          type="button"
                          onClick={() => onInspectDomain(d)}
                          className="rounded border border-line bg-surface-alt px-2 py-0.5 font-mono text-[11px] text-sky-600 hover:border-sky-500/50 dark:text-sky-400"
                        >
                          {d}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={isRunning}
                      onClick={() => void handleAuditPortfolio(pf)}
                      className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-60"
                    >
                      {isRunning ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Play className="h-3.5 w-3.5" />
                      )}
                      Audit Fleet
                    </button>
                    {results && results.length > 0 && (
                      <button
                        type="button"
                        onClick={() => void handleExportRollup(pf)}
                        className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Export Rollup (.html)
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        persist(portfolios.filter((x) => x.id !== pf.id))
                      }
                      className="rounded-lg border border-line bg-surface-alt p-1.5 text-ink-muted hover:text-rose-500"
                      title="Delete portfolio"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {results && results.length > 0 && (
                  <div className="overflow-x-auto rounded-lg border border-line">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-line bg-surface-alt text-[11px] text-ink-muted">
                        <tr>
                          <th className="px-3 py-2">Domain</th>
                          <th className="px-3 py-2">Status</th>
                          <th className="px-3 py-2">SSL</th>
                          <th className="px-3 py-2">SPF / DMARC / DNSSEC</th>
                          <th className="px-3 py-2">HTTP</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-line">
                        {results.map((r) => (
                          <tr key={r.domain}>
                            <td className="px-3 py-1.5 font-mono font-semibold text-ink">
                              {r.domain}
                            </td>
                            <td className="px-3 py-1.5 uppercase">{r.status}</td>
                            <td className="px-3 py-1.5">
                              {r.ssl_days_remaining != null
                                ? `${r.ssl_days_remaining}d`
                                : "—"}
                            </td>
                            <td className="px-3 py-1.5 font-mono text-[11px]">
                              {r.spf_status} / {r.dmarc_status} / {r.dnssec_status}
                            </td>
                            <td className="px-3 py-1.5 font-mono">
                              {r.http_status ?? "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
