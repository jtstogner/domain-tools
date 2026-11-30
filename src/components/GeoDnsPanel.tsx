import { Globe, Loader2, Play, Sparkles } from "lucide-react";
import { useEffect, useState } from "react";
import { runGeoDnsQuery } from "../lib/api";
import type { GeoDnsReport } from "../types/dns";

interface GeoDnsPanelProps {
  domain: string;
  initialReport?: GeoDnsReport | null;
  onResult?: (report: GeoDnsReport) => void;
  onNotify: (msg: string) => void;
}

const RECORD_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "NS"] as const;

export function GeoDnsPanel({
  domain,
  initialReport,
  onResult,
  onNotify,
}: GeoDnsPanelProps) {
  const [recordType, setRecordType] = useState<string>(
    initialReport?.record_type ?? "A",
  );
  const [customSubnet, setCustomSubnet] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<GeoDnsReport | null>(
    () => initialReport ?? null,
  );
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setReport(initialReport ?? null);
    if (initialReport?.record_type) {
      setRecordType(initialReport.record_type);
    }
    setError(null);
  }, [domain, initialReport]);

  const handleRun = async () => {
    if (!domain.trim() || loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await runGeoDnsQuery(
        domain,
        recordType,
        customSubnet.trim() || null,
      );
      setReport(res);
      onResult?.(res);
      onNotify(`Checked Geo-DNS (${recordType}) across ${res.regions.length} regions`);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Globe className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Global Geo-DNS via EDNS Client Subnet (ECS)
            </h3>
            <p className="mt-0.5 text-[11px] text-ink-muted">
              Queries Google Public DoH with regional ECS client prefixes (US-East, US-West, EU, UK, APAC, LATAM) to detect geo-routed CDN or GeoDNS differences.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={recordType}
            onChange={(e) => setRecordType(e.target.value)}
            aria-label="Geo-DNS Record Type"
            className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
          >
            {RECORD_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <input
            type="text"
            value={customSubnet}
            onChange={(e) => setCustomSubnet(e.target.value)}
            placeholder="Optional custom ECS subnet (e.g. 203.0.113.0/24)"
            className="min-w-[240px] flex-1 rounded-lg border border-line-strong bg-canvas px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
          />

          <button
            type="button"
            disabled={loading}
            onClick={() => void handleRun()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            {loading ? "Querying Regions..." : "Query Global ECS Regions"}
          </button>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-800 dark:text-rose-200">
            {error}
          </div>
        )}
      </div>

      {report && (
        <div className="space-y-3">
          <div
            className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-3 text-xs ${
              report.divergent
                ? "border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200"
                : "border-emerald-500/40 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200"
            }`}
          >
            <div className="flex items-center gap-2 font-medium">
              <Sparkles className="h-4 w-4 shrink-0" />
              <span>{report.summary}</span>
            </div>
            <span className="font-mono text-[11px] opacity-80">
              {report.record_type} · {report.unique_answer_sets} answer set(s)
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {report.regions.map((reg) => (
              <div
                key={reg.region_id}
                className="rounded-xl border border-line bg-surface p-3.5 space-y-2"
              >
                <div className="flex items-start justify-between gap-2 border-b border-line pb-2">
                  <div>
                    <div className="text-xs font-semibold text-ink">
                      {reg.region_label}
                    </div>
                    <div className="font-mono text-[10px] text-ink-muted">
                      ECS {reg.ecs_subnet}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-[10px] text-ink-muted">
                      {reg.latency_ms}ms
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        reg.status === "ok"
                          ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                          : reg.status === "error"
                            ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                            : "bg-surface-alt text-ink-muted"
                      }`}
                    >
                      {reg.status}
                    </span>
                  </div>
                </div>

                {reg.error && (
                  <p className="text-[11px] text-rose-700 dark:text-rose-300">
                    {reg.error}
                  </p>
                )}

                {reg.answers.length === 0 && !reg.error ? (
                  <p className="text-[11px] italic text-ink-muted">
                    No {report.record_type} records returned for this region.
                  </p>
                ) : (
                  <div className="space-y-1">
                    {reg.answers.map((ans, idx) => (
                      <div
                        key={`${ans}-${idx}`}
                        className="flex items-center justify-between gap-2 rounded border border-line bg-canvas px-2 py-1 font-mono text-[11px] text-ink"
                      >
                        <span className="truncate">{ans}</span>
                        <span className="shrink-0 text-[10px] text-ink-muted">
                          TTL {reg.ttls[idx] ?? 0}s
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
