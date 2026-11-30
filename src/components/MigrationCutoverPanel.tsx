import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  Pause,
  Play,
  Plus,
  Rocket,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { queryDnsOnly, webhooksDispatch } from "../lib/api";
import { playAlertChime } from "../lib/watchlist";
import type { DnsQueryReport, RecordTypeName } from "../types/dns";

interface MigrationCutoverPanelProps {
  report: DnsQueryReport;
  customResolver?: string;
  onNotify: (msg: string) => void;
}

interface CutoverRule {
  id: string;
  recordType: RecordTypeName;
  expectedValue: string;
}

interface ResolverCutoverStatus {
  resolverId: string;
  label: string;
  matched: number;
  total: number;
  missing: string[];
  latencyMs: number;
}

const CUTOVER_RESOLVERS = [
  { id: "cloudflare", label: "Cloudflare (1.1.1.1)" },
  { id: "google", label: "Google (8.8.8.8)" },
  { id: "quad9", label: "Quad9 (9.9.9.9)" },
  { id: "system", label: "Local System DNS" },
] as const;

const RULE_TYPES: RecordTypeName[] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS"];

export function MigrationCutoverPanel({
  report,
  customResolver,
  onNotify,
}: MigrationCutoverPanelProps) {
  const [rules, setRules] = useState<CutoverRule[]>(() => {
    const firstOk =
      report.resolvers.find((r) => r.status === "ok") ?? report.resolvers[0];
    const seed: CutoverRule[] = [];
    for (const rType of firstOk?.results ?? []) {
      if (["A", "MX", "NS"].includes(rType.record_type)) {
        for (const rec of rType.records.slice(0, 2)) {
          seed.push({
            id: `${rType.record_type}-${seed.length}-${Date.now()}`,
            recordType: rec.record_type as RecordTypeName,
            expectedValue: rec.value,
          });
        }
      }
    }
    return seed.length > 0
      ? seed
      : [{ id: "seed-1", recordType: "A", expectedValue: "" }];
  });

  const [newType, setNewType] = useState<RecordTypeName>("A");
  const [newVal, setNewVal] = useState("");
  const [polling, setPolling] = useState(false);
  const [intervalSec, setIntervalSec] = useState(15);
  const [checking, setChecking] = useState(false);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);
  const [statuses, setStatuses] = useState<ResolverCutoverStatus[]>([]);
  const [notifiedDone, setNotifiedDone] = useState(false);

  const checklist = useMemo(() => {
    const firstOk =
      report.resolvers.find((r) => r.status === "ok") ?? report.resolvers[0];
    let maxTtl = 0;
    let minTtl = Infinity;
    for (const tr of firstOk?.results ?? []) {
      for (const r of tr.records) {
        if (r.ttl > maxTtl) maxTtl = r.ttl;
        if (r.ttl < minTtl) minTtl = r.ttl;
      }
    }
    const items = [
      {
        title: "Lower DNS TTLs (Recommended <= 300s prior to cutover)",
        ok: maxTtl > 0 && maxTtl <= 300,
        detail:
          maxTtl > 300
            ? `Highest current TTL is ${maxTtl}s (~${Math.ceil(maxTtl / 60)} min). Lower to 60–300s at least ${Math.ceil(maxTtl / 3600)}h before migrating.`
            : maxTtl > 0
              ? `All sampled records already have fast TTL <= ${maxTtl}s.`
              : "No records sampled for TTL estimation.",
      },
      {
        title: "DNSSEC DS Record Check",
        ok: report.security.dnssec.ds_records.length === 0,
        detail:
          report.security.dnssec.ds_records.length > 0
            ? "Active parent DS records present! Remove DS records at registrar BEFORE moving to new nameservers, or DNSSEC validation will break."
            : "No parent DS records found — safe to change nameservers directly.",
      },
      {
        title: "Authoritative NS & Email Pre-Staging",
        ok: report.security.spf.status !== "missing" && report.security.dmarc.status !== "missing",
        detail:
          "Ensure SPF, DKIM keys, and DMARC records exist on the destination DNS zone before flipping NS/A records.",
      },
    ];
    return items;
  }, [report]);

  const activeRules = useMemo(
    () => rules.filter((r) => r.expectedValue.trim().length > 0),
    [rules],
  );

  const runCheck = useCallback(async () => {
    if (activeRules.length === 0) {
      onNotify("Add at least one expected target record value first");
      return;
    }
    setChecking(true);
    try {
      const typesNeeded = Array.from(
        new Set(activeRules.map((r) => r.recordType)),
      );
      const settled = await Promise.all(
        CUTOVER_RESOLVERS.map(async (resMeta) => {
          const started = performance.now();
          try {
            const out = await queryDnsOnly(
              report.domain,
              typesNeeded,
              resMeta.id,
              customResolver,
            );
            const flat = new Map<string, string[]>();
            for (const tr of out.resolver.results) {
              flat.set(
                tr.record_type.toUpperCase(),
                tr.records.map((r) =>
                  r.value.trim().toLowerCase().replace(/\.$/, ""),
                ),
              );
            }
            const missing: string[] = [];
            let matched = 0;
            for (const rule of activeRules) {
              const target = rule.expectedValue
                .trim()
                .toLowerCase()
                .replace(/\.$/, "");
              const observed = flat.get(rule.recordType.toUpperCase()) ?? [];
              if (observed.some((v) => v === target || v.includes(target))) {
                matched += 1;
              } else {
                missing.push(`${rule.recordType} -> ${rule.expectedValue}`);
              }
            }
            return {
              resolverId: resMeta.id,
              label: resMeta.label,
              matched,
              total: activeRules.length,
              missing,
              latencyMs: Math.round(performance.now() - started),
            } satisfies ResolverCutoverStatus;
          } catch {
            return {
              resolverId: resMeta.id,
              label: resMeta.label,
              matched: 0,
              total: activeRules.length,
              missing: ["Resolver query failed"],
              latencyMs: Math.round(performance.now() - started),
            } satisfies ResolverCutoverStatus;
          }
        }),
      );

      setStatuses(settled);
      setLastCheckedAt(new Date().toLocaleTimeString());

      const totalMatched = settled.reduce((s, r) => s + r.matched, 0);
      const totalPossible = settled.reduce((s, r) => s + r.total, 0);
      if (totalPossible > 0 && totalMatched === totalPossible && !notifiedDone) {
        setNotifiedDone(true);
        setPolling(false);
        playAlertChime();
        onNotify(`DNS Cutover 100% converged for ${report.domain}!`);
        void webhooksDispatch(
          "cutover_complete",
          `DNS Cutover Converged: ${report.domain}`,
          `All ${settled.length} resolvers now serve the ${activeRules.length} expected target record(s).`,
          "info",
        ).catch(() => {});
      }
    } finally {
      setChecking(false);
    }
  }, [activeRules, customResolver, notifiedDone, onNotify, report.domain]);

  const runCheckRef = useRef(runCheck);
  useEffect(() => {
    runCheckRef.current = runCheck;
  }, [runCheck]);

  useEffect(() => {
    if (!polling) return;
    void runCheckRef.current();
    const id = window.setInterval(() => {
      void runCheckRef.current();
    }, intervalSec * 1000);
    return () => window.clearInterval(id);
  }, [polling, intervalSec]);

  const totalMatched = statuses.reduce((s, r) => s + r.matched, 0);
  const totalPossible = statuses.reduce((s, r) => s + r.total, 0);
  const pct =
    totalPossible > 0 ? Math.round((totalMatched / totalPossible) * 100) : 0;

  return (
    <div className="space-y-4">
      {/* Pre-cutover checklist */}
      <div className="rounded-xl border border-line bg-surface p-4 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold text-ink">
          <Clock className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          Pre-Cutover Readiness Checklist ({report.domain})
        </div>
        <div className="grid gap-2 md:grid-cols-3">
          {checklist.map((item) => (
            <div
              key={item.title}
              className={`rounded-lg border p-3 text-xs ${
                item.ok
                  ? "border-emerald-500/30 bg-emerald-500/5"
                  : "border-amber-500/35 bg-amber-500/5"
              }`}
            >
              <div className="flex items-center gap-1.5 font-semibold text-ink">
                {item.ok ? (
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                )}
                <span>{item.title}</span>
              </div>
              <p className="mt-1 text-[11px] text-ink-muted">{item.detail}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Target Cutover Rules & Live Watcher */}
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Rocket className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Live Migration Cutover Watcher
            </h3>
            <p className="text-[11px] text-ink-muted">
              Specify the exact destination DNS records you expect after cutover, then poll Cloudflare, Google, Quad9, and local DNS until propagation reaches 100%.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={intervalSec}
              onChange={(e) => setIntervalSec(Number(e.target.value))}
              className="rounded-lg border border-line bg-canvas px-2 py-1 text-xs text-ink"
            >
              <option value={10}>Every 10s</option>
              <option value={15}>Every 15s</option>
              <option value={30}>Every 30s</option>
              <option value={60}>Every 60s</option>
            </select>
            <button
              type="button"
              onClick={() => {
                setNotifiedDone(false);
                void runCheck();
              }}
              disabled={checking}
              className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-50"
            >
              {checking ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              Check Once
            </button>
            <button
              type="button"
              onClick={() => {
                if (!polling) setNotifiedDone(false);
                setPolling((p) => !p);
              }}
              className={`inline-flex items-center gap-1 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                polling
                  ? "bg-amber-600 text-white hover:bg-amber-500"
                  : "bg-sky-600 text-white hover:bg-sky-500 dark:bg-sky-500 dark:text-slate-950"
              }`}
            >
              {polling ? (
                <>
                  <Pause className="h-3.5 w-3.5" />
                  Stop Watching
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5" />
                  Watch Cutover
                </>
              )}
            </button>
          </div>
        </div>

        {/* Rule list */}
        <div className="space-y-1.5">
          {rules.map((rule) => (
            <div key={rule.id} className="flex flex-wrap items-center gap-2">
              <select
                value={rule.recordType}
                onChange={(e) =>
                  setRules((prev) =>
                    prev.map((r) =>
                      r.id === rule.id
                        ? { ...r, recordType: e.target.value as RecordTypeName }
                        : r,
                    ),
                  )
                }
                className="w-24 rounded-lg border border-line bg-canvas px-2 py-1.5 font-mono text-xs text-ink"
              >
                {RULE_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={rule.expectedValue}
                onChange={(e) =>
                  setRules((prev) =>
                    prev.map((r) =>
                      r.id === rule.id
                        ? { ...r, expectedValue: e.target.value }
                        : r,
                    ),
                  )
                }
                placeholder="Expected destination value (e.g. 203.0.113.10 or ns1.newdns.com)"
                className="min-w-[240px] flex-1 rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink"
              />
              <button
                type="button"
                onClick={() =>
                  setRules((prev) => prev.filter((r) => r.id !== rule.id))
                }
                className="rounded-lg border border-line bg-surface-alt p-1.5 text-ink-muted hover:text-rose-600"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <select
              value={newType}
              onChange={(e) => setNewType(e.target.value as RecordTypeName)}
              className="w-24 rounded-lg border border-line bg-canvas px-2 py-1.5 font-mono text-xs text-ink"
            >
              {RULE_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={newVal}
              onChange={(e) => setNewVal(e.target.value)}
              placeholder="Add another target record..."
              className="min-w-[220px] flex-1 rounded-lg border border-line bg-canvas px-3 py-1.5 font-mono text-xs text-ink"
            />
            <button
              type="button"
              onClick={() => {
                if (!newVal.trim()) return;
                setRules((prev) => [
                  ...prev,
                  {
                    id: `r-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
                    recordType: newType,
                    expectedValue: newVal.trim(),
                  },
                ]);
                setNewVal("");
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Expectation
            </button>
          </div>
        </div>

        {/* Convergence Progress */}
        {statuses.length > 0 && (
          <div className="space-y-3 border-t border-line pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-ink">
                Convergence Progress: {pct}% ({totalMatched}/{totalPossible} checks matched)
              </span>
              {lastCheckedAt && (
                <span className="font-mono text-[11px] text-ink-muted">
                  Last polled: {lastCheckedAt}
                </span>
              )}
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-surface-alt">
              <div
                className={`h-full transition-all ${
                  pct === 100
                    ? "bg-emerald-500"
                    : pct >= 50
                      ? "bg-sky-500"
                      : "bg-amber-500"
                }`}
                style={{ width: `${pct}%` }}
              />
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2">
              {statuses.map((st) => (
                <div
                  key={st.resolverId}
                  className="rounded-lg border border-line bg-canvas p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink">{st.label}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        st.matched === st.total
                          ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                          : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                      }`}
                    >
                      {st.matched}/{st.total} ({st.latencyMs}ms)
                    </span>
                  </div>
                  {st.missing.length > 0 && (
                    <ul className="mt-1.5 space-y-0.5 font-mono text-[10px] text-rose-700 dark:text-rose-300">
                      {st.missing.map((m, idx) => (
                        <li key={idx}>Pending: {m}</li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
