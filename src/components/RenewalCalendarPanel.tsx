import {
  ArrowUpRight,
  Calendar,
  CalendarPlus,
  ChevronLeft,
  ChevronRight,
  Globe2,
  Lock,
} from "lucide-react";
import { useMemo, useState } from "react";
import { saveExport } from "../lib/api";
import { listCachedReports } from "../lib/domainCache";
import {
  collectRenewalItems,
  generateRenewalsIcs,
  type RenewalEventItem,
} from "../lib/icsExport";
import type { WatchlistEntry } from "../lib/watchlist";

interface RenewalCalendarPanelProps {
  watchlistEntries: WatchlistEntry[];
  onInspectDomain: (domain: string) => void;
  onNotify: (msg: string) => void;
}

type KindFilter = "all" | "domain" | "ssl" | "soon";

function urgencyClass(days: number): string {
  if (days <= 7) {
    return "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  }
  if (days <= 14) {
    return "border-orange-500/40 bg-orange-500/15 text-orange-700 dark:text-orange-300";
  }
  if (days <= 30) {
    return "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300";
  }
  return "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
}

export function RenewalCalendarPanel({
  watchlistEntries,
  onInspectDomain,
  onNotify,
}: RenewalCalendarPanelProps) {
  const [filter, setFilter] = useState<KindFilter>("all");
  const [cursorDate, setCursorDate] = useState<Date>(() => {
    const d = new Date();
    return new Date(d.getFullYear(), d.getMonth(), 1);
  });

  const cachedEntries = useMemo(() => listCachedReports(), [watchlistEntries]);
  const allItems = useMemo(
    () => collectRenewalItems(watchlistEntries, cachedEntries),
    [watchlistEntries, cachedEntries],
  );

  const counts = useMemo(() => {
    let d7 = 0;
    let d14 = 0;
    let d30 = 0;
    let d60 = 0;
    for (const item of allItems) {
      if (item.daysRemaining <= 7) d7 += 1;
      if (item.daysRemaining <= 14) d14 += 1;
      if (item.daysRemaining <= 30) d30 += 1;
      if (item.daysRemaining <= 60) d60 += 1;
    }
    return { d7, d14, d30, d60, total: allItems.length };
  }, [allItems]);

  const filteredItems = useMemo(() => {
    return allItems.filter((i) => {
      if (filter === "domain") return i.kind === "domain";
      if (filter === "ssl") return i.kind === "ssl";
      if (filter === "soon") return i.daysRemaining <= 30;
      return true;
    });
  }, [allItems, filter]);

  const itemsByDate = useMemo(() => {
    const map = new Map<string, RenewalEventItem[]>();
    for (const item of filteredItems) {
      const list = map.get(item.dateKey) ?? [];
      list.push(item);
      map.set(item.dateKey, list);
    }
    return map;
  }, [filteredItems]);

  const year = cursorDate.getFullYear();
  const month = cursorDate.getMonth();
  const firstWeekday = new Date(year, month, 1).getDay();
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const monthLabel = cursorDate.toLocaleDateString(undefined, {
    month: "long",
    year: "numeric",
  });

  const handleExportIcs = async () => {
    if (filteredItems.length === 0) {
      onNotify("No renewal dates to export");
      return;
    }
    const ics = generateRenewalsIcs(filteredItems);
    const saved = await saveExport("domain-tools-renewals.ics", "ics", ics);
    if (saved) {
      onNotify(`Exported ${filteredItems.length} renewal event(s) to .ics`);
    }
  };

  return (
    <div className="space-y-4">
      {/* Top Strip + Export */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-surface p-4">
        <div className="flex items-center gap-2.5">
          <Calendar className="h-4.5 w-4.5 text-sky-600 dark:text-sky-400" />
          <div>
            <h3 className="text-xs font-semibold text-ink">
              Domain &amp; SSL Renewal Calendar
            </h3>
            <p className="text-[11px] text-ink-muted">
              Aggregated from Watched Domains and Cached Inspections. Includes 14-day &amp; 3-day `.ics` reminders.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-line bg-surface-alt p-0.5 text-xs">
            {(
              [
                ["all", "All"],
                ["domain", "Domains"],
                ["ssl", "SSL Certs"],
                ["soon", "≤ 30 Days"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setFilter(id)}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  filter === id
                    ? "bg-surface text-ink shadow-sm ring-1 ring-line"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            disabled={filteredItems.length === 0}
            onClick={() => void handleExportIcs()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-40 dark:bg-sky-500 dark:text-slate-950"
          >
            <CalendarPlus className="h-3.5 w-3.5" />
            Export .ics
          </button>
        </div>
      </div>

      {/* Urgency Summary */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Critical (≤ 7d)</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-rose-600 dark:text-rose-400">
            {counts.d7}
          </div>
        </div>
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Urgent (≤ 14d)</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-orange-600 dark:text-orange-400">
            {counts.d14}
          </div>
        </div>
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Soon (≤ 30d)</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-amber-600 dark:text-amber-400">
            {counts.d30}
          </div>
        </div>
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Upcoming (≤ 60d)</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-sky-600 dark:text-sky-400">
            {counts.d60}
          </div>
        </div>
        <div className="rounded-xl border border-line bg-surface p-3">
          <div className="text-[11px] text-ink-muted">Total Tracked</div>
          <div className="mt-0.5 font-mono text-lg font-bold text-ink">
            {counts.total}
          </div>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        {/* Month Grid */}
        <div className="rounded-xl border border-line bg-surface p-4 lg:col-span-7">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-xs font-semibold text-ink">{monthLabel}</span>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setCursorDate(new Date(year, month - 1, 1))}
                className="rounded-md border border-line bg-surface-alt p-1 text-ink-secondary hover:text-ink"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => {
                  const d = new Date();
                  setCursorDate(new Date(d.getFullYear(), d.getMonth(), 1));
                }}
                className="rounded-md border border-line bg-surface-alt px-2 py-0.5 text-[11px] font-medium text-ink-secondary hover:text-ink"
              >
                Today
              </button>
              <button
                type="button"
                onClick={() => setCursorDate(new Date(year, month + 1, 1))}
                className="rounded-md border border-line bg-surface-alt p-1 text-ink-secondary hover:text-ink"
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-7 gap-1 text-center text-[10px] font-semibold uppercase text-ink-muted">
            {["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].map((d) => (
              <div key={d} className="py-1">
                {d}
              </div>
            ))}
          </div>

          <div className="mt-1 grid grid-cols-7 gap-1">
            {Array.from({ length: firstWeekday }).map((_, i) => (
              <div
                key={`pad-${i}`}
                className="min-h-[68px] rounded-lg border border-transparent bg-surface-alt/30"
              />
            ))}
            {Array.from({ length: daysInMonth }).map((_, idx) => {
              const dayNum = idx + 1;
              const dateKey = `${year}-${String(month + 1).padStart(2, "0")}-${String(dayNum).padStart(2, "0")}`;
              const dayItems = itemsByDate.get(dateKey) ?? [];
              const todayKey = new Date().toISOString().slice(0, 10);
              const isToday = dateKey === todayKey;

              return (
                <div
                  key={dateKey}
                  className={`min-h-[68px] rounded-lg border p-1 text-[10px] ${
                    isToday
                      ? "border-sky-500/60 bg-sky-500/10"
                      : "border-line bg-surface-alt/40"
                  }`}
                >
                  <div className="font-mono font-semibold text-ink-muted">
                    {dayNum}
                  </div>
                  <div className="mt-0.5 space-y-0.5">
                    {dayItems.slice(0, 2).map((ev) => (
                      <button
                        key={ev.id}
                        type="button"
                        onClick={() => onInspectDomain(ev.domain)}
                        title={`${ev.domain} (${ev.kind.toUpperCase()})`}
                        className={`block w-full truncate rounded px-1 py-0.5 text-left font-mono text-[9px] font-semibold ${
                          ev.kind === "domain"
                            ? "bg-violet-500/20 text-violet-700 dark:text-violet-300"
                            : urgencyClass(ev.daysRemaining)
                        }`}
                      >
                        {ev.kind === "ssl" ? "SSL " : "DOM "}
                        {ev.domain}
                      </button>
                    ))}
                    {dayItems.length > 2 && (
                      <div className="font-mono text-[9px] text-ink-muted">
                        +{dayItems.length - 2} more
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Chronological Timeline List */}
        <div className="rounded-xl border border-line bg-surface lg:col-span-5">
          <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2.5">
            <span className="text-xs font-semibold text-ink">
              Upcoming Renewals Timeline ({filteredItems.length})
            </span>
          </div>

          {filteredItems.length === 0 ? (
            <div className="px-4 py-12 text-center text-xs text-ink-muted">
              No WHOIS or SSL expiration dates tracked yet. Add domains to your
              Watchlist or inspect a domain first.
            </div>
          ) : (
            <div className="max-h-[470px] divide-y divide-line overflow-y-auto">
              {filteredItems.map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-2 px-4 py-2.5 text-xs hover:bg-surface-alt/60"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      {item.kind === "domain" ? (
                        <Globe2 className="h-3.5 w-3.5 shrink-0 text-violet-500" />
                      ) : (
                        <Lock className="h-3.5 w-3.5 shrink-0 text-sky-500" />
                      )}
                      <button
                        type="button"
                        onClick={() => onInspectDomain(item.domain)}
                        className="truncate font-mono font-semibold text-ink hover:text-sky-600 dark:hover:text-sky-300"
                      >
                        {item.domain}
                      </button>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${urgencyClass(item.daysRemaining)}`}
                      >
                        {item.daysRemaining}d
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-ink-muted">
                      {item.dateKey} • {item.detail}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => onInspectDomain(item.domain)}
                    className="shrink-0 rounded p-1 text-ink-muted hover:bg-surface-alt hover:text-ink"
                    title={`Inspect ${item.domain}`}
                  >
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
