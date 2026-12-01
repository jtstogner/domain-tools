import { Globe2, MapPin, Star } from "lucide-react";
import { useMemo, useState } from "react";
import { formatLocationDisplay } from "../lib/analyticsApi";
import {
  projectGeo,
  US_STATES_PATH,
  US_VIEWBOX,
  WORLD_BORDERS_PATH,
  WORLD_LAND_PATH,
  WORLD_VIEWBOX,
} from "../lib/worldMapPaths";
import type { AnalyticsUserLocation } from "../types/analytics";

interface AnalyticsGeoMapProps {
  locations: AnalyticsUserLocation[];
  flaggedPages: string[];
  onToggleFlagPage: (pageTitle: string) => void;
}

function computeAutoFitViewport(
  points: { x: number; y: number }[],
): { viewBox: string; width: number } {
  if (points.length === 0) {
    return { viewBox: WORLD_VIEWBOX, width: 1000 };
  }

  let minX = points[0].x;
  let maxX = points[0].x;
  let minY = points[0].y;
  let maxY = points[0].y;
  for (const pt of points) {
    if (pt.x < minX) minX = pt.x;
    if (pt.x > maxX) maxX = pt.x;
    if (pt.y < minY) minY = pt.y;
    if (pt.y > maxY) maxY = pt.y;
  }

  const spanX = maxX - minX;
  const spanY = maxY - minY;
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;

  const MIN_W = 140;
  const MIN_H = 70;
  let w = Math.max(spanX * 1.45, spanX + 36, MIN_W);
  let h = Math.max(spanY * 1.55, spanY + 22, MIN_H);

  if (w / h < 2) {
    w = h * 2;
  } else {
    h = w / 2;
  }

  w = Math.min(1000, w);
  h = Math.min(500, h);
  const x = Math.max(0, Math.min(1000 - w, cx - w / 2));
  const y = Math.max(0, Math.min(500 - h, cy - h / 2));

  return {
    viewBox: `${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}`,
    width: w,
  };
}

export function AnalyticsGeoMap({
  locations,
  flaggedPages,
  onToggleFlagPage,
}: AnalyticsGeoMapProps) {
  const [region, setRegion] = useState<"fit" | "us" | "world">("fit");
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);

  const flaggedLower = useMemo(
    () =>
      new Set(
        flaggedPages.map((p) => p.trim().toLowerCase()).filter(Boolean),
      ),
    [flaggedPages],
  );

  const isLocFlagged = (loc: AnalyticsUserLocation): boolean => {
    const short = (loc.short_page || "").trim().toLowerCase();
    const raw = (loc.current_page || "").trim().toLowerCase();
    return (
      (Boolean(short) && flaggedLower.has(short)) ||
      (Boolean(raw) && flaggedLower.has(raw))
    );
  };

  const pins = useMemo(() => {
    return locations.map((loc, idx) => {
      const pt = projectGeo(loc.lat, loc.lon);
      const flagged = isLocFlagged(loc);
      const onlyNew = loc.new_users > 0 && loc.returning_users === 0;
      const onlyReturning = loc.returning_users > 0 && loc.new_users === 0;
      const tone: "new" | "returning" | "mixed" = onlyNew
        ? "new"
        : onlyReturning
          ? "returning"
          : "mixed";
      const isRecent =
        loc.last_active_minutes_ago !== null &&
        loc.last_active_minutes_ago <= 5;
      return {
        idx,
        loc,
        x: pt.x,
        y: pt.y,
        flagged,
        tone,
        isRecent,
      };
    });
  }, [locations, flaggedLower]);

  const activePinIdx = hoveredIdx ?? selectedIdx;
  const activePin =
    activePinIdx !== null ? pins[activePinIdx] ?? null : null;

  const { viewBox, width: viewWidth } = useMemo(() => {
    if (region === "world") {
      return { viewBox: WORLD_VIEWBOX, width: 1000 };
    }
    if (region === "us") {
      return { viewBox: US_VIEWBOX, width: 172.2 };
    }
    return computeAutoFitViewport(pins);
  }, [region, pins]);

  const pinScale = Math.max(0.22, Math.min(1, Math.pow(viewWidth / 1000, 0.62)));

  return (
    <div className="space-y-3">
      <div className="overflow-hidden rounded-xl border border-line bg-surface">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-alt px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Globe2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <span className="text-xs font-semibold text-ink">
              Live Visitor Map
            </span>
            <span className="rounded-full bg-surface px-2 py-0.5 font-mono text-[11px] text-ink-muted ring-1 ring-line">
              {locations.length} location{locations.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="flex items-center gap-3">
            <div className="hidden items-center gap-2.5 text-[11px] text-ink-muted sm:flex">
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-emerald-500" />
                New
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-orange-500" />
                Returning
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-sky-500" />
                Mixed
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2 w-2 rounded-full bg-amber-400 ring-1 ring-amber-600" />
                Flagged
              </span>
            </div>

            <div className="inline-flex rounded-lg border border-line bg-surface p-0.5 text-[11px] font-medium">
              <button
                type="button"
                onClick={() => setRegion("fit")}
                title="Zoom to fit all active pins"
                className={`rounded-md px-2.5 py-0.5 transition ${
                  region === "fit"
                    ? "bg-sky-500/15 font-semibold text-sky-700 dark:text-sky-300"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                Auto-Fit
              </button>
              <button
                type="button"
                onClick={() => setRegion("us")}
                className={`rounded-md px-2.5 py-0.5 transition ${
                  region === "us"
                    ? "bg-sky-500/15 font-semibold text-sky-700 dark:text-sky-300"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                US Zoom
              </button>
              <button
                type="button"
                onClick={() => setRegion("world")}
                className={`rounded-md px-2.5 py-0.5 transition ${
                  region === "world"
                    ? "bg-sky-500/15 font-semibold text-sky-700 dark:text-sky-300"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                World
              </button>
            </div>
          </div>
        </div>

        <div className="relative bg-[var(--dt-map-ocean)]">
          <svg
            viewBox={viewBox}
            className="block h-[260px] w-full select-none sm:h-[320px]"
            role="img"
            aria-label="Live GA4 visitor geography map"
          >
            {/* Ocean / grid background */}
            <rect
              x="0"
              y="0"
              width="1000"
              height="500"
              fill="var(--dt-map-ocean)"
            />
            {[100, 200, 300, 400].map((y) => (
              <line
                key={`lat-${y}`}
                x1="0"
                y1={y}
                x2="1000"
                y2={y}
                stroke="var(--dt-map-grid)"
                strokeWidth={0.6 * pinScale}
                strokeDasharray={`${3 * pinScale} ${3 * pinScale}`}
              />
            ))}
            {[200, 400, 600, 800].map((x) => (
              <line
                key={`lon-${x}`}
                x1={x}
                y1="0"
                x2={x}
                y2="500"
                stroke="var(--dt-map-grid)"
                strokeWidth={0.6 * pinScale}
                strokeDasharray={`${3 * pinScale} ${3 * pinScale}`}
              />
            ))}

            {/* Landmasses */}
            <path
              d={WORLD_LAND_PATH}
              fill="var(--dt-map-land)"
              stroke="var(--dt-map-coast)"
              strokeWidth={0.8 * pinScale}
              strokeLinejoin="round"
            />

            {/* Country borders */}
            <path
              d={WORLD_BORDERS_PATH}
              fill="none"
              stroke="var(--dt-map-border)"
              strokeWidth={0.55 * pinScale}
            />

            {/* US state lines */}
            <path
              d={US_STATES_PATH}
              fill="none"
              stroke="var(--dt-map-us-border)"
              strokeWidth={0.45 * pinScale}
            />

            {/* Numbered visitor pins */}
            {pins.map((pin) => {
              const baseR =
                (7.5 + Math.min(4.5, Math.sqrt(Math.max(1, pin.loc.active_users)))) *
                pinScale;
              const fill =
                pin.tone === "new"
                  ? "#059669"
                  : pin.tone === "returning"
                    ? "#ea580c"
                    : "#0284c7";
              const stroke = pin.flagged
                ? "#f59e0b"
                : "var(--dt-map-pin-stroke)";
              const isHighlighted = activePinIdx === pin.idx;

              return (
                <g
                  key={`${pin.loc.country_id}-${pin.loc.city}-${pin.idx}`}
                  transform={`translate(${pin.x}, ${pin.y})`}
                  className="cursor-pointer"
                  onMouseEnter={() => setHoveredIdx(pin.idx)}
                  onMouseLeave={() =>
                    setHoveredIdx((cur) => (cur === pin.idx ? null : cur))
                  }
                  onClick={() =>
                    setSelectedIdx((cur) => (cur === pin.idx ? null : pin.idx))
                  }
                >
                  {pin.isRecent && (
                    <circle
                      r={baseR * 1.7}
                      fill={fill}
                      fillOpacity={0.22}
                      stroke={fill}
                      strokeOpacity={0.6}
                      strokeWidth={0.9 * pinScale}
                    />
                  )}
                  <circle
                    r={isHighlighted ? baseR * 1.2 : baseR}
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={(pin.flagged ? 2.2 : 1.3) * pinScale}
                  />
                  <text
                    textAnchor="middle"
                    dominantBaseline="central"
                    fill="#ffffff"
                    fontWeight="700"
                    fontSize={baseR * 1.05}
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  >
                    {pin.idx + 1}
                  </text>
                </g>
              );
            })}
          </svg>

          {activePin && (
            <div className="pointer-events-none absolute bottom-3 left-3 max-w-xs rounded-lg border border-line-strong bg-surface/95 px-3 py-2 text-xs text-ink shadow-xl shadow-slate-900/15 backdrop-blur dark:shadow-black/60">
              <div className="flex items-center justify-between gap-3">
                <span className="font-semibold">
                  #{activePin.idx + 1}{" "}
                  {formatLocationDisplay(
                    activePin.loc.city,
                    activePin.loc.country,
                    activePin.loc.country_id,
                  )}
                </span>
                <span className="font-mono text-[11px] text-sky-600 dark:text-sky-300">
                  {activePin.loc.active_users} active
                </span>
              </div>
              <div className="mt-1 flex items-center gap-2 text-[11px] text-ink-muted">
                <span className="text-emerald-600 dark:text-emerald-400">
                  {activePin.loc.new_users} new
                </span>
                <span>•</span>
                <span className="text-orange-600 dark:text-orange-400">
                  {activePin.loc.returning_users} returning
                </span>
                {activePin.loc.last_active_label && (
                  <>
                    <span>•</span>
                    <span>{activePin.loc.last_active_label}</span>
                  </>
                )}
              </div>
              {(activePin.loc.short_page || activePin.loc.current_page) && (
                <div className="mt-1 truncate text-[11px] text-ink-secondary">
                  Page: {activePin.loc.short_page || activePin.loc.current_page}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Numbered Visitor Legend */}
      <div className="rounded-xl border border-line bg-surface">
        <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2">
          <span className="text-xs font-semibold text-ink">
            Active Locations Legend
          </span>
          <span className="text-[11px] text-ink-muted">
            Hover or click a location to highlight pin &amp; flag pages
          </span>
        </div>

        {locations.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-ink-muted">
            <MapPin className="mx-auto mb-2 h-5 w-5 opacity-50" />
            No active geographic sessions in the current 30-minute window.
          </div>
        ) : (
          <div className="divide-y divide-line">
            {pins.map((pin) => {
              const pageLabel =
                pin.loc.short_page || pin.loc.current_page || "Home";
              const isHighlighted = activePinIdx === pin.idx;
              return (
                <div
                  key={`legend-${pin.loc.country_id}-${pin.loc.city}-${pin.idx}`}
                  onMouseEnter={() => setHoveredIdx(pin.idx)}
                  onMouseLeave={() =>
                    setHoveredIdx((cur) => (cur === pin.idx ? null : cur))
                  }
                  onClick={() =>
                    setSelectedIdx((cur) => (cur === pin.idx ? null : pin.idx))
                  }
                  className={`flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs transition cursor-pointer ${
                    isHighlighted ? "bg-sky-500/10" : "hover:bg-surface-alt/70"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full font-mono text-[11px] font-bold text-white ${
                        pin.tone === "new"
                          ? "bg-emerald-600"
                          : pin.tone === "returning"
                            ? "bg-orange-600"
                            : "bg-sky-600"
                      } ${pin.flagged ? "ring-2 ring-amber-400" : ""}`}
                    >
                      {pin.idx + 1}
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-ink">
                          {formatLocationDisplay(
                            pin.loc.city,
                            pin.loc.country,
                            pin.loc.country_id,
                          )}
                        </span>
                        <span className="rounded bg-surface-alt px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary">
                          {pin.loc.active_users} user
                          {pin.loc.active_users === 1 ? "" : "s"}
                        </span>
                        {pin.loc.new_users > 0 && (
                          <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                            {pin.loc.new_users} new
                          </span>
                        )}
                        {pin.loc.returning_users > 0 && (
                          <span className="rounded bg-orange-500/15 px-1.5 py-0.5 text-[10px] font-medium text-orange-700 dark:text-orange-300">
                            {pin.loc.returning_users} returning
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
                        <span className="truncate font-medium text-ink-secondary">
                          {pageLabel}
                        </span>
                        {pin.loc.last_active_label && (
                          <>
                            <span>•</span>
                            <span>{pin.loc.last_active_label}</span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  {pageLabel && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onToggleFlagPage(pageLabel);
                      }}
                      className={`inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium transition ${
                        pin.flagged
                          ? "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                          : "border-line-strong bg-surface-alt text-ink-muted hover:border-amber-500/40 hover:text-amber-700 dark:hover:text-amber-300"
                      }`}
                    >
                      <Star
                        className={`h-3 w-3 ${
                          pin.flagged ? "fill-amber-400 text-amber-500" : ""
                        }`}
                      />
                      {pin.flagged ? "Flagged" : "Flag Page"}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
