import L from "leaflet";
import "leaflet/dist/leaflet.css";
import {
  Crosshair,
  Globe2,
  Layers,
  MapPin,
  Maximize2,
  Minimize2,
  Star,
  WifiOff,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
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

type MapStyle = "street" | "satellite" | "vector";
type MapRegion = "fit" | "us" | "world";

const MAP_STYLE_STORAGE_KEY = "domain_tools_map_style_v1";

function loadMapStyle(): MapStyle {
  try {
    const raw = localStorage.getItem(MAP_STYLE_STORAGE_KEY);
    if (raw === "street" || raw === "satellite" || raw === "vector") {
      return raw;
    }
  } catch {
    // ignore storage errors
  }
  return "street";
}

function saveMapStyle(style: MapStyle): void {
  try {
    localStorage.setItem(MAP_STYLE_STORAGE_KEY, style);
  } catch {
    // ignore storage errors
  }
}

function isValidLatLon(lat: number, lon: number): boolean {
  return (
    Number.isFinite(lat) &&
    Number.isFinite(lon) &&
    lat >= -90 &&
    lat <= 90 &&
    lon >= -180 &&
    lon <= 180
  );
}

interface MappedPin {
  idx: number;
  loc: AnalyticsUserLocation;
  x: number;
  y: number;
  validCoords: boolean;
  flagged: boolean;
  tone: "new" | "returning" | "mixed";
  isRecent: boolean;
  color: string;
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

function buildMarkerIcon(pin: MappedPin, isHighlighted: boolean): L.DivIcon {
  const dotSize = Math.round(
    22 + Math.min(10, Math.sqrt(Math.max(1, pin.loc.active_users)) * 2.2),
  );
  const wrapSize = pin.isRecent ? dotSize + 18 : dotSize + 6;
  const fontSize = dotSize >= 28 ? 12 : 11;
  const dotClasses = [
    "dt-map-pin-dot",
    pin.flagged ? "is-flagged" : "",
    isHighlighted ? "is-highlighted" : "",
  ]
    .filter(Boolean)
    .join(" ");

  const pulseHtml = pin.isRecent ? '<span class="dt-map-pin-pulse"></span>' : "";
  const html = `<div class="dt-map-pin-wrap" style="--dt-pin-color:${pin.color}">${pulseHtml}<span class="${dotClasses}" style="width:${dotSize}px;height:${dotSize}px;font-size:${fontSize}px">${pin.idx + 1}</span></div>`;

  return L.divIcon({
    className: "dt-map-marker-root",
    html,
    iconSize: [wrapSize, wrapSize],
    iconAnchor: [wrapSize / 2, wrapSize / 2],
  });
}

function useIsDarkTheme(): boolean {
  const [isDark, setIsDark] = useState<boolean>(() =>
    typeof document !== "undefined"
      ? document.documentElement.classList.contains("dark")
      : true,
  );

  useEffect(() => {
    if (typeof document === "undefined") return;
    const root = document.documentElement;
    const sync = () => setIsDark(root.classList.contains("dark"));
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(root, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, []);

  return isDark;
}

export function AnalyticsGeoMap({
  locations,
  flaggedPages,
  onToggleFlagPage,
}: AnalyticsGeoMapProps) {
  const [region, setRegion] = useState<MapRegion>("fit");
  const [mapStyle, setMapStyle] = useState<MapStyle>(loadMapStyle);
  const [expanded, setExpanded] = useState(false);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);
  const [tilesOffline, setTilesOffline] = useState(false);
  const [fitNonce, setFitNonce] = useState(0);

  const isDark = useIsDarkTheme();

  const leafletContainerRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<L.Map | null>(null);
  const tileLayersRef = useRef<L.TileLayer[]>([]);
  const markersRef = useRef<Map<number, L.Marker>>(new Map());
  const tileStatsRef = useRef<{ loaded: number; errors: number }>({
    loaded: 0,
    errors: 0,
  });
  const lastFitSigRef = useRef<string | null>(null);

  const updateMapStyle = useCallback((next: MapStyle) => {
    setMapStyle(next);
    saveMapStyle(next);
    if (next !== "vector") {
      setTilesOffline(false);
    }
  }, []);

  const flaggedLower = useMemo(
    () =>
      new Set(
        flaggedPages.map((p) => p.trim().toLowerCase()).filter(Boolean),
      ),
    [flaggedPages],
  );

  const pins = useMemo<MappedPin[]>(() => {
    return locations.map((loc, idx) => {
      const validCoords = isValidLatLon(loc.lat, loc.lon);
      const pt = projectGeo(validCoords ? loc.lat : 0, validCoords ? loc.lon : 0);
      const short = (loc.short_page || "").trim().toLowerCase();
      const raw = (loc.current_page || "").trim().toLowerCase();
      const flagged =
        (Boolean(short) && flaggedLower.has(short)) ||
        (Boolean(raw) && flaggedLower.has(raw));
      const onlyNew = loc.new_users > 0 && loc.returning_users === 0;
      const onlyReturning = loc.returning_users > 0 && loc.new_users === 0;
      const tone: MappedPin["tone"] = onlyNew
        ? "new"
        : onlyReturning
          ? "returning"
          : "mixed";
      const color =
        tone === "new"
          ? "#059669"
          : tone === "returning"
            ? "#ea580c"
            : "#0284c7";
      const isRecent =
        loc.last_active_minutes_ago !== null &&
        loc.last_active_minutes_ago <= 5;
      return {
        idx,
        loc,
        x: pt.x,
        y: pt.y,
        validCoords,
        flagged,
        tone,
        isRecent,
        color,
      };
    });
  }, [locations, flaggedLower]);

  const validPins = useMemo(
    () => pins.filter((p) => p.validCoords),
    [pins],
  );

  const coordSignature = useMemo(
    () =>
      validPins
        .map((p) => `${p.loc.lat.toFixed(2)},${p.loc.lon.toFixed(2)}`)
        .join("|"),
    [validPins],
  );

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
    return computeAutoFitViewport(validPins);
  }, [region, validPins]);

  const pinScale = Math.max(0.22, Math.min(1, Math.pow(viewWidth / 1000, 0.62)));

  // Reset hover/selection if locations shrink
  useEffect(() => {
    if (hoveredIdx !== null && hoveredIdx >= pins.length) {
      setHoveredIdx(null);
    }
    if (selectedIdx !== null && selectedIdx >= pins.length) {
      setSelectedIdx(null);
    }
  }, [pins.length, hoveredIdx, selectedIdx]);

  // Helper to apply the selected region viewport on Leaflet
  const applyLeafletRegion = useCallback(
    (map: L.Map, targetRegion: MapRegion, animate: boolean) => {
      if (targetRegion === "world") {
        map.setView([22, 0], 2, { animate });
        return;
      }
      if (targetRegion === "us") {
        map.fitBounds(
          [
            [24.5, -125.0],
            [49.5, -66.5],
          ],
          { padding: [16, 16], animate },
        );
        return;
      }
      if (validPins.length === 0) {
        map.setView([22, 0], 2, { animate });
        return;
      }
      if (validPins.length === 1) {
        map.setView([validPins[0].loc.lat, validPins[0].loc.lon], 7, {
          animate,
        });
        return;
      }
      const bounds = L.latLngBounds(
        validPins.map((p) => [p.loc.lat, p.loc.lon] as [number, number]),
      );
      map.fitBounds(bounds, {
        padding: [44, 44],
        maxZoom: 10,
        animate,
      });
    },
    [validPins],
  );

  // Initialize & dispose Leaflet map instance when not in offline vector mode
  useEffect(() => {
    if (mapStyle === "vector") return;
    const container = leafletContainerRef.current;
    if (!container) return;

    const map = L.map(container, {
      center: [22, 0],
      zoom: 2,
      minZoom: 2,
      maxZoom: 18,
      zoomControl: true,
      worldCopyJump: true,
      attributionControl: true,
      maxBounds: [
        [-85, -180],
        [85, 180],
      ],
      maxBoundsViscosity: 0.7,
    });

    map.attributionControl.setPrefix(false);
    mapRef.current = map;
    lastFitSigRef.current = null;

    const resizeObserver = new ResizeObserver(() => {
      map.invalidateSize({ animate: false });
    });
    resizeObserver.observe(container);

    const onMapClick = () => setSelectedIdx(null);
    map.on("click", onMapClick);

    const markersMap = markersRef.current;

    return () => {
      map.off("click", onMapClick);
      resizeObserver.disconnect();
      markersMap.forEach((m) => m.remove());
      markersMap.clear();
      tileLayersRef.current = [];
      map.remove();
      mapRef.current = null;
    };
  }, [mapStyle === "vector"]);

  // Ensure Leaflet recalculates size when height toggle changes
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    const t = window.setTimeout(() => map.invalidateSize({ animate: false }), 120);
    return () => window.clearTimeout(t);
  }, [expanded]);

  // Swap Leaflet tile layers when style or theme changes
  useEffect(() => {
    const map = mapRef.current;
    if (!map || mapStyle === "vector") return;

    for (const old of tileLayersRef.current) {
      old.remove();
    }
    tileLayersRef.current = [];
    tileStatsRef.current = { loaded: 0, errors: 0 };
    setTilesOffline(false);

    const trackLayer = (layer: L.TileLayer) => {
      layer.on("tileload", () => {
        tileStatsRef.current.loaded += 1;
        setTilesOffline(false);
      });
      layer.on("tileerror", () => {
        tileStatsRef.current.errors += 1;
        if (
          tileStatsRef.current.errors >= 4 &&
          tileStatsRef.current.loaded === 0
        ) {
          setTilesOffline(true);
        }
      });
    };

    if (mapStyle === "satellite") {
      const imagery = L.tileLayer(
        "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}",
        {
          maxZoom: 18,
          attribution: "&copy; Esri, Maxar, Earthstar Geographics",
        },
      );
      const labels = L.tileLayer(
        "https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}",
        {
          maxZoom: 18,
          opacity: 0.92,
          pane: "overlayPane",
          attribution: "&copy; Esri",
        },
      );
      trackLayer(imagery);
      imagery.addTo(map);
      labels.addTo(map);
      tileLayersRef.current = [imagery, labels];
    } else if (isDark) {
      const base = L.tileLayer(
        "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}",
        {
          maxZoom: 16,
          attribution: "&copy; Esri, HERE, Garmin, OpenStreetMap",
        },
      );
      const refLabels = L.tileLayer(
        "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}",
        {
          maxZoom: 16,
          pane: "overlayPane",
        },
      );
      trackLayer(base);
      base.addTo(map);
      refLabels.addTo(map);
      tileLayersRef.current = [base, refLabels];
    } else {
      const base = L.tileLayer(
        "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base/MapServer/tile/{z}/{y}/{x}",
        {
          maxZoom: 16,
          attribution: "&copy; Esri, HERE, Garmin, OpenStreetMap",
        },
      );
      const refLabels = L.tileLayer(
        "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Reference/MapServer/tile/{z}/{y}/{x}",
        {
          maxZoom: 16,
          pane: "overlayPane",
        },
      );
      trackLayer(base);
      base.addTo(map);
      refLabels.addTo(map);
      tileLayersRef.current = [base, refLabels];
    }
  }, [mapStyle, isDark]);

  // Sync Leaflet markers with active pins and hover/selection highlight
  useEffect(() => {
    const map = mapRef.current;
    if (!map || mapStyle === "vector") return;

    const markers = markersRef.current;
    const seen = new Set<number>();

    for (const pin of validPins) {
      seen.add(pin.idx);
      const isHighlighted = activePinIdx === pin.idx;
      const icon = buildMarkerIcon(pin, isHighlighted);
      const zOffset = isHighlighted ? 1200 : pin.flagged ? 600 : pin.isRecent ? 300 : 0;

      const existing = markers.get(pin.idx);
      if (existing) {
        existing.setLatLng([pin.loc.lat, pin.loc.lon]);
        existing.setIcon(icon);
        existing.setZIndexOffset(zOffset);
      } else {
        const marker = L.marker([pin.loc.lat, pin.loc.lon], {
          icon,
          zIndexOffset: zOffset,
          keyboard: false,
        });
        marker.on("mouseover", () => setHoveredIdx(pin.idx));
        marker.on("mouseout", () =>
          setHoveredIdx((cur) => (cur === pin.idx ? null : cur)),
        );
        marker.on("click", (ev) => {
          L.DomEvent.stopPropagation(ev);
          setSelectedIdx((cur) => (cur === pin.idx ? null : pin.idx));
        });
        marker.addTo(map);
        markers.set(pin.idx, marker);
      }
    }

    for (const [idx, marker] of Array.from(markers.entries())) {
      if (!seen.has(idx)) {
        marker.remove();
        markers.delete(idx);
      }
    }
  }, [validPins, activePinIdx, mapStyle]);

  // Apply Auto-Fit / US Zoom / World transitions without interrupting manual panning
  useEffect(() => {
    const map = mapRef.current;
    if (!map || mapStyle === "vector") return;

    const sig = `${region}|${fitNonce}|${region === "fit" ? coordSignature : "static"}`;
    if (lastFitSigRef.current === sig) return;
    const animate = lastFitSigRef.current !== null;
    lastFitSigRef.current = sig;
    applyLeafletRegion(map, region, animate);
  }, [region, coordSignature, fitNonce, mapStyle, applyLeafletRegion]);

  const handleRegionClick = (next: MapRegion) => {
    setRegion(next);
    if (next === region) {
      setFitNonce((n) => n + 1);
    }
  };

  const handleLegendSelect = (pin: MappedPin) => {
    const nextIdx = selectedIdx === pin.idx ? null : pin.idx;
    setSelectedIdx(nextIdx);
    if (
      nextIdx !== null &&
      pin.validCoords &&
      mapRef.current &&
      mapStyle !== "vector"
    ) {
      mapRef.current.flyTo(
        [pin.loc.lat, pin.loc.lon],
        Math.max(mapRef.current.getZoom(), 7),
        { duration: 0.65 },
      );
    }
  };

  const handleZoomToActivePin = () => {
    if (!activePin || !activePin.validCoords || !mapRef.current) return;
    mapRef.current.flyTo(
      [activePin.loc.lat, activePin.loc.lon],
      Math.max(mapRef.current.getZoom(), 10),
      { duration: 0.6 },
    );
  };

  const mapHeightClass = expanded
    ? "h-[520px] sm:h-[580px]"
    : "h-[340px] sm:h-[420px]";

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

          <div className="flex flex-wrap items-center gap-2">
            <div className="hidden items-center gap-2.5 text-[11px] text-ink-muted xl:flex">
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

            {/* Basemap Style Switcher */}
            <div
              className="inline-flex items-center rounded-lg border border-line bg-surface p-0.5 text-[11px] font-medium"
              role="group"
              aria-label="Map style"
            >
              <span className="px-1.5 text-ink-muted">
                <Layers className="h-3 w-3" />
              </span>
              {(
                [
                  ["street", "Detailed", "Theme-aware Esri Dark/Light Canvas map with labels"],
                  ["satellite", "Satellite", "Esri World Imagery with place labels"],
                  ["vector", "Offline", "Bundled offline SVG map"],
                ] as const
              ).map(([id, label, title]) => (
                <button
                  key={id}
                  type="button"
                  title={title}
                  onClick={() => updateMapStyle(id)}
                  className={`rounded-md px-2 py-0.5 transition ${
                    mapStyle === id
                      ? "bg-sky-500/15 font-semibold text-sky-700 dark:text-sky-300"
                      : "text-ink-muted hover:text-ink"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* Region Viewport Switcher */}
            <div
              className="inline-flex rounded-lg border border-line bg-surface p-0.5 text-[11px] font-medium"
              role="group"
              aria-label="Map region"
            >
              <button
                type="button"
                onClick={() => handleRegionClick("fit")}
                title="Zoom to fit all active pins (click again to re-center)"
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
                onClick={() => handleRegionClick("us")}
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
                onClick={() => handleRegionClick("world")}
                className={`rounded-md px-2.5 py-0.5 transition ${
                  region === "world"
                    ? "bg-sky-500/15 font-semibold text-sky-700 dark:text-sky-300"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                World
              </button>
            </div>

            <button
              type="button"
              onClick={() => setExpanded((v) => !v)}
              title={expanded ? "Compact map height" : "Expand map height"}
              aria-label={expanded ? "Compact map height" : "Expand map height"}
              className="inline-flex items-center justify-center rounded-lg border border-line bg-surface p-1.5 text-ink-muted transition hover:border-line-strong hover:text-ink"
            >
              {expanded ? (
                <Minimize2 className="h-3.5 w-3.5" />
              ) : (
                <Maximize2 className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </div>

        <div className="relative bg-[var(--dt-map-ocean)]">
          {mapStyle !== "vector" ? (
            <div className="dt-leaflet-wrap relative z-0">
              <div
                ref={leafletContainerRef}
                className={`w-full transition-[height] duration-150 ${mapHeightClass}`}
                role="img"
                aria-label="Interactive high-fidelity live GA4 visitor map"
              />
            </div>
          ) : (
            <svg
              viewBox={viewBox}
              className={`block w-full select-none ${mapHeightClass}`}
              role="img"
              aria-label="Offline vector live GA4 visitor geography map"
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
              {validPins.map((pin) => {
                const baseR =
                  (7.5 +
                    Math.min(4.5, Math.sqrt(Math.max(1, pin.loc.active_users)))) *
                  pinScale;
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
                        fill={pin.color}
                        fillOpacity={0.22}
                        stroke={pin.color}
                        strokeOpacity={0.6}
                        strokeWidth={0.9 * pinScale}
                      />
                    )}
                    <circle
                      r={isHighlighted ? baseR * 1.2 : baseR}
                      fill={pin.color}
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
          )}

          {mapStyle !== "vector" && tilesOffline && (
            <div className="absolute right-3 top-3 z-[5] flex items-center gap-2 rounded-lg border border-amber-500/40 bg-surface/95 px-2.5 py-1.5 text-[11px] text-amber-800 shadow-lg backdrop-blur dark:text-amber-200">
              <WifiOff className="h-3.5 w-3.5 shrink-0" />
              <span>Map tiles unreachable</span>
              <button
                type="button"
                onClick={() => updateMapStyle("vector")}
                className="rounded bg-amber-500/20 px-1.5 py-0.5 font-semibold text-amber-900 hover:bg-amber-500/30 dark:text-amber-100"
              >
                Use Offline SVG
              </button>
            </div>
          )}

          {activePin && (
            <div
              className={`absolute bottom-3 left-3 z-[5] max-w-xs rounded-lg border border-line-strong bg-surface/95 px-3 py-2 text-xs text-ink shadow-xl shadow-slate-900/15 backdrop-blur dark:shadow-black/60 ${
                selectedIdx !== null && hoveredIdx === null
                  ? "pointer-events-auto"
                  : "pointer-events-none"
              }`}
            >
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
              {selectedIdx !== null &&
                hoveredIdx === null &&
                mapStyle !== "vector" &&
                activePin.validCoords && (
                  <button
                    type="button"
                    onClick={handleZoomToActivePin}
                    className="mt-2 inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 text-[10.5px] font-medium text-sky-700 hover:bg-sky-500/20 dark:text-sky-300"
                  >
                    <Crosshair className="h-3 w-3" />
                    Zoom in
                  </button>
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
            Hover to preview · click to fly to pin &amp; flag pages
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
                  onClick={() => handleLegendSelect(pin)}
                  className={`flex cursor-pointer flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs transition ${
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
