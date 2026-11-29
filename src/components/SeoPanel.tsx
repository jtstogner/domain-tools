import {
  AlertCircle,
  CheckCircle2,
  Code2,
  ExternalLink,
  FileCode2,
  Globe,
  Heading1,
  Image as ImageIcon,
  Info,
  Languages,
  RefreshCw,
  SearchCheck,
  Share2,
  Sparkles,
} from "lucide-react";
import { useEffect, useState } from "react";
import { inspectSeo } from "../lib/api";
import type { SeoAuditReport } from "../types/dns";

interface SeoPanelProps {
  domain: string;
  initialReport?: SeoAuditReport;
  onResult?: (report: SeoAuditReport) => void;
  onNotify: (msg: string) => void;
}

type CardPlatform = "google" | "twitter" | "linkedin" | "slack";

function gradeTone(grade: string): string {
  switch (grade) {
    case "A":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    case "B":
      return "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300";
    case "C":
      return "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300";
    default:
      return "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  }
}

export function SeoPanel({
  domain,
  initialReport,
  onResult,
  onNotify,
}: SeoPanelProps) {
  const [seo, setSeo] = useState<SeoAuditReport | null>(initialReport ?? null);
  const [loading, setLoading] = useState(false);
  const [platform, setPlatform] = useState<CardPlatform>("google");
  const [customUrl, setCustomUrl] = useState("");
  const [imgError, setImgError] = useState(false);

  useEffect(() => {
    setSeo(initialReport ?? null);
    setCustomUrl("");
    setImgError(false);
  }, [domain, initialReport]);

  const runInspect = async (targetOverride?: string) => {
    const target = (targetOverride ?? customUrl.trim()) || domain;
    setLoading(true);
    setImgError(false);
    try {
      const res = await inspectSeo(target);
      setSeo(res);
      if (!targetOverride && !customUrl.trim()) {
        onResult?.(res);
      }
      if (res.error) {
        onNotify(`SEO check warning: ${res.error}`);
      }
    } catch (err) {
      onNotify(`SEO inspection failed: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!initialReport && domain) {
      void runInspect(domain);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domain]);

  const previewTitle =
    seo?.og_title || seo?.twitter_title || seo?.title || domain;
  const previewDesc =
    seo?.og_description ||
    seo?.twitter_description ||
    seo?.description ||
    "No meta description or Open Graph description detected on this page.";
  const previewImage = seo?.og_image || seo?.twitter_image || null;
  const displayUrl = seo?.final_url || `https://${domain}/`;
  const hostname = (() => {
    try {
      return new URL(displayUrl).hostname;
    } catch {
      return domain;
    }
  })();

  return (
    <div className="space-y-4">
      {/* Header + URL Bar */}
      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-violet-500/15 ring-1 ring-violet-500/30">
              <SearchCheck className="h-4.5 w-4.5 text-violet-600 dark:text-violet-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-ink">
                SEO, Social Card &amp; Sitemap Inspector
              </h3>
              <p className="text-xs text-ink-muted">
                Preview Google SERP, X/Twitter, LinkedIn, and Slack unfurls plus structured data &amp; sitemap health.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={customUrl}
              onChange={(e) => setCustomUrl(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void runInspect();
              }}
              placeholder={`https://${domain}/... (optional path)`}
              className="w-64 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={loading}
              onClick={() => void runInspect()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              />
              {loading ? "Inspecting..." : "Inspect SEO"}
            </button>
          </div>
        </div>
      </div>

      {loading && !seo && (
        <div className="rounded-xl border border-line bg-surface px-6 py-12 text-center text-xs text-ink-muted">
          Fetching HTML metadata, Open Graph tags, JSON-LD, and sitemap.xml for{" "}
          <span className="font-mono font-semibold text-ink">{domain}</span>...
        </div>
      )}

      {seo?.error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-800 dark:text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <div>
            <div className="font-semibold">Failed to fetch page for SEO audit</div>
            <div className="mt-0.5">{seo.error}</div>
          </div>
        </div>
      )}

      {seo && !seo.error && (
        <>
          {/* Score + Length Meters */}
          <div className="grid gap-3 md:grid-cols-3">
            <div className="flex items-center gap-4 rounded-xl border border-line bg-surface p-4">
              <div
                className={`flex h-14 w-14 shrink-0 flex-col items-center justify-center rounded-xl border ${gradeTone(seo.grade)}`}
              >
                <span className="text-xl font-bold leading-none">
                  {seo.grade}
                </span>
                <span className="mt-1 font-mono text-[10px]">
                  {seo.score}/100
                </span>
              </div>
              <div className="min-w-0">
                <div className="text-xs font-semibold text-ink">
                  SEO &amp; Social Score
                </div>
                <div className="mt-0.5 truncate font-mono text-[11px] text-ink-muted">
                  HTTP {seo.http_status ?? "—"} • {seo.latency_ms}ms
                </div>
                <div className="mt-1 text-[11px] text-ink-secondary">
                  Lang: {seo.html_lang || "unset"} • Canonical:{" "}
                  {seo.canonical_url ? "set" : "missing"}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-ink">Title Length</span>
                <span
                  className={`font-mono text-[11px] font-semibold ${
                    seo.title_length >= 30 && seo.title_length <= 60
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600 dark:text-amber-400"
                  }`}
                >
                  {seo.title_length} / 60 chars
                </span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-alt">
                <div
                  className={`h-full rounded-full ${
                    seo.title_length === 0
                      ? "bg-rose-500"
                      : seo.title_length <= 60
                        ? "bg-emerald-500"
                        : "bg-amber-500"
                  }`}
                  style={{
                    width: `${Math.min(100, Math.round((seo.title_length / 70) * 100))}%`,
                  }}
                />
              </div>
              <div className="mt-2 truncate text-xs text-ink-secondary">
                {seo.title || "No <title> found"}
              </div>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-ink">
                  Meta Description Length
                </span>
                <span
                  className={`font-mono text-[11px] font-semibold ${
                    seo.description_length >= 120 &&
                    seo.description_length <= 160
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-amber-600 dark:text-amber-400"
                  }`}
                >
                  {seo.description_length} / 160 chars
                </span>
              </div>
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-alt">
                <div
                  className={`h-full rounded-full ${
                    seo.description_length === 0
                      ? "bg-rose-500"
                      : seo.description_length <= 165
                        ? "bg-emerald-500"
                        : "bg-amber-500"
                  }`}
                  style={{
                    width: `${Math.min(100, Math.round((seo.description_length / 180) * 100))}%`,
                  }}
                />
              </div>
              <div className="mt-2 truncate text-xs text-ink-secondary">
                {seo.description || "No meta description found"}
              </div>
            </div>
          </div>

          {/* Interactive Social & SERP Card Previews */}
          <div className="rounded-xl border border-line bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line pb-3">
              <div className="flex items-center gap-2">
                <Share2 className="h-4 w-4 text-sky-500" />
                <span className="text-xs font-semibold text-ink">
                  Live Search &amp; Social Share Preview
                </span>
              </div>

              <div className="inline-flex rounded-lg border border-line bg-surface-alt p-0.5 text-xs">
                {(
                  [
                    ["google", "Google SERP"],
                    ["twitter", "X / Twitter"],
                    ["linkedin", "LinkedIn"],
                    ["slack", "Slack / Discord"],
                  ] as const
                ).map(([pid, label]) => (
                  <button
                    key={pid}
                    type="button"
                    onClick={() => setPlatform(pid)}
                    className={`rounded-md px-2.5 py-1 font-medium transition ${
                      platform === pid
                        ? "bg-surface text-ink shadow-sm ring-1 ring-line"
                        : "text-ink-muted hover:text-ink"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4 flex justify-center rounded-xl bg-surface-alt/60 p-4 sm:p-6">
              {platform === "google" && (
                <div className="w-full max-w-xl rounded-xl border border-line bg-surface p-5 shadow-sm">
                  <div className="flex items-center gap-2.5 text-xs">
                    <div className="flex h-6 w-6 items-center justify-center rounded-full bg-surface-alt ring-1 ring-line">
                      {seo.favicon_url ? (
                        <img
                          src={seo.favicon_url}
                          alt=""
                          className="h-4 w-4 rounded-sm"
                          onError={(e) => {
                            e.currentTarget.style.display = "none";
                          }}
                        />
                      ) : (
                        <Globe className="h-3.5 w-3.5 text-ink-muted" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="truncate font-medium text-ink">
                        {seo.og_site_name || hostname}
                      </div>
                      <div className="truncate font-mono text-[11px] text-ink-muted">
                        {displayUrl}
                      </div>
                    </div>
                  </div>
                  <div className="mt-2 text-base font-medium text-sky-600 hover:underline dark:text-sky-400">
                    {seo.title || hostname}
                  </div>
                  <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-ink-secondary">
                    {seo.description || previewDesc}
                  </p>
                </div>
              )}

              {platform === "twitter" && (
                <div className="w-full max-w-md overflow-hidden rounded-2xl border border-line-strong bg-surface shadow-sm">
                  {previewImage && !imgError ? (
                    <div className="relative aspect-[1.91/1] w-full bg-surface-alt">
                      <img
                        src={previewImage}
                        alt="og:image preview"
                        className="h-full w-full object-cover"
                        onError={() => setImgError(true)}
                      />
                    </div>
                  ) : (
                    <div className="flex aspect-[1.91/1] w-full flex-col items-center justify-center gap-1.5 bg-surface-alt text-xs text-ink-muted">
                      <ImageIcon className="h-6 w-6 opacity-50" />
                      <span>
                        {previewImage
                          ? "Preview image blocked or unreachable"
                          : "No og:image / twitter:image tag set"}
                      </span>
                    </div>
                  )}
                  <div className="space-y-1 p-3.5">
                    <div className="text-[11px] text-ink-muted">{hostname}</div>
                    <div className="line-clamp-1 text-sm font-semibold text-ink">
                      {seo.twitter_title || previewTitle}
                    </div>
                    <div className="line-clamp-2 text-xs text-ink-secondary">
                      {seo.twitter_description || previewDesc}
                    </div>
                  </div>
                </div>
              )}

              {platform === "linkedin" && (
                <div className="w-full max-w-md overflow-hidden rounded-lg border border-line-strong bg-surface shadow-sm">
                  {previewImage && !imgError ? (
                    <div className="aspect-[1.91/1] w-full bg-surface-alt">
                      <img
                        src={previewImage}
                        alt="LinkedIn card"
                        className="h-full w-full object-cover"
                        onError={() => setImgError(true)}
                      />
                    </div>
                  ) : (
                    <div className="flex aspect-[1.91/1] w-full items-center justify-center bg-surface-alt text-xs text-ink-muted">
                      No Open Graph Image (1200×630 recommended)
                    </div>
                  )}
                  <div className="border-t border-line bg-surface-alt/50 p-3">
                    <div className="line-clamp-2 text-sm font-semibold text-ink">
                      {previewTitle}
                    </div>
                    <div className="mt-1 text-[11px] text-ink-muted">
                      {hostname}
                    </div>
                  </div>
                </div>
              )}

              {platform === "slack" && (
                <div className="w-full max-w-lg rounded-lg border border-line bg-surface p-4 shadow-sm">
                  <div className="border-l-4 border-sky-500 pl-3.5">
                    <div className="flex items-center gap-2 text-xs font-semibold text-ink-secondary">
                      <Globe className="h-3.5 w-3.5 text-ink-muted" />
                      {seo.og_site_name || hostname}
                    </div>
                    <div className="mt-1 text-sm font-semibold text-sky-600 dark:text-sky-400">
                      {previewTitle}
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-ink-secondary">
                      {previewDesc}
                    </p>
                    {previewImage && !imgError && (
                      <img
                        src={previewImage}
                        alt="Slack unfurl"
                        className="mt-2.5 max-h-48 rounded-md border border-line object-cover"
                        onError={() => setImgError(true)}
                      />
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Findings + Semantics / Structured Data / Sitemap */}
          <div className="grid gap-4 lg:grid-cols-2">
            {/* Findings */}
            <div className="rounded-xl border border-line bg-surface">
              <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2.5">
                <span className="text-xs font-semibold text-ink">
                  SEO Audit Checklist ({seo.findings.length})
                </span>
              </div>
              <div className="divide-y divide-line">
                {seo.findings.map((f, idx) => (
                  <div key={idx} className="flex items-start gap-2.5 px-4 py-2.5 text-xs">
                    {f.severity === "pass" ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                    ) : f.severity === "fail" ? (
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                    ) : (
                      <Info
                        className={`mt-0.5 h-4 w-4 shrink-0 ${
                          f.severity === "warn"
                            ? "text-amber-500"
                            : "text-sky-500"
                        }`}
                      />
                    )}
                    <div className="min-w-0">
                      <div className="font-semibold text-ink">
                        <span className="mr-1.5 rounded bg-surface-alt px-1.5 py-0.5 text-[10px] font-medium text-ink-muted">
                          {f.category}
                        </span>
                        {f.title}
                      </div>
                      {f.detail && (
                        <div className="mt-0.5 break-all text-[11px] text-ink-muted">
                          {f.detail}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Headings, Images, JSON-LD, Sitemap */}
            <div className="space-y-4">
              <div className="rounded-xl border border-line bg-surface p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                  <Heading1 className="h-4 w-4 text-sky-500" />
                  Document Headings, Images &amp; Localization
                </div>
                <div className="mt-3 grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-lg border border-line bg-surface-alt p-2.5">
                    <div className="text-[11px] text-ink-muted">H1 / H2</div>
                    <div className="mt-0.5 font-mono font-semibold text-ink">
                      {seo.h1_texts.length} H1 • {seo.h2_count} H2
                    </div>
                  </div>
                  <div className="rounded-lg border border-line bg-surface-alt p-2.5">
                    <div className="text-[11px] text-ink-muted">Images</div>
                    <div className="mt-0.5 font-mono font-semibold text-ink">
                      {seo.total_images} ({seo.missing_alt_count} no alt)
                    </div>
                  </div>
                  <div className="rounded-lg border border-line bg-surface-alt p-2.5">
                    <div className="text-[11px] text-ink-muted">Viewport</div>
                    <div className="mt-0.5 truncate font-mono font-semibold text-ink">
                      {seo.viewport ? "Responsive" : "Missing"}
                    </div>
                  </div>
                </div>
                {seo.h1_texts.length > 0 && (
                  <div className="mt-3 text-xs">
                    <div className="text-[11px] font-medium text-ink-muted">
                      Primary H1:
                    </div>
                    <div className="mt-0.5 rounded bg-surface-alt px-2.5 py-1.5 font-medium text-ink">
                      {seo.h1_texts[0]}
                    </div>
                  </div>
                )}
                {seo.hreflangs.length > 0 && (
                  <div className="mt-3 flex flex-wrap items-center gap-1.5 text-[11px]">
                    <Languages className="h-3.5 w-3.5 text-ink-muted" />
                    {seo.hreflangs.slice(0, 8).map((hl) => (
                      <span
                        key={`${hl.lang}-${hl.url}`}
                        className="rounded bg-surface-alt px-2 py-0.5 font-mono text-ink-secondary"
                      >
                        {hl.lang}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-line bg-surface p-4">
                <div className="flex items-center justify-between text-xs font-semibold text-ink">
                  <span className="inline-flex items-center gap-2">
                    <Code2 className="h-4 w-4 text-violet-500" />
                    Schema.org JSON-LD ({seo.json_ld_blocks.length})
                  </span>
                </div>
                {seo.json_ld_blocks.length === 0 ? (
                  <div className="mt-2 text-xs text-ink-muted">
                    No JSON-LD structured data blocks found.
                  </div>
                ) : (
                  <div className="mt-2.5 space-y-2">
                    {seo.json_ld_blocks.map((b, i) => (
                      <div
                        key={i}
                        className="rounded-lg border border-line bg-surface-alt p-2.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono font-semibold text-ink">
                            {b.schema_type || "JSON-LD Object"}
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              b.valid
                                ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                            }`}
                          >
                            {b.valid ? "Valid JSON" : "Invalid JSON"}
                          </span>
                        </div>
                        {b.error && (
                          <div className="mt-1 text-[11px] text-rose-600 dark:text-rose-400">
                            {b.error}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-line bg-surface p-4">
                <div className="flex items-center justify-between text-xs font-semibold text-ink">
                  <span className="inline-flex items-center gap-2">
                    <FileCode2 className="h-4 w-4 text-emerald-500" />
                    Sitemap.xml Inspection
                  </span>
                  {seo.sitemap_found && (
                    <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                      {seo.sitemap_url_count} URLs
                    </span>
                  )}
                </div>
                {!seo.sitemap_found ? (
                  <div className="mt-2 text-xs text-ink-muted">
                    No XML sitemap discovered at robots.txt or /sitemap.xml.
                  </div>
                ) : (
                  <div className="mt-2.5 space-y-2 text-xs">
                    {seo.sitemap_url && (
                      <div className="flex items-center gap-1.5 truncate font-mono text-[11px] text-sky-600 dark:text-sky-400">
                        <ExternalLink className="h-3 w-3 shrink-0" />
                        {seo.sitemap_url}
                      </div>
                    )}
                    {seo.sitemap_samples.length > 0 && (
                      <div className="divide-y divide-line rounded-lg border border-line">
                        {seo.sitemap_samples.map((s) => (
                          <div
                            key={s.url}
                            className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[11px]"
                          >
                            <span className="truncate font-mono text-ink-secondary">
                              {s.url}
                            </span>
                            <span
                              className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                s.http_status && s.http_status < 400
                                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                  : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                              }`}
                            >
                              {s.http_status ?? "Err"}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* All Meta Tags Table */}
          <div className="rounded-xl border border-line bg-surface">
            <div className="flex items-center justify-between border-b border-line bg-surface-alt px-4 py-2.5">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Sparkles className="h-3.5 w-3.5 text-sky-500" />
                Extracted Meta &amp; Open Graph Tags ({seo.meta_tags.length})
              </span>
            </div>
            <div className="max-h-64 divide-y divide-line overflow-y-auto">
              {seo.meta_tags.map((t, i) => (
                <div
                  key={`${t.name}-${i}`}
                  className="grid grid-cols-12 gap-3 px-4 py-2 text-xs"
                >
                  <div className="col-span-4 truncate font-mono font-medium text-ink">
                    {t.name}
                  </div>
                  <div className="col-span-8 break-all text-ink-secondary">
                    {t.content}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
