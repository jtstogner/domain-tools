import {
  CheckCircle2,
  Copy,
  Globe2,
  Loader2,
  Play,
  Search,
  XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { copyToClipboard, runHttpWorkbench } from "../../lib/api";
import type { HttpWorkbenchReport } from "../../types/dns";

interface HttpWorkbenchTabProps {
  defaultDomain: string;
  onNotify: (msg: string) => void;
}

export function HttpWorkbenchTab({
  defaultDomain,
  onNotify,
}: HttpWorkbenchTabProps) {
  const [method, setMethod] = useState<"GET" | "HEAD" | "OPTIONS" | "POST">("GET");
  const [url, setUrl] = useState(() =>
    defaultDomain ? `https://${defaultDomain}/` : "https://example.com/",
  );
  const [origin, setOrigin] = useState("https://app.example.com");
  const [requestMethod, setRequestMethod] = useState("GET");
  const [userAgent, setUserAgent] = useState("");
  const [resolveIp, setResolveIp] = useState("");
  const [customHeadersText, setCustomHeadersText] = useState("");
  const [followRedirects, setFollowRedirects] = useState(true);

  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<HttpWorkbenchReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [headerFilter, setHeaderFilter] = useState("");

  useEffect(() => {
    if (defaultDomain && !report && !loading) {
      setUrl(`https://${defaultDomain}/`);
    }
  }, [defaultDomain, loading, report]);

  const parsedCustomHeaders = useMemo(() => {
    const pairs: [string, string][] = [];
    for (const line of customHeadersText.split("\n")) {
      const idx = line.indexOf(":");
      if (idx <= 0) continue;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k) pairs.push([k, v]);
    }
    return pairs;
  }, [customHeadersText]);

  const filteredHeaders = useMemo(() => {
    if (!report) return [];
    const q = headerFilter.trim().toLowerCase();
    if (!q) return report.headers;
    return report.headers.filter(
      (h) =>
        h.name.toLowerCase().includes(q) || h.value.toLowerCase().includes(q),
    );
  }, [headerFilter, report]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await runHttpWorkbench({
        url: url.trim(),
        method,
        origin: origin.trim() || null,
        request_method: requestMethod.trim() || null,
        user_agent: userAgent.trim() || null,
        custom_headers: parsedCustomHeaders,
        resolve_ip: resolveIp.trim() || null,
        follow_redirects: followRedirects,
      });
      setReport(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <form
        onSubmit={handleSubmit}
        className="space-y-3 rounded-xl border border-line bg-surface p-5"
      >
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
            <Globe2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            HTTP Cache, CORS &amp; Header Workbench
          </h3>
          <p className="text-xs text-ink-muted">
            Inspect raw HTTP responses, CDN cache verdicts (Cloudflare, CloudFront, Vercel), CORS preflights, HTTP/3 Alt-Svc, and optional origin IP overrides.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <select
            value={method}
            onChange={(e) =>
              setMethod(e.target.value as "GET" | "HEAD" | "OPTIONS" | "POST")
            }
            className="rounded-lg border border-line bg-canvas px-2.5 py-2 font-mono text-xs font-semibold text-ink"
          >
            <option value="GET">GET</option>
            <option value="HEAD">HEAD</option>
            <option value="OPTIONS">OPTIONS</option>
            <option value="POST">POST</option>
          </select>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/api/health"
            className="min-w-[240px] flex-1 rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            Send Probe
          </button>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="mb-1 block text-[11px] font-medium text-ink-muted">
              Origin Header (CORS test)
            </label>
            <input
              type="text"
              value={origin}
              onChange={(e) => setOrigin(e.target.value)}
              placeholder="https://app.example.com"
              className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] font-medium text-ink-muted">
              CORS Preflight Method
            </label>
            <input
              type="text"
              value={requestMethod}
              onChange={(e) => setRequestMethod(e.target.value)}
              placeholder="GET"
              className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] font-medium text-ink-muted">
              Resolve IP Override (optional)
            </label>
            <input
              type="text"
              value={resolveIp}
              onChange={(e) => setResolveIp(e.target.value)}
              placeholder="e.g. 203.0.113.10"
              className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] font-medium text-ink-muted">
              Custom User-Agent
            </label>
            <input
              type="text"
              value={userAgent}
              onChange={(e) => setUserAgent(e.target.value)}
              placeholder="Default: DomainTools/0.20"
              className="w-full rounded-lg border border-line bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink"
            />
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-[11px] font-medium text-ink-muted">
              Extra Request Headers (one <span className="font-mono">Key: Value</span> per line)
            </label>
            <textarea
              rows={2}
              value={customHeadersText}
              onChange={(e) => setCustomHeadersText(e.target.value)}
              placeholder="Accept-Encoding: br, gzip&#10;X-Debug: 1"
              className="w-full rounded-lg border border-line bg-canvas p-2 font-mono text-[11px] text-ink"
            />
          </div>
          <div className="flex items-end">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
              <input
                type="checkbox"
                checked={followRedirects}
                onChange={(e) => setFollowRedirects(e.target.checked)}
                className="rounded border-line accent-sky-600"
              />
              Follow HTTP redirects (track hops)
            </label>
          </div>
        </div>
      </form>

      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {report && (
        <div className="space-y-4">
          {report.error && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-300">
              {report.error}
            </div>
          )}

          {/* Summary KPI Strip */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[10px] uppercase text-ink-muted">HTTP Status</div>
              <div className="mt-1 font-mono text-lg font-bold text-ink">
                {report.http_status ?? "ERR"}
              </div>
              <div className="text-[11px] text-ink-muted">
                {report.http_version ?? "—"} {report.alt_svc_http3 ? "· H3 Alt-Svc" : ""}
              </div>
            </div>
            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[10px] uppercase text-ink-muted">Cache Verdict</div>
              <div className="mt-1 text-xs font-bold text-ink">
                {report.cache.verdict}
              </div>
              <div className="truncate font-mono text-[10px] text-ink-muted">
                {report.cache.cf_cache_status ||
                  report.cache.x_cache ||
                  report.cache.x_vercel_cache ||
                  report.cache.cache_control ||
                  "—"}
              </div>
            </div>
            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[10px] uppercase text-ink-muted">CORS Origin</div>
              <div className="mt-1 flex items-center gap-1 text-xs font-bold text-ink">
                {report.cors.origin_permitted === true ? (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                    Permitted
                  </>
                ) : report.cors.origin_permitted === false ? (
                  <>
                    <XCircle className="h-3.5 w-3.5 text-rose-500" />
                    Blocked / Missing
                  </>
                ) : (
                  "No Origin Sent"
                )}
              </div>
              <div className="truncate font-mono text-[10px] text-ink-muted">
                ACAO: {report.cors.allow_origin ?? "none"}
              </div>
            </div>
            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[10px] uppercase text-ink-muted">TTFB &amp; Encoding</div>
              <div className="mt-1 font-mono text-sm font-bold text-ink">
                {report.ttfb_ms} ms
              </div>
              <div className="font-mono text-[10px] text-ink-muted">
                {report.content_encoding ?? "uncompressed"} · {report.body_bytes} B
              </div>
            </div>
            <div className="rounded-xl border border-line bg-surface p-3.5">
              <div className="text-[10px] uppercase text-ink-muted">Redirects</div>
              <div className="mt-1 font-mono text-sm font-bold text-ink">
                {Math.max(0, report.redirect_hops.length - 1)} hop(s)
              </div>
              <div className="truncate font-mono text-[10px] text-ink-muted">
                {report.final_url}
              </div>
            </div>
          </div>

          {/* Cache & CORS Detail Cards */}
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-line bg-surface p-4 text-xs">
              <div className="mb-2 font-semibold text-ink">CDN &amp; Cache Headers</div>
              <dl className="grid grid-cols-[130px_1fr] gap-y-1 font-mono text-[11px]">
                <dt className="text-ink-muted">Cache-Control</dt>
                <dd className="break-all text-ink">{report.cache.cache_control ?? "—"}</dd>
                <dt className="text-ink-muted">CF-Cache-Status</dt>
                <dd className="text-ink">{report.cache.cf_cache_status ?? "—"}</dd>
                <dt className="text-ink-muted">X-Cache</dt>
                <dd className="text-ink">{report.cache.x_cache ?? "—"}</dd>
                <dt className="text-ink-muted">Age / ETag</dt>
                <dd className="break-all text-ink">
                  {[report.cache.age, report.cache.etag].filter(Boolean).join(" · ") || "—"}
                </dd>
                <dt className="text-ink-muted">Vary</dt>
                <dd className="text-ink">{report.cache.vary ?? "—"}</dd>
              </dl>
            </div>

            <div className="rounded-xl border border-line bg-surface p-4 text-xs">
              <div className="mb-2 font-semibold text-ink">CORS Policy Summary</div>
              <dl className="grid grid-cols-[150px_1fr] gap-y-1 font-mono text-[11px]">
                <dt className="text-ink-muted">Allow-Origin</dt>
                <dd className="break-all text-ink">{report.cors.allow_origin ?? "—"}</dd>
                <dt className="text-ink-muted">Allow-Methods</dt>
                <dd className="break-all text-ink">{report.cors.allow_methods ?? "—"}</dd>
                <dt className="text-ink-muted">Allow-Headers</dt>
                <dd className="break-all text-ink">{report.cors.allow_headers ?? "—"}</dd>
                <dt className="text-ink-muted">Allow-Credentials</dt>
                <dd className="text-ink">{report.cors.allow_credentials ?? "—"}</dd>
                <dt className="text-ink-muted">Max-Age</dt>
                <dd className="text-ink">{report.cors.max_age ?? "—"}</dd>
              </dl>
            </div>
          </div>

          {/* All Response Headers */}
          <div className="rounded-xl border border-line bg-surface p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-ink">
                Response Headers ({report.headers.length})
              </div>
              <div className="flex items-center gap-2">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-muted" />
                  <input
                    type="text"
                    value={headerFilter}
                    onChange={(e) => setHeaderFilter(e.target.value)}
                    placeholder="Filter headers..."
                    className="rounded-lg border border-line bg-canvas py-1 pl-8 pr-2.5 text-xs text-ink"
                  />
                </div>
                <button
                  type="button"
                  onClick={() => {
                    const dump = report.headers
                      .map((h) => `${h.name}: ${h.value}`)
                      .join("\n");
                    void copyToClipboard(dump);
                    onNotify("Copied all response headers");
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] text-ink-secondary hover:text-ink"
                >
                  <Copy className="h-3 w-3" />
                  Copy All
                </button>
              </div>
            </div>
            <div className="max-h-72 overflow-y-auto rounded-lg border border-line">
              <table className="w-full text-left font-mono text-[11px]">
                <tbody className="divide-y divide-line">
                  {filteredHeaders.map((h, i) => (
                    <tr key={`${h.name}-${i}`} className="hover:bg-surface-alt/50">
                      <td className="w-56 px-3 py-1.5 font-semibold text-sky-700 dark:text-sky-300">
                        {h.name}
                      </td>
                      <td className="break-all px-3 py-1.5 text-ink">{h.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
