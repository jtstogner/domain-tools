import type {
  AuditSnapshotRecord,
  BulkDomainResult,
  DnsQueryReport,
  DomainReputationReport,
  HealthCheckItem,
  IpDeepScanReport,
  LinkCrawlReport,
  PerformanceAuditReport,
  SeoAuditReport,
  SiteComplianceReport,
} from "../types/dns";
import { detectDnsProvider } from "./dnsIacExport";

export function formatAsJson(report: DnsQueryReport): string {
  return JSON.stringify(report, null, 2);
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function formatAsCsv(report: DnsQueryReport): string {
  const lines = [
    ["resolver", "resolver_address", "record_type", "name", "ttl", "class", "value", "latency_ms"].join(","),
  ];

  for (const resolver of report.resolvers) {
    for (const typeResult of resolver.results) {
      for (const rec of typeResult.records) {
        lines.push(
          [
            escapeCsvCell(resolver.label),
            escapeCsvCell(resolver.address),
            escapeCsvCell(rec.record_type),
            escapeCsvCell(rec.name),
            escapeCsvCell(rec.ttl),
            escapeCsvCell(rec.class),
            escapeCsvCell(rec.value),
            escapeCsvCell(typeResult.latency_ms),
          ].join(","),
        );
      }
    }
  }

  return lines.join("\n") + "\n";
}

export function formatAsZoneFile(report: DnsQueryReport, resolverId?: string): string {
  const resolver =
    report.resolvers.find((r) => r.id === resolverId) ??
    report.resolvers.find((r) => r.status === "ok") ??
    report.resolvers[0];

  const lines: string[] = [
    `; Zone export for ${report.domain}`,
    `; Queried at: ${report.queried_at}`,
  ];

  if (resolver) {
    lines.push(`; Resolver: ${resolver.label} (${resolver.address})`);
  }

  lines.push(`$ORIGIN ${report.domain}.`);
  lines.push("");

  if (resolver) {
    for (const typeResult of resolver.results) {
      if (typeResult.records.length === 0) continue;
      lines.push(`; --- ${typeResult.record_type} (${typeResult.latency_ms}ms) ---`);
      for (const rec of typeResult.records) {
        const name = rec.name.padEnd(28, " ");
        const ttl = String(rec.ttl).padEnd(8, " ");
        const cls = rec.class.padEnd(4, " ");
        const rtype = rec.record_type.padEnd(8, " ");
        const formattedVal =
          rec.record_type === "TXT"
            ? `"${rec.value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`
            : rec.value;
        lines.push(`${name} ${ttl} ${cls} ${rtype} ${formattedVal}`);
      }
      lines.push("");
    }
  }

  lines.push("; === Security Verification Summary ===");
  lines.push(`; SPF:     [${report.security.spf.status.toUpperCase()}] ${report.security.spf.summary}`);
  lines.push(`; DMARC:   [${report.security.dmarc.status.toUpperCase()}] ${report.security.dmarc.summary}`);
  lines.push(`; DKIM:    [${report.security.dkim.status.toUpperCase()}] ${report.security.dkim.summary}`);
  lines.push(`; DNSSEC:  [${report.security.dnssec.status.toUpperCase()}] ${report.security.dnssec.summary}`);
  if (report.security.mta_sts) {
    lines.push(`; MTA-STS: [${report.security.mta_sts.status.toUpperCase()}] ${report.security.mta_sts.summary}`);
  }
  if (report.security.tls_rpt) {
    lines.push(`; TLS-RPT: [${report.security.tls_rpt.status.toUpperCase()}] ${report.security.tls_rpt.summary}`);
  }
  if (report.whois) {
    lines.push("");
    lines.push("; === WHOIS Summary ===");
    lines.push(`; Domain:    ${report.whois.queried_domain}`);
    lines.push(`; Registrar: ${report.whois.registrar ?? "N/A"}`);
    lines.push(`; Created:   ${report.whois.created_date ?? "N/A"}`);
    lines.push(`; Expires:   ${report.whois.expiry_date ?? "N/A"}`);
  }
  if (report.website) {
    lines.push("");
    lines.push("; === Website Stack Summary ===");
    lines.push(`; Final URL: ${report.website.final_url ?? "N/A"}`);
    lines.push(`; Status:    ${report.website.http_status ?? report.website.status}`);
    lines.push(
      `; Stack:     ${
        report.website.technologies.length > 0
          ? report.website.technologies.map((t) => (t.version ? `${t.name} v${t.version}` : t.name)).join(", ")
          : "None detected"
      }`,
    );
  }
  if (report.health) {
    lines.push("");
    lines.push("; === Domain Health Summary ===");
    lines.push(`; Score:      ${report.health.score}/100 (Grade ${report.health.grade}, ${report.health.overall_status})`);
    lines.push(`; Spam:       ${report.health.spam_status.toUpperCase()} (${report.health.blacklists_listed}/${report.health.blacklists_checked} blacklists listed)`);
  }
  if (report.subdomains) {
    lines.push("");
    lines.push("; === Discovered Subdomains ===");
    lines.push(`; Total:      ${report.subdomains.total_found} (${report.subdomains.live_count} live in DNS, ${report.subdomains.ct_only_count} CT-only)`);
  }
  if (report.ports) {
    lines.push("");
    lines.push("; === Open Ports ===");
    lines.push(
      `; Target IP:  ${report.ports.target_ip ?? "N/A"} (${report.ports.open_count}/${report.ports.total_checked} open)`,
    );
    const openPorts = report.ports.ports
      .filter((p) => p.status === "open")
      .map((p) => `${p.port}/${p.service}`);
    if (openPorts.length > 0) {
      lines.push(`; Open:       ${openPorts.join(", ")}`);
    }
  }
  if (report.tls) {
    lines.push("");
    lines.push("; === SSL / TLS Summary ===");
    lines.push(
      `; TLS:        ${report.tls.protocol_version ?? "N/A"} | Chain valid: ${report.tls.chain_valid} | Host match: ${report.tls.hostname_match} | Days left: ${report.tls.days_remaining ?? "N/A"}`,
    );
  }
  if (report.network) {
    lines.push("");
    lines.push("; === Network / ASN Summary ===");
    lines.push(
      `; Network:    ${report.network.ips.length} IPs | ${report.network.unique_asns} ASNs${report.network.cdn_detected ? ` | CDN: ${report.network.cdn_detected}` : ""}`,
    );
  }

  return lines.join("\n") + "\n";
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function sortActionableChecks(checks: HealthCheckItem[]): HealthCheckItem[] {
  return [...checks]
    .filter((c) => c.status === "fail" || c.status === "warn")
    .sort((a, b) => {
      const sevDiff =
        (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
      if (sevDiff !== 0) return sevDiff;
      return b.max_points - b.points - (a.max_points - a.points);
    });
}

export interface SocialMediaTagCheck {
  tag: string;
  present: boolean;
  value: string | null;
  weight: number;
  tip: string;
}

export interface SocialMediaScoreSummary {
  score: number;
  grade: string;
  ogScore: number;
  ogMax: number;
  twitterScore: number;
  twitterMax: number;
  checks: SocialMediaTagCheck[];
}

export function computeSocialMediaScore(
  seo: SeoAuditReport,
): SocialMediaScoreSummary {
  const ogChecks: SocialMediaTagCheck[] = [
    {
      tag: "og:title",
      present: Boolean(seo.og_title?.trim()),
      value: seo.og_title,
      weight: 15,
      tip: "Controls headline in Facebook, LinkedIn, Slack, and Discord previews (target 40-65 chars).",
    },
    {
      tag: "og:description",
      present: Boolean(seo.og_description?.trim()),
      value: seo.og_description,
      weight: 15,
      tip: "Controls summary snippet beneath the title on social unfurls (target 90-155 chars).",
    },
    {
      tag: "og:image",
      present: Boolean(seo.og_image?.trim()),
      value: seo.og_image,
      weight: 15,
      tip: "Provides a 1200x630px rich preview banner for higher social click-through rate.",
    },
    {
      tag: "og:url",
      present: Boolean(seo.og_url?.trim()),
      value: seo.og_url,
      weight: 8,
      tip: "Sets canonical share URL so likes/shares consolidate under one permalink.",
    },
    {
      tag: "og:type",
      present: Boolean(seo.og_type?.trim()),
      value: seo.og_type,
      weight: 7,
      tip: "Declares content type (`website` or `article`) for social crawlers.",
    },
  ];

  const twitterChecks: SocialMediaTagCheck[] = [
    {
      tag: "twitter:card",
      present: Boolean(seo.twitter_card?.trim()),
      value: seo.twitter_card,
      weight: 15,
      tip: "Use `summary_large_image` for prominent 2:1 image cards on X/Twitter & Discord.",
    },
    {
      tag: "twitter:title",
      present: Boolean(seo.twitter_title?.trim() || seo.og_title?.trim()),
      value: seo.twitter_title ?? seo.og_title,
      weight: 10,
      tip: "Explicit `twitter:title` (falls back to `og:title` on most platforms).",
    },
    {
      tag: "twitter:description",
      present: Boolean(
        seo.twitter_description?.trim() || seo.og_description?.trim(),
      ),
      value: seo.twitter_description ?? seo.og_description,
      weight: 8,
      tip: "Explicit `twitter:description` (falls back to `og:description`).",
    },
    {
      tag: "twitter:image",
      present: Boolean(seo.twitter_image?.trim() || seo.og_image?.trim()),
      value: seo.twitter_image ?? seo.og_image,
      weight: 7,
      tip: "Explicit `twitter:image` (1200x600+ PNG/JPEG/WebP, <5 MB).",
    },
  ];

  const ogScore = ogChecks.reduce(
    (sum, item) => sum + (item.present ? item.weight : 0),
    0,
  );
  const twitterScore = twitterChecks.reduce(
    (sum, item) => sum + (item.present ? item.weight : 0),
    0,
  );
  const score = Math.min(100, ogScore + twitterScore);
  const grade =
    score >= 90
      ? "A"
      : score >= 80
        ? "B"
        : score >= 70
          ? "C"
          : score >= 55
            ? "D"
            : "F";

  return {
    score,
    grade,
    ogScore,
    ogMax: 60,
    twitterScore,
    twitterMax: 40,
    checks: [...ogChecks, ...twitterChecks],
  };
}

export type SuggestionOwnerRole =
  | "DNS Admin"
  | "Web Dev"
  | "Security / Infra"
  | "Marketing / SEO";

export function classifySuggestionRole(category: string): SuggestionOwnerRole {
  const c = category.toLowerCase();
  if (
    c.includes("dns") ||
    c.includes("email") ||
    c.includes("spf") ||
    c.includes("dmarc") ||
    c.includes("dkim") ||
    c.includes("registrar")
  ) {
    return "DNS Admin";
  }
  if (c.includes("seo") || c.includes("social")) {
    return "Marketing / SEO";
  }
  if (
    c.includes("security") ||
    c.includes("tls") ||
    c.includes("ssl") ||
    c.includes("port") ||
    c.includes("blacklist") ||
    c.includes("privacy") ||
    c.includes("sri") ||
    c.includes("csp") ||
    c.includes("network") ||
    c.includes("reputation") ||
    c.includes("threat")
  ) {
    return "Security / Infra";
  }
  return "Web Dev";
}

export interface ReportSuggestionItem {
  severity: "critical" | "high" | "medium" | "low";
  category: string;
  ownerRole?: SuggestionOwnerRole;
  title: string;
  detail: string;
  why?: string | null;
  steps: string[];
  snippet?: string | null;
  snippetLabel?: string | null;
  referenceUrl?: string | null;
  recoverablePoints?: number;
}

export function buildImprovementSuggestions(
  report: DnsQueryReport,
  seoReport?: SeoAuditReport | null,
  perfReport?: PerformanceAuditReport | null,
  complianceReport?: SiteComplianceReport | null,
  crawlReport?: LinkCrawlReport | null,
  reputationReport?: DomainReputationReport | null,
): ReportSuggestionItem[] {
  const items: ReportSuggestionItem[] = [];

  // 1. Domain Health checks (fail/warn)
  for (const chk of sortActionableChecks(report.health.checks)) {
    const sev: ReportSuggestionItem["severity"] =
      chk.severity === "critical" ||
      chk.severity === "high" ||
      chk.severity === "medium" ||
      chk.severity === "low"
        ? chk.severity
        : chk.status === "fail"
          ? "high"
          : "medium";
    items.push({
      severity: sev,
      category: chk.category,
      title: chk.title,
      detail: chk.detail,
      why: chk.why_it_matters,
      steps: chk.remediation_steps,
      snippet: chk.suggested_snippet,
      snippetLabel: chk.snippet_label,
      referenceUrl: chk.reference_url,
      recoverablePoints: Math.max(0, chk.max_points - chk.points),
    });
  }

  // 2. Open Ports & Attack Surface Exposure
  const openPorts = report.ports.ports.filter((p) => p.status === "open");
  const highRiskPorts = openPorts.filter((p) => p.risk_level === "high");
  const cautionPorts = openPorts.filter((p) => p.risk_level === "caution");
  const bannerPorts = openPorts.filter((p) => Boolean(p.banner?.trim()));

  if (highRiskPorts.length > 0) {
    items.push({
      severity: "high",
      category: "Open Ports",
      title: `Restrict ${highRiskPorts.length} high-risk exposed port(s)`,
      detail: `High-risk services detected on ${report.ports.target_ip ?? report.domain}: ${highRiskPorts.map((p) => `${p.port}/${p.service}`).join(", ")}.`,
      why: "Database, remote administration, and cache services exposed directly to the public Internet are primary targets for brute-force and exploit scanning.",
      steps: [
        "Block public ingress to sensitive service ports in your cloud security group or host firewall (`ufw` / `nftables`).",
        "Require a WireGuard/Tailscale VPN, SSH bastion, or Cloudflare Access tunnel for internal administration.",
      ],
      snippet: highRiskPorts
        .map((p) => `sudo ufw deny in to any port ${p.port} proto tcp`)
        .join("\n"),
      snippetLabel: "Example firewall lockdown (UFW)",
    });
  }

  if (cautionPorts.length > 0) {
    items.push({
      severity: "medium",
      category: "Open Ports",
      title: `Harden ${cautionPorts.length} sensitive administrative/mail port(s)`,
      detail: `Exposed caution-level ports: ${cautionPorts.map((p) => `${p.port}/${p.service}`).join(", ")}.`,
      why: "Limiting management ports (SSH/RDP) and enforcing TLS on mail ports prevents credential stuffing and downgrade attacks.",
      steps: [
        "Restrict management ports like 22/SSH to trusted office/VPN CIDR allowlists and enforce key-based authentication.",
        "Ensure mail ports require STARTTLS/TLS and disable plain-text password authentication.",
      ],
    });
  }

  if (bannerPorts.length > 0) {
    items.push({
      severity: "low",
      category: "Open Ports",
      title: "Suppress verbose service version banners",
      detail: `${bannerPorts.length} open port(s) advertise software banners (${bannerPorts.map((p) => `${p.port}/${p.service}`).join(", ")}).`,
      why: "Version banners leak exact daemon builds to automated vulnerability scanners.",
      steps: [
        "Set `server_tokens off;` in NGINX or `ServerTokens Prod` in Apache to minimize header/banner disclosure.",
      ],
    });
  }

  // 3. Social Media & SEO Improvements
  if (seoReport && !seoReport.error) {
    const social = computeSocialMediaScore(seoReport);
    const missingOg = social.checks.filter(
      (c) => c.tag.startsWith("og:") && !c.present,
    );
    const missingTw = social.checks.filter(
      (c) => c.tag.startsWith("twitter:") && !c.present,
    );

    if (missingOg.length > 0) {
      items.push({
        severity: "medium",
        category: "Social Media",
        title: `Add ${missingOg.length} missing Open Graph meta tag(s) (Social Score ${social.score}/100)`,
        detail: `Missing: ${missingOg.map((m) => m.tag).join(", ")}.`,
        why: "Rich Open Graph tags ensure Slack, LinkedIn, Facebook, Discord, and iMessage render polished cards with headlines and images instead of bare URLs.",
        steps: [
          "Insert Open Graph `<meta property=\"og:...\" />` tags inside the document `<head>`.",
          "Host a high-contrast 1200x630px `og:image` banner over HTTPS.",
        ],
        snippet: `<meta property="og:type" content="website" />\n<meta property="og:url" content="https://${report.domain}/" />\n<meta property="og:title" content="${seoReport.title ?? `${report.domain} — Official Site`}" />\n<meta property="og:description" content="${seoReport.description ?? `Learn more about ${report.domain}.`}" />\n<meta property="og:image" content="https://${report.domain}/og-banner.jpg" />`,
        snippetLabel: "Open Graph HTML tags",
      });
    }

    if (missingTw.length > 0) {
      items.push({
        severity: "low",
        category: "Social Media",
        title: `Complete X/Twitter Card tags (${missingTw.map((m) => m.tag).join(", ")})`,
        detail: `Twitter/X card completeness is ${social.twitterScore}/${social.twitterMax} pts.`,
        why: "`twitter:card=summary_large_image` controls large image unfurls on X/Twitter and Discord.",
        steps: [
          "Add `twitter:card`, `twitter:title`, `twitter:description`, and `twitter:image` meta tags in `<head>`.",
        ],
        snippet: `<meta name="twitter:card" content="summary_large_image" />\n<meta name="twitter:title" content="${seoReport.og_title ?? seoReport.title ?? report.domain}" />\n<meta name="twitter:description" content="${seoReport.og_description ?? seoReport.description ?? ""}" />\n<meta name="twitter:image" content="${seoReport.og_image ?? `https://${report.domain}/og-banner.jpg`}" />`,
        snippetLabel: "X / Twitter Card HTML tags",
      });
    }

    if (
      seoReport.title_length === 0 ||
      seoReport.title_length < 30 ||
      seoReport.title_length > 65
    ) {
      items.push({
        severity: seoReport.title_length === 0 ? "high" : "low",
        category: "SEO",
        title:
          seoReport.title_length === 0
            ? "Add missing <title> tag"
            : `Tune <title> length (${seoReport.title_length} chars)`,
        detail:
          seoReport.title_length === 0
            ? "Document has no `<title>` tag."
            : "Search engines truncate titles over ~60 characters or under-describe pages below 30 characters.",
        steps: [
          "Craft a unique, descriptive `<title>` between 50 and 60 characters with primary brand/topic keywords.",
        ],
      });
    }

    if (
      seoReport.description_length === 0 ||
      seoReport.description_length < 70 ||
      seoReport.description_length > 165
    ) {
      items.push({
        severity: seoReport.description_length === 0 ? "medium" : "low",
        category: "SEO",
        title:
          seoReport.description_length === 0
            ? "Add missing meta description"
            : `Tune meta description length (${seoReport.description_length} chars)`,
        detail:
          seoReport.description_length === 0
            ? "No `<meta name=\"description\">` tag detected."
            : "Target 120–155 characters so search snippets display cleanly without truncation.",
        steps: [
          "Write a concise call-to-action summary inside `<meta name=\"description\" content=\"...\" />`.",
        ],
      });
    }

    if (!seoReport.canonical_url) {
      items.push({
        severity: "medium",
        category: "SEO",
        title: "Declare a canonical link element",
        detail: "No `<link rel=\"canonical\">` URL was found on the landing page.",
        steps: [
          `Add \`<link rel="canonical" href="https://${report.domain}/" />\` in \`<head>\` to avoid duplicate-URL indexing.`,
        ],
      });
    }

    if (seoReport.json_ld_blocks.length === 0) {
      items.push({
        severity: "low",
        category: "SEO",
        title: "Add JSON-LD Schema.org structured data",
        detail: "No `<script type=\"application/ld+json\">` blocks detected.",
        steps: [
          "Embed an `Organization` or `WebSite` JSON-LD block to qualify for rich search results.",
        ],
      });
    }

    if (!seoReport.sitemap_found) {
      items.push({
        severity: "medium",
        category: "SEO",
        title: "Publish XML sitemap at /sitemap.xml",
        detail: "No valid XML sitemap was discovered at default locations or robots.txt.",
        steps: [
          "Generate `/sitemap.xml` and reference it with `Sitemap: https://" +
            report.domain +
            "/sitemap.xml` inside `robots.txt`.",
        ],
      });
    }

    if (seoReport.missing_alt_count > 0) {
      items.push({
        severity: "low",
        category: "Accessibility & SEO",
        title: `Add alt attributes to ${seoReport.missing_alt_count} image(s)`,
        detail: `${seoReport.missing_alt_count} of ${seoReport.total_images} image(s) lack descriptive \`alt\` text.`,
        steps: [
          "Provide concise `alt=\"...\"` descriptions on informational `<img>` elements (`alt=\"\"` for purely decorative graphics).",
        ],
      });
    }
  }

  // 4. Website Exposure & Security Headers
  if (report.website.security_audit && report.website.security_audit.exposed_count > 0) {
    const exposed = report.website.security_audit.files.filter(
      (f) => f.status === "exposed",
    );
    items.push({
      severity: "high",
      category: "Web Hygiene",
      title: `Block access to ${report.website.security_audit.exposed_count} exposed sensitive path(s)`,
      detail: `Public HTTP 200 responses on sensitive paths: ${exposed.map((e) => e.path).join(", ") || "see Website tab"}.`,
      steps: [
        "Immediately block public access to `.env`, `.git/`, backup archives, and admin artifacts at the CDN/web server layer.",
        "Rotate any secrets or credentials that may have been publicly readable.",
      ],
    });
  }

  // 5. Performance Findings
  if (perfReport && !perfReport.error) {
    for (const pf of perfReport.findings) {
      if (pf.severity === "warn" || pf.severity === "fail") {
        items.push({
          severity: pf.severity === "fail" ? "high" : "medium",
          category: "Performance",
          title: pf.title,
          detail: pf.detail,
          steps: [
            "Review asset delivery in the Perf tab (enable Brotli/gzip compression, defer non-critical scripts, and specify image dimensions).",
          ],
        });
      }
    }
  }

  // 6. Accessibility, Privacy, SRI, CSP & Broken Link Spider Findings
  if (crawlReport && !crawlReport.error) {
    for (const cf of crawlReport.findings) {
      if (cf.severity === "warn" || cf.severity === "fail") {
        items.push({
          severity: cf.severity === "fail" ? "high" : "medium",
          category: "Links & Redirects",
          title: cf.title,
          detail: cf.detail,
          steps: [
            "Review broken/redirected URLs under Inspector -> Site Audit -> Broken Links.",
          ],
        });
      }
    }
  }

  if (complianceReport && !complianceReport.error) {
    const groups: [string, typeof complianceReport.accessibility.findings][] = [
      ["Accessibility", complianceReport.accessibility.findings],
      ["Privacy & Consent", complianceReport.privacy.findings],
      ["SRI & Supply Chain", complianceReport.sri.findings],
      ["CSP", complianceReport.csp.findings],
    ];
    for (const [cat, list] of groups) {
      for (const f of list) {
        if (f.severity === "fail" || f.severity === "warn") {
          items.push({
            severity: f.severity === "fail" ? "high" : "medium",
            category: cat,
            title: f.title,
            detail: f.detail,
            steps: [`Inspect remediation details in Domain Inspector -> Site Audit (${cat}).`],
            snippet: f.snippet,
          });
        }
      }
    }
  }

  if (reputationReport) {
    for (const signal of reputationReport.signals) {
      if (
        signal.severity === "critical" ||
        signal.severity === "high" ||
        signal.severity === "medium"
      ) {
        items.push({
          severity: signal.severity,
          category: "Threat Reputation",
          title: `[${signal.source}] ${signal.title}`,
          detail: signal.detail,
          why: "Malware, phishing, or IP abuse flags can trigger browser warnings, DNS sinkholing, email rejection, and loss of customer trust.",
          steps: [
            `Review the flagging report from ${signal.source} in Domain Inspector -> Reputation.`,
            "Audit web roots, CMS plugins, DNS records, outbound redirects, and shared/hosting IP neighbors for compromise or abuse.",
            "Remediate any malicious payloads or unauthorized records, then submit delisting / re-review requests to the flagging provider.",
          ],
        });
      }
    }
  }

  return items
    .map((item) => ({
      ...item,
      ownerRole: item.ownerRole ?? classifySuggestionRole(item.category),
    }))
    .sort(
      (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9),
    );
}

function summarizeCategories(checks: HealthCheckItem[]) {
  const categories = new Map<string, { pts: number; max: number }>();
  for (const chk of checks) {
    const cur = categories.get(chk.category) ?? { pts: 0, max: 0 };
    cur.pts += chk.points;
    cur.max += chk.max_points;
    categories.set(chk.category, cur);
  }
  return Array.from(categories.entries());
}

export function formatAsAuditMarkdown(
  report: DnsQueryReport,
  seoReport?: SeoAuditReport | null,
  perfReport?: PerformanceAuditReport | null,
  reputationReport?: DomainReputationReport | null,
): string {
  const h = report.health;
  const openPorts = report.ports.ports.filter((p) => p.status === "open");
  const social =
    seoReport && !seoReport.error ? computeSocialMediaScore(seoReport) : null;
  const provider = detectDnsProvider(report);
  const suggestions = buildImprovementSuggestions(
    report,
    seoReport,
    perfReport,
    null,
    null,
    reputationReport,
  );

  const lines: string[] = [
    `# Comprehensive Domain Health & Audit Report: \`${report.domain}\``,
    "",
    `- **Generated:** ${report.queried_at}`,
    `- **Overall Domain Health:** **${h.grade}** (${h.score}/100) — \`${h.overall_status.toUpperCase()}\``,
    `- **Summary:** ${h.summary}`,
    `- **Spam / DNSBL Status:** \`${h.spam_status.toUpperCase()}\` (${h.blacklists_listed}/${h.blacklists_checked} listed)${h.checked_ips.length > 0 ? ` · Checked IPs: ${h.checked_ips.join(", ")}` : ""}`,
    reputationReport
      ? `- **Domain Reputation:** **${reputationReport.grade}** (${reputationReport.score}/100) — \`${reputationReport.verdict.toUpperCase()}\` (Risk: \`${reputationReport.risk_level.toUpperCase()}\`)`
      : "",
    `- **Open Ports:** ${report.ports.open_count}/${report.ports.total_checked} open (${report.ports.closed_count} closed, ${report.ports.filtered_count} filtered) on \`${report.ports.target_ip ?? "N/A"}\``,
    social
      ? `- **Social Media Score:** **${social.grade}** (${social.score}/100 — Open Graph ${social.ogScore}/${social.ogMax}, X/Twitter ${social.twitterScore}/${social.twitterMax})`
      : `- **Social Media Score:** Not yet scanned (open the SEO & Social tab to score)`,
    seoReport && !seoReport.error
      ? `- **SEO Score:** **${seoReport.grade}** (${seoReport.score}/100)`
      : `- **SEO Score:** Not yet scanned`,
    perfReport && !perfReport.error
      ? `- **Performance Score:** **${perfReport.grade}** (${perfReport.score}/100 · TTFB ${perfReport.ttfb_ms}ms)`
      : "",
    "",
    "## Category Score Breakdown",
    "",
    "| Category | Score | Max |",
    "| --- | ---: | ---: |",
  ].filter(Boolean);

  for (const [cat, val] of summarizeCategories(h.checks)) {
    lines.push(`| ${cat} | ${val.pts} | ${val.max} |`);
  }

  lines.push("");
  lines.push(`## All Health Checks (${h.checks.length})`);
  lines.push("");
  lines.push("| Category | Check | Status | Finding | Score |");
  lines.push("| --- | --- | --- | --- | ---: |");
  for (const chk of h.checks) {
    lines.push(
      `| ${chk.category} | ${chk.title} | \`${chk.status.toUpperCase()}\` | ${chk.detail.replace(/\|/g, "\\|")} | ${chk.points}/${chk.max_points} |`,
    );
  }

  lines.push("");
  lines.push(
    `## Open Ports & Attack Surface (${openPorts.length} open of ${report.ports.total_checked} probed on \`${report.ports.target_ip ?? "N/A"}\`)`,
  );
  lines.push("");
  if (openPorts.length === 0) {
    lines.push("No open TCP ports detected among the probed services.");
  } else {
    lines.push("| Port | Service | Category | Risk | Latency | Banner / Notes |");
    lines.push("| ---: | --- | --- | --- | ---: | --- |");
    for (const p of openPorts) {
      const note = p.banner ?? p.note ?? "—";
      lines.push(
        `| ${p.port}/tcp | ${p.service} | ${p.category} | \`${p.risk_level.toUpperCase()}\` | ${p.latency_ms}ms | ${note.replace(/\|/g, "\\|")} |`,
      );
    }
  }

  if (social && seoReport && !seoReport.error) {
    lines.push("");
    lines.push(
      `## Social Media & SEO Readiness (Social: ${social.grade} ${social.score}/100 · SEO: ${seoReport.grade} ${seoReport.score}/100)`,
    );
    lines.push("");
    lines.push("| Tag | Status | Value | Purpose |");
    lines.push("| --- | --- | --- | --- |");
    for (const c of social.checks) {
      lines.push(
        `| \`${c.tag}\` | ${c.present ? "Present" : "Missing"} | ${c.value ? c.value.slice(0, 70).replace(/\|/g, "\\|") : "—"} | ${c.tip} |`,
      );
    }
    lines.push("");
    lines.push(`- **Title (${seoReport.title_length} chars):** ${seoReport.title ?? "Missing"}`);
    lines.push(`- **Meta Description (${seoReport.description_length} chars):** ${seoReport.description ?? "Missing"}`);
    lines.push(`- **Canonical URL:** ${seoReport.canonical_url ?? "Not declared"}`);
    lines.push(`- **Sitemap:** ${seoReport.sitemap_found ? `${seoReport.sitemap_url_count} URLs (${seoReport.sitemap_url ?? "/sitemap.xml"})` : "Not found"}`);
    lines.push(`- **JSON-LD Schemas:** ${seoReport.json_ld_blocks.map((b) => b.schema_type ?? "Unknown").join(", ") || "None"}`);
  }

  if (reputationReport) {
    const rep = reputationReport;
    lines.push("");
    lines.push(
      `## Domain Reputation & Threat Intelligence (${rep.grade} · ${rep.score}/100 · ${rep.verdict})`,
    );
    lines.push("");
    lines.push(
      `- **Verdict / Risk Level:** \`${rep.verdict.toUpperCase()}\` (\`${rep.risk_level.toUpperCase()}\`) · **Domain Age:** ${rep.domain_age_days != null ? `${rep.domain_age_days} days` : "Unknown"} · **Punycode / IDN:** ${rep.is_punycode ? "Yes" : "No"}`,
    );
    lines.push(
      `- **Resolved IPs:** ${rep.resolved_ips.length > 0 ? rep.resolved_ips.join(", ") : "None"}`,
    );
    lines.push("");
    lines.push("### Protective DNS Resolvers");
    lines.push("");
    lines.push("| Resolver | Resolver IP | Status | Finding | Latency |");
    lines.push("| --- | --- | --- | --- | ---: |");
    for (const p of rep.protective_dns) {
      lines.push(
        `| ${p.resolver} | \`${p.resolver_ip}\` | \`${p.status.toUpperCase()}\` | ${p.detail.replace(/\|/g, "\\|")} | ${p.latency_ms}ms |`,
      );
    }
    lines.push("");
    lines.push("### Threat Feeds");
    lines.push("");
    lines.push("| Feed | Status | Matches / Cache | Detail |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of rep.threat_feeds) {
      const matchTxt =
        f.matched_entries.length > 0
          ? `${f.matched_entries.length} match(es) (${f.cached_entries} cached)`
          : `0 (${f.cached_entries} cached)`;
      lines.push(
        `| ${f.feed} | \`${f.status.toUpperCase()}\` | ${matchTxt} | ${f.detail.replace(/\|/g, "\\|")} |`,
      );
    }
    const byokRows: string[] = [];
    if (rep.virustotal.configured) {
      const vt = rep.virustotal;
      const details = vt.error
        ? `Error: ${vt.error}`
        : `${vt.malicious} malicious / ${vt.suspicious} suspicious / ${vt.harmless} harmless${vt.reputation != null ? ` · Reputation ${vt.reputation}` : ""}${vt.flagging_vendors.length > 0 ? ` · Vendors: ${vt.flagging_vendors.slice(0, 6).join(", ")}` : ""}${vt.categories.length > 0 ? ` · Categories: ${vt.categories.slice(0, 5).join(", ")}` : ""}`;
      byokRows.push(
        `| VirusTotal v3 | \`${vt.status.toUpperCase()}\` | ${details.replace(/\|/g, "\\|")} |`,
      );
    }
    if (rep.google_safebrowsing.configured) {
      const gsb = rep.google_safebrowsing;
      const details = gsb.error
        ? `Error: ${gsb.error}`
        : gsb.threats.length > 0
          ? `Threats: ${gsb.threats.join(", ")}${gsb.matched_urls.length > 0 ? ` · URLs: ${gsb.matched_urls.slice(0, 4).join(", ")}` : ""}`
          : "No threats reported";
      byokRows.push(
        `| Google Safe Browsing v4 | \`${gsb.status.toUpperCase()}\` | ${details.replace(/\|/g, "\\|")} |`,
      );
    }
    if (rep.abuseipdb.configured) {
      const ab = rep.abuseipdb;
      const ipSummary = ab.entries
        .map(
          (e) =>
            `${e.ip}: ${e.abuse_confidence_score}% (${e.total_reports} reports${e.isp ? `, ${e.isp}` : ""}${e.country_code ? `, ${e.country_code}` : ""}${e.is_tor ? ", Tor" : ""})`,
        )
        .join("; ");
      const details = ab.error
        ? `Error: ${ab.error}`
        : `Max confidence ${ab.max_confidence_score}%${ipSummary ? ` · ${ipSummary}` : ""}`;
      byokRows.push(
        `| AbuseIPDB v2 | \`${ab.status.toUpperCase()}\` | ${details.replace(/\|/g, "\\|")} |`,
      );
    }
    if (rep.urlscan.configured || rep.urlscan.total_scans > 0) {
      const us = rep.urlscan;
      const details = us.error
        ? `Error: ${us.error}`
        : `${us.malicious_scans} malicious / ${us.total_scans} total scans${us.tags.length > 0 ? ` · Tags: ${us.tags.slice(0, 6).join(", ")}` : ""}`;
      byokRows.push(
        `| urlscan.io | \`${us.status.toUpperCase()}\` | ${details.replace(/\|/g, "\\|")} |`,
      );
    }
    if (byokRows.length > 0) {
      lines.push("");
      lines.push("### Configured Threat Intelligence Providers");
      lines.push("");
      lines.push("| Provider | Status | Summary |");
      lines.push("| --- | --- | --- |");
      lines.push(...byokRows);
    }
    if (rep.signals.length > 0) {
      lines.push("");
      lines.push(`### Reputation Signals (${rep.signals.length})`);
      lines.push("");
      for (const sig of rep.signals) {
        lines.push(
          `- **[${sig.severity.toUpperCase()}] ${sig.source} — ${sig.title}** (${sig.score_delta >= 0 ? `+${sig.score_delta}` : sig.score_delta} pts): ${sig.detail}`,
        );
      }
    }
  }

  lines.push("");
  lines.push(`## How to Improve (${suggestions.length} prioritized suggestion${suggestions.length === 1 ? "" : "s"})`);
  lines.push("");

  if (suggestions.length === 0) {
    lines.push("All audited health, port, and social checks passed cleanly.");
  } else {
    suggestions.forEach((item, idx) => {
      lines.push(
        `### ${idx + 1}. [${item.severity.toUpperCase()}] ${item.title} (${item.category})${item.recoverablePoints ? ` — +${item.recoverablePoints} pts` : ""}`,
      );
      lines.push(`- **Finding:** ${item.detail}`);
      if (item.why) {
        lines.push(`- **Why it matters:** ${item.why}`);
      }
      if (item.steps.length > 0) {
        lines.push("- **Recommended Actions:**");
        item.steps.forEach((step, sIdx) => {
          lines.push(`  ${sIdx + 1}. ${step}`);
        });
      }
      if (item.snippet) {
        lines.push("");
        if (item.snippetLabel) {
          lines.push(`**${item.snippetLabel}:**`);
        }
        lines.push("```");
        lines.push(item.snippet);
        lines.push("```");
      }
      if (item.referenceUrl) {
        lines.push(`- **Reference:** ${item.referenceUrl}`);
      }
      lines.push("");
    });
  }

  lines.push(`## Detected DNS Provider Guidance (${provider.name})`);
  lines.push("");
  for (const tip of provider.tips) {
    lines.push(`- ${tip}`);
  }

  lines.push("");
  lines.push("## Technical Snapshot");
  lines.push("");
  lines.push(`- **SPF:** ${report.security.spf.status} — ${report.security.spf.summary}`);
  lines.push(`- **DMARC:** ${report.security.dmarc.status} — ${report.security.dmarc.summary}`);
  lines.push(`- **DKIM:** ${report.security.dkim.status} — ${report.security.dkim.summary}`);
  lines.push(`- **DNSSEC:** ${report.security.dnssec.status} — ${report.security.dnssec.summary}`);
  if (report.security.mta_sts) {
    lines.push(`- **MTA-STS:** ${report.security.mta_sts.status} — ${report.security.mta_sts.summary}`);
  }
  if (report.security.tls_rpt) {
    lines.push(`- **TLS-RPT:** ${report.security.tls_rpt.status} — ${report.security.tls_rpt.summary}`);
  }
  lines.push(
    `- **TLS Certificate:** ${report.tls.protocol_version ?? "N/A"} | Chain valid: ${report.tls.chain_valid} | Host match: ${report.tls.hostname_match} | Days remaining: ${report.tls.days_remaining ?? "N/A"}`,
  );
  lines.push(
    `- **Registrar / Expiry:** ${report.whois.registrar ?? "N/A"} | Expires: ${report.whois.expiry_date ?? "N/A"} (${report.whois.days_until_expiry ?? "N/A"} days)`,
  );
  lines.push(
    `- **Subdomains:** ${report.subdomains.total_found} found (${report.subdomains.live_count} live, ${report.subdomains.takeover_count ?? 0} takeover risk)`,
  );

  return lines.join("\n") + "\n";
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function reputationStatusClass(
  status: string,
  prefix: "badge" | "pill",
): string {
  const s = status.toLowerCase();
  if (s === "clean" || s === "ok" || s === "no_scans" || s === "not_found") {
    return `${prefix} ${prefix}-pass`;
  }
  if (
    s === "malicious" ||
    s === "suspicious" ||
    s === "blocked" ||
    s === "listed" ||
    s === "critical" ||
    s === "high"
  ) {
    return `${prefix} ${prefix}-fail`;
  }
  return `${prefix} ${prefix}-warn`;
}

function renderReputationHtmlSection(
  rep: DomainReputationReport,
  variant: "audit" | "client",
): string {
  const prefix = variant === "audit" ? "badge" : "pill";
  const verdictClass = reputationStatusClass(rep.verdict, prefix);

  const pdnsRows = rep.protective_dns
    .map(
      (p) => `<tr>
        <td><strong>${escapeHtml(p.resolver)}</strong></td>
        <td class="mono">${escapeHtml(p.resolver_ip)}</td>
        <td><span class="${reputationStatusClass(p.status, prefix)}">${escapeHtml(p.status)}</span></td>
        <td>${escapeHtml(p.detail)}</td>
        <td class="mono">${p.latency_ms}ms</td>
      </tr>`,
    )
    .join("\n");

  const feedRows = rep.threat_feeds
    .map((f) => {
      const matches =
        f.matched_entries.length > 0
          ? `${f.matched_entries.length} match(es) (${f.cached_entries} cached): ${escapeHtml(f.matched_entries.slice(0, 3).join(", "))}`
          : `0 matches (${f.cached_entries} cached)`;
      return `<tr>
        <td><strong>${escapeHtml(f.feed)}</strong></td>
        <td><span class="${reputationStatusClass(f.status, prefix)}">${escapeHtml(f.status)}</span></td>
        <td class="mono">${matches}</td>
        <td>${escapeHtml(f.detail)}</td>
      </tr>`;
    })
    .join("\n");

  const providerRows: string[] = [];
  if (rep.virustotal.configured) {
    const vt = rep.virustotal;
    const detail = vt.error
      ? `Error: ${vt.error}`
      : `${vt.malicious} malicious / ${vt.suspicious} suspicious / ${vt.harmless} harmless${vt.reputation != null ? ` · Reputation ${vt.reputation}` : ""}${vt.flagging_vendors.length > 0 ? ` · Vendors: ${vt.flagging_vendors.slice(0, 6).join(", ")}` : ""}${vt.categories.length > 0 ? ` · Categories: ${vt.categories.slice(0, 5).join(", ")}` : ""}`;
    providerRows.push(`<tr>
      <td><strong>VirusTotal v3</strong></td>
      <td><span class="${reputationStatusClass(vt.status, prefix)}">${escapeHtml(vt.status)}</span></td>
      <td>${escapeHtml(detail)}</td>
    </tr>`);
  }
  if (rep.google_safebrowsing.configured) {
    const gsb = rep.google_safebrowsing;
    const detail = gsb.error
      ? `Error: ${gsb.error}`
      : gsb.threats.length > 0
        ? `Threats: ${gsb.threats.join(", ")}${gsb.matched_urls.length > 0 ? ` · Matched URLs: ${gsb.matched_urls.slice(0, 4).join(", ")}` : ""}`
        : "No threats reported";
    providerRows.push(`<tr>
      <td><strong>Google Safe Browsing v4</strong></td>
      <td><span class="${reputationStatusClass(gsb.status, prefix)}">${escapeHtml(gsb.status)}</span></td>
      <td>${escapeHtml(detail)}</td>
    </tr>`);
  }
  if (rep.abuseipdb.configured) {
    const ab = rep.abuseipdb;
    const entryText = ab.entries
      .map(
        (e) =>
          `${e.ip}: ${e.abuse_confidence_score}% (${e.total_reports} reports${e.isp ? `, ${e.isp}` : ""}${e.country_code ? `, ${e.country_code}` : ""}${e.is_tor ? ", Tor" : ""})`,
      )
      .join(" | ");
    const detail = ab.error
      ? `Error: ${ab.error}`
      : `Max confidence ${ab.max_confidence_score}%${entryText ? ` · ${entryText}` : ""}`;
    providerRows.push(`<tr>
      <td><strong>AbuseIPDB v2</strong></td>
      <td><span class="${reputationStatusClass(ab.status, prefix)}">${escapeHtml(ab.status)}</span></td>
      <td>${escapeHtml(detail)}</td>
    </tr>`);
  }
  if (rep.urlscan.configured || rep.urlscan.total_scans > 0) {
    const us = rep.urlscan;
    const detail = us.error
      ? `Error: ${us.error}`
      : `${us.malicious_scans} malicious / ${us.total_scans} total scans${us.tags.length > 0 ? ` · Tags: ${us.tags.slice(0, 6).join(", ")}` : ""}`;
    providerRows.push(`<tr>
      <td><strong>urlscan.io</strong></td>
      <td><span class="${reputationStatusClass(us.status, prefix)}">${escapeHtml(us.status)}</span></td>
      <td>${escapeHtml(detail)}</td>
    </tr>`);
  }

  const providerTableHtml =
    providerRows.length > 0
      ? `<table style="margin-top:8px;">
      <thead><tr><th>Threat Intel Provider</th><th>Status</th><th>Findings</th></tr></thead>
      <tbody>${providerRows.join("\n")}</tbody>
    </table>`
      : "";

  const signalsHtml =
    rep.signals.length > 0
      ? `<table style="margin-top:8px;">
      <thead><tr><th>Severity</th><th>Source</th><th>Signal</th><th>Detail</th><th>Score Delta</th></tr></thead>
      <tbody>
        ${rep.signals
          .map(
            (sig) => `<tr>
          <td><span class="${prefix} ${prefix}-${escapeHtml(sig.severity === "critical" || sig.severity === "high" ? "fail" : sig.severity === "medium" ? "warn" : "info")}">${escapeHtml(sig.severity)}</span></td>
          <td>${escapeHtml(sig.source)}</td>
          <td><strong>${escapeHtml(sig.title)}</strong></td>
          <td>${escapeHtml(sig.detail)}</td>
          <td class="mono">${sig.score_delta >= 0 ? `+${sig.score_delta}` : sig.score_delta}</td>
        </tr>`,
          )
          .join("\n")}
      </tbody>
    </table>`
      : "";

  return `<h2>Domain Reputation &amp; Threat Intelligence (${escapeHtml(rep.grade)} · ${rep.score}/100 · ${escapeHtml(rep.verdict)})</h2>
  <table>
    <tbody>
      <tr>
        <th>Score &amp; Verdict</th>
        <td><span class="${verdictClass}">${escapeHtml(rep.verdict)}</span> &nbsp;<strong>${escapeHtml(rep.grade)} (${rep.score}/100)</strong> · Risk Level: <strong>${escapeHtml(rep.risk_level.toUpperCase())}</strong></td>
      </tr>
      <tr>
        <th>Domain Age &amp; IDN</th>
        <td>Domain Age: <strong>${rep.domain_age_days != null ? `${rep.domain_age_days} days` : "Unknown"}</strong> · Punycode / IDN: <strong>${rep.is_punycode ? "Yes" : "No"}</strong></td>
      </tr>
      <tr>
        <th>Resolved IPs</th>
        <td class="mono">${escapeHtml(rep.resolved_ips.join(", ") || "None")}</td>
      </tr>
    </tbody>
  </table>
  <table style="margin-top:8px;">
    <thead><tr><th>Protective DNS Resolver</th><th>IP</th><th>Status</th><th>Detail</th><th>Latency</th></tr></thead>
    <tbody>${pdnsRows}</tbody>
  </table>
  <table style="margin-top:8px;">
    <thead><tr><th>Threat Feed</th><th>Status</th><th>Matches / Cache</th><th>Detail</th></tr></thead>
    <tbody>${feedRows}</tbody>
  </table>
  ${providerTableHtml}
  ${signalsHtml}`;
}

export function formatAsAuditHtml(
  report: DnsQueryReport,
  seoReport?: SeoAuditReport | null,
  perfReport?: PerformanceAuditReport | null,
  reputationReport?: DomainReputationReport | null,
): string {
  const h = report.health;
  const categories = summarizeCategories(h.checks);
  const openPorts = report.ports.ports.filter((p) => p.status === "open");
  const social =
    seoReport && !seoReport.error ? computeSocialMediaScore(seoReport) : null;
  const provider = detectDnsProvider(report);
  const suggestions = buildImprovementSuggestions(
    report,
    seoReport,
    perfReport,
    null,
    null,
    reputationReport,
  );
  const gradeColor =
    h.overall_status === "healthy"
      ? "#059669"
      : h.overall_status === "caution"
        ? "#d97706"
        : "#e11d48";

  const catCardsHtml = categories
    .map(([cat, val]) => {
      const pct = val.max > 0 ? Math.round((val.pts / val.max) * 100) : 100;
      const barCol = pct >= 85 ? "#059669" : pct >= 60 ? "#d97706" : "#e11d48";
      return `<div class="cat-card">
        <div class="cat-head"><span>${escapeHtml(cat)}</span><strong>${val.pts}/${val.max}</strong></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${barCol}"></div></div>
      </div>`;
    })
    .join("\n");

  const portRows =
    openPorts.length === 0
      ? `<tr><td colspan="6" style="color:#64748b;">No open TCP ports detected out of ${report.ports.total_checked} probed services.</td></tr>`
      : openPorts
          .map(
            (p) => `<tr>
          <td class="mono"><strong>${p.port}/tcp</strong></td>
          <td>${escapeHtml(p.service)}</td>
          <td>${escapeHtml(p.category)}</td>
          <td><span class="pill-risk risk-${escapeHtml(p.risk_level)}">${escapeHtml(p.risk_level.toUpperCase())}</span></td>
          <td class="mono">${p.latency_ms}ms</td>
          <td class="mono">${escapeHtml(p.banner || p.note || "—")}</td>
        </tr>`,
          )
          .join("\n");

  const socialSectionHtml =
    social && seoReport && !seoReport.error
      ? `<h2>Social Media &amp; SEO Scoring</h2>
    <div class="kpi-row">
      <div class="kpi-box"><div class="kpi-lbl">Social Media Score</div><div class="kpi-num">${social.grade} · ${social.score}/100</div><div class="meta">OG ${social.ogScore}/${social.ogMax} · X/Twitter ${social.twitterScore}/${social.twitterMax}</div></div>
      <div class="kpi-box"><div class="kpi-lbl">SEO Audit Score</div><div class="kpi-num">${escapeHtml(seoReport.grade)} · ${seoReport.score}/100</div><div class="meta">HTTP ${seoReport.http_status ?? "—"} · Sitemap ${seoReport.sitemap_found ? `${seoReport.sitemap_url_count} URLs` : "missing"}</div></div>
    </div>
    <table style="margin-top:10px;">
      <thead><tr><th>Social Tag</th><th>Status</th><th>Detected Value</th><th>Recommendation Tip</th></tr></thead>
      <tbody>
        ${social.checks
          .map(
            (c) => `<tr>
          <td class="mono"><strong>${escapeHtml(c.tag)}</strong></td>
          <td><span class="badge ${c.present ? "badge-pass" : "badge-fail"}">${c.present ? "Present" : "Missing"}</span></td>
          <td class="mono">${escapeHtml(c.value ? c.value.slice(0, 72) : "—")}</td>
          <td>${escapeHtml(c.tip)}</td>
        </tr>`,
          )
          .join("\n")}
      </tbody>
    </table>`
      : "";

  const actionHtml =
    suggestions.length === 0
      ? `<div class="card"><p>All audited checks passed. No improvement items required.</p></div>`
      : suggestions
          .map(
            (chk, idx) => `
      <div class="card">
        <div class="card-head">
          <span class="sev sev-${escapeHtml(chk.severity)}">${escapeHtml(chk.severity.toUpperCase())}</span>
          <span class="badge badge-info">${escapeHtml(chk.category)}</span>
          <strong>${idx + 1}. ${escapeHtml(chk.title)}</strong>
          ${chk.recoverablePoints ? `<span class="pts">+${chk.recoverablePoints} pts</span>` : ""}
        </div>
        <p class="finding">${escapeHtml(chk.detail)}</p>
        ${chk.why ? `<p class="why"><strong>Why it matters:</strong> ${escapeHtml(chk.why)}</p>` : ""}
        ${
          chk.steps.length > 0
            ? `<ol class="steps">${chk.steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ol>`
            : ""
        }
        ${
          chk.snippet
            ? `<div class="snippet-wrap">${chk.snippetLabel ? `<div class="snippet-label">${escapeHtml(chk.snippetLabel)}</div>` : ""}<pre>${escapeHtml(chk.snippet)}</pre></div>`
            : ""
        }
        ${chk.referenceUrl ? `<p class="ref">Reference: <a href="${escapeHtml(chk.referenceUrl)}">${escapeHtml(chk.referenceUrl)}</a></p>` : ""}
      </div>`,
          )
          .join("\n");

  const checksRows = h.checks
    .map(
      (chk) => `
      <tr>
        <td>${escapeHtml(chk.category)}</td>
        <td><strong>${escapeHtml(chk.title)}</strong></td>
        <td><span class="badge badge-${escapeHtml(chk.status)}">${escapeHtml(chk.status.toUpperCase())}</span></td>
        <td>${escapeHtml(chk.detail)}</td>
        <td class="mono">${chk.points}/${chk.max_points}</td>
      </tr>`,
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Domain Health Audit — ${escapeHtml(report.domain)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }
    .container { max-width: 980px; margin: 0 auto; }
    .hero { display: flex; align-items: center; gap: 20px; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; margin-bottom: 20px; }
    .grade { width: 84px; height: 84px; border-radius: 16px; display: flex; flex-direction: column; align-items: center; justify-content: center; color: #fff; background: ${gradeColor}; font-weight: 700; flex-shrink: 0; }
    .grade .letter { font-size: 28px; line-height: 1; }
    .grade .score { font-size: 12px; margin-top: 4px; opacity: 0.9; }
    h1 { margin: 0 0 6px; font-size: 20px; }
    h2 { margin: 26px 0 12px; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
    .meta { color: #64748b; font-size: 12px; }
    .cat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-bottom: 16px; }
    .cat-card, .kpi-box { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px; }
    .cat-head { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 6px; }
    .bar-track { height: 6px; border-radius: 999px; background: #e2e8f0; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
    .kpi-lbl { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
    .kpi-num { font-size: 18px; font-weight: 700; margin: 4px 0; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin-bottom: 12px; page-break-inside: avoid; }
    .card-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .pts { margin-left: auto; font-family: monospace; font-size: 12px; color: #0284c7; font-weight: 600; }
    .sev, .badge, .pill-risk { font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 999px; text-transform: uppercase; }
    .sev-critical, .badge-fail, .risk-high { background: #ffe4e6; color: #be123c; }
    .sev-high { background: #ffedd5; color: #c2410c; }
    .sev-medium, .badge-warn, .risk-caution { background: #fef3c7; color: #b45309; }
    .sev-low, .badge-info { background: #e0f2fe; color: #0369a1; }
    .badge-pass, .risk-normal { background: #d1fae5; color: #047857; }
    .finding { margin: 8px 0 4px; font-size: 13px; color: #334155; }
    .why { margin: 4px 0 8px; font-size: 12px; color: #475569; }
    .steps { margin: 6px 0 8px; padding-left: 20px; font-size: 13px; }
    .snippet-wrap { background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 10px 12px; margin-top: 8px; }
    .snippet-label { font-size: 11px; color: #94a3b8; margin-bottom: 4px; }
    pre { margin: 0; font-family: ui-monospace, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; }
    .ref { font-size: 12px; margin: 8px 0 0; }
    table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; overflow: hidden; font-size: 12px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #64748b; }
    .mono { font-family: ui-monospace, monospace; white-space: nowrap; }
    @media print { body { background: #fff; padding: 12px; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="hero">
      <div class="grade">
        <span class="letter">${escapeHtml(h.grade)}</span>
        <span class="score">${h.score}/100</span>
      </div>
      <div>
        <h1>Domain Health Audit: ${escapeHtml(report.domain)}</h1>
        <p style="margin:0 0 6px;font-size:14px;">${escapeHtml(h.summary)}</p>
        <div class="meta">Queried: ${escapeHtml(report.queried_at)} · Spam Status: ${escapeHtml(h.spam_status.toUpperCase())} (${h.blacklists_listed}/${h.blacklists_checked} blacklists listed) · Open Ports: ${report.ports.open_count}/${report.ports.total_checked}${reputationReport ? ` · Reputation: ${escapeHtml(reputationReport.grade)} (${reputationReport.score}/100 ${escapeHtml(reputationReport.verdict)})` : ""}</div>
      </div>
    </div>

    <h2>Health Category Breakdown</h2>
    <div class="cat-grid">${catCardsHtml}</div>

    <h2>Open Ports &amp; Attack Surface (${escapeHtml(report.ports.target_ip ?? "N/A")} · ${report.ports.open_count} open / ${report.ports.total_checked} probed)</h2>
    <table>
      <thead><tr><th>Port</th><th>Service</th><th>Category</th><th>Risk</th><th>Latency</th><th>Banner / Notes</th></tr></thead>
      <tbody>${portRows}</tbody>
    </table>

    ${socialSectionHtml}

    ${reputationReport ? renderReputationHtmlSection(reputationReport, "audit") : ""}

    <h2>How to Improve (${suggestions.length} prioritized recommendation${suggestions.length === 1 ? "" : "s"})</h2>
    ${actionHtml}

    <div class="card">
      <div class="card-head"><strong>Detected DNS Provider Guidance: ${escapeHtml(provider.name)}</strong></div>
      <ul class="steps" style="margin-top:8px;">
        ${provider.tips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
      </ul>
    </div>

    <h2>Full Health Check Scorecard (${h.checks.length} checks)</h2>
    <table>
      <thead>
        <tr>
          <th>Category</th>
          <th>Check</th>
          <th>Status</th>
          <th>Finding</th>
          <th>Score</th>
        </tr>
      </thead>
      <tbody>
        ${checksRows}
      </tbody>
    </table>
  </div>
</body>
</html>
`;
}

export function formatIpScanAsMarkdown(report: IpDeepScanReport): string {
  const lines: string[] = [];
  lines.push(`# IP Deep Scan: ${report.ip}`);
  lines.push("");
  lines.push(`- **Queried:** ${report.queried_at}`);
  lines.push(`- **Posture:** ${report.posture} (Exposure Risk: ${report.exposure_risk})`);
  lines.push(`- **Scope:** ${report.meta.ip_version} · ${report.meta.scope}`);
  lines.push(`- **Summary:** ${report.summary}`);
  lines.push("");

  lines.push("## Network & BGP");
  lines.push(`- **ASN:** ${report.bgp.asn ? `AS${report.bgp.asn}` : "N/A"} (${report.bgp.as_org ?? report.bgp.as_holder ?? "Unknown"})`);
  lines.push(`- **Prefix:** ${report.bgp.prefix ?? "N/A"} · **RIR:** ${report.bgp.rir ?? "N/A"}`);
  lines.push(`- **RPKI:** ${report.bgp.rpki_status ?? "unknown"} ${report.bgp.rpki_detail ? `(${report.bgp.rpki_detail})` : ""}`);
  if (report.bgp.provider_name) {
    lines.push(`- **Provider:** ${report.bgp.provider_type} — ${report.bgp.provider_name}`);
  }
  lines.push("");

  lines.push("## Geolocation");
  const loc = [report.geo.city, report.geo.region, report.geo.country].filter(Boolean).join(", ");
  lines.push(`- **Location:** ${loc || "Unknown"}`);
  if (report.geo.latitude != null && report.geo.longitude != null) {
    lines.push(`- **Coordinates:** ${report.geo.latitude}, ${report.geo.longitude} (${report.geo.timezone ?? ""})`);
  }
  lines.push(`- **ISP / Org:** ${report.geo.isp ?? "N/A"} / ${report.geo.org ?? "N/A"}`);
  lines.push("");

  if (report.rdap.status === "ok") {
    lines.push("## RDAP Registry Ownership");
    lines.push(`- **Net Name / Handle:** ${report.rdap.net_name ?? "N/A"} (${report.rdap.handle ?? "N/A"})`);
    lines.push(`- **Org:** ${report.rdap.org_name ?? "N/A"}`);
    lines.push(`- **Range:** ${report.rdap.start_address ?? "?"} – ${report.rdap.end_address ?? "?"}`);
    if (report.rdap.abuse_email || report.rdap.abuse_phone) {
      lines.push(`- **Abuse Contact:** ${report.rdap.abuse_email ?? ""} ${report.rdap.abuse_phone ?? ""}`.trim());
    }
    lines.push("");
  }

  lines.push("## Open Ports");
  const openPorts = report.ports.ports.filter((p) => p.status === "open");
  if (openPorts.length === 0) {
    lines.push("No open ports detected in scanned set.");
  } else {
    for (const p of openPorts) {
      lines.push(`- **${p.port}/tcp (${p.service})** [${p.risk_level}] — ${p.latency_ms}ms${p.banner ? ` · \`${p.banner}\`` : ""}`);
    }
  }
  lines.push("");

  lines.push("## Reputation & Threat Intel");
  lines.push(`- **DNSBLs:** ${report.reputation.blacklists_listed}/${report.reputation.blacklists_checked} listed`);
  lines.push(`- **Tor Exit:** ${report.reputation.is_tor_exit ? "Yes" : "No"}`);
  if (report.reputation.internetdb?.indexed) {
    lines.push(`- **InternetDB Ports:** ${report.reputation.internetdb.ports.join(", ") || "None"}`);
    lines.push(`- **InternetDB CVEs:** ${report.reputation.internetdb.vulns.join(", ") || "None"}`);
  }
  lines.push("");

  if (report.associated_hosts.length > 0) {
    lines.push(`## Associated Hostnames (${report.associated_hosts.length})`);
    for (const h of report.associated_hosts) {
      lines.push(`- ${h.hostname} (${h.sources.join(", ")})`);
    }
    lines.push("");
  }

  if (report.findings.length > 0) {
    lines.push("## Findings");
    for (const f of report.findings) {
      lines.push(`- **[${f.severity.toUpperCase()}] ${f.title}** (${f.category}): ${f.detail}`);
    }
  }

  return lines.join("\n");
}

export interface ClientReportBranding {
  agencyName: string;
  agencyTagline: string;
  agencyWebsite: string;
  clientName: string;
  executiveNotes: string;
  accentColor: string;
  logoDataUrl: string | null;
  includeHealthBreakdown: boolean;
  includePorts: boolean;
  includeDnsSummary: boolean;
  includeSecurity: boolean;
  includeTls: boolean;
  includeSeo: boolean;
  includePerformance: boolean;
  includeReputation: boolean;
  includeRemediation: boolean;
}

const BRANDING_STORAGE_KEY = "domain_tools_client_branding_v1";

export const DEFAULT_CLIENT_BRANDING: ClientReportBranding = {
  agencyName: "Digital Infrastructure Advisory",
  agencyTagline: "Domain Security, Deliverability & Web Health Audit",
  agencyWebsite: "",
  clientName: "",
  executiveNotes:
    "This executive audit summarizes domain health metrics, email authentication (SPF/DMARC/DKIM/DNSSEC), TLS encryption, open ports, social media & SEO readiness, and prioritized improvements.",
  accentColor: "#0284c7",
  logoDataUrl: null,
  includeHealthBreakdown: true,
  includePorts: true,
  includeDnsSummary: true,
  includeSecurity: true,
  includeTls: true,
  includeSeo: true,
  includePerformance: true,
  includeReputation: true,
  includeRemediation: true,
};

export function loadClientBranding(): ClientReportBranding {
  try {
    const raw = localStorage.getItem(BRANDING_STORAGE_KEY);
    if (!raw) return DEFAULT_CLIENT_BRANDING;
    return { ...DEFAULT_CLIENT_BRANDING, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_CLIENT_BRANDING;
  }
}

export function saveClientBranding(branding: ClientReportBranding): void {
  try {
    localStorage.setItem(BRANDING_STORAGE_KEY, JSON.stringify(branding));
  } catch {
    // ignore storage errors
  }
}

export function formatExecutiveClientHtml(
  report: DnsQueryReport,
  branding: ClientReportBranding,
  seoReport?: SeoAuditReport | null,
  perfReport?: PerformanceAuditReport | null,
  complianceReport?: SiteComplianceReport | null,
  crawlReport?: LinkCrawlReport | null,
  reputationReport?: DomainReputationReport | null,
): string {
  const accent = /^#[0-9a-fA-F]{6}$/.test(branding.accentColor)
    ? branding.accentColor
    : "#0284c7";
  const h = report.health;
  const categories = summarizeCategories(h.checks);
  const openPorts = report.ports.ports.filter((p) => p.status === "open");
  const social =
    seoReport && !seoReport.error ? computeSocialMediaScore(seoReport) : null;
  const provider = detectDnsProvider(report);
  const suggestions = buildImprovementSuggestions(
    report,
    seoReport,
    perfReport,
    complianceReport,
    crawlReport,
    reputationReport,
  );
  const activeByokCount = reputationReport
    ? [
        reputationReport.virustotal.configured,
        reputationReport.google_safebrowsing.configured,
        reputationReport.abuseipdb.configured,
        reputationReport.urlscan.configured ||
          reputationReport.urlscan.total_scans > 0,
      ].filter(Boolean).length
    : 0;

  const gradeColor =
    h.overall_status === "healthy"
      ? "#059669"
      : h.overall_status === "caution"
        ? "#d97706"
        : "#e11d48";

  const primaryResolver =
    report.resolvers.find((r) => r.status === "ok") ?? report.resolvers[0];
  const recordRows =
    primaryResolver?.results
      .filter((r) => r.records.length > 0)
      .slice(0, 12)
      .map(
        (r) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(r.record_type)}</strong></td>
        <td class="mono">${r.records.slice(0, 4).map((rec) => escapeHtml(rec.value)).join("<br/>")}</td>
        <td class="mono">${r.records[0]?.ttl ?? "—"}s</td>
      </tr>`,
      )
      .join("\n") ?? "";

  const securityItems = [
    ["SPF", report.security.spf.status, report.security.spf.summary],
    ["DMARC", report.security.dmarc.status, report.security.dmarc.summary],
    ["DKIM", report.security.dkim.status, report.security.dkim.summary],
    ["DNSSEC", report.security.dnssec.status, report.security.dnssec.summary],
    report.security.mta_sts
      ? ["MTA-STS", report.security.mta_sts.status, report.security.mta_sts.summary]
      : null,
    report.security.dane
      ? ["DANE / TLSA", report.security.dane.status, report.security.dane.summary]
      : null,
  ].filter((x): x is [string, string, string] => x !== null);

  const logoImg =
    branding.logoDataUrl && branding.logoDataUrl.startsWith("data:image/")
      ? `<img src="${branding.logoDataUrl}" alt="Logo" class="logo" />`
      : "";

  const generatedDate = new Date().toLocaleDateString(undefined, {
    year: "numeric",
    month: "long",
    day: "numeric",
  });

  const categoryCards = categories
    .map(([cat, val]) => {
      const pct = val.max > 0 ? Math.round((val.pts / val.max) * 100) : 100;
      const barCol = pct >= 85 ? "#059669" : pct >= 60 ? "#d97706" : "#e11d48";
      return `<div class="cat-card">
        <div class="cat-head"><span>${escapeHtml(cat)}</span><span class="mono">${val.pts}/${val.max}</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${barCol}"></div></div>
      </div>`;
    })
    .join("\n");

  const healthCheckRows = h.checks
    .map(
      (chk) => `<tr>
        <td>${escapeHtml(chk.category)}</td>
        <td><strong>${escapeHtml(chk.title)}</strong></td>
        <td><span class="pill pill-${escapeHtml(chk.status)}">${escapeHtml(chk.status)}</span></td>
        <td>${escapeHtml(chk.detail)}</td>
        <td class="mono">${chk.points}/${chk.max_points}</td>
      </tr>`,
    )
    .join("\n");

  const openPortRows =
    openPorts.length === 0
      ? `<tr><td colspan="6" style="color:#64748b;">No open TCP ports detected across ${report.ports.total_checked} probed services.</td></tr>`
      : openPorts
          .map(
            (p) => `<tr>
          <td class="mono"><strong>${p.port}/tcp</strong></td>
          <td>${escapeHtml(p.service)}</td>
          <td>${escapeHtml(p.category)}</td>
          <td><span class="pill pill-risk-${escapeHtml(p.risk_level)}">${escapeHtml(p.risk_level)}</span></td>
          <td class="mono">${p.latency_ms}ms</td>
          <td class="mono">${escapeHtml(p.banner || p.note || "—")}</td>
        </tr>`,
          )
          .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(report.domain)} — Executive Domain Audit</title>
<style>
  @page { size: letter; margin: 14mm 15mm; }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    color: #0f172a; background: #ffffff; line-height: 1.5; font-size: 12.5px;
  }
  .page { max-width: 920px; margin: 0 auto; padding: 28px 32px; }
  .hero {
    border-top: 5px solid ${accent};
    border-bottom: 1px solid #e2e8f0;
    padding: 18px 0 20px;
    display: flex; justify-content: space-between; align-items: flex-start; gap: 20px;
  }
  .brand { display: flex; align-items: center; gap: 14px; }
  .logo { max-height: 48px; max-width: 140px; object-fit: contain; }
  .agency { font-size: 16px; font-weight: 700; color: #0f172a; }
  .tagline { font-size: 11.5px; color: #64748b; }
  .meta-right { text-align: right; font-size: 11px; color: #475569; }
  .domain-title { margin: 20px 0 6px; font-size: 24px; font-weight: 800; letter-spacing: -0.02em; }
  .client-line { font-size: 12px; color: #475569; margin-bottom: 16px; }
  .exec-box {
    background: #f8fafc; border: 1px solid #e2e8f0; border-left: 4px solid ${accent};
    border-radius: 8px; padding: 14px 16px; margin-bottom: 18px;
    display: flex; align-items: center; gap: 20px;
  }
  .grade-badge {
    min-width: 72px; height: 72px; border-radius: 14px;
    background: ${gradeColor}15; border: 2px solid ${gradeColor};
    color: ${gradeColor}; display: flex; flex-direction: column; align-items: center; justify-content: center;
  }
  .grade-letter { font-size: 28px; font-weight: 800; line-height: 1; }
  .grade-score { font-size: 11px; font-weight: 700; margin-top: 3px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; background: #fff; }
  .kpi-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; }
  .kpi-val { font-size: 15px; font-weight: 700; margin-top: 3px; color: #0f172a; }
  .kpi-sub { font-size: 10.5px; color: #64748b; margin-top: 2px; }
  .cat-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 14px; }
  .cat-card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 10px; background: #f8fafc; }
  .cat-head { display: flex; justify-content: space-between; align-items: baseline; gap: 4px; font-size: 10px; font-weight: 600; margin-bottom: 5px; }
  .cat-head .mono { white-space: nowrap; flex-shrink: 0; font-size: 10px; }
  .bar-track { height: 5px; border-radius: 999px; background: #e2e8f0; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  h2 {
    font-size: 14px; font-weight: 700; color: #0f172a;
    border-bottom: 2px solid #f1f5f9; padding-bottom: 6px; margin: 22px 0 10px;
    page-break-after: avoid;
  }
  table { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 11.5px; }
  th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; color: #334155; font-size: 10.5px; text-transform: uppercase; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; word-break: break-word; }
  .pill { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 9.5px; font-weight: 700; text-transform: uppercase; }
  .pill-pass, .pill-ok, .pill-risk-normal { background: #dcfce7; color: #166534; }
  .pill-warn, .pill-medium, .pill-risk-caution { background: #fef3c7; color: #92400e; }
  .pill-fail, .pill-missing, .pill-unsigned, .pill-critical, .pill-high, .pill-risk-high { background: #fee2e2; color: #991b1b; }
  .pill-low, .pill-info { background: #e0f2fe; color: #0369a1; }
  .card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; margin-bottom: 10px; break-inside: avoid; }
  .card-title { font-weight: 700; font-size: 12.5px; margin-bottom: 4px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  pre { background: #0f172a; color: #f8fafc; padding: 8px 10px; border-radius: 6px; font-size: 10.5px; overflow-x: auto; white-space: pre-wrap; margin: 6px 0 0; }
  .muted-note { background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 8px; padding: 10px 12px; font-size: 11.5px; color: #64748b; }
  .footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 10.5px; color: #64748b; display: flex; justify-content: space-between; }
  @media print { .page { padding: 0; max-width: none; } }
</style>
</head>
<body>
<div class="page">
  <div class="hero">
    <div class="brand">
      ${logoImg}
      <div>
        <div class="agency">${escapeHtml(branding.agencyName || "Domain Audit Report")}</div>
        ${branding.agencyTagline ? `<div class="tagline">${escapeHtml(branding.agencyTagline)}</div>` : ""}
      </div>
    </div>
    <div class="meta-right">
      <div><strong>Date:</strong> ${escapeHtml(generatedDate)}</div>
      ${branding.clientName ? `<div><strong>Prepared for:</strong> ${escapeHtml(branding.clientName)}</div>` : ""}
      ${branding.agencyWebsite ? `<div>${escapeHtml(branding.agencyWebsite)}</div>` : ""}
    </div>
  </div>

  <div class="domain-title">${escapeHtml(report.domain)}</div>
  <div class="client-line">${escapeHtml(branding.executiveNotes)}</div>

  <div class="exec-box">
    <div class="grade-badge">
      <div class="grade-letter">${escapeHtml(h.grade)}</div>
      <div class="grade-score">${h.score}/100</div>
    </div>
    <div>
      <div style="font-weight:700;font-size:14px;">Overall Posture: ${escapeHtml(h.overall_status.toUpperCase())}</div>
      <div style="color:#334155;margin-top:3px;">${escapeHtml(h.summary)}</div>
      <div style="color:#64748b;font-size:11px;margin-top:4px;">Spam / DNSBL Status: ${escapeHtml(h.spam_summary)}${h.checked_ips.length > 0 ? ` · Checked IPs: ${escapeHtml(h.checked_ips.join(", "))}` : ""}</div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Domain Health</div>
      <div class="kpi-val">${escapeHtml(h.grade)} · ${h.score}/100</div>
      <div class="kpi-sub">${h.checks.filter((c) => c.status === "pass").length}/${h.checks.length} checks passing</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">SSL / TLS</div>
      <div class="kpi-val">${report.tls.days_remaining != null ? `${report.tls.days_remaining} days left` : report.tls.status}</div>
      <div class="kpi-sub">${escapeHtml(report.tls.protocol_version ?? "N/A")} · Host ${report.tls.hostname_match ? "match" : "check"}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Domain Expiry</div>
      <div class="kpi-val">${report.whois.days_until_expiry != null ? `${report.whois.days_until_expiry} days left` : report.whois.expiry_date || "N/A"}</div>
      <div class="kpi-sub">${escapeHtml(report.whois.registrar ?? "Registrar unknown")}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Open Ports</div>
      <div class="kpi-val">${report.ports.open_count} open / ${report.ports.total_checked}</div>
      <div class="kpi-sub">${escapeHtml(report.ports.target_ip ?? "No IP resolved")}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Social Media Score</div>
      <div class="kpi-val">${social ? `${escapeHtml(social.grade)} · ${social.score}/100` : "Not Scanned"}</div>
      <div class="kpi-sub">${social ? `OG ${social.ogScore}/${social.ogMax} · X ${social.twitterScore}/${social.twitterMax}` : "Open SEO & Social tab"}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">SEO &amp; HTTP</div>
      <div class="kpi-val">${seoReport && !seoReport.error ? `${escapeHtml(seoReport.grade)} · ${seoReport.score}/100` : report.website.http_status ? `HTTP ${report.website.http_status}` : "N/A"}</div>
      <div class="kpi-sub">${report.website.http3_supported ? "HTTP/3 enabled" : `DNSSEC ${report.security.dnssec.status}`}</div>
    </div>
    ${
      branding.includeReputation && reputationReport
        ? `<div class="kpi">
      <div class="kpi-label">Threat Reputation</div>
      <div class="kpi-val">${escapeHtml(reputationReport.grade)} · ${reputationReport.score}/100</div>
      <div class="kpi-sub">${escapeHtml(reputationReport.verdict)} · ${activeByokCount > 0 ? `${activeByokCount} BYOK API${activeByokCount === 1 ? "" : "s"}` : "Protective DNS + Feeds"}</div>
    </div>`
        : ""
    }
  </div>

  ${
    branding.includeHealthBreakdown
      ? `<h2>All Health Metrics &amp; Scorecard (${h.checks.length} checks)</h2>
  <div class="cat-grid">${categoryCards}</div>
  <table>
    <thead><tr><th>Category</th><th>Check</th><th>Status</th><th>Finding</th><th>Score</th></tr></thead>
    <tbody>${healthCheckRows}</tbody>
  </table>`
      : ""
  }

  ${
    branding.includePorts
      ? `<h2>Open Ports &amp; Attack Surface (${escapeHtml(report.ports.target_ip ?? report.domain)} · ${report.ports.open_count} open, ${report.ports.closed_count} closed, ${report.ports.filtered_count} filtered)</h2>
  <table>
    <thead><tr><th>Port</th><th>Service</th><th>Category</th><th>Risk</th><th>Latency</th><th>Banner / Notes</th></tr></thead>
    <tbody>${openPortRows}</tbody>
  </table>`
      : ""
  }

  ${
    branding.includeSecurity
      ? `<h2>Email Authentication &amp; Domain Security</h2>
  <table>
    <thead><tr><th>Control</th><th>Status</th><th>Summary</th></tr></thead>
    <tbody>
      ${securityItems
        .map(
          ([label, st, sum]) => `<tr>
        <td><strong>${escapeHtml(label)}</strong></td>
        <td><span class="pill pill-${escapeHtml(st)}">${escapeHtml(st)}</span></td>
        <td>${escapeHtml(sum)}</td>
      </tr>`,
        )
        .join("\n")}
    </tbody>
  </table>`
      : ""
  }

  ${
    branding.includeReputation && reputationReport
      ? renderReputationHtmlSection(reputationReport, "client")
      : ""
  }

  ${
    branding.includeTls
      ? `<h2>SSL/TLS &amp; Network Infrastructure</h2>
  <table>
    <tbody>
      <tr><th>TLS Protocol &amp; Cipher</th><td class="mono">${escapeHtml(report.tls.protocol_version ?? "N/A")} · ${escapeHtml(report.tls.cipher_suite ?? "N/A")}</td></tr>
      <tr><th>Certificate Issuer / CN</th><td>${escapeHtml(report.tls.certificates[0]?.issuer_org ?? report.tls.certificates[0]?.issuer ?? "N/A")} (${escapeHtml(report.tls.certificates[0]?.common_name ?? report.domain)})</td></tr>
      <tr><th>Registrar &amp; Nameservers</th><td>${escapeHtml(report.whois.registrar ?? "N/A")} · ${escapeHtml(report.whois.name_servers.join(", ") || "N/A")}</td></tr>
      <tr><th>CDN / RPKI &amp; Subdomains</th><td>${escapeHtml(report.network.cdn_detected ?? "Direct / None")} · ${report.subdomains.total_found} subdomains (${report.subdomains.live_count} live)</td></tr>
    </tbody>
  </table>`
      : ""
  }

  ${
    branding.includeSeo
      ? social && seoReport && !seoReport.error
        ? `<h2>Social Media &amp; SEO Scoring (Social: ${escapeHtml(social.grade)} ${social.score}/100 · SEO: ${escapeHtml(seoReport.grade)} ${seoReport.score}/100)</h2>
  <table>
    <thead><tr><th>Meta / Social Tag</th><th>Status</th><th>Value</th><th>Guidance</th></tr></thead>
    <tbody>
      ${social.checks
        .map(
          (c) => `<tr>
        <td class="mono"><strong>${escapeHtml(c.tag)}</strong></td>
        <td><span class="pill ${c.present ? "pill-pass" : "pill-fail"}">${c.present ? "present" : "missing"}</span></td>
        <td class="mono">${escapeHtml(c.value ? c.value.slice(0, 68) : "—")}</td>
        <td>${escapeHtml(c.tip)}</td>
      </tr>`,
        )
        .join("\n")}
    </tbody>
  </table>
  <table>
    <tbody>
      <tr><th>Page Title (${seoReport.title_length} chars)</th><td>${escapeHtml(seoReport.title ?? "Missing")}</td></tr>
      <tr><th>Meta Description (${seoReport.description_length} chars)</th><td>${escapeHtml(seoReport.description ?? "Missing")}</td></tr>
      <tr><th>Canonical &amp; Headings</th><td>Canonical: ${escapeHtml(seoReport.canonical_url ?? "Missing")} · H1: ${seoReport.h1_texts.length} · H2: ${seoReport.h2_count} · Missing Image Alts: ${seoReport.missing_alt_count}</td></tr>
      <tr><th>Structured Data &amp; Sitemap</th><td>JSON-LD: ${escapeHtml(seoReport.json_ld_blocks.map((b) => b.schema_type ?? "Block").join(", ") || "None")} · Sitemap: ${seoReport.sitemap_found ? `${seoReport.sitemap_url_count} URLs` : "Not found"}</td></tr>
    </tbody>
  </table>`
        : `<h2>Social Media &amp; SEO Scoring</h2>
  <div class="muted-note">SEO &amp; Social scan was not available for this domain snapshot. Click <strong>Refresh SEO &amp; Social</strong> in the left sidebar or open the SEO &amp; Social tab to include Open Graph &amp; X/Twitter scoring.</div>`
      : ""
  }

  ${
    branding.includePerformance && perfReport && !perfReport.error
      ? `<h2>Performance &amp; Core Web Vitals (${escapeHtml(perfReport.grade)} · ${perfReport.score}/100)</h2>
  <table>
    <tbody>
      <tr><th>TTFB &amp; Document Size</th><td>${perfReport.ttfb_ms}ms TTFB (${perfReport.total_fetch_ms}ms total, ${escapeHtml(perfReport.http_version)}) · ${(perfReport.html_bytes / 1024).toFixed(1)} KB (${escapeHtml(perfReport.html_encoding ?? "uncompressed")})</td></tr>
      <tr><th>Sampled Assets &amp; Blocking</th><td>${perfReport.assets.length} sampled assets (${(perfReport.total_sampled_asset_bytes / 1024).toFixed(1)} KB) · ${perfReport.blocking_script_count} blocking script(s) · ${perfReport.images_missing_dimensions} image(s) missing W/H</td></tr>
      ${
        perfReport.pagespeed && !perfReport.pagespeed.error
          ? `<tr><th>Google PageSpeed (Mobile)</th><td>Perf ${perfReport.pagespeed.performance_score ?? "—"} · A11y ${perfReport.pagespeed.accessibility_score ?? "—"} · Best Practices ${perfReport.pagespeed.best_practices_score ?? "—"} · SEO ${perfReport.pagespeed.seo_score ?? "—"} · LCP ${perfReport.pagespeed.lcp_ms != null ? `${(perfReport.pagespeed.lcp_ms / 1000).toFixed(2)}s` : "—"}</td></tr>`
          : ""
      }
    </tbody>
  </table>`
      : ""
  }

  ${
    branding.includeDnsSummary && recordRows
      ? `<h2>DNS Records Snapshot (${escapeHtml(primaryResolver?.label ?? "Primary Resolver")})</h2>
  <table>
    <thead><tr><th>Type</th><th>Value(s)</th><th>TTL</th></tr></thead>
    <tbody>${recordRows}</tbody>
  </table>
  <h2>Infrastructure Topology Overview</h2>
  <div style="margin:8px 0 14px;border:1px solid #e2e8f0;border-radius:8px;padding:10px;background:#ffffff;">
    ${renderTopologyMiniSvg(report)}
  </div>`
      : ""
  }

  ${
    complianceReport && !complianceReport.error
      ? `<h2>Site Compliance: Accessibility, Privacy, SRI &amp; CSP (${escapeHtml(complianceReport.overall_grade)} · ${complianceReport.overall_score}/100)</h2>
  <table>
    <tbody>
      <tr><th>Accessibility (WCAG 2.1 AA)</th><td><strong>${escapeHtml(complianceReport.accessibility.grade)} (${complianceReport.accessibility.score}/100)</strong> · Missing alt: ${complianceReport.accessibility.images_missing_alt}/${complianceReport.accessibility.images_total} · Unlabeled inputs: ${complianceReport.accessibility.inputs_missing_label} · Skip/Main landmark: ${complianceReport.accessibility.has_main_landmark ? "Yes" : "No"}</td></tr>
      <tr><th>Privacy &amp; Trackers</th><td><strong>${escapeHtml(complianceReport.privacy.grade)} (${complianceReport.privacy.score}/100)</strong> · ${complianceReport.privacy.trackers.length} tracker(s) (${escapeHtml(complianceReport.privacy.trackers.map((t) => t.name).join(", ") || "None")}) · CMP: ${escapeHtml(complianceReport.privacy.cmp_detected ?? "Not detected")}</td></tr>
      <tr><th>SRI &amp; Outdated Libraries</th><td><strong>${escapeHtml(complianceReport.sri.grade)} (${complianceReport.sri.score}/100)</strong> · ${complianceReport.sri.missing_sri_count} missing SRI of ${complianceReport.sri.external_count} third-party assets · Outdated libs: ${complianceReport.sri.outdated_count}</td></tr>
      <tr><th>Content-Security-Policy</th><td><strong>${escapeHtml(complianceReport.csp.grade)} (${complianceReport.csp.score}/100)</strong> · ${complianceReport.csp.raw_header ? "Active CSP header" : "Missing enforcing CSP header"}</td></tr>
    </tbody>
  </table>`
      : ""
  }

  ${
    crawlReport && !crawlReport.error
      ? `<h2>Link &amp; Redirect Spider (${escapeHtml(crawlReport.grade)} · ${crawlReport.score}/100)</h2>
  <table>
    <tbody>
      <tr><th>Checked Links (${crawlReport.total_checked})</th><td>${crawlReport.ok_count} OK · ${crawlReport.redirect_count} Redirect(s) · ${crawlReport.broken_count} Broken · ${crawlReport.mixed_content_count} Mixed Content</td></tr>
    </tbody>
  </table>`
      : ""
  }

  ${
    branding.includeRemediation
      ? `<h2>How to Improve — Prioritized Recommendations (${suggestions.length})</h2>
  ${
    suggestions.length === 0
      ? `<div class="card">All automated health, port, and social checks passed cleanly.</div>`
      : suggestions
          .map(
            (chk, idx) => `<div class="card">
        <div class="card-title">
          <span class="pill pill-${escapeHtml(chk.severity)}">${escapeHtml(chk.severity)}</span>
          <span class="pill pill-info">${escapeHtml(chk.category)}</span>
          <span>${idx + 1}. ${escapeHtml(chk.title)}</span>
          ${chk.recoverablePoints ? `<span class="mono" style="margin-left:auto;color:${accent};font-size:11px;">+${chk.recoverablePoints} pts</span>` : ""}
        </div>
        <p style="margin:4px 0;color:#334155;">${escapeHtml(chk.detail)}</p>
        ${chk.why ? `<p style="margin:2px 0 4px;color:#475569;font-size:11.5px;"><strong>Why it matters:</strong> ${escapeHtml(chk.why)}</p>` : ""}
        ${chk.steps.length > 0 ? `<ol style="margin:6px 0 6px 18px;padding:0;">${chk.steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ol>` : ""}
        ${chk.snippet ? `<pre>${escapeHtml(chk.snippet)}</pre>` : ""}
      </div>`,
          )
          .join("\n")
  }
  <div class="card">
    <div class="card-title">Detected DNS Provider Notes: ${escapeHtml(provider.name)}</div>
    <ul style="margin:6px 0 0 18px;padding:0;">
      ${provider.tips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
    </ul>
  </div>`
      : ""
  }

  <div class="footer">
    <span>Generated for ${escapeHtml(report.domain)}</span>
    <span>${escapeHtml(branding.agencyName || "Domain Tools")}</span>
  </div>
</div>
</body>
</html>`;
}

export function formatBeforeAfterProgressHtml(
  domain: string,
  before: AuditSnapshotRecord,
  after: AuditSnapshotRecord,
  branding: ClientReportBranding,
): string {
  const accent = /^#[0-9a-fA-F]{6}$/.test(branding.accentColor)
    ? branding.accentColor
    : "#0284c7";
  const fmtDelta = (a: number | null, b: number | null) => {
    if (a == null || b == null) return "—";
    const diff = b - a;
    return diff > 0 ? `+${diff} pts` : diff < 0 ? `${diff} pts` : "No change";
  };

  const rows: [string, number | null, number | null][] = [
    ["Overall Domain Health", before.health_score, after.health_score],
    ["Social Media Score", before.social_score, after.social_score],
    ["SEO Score", before.seo_score, after.seo_score],
    ["Performance Score", before.perf_score, after.perf_score],
    ["Accessibility (WCAG)", before.a11y_score, after.a11y_score],
    ["Privacy & Compliance", before.privacy_score, after.privacy_score],
  ];

  const healthDelta = after.health_score - before.health_score;
  const deltaBadge =
    healthDelta >= 0 ? `+${healthDelta} pts improvement` : `${healthDelta} pts change`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(domain)} — Before vs. After Remediation Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; background: #fff; line-height: 1.5; font-size: 13px; }
  .page { max-width: 860px; margin: 0 auto; border-top: 5px solid ${accent}; padding-top: 18px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin: 18px 0; }
  .card { border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px; background: #f8fafc; }
  .lbl { font-size: 10.5px; text-transform: uppercase; color: #64748b; }
  .val { font-size: 22px; font-weight: 800; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 16px; }
  th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }
</style>
</head>
<body>
<div class="page">
  <div style="font-weight:700;color:${accent};font-size:13px;">${escapeHtml(branding.agencyName)}</div>
  <h1>Before vs. After Progress Report: ${escapeHtml(domain)}</h1>
  <div style="color:#64748b;font-size:12px;">Baseline: ${escapeHtml(new Date(before.captured_at).toLocaleString())} → Current: ${escapeHtml(new Date(after.captured_at).toLocaleString())}</div>
  <div class="grid">
    <div class="card"><div class="lbl">Baseline Grade</div><div class="val">${escapeHtml(before.health_grade)} · ${before.health_score}/100</div></div>
    <div class="card"><div class="lbl">Current Grade</div><div class="val">${escapeHtml(after.health_grade)} · ${after.health_score}/100</div></div>
    <div class="card"><div class="lbl">Net Progress</div><div class="val" style="color:${healthDelta >= 0 ? "#059669" : "#e11d48"}">${escapeHtml(deltaBadge)}</div></div>
  </div>
  <table>
    <thead><tr><th>Metric</th><th>Before</th><th>After</th><th>Delta</th></tr></thead>
    <tbody>
      ${rows
        .map(
          ([label, bVal, aVal]) => `<tr>
        <td><strong>${escapeHtml(label)}</strong></td>
        <td>${bVal != null ? `${bVal}/100` : "—"}</td>
        <td>${aVal != null ? `${aVal}/100` : "—"}</td>
        <td><strong>${escapeHtml(fmtDelta(bVal, aVal))}</strong></td>
      </tr>`,
        )
        .join("\n")}
      <tr>
        <td><strong>Open Ports</strong></td>
        <td>${before.open_ports_count}</td>
        <td>${after.open_ports_count}</td>
        <td>${after.open_ports_count - before.open_ports_count === 0 ? "No change" : `${after.open_ports_count - before.open_ports_count} ports`}</td>
      </tr>
    </tbody>
  </table>
</div>
</body>
</html>`;
}

export function formatPortfolioExecutiveHtml(
  portfolioName: string,
  clientName: string,
  results: BulkDomainResult[],
  branding: ClientReportBranding,
): string {
  const accent = /^#[0-9a-fA-F]{6}$/.test(branding.accentColor)
    ? branding.accentColor
    : "#0284c7";
  const healthy = results.filter((r) => r.status === "healthy").length;
  const caution = results.filter((r) => r.status === "caution").length;
  const issues = results.length - healthy - caution;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(portfolioName)} — Client Portfolio Rollup</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; background: #fff; font-size: 12px; line-height: 1.5; }
  .page { max-width: 960px; margin: 0 auto; border-top: 5px solid ${accent}; padding-top: 18px; }
  h1 { margin: 0 0 4px; font-size: 22px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 16px 0 20px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .lbl { font-size: 10px; text-transform: uppercase; color: #64748b; }
  .val { font-size: 20px; font-weight: 800; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f1f5f9; font-size: 10.5px; text-transform: uppercase; color: #475569; }
</style>
</head>
<body>
<div class="page">
  <div style="font-weight:700;color:${accent};">${escapeHtml(branding.agencyName)}</div>
  <h1>Portfolio Rollup: ${escapeHtml(portfolioName)}</h1>
  <div style="color:#64748b;">Client: ${escapeHtml(clientName || "—")} · Generated: ${escapeHtml(new Date().toLocaleString())}</div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Domains Audited</div><div class="val">${results.length}</div></div>
    <div class="kpi"><div class="lbl">Healthy</div><div class="val" style="color:#059669">${healthy}</div></div>
    <div class="kpi"><div class="lbl">Caution</div><div class="val" style="color:#d97706">${caution}</div></div>
    <div class="kpi"><div class="lbl">Needs Attention</div><div class="val" style="color:#e11d48">${issues}</div></div>
  </div>
  <table>
    <thead><tr><th>Domain</th><th>Status</th><th>HTTP</th><th>SSL Days Left</th><th>Domain Expiry</th><th>SPF / DMARC / DNSSEC</th></tr></thead>
    <tbody>
      ${results
        .map(
          (r) => `<tr>
        <td><strong>${escapeHtml(r.domain)}</strong></td>
        <td>${escapeHtml(r.status.toUpperCase())}</td>
        <td>${r.http_status ?? "—"}</td>
        <td>${r.ssl_days_remaining != null ? `${r.ssl_days_remaining}d` : r.ssl_valid ? "Valid" : "—"}</td>
        <td>${r.domain_days_remaining != null ? `${r.domain_days_remaining}d` : escapeHtml(r.domain_expiry_date ?? "—")}</td>
        <td>${escapeHtml(r.spf_status)} / ${escapeHtml(r.dmarc_status)} / ${escapeHtml(r.dnssec_status)}</td>
      </tr>`,
        )
        .join("\n")}
    </tbody>
  </table>
</div>
</body>
</html>`;
}

export function renderTopologyMiniSvg(report: DnsQueryReport): string {
  const firstOk =
    report.resolvers.find((r) => r.status === "ok") ?? report.resolvers[0];
  const byType = new Map<string, string[]>();
  for (const res of firstOk?.results ?? []) {
    byType.set(
      res.record_type,
      res.records.map((r) => r.value),
    );
  }
  const nsList = (byType.get("NS") ?? []).slice(0, 2);
  const aList = (byType.get("A") ?? []).slice(0, 2);
  const mxList = (byType.get("MX") ?? []).slice(0, 2);
  const ips = report.network.ips.slice(0, 2);

  const box = (
    x: number,
    y: number,
    w: number,
    h: number,
    title: string,
    sub: string,
    stroke = "#0284c7",
  ) =>
    `<g>
      <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="7" fill="#f8fafc" stroke="${stroke}" stroke-width="1.4" />
      <text x="${x + 10}" y="${y + 18}" font-size="10.5" font-weight="700" fill="#0f172a" font-family="ui-sans-serif, system-ui, sans-serif">${escapeHtml(title)}</text>
      <text x="${x + 10}" y="${y + 33}" font-size="9.5" fill="#475569" font-family="ui-monospace, monospace">${escapeHtml(sub)}</text>
    </g>`;

  const domainSub = `${report.whois.registrar ?? "Registrar N/A"} · ${report.health.grade} (${report.health.score}/100)`;
  const nsSub = nsList.length > 0 ? nsList.join(", ") : "No NS records";
  const webSub =
    aList.length > 0
      ? `${aList[0]}${ips[0]?.provider_name ? ` (${ips[0].provider_name})` : report.network.cdn_detected ? ` (${report.network.cdn_detected})` : ""}`
      : "No A record";
  const mailSub =
    mxList.length > 0
      ? `${mxList[0]} · DMARC: ${report.security.dmarc.status}`
      : `No MX · SPF: ${report.security.spf.status}`;
  const tlsValid = report.tls.status === "ok" && report.tls.chain_valid;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 740 185" style="width:100%;height:auto;display:block;">
    <line x1="190" y1="92" x2="265" y2="42" stroke="#94a3b8" stroke-width="1.3" />
    <line x1="190" y1="92" x2="265" y2="142" stroke="#94a3b8" stroke-width="1.3" />
    <line x1="465" y1="42" x2="520" y2="42" stroke="#94a3b8" stroke-width="1.3" />
    <line x1="465" y1="142" x2="520" y2="142" stroke="#94a3b8" stroke-width="1.3" />
    ${box(10, 68, 180, 48, report.domain.slice(0, 26), domainSub.slice(0, 30), "#0ea5e9")}
    ${box(265, 18, 200, 48, "Authoritative NS & DNSSEC", nsSub.slice(0, 32), report.security.dnssec.status === "pass" ? "#059669" : "#d97706")}
    ${box(265, 118, 200, 48, "Email & Transport", mailSub.slice(0, 32), report.security.dmarc.status === "pass" ? "#059669" : "#d97706")}
    ${box(520, 18, 210, 48, `Web Origin / TLS (${tlsValid ? "Valid" : "Warn"})`, webSub.slice(0, 34), tlsValid ? "#059669" : "#e11d48")}
    ${box(520, 118, 210, 48, `Ports & RBL (${report.ports.open_count} open)`, `${report.health.spam_status.toUpperCase()} · ${report.subdomains.total_found} sub(s)`, report.health.blacklists_listed > 0 ? "#e11d48" : "#0284c7")}
  </svg>`;
}

function filterSuggestionsByRoles(
  suggestions: ReportSuggestionItem[],
  roles?: SuggestionOwnerRole[],
): ReportSuggestionItem[] {
  if (!roles || roles.length === 0) return suggestions;
  const set = new Set(roles);
  return suggestions.filter((s) =>
    set.has(s.ownerRole ?? classifySuggestionRole(s.category)),
  );
}

export function formatTicketsAsGitHubMarkdown(
  domain: string,
  suggestions: ReportSuggestionItem[],
  roles?: SuggestionOwnerRole[],
): string {
  const filtered = filterSuggestionsByRoles(suggestions, roles);
  if (filtered.length === 0) {
    return `# ${domain} — No open remediation tickets for selected roles.\n`;
  }
  return [
    `# Remediation Action Tickets — ${domain} (${filtered.length} issues)`,
    "",
    ...filtered.map((s, idx) => {
      const role = s.ownerRole ?? classifySuggestionRole(s.category);
      const pts = s.recoverablePoints ? ` (+${s.recoverablePoints} pts)` : "";
      const steps = s.steps.map((st) => `- [ ] ${st}`).join("\n");
      const snip = s.snippet
        ? `\n\`\`\`\n${s.snippet}\n\`\`\`\n`
        : "";
      return `## [${s.severity.toUpperCase()}] #${idx + 1}: ${s.title}${pts}\n- **Owner:** \`${role}\` | **Category:** \`${s.category}\`\n- **Details:** ${s.detail}${s.why ? `\n- **Impact:** ${s.why}` : ""}\n\n### Remediation Checklist\n${steps}${snip}`;
    }),
  ].join("\n\n");
}

export function formatTicketsAsJiraMarkdown(
  domain: string,
  suggestions: ReportSuggestionItem[],
  roles?: SuggestionOwnerRole[],
): string {
  const filtered = filterSuggestionsByRoles(suggestions, roles);
  if (filtered.length === 0) {
    return `h2. ${domain} — All selected audit checks clean\n`;
  }
  return [
    `h1. Domain Remediation Plan — ${domain}`,
    "",
    ...filtered.map((s, idx) => {
      const role = s.ownerRole ?? classifySuggestionRole(s.category);
      const steps = s.steps.map((st) => `# ${st}`).join("\n");
      const snip = s.snippet ? `\n{code}\n${s.snippet}\n{code}\n` : "";
      return `h2. (${s.severity.toUpperCase()}) #${idx + 1}: ${s.title}\n*Owner:* ${role} | *Category:* ${s.category}\n*Description:* ${s.detail}\n\n${steps}${snip}`;
    }),
  ].join("\n\n");
}

export function formatTicketsAsLinearMarkdown(
  domain: string,
  suggestions: ReportSuggestionItem[],
  roles?: SuggestionOwnerRole[],
): string {
  const filtered = filterSuggestionsByRoles(suggestions, roles);
  const byRole = new Map<SuggestionOwnerRole, ReportSuggestionItem[]>();
  for (const s of filtered) {
    const role = s.ownerRole ?? classifySuggestionRole(s.category);
    const arr = byRole.get(role) ?? [];
    arr.push(s);
    byRole.set(role, arr);
  }
  const lines: string[] = [`# ${domain} — Remediation Sprint Backlog`, ""];
  for (const [role, list] of byRole.entries()) {
    lines.push(`## Team: ${role} (${list.length})`);
    for (const s of list) {
      lines.push(`### [${s.severity.toUpperCase()}] ${s.title}`);
      lines.push(s.detail);
      for (const st of s.steps) {
        lines.push(`- [ ] ${st}`);
      }
      if (s.snippet) {
        lines.push("```", s.snippet, "```");
      }
      lines.push("");
    }
  }
  return lines.join("\n");
}

export function formatActionPlanCsv(
  domain: string,
  suggestions: ReportSuggestionItem[],
  roles?: SuggestionOwnerRole[],
): string {
  const filtered = filterSuggestionsByRoles(suggestions, roles);
  const header = [
    "domain",
    "severity",
    "owner_role",
    "category",
    "title",
    "detail",
    "steps",
    "recoverable_points",
  ].join(",");
  const rows = filtered.map((s) =>
    [
      escapeCsvCell(domain),
      escapeCsvCell(s.severity),
      escapeCsvCell(s.ownerRole ?? classifySuggestionRole(s.category)),
      escapeCsvCell(s.category),
      escapeCsvCell(s.title),
      escapeCsvCell(s.detail),
      escapeCsvCell(s.steps.join(" | ")),
      escapeCsvCell(s.recoverablePoints ?? 0),
    ].join(","),
  );
  return [header, ...rows].join("\n") + "\n";
}
