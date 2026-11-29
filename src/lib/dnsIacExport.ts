import type { DnsQueryReport, DnsRecordItem, ResolverResult } from "../types/dns";

export interface DetectedDnsProvider {
  id:
    | "cloudflare"
    | "route53"
    | "godaddy"
    | "namecheap"
    | "google_cloud"
    | "azure"
    | "digitalocean"
    | "vercel"
    | "generic";
  name: string;
  nsMatch: string | null;
  consoleUrl: string;
  tips: string[];
}

function pickResolver(
  report: DnsQueryReport,
  resolverId?: string,
): ResolverResult | undefined {
  return (
    report.resolvers.find((r) => r.id === resolverId) ??
    report.resolvers.find((r) => r.status === "ok") ??
    report.resolvers[0]
  );
}

function collectRecords(
  report: DnsQueryReport,
  resolverId?: string,
): DnsRecordItem[] {
  const resolver = pickResolver(report, resolverId);
  if (!resolver) return [];
  const all: DnsRecordItem[] = [];
  for (const typeResult of resolver.results) {
    for (const rec of typeResult.records) {
      all.push(rec);
    }
  }
  return all;
}

export function detectDnsProvider(
  report: DnsQueryReport,
  resolverId?: string,
): DetectedDnsProvider {
  const resolver = pickResolver(report, resolverId);
  const nsRecords =
    resolver?.results.find((r) => r.record_type === "NS")?.records ?? [];
  const nsHost =
    nsRecords.map((r) => r.value.toLowerCase()).find(Boolean) ?? null;

  if (nsHost?.includes("cloudflare.com")) {
    return {
      id: "cloudflare",
      name: "Cloudflare DNS",
      nsMatch: nsHost,
      consoleUrl: "https://dash.cloudflare.com",
      tips: [
        "Keep MX, SPF, DKIM, and DMARC CNAME/TXT records DNS-only (grey cloud) — never proxied.",
        "Enter relative hostnames (`@` for apex, `_dmarc` rather than `_dmarc." +
          report.domain +
          "`).",
        "Cloudflare flattens apex CNAMEs automatically; enable DNSSEC with 1 click under DNS -> Settings and copy DS to your registrar.",
      ],
    };
  }
  if (nsHost && /awsdns-\d+\.(com|net|org|co\.uk)/i.test(nsHost)) {
    return {
      id: "route53",
      name: "Amazon Route 53",
      nsMatch: nsHost,
      consoleUrl: "https://console.aws.amazon.com/route53/v2/hostedzones",
      tips: [
        'Wrap TXT values in double quotes (`"v=spf1 ..."`) and split values >255 chars as `"part1" "part2"`.',
        "Route 53 expects fully-qualified names with or without trailing dot depending on console vs Terraform.",
        "Use Alias (A/AAAA) records for apex domains pointing to CloudFront, ALB, or S3 rather than CNAME.",
      ],
    };
  }
  if (nsHost?.includes("domaincontrol.com")) {
    return {
      id: "godaddy",
      name: "GoDaddy DNS",
      nsMatch: nsHost,
      consoleUrl: "https://dcc.godaddy.com/control/dns",
      tips: [
        "Use `@` for apex records and omit the domain suffix (e.g. `_dmarc`, not `_dmarc." +
          report.domain +
          "`).",
        "Remove enclosing quotes when pasting SPF/DMARC TXT strings into the GoDaddy web UI — GoDaddy adds quotes automatically.",
        "Minimum custom TTL is 600 seconds on standard GoDaddy DNS.",
      ],
    };
  }
  if (
    nsHost?.includes("registrar-servers.com") ||
    nsHost?.includes("namecheaphosting.com")
  ) {
    return {
      id: "namecheap",
      name: "Namecheap BasicDNS",
      nsMatch: nsHost,
      consoleUrl: "https://ap.www.namecheap.com/domains/list",
      tips: [
        "Set Host to `@` for apex records and `_dmarc` / `selector._domainkey` without the domain suffix.",
        "Do not wrap TXT values in extra quotes in Namecheap Advanced DNS.",
        "For apex HTTP redirects alongside custom hosts, prefer ALIAS over CNAME so MX/TXT records stay valid.",
      ],
    };
  }
  if (nsHost?.includes("googledomains.com") || nsHost?.includes("ns-cloud-")) {
    return {
      id: "google_cloud",
      name: "Google Cloud DNS",
      nsMatch: nsHost,
      consoleUrl: "https://console.cloud.google.com/net-services/dns/zones",
      tips: [
        "Cloud DNS stores each record set uniquely per (name, type); combine multiple TXT or MX values in one RRset.",
        "Split long DKIM TXT strings into 255-byte quoted chunks separated by spaces.",
      ],
    };
  }
  if (nsHost?.includes("azure-dns.")) {
    return {
      id: "azure",
      name: "Azure DNS",
      nsMatch: nsHost,
      consoleUrl: "https://portal.azure.com/#view/HubsExtension/BrowseResource/resourceType/Microsoft.Network%2FdnsZones",
      tips: [
        "Use `@` for apex record sets; TXT records support up to 1024 chars per string automatically segmented at 255 bytes.",
        "Keep NS and SOA at the zone apex untouched when importing via Terraform `azurerm_dns_*_record`.",
      ],
    };
  }
  if (nsHost?.includes("digitalocean.com")) {
    return {
      id: "digitalocean",
      name: "DigitalOcean DNS",
      nsMatch: nsHost,
      consoleUrl: "https://cloud.digitalocean.com/networking/domains",
      tips: [
        "Use `@` for root domain and end external CNAME/MX targets with a trailing dot in Terraform.",
        "Minimum TTL is 30 seconds.",
      ],
    };
  }
  if (nsHost?.includes("vercel-dns.com")) {
    return {
      id: "vercel",
      name: "Vercel DNS",
      nsMatch: nsHost,
      consoleUrl: "https://vercel.com/dashboard/domains",
      tips: [
        "Vercel manages apex ALIAS records for deployments automatically; add custom MX, SPF, and DMARC TXT records in Project Domains -> DNS Records.",
      ],
    };
  }

  return {
    id: "generic",
    name: nsHost ? `Authoritative NS (${nsHost})` : "Generic DNS Provider",
    nsMatch: nsHost,
    consoleUrl: "",
    tips: [
      "Verify whether your DNS provider expects relative (`@` / `_dmarc`) or FQDN hostnames before importing records.",
      "Double-check whether TXT quotes are added automatically by your DNS control panel.",
    ],
  };
}

function relativeSubdomainName(recordName: string, domain: string): string {
  const cleanName = recordName.replace(/\.$/, "").toLowerCase();
  const cleanDomain = domain.replace(/\.$/, "").toLowerCase();
  if (cleanName === cleanDomain || cleanName === "@") return "@";
  const suffix = `.${cleanDomain}`;
  if (cleanName.endsWith(suffix)) {
    return cleanName.slice(0, -suffix.length) || "@";
  }
  return cleanName || "@";
}

function escapeHclString(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function sanitizeTfResourceName(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!cleaned) return "rec";
  return /^[a-z_]/.test(cleaned) ? cleaned : `r_${cleaned}`;
}

function splitMxPriority(value: string): { priority: number; exchange: string } {
  const m = value.trim().match(/^(\d+)\s+(.+)$/);
  if (m) {
    return {
      priority: Number.parseInt(m[1], 10) || 10,
      exchange: m[2].replace(/\.$/, ""),
    };
  }
  return { priority: 10, exchange: value.trim().replace(/\.$/, "") };
}

export function formatAsCloudflareZone(
  report: DnsQueryReport,
  resolverId?: string,
): string {
  const records = collectRecords(report, resolverId);
  const lines: string[] = [
    `; Cloudflare DNS Zone Import File for ${report.domain}`,
    `; Generated by Domain Tools at ${report.queried_at}`,
    `; Ready for Cloudflare Dashboard -> DNS -> Records -> Import and Export`,
    "",
    `$ORIGIN ${report.domain}.`,
    `$TTL 300`,
    "",
  ];

  const supported = new Set([
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
    "CAA",
    "SRV",
    "NS",
  ]);
  for (const rec of records) {
    if (!supported.has(rec.record_type)) continue;
    const host = relativeSubdomainName(rec.name, report.domain).padEnd(24, " ");
    const ttl = String(Math.max(60, rec.ttl || 300)).padEnd(6, " ");
    const rtype = rec.record_type.padEnd(7, " ");
    const val =
      rec.record_type === "TXT"
        ? `"${escapeHclString(rec.value)}"`
        : rec.value;
    lines.push(`${host} ${ttl} IN ${rtype} ${val}`);
  }
  return lines.join("\n");
}

export function formatAsTerraformCloudflare(
  report: DnsQueryReport,
  resolverId?: string,
): string {
  const records = collectRecords(report, resolverId);
  const supported = new Set(["A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV"]);
  const lines: string[] = [
    `# Terraform configuration for Cloudflare DNS (${report.domain})`,
    `# Generated by Domain Tools (${report.queried_at})`,
    ``,
    `variable "cloudflare_zone_id" {`,
    `  type        = string`,
    `  description = "Cloudflare Zone ID for ${report.domain}"`,
    `}`,
    ``,
  ];

  const seenIds = new Map<string, number>();
  for (const rec of records) {
    if (!supported.has(rec.record_type)) continue;
    const sub = relativeSubdomainName(rec.name, report.domain);
    const baseId = sanitizeTfResourceName(
      `${rec.record_type}_${sub === "@" ? "apex" : sub}`,
    );
    const count = (seenIds.get(baseId) ?? 0) + 1;
    seenIds.set(baseId, count);
    const resId = count === 1 ? baseId : `${baseId}_${count}`;

    lines.push(`resource "cloudflare_record" "${resId}" {`);
    lines.push(`  zone_id = var.cloudflare_zone_id`);
    lines.push(`  name    = "${escapeHclString(sub)}"`);
    lines.push(`  type    = "${rec.record_type}"`);

    if (rec.record_type === "MX") {
      const mx = splitMxPriority(rec.value);
      lines.push(`  priority = ${mx.priority}`);
      lines.push(`  content  = "${escapeHclString(mx.exchange)}"`);
    } else if (rec.record_type === "CNAME") {
      lines.push(
        `  content = "${escapeHclString(rec.value.replace(/\.$/, ""))}"`,
      );
    } else {
      lines.push(`  content = "${escapeHclString(rec.value)}"`);
    }

    lines.push(`  ttl     = ${Math.max(60, rec.ttl || 300)}`);
    if (rec.record_type === "A" || rec.record_type === "AAAA" || rec.record_type === "CNAME") {
      lines.push(`  proxied = false`);
    }
    lines.push(`}`);
    lines.push(``);
  }

  return lines.join("\n");
}

export function formatAsTerraformRoute53(
  report: DnsQueryReport,
  resolverId?: string,
): string {
  const records = collectRecords(report, resolverId);
  const supported = new Set(["A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV"]);

  const grouped = new Map<
    string,
    { name: string; type: string; ttl: number; values: string[] }
  >();

  for (const rec of records) {
    if (!supported.has(rec.record_type)) continue;
    const fqdn = rec.name.replace(/\.$/, "");
    const key = `${fqdn}::${rec.record_type}`;
    const formatted =
      rec.record_type === "TXT"
        ? `"${escapeHclString(rec.value)}"`
        : rec.value;
    const existing = grouped.get(key);
    if (existing) {
      if (!existing.values.includes(formatted)) {
        existing.values.push(formatted);
      }
    } else {
      grouped.set(key, {
        name: fqdn,
        type: rec.record_type,
        ttl: Math.max(60, rec.ttl || 300),
        values: [formatted],
      });
    }
  }

  const lines: string[] = [
    `# Terraform configuration for AWS Route 53 (${report.domain})`,
    `# Generated by Domain Tools (${report.queried_at})`,
    ``,
    `variable "route53_zone_id" {`,
    `  type        = string`,
    `  description = "AWS Route 53 Hosted Zone ID for ${report.domain}"`,
    `}`,
    ``,
  ];

  const seenIds = new Map<string, number>();
  for (const grp of grouped.values()) {
    const sub = relativeSubdomainName(grp.name, report.domain);
    const baseId = sanitizeTfResourceName(
      `${grp.type}_${sub === "@" ? "apex" : sub}`,
    );
    const count = (seenIds.get(baseId) ?? 0) + 1;
    seenIds.set(baseId, count);
    const resId = count === 1 ? baseId : `${baseId}_${count}`;

    lines.push(`resource "aws_route53_record" "${resId}" {`);
    lines.push(`  zone_id = var.route53_zone_id`);
    lines.push(`  name    = "${escapeHclString(grp.name)}"`);
    lines.push(`  type    = "${grp.type}"`);
    lines.push(`  ttl     = ${grp.ttl}`);
    lines.push(`  records = [`);
    for (const v of grp.values) {
      lines.push(`    "${escapeHclString(v)}",`);
    }
    lines.push(`  ]`);
    lines.push(`}`);
    lines.push(``);
  }

  return lines.join("\n");
}
