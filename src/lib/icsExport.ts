import type { CachedDomainEntry } from "./domainCache";
import type { WatchlistEntry } from "./watchlist";

export interface RenewalEventItem {
  id: string;
  domain: string;
  kind: "domain" | "ssl";
  expiresAtMs: number;
  dateKey: string; // YYYY-MM-DD local
  daysRemaining: number;
  detail: string;
  source: "watchlist" | "cache";
}

function toLocalDateKey(ms: number): string {
  const d = new Date(ms);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export function collectRenewalItems(
  watchlistEntries: WatchlistEntry[],
  cachedEntries: CachedDomainEntry[],
): RenewalEventItem[] {
  const map = new Map<string, RenewalEventItem>();
  const nowMs = Date.now();
  const DAY_MS = 86_400_000;

  for (const w of watchlistEntries) {
    const snap = w.latest ?? w.baseline;
    if (!snap) continue;
    const baseMs = Date.parse(snap.capturedAt) || nowMs;

    if (snap.domainDaysRemaining != null) {
      const expMs = baseMs + snap.domainDaysRemaining * DAY_MS;
      const daysLeft = Math.round((expMs - nowMs) / DAY_MS);
      map.set(`${w.domain.toLowerCase()}|domain`, {
        id: `${w.domain}-domain`,
        domain: w.domain,
        kind: "domain",
        expiresAtMs: expMs,
        dateKey: toLocalDateKey(expMs),
        daysRemaining: daysLeft,
        detail: snap.registrar ? `Registrar: ${snap.registrar}` : "WHOIS Domain Renewal",
        source: "watchlist",
      });
    }

    if (snap.sslDaysRemaining != null) {
      const expMs = baseMs + snap.sslDaysRemaining * DAY_MS;
      const daysLeft = Math.round((expMs - nowMs) / DAY_MS);
      map.set(`${w.domain.toLowerCase()}|ssl`, {
        id: `${w.domain}-ssl`,
        domain: w.domain,
        kind: "ssl",
        expiresAtMs: expMs,
        dateKey: toLocalDateKey(expMs),
        daysRemaining: daysLeft,
        detail: snap.sslIssuer ? `Issuer: ${snap.sslIssuer}` : "TLS Certificate Expiry",
        source: "watchlist",
      });
    }
  }

  for (const c of cachedEntries) {
    const rep = c.report;
    const domLower = rep.domain.toLowerCase();
    const baseMs = Date.parse(rep.queried_at) || c.cachedAt || nowMs;

    if (!map.has(`${domLower}|domain`)) {
      let expMs: number | null = null;
      if (rep.whois.expiry_date) {
        const parsed = Date.parse(rep.whois.expiry_date);
        if (!Number.isNaN(parsed)) expMs = parsed;
      }
      if (expMs === null && rep.whois.days_until_expiry != null) {
        expMs = baseMs + rep.whois.days_until_expiry * DAY_MS;
      }
      if (expMs !== null) {
        map.set(`${domLower}|domain`, {
          id: `${rep.domain}-domain`,
          domain: rep.domain,
          kind: "domain",
          expiresAtMs: expMs,
          dateKey: toLocalDateKey(expMs),
          daysRemaining: Math.round((expMs - nowMs) / DAY_MS),
          detail: rep.whois.registrar
            ? `Registrar: ${rep.whois.registrar}`
            : "WHOIS Domain Renewal",
          source: "cache",
        });
      }
    }

    if (!map.has(`${domLower}|ssl`) && rep.tls.days_remaining != null) {
      const expMs = baseMs + rep.tls.days_remaining * DAY_MS;
      const issuer =
        rep.tls.certificates[0]?.issuer_org ||
        rep.tls.certificates[0]?.issuer ||
        "TLS Certificate";
      map.set(`${domLower}|ssl`, {
        id: `${rep.domain}-ssl`,
        domain: rep.domain,
        kind: "ssl",
        expiresAtMs: expMs,
        dateKey: toLocalDateKey(expMs),
        daysRemaining: Math.round((expMs - nowMs) / DAY_MS),
        detail: `Issuer: ${issuer}`,
        source: "cache",
      });
    }
  }

  return Array.from(map.values()).sort((a, b) => a.expiresAtMs - b.expiresAtMs);
}

function escapeIcsText(s: string): string {
  return s
    .replace(/\\/g, "\\\\")
    .replace(/;/g, "\\;")
    .replace(/,/g, "\\,")
    .replace(/\r?\n/g, "\\n");
}

function formatIcsUtcStamp(date: Date): string {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, "0");
  const d = String(date.getUTCDate()).padStart(2, "0");
  const h = String(date.getUTCHours()).padStart(2, "0");
  const min = String(date.getUTCMinutes()).padStart(2, "0");
  const sec = String(date.getUTCSeconds()).padStart(2, "0");
  return `${y}${m}${d}T${h}${min}${sec}Z`;
}

/** Generate RFC 5545 VCALENDAR (.ics) content for domain & SSL expiration events. */
export function generateRenewalsIcs(items: RenewalEventItem[]): string {
  const stamp = formatIcsUtcStamp(new Date());
  const lines: string[] = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Domain Tools//Renewal Calendar//EN",
    "CALSCALE:GREGORIAN",
    "METHOD:PUBLISH",
    "X-WR-CALNAME:Domain Tools Renewals",
  ];

  for (const item of items) {
    const dtStart = item.dateKey.replace(/-/g, "");
    const endDate = new Date(item.expiresAtMs + 86_400_000);
    const dtEnd = toLocalDateKey(endDate.getTime()).replace(/-/g, "");
    const summary =
      item.kind === "domain"
        ? `Domain Renewal: ${item.domain}`
        : `SSL Cert Expiry: ${item.domain}`;
    const uid = `${item.id}@domain-tools.local`;

    lines.push("BEGIN:VEVENT");
    lines.push(`UID:${escapeIcsText(uid)}`);
    lines.push(`DTSTAMP:${stamp}`);
    lines.push(`DTSTART;VALUE=DATE:${dtStart}`);
    lines.push(`DTEND;VALUE=DATE:${dtEnd}`);
    lines.push(`SUMMARY:${escapeIcsText(summary)}`);
    lines.push(
      `DESCRIPTION:${escapeIcsText(`${item.detail} (${item.daysRemaining} days remaining at export)`)}`,
    );
    lines.push("BEGIN:VALARM");
    lines.push("TRIGGER:-P14D");
    lines.push("ACTION:DISPLAY");
    lines.push(`DESCRIPTION:${escapeIcsText(`${summary} in 14 days`)}`);
    lines.push("END:VALARM");
    lines.push("BEGIN:VALARM");
    lines.push("TRIGGER:-P3D");
    lines.push("ACTION:DISPLAY");
    lines.push(`DESCRIPTION:${escapeIcsText(`${summary} in 3 days`)}`);
    lines.push("END:VALARM");
    lines.push("END:VEVENT");
  }

  lines.push("END:VCALENDAR");
  return lines.join("\r\n") + "\r\n";
}
