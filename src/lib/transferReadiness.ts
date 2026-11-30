import type { DnssecCheck, WhoisInfo } from "../types/dns";

export interface TransferCheckItem {
  id: string;
  title: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

export interface TransferReadinessReport {
  status: "ready" | "action_required" | "blocked";
  score: number;
  summary: string;
  checks: TransferCheckItem[];
}

export function evaluateTransferReadiness(
  whois: WhoisInfo,
  dnssec?: DnssecCheck | null,
  nsCount = 0,
): TransferReadinessReport {
  const checks: TransferCheckItem[] = [];
  let score = 100;
  let blocked = false;
  let actionRequired = false;

  const statusesLower = whois.statuses.map((s) => s.toLowerCase());
  const hasHold = statusesLower.some(
    (s) =>
      s.includes("clienthold") ||
      s.includes("serverhold") ||
      s.includes("redemptionperiod") ||
      s.includes("pendingdelete"),
  );
  const hasTransferProhibited = statusesLower.some(
    (s) =>
      s.includes("clienttransferprohibited") ||
      s.includes("servertransferprohibited"),
  );

  if (hasHold) {
    blocked = true;
    score -= 45;
    checks.push({
      id: "epp-hold",
      title: "Critical EPP Registry Status",
      status: "fail",
      detail:
        "Domain has a Hold, Redemption, or PendingDelete EPP status that blocks resolution or registrar transfer until resolved.",
    });
  } else {
    checks.push({
      id: "epp-hold",
      title: "No Blocking EPP Hold / Redemption Flags",
      status: "pass",
      detail: "No clientHold, serverHold, or redemption flags found.",
    });
  }

  if (hasTransferProhibited) {
    actionRequired = true;
    score -= 20;
    checks.push({
      id: "epp-lock",
      title: "Registrar Transfer Lock Active",
      status: "warn",
      detail:
        "EPP transfer lock (`clientTransferProhibited` / `serverTransferProhibited`) is enabled. Keep enabled normally for security, and unlock right before initiating a registrar transfer.",
    });
  } else {
    checks.push({
      id: "epp-lock",
      title: "Registrar Transfer Lock",
      status: "pass",
      detail:
        "Domain is currently unlocked (`transferProhibited` absent). Ready for EPP Auth-Code transfer — re-enable lock if no transfer is planned.",
    });
  }

  // 60-day ICANN creation age check
  if (whois.created_date) {
    const createdMs = Date.parse(whois.created_date);
    if (!Number.isNaN(createdMs)) {
      const ageDays = Math.floor((Date.now() - createdMs) / 86_400_000);
      if (ageDays < 60) {
        blocked = true;
        score -= 30;
        checks.push({
          id: "icann-60d",
          title: "ICANN 60-Day New Registration Lock",
          status: "fail",
          detail: `Domain is only ${ageDays} day(s) old. Most gTLDs cannot transfer between registrars until 60 days after registration.`,
        });
      } else {
        checks.push({
          id: "icann-60d",
          title: "Domain Age (>60 Days)",
          status: "pass",
          detail: `Registered ${ageDays} days ago — eligible for registrar transfer.`,
        });
      }
    }
  }

  // Expiration proximity check
  if (whois.days_until_expiry !== null) {
    if (whois.days_until_expiry < 0) {
      blocked = true;
      score -= 35;
      checks.push({
        id: "expiry",
        title: "Domain Expired",
        status: "fail",
        detail: `Domain expired ${Math.abs(whois.days_until_expiry)} day(s) ago. Renew before migrating registrars.`,
      });
    } else if (whois.days_until_expiry < 15) {
      actionRequired = true;
      score -= 20;
      checks.push({
        id: "expiry",
        title: "Near-Term Expiration (<15 Days)",
        status: "warn",
        detail: `Only ${whois.days_until_expiry} day(s) remaining until expiry — renew before initiating transfer to avoid timeout.`,
      });
    } else {
      checks.push({
        id: "expiry",
        title: "Expiration Buffer",
        status: "pass",
        detail: `${whois.days_until_expiry} day(s) remaining until expiry.`,
      });
    }
  }

  // DNSSEC DS check before nameserver / registrar migration
  if (dnssec) {
    const hasDs = dnssec.ds_records.length > 0 || dnssec.status === "pass";
    if (hasDs) {
      actionRequired = true;
      score -= 15;
      checks.push({
        id: "dnssec-ds",
        title: "DNSSEC DS Records Active",
        status: "warn",
        detail:
          "Active DS record(s) at parent TLD. Disable/remove DS at the old registrar before switching authoritative nameservers, or resolution will fail globally.",
      });
    } else {
      checks.push({
        id: "dnssec-ds",
        title: "DNSSEC Migration Clearance",
        status: "pass",
        detail:
          "No parent DS records found — authoritative nameservers can be switched without DNSSEC signature mismatch risk.",
      });
    }
  }

  // Nameserver redundancy check
  const effectiveNs = Math.max(nsCount, whois.name_servers.length);
  if (effectiveNs < 2) {
    actionRequired = true;
    score -= 10;
    checks.push({
      id: "ns-redundancy",
      title: "Nameserver Redundancy",
      status: "warn",
      detail: `Only ${effectiveNs} nameserver(s) listed. Publish at least 2 diverse authoritative nameservers before cutover.`,
    });
  } else {
    checks.push({
      id: "ns-redundancy",
      title: "Nameserver Redundancy",
      status: "pass",
      detail: `${effectiveNs} authoritative nameservers configured.`,
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const status: TransferReadinessReport["status"] = blocked
    ? "blocked"
    : actionRequired
      ? "action_required"
      : "ready";

  const summary =
    status === "ready"
      ? "All registrar lock, age, expiry, and DNSSEC transfer checks look clear."
      : status === "blocked"
        ? "One or more critical blockers prevent immediate registrar transfer."
        : "Transfer possible once highlighted prerequisites (unlock, DS removal, or renewal) are handled.";

  return { status, score: finalScore, summary, checks };
}
