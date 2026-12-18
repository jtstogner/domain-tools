import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AppUpdateInfo,
  AuditSnapshotInput,
  AuditSnapshotRecord,
  AuthoritativeAuditReport,
  BulkDomainResult,
  BulkIpScanReport,
  ChangeLedgerEntry,
  ChangeLedgerInput,
  CtHistoryReport,
  DmarcArchiveInput,
  DmarcArchiveRecord,
  DnsOnlyResult,
  DnsQueryReport,
  DnsTraceReport,
  DomainNoteInput,
  DomainNoteRecord,
  DomainReputationReport,
  EmailDeliverabilityAudit,
  GeoDnsReport,
  HttpWorkbenchReport,
  HttpWorkbenchRequest,
  IpDeepScanReport,
  LinkCrawlReport,
  LocalHostsSplitDnsReport,
  MonitorProbeRequest,
  MonitorProbeResult,
  PemDecodeReport,
  PerfHistoryPoint,
  PerformanceAuditReport,
  PortScanReport,
  ProviderCredentialSummary,
  ProviderZoneReport,
  PublicIpInfo,
  QueryRequest,
  RedirectReport,
  RobotsFetchResult,
  SecurityReport,
  SeoAuditReport,
  SiteComplianceReport,
  SmtpDeliverabilityReport,
  StagingComparisonReport,
  StandaloneDnsblReport,
  ThreatIntelKeySummary,
  ThreatIntelKeyTestResult,
  TldAvailabilityReport,
  TlsDeepAuditReport,
  TlsReport,
  TracerouteReport,
  TyposquatReport,
  UptimeHistoryReport,
  WebhookDispatchResult,
  WebhookEndpoint,
  WebhookEndpointInput,
  WellKnownPolicyReport,
} from "../types/dns";

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function queryDomain(request: QueryRequest): Promise<DnsQueryReport> {
  return invoke<DnsQueryReport>("query_domain", { request });
}

export async function scanPorts(
  target: string,
  customPorts?: number[],
): Promise<PortScanReport> {
  return invoke<PortScanReport>("scan_ports", {
    target,
    customPorts: customPorts && customPorts.length > 0 ? customPorts : null,
  });
}

export async function inspectTls(
  host: string,
  port = 443,
  starttls?: string | null,
): Promise<TlsReport> {
  return invoke<TlsReport>("inspect_tls", {
    host,
    port,
    starttls: starttls && starttls !== "auto" ? starttls : null,
  });
}

export async function traceRedirects(target: string): Promise<RedirectReport> {
  return invoke<RedirectReport>("trace_redirects", { target });
}

export async function runBulkCheck(domains: string[]): Promise<BulkDomainResult[]> {
  return invoke<BulkDomainResult[]>("run_bulk_check", { domains });
}

export async function pingEndpoint(
  request: MonitorProbeRequest,
): Promise<MonitorProbeResult> {
  return invoke<MonitorProbeResult>("ping_endpoint", { request });
}

export async function uptimeGetHistory(
  target: string,
  hours = 24,
): Promise<UptimeHistoryReport> {
  return invoke<UptimeHistoryReport>("uptime_get_history", { target, hours });
}

export async function uptimeListTargets(): Promise<string[]> {
  return invoke<string[]>("uptime_list_targets");
}

export async function uptimeClearHistory(target: string): Promise<void> {
  return invoke<void>("uptime_clear_history", { target });
}

export async function queryDnsOnly(
  domain: string,
  recordTypes: string[],
  resolverId: string,
  customResolver?: string | null,
): Promise<DnsOnlyResult> {
  return invoke<DnsOnlyResult>("query_dns_only", {
    domain,
    recordTypes,
    resolverId,
    customResolver: customResolver?.trim() || null,
  });
}

export async function probeSmtpDeliverability(
  domain: string,
): Promise<SmtpDeliverabilityReport> {
  return invoke<SmtpDeliverabilityReport>("probe_smtp_deliverability", { domain });
}

export async function runDnsTrace(
  domain: string,
  recordType?: string,
): Promise<DnsTraceReport> {
  return invoke<DnsTraceReport>("run_dns_trace", {
    domain,
    recordType: recordType || null,
  });
}

export async function fetchCtHistory(domain: string): Promise<CtHistoryReport> {
  return invoke<CtHistoryReport>("fetch_ct_history", { domain });
}

export async function scanTyposquats(domain: string): Promise<TyposquatReport> {
  return invoke<TyposquatReport>("scan_typosquats", { domain });
}

export async function runTraceroute(target: string): Promise<TracerouteReport> {
  return invoke<TracerouteReport>("run_traceroute", { target });
}

export async function recheckSecurity(
  domain: string,
  dkimSelectors: string[],
): Promise<SecurityReport> {
  return invoke<SecurityReport>("recheck_security", {
    domain,
    dkimSelectors,
  });
}

export async function checkDnsbl(target: string): Promise<StandaloneDnsblReport> {
  return invoke<StandaloneDnsblReport>("check_dnsbl", { target });
}

export async function checkTldAvailability(
  baseName: string,
  tlds?: string[],
): Promise<TldAvailabilityReport> {
  return invoke<TldAvailabilityReport>("check_tld_availability", {
    baseName,
    tlds: tlds && tlds.length > 0 ? tlds : null,
  });
}

export async function fetchRobotsTxt(domain: string): Promise<RobotsFetchResult> {
  return invoke<RobotsFetchResult>("fetch_robots_txt", { domain });
}

export async function decodePem(pemText: string): Promise<PemDecodeReport> {
  return invoke<PemDecodeReport>("decode_pem", { pemText });
}

export async function deepScanIp(
  target: string,
  customPorts?: number[],
): Promise<IpDeepScanReport> {
  return invoke<IpDeepScanReport>("deep_scan_ip", {
    target,
    customPorts: customPorts && customPorts.length > 0 ? customPorts : null,
  });
}

export async function inspectSeo(target: string): Promise<SeoAuditReport> {
  return invoke<SeoAuditReport>("inspect_seo", { target });
}

export async function setMinimizeToTray(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke<void>("set_minimize_to_tray", { enabled });
}

export async function getMinimizeToTray(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>("get_minimize_to_tray");
}

export async function updateTrayTooltip(tooltip: string): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke<void>("update_tray_tooltip", { tooltip });
}

export async function webhooksList(): Promise<WebhookEndpoint[]> {
  return invoke<WebhookEndpoint[]>("webhooks_list");
}

export async function webhooksSave(
  input: WebhookEndpointInput
): Promise<WebhookEndpoint> {
  return invoke<WebhookEndpoint>("webhooks_save", { input });
}

export async function webhooksDelete(id: number): Promise<void> {
  return invoke<void>("webhooks_delete", { id });
}

export async function webhooksTest(id: number): Promise<WebhookDispatchResult> {
  return invoke<WebhookDispatchResult>("webhooks_test", { id });
}

export async function webhooksDispatch(
  eventType: string,
  title: string,
  body: string,
  severity: "info" | "warning" | "critical" = "info"
): Promise<WebhookDispatchResult[]> {
  return invoke<WebhookDispatchResult[]>("webhooks_dispatch", {
    eventType,
    title,
    body,
    severity,
  });
}

export async function runPerformanceAudit(
  target: string,
  includePagespeed = false,
  pagespeedApiKey?: string
): Promise<PerformanceAuditReport> {
  return invoke<PerformanceAuditReport>("run_performance_audit", {
    target,
    includePagespeed,
    pagespeedApiKey: pagespeedApiKey?.trim() || null,
  });
}

export async function getPerformanceHistory(
  domain: string,
  limit = 20
): Promise<PerfHistoryPoint[]> {
  return invoke<PerfHistoryPoint[]>("get_performance_history", {
    domain,
    limit,
  });
}

export async function checkAppUpdate(): Promise<AppUpdateInfo> {
  return invoke<AppUpdateInfo>("check_app_update");
}

export async function installAppUpdate(
  downloadUrl?: string | null,
  assetName?: string | null,
): Promise<void> {
  return invoke<void>("install_app_update", {
    downloadUrl: downloadUrl?.trim() || null,
    assetName: assetName?.trim() || null,
  });
}

export async function openExternalUrl(url: string): Promise<void> {
  const trimmed = url.trim();
  if (!/^https?:\/\//i.test(trimmed)) return;
  if (isTauriRuntime()) {
    await invoke<void>("open_external_url", { url: trimmed });
    return;
  }
  window.open(trimmed, "_blank", "noopener,noreferrer");
}

export async function crawlSiteLinks(
  target: string,
  maxLinks = 35
): Promise<LinkCrawlReport> {
  return invoke<LinkCrawlReport>("crawl_site_links", { target, maxLinks });
}

export async function runSiteComplianceAudit(
  target: string,
  computeSriHashes = true
): Promise<SiteComplianceReport> {
  return invoke<SiteComplianceReport>("run_site_compliance_audit", {
    target,
    computeSriHashes,
  });
}

export async function runEmailDeliverabilityAudit(
  domain: string,
  spfIps: string[] = []
): Promise<EmailDeliverabilityAudit> {
  return invoke<EmailDeliverabilityAudit>("run_email_deliverability_audit", {
    domain,
    spfIps,
  });
}

export async function auditSaveSnapshot(
  input: AuditSnapshotInput
): Promise<AuditSnapshotRecord> {
  return invoke<AuditSnapshotRecord>("audit_save_snapshot", { input });
}

export async function auditListSnapshots(
  domain: string,
  limit = 40
): Promise<AuditSnapshotRecord[]> {
  return invoke<AuditSnapshotRecord[]>("audit_list_snapshots", {
    domain,
    limit,
  });
}

export async function auditDeleteSnapshot(id: number): Promise<void> {
  return invoke<void>("audit_delete_snapshot", { id });
}

export async function dmarcSaveReport(
  input: DmarcArchiveInput
): Promise<DmarcArchiveRecord> {
  return invoke<DmarcArchiveRecord>("dmarc_save_report", { input });
}

export async function dmarcListReports(
  domain?: string,
  limit = 100
): Promise<DmarcArchiveRecord[]> {
  return invoke<DmarcArchiveRecord[]>("dmarc_list_reports", {
    domain: domain?.trim() || null,
    limit,
  });
}

export async function dmarcDeleteReport(id: number): Promise<void> {
  return invoke<void>("dmarc_delete_report", { id });
}

export async function backupExportEncrypted(
  frontendJson: string,
  password: string
): Promise<string> {
  return invoke<string>("backup_export_encrypted", { frontendJson, password });
}

export async function backupImportEncrypted(
  encryptedJson: string,
  password: string
): Promise<{ sqlite_restored: number; frontend: Record<string, unknown> }> {
  return invoke("backup_import_encrypted", { encryptedJson, password });
}

export async function writeArchiveReport(
  dirPath: string,
  filename: string,
  content: string
): Promise<string> {
  return invoke<string>("write_archive_report", { dirPath, filename, content });
}

export async function pickArchiveDirectory(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const res = await open({ directory: true, multiple: false });
  return typeof res === "string" ? res : null;
}

export async function runGeoDnsQuery(
  domain: string,
  recordType: string,
  customSubnet?: string | null,
): Promise<GeoDnsReport> {
  return invoke<GeoDnsReport>("run_geodns_query", {
    domain,
    recordType,
    customSubnet: customSubnet?.trim() || null,
  });
}

export async function inspectWellKnown(
  target: string,
): Promise<WellKnownPolicyReport> {
  return invoke<WellKnownPolicyReport>("inspect_well_known", { target });
}

export async function providerFetchZone(
  provider: string,
  domain: string,
  apiToken?: string,
  secretKey?: string,
  extraId?: string,
): Promise<ProviderZoneReport> {
  return invoke<ProviderZoneReport>("provider_fetch_zone", {
    provider,
    domain,
    apiToken: apiToken?.trim() || null,
    secretKey: secretKey?.trim() || null,
    extraId: extraId?.trim() || null,
  });
}

export async function providerSaveCredential(
  provider: string,
  label: string,
  apiToken: string,
  secretKey?: string,
  extraId?: string,
): Promise<ProviderCredentialSummary> {
  return invoke<ProviderCredentialSummary>("provider_save_credential", {
    provider,
    label,
    apiToken,
    secretKey: secretKey?.trim() || null,
    extraId: extraId?.trim() || null,
  });
}

export async function providerListCredentials(): Promise<
  ProviderCredentialSummary[]
> {
  return invoke<ProviderCredentialSummary[]>("provider_list_credentials");
}

export async function providerDeleteCredential(provider: string): Promise<void> {
  return invoke<void>("provider_delete_credential", { provider });
}

export async function getPublicIp(): Promise<PublicIpInfo> {
  return invoke<PublicIpInfo>("get_public_ip");
}

export async function probeHostOverride(
  domain: string,
  stagingIp: string,
  path = "/",
  scheme = "https",
  compareLive = true,
): Promise<StagingComparisonReport> {
  return invoke<StagingComparisonReport>("probe_host_override", {
    domain,
    stagingIp,
    path,
    scheme,
    compareLive,
  });
}

export async function checkLocalHostsSplitDns(
  domain: string,
): Promise<LocalHostsSplitDnsReport> {
  return invoke<LocalHostsSplitDnsReport>("check_local_hosts_split_dns", {
    domain,
  });
}

export async function runHttpWorkbench(
  request: HttpWorkbenchRequest,
): Promise<HttpWorkbenchReport> {
  return invoke<HttpWorkbenchReport>("run_http_workbench", { request });
}

export async function runAuthoritativeAudit(
  domain: string,
): Promise<AuthoritativeAuditReport> {
  return invoke<AuthoritativeAuditReport>("run_authoritative_audit", { domain });
}

export async function runTlsDeepAudit(
  host: string,
  port = 443,
): Promise<TlsDeepAuditReport> {
  return invoke<TlsDeepAuditReport>("run_tls_deep_audit", { host, port });
}

export async function bulkScanIps(inputs: string[]): Promise<BulkIpScanReport> {
  return invoke<BulkIpScanReport>("bulk_scan_ips", { inputs });
}

export async function ledgerRecordEvents(
  events: ChangeLedgerInput[],
): Promise<number> {
  return invoke<number>("ledger_record_events", { events });
}

export async function ledgerListEvents(
  domain?: string | null,
  eventType?: string | null,
  limit = 200,
): Promise<ChangeLedgerEntry[]> {
  return invoke<ChangeLedgerEntry[]>("ledger_list_events", {
    domain: domain?.trim() || null,
    eventType: eventType?.trim() || null,
    limit,
  });
}

export async function ledgerClearEvents(
  domain?: string | null,
): Promise<number> {
  return invoke<number>("ledger_clear_events", {
    domain: domain?.trim() || null,
  });
}

export async function domainNotesGet(
  domain: string,
): Promise<DomainNoteRecord | null> {
  return invoke<DomainNoteRecord | null>("domain_notes_get", { domain });
}

export async function domainNotesList(): Promise<DomainNoteRecord[]> {
  return invoke<DomainNoteRecord[]>("domain_notes_list");
}

export async function domainNotesSave(
  note: DomainNoteInput,
): Promise<DomainNoteRecord> {
  return invoke<DomainNoteRecord>("domain_notes_save", { note });
}

export async function domainNotesDelete(domain: string): Promise<void> {
  return invoke<void>("domain_notes_delete", { domain });
}

export async function checkDomainReputation(
  domain: string,
  domainAgeDays?: number | null,
  forceRefreshFeeds = false,
): Promise<DomainReputationReport> {
  return invoke<DomainReputationReport>("check_domain_reputation", {
    domain,
    domainAgeDays: domainAgeDays ?? null,
    forceRefreshFeeds,
  });
}

export async function threatIntelListKeys(): Promise<ThreatIntelKeySummary[]> {
  return invoke<ThreatIntelKeySummary[]>("threat_intel_list_keys");
}

export async function threatIntelSaveKey(
  provider: string,
  label: string,
  apiKey: string,
): Promise<ThreatIntelKeySummary> {
  return invoke<ThreatIntelKeySummary>("threat_intel_save_key", {
    provider,
    label,
    apiKey,
  });
}

export async function threatIntelDeleteKey(provider: string): Promise<void> {
  return invoke<void>("threat_intel_delete_key", { provider });
}

export async function threatIntelTestKey(
  provider: string,
  apiKeyOverride?: string | null,
): Promise<ThreatIntelKeyTestResult> {
  return invoke<ThreatIntelKeyTestResult>("threat_intel_test_key", {
    provider,
    apiKeyOverride: apiKeyOverride?.trim() || null,
  });
}

export function computeDomainAgeDays(createdDate?: string | null): number | null {
  if (!createdDate) return null;
  const parsed = Date.parse(createdDate);
  if (!Number.isFinite(parsed)) return null;
  return Math.max(0, Math.floor((Date.now() - parsed) / 86_400_000));
}

export async function fetchReputationIfConfigured(
  domain: string,
  createdDate?: string | null,
): Promise<DomainReputationReport | null> {
  try {
    const keys = await threatIntelListKeys();
    if (!keys.some((k) => k.has_key)) {
      return null;
    }
    return await checkDomainReputation(
      domain,
      computeDomainAgeDays(createdDate),
      false,
    );
  } catch {
    return null;
  }
}

export async function saveExport(
  defaultFilename: string,
  extension: string,
  content: string,
): Promise<boolean> {
  if (isTauriRuntime()) {
    const path = await save({
      defaultPath: defaultFilename,
      filters: [{ name: extension.toUpperCase(), extensions: [extension] }],
    });
    if (!path) return false;
    await invoke("save_export_file", { path, content });
    return true;
  }

  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = defaultFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return true;
}

export async function copyToClipboard(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
}
