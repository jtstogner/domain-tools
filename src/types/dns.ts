export type RecordTypeName =
  | "A"
  | "AAAA"
  | "CNAME"
  | "MX"
  | "TXT"
  | "NS"
  | "SOA"
  | "CAA"
  | "SRV"
  | "HTTPS"
  | "SVCB"
  | "PTR"
  | "TLSA"
  | "SSHFP"
  | "NAPTR"
  | "DNSKEY"
  | "DS";

export type ResolverId =
  | "cloudflare"
  | "google"
  | "quad9"
  | "system"
  | "cloudflare_doh"
  | "google_doh"
  | "quad9_dot"
  | "custom";

export interface QueryRequest {
  domain: string;
  record_types: string[];
  resolvers: string[];
  custom_resolver: string | null;
  dkim_selectors: string[];
}

export interface DnsRecordItem {
  name: string;
  record_type: string;
  ttl: number;
  class: string;
  value: string;
  details: Record<string, unknown> | null;
}

export interface RecordTypeResult {
  record_type: string;
  status: "ok" | "no_records" | "nxdomain" | "error";
  latency_ms: number;
  records: DnsRecordItem[];
  error: string | null;
}

export interface ResolverResult {
  id: string;
  label: string;
  address: string;
  total_latency_ms: number;
  status: "ok" | "error";
  error: string | null;
  results: RecordTypeResult[];
}

export interface PropagationRow {
  record_type: string;
  status: "consistent" | "divergent" | "empty" | "partial_error";
  answers_by_resolver: Record<string, string[]>;
  status_by_resolver: Record<string, string>;
  latency_by_resolver: Record<string, number>;
}

export interface SpfLookupNode {
  mechanism: string;
  target: string;
  lookups_added: number;
  depth: number;
  raw_record: string | null;
  error: string | null;
  children: SpfLookupNode[];
}

export interface SpfCheck {
  status: "pass" | "warn" | "fail" | "missing";
  summary: string;
  raw_record: string | null;
  mechanisms: string[];
  all_qualifier: string | null;
  dns_lookup_count: number;
  recursive_lookup_count: number;
  lookup_tree: SpfLookupNode[];
  flattened_ips?: string[];
  flattened_record?: string | null;
  duplicate_includes?: string[];
  issues: string[];
}

export interface DmarcCheck {
  status: "pass" | "warn" | "fail" | "missing";
  summary: string;
  raw_record: string | null;
  policy: string | null;
  subdomain_policy: string | null;
  pct: number | null;
  rua: string[];
  ruf: string[];
  adkim: string | null;
  aspf: string | null;
  issues: string[];
}

export interface DkimSelectorResult {
  selector: string;
  found: boolean;
  cname_target: string | null;
  raw_record: string | null;
  key_type: string | null;
  public_key_present: boolean;
  status: "pass" | "warn" | "missing";
  notes: string[];
}

export interface DkimCheck {
  status: "pass" | "warn" | "fail" | "missing";
  summary: string;
  checked_selectors: string[];
  results: DkimSelectorResult[];
  issues: string[];
}

export interface DnssecCheck {
  status: "pass" | "warn" | "fail" | "unsigned";
  summary: string;
  ds_records: string[];
  dnskey_records: string[];
  validated: boolean;
  validation_error: string | null;
  issues: string[];
}

export interface MtaStsCheck {
  status: "pass" | "warn" | "fail" | "missing";
  summary: string;
  dns_record: string | null;
  policy_id: string | null;
  policy_fetched: boolean;
  mode: string | null;
  max_age: number | null;
  mx_patterns: string[];
  raw_policy: string | null;
  issues: string[];
}

export interface TlsRptCheck {
  status: "pass" | "warn" | "fail" | "missing";
  summary: string;
  raw_record: string | null;
  rua: string[];
  issues: string[];
}

export interface BimiCheck {
  status: "pass" | "warn" | "missing";
  summary: string;
  raw_record: string | null;
  logo_url: string | null;
  authority_url: string | null;
  issues: string[];
}

export interface DaneTlsaRecord {
  mx_host: string;
  port: number;
  usage: number;
  usage_label: string;
  selector: number;
  selector_label: string;
  matching_type: number;
  matching_type_label: string;
  certificate_data: string;
  raw: string;
}

export interface DaneCheck {
  status: "pass" | "warn" | "missing";
  summary: string;
  mx_checked: string[];
  records: DaneTlsaRecord[];
  dnssec_required_met: boolean;
  issues: string[];
}

export interface SecurityReport {
  spf: SpfCheck;
  dmarc: DmarcCheck;
  dkim: DkimCheck;
  dnssec: DnssecCheck;
  mta_sts: MtaStsCheck;
  tls_rpt: TlsRptCheck;
  bimi: BimiCheck;
  dane?: DaneCheck;
}

export interface SmtpMxProbe {
  mx_host: string;
  priority: number;
  ip: string | null;
  ptr_records: string[];
  fcrdns_valid: boolean;
  banner_matches_ptr: boolean;
  reachable: boolean;
  banner: string | null;
  ehlo_extensions: string[];
  supports_starttls: boolean;
  starttls_negotiated: boolean;
  tls_version: string | null;
  tls_cert_valid: boolean | null;
  tls_cert_cn: string | null;
  tls_days_remaining: number | null;
  latency_ms: number;
  issues: string[];
  error: string | null;
}

export interface SmtpDeliverabilityReport {
  domain: string;
  mx_count: number;
  tested_count: number;
  port25_blocked_suspected: boolean;
  latency_ms: number;
  servers: SmtpMxProbe[];
  issues: string[];
}

export interface WhoisInfo {
  status: "ok" | "not_found" | "error";
  queried_domain: string;
  servers_queried: string[];
  latency_ms: number;
  registrar: string | null;
  registrar_url: string | null;
  registrar_iana_id: string | null;
  created_date: string | null;
  updated_date: string | null;
  expiry_date: string | null;
  days_until_expiry: number | null;
  registrant_org: string | null;
  registrant_country: string | null;
  abuse_email: string | null;
  abuse_phone: string | null;
  dnssec: string | null;
  statuses: string[];
  name_servers: string[];
  raw_text: string;
  error: string | null;
}

export interface DetectedTech {
  name: string;
  category: string;
  version: string | null;
  confidence: "high" | "medium";
  evidence: string;
}

export interface HttpHeaderItem {
  name: string;
  value: string;
}

export interface SecurityHeaderStatus {
  name: string;
  present: boolean;
  value: string | null;
}

export interface CookieAuditItem {
  name: string;
  secure: boolean;
  http_only: boolean;
  same_site: string | null;
  issues: string[];
}

export interface WebFileCheck {
  path: string;
  label: string;
  category: "hygiene" | "security" | "exposure";
  status: "found" | "missing" | "warn" | "exposed" | "error";
  http_status: number | null;
  summary: string;
  preview: string | null;
}

export interface WebSecurityAudit {
  cookies: CookieAuditItem[];
  cors_acao: string | null;
  cors_acac: boolean;
  cors_issue: string | null;
  mixed_content_urls: string[];
  files: WebFileCheck[];
  exposed_count: number;
}

export interface WebsiteInfo {
  status: "ok" | "no_website" | "error";
  url: string | null;
  final_url: string | null;
  http_status: number | null;
  https: boolean;
  http3_supported?: boolean;
  alt_svc?: string | null;
  latency_ms: number;
  title: string | null;
  description: string | null;
  generator: string | null;
  server: string | null;
  powered_by: string | null;
  content_type: string | null;
  technologies: DetectedTech[];
  wordpress_plugins: string[];
  security_headers: SecurityHeaderStatus[];
  response_headers: HttpHeaderItem[];
  script_urls: string[];
  stylesheet_urls: string[];
  security_audit: WebSecurityAudit | null;
  error: string | null;
}

export interface BlacklistEntry {
  list_name: string;
  zone: string;
  target: string;
  target_role: string;
  status: "clean" | "listed" | "policy" | "blocked" | "error";
  return_codes: string[];
  detail: string | null;
  delist_url: string | null;
  latency_ms: number;
}

export interface HealthCheckItem {
  id: string;
  category: string;
  title: string;
  status: "pass" | "warn" | "fail" | "info";
  severity: "critical" | "high" | "medium" | "low" | "info";
  detail: string;
  why_it_matters: string | null;
  remediation_steps: string[];
  suggested_snippet: string | null;
  snippet_label: string | null;
  reference_url: string | null;
  points: number;
  max_points: number;
}

export interface DomainHealthReport {
  score: number;
  grade: string;
  overall_status: "healthy" | "caution" | "at_risk";
  summary: string;
  spam_status: "clean" | "caution" | "listed";
  spam_summary: string;
  blacklists_checked: number;
  blacklists_listed: number;
  blacklists_blocked: number;
  checked_ips: string[];
  domain_blacklists: BlacklistEntry[];
  ip_blacklists: BlacklistEntry[];
  checks: HealthCheckItem[];
}

export interface TakeoverFinding {
  provider: string;
  cname_target: string;
  confidence: "high" | "medium";
  evidence: string;
  remediation: string;
}

export interface SubdomainItem {
  subdomain: string;
  live: boolean;
  a_records: string[];
  aaaa_records: string[];
  cname: string | null;
  sources: string[];
  takeover_risk: TakeoverFinding | null;
}

export interface SubdomainSourceStatus {
  name: string;
  status: "ok" | "timeout" | "rate_limited" | "error";
  count: number;
}

export interface SubdomainDiscoveryReport {
  apex_domain: string;
  total_found: number;
  live_count: number;
  ct_only_count: number;
  takeover_count: number;
  wildcard_detected: boolean;
  wildcard_ips: string[];
  ct_status: "ok" | "timeout" | "error";
  ct_note: string | null;
  passive_sources: SubdomainSourceStatus[];
  probe_count: number;
  latency_ms: number;
  subdomains: SubdomainItem[];
}

export interface PortScanItem {
  port: number;
  service: string;
  category: string;
  status: "open" | "closed" | "filtered" | "error";
  latency_ms: number;
  banner: string | null;
  risk_level: "normal" | "caution" | "high";
  note: string | null;
}

export interface PortScanReport {
  target_host: string;
  target_ip: string | null;
  available_ips: string[];
  open_count: number;
  closed_count: number;
  filtered_count: number;
  total_checked: number;
  latency_ms: number;
  ports: PortScanItem[];
  error: string | null;
}

export interface TlsCertInfo {
  subject: string;
  common_name: string | null;
  issuer: string;
  issuer_org: string | null;
  sans: string[];
  not_before: string;
  not_after: string;
  days_remaining: number;
  serial_hex: string;
  signature_algorithm: string;
  public_key_algorithm: string;
  public_key_bits: number | null;
  sha256_fingerprint: string;
  is_ca: boolean;
  is_self_signed: boolean;
}

export interface TlsReport {
  status: "ok" | "warning" | "error" | "unavailable";
  host: string;
  port: number;
  starttls: string | null;
  protocol_version: string | null;
  cipher_suite: string | null;
  chain_valid: boolean;
  hostname_match: boolean;
  verification_error: string | null;
  days_remaining: number | null;
  handshake_ms: number;
  certificates: TlsCertInfo[];
  error: string | null;
}

export interface IpNetworkInfo {
  ip: string;
  ip_version: "IPv4" | "IPv6";
  roles: string[];
  hostnames: string[];
  ptr_records: string[];
  asn: number | null;
  as_org: string | null;
  cidr: string | null;
  country: string | null;
  country_code: string | null;
  region: string | null;
  city: string | null;
  isp: string | null;
  provider_type: "CDN / Anycast" | "Cloud / Hosting" | "Mail Provider" | "Network";
  provider_name: string | null;
  is_anycast_cdn: boolean;
  rpki_status: "valid" | "invalid" | "not_found" | "unknown" | null;
  rpki_detail: string | null;
}

export interface NetworkReport {
  status: string;
  latency_ms: number;
  ips: IpNetworkInfo[];
  unique_asns: number;
  countries: string[];
  cdn_detected: string | null;
  error: string | null;
}

export interface TracerouteHop {
  hop: number;
  ip: string | null;
  hostname: string | null;
  rtt_ms: number[];
  avg_ms: number | null;
  timed_out: boolean;
}

export interface TracerouteReport {
  target: string;
  resolved_ip: string | null;
  tool_used: string;
  completed: boolean;
  latency_ms: number;
  hops: TracerouteHop[];
  error: string | null;
}

export interface CtLogEntry {
  id: number;
  issuer_name: string;
  issuer_org: string;
  common_name: string;
  sans: string[];
  not_before: string;
  not_after: string;
  is_expired: boolean;
  is_wildcard: boolean;
  serial_number: string;
}

export interface CtIssuerSummary {
  issuer_org: string;
  total_certs: number;
  active_certs: number;
  caa_authorized: boolean | null;
}

export interface CtHistoryReport {
  domain: string;
  total_certs: number;
  active_certs: number;
  expired_certs: number;
  wildcard_certs: number;
  caa_records: string[];
  unauthorized_issuers: string[];
  issuers: CtIssuerSummary[];
  entries: CtLogEntry[];
  latency_ms: number;
  error: string | null;
}

export interface DnsTraceHop {
  step: number;
  level: "Root" | "TLD" | "Authoritative" | "CNAME";
  zone: string;
  server_name: string;
  server_ip: string;
  rcode: string;
  authoritative: boolean;
  latency_ms: number;
  answers: string[];
  referrals: string[];
  glue_ips: string[];
  has_ds: boolean;
  has_rrsig: boolean;
  note: string | null;
}

export interface AuthoritativeNsCheck {
  nameserver: string;
  ip: string | null;
  reachable: boolean;
  authoritative: boolean;
  soa_serial: number | null;
  ns_records: string[];
  latency_ms: number;
  error: string | null;
}

export interface DnsTraceReport {
  domain: string;
  record_type: string;
  total_ms: number;
  hops: DnsTraceHop[];
  authoritative_checks: AuthoritativeNsCheck[];
  issues: string[];
  error: string | null;
}

export interface TyposquatCandidate {
  domain: string;
  fuzzer: string;
  registered: boolean;
  a_records: string[];
  aaaa_records: string[];
  mx_records: string[];
  ns_records: string[];
  risk_level: "high" | "medium" | "low" | "none";
  risk_reason: string;
}

export interface TyposquatReport {
  source_domain: string;
  total_generated: number;
  total_checked: number;
  registered_count: number;
  high_risk_count: number;
  active_web_count: number;
  latency_ms: number;
  candidates: TyposquatCandidate[];
}

export interface RedirectHop {
  hop_index: number;
  url: string;
  status_code: number;
  status_text: string;
  location: string | null;
  resolved_next_url: string | null;
  latency_ms: number;
  server: string | null;
  hsts: string | null;
  cache_control: string | null;
}

export interface TimingWaterfall {
  target_url: string;
  dns_ms: number;
  tcp_ms: number;
  tls_ms: number | null;
  ttfb_ms: number;
  total_ms: number;
  http_status: number | null;
  error: string | null;
}

export interface RedirectChain {
  label: string;
  start_url: string;
  final_url: string;
  final_status: number | null;
  hop_count: number;
  total_ms: number;
  has_loop: boolean;
  hops: RedirectHop[];
  error: string | null;
}

export interface RedirectReport {
  status: "ok" | "warning" | "error" | "unavailable";
  canonical_url: string | null;
  http_to_https: boolean;
  canonical_consistent: boolean;
  hsts_present: boolean;
  hsts_max_age: number | null;
  hsts_include_subdomains: boolean;
  hsts_preload: boolean;
  chains: RedirectChain[];
  waterfall: TimingWaterfall | null;
  issues: string[];
  latency_ms: number;
  error: string | null;
}

export interface BulkDomainResult {
  domain: string;
  status: "healthy" | "caution" | "issue" | "error";
  a_records: string[];
  aaaa_records?: string[];
  mx_records?: string[];
  ns_records?: string[];
  mx_count: number;
  ns_count: number;
  http_status: number | null;
  http_latency_ms: number | null;
  final_url: string | null;
  ssl_valid: boolean | null;
  ssl_days_remaining: number | null;
  ssl_issuer: string | null;
  spf_status: string;
  spf_record?: string | null;
  dmarc_status: string;
  dmarc_record?: string | null;
  dnssec_status: string;
  registrar: string | null;
  domain_expiry_date: string | null;
  domain_days_remaining: number | null;
  latency_ms: number;
  error: string | null;
}

export interface BulkProgressEvent {
  completed: number;
  total: number;
  result: BulkDomainResult;
}

export interface MonitorProbeRequest {
  target: string;
  mode: "https" | "tcp" | "dns";
  port?: number | null;
  resolver?: string | null;
  record_type?: string | null;
}

export interface MonitorProbeResult {
  timestamp: string;
  mode: "https" | "tcp" | "dns";
  target: string;
  status: "up" | "degraded" | "down";
  total_ms: number;
  dns_ms: number | null;
  tcp_ms: number | null;
  tls_ms: number | null;
  ttfb_ms: number | null;
  http_status: number | null;
  resolved_values: string[];
  summary: string;
  error: string | null;
}

export interface UptimeSampleRecord {
  id: number;
  target: string;
  mode: string;
  status: "up" | "degraded" | "down" | string;
  total_ms: number;
  dns_ms: number | null;
  tcp_ms: number | null;
  tls_ms: number | null;
  ttfb_ms: number | null;
  http_status: number | null;
  summary: string;
  error: string | null;
  checked_at: string;
}

export interface UptimeIncident {
  started_at: string;
  ended_at: string;
  sample_count: number;
  reason: string;
}

export interface UptimeHistoryReport {
  target: string;
  hours: number;
  uptime_24h_pct: number | null;
  uptime_7d_pct: number | null;
  uptime_30d_pct: number | null;
  avg_ms: number;
  p95_ms: number;
  total_checks: number;
  down_checks: number;
  samples: UptimeSampleRecord[];
  incidents: UptimeIncident[];
}

export interface QueryProgressEvent {
  stage: string;
  label: string;
  status: "running" | "done";
  elapsed_ms: number | null;
}

export interface DnsOnlyResult {
  domain: string;
  resolver: ResolverResult;
}

export interface DnsQueryReport {
  domain: string;
  queried_at: string;
  resolvers: ResolverResult[];
  propagation: PropagationRow[];
  security: SecurityReport;
  tls: TlsReport;
  redirects: RedirectReport;
  network: NetworkReport;
  whois: WhoisInfo;
  website: WebsiteInfo;
  health: DomainHealthReport;
  subdomains: SubdomainDiscoveryReport;
  ports: PortScanReport;
}

export interface HistoryEntry {
  domain: string;
  queried_at: string;
  spfStatus: SpfCheck["status"];
  dmarcStatus: DmarcCheck["status"];
  dkimStatus: DkimCheck["status"];
  dnssecStatus: DnssecCheck["status"];
  totalRecords: number;
  pinned?: boolean;
}

export interface StandaloneDnsblReport {
  target: string;
  target_kind: string;
  resolved_ips: string[];
  checked_count: number;
  listed_count: number;
  blocked_count: number;
  latency_ms: number;
  entries: BlacklistEntry[];
  error: string | null;
}

export interface TldAvailabilityItem {
  domain: string;
  tld: string;
  status: string;
  has_dns: boolean;
  registrar: string | null;
  expiry_date: string | null;
  latency_ms: number;
  detail: string | null;
}

export interface TldAvailabilityReport {
  base_name: string;
  checked_count: number;
  available_count: number;
  registered_count: number;
  latency_ms: number;
  items: TldAvailabilityItem[];
}

export interface RobotsFetchResult {
  domain: string;
  url: string;
  http_status: number | null;
  found: boolean;
  content: string;
  sitemaps: string[];
  latency_ms: number;
  error: string | null;
}

export interface PemDecodedItem {
  kind: string;
  subject: string;
  common_name: string | null;
  issuer: string | null;
  issuer_org: string | null;
  sans: string[];
  not_before: string | null;
  not_after: string | null;
  days_remaining: number | null;
  serial_hex: string | null;
  signature_algorithm: string;
  public_key_algorithm: string;
  public_key_bits: number | null;
  sha256_fingerprint: string;
  spki_sha256: string | null;
  is_ca: boolean;
  is_self_signed: boolean;
  tlsa_3_1_1: string | null;
  tlsa_3_0_1: string | null;
}

export interface PemDecodeReport {
  items: PemDecodedItem[];
  chain_order_valid: boolean | null;
  warnings: string[];
  error: string | null;
}

export interface IpAddressMeta {
  ip: string;
  ip_version: "IPv4" | "IPv6" | string;
  normalized: string;
  expanded: string | null;
  hex: string;
  integer: string;
  binary: string | null;
  scope: string;
  is_public: boolean;
  is_private: boolean;
  is_loopback: boolean;
  is_multicast: boolean;
  reverse_ptr_zone: string;
}

export interface IpPtrEntry {
  hostname: string;
  forward_ips: string[];
  fcrdns_valid: boolean;
  generic_pattern: string | null;
}

export interface IpBgpInfo {
  asn: number | null;
  as_org: string | null;
  as_holder: string | null;
  prefix: string | null;
  rir: string | null;
  allocated_date: string | null;
  country_code: string | null;
  provider_type: string;
  provider_name: string | null;
  is_anycast_cdn: boolean;
  rpki_status: "valid" | "invalid" | "not_found" | "unknown" | string | null;
  rpki_detail: string | null;
  announced: boolean | null;
  neighbors_left: number | null;
  neighbors_right: number | null;
  neighbors_uncertain: number | null;
  related_prefixes: string[];
}

export interface IpRdapInfo {
  status: "ok" | "not_found" | "skipped" | "error" | string;
  rdap_server: string | null;
  handle: string | null;
  net_name: string | null;
  net_type: string | null;
  parent_handle: string | null;
  start_address: string | null;
  end_address: string | null;
  cidrs: string[];
  country: string | null;
  org_name: string | null;
  abuse_email: string | null;
  abuse_phone: string | null;
  tech_email: string | null;
  registered_date: string | null;
  last_changed_date: string | null;
  statuses: string[];
  remarks: string[];
  error: string | null;
}

export interface IpGeoInfo {
  country: string | null;
  country_code: string | null;
  continent: string | null;
  region: string | null;
  city: string | null;
  postal: string | null;
  latitude: number | null;
  longitude: number | null;
  timezone: string | null;
  utc_offset: string | null;
  isp: string | null;
  org: string | null;
  domain: string | null;
  is_mobile: boolean | null;
  is_proxy_or_vpn: boolean | null;
  is_hosting: boolean | null;
  source: string | null;
}

export interface IpInternetDbInfo {
  indexed: boolean;
  ports: number[];
  hostnames: string[];
  cpes: string[];
  tags: string[];
  vulns: string[];
  error: string | null;
}

export interface IpReputationInfo {
  status: "clean" | "caution" | "listed" | "skipped" | string;
  is_tor_exit: boolean;
  blacklists_checked: number;
  blacklists_listed: number;
  blacklists_blocked: number;
  blacklists: BlacklistEntry[];
  internetdb: IpInternetDbInfo | null;
  signals: string[];
}

export interface IpHttpProbe {
  scheme: "https" | "http" | string;
  url: string;
  reachable: boolean;
  http_status: number | null;
  latency_ms: number;
  server: string | null;
  powered_by: string | null;
  location: string | null;
  title: string | null;
  content_type: string | null;
  alt_svc: string | null;
  http3_supported: boolean;
  waf_or_cdn_headers: string[];
  security_headers: SecurityHeaderStatus[];
  headers: HttpHeaderItem[];
  error: string | null;
}

export interface IpReachabilityInfo {
  reachable: boolean;
  probe_port: number | null;
  samples_ms: number[];
  min_ms: number | null;
  avg_ms: number | null;
  max_ms: number | null;
  packet_loss_pct: number;
}

export interface IpAssociatedHost {
  hostname: string;
  sources: string[];
}

export interface IpRiskFinding {
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  category: string;
  title: string;
  detail: string;
}

export interface IpDeepScanReport {
  ip: string;
  queried_at: string;
  latency_ms: number;
  posture: "clean" | "caution" | "elevated_risk" | string;
  exposure_risk: "low" | "medium" | "high" | string;
  summary: string;
  findings: IpRiskFinding[];
  meta: IpAddressMeta;
  ptr_records: IpPtrEntry[];
  fcrdns_overall: boolean | null;
  bgp: IpBgpInfo;
  rdap: IpRdapInfo;
  geo: IpGeoInfo;
  reputation: IpReputationInfo;
  ports: PortScanReport;
  reachability: IpReachabilityInfo;
  tls_reports: TlsReport[];
  http_probes: IpHttpProbe[];
  associated_hosts: IpAssociatedHost[];
  warnings: string[];
}

export interface SeoMetaTag {
  name: string;
  content: string;
}

export interface SeoHreflangItem {
  lang: string;
  url: string;
}

export interface SeoJsonLdBlock {
  valid: boolean;
  schema_type: string | null;
  raw_preview: string;
  error: string | null;
}

export interface SeoSitemapEntry {
  url: string;
  http_status: number | null;
}

export interface SeoFinding {
  severity: "pass" | "warn" | "fail" | "info" | string;
  category: string;
  title: string;
  detail: string;
}

export interface SeoAuditReport {
  domain: string;
  final_url: string;
  http_status: number | null;
  latency_ms: number;
  title: string | null;
  title_length: number;
  description: string | null;
  description_length: number;
  canonical_url: string | null;
  robots_meta: string | null;
  viewport: string | null;
  html_lang: string | null;
  favicon_url: string | null;
  og_title: string | null;
  og_description: string | null;
  og_image: string | null;
  og_url: string | null;
  og_type: string | null;
  og_site_name: string | null;
  twitter_card: string | null;
  twitter_title: string | null;
  twitter_description: string | null;
  twitter_image: string | null;
  twitter_site: string | null;
  h1_texts: string[];
  h2_count: number;
  total_images: number;
  missing_alt_count: number;
  hreflangs: SeoHreflangItem[];
  json_ld_blocks: SeoJsonLdBlock[];
  meta_tags: SeoMetaTag[];
  sitemap_url: string | null;
  sitemap_found: boolean;
  sitemap_url_count: number;
  sitemap_samples: SeoSitemapEntry[];
  score: number;
  grade: string;
  findings: SeoFinding[];
  error: string | null;
}

export interface WebhookEndpointInput {
  id?: number | null;
  name: string;
  provider: "slack" | "discord" | "teams" | "ntfy" | "generic";
  url: string;
  enabled: boolean;
  events: string[];
}

export interface WebhookEndpoint {
  id: number;
  name: string;
  provider: string;
  url: string;
  enabled: boolean;
  events: string[];
  last_status: string | null;
  last_sent_at: string | null;
  created_at: string;
}

export interface WebhookDispatchResult {
  id: number;
  name: string;
  provider: string;
  ok: boolean;
  status_code: number | null;
  message: string;
}

export interface PerfAssetSummary {
  url: string;
  kind: "script" | "stylesheet" | "image" | "font" | "other" | string;
  size_bytes: number | null;
  content_encoding: string | null;
  cache_control: string | null;
  render_blocking: boolean;
  status_code: number | null;
}

export interface CoreWebVitalsReport {
  performance_score: number | null;
  accessibility_score: number | null;
  best_practices_score: number | null;
  seo_score: number | null;
  lcp_ms: number | null;
  cls: number | null;
  inp_ms: number | null;
  fcp_ms: number | null;
  ttfb_ms: number | null;
  tbt_ms: number | null;
  error: string | null;
}

export interface PerfFinding {
  id: string;
  severity: "pass" | "info" | "warn" | "fail" | string;
  title: string;
  detail: string;
}

export interface PerfHistoryPoint {
  id: number;
  domain: string;
  checked_at: string;
  ttfb_ms: number;
  html_bytes: number;
  total_sampled_bytes: number;
  score: number;
  pagespeed_score: number | null;
}

export interface PerformanceAuditReport {
  domain: string;
  final_url: string;
  status_code: number | null;
  ttfb_ms: number;
  total_fetch_ms: number;
  html_bytes: number;
  html_encoding: string | null;
  cache_control: string | null;
  http_version: string;
  script_count: number;
  blocking_script_count: number;
  stylesheet_count: number;
  image_count: number;
  images_missing_dimensions: number;
  images_missing_lazy: number;
  font_count: number;
  total_sampled_asset_bytes: number;
  assets: PerfAssetSummary[];
  pagespeed: CoreWebVitalsReport | null;
  score: number;
  grade: string;
  findings: PerfFinding[];
  error: string | null;
}

export interface AppUpdateInfo {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_name: string;
  release_url: string;
  download_url: string | null;
  asset_name?: string | null;
  asset_size?: number | null;
  platform_label?: string;
  can_auto_install?: boolean;
  published_at: string | null;
  notes: string;
  checked_at: string;
}

export interface UpdateInstallProgress {
  stage: "downloading" | "installing" | "restarting" | "error";
  downloaded_bytes: number;
  total_bytes: number | null;
  percent: number | null;
  message: string;
}

export interface CrawledLinkItem {
  url: string;
  source_type: "link" | "asset" | string;
  internal: boolean;
  status_code: number | null;
  final_url: string | null;
  redirect_hops: number;
  latency_ms: number;
  state: "ok" | "redirect" | "broken" | "mixed_content" | string;
  error: string | null;
}

export interface LinkCrawlReport {
  domain: string;
  start_url: string;
  total_checked: number;
  ok_count: number;
  redirect_count: number;
  broken_count: number;
  mixed_content_count: number;
  internal_count: number;
  external_count: number;
  score: number;
  grade: string;
  links: CrawledLinkItem[];
  findings: PerfFinding[];
  error: string | null;
}

export interface ComplianceFinding {
  id: string;
  severity: "pass" | "info" | "warn" | "fail" | string;
  title: string;
  detail: string;
  snippet: string | null;
}

export interface AccessibilityAudit {
  score: number;
  grade: string;
  html_lang: string | null;
  has_main_landmark: boolean;
  has_skip_link: boolean;
  h1_count: number;
  heading_skips: string[];
  images_total: number;
  images_missing_alt: number;
  inputs_total: number;
  inputs_missing_label: number;
  empty_links_or_buttons: number;
  duplicate_id_count: number;
  zoom_disabled: boolean;
  findings: ComplianceFinding[];
}

export interface DetectedTracker {
  name: string;
  category: string;
  domain: string;
  url_sample: string;
}

export interface PrivacyAudit {
  score: number;
  grade: string;
  trackers: DetectedTracker[];
  third_party_domains: string[];
  cmp_detected: string | null;
  has_privacy_link: boolean;
  has_terms_link: boolean;
  pre_consent_cookie_count: number;
  referrer_policy: string | null;
  permissions_policy: string | null;
  findings: ComplianceFinding[];
}

export interface SriResourceItem {
  url: string;
  kind: "script" | "stylesheet" | string;
  third_party: boolean;
  has_integrity: boolean;
  has_crossorigin: boolean;
  computed_sha384: string | null;
  suggested_tag: string | null;
  outdated_library: string | null;
}

export interface SriAudit {
  score: number;
  grade: string;
  external_count: number;
  missing_sri_count: number;
  outdated_count: number;
  resources: SriResourceItem[];
  findings: ComplianceFinding[];
}

export interface CspAudit {
  score: number;
  grade: string;
  raw_header: string | null;
  report_only_header: string | null;
  has_unsafe_inline: boolean;
  has_unsafe_eval: boolean;
  has_wildcard: boolean;
  suggested_csp: string;
  observed_origins: string[];
  findings: ComplianceFinding[];
}

export interface SiteComplianceReport {
  domain: string;
  final_url: string;
  status_code: number | null;
  fetched_at: string;
  accessibility: AccessibilityAudit;
  privacy: PrivacyAudit;
  sri: SriAudit;
  csp: CspAudit;
  overall_score: number;
  overall_grade: string;
  error: string | null;
}

export interface BimiSvgValidation {
  record_found: boolean;
  logo_url: string | null;
  vmc_url: string | null;
  svg_reachable: boolean;
  svg_bytes: number | null;
  tiny_ps_valid: boolean;
  vmc_reachable: boolean | null;
  issues: string[];
  summary: string;
}

export interface SpfIpReputationItem {
  ip: string;
  listed_zones: string[];
  clean: boolean;
}

export interface EmailDeliverabilityAudit {
  domain: string;
  bimi: BimiSvgValidation;
  spf_ips_checked: SpfIpReputationItem[];
  listed_ip_count: number;
  summary: string;
}

export interface AuditSnapshotInput {
  domain: string;
  health_score: number;
  health_grade: string;
  open_ports_count: number;
  social_score: number | null;
  seo_score: number | null;
  perf_score: number | null;
  a11y_score: number | null;
  privacy_score: number | null;
  category_scores_json: string;
  summary_json: string;
}

export interface AuditSnapshotRecord extends AuditSnapshotInput {
  id: number;
  captured_at: string;
}

export interface DmarcArchiveInput {
  domain: string;
  org_name: string;
  report_id: string;
  date_begin: number;
  date_end: number;
  total_messages: number;
  pass_count: number;
  fail_count: number;
  dkim_pass_count: number;
  spf_pass_count: number;
}

export interface DmarcArchiveRecord extends DmarcArchiveInput {
  id: number;
  saved_at: string;
}

export interface GeoDnsRegionResult {
  region_id: string;
  region_label: string;
  ecs_subnet: string;
  status: "ok" | "empty" | "nxdomain" | "error" | string;
  answers: string[];
  ttls: number[];
  latency_ms: number;
  error: string | null;
}

export interface GeoDnsReport {
  domain: string;
  record_type: string;
  queried_at: string;
  divergent: boolean;
  unique_answer_sets: number;
  regions: GeoDnsRegionResult[];
  summary: string;
}

export interface WellKnownFileResult {
  path: string;
  label: string;
  found: boolean;
  status_code: number | null;
  content_type: string | null;
  bytes: number;
  summary: string;
  issues: string[];
  excerpt: string | null;
}

export interface SecurityTxtParsed {
  found: boolean;
  contacts: string[];
  expires: string | null;
  expired: boolean;
  expiring_soon: boolean;
  encryption: string[];
  canonical: string[];
  policy: string[];
  pgp_signed: boolean;
  issues: string[];
}

export interface AiBotPolicyItem {
  bot: string;
  vendor: string;
  status: "allowed" | "blocked" | "unspecified" | string;
  matched_rule: string | null;
}

export interface WellKnownPolicyReport {
  domain: string;
  final_origin: string;
  fetched_at: string;
  security_txt: SecurityTxtParsed;
  files: WellKnownFileResult[];
  ai_bots: AiBotPolicyItem[];
  robots_found: boolean;
  score: number;
  grade: string;
  error: string | null;
}

export interface ProviderRecordItem {
  id: string;
  record_type: string;
  name: string;
  value: string;
  ttl: number;
  proxied: boolean | null;
  priority: number | null;
}

export interface ProviderZoneReport {
  provider: string;
  domain: string;
  zone_id: string | null;
  zone_name: string | null;
  fetched_at: string;
  record_count: number;
  proxied_count: number;
  records: ProviderRecordItem[];
  error: string | null;
}

export interface ProviderCredentialSummary {
  provider: string;
  label: string;
  has_token: boolean;
  extra_id: string | null;
  updated_at: string;
}

export interface PublicIpInfo {
  ipv4: string | null;
  ipv6: string | null;
  primary_ip: string | null;
  city: string | null;
  region: string | null;
  country: string | null;
  country_code: string | null;
  isp: string | null;
  org: string | null;
  asn: number | null;
  timezone: string | null;
  source: string | null;
  fetched_at: string;
  error: string | null;
}

export interface StagingProbeEndpoint {
  label: string;
  target_ip: string | null;
  url: string;
  final_url: string;
  http_status: number | null;
  http_version: string | null;
  ttfb_ms: number;
  redirect_hops: string[];
  content_type: string | null;
  body_bytes: number;
  body_sha256: string | null;
  headers: HttpHeaderItem[];
  tls_valid: boolean | null;
  tls_hostname_match: boolean | null;
  tls_issuer: string | null;
  tls_subject: string | null;
  tls_days_remaining: number | null;
  tls_error: string | null;
  error: string | null;
}

export interface StagingHeaderDiff {
  name: string;
  live_value: string | null;
  staging_value: string | null;
}

export interface StagingComparisonReport {
  domain: string;
  path: string;
  scheme: string;
  staging_ip: string;
  checked_at: string;
  staging: StagingProbeEndpoint;
  live: StagingProbeEndpoint | null;
  status_matches: boolean | null;
  body_hash_matches: boolean | null;
  header_diffs: StagingHeaderDiff[];
  warnings: string[];
}

export interface LocalHostsEntry {
  line_number: number;
  ip: string;
  hostnames: string[];
  commented: boolean;
  raw_line: string;
}

export interface LocalHostsSplitDnsReport {
  domain: string;
  hosts_file_path: string;
  hosts_file_readable: boolean;
  hosts_file_error: string | null;
  matching_entries: LocalHostsEntry[];
  system_a: string[];
  system_aaaa: string[];
  cloudflare_a: string[];
  cloudflare_aaaa: string[];
  google_a: string[];
  google_aaaa: string[];
  status: string;
  summary: string;
  os_platform: string;
  flush_command: string;
  checked_at: string;
}

export interface HttpWorkbenchRequest {
  url: string;
  method: string;
  origin: string | null;
  request_method: string | null;
  user_agent: string | null;
  custom_headers: [string, string][];
  resolve_ip: string | null;
  follow_redirects: boolean;
}

export interface CorsSummary {
  allow_origin: string | null;
  allow_methods: string | null;
  allow_headers: string | null;
  allow_credentials: string | null;
  max_age: string | null;
  expose_headers: string | null;
  origin_permitted: boolean | null;
}

export interface CacheSummary {
  cache_control: string | null;
  cf_cache_status: string | null;
  x_cache: string | null;
  x_vercel_cache: string | null;
  age: string | null;
  etag: string | null;
  vary: string | null;
  via: string | null;
  expires: string | null;
  verdict: string;
}

export interface HttpWorkbenchReport {
  url: string;
  final_url: string;
  method: string;
  resolved_ip_override: string | null;
  http_status: number | null;
  http_version: string | null;
  alt_svc_http3: boolean;
  content_encoding: string | null;
  content_type: string | null;
  ttfb_ms: number;
  body_bytes: number;
  body_sha256: string | null;
  redirect_hops: string[];
  cors: CorsSummary;
  cache: CacheSummary;
  headers: HttpHeaderItem[];
  fetched_at: string;
  error: string | null;
}

export interface AuthoritativeServerAudit {
  nameserver: string;
  ip: string;
  ip_version: string;
  subnet_24: string | null;
  reachable_udp: boolean;
  reachable_tcp: boolean;
  authoritative_aa: boolean;
  rcode: string;
  soa_serial: number | null;
  ns_records_returned: string[];
  latency_ms: number;
  axfr_status: string;
  axfr_record_count: number;
  axfr_sample: string[];
  error: string | null;
}

export interface AuthoritativeAuditIssue {
  severity: string;
  code: string;
  title: string;
  detail: string;
}

export interface AuthoritativeAuditReport {
  domain: string;
  checked_at: string;
  nameservers: AuthoritativeServerAudit[];
  soa_consistent: boolean;
  serial_min: number | null;
  serial_max: number | null;
  axfr_vulnerable_count: number;
  lame_count: number;
  tcp_failure_count: number;
  unique_subnets: number;
  grade: string;
  issues: AuthoritativeAuditIssue[];
  error: string | null;
}

export interface TlsProtocolProbe {
  version: string;
  supported: boolean;
  deprecated: boolean;
  negotiated_cipher: string | null;
  detail: string;
  latency_ms: number;
}

export interface TlsRevocationEndpoint {
  kind: string;
  url: string;
  reachable: boolean;
  http_status: number | null;
  latency_ms: number;
  error: string | null;
}

export interface TlsDeepAuditFinding {
  severity: string;
  title: string;
  detail: string;
}

export interface TlsDeepAuditReport {
  host: string;
  port: number;
  resolved_ip: string | null;
  checked_at: string;
  protocols: TlsProtocolProbe[];
  ocsp_stapling_supported: boolean | null;
  ocsp_stapling_detail: string;
  revocation_endpoints: TlsRevocationEndpoint[];
  leaf_key_algorithm: string | null;
  leaf_key_bits: number | null;
  leaf_signature_algorithm: string | null;
  chain_min_days_remaining: number | null;
  grade: string;
  findings: TlsDeepAuditFinding[];
  error: string | null;
}

export interface BulkIpScanItem {
  ip: string;
  ip_version: string;
  scope: string;
  is_public: boolean;
  ptr: string | null;
  asn: number | null;
  as_org: string | null;
  country_code: string | null;
  dnsbl_listed: string[];
  open_ports: number[];
  risky_ports: number[];
  status: string;
  latency_ms: number;
}

export interface BulkIpScanReport {
  checked_at: string;
  total_requested: number;
  truncated: boolean;
  items: BulkIpScanItem[];
  elapsed_ms: number;
}

export interface ChangeLedgerInput {
  domain: string;
  event_type: string;
  field: string;
  severity: string;
  message: string;
  source: string;
  muted: boolean;
  detected_at?: string | null;
}

export interface ChangeLedgerEntry {
  id: number;
  domain: string;
  event_type: string;
  field: string;
  severity: string;
  message: string;
  source: string;
  muted: boolean;
  detected_at: string;
}

export interface DomainNoteInput {
  domain: string;
  owner: string;
  technical_contact: string;
  registrar_account: string;
  hosting_provider: string;
  panel_url: string;
  auto_renew: boolean;
  tags: string[];
  notes: string;
}

export interface DomainNoteRecord extends DomainNoteInput {
  updated_at: string;
}

export interface ThreatIntelKeySummary {
  provider: string;
  label: string;
  has_key: boolean;
  key_hint: string | null;
  updated_at: string;
}

export interface ThreatIntelKeyTestResult {
  provider: string;
  ok: boolean;
  message: string;
  latency_ms: number;
}

export interface ProtectiveDnsVerdict {
  resolver: string;
  resolver_ip: string;
  status: "clean" | "blocked" | "error";
  returned_ips: string[];
  detail: string;
  latency_ms: number;
}

export interface ThreatFeedMatch {
  feed: string;
  status: "clean" | "listed" | "unavailable";
  matched_entries: string[];
  cached_entries: number;
  feed_updated_at: string | null;
  detail: string;
}

export interface VirusTotalSummary {
  configured: boolean;
  status:
    | "clean"
    | "suspicious"
    | "malicious"
    | "not_found"
    | "unconfigured"
    | "error";
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation: number | null;
  categories: string[];
  flagging_vendors: string[];
  portal_url: string;
  error: string | null;
}

export interface GoogleSafeBrowsingSummary {
  configured: boolean;
  status: "clean" | "malicious" | "unconfigured" | "error";
  threats: string[];
  matched_urls: string[];
  error: string | null;
}

export interface AbuseIpDbEntry {
  ip: string;
  abuse_confidence_score: number;
  total_reports: number;
  distinct_users: number;
  country_code: string | null;
  isp: string | null;
  usage_type: string | null;
  is_tor: boolean;
  last_reported_at: string | null;
  error: string | null;
}

export interface AbuseIpDbSummary {
  configured: boolean;
  status: "clean" | "caution" | "malicious" | "unconfigured" | "error";
  max_confidence_score: number;
  entries: AbuseIpDbEntry[];
  error: string | null;
}

export interface UrlscanSummary {
  configured: boolean;
  status: "clean" | "malicious" | "no_scans" | "error";
  total_scans: number;
  malicious_scans: number;
  tags: string[];
  recent_result_urls: string[];
  portal_url: string;
  error: string | null;
}

export interface ReputationSignal {
  severity: "critical" | "high" | "medium" | "low" | "info";
  source: string;
  title: string;
  detail: string;
  score_delta: number;
}

export interface DomainReputationReport {
  domain: string;
  checked_at: string;
  score: number;
  grade: string;
  verdict: "Clean" | "Caution" | "Suspicious" | "Malicious";
  risk_level: "low" | "medium" | "high" | "critical";
  protective_dns: ProtectiveDnsVerdict[];
  threat_feeds: ThreatFeedMatch[];
  virustotal: VirusTotalSummary;
  google_safebrowsing: GoogleSafeBrowsingSummary;
  abuseipdb: AbuseIpDbSummary;
  urlscan: UrlscanSummary;
  signals: ReputationSignal[];
  resolved_ips: string[];
  domain_age_days: number | null;
  is_punycode: boolean;
  latency_ms: number;
}
