use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize)]
pub struct QueryRequest {
    pub domain: String,
    pub record_types: Vec<String>,
    pub resolvers: Vec<String>,
    pub custom_resolver: Option<String>,
    pub dkim_selectors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRecordItem {
    pub name: String,
    pub record_type: String,
    pub ttl: u32,
    pub class: String,
    pub value: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordTypeResult {
    pub record_type: String,
    /// "ok" | "no_records" | "nxdomain" | "error"
    pub status: String,
    pub latency_ms: u64,
    pub records: Vec<DnsRecordItem>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolverResult {
    pub id: String,
    pub label: String,
    pub address: String,
    pub total_latency_ms: u64,
    /// "ok" | "error"
    pub status: String,
    pub error: Option<String>,
    pub results: Vec<RecordTypeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropagationRow {
    pub record_type: String,
    /// "consistent" | "divergent" | "empty" | "partial_error"
    pub status: String,
    pub answers_by_resolver: BTreeMap<String, Vec<String>>,
    pub status_by_resolver: BTreeMap<String, String>,
    pub latency_by_resolver: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpfLookupNode {
    pub mechanism: String,
    pub target: String,
    pub lookups_added: u32,
    pub depth: u8,
    pub raw_record: Option<String>,
    pub error: Option<String>,
    pub children: Vec<SpfLookupNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpfCheck {
    /// "pass" | "warn" | "fail" | "missing"
    pub status: String,
    pub summary: String,
    pub raw_record: Option<String>,
    pub mechanisms: Vec<String>,
    pub all_qualifier: Option<String>,
    pub dns_lookup_count: u32,
    pub recursive_lookup_count: u32,
    pub lookup_tree: Vec<SpfLookupNode>,
    pub flattened_ips: Vec<String>,
    pub flattened_record: Option<String>,
    pub duplicate_includes: Vec<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmarcCheck {
    /// "pass" | "warn" | "fail" | "missing"
    pub status: String,
    pub summary: String,
    pub raw_record: Option<String>,
    pub policy: Option<String>,
    pub subdomain_policy: Option<String>,
    pub pct: Option<u8>,
    pub rua: Vec<String>,
    pub ruf: Vec<String>,
    pub adkim: Option<String>,
    pub aspf: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkimSelectorResult {
    pub selector: String,
    pub found: bool,
    pub cname_target: Option<String>,
    pub raw_record: Option<String>,
    pub key_type: Option<String>,
    pub public_key_present: bool,
    /// "pass" | "warn" | "missing"
    pub status: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkimCheck {
    /// "pass" | "warn" | "fail" | "missing"
    pub status: String,
    pub summary: String,
    pub checked_selectors: Vec<String>,
    pub results: Vec<DkimSelectorResult>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnssecCheck {
    /// "pass" | "warn" | "fail" | "unsigned"
    pub status: String,
    pub summary: String,
    pub ds_records: Vec<String>,
    pub dnskey_records: Vec<String>,
    pub validated: bool,
    pub validation_error: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtaStsCheck {
    /// "pass" | "warn" | "fail" | "missing"
    pub status: String,
    pub summary: String,
    pub dns_record: Option<String>,
    pub policy_id: Option<String>,
    pub policy_fetched: bool,
    pub mode: Option<String>,
    pub max_age: Option<u64>,
    pub mx_patterns: Vec<String>,
    pub raw_policy: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsRptCheck {
    /// "pass" | "warn" | "fail" | "missing"
    pub status: String,
    pub summary: String,
    pub raw_record: Option<String>,
    pub rua: Vec<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BimiCheck {
    /// "pass" | "warn" | "missing"
    pub status: String,
    pub summary: String,
    pub raw_record: Option<String>,
    pub logo_url: Option<String>,
    pub authority_url: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaneTlsaRecord {
    pub mx_host: String,
    pub port: u16,
    pub usage: u8,
    pub usage_label: String,
    pub selector: u8,
    pub selector_label: String,
    pub matching_type: u8,
    pub matching_type_label: String,
    pub certificate_data: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaneCheck {
    /// "pass" | "warn" | "missing"
    pub status: String,
    pub summary: String,
    pub mx_checked: Vec<String>,
    pub records: Vec<DaneTlsaRecord>,
    pub dnssec_required_met: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub spf: SpfCheck,
    pub dmarc: DmarcCheck,
    pub dkim: DkimCheck,
    pub dnssec: DnssecCheck,
    pub mta_sts: MtaStsCheck,
    pub tls_rpt: TlsRptCheck,
    pub bimi: BimiCheck,
    pub dane: DaneCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpMxProbe {
    pub mx_host: String,
    pub priority: u16,
    pub ip: Option<String>,
    pub ptr_records: Vec<String>,
    pub fcrdns_valid: bool,
    pub banner_matches_ptr: bool,
    pub reachable: bool,
    pub banner: Option<String>,
    pub ehlo_extensions: Vec<String>,
    pub supports_starttls: bool,
    pub starttls_negotiated: bool,
    pub tls_version: Option<String>,
    pub tls_cert_valid: Option<bool>,
    pub tls_cert_cn: Option<String>,
    pub tls_days_remaining: Option<i64>,
    pub latency_ms: u64,
    pub issues: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpDeliverabilityReport {
    pub domain: String,
    pub mx_count: usize,
    pub tested_count: usize,
    pub port25_blocked_suspected: bool,
    pub latency_ms: u64,
    pub servers: Vec<SmtpMxProbe>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoisInfo {
    /// "ok" | "not_found" | "error"
    pub status: String,
    pub queried_domain: String,
    pub servers_queried: Vec<String>,
    pub latency_ms: u64,
    pub registrar: Option<String>,
    pub registrar_url: Option<String>,
    pub registrar_iana_id: Option<String>,
    pub created_date: Option<String>,
    pub updated_date: Option<String>,
    pub expiry_date: Option<String>,
    pub days_until_expiry: Option<i64>,
    pub registrant_org: Option<String>,
    pub registrant_country: Option<String>,
    pub abuse_email: Option<String>,
    pub abuse_phone: Option<String>,
    pub dnssec: Option<String>,
    pub statuses: Vec<String>,
    pub name_servers: Vec<String>,
    pub raw_text: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedTech {
    pub name: String,
    pub category: String,
    pub version: Option<String>,
    /// "high" | "medium"
    pub confidence: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpHeaderItem {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityHeaderStatus {
    pub name: String,
    pub present: bool,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieAuditItem {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebFileCheck {
    pub path: String,
    pub label: String,
    /// "hygiene" | "security" | "exposure"
    pub category: String,
    /// "found" | "missing" | "exposed" | "error"
    pub status: String,
    pub http_status: Option<u16>,
    pub summary: String,
    pub preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSecurityAudit {
    pub cookies: Vec<CookieAuditItem>,
    pub cors_acao: Option<String>,
    pub cors_acac: bool,
    pub cors_issue: Option<String>,
    pub mixed_content_urls: Vec<String>,
    pub files: Vec<WebFileCheck>,
    pub exposed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebsiteInfo {
    /// "ok" | "no_website" | "error"
    pub status: String,
    pub url: Option<String>,
    pub final_url: Option<String>,
    pub http_status: Option<u16>,
    pub https: bool,
    pub http3_supported: bool,
    pub alt_svc: Option<String>,
    pub latency_ms: u64,
    pub title: Option<String>,
    pub description: Option<String>,
    pub generator: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub content_type: Option<String>,
    pub technologies: Vec<DetectedTech>,
    pub wordpress_plugins: Vec<String>,
    pub security_headers: Vec<SecurityHeaderStatus>,
    pub response_headers: Vec<HttpHeaderItem>,
    pub script_urls: Vec<String>,
    pub stylesheet_urls: Vec<String>,
    pub security_audit: Option<WebSecurityAudit>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlacklistEntry {
    pub list_name: String,
    pub zone: String,
    pub target: String,
    /// "Domain" | "Web IP (A)" | "Mail IP (MX)"
    pub target_role: String,
    /// "clean" | "listed" | "policy" | "blocked" | "error"
    pub status: String,
    pub return_codes: Vec<String>,
    pub detail: Option<String>,
    pub delist_url: Option<String>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckItem {
    pub id: String,
    /// "Reputation" | "DNS" | "Email" | "TLS & Web" | "Infrastructure"
    pub category: String,
    pub title: String,
    /// "pass" | "warn" | "fail" | "info"
    pub status: String,
    /// "critical" | "high" | "medium" | "low" | "info"
    pub severity: String,
    pub detail: String,
    pub why_it_matters: Option<String>,
    pub remediation_steps: Vec<String>,
    pub suggested_snippet: Option<String>,
    pub snippet_label: Option<String>,
    pub reference_url: Option<String>,
    pub points: u32,
    pub max_points: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainHealthReport {
    pub score: u32,
    /// "A+" | "A" | "B" | "C" | "D" | "F"
    pub grade: String,
    /// "healthy" | "caution" | "at_risk"
    pub overall_status: String,
    pub summary: String,
    /// "clean" | "caution" | "listed"
    pub spam_status: String,
    pub spam_summary: String,
    pub blacklists_checked: usize,
    pub blacklists_listed: usize,
    pub blacklists_blocked: usize,
    pub checked_ips: Vec<String>,
    pub domain_blacklists: Vec<BlacklistEntry>,
    pub ip_blacklists: Vec<BlacklistEntry>,
    pub checks: Vec<HealthCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TakeoverFinding {
    pub provider: String,
    pub cname_target: String,
    /// "high" | "medium"
    pub confidence: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainItem {
    pub subdomain: String,
    pub live: bool,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub cname: Option<String>,
    pub sources: Vec<String>,
    pub takeover_risk: Option<TakeoverFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainSourceStatus {
    pub name: String,
    /// "ok" | "timeout" | "rate_limited" | "error"
    pub status: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainDiscoveryReport {
    pub apex_domain: String,
    pub total_found: usize,
    pub live_count: usize,
    pub ct_only_count: usize,
    pub takeover_count: usize,
    pub wildcard_detected: bool,
    pub wildcard_ips: Vec<String>,
    /// "ok" | "timeout" | "error"
    pub ct_status: String,
    pub ct_note: Option<String>,
    pub passive_sources: Vec<SubdomainSourceStatus>,
    pub probe_count: usize,
    pub latency_ms: u64,
    pub subdomains: Vec<SubdomainItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanItem {
    pub port: u16,
    pub service: String,
    pub category: String,
    /// "open" | "closed" | "filtered" | "error"
    pub status: String,
    pub latency_ms: u64,
    pub banner: Option<String>,
    /// "normal" | "caution" | "high"
    pub risk_level: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanReport {
    pub target_host: String,
    pub target_ip: Option<String>,
    pub available_ips: Vec<String>,
    pub open_count: usize,
    pub closed_count: usize,
    pub filtered_count: usize,
    pub total_checked: usize,
    pub latency_ms: u64,
    pub ports: Vec<PortScanItem>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertInfo {
    pub subject: String,
    pub common_name: Option<String>,
    pub issuer: String,
    pub issuer_org: Option<String>,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub serial_hex: String,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<u32>,
    pub sha256_fingerprint: String,
    pub is_ca: bool,
    pub is_self_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsReport {
    pub status: String,
    pub host: String,
    pub port: u16,
    pub starttls: Option<String>,
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub chain_valid: bool,
    pub hostname_match: bool,
    pub verification_error: Option<String>,
    pub days_remaining: Option<i64>,
    pub handshake_ms: u64,
    pub certificates: Vec<TlsCertInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpNetworkInfo {
    pub ip: String,
    pub ip_version: String,
    pub roles: Vec<String>,
    pub hostnames: Vec<String>,
    pub ptr_records: Vec<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub cidr: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub provider_type: String,
    pub provider_name: Option<String>,
    pub is_anycast_cdn: bool,
    /// "valid" | "invalid" | "not_found" | "unknown"
    pub rpki_status: Option<String>,
    pub rpki_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkReport {
    pub status: String,
    pub latency_ms: u64,
    pub ips: Vec<IpNetworkInfo>,
    pub unique_asns: usize,
    pub countries: Vec<String>,
    pub cdn_detected: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracerouteHop {
    pub hop: u8,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub rtt_ms: Vec<f64>,
    pub avg_ms: Option<f64>,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracerouteReport {
    pub target: String,
    pub resolved_ip: Option<String>,
    pub tool_used: String,
    pub completed: bool,
    pub latency_ms: u64,
    pub hops: Vec<TracerouteHop>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtLogEntry {
    pub id: u64,
    pub issuer_name: String,
    pub issuer_org: String,
    pub common_name: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub is_expired: bool,
    pub is_wildcard: bool,
    pub serial_number: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtIssuerSummary {
    pub issuer_org: String,
    pub total_certs: usize,
    pub active_certs: usize,
    pub caa_authorized: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtHistoryReport {
    pub domain: String,
    pub total_certs: usize,
    pub active_certs: usize,
    pub expired_certs: usize,
    pub wildcard_certs: usize,
    pub caa_records: Vec<String>,
    pub unauthorized_issuers: Vec<String>,
    pub issuers: Vec<CtIssuerSummary>,
    pub entries: Vec<CtLogEntry>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsTraceHop {
    pub step: usize,
    /// "Root" | "TLD" | "Authoritative" | "CNAME"
    pub level: String,
    pub zone: String,
    pub server_name: String,
    pub server_ip: String,
    pub rcode: String,
    pub authoritative: bool,
    pub latency_ms: u64,
    pub answers: Vec<String>,
    pub referrals: Vec<String>,
    pub glue_ips: Vec<String>,
    pub has_ds: bool,
    pub has_rrsig: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthoritativeNsCheck {
    pub nameserver: String,
    pub ip: Option<String>,
    pub reachable: bool,
    pub authoritative: bool,
    pub soa_serial: Option<u32>,
    pub ns_records: Vec<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsTraceReport {
    pub domain: String,
    pub record_type: String,
    pub total_ms: u64,
    pub hops: Vec<DnsTraceHop>,
    pub authoritative_checks: Vec<AuthoritativeNsCheck>,
    pub issues: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TyposquatCandidate {
    pub domain: String,
    pub fuzzer: String,
    pub registered: bool,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub mx_records: Vec<String>,
    pub ns_records: Vec<String>,
    /// "high" | "medium" | "low" | "none"
    pub risk_level: String,
    pub risk_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TyposquatReport {
    pub source_domain: String,
    pub total_generated: usize,
    pub total_checked: usize,
    pub registered_count: usize,
    pub high_risk_count: usize,
    pub active_web_count: usize,
    pub latency_ms: u64,
    pub candidates: Vec<TyposquatCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectHop {
    pub hop_index: usize,
    pub url: String,
    pub status_code: u16,
    pub status_text: String,
    pub location: Option<String>,
    pub resolved_next_url: Option<String>,
    pub latency_ms: u64,
    pub server: Option<String>,
    pub hsts: Option<String>,
    pub cache_control: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimingWaterfall {
    pub target_url: String,
    pub dns_ms: u64,
    pub tcp_ms: u64,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: u64,
    pub total_ms: u64,
    pub http_status: Option<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectChain {
    pub label: String,
    pub start_url: String,
    pub final_url: String,
    pub final_status: Option<u16>,
    pub hop_count: usize,
    pub total_ms: u64,
    pub has_loop: bool,
    pub hops: Vec<RedirectHop>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectReport {
    pub status: String,
    pub canonical_url: Option<String>,
    pub http_to_https: bool,
    pub canonical_consistent: bool,
    pub hsts_present: bool,
    pub hsts_max_age: Option<u64>,
    pub hsts_include_subdomains: bool,
    pub hsts_preload: bool,
    pub chains: Vec<RedirectChain>,
    pub waterfall: Option<TimingWaterfall>,
    pub issues: Vec<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkDomainResult {
    pub domain: String,
    pub status: String,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub mx_records: Vec<String>,
    pub ns_records: Vec<String>,
    pub mx_count: usize,
    pub ns_count: usize,
    pub http_status: Option<u16>,
    pub http_latency_ms: Option<u64>,
    pub final_url: Option<String>,
    pub ssl_valid: Option<bool>,
    pub ssl_days_remaining: Option<i64>,
    pub ssl_issuer: Option<String>,
    pub spf_status: String,
    pub spf_record: Option<String>,
    pub dmarc_status: String,
    pub dmarc_record: Option<String>,
    pub dnssec_status: String,
    pub registrar: Option<String>,
    pub domain_expiry_date: Option<String>,
    pub domain_days_remaining: Option<i64>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkProgressEvent {
    pub completed: usize,
    pub total: usize,
    pub result: BulkDomainResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorProbeRequest {
    pub target: String,
    pub mode: String,
    pub port: Option<u16>,
    pub resolver: Option<String>,
    pub record_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorProbeResult {
    pub timestamp: String,
    pub mode: String,
    pub target: String,
    pub status: String,
    pub total_ms: u64,
    pub dns_ms: Option<u64>,
    pub tcp_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub resolved_values: Vec<String>,
    pub summary: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeSampleRecord {
    pub id: i64,
    pub target: String,
    pub mode: String,
    pub status: String,
    pub total_ms: u64,
    pub dns_ms: Option<u64>,
    pub tcp_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub summary: String,
    pub error: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeIncident {
    pub started_at: String,
    pub ended_at: String,
    pub sample_count: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeHistoryReport {
    pub target: String,
    pub hours: u32,
    pub uptime_24h_pct: Option<f64>,
    pub uptime_7d_pct: Option<f64>,
    pub uptime_30d_pct: Option<f64>,
    pub avg_ms: u64,
    pub p95_ms: u64,
    pub total_checks: usize,
    pub down_checks: usize,
    pub samples: Vec<UptimeSampleRecord>,
    pub incidents: Vec<UptimeIncident>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebhookEndpointInput {
    pub id: Option<i64>,
    pub name: String,
    /// "slack" | "discord" | "teams" | "ntfy" | "generic"
    pub provider: String,
    pub url: String,
    pub enabled: bool,
    pub events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEndpoint {
    pub id: i64,
    pub name: String,
    pub provider: String,
    pub url: String,
    pub enabled: bool,
    pub events: Vec<String>,
    pub last_sent_at: Option<String>,
    pub last_status: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookDispatchResult {
    pub id: i64,
    pub name: String,
    pub provider: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfAssetSummary {
    pub url: String,
    /// "script" | "stylesheet" | "image" | "font" | "other"
    pub kind: String,
    pub size_bytes: Option<u64>,
    pub content_encoding: Option<String>,
    pub cache_control: Option<String>,
    pub render_blocking: bool,
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreWebVitalsReport {
    pub performance_score: Option<u8>,
    pub accessibility_score: Option<u8>,
    pub best_practices_score: Option<u8>,
    pub seo_score: Option<u8>,
    pub lcp_ms: Option<f64>,
    pub cls: Option<f64>,
    pub inp_ms: Option<f64>,
    pub fcp_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub tbt_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfFinding {
    pub id: String,
    /// "pass" | "info" | "warn" | "fail"
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfHistoryPoint {
    pub id: i64,
    pub domain: String,
    pub checked_at: String,
    pub ttfb_ms: u64,
    pub html_bytes: u64,
    pub total_sampled_bytes: u64,
    pub score: u8,
    pub pagespeed_score: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceAuditReport {
    pub domain: String,
    pub final_url: String,
    pub status_code: Option<u16>,
    pub ttfb_ms: u64,
    pub total_fetch_ms: u64,
    pub html_bytes: u64,
    pub html_encoding: Option<String>,
    pub cache_control: Option<String>,
    pub http_version: String,
    pub script_count: usize,
    pub blocking_script_count: usize,
    pub stylesheet_count: usize,
    pub image_count: usize,
    pub images_missing_dimensions: usize,
    pub images_missing_lazy: usize,
    pub font_count: usize,
    pub total_sampled_asset_bytes: u64,
    pub assets: Vec<PerfAssetSummary>,
    pub pagespeed: Option<CoreWebVitalsReport>,
    pub score: u8,
    pub grade: String,
    pub findings: Vec<PerfFinding>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawledLinkItem {
    pub url: String,
    /// "link" | "asset"
    pub source_type: String,
    pub internal: bool,
    pub status_code: Option<u16>,
    pub final_url: Option<String>,
    pub redirect_hops: usize,
    pub latency_ms: u64,
    /// "ok" | "redirect" | "broken" | "mixed_content"
    pub state: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkCrawlReport {
    pub domain: String,
    pub start_url: String,
    pub total_checked: usize,
    pub ok_count: usize,
    pub redirect_count: usize,
    pub broken_count: usize,
    pub mixed_content_count: usize,
    pub internal_count: usize,
    pub external_count: usize,
    pub score: u8,
    pub grade: String,
    pub links: Vec<CrawledLinkItem>,
    pub findings: Vec<PerfFinding>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceFinding {
    pub id: String,
    /// "pass" | "info" | "warn" | "fail"
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessibilityAudit {
    pub score: u8,
    pub grade: String,
    pub html_lang: Option<String>,
    pub has_main_landmark: bool,
    pub has_skip_link: bool,
    pub h1_count: usize,
    pub heading_skips: Vec<String>,
    pub images_total: usize,
    pub images_missing_alt: usize,
    pub inputs_total: usize,
    pub inputs_missing_label: usize,
    pub empty_links_or_buttons: usize,
    pub duplicate_id_count: usize,
    pub zoom_disabled: bool,
    pub findings: Vec<ComplianceFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedTracker {
    pub name: String,
    pub category: String,
    pub domain: String,
    pub url_sample: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyAudit {
    pub score: u8,
    pub grade: String,
    pub trackers: Vec<DetectedTracker>,
    pub third_party_domains: Vec<String>,
    pub cmp_detected: Option<String>,
    pub has_privacy_link: bool,
    pub has_terms_link: bool,
    pub pre_consent_cookie_count: usize,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub findings: Vec<ComplianceFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SriResourceItem {
    pub url: String,
    /// "script" | "stylesheet"
    pub kind: String,
    pub third_party: bool,
    pub has_integrity: bool,
    pub has_crossorigin: bool,
    pub computed_sha384: Option<String>,
    pub suggested_tag: Option<String>,
    pub outdated_library: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SriAudit {
    pub score: u8,
    pub grade: String,
    pub external_count: usize,
    pub missing_sri_count: usize,
    pub outdated_count: usize,
    pub resources: Vec<SriResourceItem>,
    pub findings: Vec<ComplianceFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CspAudit {
    pub score: u8,
    pub grade: String,
    pub raw_header: Option<String>,
    pub report_only_header: Option<String>,
    pub has_unsafe_inline: bool,
    pub has_unsafe_eval: bool,
    pub has_wildcard: bool,
    pub suggested_csp: String,
    pub observed_origins: Vec<String>,
    pub findings: Vec<ComplianceFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteComplianceReport {
    pub domain: String,
    pub final_url: String,
    pub status_code: Option<u16>,
    pub fetched_at: String,
    pub accessibility: AccessibilityAudit,
    pub privacy: PrivacyAudit,
    pub sri: SriAudit,
    pub csp: CspAudit,
    pub overall_score: u8,
    pub overall_grade: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BimiSvgValidation {
    pub record_found: bool,
    pub logo_url: Option<String>,
    pub vmc_url: Option<String>,
    pub svg_reachable: bool,
    pub svg_bytes: Option<usize>,
    pub tiny_ps_valid: bool,
    pub vmc_reachable: Option<bool>,
    pub issues: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpfIpReputationItem {
    pub ip: String,
    pub listed_zones: Vec<String>,
    pub clean: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailDeliverabilityAudit {
    pub domain: String,
    pub bimi: BimiSvgValidation,
    pub spf_ips_checked: Vec<SpfIpReputationItem>,
    pub listed_ip_count: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSnapshotInput {
    pub domain: String,
    pub health_score: u8,
    pub health_grade: String,
    pub open_ports_count: usize,
    pub social_score: Option<u8>,
    pub seo_score: Option<u8>,
    pub perf_score: Option<u8>,
    pub a11y_score: Option<u8>,
    pub privacy_score: Option<u8>,
    pub category_scores_json: String,
    pub summary_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSnapshotRecord {
    pub id: i64,
    pub domain: String,
    pub captured_at: String,
    pub health_score: u8,
    pub health_grade: String,
    pub open_ports_count: usize,
    pub social_score: Option<u8>,
    pub seo_score: Option<u8>,
    pub perf_score: Option<u8>,
    pub a11y_score: Option<u8>,
    pub privacy_score: Option<u8>,
    pub category_scores_json: String,
    pub summary_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmarcArchiveInput {
    pub domain: String,
    pub org_name: String,
    pub report_id: String,
    pub date_begin: i64,
    pub date_end: i64,
    pub total_messages: i64,
    pub pass_count: i64,
    pub fail_count: i64,
    pub dkim_pass_count: i64,
    pub spf_pass_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmarcArchiveRecord {
    pub id: i64,
    pub domain: String,
    pub org_name: String,
    pub report_id: String,
    pub date_begin: i64,
    pub date_end: i64,
    pub total_messages: i64,
    pub pass_count: i64,
    pub fail_count: i64,
    pub dkim_pass_count: i64,
    pub spf_pass_count: i64,
    pub saved_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryProgressEvent {
    pub stage: String,
    pub label: String,
    pub status: String,
    pub elapsed_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsOnlyResult {
    pub domain: String,
    pub resolver: ResolverResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQueryReport {
    pub domain: String,
    pub queried_at: String,
    pub resolvers: Vec<ResolverResult>,
    pub propagation: Vec<PropagationRow>,
    pub security: SecurityReport,
    pub tls: TlsReport,
    pub redirects: RedirectReport,
    pub network: NetworkReport,
    pub whois: WhoisInfo,
    pub website: WebsiteInfo,
    pub health: DomainHealthReport,
    pub subdomains: SubdomainDiscoveryReport,
    pub ports: PortScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneDnsblReport {
    pub target: String,
    /// "ip" | "domain"
    pub target_kind: String,
    pub resolved_ips: Vec<String>,
    pub checked_count: usize,
    pub listed_count: usize,
    pub blocked_count: usize,
    pub latency_ms: u64,
    pub entries: Vec<BlacklistEntry>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TldAvailabilityItem {
    pub domain: String,
    pub tld: String,
    /// "available" | "registered" | "unknown"
    pub status: String,
    pub has_dns: bool,
    pub registrar: Option<String>,
    pub expiry_date: Option<String>,
    pub latency_ms: u64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TldAvailabilityReport {
    pub base_name: String,
    pub checked_count: usize,
    pub available_count: usize,
    pub registered_count: usize,
    pub latency_ms: u64,
    pub items: Vec<TldAvailabilityItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RobotsFetchResult {
    pub domain: String,
    pub url: String,
    pub http_status: Option<u16>,
    pub found: bool,
    pub content: String,
    pub sitemaps: Vec<String>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PemDecodedItem {
    /// "CERTIFICATE" | "CSR"
    pub kind: String,
    pub subject: String,
    pub common_name: Option<String>,
    pub issuer: Option<String>,
    pub issuer_org: Option<String>,
    pub sans: Vec<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub days_remaining: Option<i64>,
    pub serial_hex: Option<String>,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<u32>,
    pub sha256_fingerprint: String,
    pub spki_sha256: Option<String>,
    pub is_ca: bool,
    pub is_self_signed: bool,
    pub tlsa_3_1_1: Option<String>,
    pub tlsa_3_0_1: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PemDecodeReport {
    pub items: Vec<PemDecodedItem>,
    pub chain_order_valid: Option<bool>,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpAddressMeta {
    pub ip: String,
    /// "IPv4" | "IPv6"
    pub ip_version: String,
    pub normalized: String,
    pub expanded: Option<String>,
    pub hex: String,
    pub integer: String,
    pub binary: Option<String>,
    pub scope: String,
    pub is_public: bool,
    pub is_private: bool,
    pub is_loopback: bool,
    pub is_multicast: bool,
    pub reverse_ptr_zone: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpPtrEntry {
    pub hostname: String,
    pub forward_ips: Vec<String>,
    pub fcrdns_valid: bool,
    pub generic_pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpBgpInfo {
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub as_holder: Option<String>,
    pub prefix: Option<String>,
    pub rir: Option<String>,
    pub allocated_date: Option<String>,
    pub country_code: Option<String>,
    pub provider_type: String,
    pub provider_name: Option<String>,
    pub is_anycast_cdn: bool,
    pub rpki_status: Option<String>,
    pub rpki_detail: Option<String>,
    pub announced: Option<bool>,
    pub neighbors_left: Option<usize>,
    pub neighbors_right: Option<usize>,
    pub neighbors_uncertain: Option<usize>,
    pub related_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpRdapInfo {
    /// "ok" | "not_found" | "skipped" | "error"
    pub status: String,
    pub rdap_server: Option<String>,
    pub handle: Option<String>,
    pub net_name: Option<String>,
    pub net_type: Option<String>,
    pub parent_handle: Option<String>,
    pub start_address: Option<String>,
    pub end_address: Option<String>,
    pub cidrs: Vec<String>,
    pub country: Option<String>,
    pub org_name: Option<String>,
    pub abuse_email: Option<String>,
    pub abuse_phone: Option<String>,
    pub tech_email: Option<String>,
    pub registered_date: Option<String>,
    pub last_changed_date: Option<String>,
    pub statuses: Vec<String>,
    pub remarks: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpGeoInfo {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub continent: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub postal: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
    pub utc_offset: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub domain: Option<String>,
    pub is_mobile: Option<bool>,
    pub is_proxy_or_vpn: Option<bool>,
    pub is_hosting: Option<bool>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpInternetDbInfo {
    pub indexed: bool,
    pub ports: Vec<u16>,
    pub hostnames: Vec<String>,
    pub cpes: Vec<String>,
    pub tags: Vec<String>,
    pub vulns: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpReputationInfo {
    /// "clean" | "caution" | "listed" | "skipped"
    pub status: String,
    pub is_tor_exit: bool,
    pub blacklists_checked: usize,
    pub blacklists_listed: usize,
    pub blacklists_blocked: usize,
    pub blacklists: Vec<BlacklistEntry>,
    pub internetdb: Option<IpInternetDbInfo>,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpHttpProbe {
    /// "https" | "http"
    pub scheme: String,
    pub url: String,
    pub reachable: bool,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub location: Option<String>,
    pub title: Option<String>,
    pub content_type: Option<String>,
    pub alt_svc: Option<String>,
    pub http3_supported: bool,
    pub waf_or_cdn_headers: Vec<String>,
    pub security_headers: Vec<SecurityHeaderStatus>,
    pub headers: Vec<HttpHeaderItem>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpReachabilityInfo {
    pub reachable: bool,
    pub probe_port: Option<u16>,
    pub samples_ms: Vec<u64>,
    pub min_ms: Option<u64>,
    pub avg_ms: Option<u64>,
    pub max_ms: Option<u64>,
    pub packet_loss_pct: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpAssociatedHost {
    pub hostname: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpRiskFinding {
    /// "critical" | "high" | "medium" | "low" | "info"
    pub severity: String,
    pub category: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpDeepScanReport {
    pub ip: String,
    pub queried_at: String,
    pub latency_ms: u64,
    /// "clean" | "caution" | "elevated_risk"
    pub posture: String,
    /// "low" | "medium" | "high"
    pub exposure_risk: String,
    pub summary: String,
    pub findings: Vec<IpRiskFinding>,
    pub meta: IpAddressMeta,
    pub ptr_records: Vec<IpPtrEntry>,
    pub fcrdns_overall: Option<bool>,
    pub bgp: IpBgpInfo,
    pub rdap: IpRdapInfo,
    pub geo: IpGeoInfo,
    pub reputation: IpReputationInfo,
    pub ports: PortScanReport,
    pub reachability: IpReachabilityInfo,
    pub tls_reports: Vec<TlsReport>,
    pub http_probes: Vec<IpHttpProbe>,
    pub associated_hosts: Vec<IpAssociatedHost>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeoMetaTag {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeoHreflangItem {
    pub lang: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeoJsonLdBlock {
    pub valid: bool,
    pub schema_type: Option<String>,
    pub raw_preview: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeoSitemapEntry {
    pub url: String,
    pub http_status: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeoFinding {
    /// "pass" | "warn" | "fail" | "info"
    pub severity: String,
    pub category: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeoAuditReport {
    pub domain: String,
    pub final_url: String,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub title: Option<String>,
    pub title_length: usize,
    pub description: Option<String>,
    pub description_length: usize,
    pub canonical_url: Option<String>,
    pub robots_meta: Option<String>,
    pub viewport: Option<String>,
    pub html_lang: Option<String>,
    pub favicon_url: Option<String>,
    pub og_title: Option<String>,
    pub og_description: Option<String>,
    pub og_image: Option<String>,
    pub og_url: Option<String>,
    pub og_type: Option<String>,
    pub og_site_name: Option<String>,
    pub twitter_card: Option<String>,
    pub twitter_title: Option<String>,
    pub twitter_description: Option<String>,
    pub twitter_image: Option<String>,
    pub twitter_site: Option<String>,
    pub h1_texts: Vec<String>,
    pub h2_count: usize,
    pub total_images: usize,
    pub missing_alt_count: usize,
    pub hreflangs: Vec<SeoHreflangItem>,
    pub json_ld_blocks: Vec<SeoJsonLdBlock>,
    pub meta_tags: Vec<SeoMetaTag>,
    pub sitemap_url: Option<String>,
    pub sitemap_found: bool,
    pub sitemap_url_count: usize,
    pub sitemap_samples: Vec<SeoSitemapEntry>,
    pub score: u8,
    pub grade: String,
    pub findings: Vec<SeoFinding>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoDnsRegionResult {
    pub region_id: String,
    pub region_label: String,
    pub ecs_subnet: String,
    /// "ok" | "empty" | "nxdomain" | "error"
    pub status: String,
    pub answers: Vec<String>,
    pub ttls: Vec<u32>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoDnsReport {
    pub domain: String,
    pub record_type: String,
    pub queried_at: String,
    pub divergent: bool,
    pub unique_answer_sets: usize,
    pub regions: Vec<GeoDnsRegionResult>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WellKnownFileResult {
    pub path: String,
    pub label: String,
    pub found: bool,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub bytes: usize,
    pub summary: String,
    pub issues: Vec<String>,
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityTxtParsed {
    pub found: bool,
    pub contacts: Vec<String>,
    pub expires: Option<String>,
    pub expired: bool,
    pub expiring_soon: bool,
    pub encryption: Vec<String>,
    pub canonical: Vec<String>,
    pub policy: Vec<String>,
    pub pgp_signed: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiBotPolicyItem {
    pub bot: String,
    pub vendor: String,
    /// "allowed" | "blocked" | "unspecified"
    pub status: String,
    pub matched_rule: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WellKnownPolicyReport {
    pub domain: String,
    pub final_origin: String,
    pub fetched_at: String,
    pub security_txt: SecurityTxtParsed,
    pub files: Vec<WellKnownFileResult>,
    pub ai_bots: Vec<AiBotPolicyItem>,
    pub robots_found: bool,
    pub score: u8,
    pub grade: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderRecordItem {
    pub id: String,
    pub record_type: String,
    pub name: String,
    pub value: String,
    pub ttl: u32,
    pub proxied: Option<bool>,
    pub priority: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderZoneReport {
    pub provider: String,
    pub domain: String,
    pub zone_id: Option<String>,
    pub zone_name: Option<String>,
    pub fetched_at: String,
    pub record_count: usize,
    pub proxied_count: usize,
    pub records: Vec<ProviderRecordItem>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderCredentialSummary {
    pub provider: String,
    pub label: String,
    pub has_token: bool,
    pub extra_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicIpInfo {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub primary_ip: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub isp: Option<String>,
    pub org: Option<String>,
    pub asn: Option<u32>,
    pub timezone: Option<String>,
    pub source: Option<String>,
    pub fetched_at: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagingProbeEndpoint {
    pub label: String,
    pub target_ip: Option<String>,
    pub url: String,
    pub final_url: String,
    pub http_status: Option<u16>,
    pub http_version: Option<String>,
    pub ttfb_ms: u64,
    pub redirect_hops: Vec<String>,
    pub content_type: Option<String>,
    pub body_bytes: usize,
    pub body_sha256: Option<String>,
    pub headers: Vec<HttpHeaderItem>,
    pub tls_valid: Option<bool>,
    pub tls_hostname_match: Option<bool>,
    pub tls_issuer: Option<String>,
    pub tls_subject: Option<String>,
    pub tls_days_remaining: Option<i64>,
    pub tls_error: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagingHeaderDiff {
    pub name: String,
    pub live_value: Option<String>,
    pub staging_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagingComparisonReport {
    pub domain: String,
    pub path: String,
    pub scheme: String,
    pub staging_ip: String,
    pub checked_at: String,
    pub staging: StagingProbeEndpoint,
    pub live: Option<StagingProbeEndpoint>,
    pub status_matches: Option<bool>,
    pub body_hash_matches: Option<bool>,
    pub header_diffs: Vec<StagingHeaderDiff>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHostsEntry {
    pub line_number: usize,
    pub ip: String,
    pub hostnames: Vec<String>,
    pub commented: bool,
    pub raw_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHostsSplitDnsReport {
    pub domain: String,
    pub hosts_file_path: String,
    pub hosts_file_readable: bool,
    pub hosts_file_error: Option<String>,
    pub matching_entries: Vec<LocalHostsEntry>,
    pub system_a: Vec<String>,
    pub system_aaaa: Vec<String>,
    pub cloudflare_a: Vec<String>,
    pub cloudflare_aaaa: Vec<String>,
    pub google_a: Vec<String>,
    pub google_aaaa: Vec<String>,
    pub status: String,
    pub summary: String,
    pub os_platform: String,
    pub flush_command: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpWorkbenchRequest {
    pub url: String,
    pub method: String,
    pub origin: Option<String>,
    pub request_method: Option<String>,
    pub user_agent: Option<String>,
    pub custom_headers: Vec<(String, String)>,
    pub resolve_ip: Option<String>,
    pub follow_redirects: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsSummary {
    pub allow_origin: Option<String>,
    pub allow_methods: Option<String>,
    pub allow_headers: Option<String>,
    pub allow_credentials: Option<String>,
    pub max_age: Option<String>,
    pub expose_headers: Option<String>,
    pub origin_permitted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSummary {
    pub cache_control: Option<String>,
    pub cf_cache_status: Option<String>,
    pub x_cache: Option<String>,
    pub x_vercel_cache: Option<String>,
    pub age: Option<String>,
    pub etag: Option<String>,
    pub vary: Option<String>,
    pub via: Option<String>,
    pub expires: Option<String>,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpWorkbenchReport {
    pub url: String,
    pub final_url: String,
    pub method: String,
    pub resolved_ip_override: Option<String>,
    pub http_status: Option<u16>,
    pub http_version: Option<String>,
    pub alt_svc_http3: bool,
    pub content_encoding: Option<String>,
    pub content_type: Option<String>,
    pub ttfb_ms: u64,
    pub body_bytes: usize,
    pub body_sha256: Option<String>,
    pub redirect_hops: Vec<String>,
    pub cors: CorsSummary,
    pub cache: CacheSummary,
    pub headers: Vec<HttpHeaderItem>,
    pub fetched_at: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthoritativeServerAudit {
    pub nameserver: String,
    pub ip: String,
    pub ip_version: String,
    pub subnet_24: Option<String>,
    pub reachable_udp: bool,
    pub reachable_tcp: bool,
    pub authoritative_aa: bool,
    pub rcode: String,
    pub soa_serial: Option<u32>,
    pub ns_records_returned: Vec<String>,
    pub latency_ms: u64,
    pub axfr_status: String,
    pub axfr_record_count: usize,
    pub axfr_sample: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthoritativeAuditIssue {
    pub severity: String,
    pub code: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthoritativeAuditReport {
    pub domain: String,
    pub checked_at: String,
    pub nameservers: Vec<AuthoritativeServerAudit>,
    pub soa_consistent: bool,
    pub serial_min: Option<u32>,
    pub serial_max: Option<u32>,
    pub axfr_vulnerable_count: usize,
    pub lame_count: usize,
    pub tcp_failure_count: usize,
    pub unique_subnets: usize,
    pub grade: String,
    pub issues: Vec<AuthoritativeAuditIssue>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsProtocolProbe {
    pub version: String,
    pub supported: bool,
    pub deprecated: bool,
    pub negotiated_cipher: Option<String>,
    pub detail: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsRevocationEndpoint {
    pub kind: String,
    pub url: String,
    pub reachable: bool,
    pub http_status: Option<u16>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsDeepAuditFinding {
    pub severity: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsDeepAuditReport {
    pub host: String,
    pub port: u16,
    pub resolved_ip: Option<String>,
    pub checked_at: String,
    pub protocols: Vec<TlsProtocolProbe>,
    pub ocsp_stapling_supported: Option<bool>,
    pub ocsp_stapling_detail: String,
    pub revocation_endpoints: Vec<TlsRevocationEndpoint>,
    pub leaf_key_algorithm: Option<String>,
    pub leaf_key_bits: Option<u32>,
    pub leaf_signature_algorithm: Option<String>,
    pub chain_min_days_remaining: Option<i64>,
    pub grade: String,
    pub findings: Vec<TlsDeepAuditFinding>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkIpScanItem {
    pub ip: String,
    pub ip_version: String,
    pub scope: String,
    pub is_public: bool,
    pub ptr: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub country_code: Option<String>,
    pub dnsbl_listed: Vec<String>,
    pub open_ports: Vec<u16>,
    pub risky_ports: Vec<u16>,
    pub status: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkIpScanReport {
    pub checked_at: String,
    pub total_requested: usize,
    pub truncated: bool,
    pub items: Vec<BulkIpScanItem>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChangeLedgerInput {
    pub domain: String,
    pub event_type: String,
    pub field: String,
    pub severity: String,
    pub message: String,
    pub source: String,
    pub muted: bool,
    pub detected_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeLedgerEntry {
    pub id: i64,
    pub domain: String,
    pub event_type: String,
    pub field: String,
    pub severity: String,
    pub message: String,
    pub source: String,
    pub muted: bool,
    pub detected_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DomainNoteInput {
    pub domain: String,
    pub owner: String,
    pub technical_contact: String,
    pub registrar_account: String,
    pub hosting_provider: String,
    pub panel_url: String,
    pub auto_renew: bool,
    pub tags: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainNoteRecord {
    pub domain: String,
    pub owner: String,
    pub technical_contact: String,
    pub registrar_account: String,
    pub hosting_provider: String,
    pub panel_url: String,
    pub auto_renew: bool,
    pub tags: Vec<String>,
    pub notes: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelKeySummary {
    pub provider: String,
    pub label: String,
    pub has_key: bool,
    pub key_hint: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelKeyTestResult {
    pub provider: String,
    pub ok: bool,
    pub message: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectiveDnsVerdict {
    pub resolver: String,
    pub resolver_ip: String,
    /// "clean" | "blocked" | "error"
    pub status: String,
    pub returned_ips: Vec<String>,
    pub detail: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedMatch {
    pub feed: String,
    /// "clean" | "listed" | "unavailable"
    pub status: String,
    pub matched_entries: Vec<String>,
    pub cached_entries: usize,
    pub feed_updated_at: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusTotalSummary {
    pub configured: bool,
    /// "clean" | "suspicious" | "malicious" | "not_found" | "unconfigured" | "error"
    pub status: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    pub reputation: Option<i64>,
    pub categories: Vec<String>,
    pub flagging_vendors: Vec<String>,
    pub portal_url: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoogleSafeBrowsingSummary {
    pub configured: bool,
    /// "clean" | "malicious" | "unconfigured" | "error"
    pub status: String,
    pub threats: Vec<String>,
    pub matched_urls: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbuseIpDbEntry {
    pub ip: String,
    pub abuse_confidence_score: u32,
    pub total_reports: u32,
    pub distinct_users: u32,
    pub country_code: Option<String>,
    pub isp: Option<String>,
    pub usage_type: Option<String>,
    pub is_tor: bool,
    pub last_reported_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbuseIpDbSummary {
    pub configured: bool,
    /// "clean" | "caution" | "malicious" | "unconfigured" | "error"
    pub status: String,
    pub max_confidence_score: u32,
    pub entries: Vec<AbuseIpDbEntry>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlscanSummary {
    pub configured: bool,
    /// "clean" | "malicious" | "no_scans" | "error"
    pub status: String,
    pub total_scans: usize,
    pub malicious_scans: usize,
    pub tags: Vec<String>,
    pub recent_result_urls: Vec<String>,
    pub portal_url: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationSignal {
    /// "critical" | "high" | "medium" | "low" | "info"
    pub severity: String,
    pub source: String,
    pub title: String,
    pub detail: String,
    pub score_delta: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainReputationReport {
    pub domain: String,
    pub checked_at: String,
    pub score: u8,
    pub grade: String,
    /// "Clean" | "Caution" | "Suspicious" | "Malicious"
    pub verdict: String,
    /// "low" | "medium" | "high" | "critical"
    pub risk_level: String,
    pub protective_dns: Vec<ProtectiveDnsVerdict>,
    pub threat_feeds: Vec<ThreatFeedMatch>,
    pub virustotal: VirusTotalSummary,
    pub google_safebrowsing: GoogleSafeBrowsingSummary,
    pub abuseipdb: AbuseIpDbSummary,
    pub urlscan: UrlscanSummary,
    pub signals: Vec<ReputationSignal>,
    pub resolved_ips: Vec<String>,
    pub domain_age_days: Option<i64>,
    pub is_punycode: bool,
    pub latency_ms: u64,
}
