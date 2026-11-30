import {
  Cloud,
  Download,
  KeyRound,
  Loader2,
  RefreshCw,
  Shield,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  providerDeleteCredential,
  providerFetchZone,
  providerListCredentials,
  providerSaveCredential,
  saveExport,
} from "../lib/api";
import type {
  DnsQueryReport,
  ProviderCredentialSummary,
  ProviderZoneReport,
} from "../types/dns";

interface ProviderZoneSyncPanelProps {
  report: DnsQueryReport;
  selectedResolverId?: string;
  onNotify: (msg: string) => void;
}

type ProviderKind = "cloudflare" | "digitalocean" | "route53";
type SyncFilter = "all" | "proxied" | "mismatch" | "provider_only";

export function ProviderZoneSyncPanel({
  report,
  selectedResolverId,
  onNotify,
}: ProviderZoneSyncPanelProps) {
  const [provider, setProvider] = useState<ProviderKind>("cloudflare");
  const [label, setLabel] = useState("");
  const [apiToken, setApiToken] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [extraId, setExtraId] = useState("");
  const [saveCreds, setSaveCreds] = useState(true);
  const [credentials, setCredentials] = useState<ProviderCredentialSummary[]>([]);
  const [zoneReport, setZoneReport] = useState<ProviderZoneReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<SyncFilter>("all");
  const [search, setSearch] = useState("");

  const loadSaved = useCallback(async () => {
    try {
      const list = await providerListCredentials();
      setCredentials(list);
    } catch {
      // Non-tauri
    }
  }, []);

  useEffect(() => {
    void loadSaved();
  }, [loadSaved]);

  const savedForSelected = credentials.find((c) => c.provider === provider);

  const publicSet = useMemo(() => {
    const resolver =
      report.resolvers.find((r) => r.id === selectedResolverId) ??
      report.resolvers.find((r) => r.status === "ok") ??
      report.resolvers[0];
    const map = new Map<string, Set<string>>();
    for (const rType of resolver?.results ?? []) {
      for (const rec of rType.records) {
        const key = `${rec.record_type.toUpperCase()}|${rec.name.toLowerCase().replace(/\.$/, "")}`;
        const set = map.get(key) ?? new Set<string>();
        set.add(rec.value.toLowerCase().replace(/\.$/, ""));
        map.set(key, set);
      }
    }
    return map;
  }, [report, selectedResolverId]);

  const annotatedRecords = useMemo(() => {
    if (!zoneReport) return [];
    const apex = zoneReport.domain.toLowerCase();
    return zoneReport.records.map((rec) => {
      const fqdn = rec.name.toLowerCase().replace(/\.$/, "");
      const normVal = rec.value.toLowerCase().replace(/\.$/, "");
      const pubKey = `${rec.record_type.toUpperCase()}|${fqdn}`;
      const pubVals = publicSet.get(pubKey);

      let syncStatus: "match" | "proxied" | "provider_only" | "mismatch" = "match";
      if (rec.proxied) {
        syncStatus = "proxied";
      } else if (fqdn === apex) {
        if (!pubVals) {
          syncStatus = "provider_only";
        } else if (!pubVals.has(normVal)) {
          syncStatus = "mismatch";
        }
      } else {
        // Subdomain record visible only in authoritative provider API
        syncStatus = pubVals?.has(normVal) ? "match" : "provider_only";
      }

      return { ...rec, syncStatus };
    });
  }, [zoneReport, publicSet]);

  const filteredRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    return annotatedRecords.filter((rec) => {
      if (filter !== "all" && rec.syncStatus !== filter) return false;
      if (
        q &&
        !`${rec.record_type} ${rec.name} ${rec.value}`.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [annotatedRecords, filter, search]);

  const handleFetchZone = async () => {
    setLoading(true);
    setError(null);
    try {
      if (saveCreds && apiToken.trim()) {
        await providerSaveCredential(
          provider,
          label.trim() || `${provider} token`,
          apiToken.trim(),
          secretKey.trim() || undefined,
          extraId.trim() || undefined,
        );
        await loadSaved();
      }
      const res = await providerFetchZone(
        provider,
        report.domain,
        apiToken.trim() || undefined,
        secretKey.trim() || undefined,
        extraId.trim() || undefined,
      );
      setZoneReport(res);
      onNotify(
        `Fetched ${res.record_count} authoritative records from ${provider}`,
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteCred = async (prov: string) => {
    try {
      await providerDeleteCredential(prov);
      await loadSaved();
      onNotify(`Removed saved ${prov} credentials`);
    } catch (err) {
      onNotify(String(err));
    }
  };

  const handleExport = async (ext: "json" | "csv") => {
    if (!zoneReport) return;
    if (ext === "json") {
      await saveExport(
        `${zoneReport.domain}-${zoneReport.provider}-zone.json`,
        "json",
        JSON.stringify(zoneReport, null, 2),
      );
    } else {
      const header = "type,name,value,ttl,proxied,priority,sync_status";
      const rows = annotatedRecords.map((r) =>
        [
          r.record_type,
          `"${r.name.replace(/"/g, '""')}"`,
          `"${r.value.replace(/"/g, '""')}"`,
          r.ttl,
          r.proxied ?? "",
          r.priority ?? "",
          r.syncStatus,
        ].join(","),
      );
      await saveExport(
        `${zoneReport.domain}-${zoneReport.provider}-zone.csv`,
        "csv",
        [header, ...rows].join("\n") + "\n",
      );
    }
    onNotify(`Exported provider zone (${ext.toUpperCase()})`);
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Cloud className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Read-Only DNS Provider Zone Sync
            </h3>
            <p className="mt-0.5 text-[11px] text-ink-muted">
              Pull complete authoritative zone records directly from Cloudflare, AWS Route 53, or DigitalOcean (including proxied origins &amp; subdomains hidden from public DNS) and diff against public DNS.
            </p>
          </div>
          {savedForSelected && (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
              <KeyRound className="h-3 w-3" />
              Saved token available ({savedForSelected.label})
            </span>
          )}
        </div>

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value as ProviderKind)}
            className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
          >
            <option value="cloudflare">Cloudflare API (Zone:Read + DNS:Read)</option>
            <option value="digitalocean">DigitalOcean Networking API</option>
            <option value="route53">AWS Route 53 (IAM ReadOnly)</option>
          </select>

          <input
            type="password"
            value={apiToken}
            onChange={(e) => setApiToken(e.target.value)}
            placeholder={
              savedForSelected
                ? "Leave blank to use saved token"
                : provider === "route53"
                  ? "AWS Access Key ID"
                  : "Read-only Bearer API Token"
            }
            className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
          />

          {provider === "route53" ? (
            <input
              type="password"
              value={secretKey}
              onChange={(e) => setSecretKey(e.target.value)}
              placeholder={
                savedForSelected
                  ? "Saved secret key (or override)"
                  : "AWS Secret Access Key"
              }
              className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
          ) : (
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Optional token label (e.g. Prod CF)"
              className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
            />
          )}

          <input
            type="text"
            value={extraId}
            onChange={(e) => setExtraId(e.target.value)}
            placeholder={
              provider === "cloudflare"
                ? "Optional Zone ID override"
                : provider === "route53"
                  ? "Optional Hosted Zone ID"
                  : "Optional note (unused)"
            }
            className="rounded-lg border border-line-strong bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
            <input
              type="checkbox"
              checked={saveCreds}
              onChange={(e) => setSaveCreds(e.target.checked)}
              className="accent-sky-500"
            />
            Save token securely to local SQLite database (included in encrypted backups)
          </label>

          <button
            type="button"
            disabled={loading}
            onClick={() => void handleFetchZone()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50 dark:bg-sky-500 dark:text-slate-950"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            {loading ? "Pulling Zone..." : `Pull Authoritative Zone for ${report.domain}`}
          </button>
        </div>

        {credentials.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11px]">
            <span className="text-ink-muted">Saved credentials:</span>
            {credentials.map((cred) => (
              <span
                key={cred.provider}
                className="inline-flex items-center gap-1.5 rounded-md border border-line bg-surface-alt px-2 py-0.5 text-ink-secondary"
              >
                <Shield className="h-3 w-3 text-emerald-500" />
                {cred.provider} ({cred.label})
                <button
                  type="button"
                  onClick={() => void handleDeleteCred(cred.provider)}
                  title={`Delete saved ${cred.provider} credential`}
                  className="text-ink-muted hover:text-rose-600"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        )}

        {error && (
          <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-800 dark:text-rose-200">
            {error}
          </div>
        )}
      </div>

      {zoneReport && (
        <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-ink">
                {zoneReport.provider.toUpperCase()} Zone: {zoneReport.domain}{" "}
                <span className="font-mono text-ink-muted">
                  ({zoneReport.record_count} records · {zoneReport.proxied_count} proxied)
                </span>
              </div>
              {zoneReport.zone_id && (
                <div className="font-mono text-[10px] text-ink-muted">
                  Zone ID: {zoneReport.zone_id}
                </div>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => void handleExport("csv")}
                className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
              >
                <Download className="h-3 w-3" />
                CSV
              </button>
              <button
                type="button"
                onClick={() => void handleExport("json")}
                className="inline-flex items-center gap-1 rounded-md border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
              >
                <Download className="h-3 w-3" />
                JSON
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1">
              {(
                [
                  ["all", "All"],
                  ["proxied", "Proxied Origins"],
                  ["provider_only", "Provider-Only (Hidden)"],
                  ["mismatch", "Public Mismatch"],
                ] as const
              ).map(([id, lbl]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setFilter(id)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                    filter === id
                      ? "bg-sky-600 text-white dark:bg-sky-500 dark:text-slate-950"
                      : "border border-line bg-surface-alt text-ink-muted hover:text-ink"
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter records..."
              className="rounded-lg border border-line bg-canvas px-2.5 py-1 text-xs text-ink"
            />
          </div>

          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-line bg-surface-alt text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
                  <th className="px-3 py-2">Type</th>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Value / Origin</th>
                  <th className="px-3 py-2">TTL</th>
                  <th className="px-3 py-2">Proxy / Public Sync</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line font-mono text-[11px]">
                {filteredRecords.map((rec) => (
                  <tr key={rec.id} className="hover:bg-surface-alt/50">
                    <td className="px-3 py-2 font-semibold text-sky-700 dark:text-sky-300">
                      {rec.record_type}
                    </td>
                    <td className="px-3 py-2 text-ink">{rec.name}</td>
                    <td className="max-w-xs break-all px-3 py-2 text-ink-secondary">
                      {rec.value}
                    </td>
                    <td className="px-3 py-2 text-ink-muted">
                      {rec.ttl === 1 ? "Auto" : `${rec.ttl}s`}
                    </td>
                    <td className="px-3 py-2 font-sans">
                      {rec.syncStatus === "proxied" ? (
                        <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                          Proxied Origin
                        </span>
                      ) : rec.syncStatus === "mismatch" ? (
                        <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                          Public Mismatch
                        </span>
                      ) : rec.syncStatus === "provider_only" ? (
                        <span className="rounded-full bg-sky-500/15 px-2 py-0.5 text-[10px] font-semibold text-sky-700 dark:text-sky-300">
                          Zone-Only
                        </span>
                      ) : (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                          Synced
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
