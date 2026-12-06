import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Eye,
  EyeOff,
  HelpCircle,
  KeyRound,
  Loader2,
  ShieldAlert,
  Trash2,
  X,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  openExternalUrl,
  threatIntelDeleteKey,
  threatIntelListKeys,
  threatIntelSaveKey,
  threatIntelTestKey,
} from "../lib/api";
import type {
  ThreatIntelKeySummary,
  ThreatIntelKeyTestResult,
} from "../types/dns";

interface ProviderGuide {
  id: "virustotal" | "google_safebrowsing" | "abuseipdb" | "urlscan";
  name: string;
  badge: string;
  freeTier: string;
  covers: string;
  portalLabel: string;
  portalUrl: string;
  placeholder: string;
  optionalNote?: string;
  steps: string[];
}

const PROVIDER_GUIDES: ProviderGuide[] = [
  {
    id: "virustotal",
    name: "VirusTotal v3",
    badge: "90+ AV & URL Scanners",
    freeTier: "Free public tier: 500 lookups/day (4 req/min)",
    covers: "Malware, phishing, suspicious vendor flags, categories & community score",
    portalLabel: "Open VirusTotal API Key",
    portalUrl: "https://www.virustotal.com/gui/my-apikey",
    placeholder: "Paste VirusTotal 64-char hex API key...",
    steps: [
      "Create or sign in to a free account at virustotal.com.",
      "Click your profile avatar in the top-right and choose API Key.",
      "Copy your personal API key (activated immediately) and paste it below.",
    ],
  },
  {
    id: "google_safebrowsing",
    name: "Google Safe Browsing v4",
    badge: "Chrome / Android Threat List",
    freeTier: "Free Google Cloud API quota (up to 10,000 req/day)",
    covers: "Social engineering (phishing), malware, and unwanted software URLs",
    portalLabel: "Open Google Cloud Credentials",
    portalUrl: "https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com",
    placeholder: "Paste Google API Key (AIzaSy...)...",
    steps: [
      "Sign in to console.cloud.google.com and select or create a project.",
      "Search for \"Safe Browsing API\" in APIs & Services and click Enable.",
      "Go to Credentials -> Create Credentials -> API Key (optionally restrict the key to Safe Browsing API).",
      "Copy the generated AIza... API key and paste it below.",
    ],
  },
  {
    id: "abuseipdb",
    name: "AbuseIPDB v2",
    badge: "IP Abuse & Botnet Intel",
    freeTier: "Free tier: 1,000 IP checks/day",
    covers: "90-day abuse confidence score (0-100%), attack reports, ISP & Tor status on hosting IPs",
    portalLabel: "Open AbuseIPDB API Portal",
    portalUrl: "https://www.abuseipdb.com/account/api",
    placeholder: "Paste AbuseIPDB v2 key...",
    steps: [
      "Register a free account at abuseipdb.com and verify your email address.",
      "Open Account -> API in your dashboard.",
      "Click Create Key, give it a label (e.g. \"Domain Tools\"), and copy the v2 secret key.",
    ],
  },
  {
    id: "urlscan",
    name: "urlscan.io",
    badge: "Optional (Public Search Works Without Key)",
    freeTier: "Public search works with no key; free account adds higher rate limits",
    covers: "Historical sandbox scans, malicious/phishing tags & direct screenshot/DOM report links",
    portalLabel: "Open urlscan.io Settings",
    portalUrl: "https://urlscan.io/user/profile/",
    placeholder: "Optional: paste urlscan.io API-Key...",
    optionalNote: "Public domain searches already run automatically without a key.",
    steps: [
      "Create or sign in to an account at urlscan.io.",
      "Navigate to Settings & API from your profile menu.",
      "Copy your API Key under API Keys and save it here for higher quotas.",
    ],
  },
];

interface ThreatIntelKeysManagerProps {
  onKeysChanged?: () => void;
  onNotify: (msg: string) => void;
}

export function ThreatIntelKeysManager({
  onKeysChanged,
  onNotify,
}: ThreatIntelKeysManagerProps) {
  const [savedKeys, setSavedKeys] = useState<ThreatIntelKeySummary[]>([]);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const [labels, setLabels] = useState<Record<string, string>>({});
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [openGuides, setOpenGuides] = useState<Record<string, boolean>>({
    virustotal: true,
    google_safebrowsing: false,
    abuseipdb: false,
    urlscan: false,
  });
  const [busyProvider, setBusyProvider] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<
    Record<string, ThreatIntelKeyTestResult>
  >({});

  const refreshKeys = useCallback(async () => {
    try {
      const list = await threatIntelListKeys();
      setSavedKeys(list);
    } catch {
      // Non-Tauri
    }
  }, []);

  useEffect(() => {
    void refreshKeys();
  }, [refreshKeys]);

  const handleSave = async (guide: ProviderGuide) => {
    const val = (inputs[guide.id] ?? "").trim();
    if (!val) {
      onNotify(`Paste an API key for ${guide.name} first`);
      return;
    }
    setBusyProvider(guide.id);
    try {
      await threatIntelSaveKey(
        guide.id,
        labels[guide.id]?.trim() || guide.name,
        val,
      );
      setInputs((prev) => ({ ...prev, [guide.id]: "" }));
      await refreshKeys();
      onKeysChanged?.();
      onNotify(`Saved ${guide.name} API key to SQLite`);
    } catch (err) {
      onNotify(`Failed saving ${guide.name} key: ${String(err)}`);
    } finally {
      setBusyProvider(null);
    }
  };

  const handleTest = async (guide: ProviderGuide) => {
    const typed = (inputs[guide.id] ?? "").trim();
    setBusyProvider(guide.id);
    try {
      const res = await threatIntelTestKey(guide.id, typed || null);
      setTestResults((prev) => ({ ...prev, [guide.id]: res }));
      onNotify(
        res.ok
          ? `${guide.name}: verified (${res.latency_ms}ms)`
          : `${guide.name}: ${res.message}`,
      );
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [guide.id]: {
          provider: guide.id,
          ok: false,
          message: String(err),
          latency_ms: 0,
        },
      }));
    } finally {
      setBusyProvider(null);
    }
  };

  const handleDelete = async (guide: ProviderGuide) => {
    setBusyProvider(guide.id);
    try {
      await threatIntelDeleteKey(guide.id);
      setTestResults((prev) => {
        const next = { ...prev };
        delete next[guide.id];
        return next;
      });
      await refreshKeys();
      onKeysChanged?.();
      onNotify(`Removed saved ${guide.name} key`);
    } catch (err) {
      onNotify(`Failed removing key: ${String(err)}`);
    } finally {
      setBusyProvider(null);
    }
  };

  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-sky-500/25 bg-sky-500/[0.06] px-4 py-3 text-xs text-ink-secondary">
        <div className="font-semibold text-ink">
          Local BYOK Threat Intelligence Keys
        </div>
        <p className="mt-0.5 text-[11px] text-ink-muted">
          Keys are stored only in your local SQLite database (<span className="font-mono">analytics.db</span>) and included automatically in password-encrypted <span className="font-mono">.dtbackup</span> archives. Expand any provider below for step-by-step instructions to generate a free key.
        </p>
      </div>

      <div className="space-y-3">
        {PROVIDER_GUIDES.map((guide) => {
          const saved = savedKeys.find((k) => k.provider === guide.id);
          const isOpen = Boolean(openGuides[guide.id]);
          const isBusy = busyProvider === guide.id;
          const typedVal = inputs[guide.id] ?? "";
          const testRes = testResults[guide.id];

          return (
            <div
              key={guide.id}
              className="rounded-xl border border-line bg-surface p-4 space-y-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <KeyRound className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    <span className="text-xs font-semibold text-ink">
                      {guide.name}
                    </span>
                    <span className="rounded bg-surface-alt px-1.5 py-0.5 text-[10px] font-medium text-ink-muted">
                      {guide.badge}
                    </span>
                    {saved?.has_key ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                        <CheckCircle2 className="h-3 w-3" />
                        Saved {saved.key_hint ?? ""}
                      </span>
                    ) : (
                      <span className="rounded-full border border-line bg-surface-alt px-2 py-0.5 text-[10px] text-ink-muted">
                        Not Configured
                      </span>
                    )}
                  </div>
                  <div className="mt-1 text-[11px] text-ink-muted">
                    {guide.freeTier} · Checks: {guide.covers}
                  </div>
                  {guide.optionalNote && (
                    <div className="mt-0.5 text-[11px] text-emerald-700 dark:text-emerald-300">
                      {guide.optionalNote}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void openExternalUrl(guide.portalUrl)}
                    className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-sky-700 hover:border-sky-500/40 dark:text-sky-300"
                  >
                    {guide.portalLabel}
                    <ExternalLink className="h-3 w-3" />
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setOpenGuides((prev) => ({
                        ...prev,
                        [guide.id]: !prev[guide.id],
                      }))
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
                  >
                    <HelpCircle className="h-3 w-3" />
                    How to get key
                    {isOpen ? (
                      <ChevronDown className="h-3 w-3" />
                    ) : (
                      <ChevronRight className="h-3 w-3" />
                    )}
                  </button>
                </div>
              </div>

              {isOpen && (
                <ol className="list-decimal space-y-1 rounded-lg border border-line bg-surface-alt/60 py-2.5 pl-7 pr-3 text-[11px] text-ink-secondary">
                  {guide.steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <div className="relative min-w-[240px] flex-1">
                  <input
                    type={revealed[guide.id] ? "text" : "password"}
                    value={typedVal}
                    onChange={(e) =>
                      setInputs((prev) => ({
                        ...prev,
                        [guide.id]: e.target.value,
                      }))
                    }
                    placeholder={
                      saved?.has_key
                        ? `Key saved (${saved.key_hint}) — paste new key to replace`
                        : guide.placeholder
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-line bg-canvas py-1.5 pl-3 pr-8 font-mono text-xs text-ink focus:border-sky-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() =>
                      setRevealed((prev) => ({
                        ...prev,
                        [guide.id]: !prev[guide.id],
                      }))
                    }
                    title={revealed[guide.id] ? "Hide key" : "Show key"}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-ink-muted hover:text-ink"
                  >
                    {revealed[guide.id] ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>

                <input
                  type="text"
                  value={labels[guide.id] ?? ""}
                  onChange={(e) =>
                    setLabels((prev) => ({
                      ...prev,
                      [guide.id]: e.target.value,
                    }))
                  }
                  placeholder="Label (optional)"
                  className="w-36 rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                />

                <button
                  type="button"
                  disabled={isBusy || !typedVal.trim()}
                  onClick={() => void handleSave(guide)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-45"
                >
                  {isBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <KeyRound className="h-3.5 w-3.5" />
                  )}
                  Save Key
                </button>

                <button
                  type="button"
                  disabled={isBusy || (!saved?.has_key && !typedVal.trim())}
                  onClick={() => void handleTest(guide)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface-alt px-3 py-1.5 text-xs font-medium text-ink-secondary hover:border-sky-500/40 hover:text-ink disabled:opacity-45"
                >
                  Test Key
                </button>

                {saved?.has_key && (
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleDelete(guide)}
                    title={`Delete saved ${guide.name} key`}
                    className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1.5 text-xs text-rose-600 hover:border-rose-500/40 dark:text-rose-400"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              {testRes && (
                <div
                  className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[11px] ${
                    testRes.ok
                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200"
                      : "border-rose-500/35 bg-rose-500/10 text-rose-800 dark:text-rose-200"
                  }`}
                >
                  {testRes.ok ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span className="flex-1">{testRes.message}</span>
                  <span className="font-mono text-[10px] opacity-80">
                    {testRes.latency_ms}ms
                  </span>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface ThreatIntelSettingsModalProps {
  onClose: () => void;
  onKeysChanged?: () => void;
  onNotify: (msg: string) => void;
}

export function ThreatIntelSettingsModal({
  onClose,
  onKeysChanged,
  onNotify,
}: ThreatIntelSettingsModalProps) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs">
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-line bg-surface-alt px-5 py-3.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Threat Intelligence API Keys (BYOK Settings)
              </h2>
              <p className="text-[11px] text-ink-muted">
                Configure optional free VirusTotal, Google Safe Browsing, AbuseIPDB &amp; urlscan.io API keys
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-ink-muted hover:bg-surface hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">
          <ThreatIntelKeysManager
            onKeysChanged={onKeysChanged}
            onNotify={onNotify}
          />
        </div>
      </div>
    </div>
  );
}
