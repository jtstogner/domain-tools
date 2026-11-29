import {
  Bell,
  CheckCircle2,
  Loader2,
  Plus,
  Send,
  Trash2,
  Webhook,
  X,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  webhooksDelete,
  webhooksList,
  webhooksSave,
  webhooksTest,
} from "../lib/api";
import type {
  WebhookDispatchResult,
  WebhookEndpoint,
  WebhookEndpointInput,
} from "../types/dns";

interface WebhooksModalProps {
  onClose: () => void;
  onNotify: (msg: string) => void;
}

type ProviderKind = WebhookEndpointInput["provider"];

const PROVIDERS: { id: ProviderKind; label: string; placeholder: string }[] = [
  {
    id: "slack",
    label: "Slack",
    placeholder: "https://hooks.slack.com/services/T.../B.../...",
  },
  {
    id: "discord",
    label: "Discord",
    placeholder: "https://discord.com/api/webhooks/...",
  },
  {
    id: "teams",
    label: "Microsoft Teams",
    placeholder: "https://outlook.office.com/webhook/...",
  },
  {
    id: "ntfy",
    label: "ntfy.sh",
    placeholder: "https://ntfy.sh/my-domain-tools-alerts",
  },
  {
    id: "generic",
    label: "Generic JSON",
    placeholder: "https://example.com/webhooks/domain-tools",
  },
];

const EVENT_OPTIONS: { id: string; label: string; description: string }[] = [
  {
    id: "watchlist_drift",
    label: "Watchlist Drift",
    description: "DNS, SSL, or WHOIS changes detected on watched domains",
  },
  {
    id: "uptime_down",
    label: "Uptime Down",
    description: "Live monitor probe transitions into down state",
  },
  {
    id: "ga4_flagged_page",
    label: "GA4 Flagged Page",
    description: "Live traffic visits a flagged URL on a tracked site",
  },
  {
    id: "ga4_visitor",
    label: "GA4 Visitor Arrival",
    description: "New or returning live visitor detected in GA4",
  },
];

const ALL_EVENTS = EVENT_OPTIONS.map((e) => e.id);

export function WebhooksModal({ onClose, onNotify }: WebhooksModalProps) {
  const [endpoints, setEndpoints] = useState<WebhookEndpoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testingId, setTestingId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<
    Record<number, WebhookDispatchResult>
  >({});

  const [editingId, setEditingId] = useState<number | null>(null);
  const [name, setName] = useState("");
  const [provider, setProvider] = useState<ProviderKind>("slack");
  const [url, setUrl] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [events, setEvents] = useState<string[]>(ALL_EVENTS);

  const loadEndpoints = useCallback(async () => {
    setLoading(true);
    try {
      const list = await webhooksList();
      setEndpoints(list);
    } catch (err) {
      onNotify(`Failed to load webhooks: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadEndpoints();
  }, [loadEndpoints]);

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setProvider("slack");
    setUrl("");
    setEnabled(true);
    setEvents(ALL_EVENTS);
  };

  const handleEdit = (ep: WebhookEndpoint) => {
    setEditingId(ep.id);
    setName(ep.name);
    setProvider((ep.provider as ProviderKind) || "generic");
    setUrl(ep.url);
    setEnabled(ep.enabled);
    setEvents(ep.events.length > 0 ? ep.events : ALL_EVENTS);
  };

  const toggleEvent = (evtId: string) => {
    setEvents((prev) =>
      prev.includes(evtId) ? prev.filter((e) => e !== evtId) : [...prev, evtId],
    );
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) {
      onNotify("Webhook URL is required");
      return;
    }
    setSaving(true);
    try {
      const saved = await webhooksSave({
        id: editingId,
        name: name.trim() || `${provider.toUpperCase()} Webhook`,
        provider,
        url: url.trim(),
        enabled,
        events,
      });
      await loadEndpoints();
      resetForm();
      onNotify(`Saved webhook "${saved.name}"`);
    } catch (err) {
      onNotify(`Failed to save webhook: ${String(err)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (ep: WebhookEndpoint) => {
    try {
      await webhooksDelete(ep.id);
      if (editingId === ep.id) resetForm();
      await loadEndpoints();
      onNotify(`Deleted webhook "${ep.name}"`);
    } catch (err) {
      onNotify(`Failed to delete webhook: ${String(err)}`);
    }
  };

  const handleTest = async (ep: WebhookEndpoint) => {
    setTestingId(ep.id);
    try {
      const res = await webhooksTest(ep.id);
      setTestResults((prev) => ({ ...prev, [ep.id]: res }));
      await loadEndpoints();
      if (res.ok) {
        onNotify(
          `Test sent to ${ep.name} (HTTP ${res.status_code ?? 200})`,
        );
      } else {
        onNotify(
          `Test failed for ${ep.name}: ${res.message || `HTTP ${res.status_code}`}`,
        );
      }
    } catch (err) {
      onNotify(`Webhook test failed: ${String(err)}`);
    } finally {
      setTestingId(null);
    }
  };

  const providerMeta =
    PROVIDERS.find((p) => p.id === provider) ?? PROVIDERS[0];

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs">
      <div className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-line bg-surface-alt px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <Webhook className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Webhook Alert Destinations
              </h2>
              <p className="text-[11px] text-ink-muted">
                Send real-time alerts to Slack, Discord, Microsoft Teams, ntfy, or generic JSON endpoints
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-ink-muted hover:bg-surface-hover hover:text-ink"
            aria-label="Close webhooks modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto p-5">
          {/* Add / Edit Form */}
          <form
            onSubmit={handleSave}
            className="space-y-3 rounded-xl border border-line bg-surface-alt/60 p-4"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">
                {editingId ? "Edit Webhook Endpoint" : "Add Webhook Endpoint"}
              </span>
              {editingId && (
                <button
                  type="button"
                  onClick={resetForm}
                  className="text-[11px] text-sky-600 hover:underline dark:text-sky-400"
                >
                  Cancel edit
                </button>
              )}
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-ink-secondary">
                  Provider
                </label>
                <select
                  value={provider}
                  onChange={(e) => setProvider(e.target.value as ProviderKind)}
                  className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink focus:border-sky-500 focus:outline-none"
                >
                  {PROVIDERS.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-[11px] font-medium text-ink-secondary">
                  Label
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Ops Slack #domain-alerts"
                  className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] font-medium text-ink-secondary">
                Webhook URL
              </label>
              <input
                type="url"
                required
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={providerMeta.placeholder}
                className="w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-ink-muted focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <span className="mb-1.5 block text-[11px] font-medium text-ink-secondary">
                Trigger Events
              </span>
              <div className="grid gap-2 sm:grid-cols-2">
                {EVENT_OPTIONS.map((evt) => {
                  const active = events.includes(evt.id);
                  return (
                    <label
                      key={evt.id}
                      className={`flex cursor-pointer items-start gap-2 rounded-lg border px-2.5 py-2 text-xs transition ${
                        active
                          ? "border-sky-500/40 bg-sky-500/10 text-ink"
                          : "border-line bg-surface text-ink-muted"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={() => toggleEvent(evt.id)}
                        className="mt-0.5 accent-sky-500"
                      />
                      <div>
                        <div className="font-medium text-ink">{evt.label}</div>
                        <div className="text-[10px] text-ink-muted">
                          {evt.description}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="accent-sky-500"
                />
                Enabled
              </label>
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-60"
              >
                {saving ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Plus className="h-3.5 w-3.5" />
                )}
                {editingId ? "Update Endpoint" : "Save Endpoint"}
              </button>
            </div>
          </form>

          {/* Saved Endpoints */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-ink">
                <Bell className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                Configured Endpoints ({endpoints.length})
              </h3>
            </div>

            {loading ? (
              <div className="rounded-lg border border-line bg-surface-alt/40 p-4 text-center text-xs text-ink-muted">
                Loading webhook endpoints...
              </div>
            ) : endpoints.length === 0 ? (
              <div className="rounded-lg border border-dashed border-line p-5 text-center text-xs text-ink-muted">
                No webhook endpoints saved yet. Add Slack, Discord, Teams, ntfy, or a custom JSON endpoint above.
              </div>
            ) : (
              <div className="space-y-2">
                {endpoints.map((ep) => {
                  const testRes = testResults[ep.id];
                  return (
                    <div
                      key={ep.id}
                      className="rounded-xl border border-line bg-surface p-3.5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-xs font-semibold text-ink">
                              {ep.name}
                            </span>
                            <span className="rounded bg-surface-alt px-1.5 py-0.5 text-[10px] font-medium uppercase text-ink-secondary">
                              {ep.provider}
                            </span>
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                                ep.enabled
                                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                                  : "bg-surface-alt text-ink-muted"
                              }`}
                            >
                              {ep.enabled ? "Enabled" : "Paused"}
                            </span>
                          </div>
                          <div className="mt-1 truncate font-mono text-[11px] text-ink-muted">
                            {ep.url}
                          </div>
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            {ep.events.map((ev) => (
                              <span
                                key={ev}
                                className="rounded border border-line bg-surface-alt/70 px-1.5 py-0.5 text-[10px] text-ink-secondary"
                              >
                                {ev}
                              </span>
                            ))}
                          </div>
                          {(ep.last_status || testRes) && (
                            <div className="mt-2 flex items-center gap-1.5 text-[11px]">
                              {testRes ? (
                                testRes.ok ? (
                                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                                ) : (
                                  <XCircle className="h-3.5 w-3.5 text-rose-500" />
                                )
                              ) : null}
                              <span className="text-ink-muted">
                                Last delivery: {ep.last_status ?? "—"}
                                {ep.last_sent_at
                                  ? ` (${new Date(ep.last_sent_at).toLocaleString()})`
                                  : ""}
                              </span>
                            </div>
                          )}
                        </div>

                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleTest(ep)}
                            disabled={testingId === ep.id}
                            className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:border-sky-500/50 hover:text-sky-600 dark:hover:text-sky-300 disabled:opacity-50"
                          >
                            {testingId === ep.id ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Send className="h-3 w-3" />
                            )}
                            Test
                          </button>
                          <button
                            type="button"
                            onClick={() => handleEdit(ep)}
                            className="rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:text-ink"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDelete(ep)}
                            className="rounded-lg border border-line bg-surface-alt p-1.5 text-ink-muted hover:border-rose-500/40 hover:text-rose-600 dark:hover:text-rose-400"
                            title="Delete webhook"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
