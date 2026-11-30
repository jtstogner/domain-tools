import {
  CalendarClock,
  Download,
  FolderOpen,
  KeyRound,
  Loader2,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { type ChangeEvent, useRef, useState } from "react";
import {
  backupExportEncrypted,
  backupImportEncrypted,
  pickArchiveDirectory,
  saveExport,
} from "../lib/api";
import {
  type AuditScheduleCadence,
  collectBackupLocalState,
  restoreBackupLocalState,
  type ScheduledAuditJob,
} from "../lib/schedules";

interface BackupSchedulesModalProps {
  schedules: ScheduledAuditJob[];
  onUpdateSchedules: (next: ScheduledAuditJob[]) => void;
  onRunScheduleNow: (job: ScheduledAuditJob) => Promise<void>;
  onAfterRestore: () => void;
  onClose: () => void;
  onNotify: (msg: string) => void;
}

export function BackupSchedulesModal({
  schedules,
  onUpdateSchedules,
  onRunScheduleNow,
  onAfterRestore,
  onClose,
  onNotify,
}: BackupSchedulesModalProps) {
  const [tab, setTab] = useState<"schedules" | "backup">("schedules");
  const [domain, setDomain] = useState("");
  const [cadence, setCadence] = useState<AuditScheduleCadence>("weekly");
  const [archiveDir, setArchiveDir] = useState("");
  const [format, setFormat] = useState<"html" | "md">("html");
  const [notifyWebhook, setNotifyWebhook] = useState(true);
  const [runningId, setRunningId] = useState<string | null>(null);

  const [exportPassword, setExportPassword] = useState("");
  const [importPassword, setImportPassword] = useState("");
  const [busyBackup, setBusyBackup] = useState(false);
  const restoreInputRef = useRef<HTMLInputElement>(null);

  const handleBrowseDir = async () => {
    const dir = await pickArchiveDirectory();
    if (dir) setArchiveDir(dir);
  };

  const handleAddSchedule = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = domain
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "");
    if (!clean || !clean.includes(".")) {
      onNotify("Valid domain is required");
      return;
    }
    const job: ScheduledAuditJob = {
      id: `sched-${Date.now()}`,
      domain: clean,
      cadence,
      archiveDir: archiveDir.trim(),
      format,
      notifyWebhook,
      enabled: true,
      lastRunAt: null,
      lastSavedPath: null,
      lastError: null,
    };
    onUpdateSchedules([job, ...schedules]);
    setDomain("");
    onNotify(`Scheduled ${cadence} audit for ${clean}`);
  };

  const handleExportBackup = async () => {
    if (exportPassword.trim().length < 4) {
      onNotify("Passphrase must be at least 4 characters");
      return;
    }
    setBusyBackup(true);
    try {
      const localJson = JSON.stringify(collectBackupLocalState());
      const encrypted = await backupExportEncrypted(localJson, exportPassword);
      const stamp = new Date().toISOString().slice(0, 10);
      const ok = await saveExport(
        `domain-tools-backup-${stamp}.dtbackup`,
        "dtbackup",
        encrypted,
      );
      if (ok) {
        onNotify("Saved AES-256-GCM encrypted backup");
        setExportPassword("");
      }
    } catch (err) {
      onNotify(`Encrypted export failed: ${String(err)}`);
    } finally {
      setBusyBackup(false);
    }
  };

  const handleRestoreFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    if (!importPassword.trim()) {
      onNotify("Enter the backup passphrase before selecting the file");
      return;
    }
    setBusyBackup(true);
    try {
      const content = await file.text();
      const res = await backupImportEncrypted(content, importPassword);
      const frontendRestored = restoreBackupLocalState(res.frontend ?? {});
      onAfterRestore();
      onNotify(
        `Restored ${res.sqlite_restored} SQLite item(s) and ${frontendRestored} local setting group(s)`,
      );
      setImportPassword("");
    } catch (err) {
      onNotify(`Restore failed: ${String(err)}`);
    } finally {
      setBusyBackup(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs">
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-line bg-surface-alt px-5 py-3.5">
          <div className="flex items-center gap-2">
            <CalendarClock className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Scheduled Audit Archiving &amp; Encrypted Backup
              </h2>
              <p className="text-[11px] text-ink-muted">
                Automate recurring audit reports &amp; archive them to disk, or encrypt/restore all app data
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-ink-muted hover:text-ink"
            aria-label="Close backup and schedules modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex gap-2 border-b border-line bg-surface-alt/50 px-5 py-2 text-xs">
          <button
            type="button"
            onClick={() => setTab("schedules")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1 font-medium ${
              tab === "schedules"
                ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                : "text-ink-muted hover:text-ink"
            }`}
          >
            <CalendarClock className="h-3.5 w-3.5" />
            Scheduled Audits ({schedules.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("backup")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1 font-medium ${
              tab === "backup"
                ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                : "text-ink-muted hover:text-ink"
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" />
            Encrypted Backup / Restore
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          {tab === "schedules" ? (
            <>
              <form
                onSubmit={handleAddSchedule}
                className="rounded-xl border border-line bg-surface-alt/50 p-4 space-y-3"
              >
                <div className="grid gap-2.5 sm:grid-cols-3">
                  <input
                    type="text"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                    placeholder="Domain (e.g. example.com)"
                    className="rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink"
                  />
                  <select
                    value={cadence}
                    onChange={(e) =>
                      setCadence(e.target.value as AuditScheduleCadence)
                    }
                    className="rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink"
                  >
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                    <option value="monthly">Monthly</option>
                  </select>
                  <select
                    value={format}
                    onChange={(e) =>
                      setFormat(e.target.value as "html" | "md")
                    }
                    className="rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink"
                  >
                    <option value="html">Archive HTML Report</option>
                    <option value="md">Archive Markdown Report</option>
                  </select>
                </div>

                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={archiveDir}
                    onChange={(e) => setArchiveDir(e.target.value)}
                    placeholder="Optional folder path for saved reports"
                    className="min-w-[220px] flex-1 rounded-lg border border-line bg-surface px-2.5 py-1.5 font-mono text-xs text-ink"
                  />
                  <button
                    type="button"
                    onClick={() => void handleBrowseDir()}
                    className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink-secondary hover:text-ink"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    Browse
                  </button>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="inline-flex cursor-pointer items-center gap-2 text-ink-secondary">
                    <input
                      type="checkbox"
                      checked={notifyWebhook}
                      onChange={(e) => setNotifyWebhook(e.target.checked)}
                      className="accent-sky-500"
                    />
                    Post summary to enabled Webhooks on run
                  </label>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add Schedule
                  </button>
                </div>
              </form>

              {schedules.length === 0 ? (
                <div className="rounded-lg border border-dashed border-line p-6 text-center text-ink-muted">
                  No scheduled audits configured yet.
                </div>
              ) : (
                <div className="space-y-2">
                  {schedules.map((job) => (
                    <div
                      key={job.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line bg-surface p-3"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold text-ink">
                            {job.domain}
                          </span>
                          <span className="rounded bg-surface-alt px-1.5 py-0.5 text-[10px] uppercase text-ink-secondary">
                            {job.cadence} · .{job.format}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate text-[11px] text-ink-muted">
                          Folder: {job.archiveDir || "SQLite snapshot only"} · Last run:{" "}
                          {job.lastRunAt
                            ? new Date(job.lastRunAt).toLocaleString()
                            : "Never"}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={runningId === job.id}
                          onClick={async () => {
                            setRunningId(job.id);
                            try {
                              await onRunScheduleNow(job);
                            } finally {
                              setRunningId(null);
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1 text-[11px] font-medium hover:text-ink disabled:opacity-50"
                        >
                          {runningId === job.id ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Play className="h-3 w-3" />
                          )}
                          Run Now
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onUpdateSchedules(
                              schedules.filter((x) => x.id !== job.id),
                            )
                          }
                          className="rounded-lg border border-line bg-surface-alt p-1.5 text-ink-muted hover:text-rose-500"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="rounded-xl border border-line bg-surface-alt/40 p-4 space-y-3">
                <div className="flex items-center gap-2 font-semibold text-ink">
                  <ShieldCheck className="h-4 w-4 text-emerald-500" />
                  Export Encrypted Backup (.dtbackup)
                </div>
                <p className="text-[11px] text-ink-muted">
                  Encrypts Watchlist, Portfolios, Schedules, Client Branding, GA4/GSC configs, Webhooks, Audit Snapshots, and DMARC archive with PBKDF2-SHA256 + AES-256-GCM.
                </p>
                <input
                  type="password"
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
                  placeholder="Choose backup passphrase (min 4 chars)"
                  className="w-full rounded-lg border border-line bg-surface px-3 py-1.5 text-xs text-ink"
                />
                <button
                  type="button"
                  disabled={busyBackup}
                  onClick={() => void handleExportBackup()}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-3 py-2 font-semibold text-white hover:bg-sky-500 disabled:opacity-60"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export Encrypted Backup
                </button>
              </div>

              <div className="rounded-xl border border-line bg-surface-alt/40 p-4 space-y-3">
                <div className="flex items-center gap-2 font-semibold text-ink">
                  <Upload className="h-4 w-4 text-sky-500" />
                  Restore From Backup File
                </div>
                <p className="text-[11px] text-ink-muted">
                  Enter the passphrase used when creating the `.dtbackup` file, then choose the file to merge settings and SQLite data into this installation.
                </p>
                <input
                  type="password"
                  value={importPassword}
                  onChange={(e) => setImportPassword(e.target.value)}
                  placeholder="Enter backup passphrase"
                  className="w-full rounded-lg border border-line bg-surface px-3 py-1.5 text-xs text-ink"
                />
                <input
                  ref={restoreInputRef}
                  type="file"
                  accept=".dtbackup,.json"
                  onChange={(e) => void handleRestoreFile(e)}
                  className="hidden"
                />
                <button
                  type="button"
                  disabled={busyBackup}
                  onClick={() => restoreInputRef.current?.click()}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-2 font-semibold text-ink-secondary hover:border-sky-500/50 hover:text-ink disabled:opacity-60"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Choose .dtbackup &amp; Restore
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
