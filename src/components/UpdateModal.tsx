import { listen } from "@tauri-apps/api/event";
import {
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  PackageCheck,
  RefreshCw,
  RotateCw,
  Sparkles,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { installAppUpdate, openExternalUrl } from "../lib/api";
import type { AppUpdateInfo, UpdateInstallProgress } from "../types/dns";

interface UpdateModalProps {
  info: AppUpdateInfo | null;
  checking: boolean;
  error: string | null;
  onCheckAgain: () => void;
  onClose: () => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 MB";
  const mb = bytes / (1024 * 1024);
  if (mb >= 1) return `${mb.toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function UpdateModal({
  info,
  checking,
  error,
  onCheckAgain,
  onClose,
}: UpdateModalProps) {
  const [openError, setOpenError] = useState<string | null>(null);
  const [installing, setInstalling] = useState(false);
  const [progress, setProgress] = useState<UpdateInstallProgress | null>(null);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let unlisten: (() => void) | undefined;
    let active = true;

    listen<UpdateInstallProgress>("update-install-progress", (event) => {
      if (!active) return;
      const p = event.payload;
      setProgress(p);
      if (p.stage === "error") {
        setInstalling(false);
        setOpenError(p.message);
      }
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        // Non-fatal in non-Tauri contexts
      });

    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, []);

  const handleOpenUrl = async (url: string) => {
    setOpenError(null);
    try {
      await openExternalUrl(url);
    } catch (err) {
      setOpenError(`Unable to open browser: ${String(err)}`);
    }
  };

  const handleInstallUpdate = async () => {
    if (!info?.download_url || installing) return;
    setOpenError(null);
    setInstalling(true);
    setProgress({
      stage: "downloading",
      downloaded_bytes: 0,
      total_bytes: info.asset_size ?? null,
      percent: 0,
      message: `Downloading ${info.asset_name || "installer"}...`,
    });
    try {
      await installAppUpdate(info.download_url, info.asset_name ?? null);
    } catch (err) {
      setInstalling(false);
      setOpenError(String(err));
    }
  };

  const canAutoInstall = Boolean(
    info?.update_available &&
      info?.download_url &&
      info?.can_auto_install !== false,
  );
  const busyInstalling =
    installing ||
    progress?.stage === "downloading" ||
    progress?.stage === "installing" ||
    progress?.stage === "restarting";

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs">
      <div className="flex max-h-[85vh] w-full max-w-lg flex-col overflow-hidden rounded-xl border border-line bg-surface shadow-2xl">
        <div className="flex items-center justify-between border-b border-line bg-surface-alt px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-sky-600 dark:text-sky-400" />
            <h2 className="text-sm font-semibold text-ink">
              Domain Tools Updates
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={busyInstalling}
            className="rounded-lg p-1 text-ink-muted hover:text-ink disabled:cursor-not-allowed disabled:opacity-40"
            aria-label="Close update modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5 text-xs">
          {checking && !info && (
            <div className="flex items-center justify-center gap-2 py-8 text-ink-muted">
              <Loader2 className="h-4 w-4 animate-spin text-sky-500" />
              Checking GitHub Releases...
            </div>
          )}

          {(error || openError) && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-rose-700 dark:text-rose-300">
              {openError || error}
            </div>
          )}

          {info && (
            <>
              <div className="grid grid-cols-2 gap-3">
                <div className="rounded-lg border border-line bg-surface-alt/60 p-3">
                  <div className="text-[11px] text-ink-muted">
                    Installed Version
                  </div>
                  <div className="mt-1 font-mono text-base font-bold text-ink">
                    v{info.current_version}
                  </div>
                </div>
                <div className="rounded-lg border border-line bg-surface-alt/60 p-3">
                  <div className="text-[11px] text-ink-muted">
                    Latest GitHub Release
                  </div>
                  <div className="mt-1 font-mono text-base font-bold text-ink">
                    v{info.latest_version}
                  </div>
                </div>
              </div>

              {(info.platform_label || info.asset_name) && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-surface-alt/40 px-3 py-2 text-[11px]">
                  <span className="inline-flex items-center gap-1.5 text-ink-secondary">
                    <PackageCheck className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    <span className="font-medium">
                      {info.platform_label || "Detected Platform"}
                    </span>
                  </span>
                  {info.asset_name && (
                    <span className="font-mono text-[10.5px] text-ink-muted">
                      {info.asset_name}
                      {info.asset_size ? ` · ${formatBytes(info.asset_size)}` : ""}
                    </span>
                  )}
                </div>
              )}

              {info.update_available ? (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-emerald-800 dark:text-emerald-200">
                  <div className="font-semibold">
                    A newer version ({info.release_name}) is available!
                  </div>
                  {info.published_at && (
                    <div className="mt-0.5 text-[11px] opacity-80">
                      Published{" "}
                      {new Date(info.published_at).toLocaleDateString()}
                    </div>
                  )}
                  <div className="mt-1.5 text-[11px] opacity-90">
                    Click <strong>Install &amp; Restart</strong> to download the
                    installer for your system, install the update, and relaunch
                    automatically.
                  </div>
                </div>
              ) : (
                <div className="flex items-center gap-2 rounded-lg border border-line bg-surface-alt/50 p-3 text-ink-secondary">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                  <span>
                    You are on the latest release (v{info.current_version}).
                  </span>
                </div>
              )}

              {progress && progress.stage !== "error" && (
                <div className="space-y-2 rounded-lg border border-sky-500/35 bg-sky-500/10 p-3">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-sky-800 dark:text-sky-200">
                    <span className="inline-flex items-center gap-1.5">
                      {progress.stage === "restarting" ? (
                        <RotateCw className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      )}
                      {progress.message}
                    </span>
                    {progress.percent != null && (
                      <span className="font-mono font-semibold">
                        {progress.percent}%
                      </span>
                    )}
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-sky-950/15 dark:bg-sky-100/15">
                    <div
                      className={`h-full rounded-full bg-sky-500 transition-all duration-150 ${
                        progress.percent == null || progress.stage === "installing"
                          ? "animate-pulse"
                          : ""
                      }`}
                      style={{
                        width: `${progress.percent ?? (progress.stage === "installing" ? 100 : 35)}%`,
                      }}
                    />
                  </div>
                  {progress.stage === "downloading" &&
                    progress.downloaded_bytes > 0 && (
                      <div className="font-mono text-[10.5px] text-sky-700/90 dark:text-sky-300/90">
                        {formatBytes(progress.downloaded_bytes)}
                        {progress.total_bytes
                          ? ` / ${formatBytes(progress.total_bytes)}`
                          : ""}
                      </div>
                    )}
                </div>
              )}

              {info.notes.trim() && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold text-ink-secondary">
                    Release Notes
                  </div>
                  <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap rounded-lg border border-line bg-surface-alt/50 p-3 font-sans text-xs leading-relaxed text-ink">
                    {info.notes}
                  </pre>
                </div>
              )}

              <div className="text-[11px] text-ink-muted">
                Last checked: {new Date(info.checked_at).toLocaleString()}
              </div>
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-surface-alt px-5 py-3">
          <button
            type="button"
            onClick={onCheckAgain}
            disabled={checking || busyInstalling}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-60"
          >
            {checking ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Check Again
          </button>

          <div className="flex flex-wrap items-center gap-2">
            {info && (
              <button
                type="button"
                disabled={busyInstalling}
                onClick={() => void handleOpenUrl(info.release_url)}
                className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-50"
              >
                Release Page
                <ExternalLink className="h-3 w-3" />
              </button>
            )}
            {info?.download_url && (
              <button
                type="button"
                disabled={busyInstalling}
                onClick={() => void handleOpenUrl(info.download_url!)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  canAutoInstall
                    ? "border border-line bg-surface text-ink-secondary hover:text-ink"
                    : "bg-sky-600 font-semibold text-white hover:bg-sky-500"
                }`}
              >
                <Download className="h-3.5 w-3.5" />
                {canAutoInstall ? "Browser" : "Download Installer"}
              </button>
            )}
            {canAutoInstall && (
              <button
                type="button"
                disabled={busyInstalling}
                onClick={() => void handleInstallUpdate()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-60"
              >
                {busyInstalling ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <RotateCw className="h-3.5 w-3.5" />
                )}
                {busyInstalling ? "Updating..." : "Install & Restart"}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
