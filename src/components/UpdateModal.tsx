import {
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
  Sparkles,
  X,
} from "lucide-react";
import { useState } from "react";
import { openExternalUrl } from "../lib/api";
import type { AppUpdateInfo } from "../types/dns";

interface UpdateModalProps {
  info: AppUpdateInfo | null;
  checking: boolean;
  error: string | null;
  onCheckAgain: () => void;
  onClose: () => void;
}

export function UpdateModal({
  info,
  checking,
  error,
  onCheckAgain,
  onClose,
}: UpdateModalProps) {
  const [openError, setOpenError] = useState<string | null>(null);

  const handleOpenUrl = async (url: string) => {
    setOpenError(null);
    try {
      await openExternalUrl(url);
    } catch (err) {
      setOpenError(`Unable to open browser: ${String(err)}`);
    }
  };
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
            className="rounded-lg p-1 text-ink-muted hover:text-ink"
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
                </div>
              ) : (
                <div className="flex items-center gap-2 rounded-lg border border-line bg-surface-alt/50 p-3 text-ink-secondary">
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                  <span>
                    You are on the latest release (v{info.current_version}).
                  </span>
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
            disabled={checking}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink disabled:opacity-60"
          >
            {checking ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Check Again
          </button>

          <div className="flex items-center gap-2">
            {info && (
              <button
                type="button"
                onClick={() => void handleOpenUrl(info.release_url)}
                className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
              >
                Release Page
                <ExternalLink className="h-3 w-3" />
              </button>
            )}
            {info?.download_url && (
              <button
                type="button"
                onClick={() => void handleOpenUrl(info.download_url!)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
              >
                <Download className="h-3.5 w-3.5" />
                Download Installer
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
