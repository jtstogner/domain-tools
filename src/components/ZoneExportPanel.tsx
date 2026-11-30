import { Cloud, Copy, Download, FileCode2, RefreshCw } from "lucide-react";
import { useMemo, useState } from "react";
import { copyToClipboard, saveExport } from "../lib/api";
import {
  detectDnsProvider,
  formatAsCloudflareZone,
  formatAsTerraformCloudflare,
  formatAsTerraformRoute53,
} from "../lib/dnsIacExport";
import { formatAsZoneFile } from "../lib/export";
import type { DnsQueryReport } from "../types/dns";
import { ProviderZoneSyncPanel } from "./ProviderZoneSyncPanel";

interface ZoneExportPanelProps {
  report: DnsQueryReport;
  selectedResolverId?: string;
  onNotify: (msg: string) => void;
}

type ExportFormat = "bind" | "cloudflare_zone" | "tf_cloudflare" | "tf_route53";

const FORMAT_TABS: {
  id: ExportFormat;
  label: string;
  ext: string;
  kind: string;
}[] = [
  { id: "bind", label: "BIND Zone", ext: "zone", kind: "BIND Zone File" },
  {
    id: "cloudflare_zone",
    label: "Cloudflare Import",
    ext: "txt",
    kind: "Cloudflare Zone Import",
  },
  {
    id: "tf_cloudflare",
    label: "Terraform (Cloudflare)",
    ext: "tf",
    kind: "Terraform Cloudflare HCL",
  },
  {
    id: "tf_route53",
    label: "Terraform (Route 53)",
    ext: "tf",
    kind: "Terraform AWS Route 53 HCL",
  },
];

export function ZoneExportPanel({
  report,
  selectedResolverId,
  onNotify,
}: ZoneExportPanelProps) {
  const [panelMode, setPanelMode] = useState<"export" | "sync">("export");
  const [format, setFormat] = useState<ExportFormat>("bind");

  const provider = useMemo(
    () => detectDnsProvider(report, selectedResolverId),
    [report, selectedResolverId],
  );

  const output = useMemo(() => {
    switch (format) {
      case "cloudflare_zone":
        return formatAsCloudflareZone(report, selectedResolverId);
      case "tf_cloudflare":
        return formatAsTerraformCloudflare(report, selectedResolverId);
      case "tf_route53":
        return formatAsTerraformRoute53(report, selectedResolverId);
      default:
        return formatAsZoneFile(report, selectedResolverId);
    }
  }, [format, report, selectedResolverId]);

  const activeMeta =
    FORMAT_TABS.find((t) => t.id === format) ?? FORMAT_TABS[0];

  const handleSave = async () => {
    const filename =
      format === "tf_cloudflare"
        ? `${report.domain}-cloudflare.tf`
        : format === "tf_route53"
          ? `${report.domain}-route53.tf`
          : format === "cloudflare_zone"
            ? `${report.domain}-cloudflare-import.txt`
            : `${report.domain}.zone`;
    try {
      const saved = await saveExport(filename, activeMeta.ext, output);
      if (saved) onNotify(`Saved ${filename}`);
    } catch (err) {
      onNotify(`Export failed: ${String(err)}`);
    }
  };

  return (
    <div className="space-y-3">
      <div className="inline-flex items-center rounded-lg border border-line bg-surface-alt p-0.5">
        <button
          type="button"
          onClick={() => setPanelMode("export")}
          className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
            panelMode === "export"
              ? "bg-surface text-ink shadow-sm ring-1 ring-line"
              : "text-ink-muted hover:text-ink"
          }`}
        >
          <FileCode2 className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
          Zone &amp; Terraform Export
        </button>
        <button
          type="button"
          onClick={() => setPanelMode("sync")}
          className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition ${
            panelMode === "sync"
              ? "bg-surface text-ink shadow-sm ring-1 ring-line"
              : "text-ink-muted hover:text-ink"
          }`}
        >
          <RefreshCw className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
          Provider Zone Sync (API)
        </button>
      </div>

      {panelMode === "sync" ? (
        <ProviderZoneSyncPanel
          report={report}
          selectedResolverId={selectedResolverId}
          onNotify={onNotify}
        />
      ) : (
        <>
          {/* Format Selector & Actions */}
          <div className="overflow-hidden rounded-xl border border-line bg-surface">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-alt px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <FileCode2 className="mr-1 h-4 w-4 text-sky-600 dark:text-sky-400" />
            {FORMAT_TABS.map((tab) => {
              const active = format === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFormat(tab.id)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                    active
                      ? "bg-sky-500/15 text-sky-700 ring-1 ring-sky-500/30 dark:text-sky-300"
                      : "text-ink-muted hover:bg-surface hover:text-ink"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1 rounded-full border border-line bg-surface px-2 py-0.5 text-[10px] font-medium text-ink-secondary">
              <Cloud className="h-3 w-3 text-sky-500" />
              {provider.name}
            </span>
            <button
              type="button"
              onClick={async () => {
                await copyToClipboard(output);
                onNotify(`Copied ${activeMeta.kind}`);
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-surface px-2.5 py-1 text-xs text-ink-secondary hover:border-sky-500/50 hover:text-sky-600 dark:hover:text-sky-300"
            >
              <Copy className="h-3.5 w-3.5" />
              Copy
            </button>
            <button
              type="button"
              onClick={() => void handleSave()}
              className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-500"
            >
              <Download className="h-3.5 w-3.5" />
              Save .{activeMeta.ext}
            </button>
          </div>
        </div>

        <pre className="max-h-[65vh] overflow-auto p-4 font-mono text-xs leading-relaxed text-ink">
          {output}
        </pre>
      </div>
        </>
      )}
    </div>
  );
}
