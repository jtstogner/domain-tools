import { Download, Network, ZoomIn, ZoomOut } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { saveExport } from "../lib/api";
import type { DnsQueryReport } from "../types/dns";

interface TopologyGraphPanelProps {
  report: DnsQueryReport;
  onNotify: (msg: string) => void;
}

interface TopoNode {
  id: string;
  col: 0 | 1 | 2 | 3;
  row: number;
  title: string;
  subtitle: string;
  status: "good" | "warn" | "bad" | "neutral";
  detail: string;
}

interface TopoEdge {
  from: string;
  to: string;
}

export function TopologyGraphPanel({
  report,
  onNotify,
}: TopologyGraphPanelProps) {
  const [zoom, setZoom] = useState(1);
  const [selectedId, setSelectedId] = useState<string>("domain");
  const svgRef = useRef<SVGSVGElement | null>(null);

  const { nodes, edges, viewHeight } = useMemo(() => {
    const firstOk =
      report.resolvers.find((r) => r.status === "ok") ?? report.resolvers[0];
    const byType = new Map<string, string[]>();
    for (const r of firstOk?.results ?? []) {
      byType.set(
        r.record_type,
        r.records.map((rec) => rec.value),
      );
    }

    const nList: TopoNode[] = [];
    const eList: TopoEdge[] = [];

    nList.push({
      id: "domain",
      col: 0,
      row: 1.5,
      title: report.domain,
      subtitle: `${report.whois.registrar ?? "Registrar unknown"} · Health ${report.health.grade} (${report.health.score})`,
      status:
        report.health.overall_status === "healthy"
          ? "good"
          : report.health.overall_status === "caution"
            ? "warn"
            : "bad",
      detail: `Registrar: ${report.whois.registrar ?? "—"} · Expiry: ${report.whois.expiry_date ?? "—"} · Ports open: ${report.ports.open_count}`,
    });

    const nsRecs = (byType.get("NS") ?? []).slice(0, 3);
    nList.push({
      id: "ns",
      col: 1,
      row: 0.4,
      title: `Authoritative NS (${nsRecs.length})`,
      subtitle: nsRecs.join(", ") || "None detected",
      status: nsRecs.length >= 2 ? "good" : "warn",
      detail: `NS: ${nsRecs.join(", ") || "none"} · DNSSEC: ${report.security.dnssec.summary}`,
    });
    eList.push({ from: "domain", to: "ns" });

    nList.push({
      id: "dnssec",
      col: 1,
      row: 1.5,
      title: `DNSSEC: ${report.security.dnssec.status.toUpperCase()}`,
      subtitle: `${report.security.dnssec.ds_records.length} DS · ${report.security.dnssec.dnskey_records.length} DNSKEY`,
      status: report.security.dnssec.status === "pass" ? "good" : "warn",
      detail: report.security.dnssec.summary,
    });
    eList.push({ from: "domain", to: "dnssec" });

    const mxRecs = (byType.get("MX") ?? []).slice(0, 3);
    nList.push({
      id: "mx",
      col: 1,
      row: 2.6,
      title: `Mail / MX (${mxRecs.length})`,
      subtitle: mxRecs.join(", ") || "No MX records",
      status:
        report.security.dmarc.status === "pass" &&
        report.security.spf.status === "pass"
          ? "good"
          : "warn",
      detail: `MX: ${mxRecs.join(", ") || "none"} · SPF: ${report.security.spf.status} · DMARC: ${report.security.dmarc.status}`,
    });
    eList.push({ from: "domain", to: "mx" });

    const ips = report.network.ips.slice(0, 3);
    if (ips.length === 0) {
      nList.push({
        id: "ip-none",
        col: 2,
        row: 0.5,
        title: "No Origin A/AAAA IPs",
        subtitle: "DNS did not resolve web IPs",
        status: "warn",
        detail: "Domain has no A or AAAA records.",
      });
      eList.push({ from: "ns", to: "ip-none" });
    } else {
      ips.forEach((ipInfo, idx) => {
        const nid = `ip-${idx}`;
        nList.push({
          id: nid,
          col: 2,
          row: 0.25 + idx * 0.72,
          title: `${ipInfo.ip} (${ipInfo.provider_name ?? ipInfo.as_org ?? "Origin"})`,
          subtitle: `${ipInfo.asn ? `AS${ipInfo.asn}` : "ASN —"} · RPKI: ${ipInfo.rpki_status ?? "unknown"}`,
          status: ipInfo.rpki_status === "invalid" ? "bad" : "good",
          detail: `${ipInfo.ip} · ${ipInfo.country ?? ""} · ${ipInfo.cidr ?? ""} · ${ipInfo.as_org ?? ""} · RPKI=${ipInfo.rpki_status ?? "unknown"}`,
        });
        eList.push({ from: "ns", to: nid });
      });
    }

    const spfIncludes = report.security.spf.lookup_tree.slice(0, 3);
    nList.push({
      id: "spf-chain",
      col: 2,
      row: 2.6,
      title: `SPF & Auth (${report.security.spf.recursive_lookup_count}/10 lookups)`,
      subtitle:
        spfIncludes.map((c) => `${c.mechanism}:${c.target}`).join(", ") ||
        report.security.spf.status,
      status:
        report.security.spf.status === "pass"
          ? "good"
          : report.security.spf.status === "warn"
            ? "warn"
            : "bad",
      detail: report.security.spf.summary,
    });
    eList.push({ from: "mx", to: "spf-chain" });

    const leafCert = report.tls.certificates[0];
    const tlsValid = report.tls.status === "ok" && report.tls.chain_valid;
    nList.push({
      id: "tls",
      col: 3,
      row: 0.4,
      title: `TLS Cert: ${tlsValid ? "Valid" : "Issue"}`,
      subtitle: `${leafCert?.issuer_org ?? leafCert?.issuer ?? "Issuer —"} · ${report.tls.days_remaining != null ? `${report.tls.days_remaining}d` : "—"}`,
      status: tlsValid ? "good" : "bad",
      detail: report.tls.error ?? `Subject ${leafCert?.subject ?? report.domain} · ${report.tls.protocol_version ?? ""}`,
    });
    eList.push({ from: ips.length > 0 ? "ip-0" : "ip-none", to: "tls" });

    const openPorts = report.ports.ports.filter((p) => p.status === "open");
    nList.push({
      id: "ports",
      col: 3,
      row: 1.5,
      title: `TCP Exposure (${report.ports.open_count} open)`,
      subtitle:
        openPorts
          .slice(0, 4)
          .map((p) => `${p.port}/${p.service}`)
          .join(", ") || "No open ports",
      status: openPorts.some((p) => p.risk_level === "high") ? "warn" : "good",
      detail:
        openPorts.length > 0
          ? `Open ports: ${openPorts.map((p) => `${p.port}/${p.service}`).join(", ")}`
          : "No sampled TCP ports open.",
    });
    eList.push({ from: ips.length > 0 ? "ip-0" : "ip-none", to: "ports" });

    nList.push({
      id: "subs",
      col: 3,
      row: 2.6,
      title: `Subdomains & Takeover (${report.subdomains.total_found})`,
      subtitle: `${report.subdomains.live_count} live · ${report.subdomains.takeover_count} takeover risk`,
      status: report.subdomains.takeover_count > 0 ? "bad" : "good",
      detail: `Found ${report.subdomains.total_found} subdomains (${report.subdomains.live_count} live, ${report.subdomains.takeover_count} takeover risk).`,
    });
    eList.push({ from: "spf-chain", to: "subs" });

    const maxRow = nList.reduce((m, n) => Math.max(m, n.row), 3);
    return {
      nodes: nList,
      edges: eList,
      viewHeight: Math.max(360, Math.round((maxRow + 1.1) * 95)),
    };
  }, [report]);

  const colX = (col: number) => 20 + col * 245;
  const nodeY = (row: number) => 22 + row * 95;
  const boxW = 205;
  const boxH = 62;

  const selectedNode = nodes.find((n) => n.id === selectedId) ?? nodes[0];

  const handleDownloadSvg = async () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const rawSvg = serializer.serializeToString(svgRef.current);
    const saved = await saveExport(
      `${report.domain}-topology.svg`,
      "svg",
      rawSvg,
    );
    if (saved) onNotify(`Saved ${report.domain}-topology.svg`);
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-line bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Network className="h-4 w-4 text-sky-600 dark:text-sky-400" />
              Infrastructure Topology Map
            </h3>
            <p className="text-[11px] text-ink-muted">
              Click any node to inspect DNS, routing, mail, certificate, and port exposure details.
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.15).toFixed(2))))}
              className="rounded-lg border border-line bg-surface-alt p-1.5 text-ink-muted hover:text-ink"
              title="Zoom out"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <span className="w-12 text-center font-mono text-[11px] text-ink-secondary">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
              className="rounded-lg border border-line bg-surface-alt p-1.5 text-ink-muted hover:text-ink"
              title="Zoom in"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadSvg()}
              className="inline-flex items-center gap-1 rounded-lg border border-line bg-surface-alt px-2.5 py-1.5 text-xs font-medium text-ink-secondary hover:text-ink"
            >
              <Download className="h-3.5 w-3.5" />
              Export SVG
            </button>
          </div>
        </div>

        <div className="overflow-auto rounded-lg border border-line bg-canvas p-2">
          <svg
            ref={svgRef}
            viewBox={`0 0 960 ${viewHeight}`}
            style={{ width: `${Math.round(zoom * 100)}%`, minWidth: 720, height: "auto" }}
            className="block"
            role="img"
            aria-label={`Infrastructure topology map for ${report.domain}`}
          >
            {edges.map((e, idx) => {
              const a = nodes.find((n) => n.id === e.from);
              const b = nodes.find((n) => n.id === e.to);
              if (!a || !b) return null;
              const x1 = colX(a.col) + boxW;
              const y1 = nodeY(a.row) + boxH / 2;
              const x2 = colX(b.col);
              const y2 = nodeY(b.row) + boxH / 2;
              const cx = (x1 + x2) / 2;
              return (
                <path
                  key={`${e.from}-${e.to}-${idx}`}
                  d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke="#64748b"
                  strokeOpacity="0.45"
                  strokeWidth="1.6"
                />
              );
            })}

            {nodes.map((node) => {
              const x = colX(node.col);
              const y = nodeY(node.row);
              const stroke =
                node.status === "good"
                  ? "#10b981"
                  : node.status === "warn"
                    ? "#f59e0b"
                    : node.status === "bad"
                      ? "#f43f5e"
                      : "#0284c7";
              const isSelected = node.id === selectedNode.id;
              return (
                <g
                  key={node.id}
                  onClick={() => setSelectedId(node.id)}
                  style={{ cursor: "pointer" }}
                >
                  <rect
                    x={x}
                    y={y}
                    width={boxW}
                    height={boxH}
                    rx={8}
                    fill={isSelected ? "rgba(14,165,233,0.12)" : "rgba(15,23,42,0.03)"}
                    stroke={stroke}
                    strokeWidth={isSelected ? 2.4 : 1.4}
                  />
                  <text
                    x={x + 10}
                    y={y + 23}
                    fontSize="11"
                    fontWeight="700"
                    className="fill-ink"
                  >
                    {node.title.slice(0, 29)}
                  </text>
                  <text
                    x={x + 10}
                    y={y + 42}
                    fontSize="9.5"
                    className="fill-ink-muted font-mono"
                  >
                    {node.subtitle.slice(0, 32)}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {selectedNode && (
          <div className="rounded-lg border border-line bg-surface-alt p-3 text-xs">
            <div className="font-semibold text-ink">{selectedNode.title}</div>
            <div className="mt-0.5 text-ink-secondary">{selectedNode.detail}</div>
          </div>
        )}
      </div>
    </div>
  );
}
