import { normalizeWatchDomain } from "./watchlist";

export interface ImportedDomainCandidate {
  domain: string;
  registrar?: string;
  notes?: string;
}

function parseCsvRow(line: string, delimiter: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === delimiter && !inQuotes) {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function looksLikeDomain(val: string): boolean {
  const clean = normalizeWatchDomain(val);
  if (!clean || clean.length > 253) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return false;
  if (!clean.includes(".")) return false;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(
    clean,
  );
}

export function parseRegistrarImportText(rawText: string): ImportedDomainCandidate[] {
  const lines = rawText
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  if (lines.length === 0) return [];

  const out = new Map<string, ImportedDomainCandidate>();
  const addCandidate = (domRaw: string, registrar?: string, notes?: string) => {
    const clean = normalizeWatchDomain(domRaw);
    if (!looksLikeDomain(clean)) return;
    const prev = out.get(clean);
    if (!prev) {
      out.set(clean, {
        domain: clean,
        registrar: registrar?.trim() || undefined,
        notes: notes?.trim() || undefined,
      });
    }
  };

  // Detect BIND zone file style ($ORIGIN / IN SOA)
  const isBindZone = lines.some(
    (l) => l.startsWith("$ORIGIN") || /\bIN\s+SOA\b/i.test(l),
  );
  if (isBindZone) {
    for (const line of lines) {
      const originMatch = line.match(/^\$ORIGIN\s+([^\s;]+)/i);
      if (originMatch) {
        addCandidate(originMatch[1], undefined, "Imported from BIND $ORIGIN");
      }
      const soaMatch = line.match(/^([a-z0-9.-]+)\.\s+(?:\d+\s+)?IN\s+SOA\b/i);
      if (soaMatch) {
        addCandidate(soaMatch[1], undefined, "Imported from BIND SOA");
      }
    }
    if (out.size > 0) return Array.from(out.values());
  }

  // Detect CSV / TSV header
  const firstLine = lines[0];
  const delimiter =
    firstLine.includes("\t") && !firstLine.includes(",") ? "\t" : ",";
  if (lines.length >= 2 && firstLine.includes(delimiter)) {
    const headerCols = parseCsvRow(firstLine, delimiter).map((h) =>
      h.toLowerCase(),
    );
    const domainIdx = headerCols.findIndex((h) =>
      /^(domain|domain[_\s-]*name|hostname|host|zone|site|url)$/i.test(h),
    );
    if (domainIdx >= 0) {
      const regIdx = headerCols.findIndex((h) => /registrar|provider/i.test(h));
      const statusIdx = headerCols.findIndex((h) => /status|state/i.test(h));
      const expiryIdx = headerCols.findIndex((h) =>
        /expir|renew|date/i.test(h),
      );

      for (const rowLine of lines.slice(1)) {
        const cols = parseCsvRow(rowLine, delimiter);
        const domCell = cols[domainIdx] ?? "";
        const noteParts: string[] = [];
        if (statusIdx >= 0 && cols[statusIdx]) {
          noteParts.push(`Status: ${cols[statusIdx]}`);
        }
        if (expiryIdx >= 0 && cols[expiryIdx]) {
          noteParts.push(`Expiry: ${cols[expiryIdx]}`);
        }
        addCandidate(
          domCell,
          regIdx >= 0 ? cols[regIdx] : undefined,
          noteParts.join(" · "),
        );
      }
      return Array.from(out.values());
    }
  }

  // Plain list fallback (newline / comma / semicolon / space separated)
  for (const line of lines) {
    for (const token of line.split(/[,;\s]+/)) {
      addCandidate(token);
    }
  }

  return Array.from(out.values());
}
