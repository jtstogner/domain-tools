export interface ClientPortfolio {
  id: string;
  name: string;
  clientName: string;
  notes: string;
  domains: string[];
  createdAt: string;
  updatedAt: string;
}

const PORTFOLIOS_KEY = "domain_tools_portfolios_v1";

export function loadPortfolios(): ClientPortfolio[] {
  try {
    const raw = localStorage.getItem(PORTFOLIOS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function savePortfolios(list: ClientPortfolio[]): void {
  try {
    localStorage.setItem(PORTFOLIOS_KEY, JSON.stringify(list));
  } catch {
    // ignore storage errors
  }
}
