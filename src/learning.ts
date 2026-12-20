import type { Report } from './engine/types';

export type Label = 'safe' | 'malicious';
export type Example = { hash: string; label: Label; indicators: string[] };
export const STORAGE_KEY = 'modsentinel-learning-v1';

export function indicators(report: Report): string[] {
  return [...new Set(report.iocs.filter((i) => i.type === 'domain' || i.type === 'url' || i.type === 'contract').map((i) => `${i.type}: ${i.value}`))].slice(0, 100);
}

export function readExamples(storage: Storage): Example[] {
  try {
    const data: unknown = JSON.parse(storage.getItem(STORAGE_KEY) || '[]');
    if (!Array.isArray(data)) return [];
    return data.filter((x): x is Example => x && typeof x === 'object' && /^[a-f0-9]{64}$/.test(x.hash) && (x.label === 'safe' || x.label === 'malicious') && Array.isArray(x.indicators) && x.indicators.every((i: unknown) => typeof i === 'string')).slice(0, 500);
  } catch { return []; }
}

export function remember(examples: Example[], report: Report, label: Label): Example[] {
  return [{ hash: report.sha256, label, indicators: indicators(report) }, ...examples.filter((x) => x.hash !== report.sha256)].slice(0, 500);
}

export function compare(examples: Example[], report: Report) {
  const exact = examples.find((x) => x.hash === report.sha256);
  const current = new Set(indicators(report));
  const shared = [...new Set(examples.filter((x) => x.label === 'malicious' && x.hash !== report.sha256).flatMap((x) => x.indicators.filter((i) => current.has(i))))];
  return { exact, shared };
}
