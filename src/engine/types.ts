export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Verdict = 'malicious' | 'suspicious' | 'clean';

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  weight: number;
  category: string;
  description: string;
  evidence: string[];
}

export type IocType =
  | 'hash'
  | 'domain'
  | 'url'
  | 'contract'
  | 'uuid'
  | 'path'
  | 'endpoint'
  | 'string';

export interface Ioc {
  type: IocType;
  value: string;
  note?: string;
  known?: boolean;
}

export interface EntryInfo {
  name: string;
  size: number;
  compressedSize: number;
  entropy: number;
  kind: 'class' | 'nested' | 'native' | 'png' | 'asset' | 'other';
  flag: 'high-entropy' | 'png-stego' | 'large-opaque' | 'native' | null;
}

export interface ScanStats {
  entries: number;
  classes: number;
  assets: number;
  totalUncompressed: number;
  i2cTotal: number;
  appendAfterI2c: number;
  obfuscatedClasses: number;
  maxEntropy: number;
  suspiciousBlobBytes: number;
  urlCount: number;
  knownIocHits: number;
  scanMs: number;
}

export interface ManifestInfo {
  id?: string;
  name?: string;
  version?: string;
  entrypoint?: string;
  mainClass?: string;
  environment?: string;
}

export interface Report {
  fileName: string;
  size: number;
  sha256: string;
  scannedAt: string;
  verdict: Verdict;
  score: number;
  headline: string;
  summary: string;
  findings: Finding[];
  iocs: Ioc[];
  entries: EntryInfo[];
  stats: ScanStats;
  manifest: ManifestInfo | null;
  error?: string;
}
