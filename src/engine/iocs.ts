/**
 * Curated database of known IoCs and behaviour families.
 * Sources: our own static analyses of samples (e.g. Krypton 5.5, 2026-12-20).
 */

export interface KnownHash {
  sha256: string;
  label: string;
}

export const KNOWN_BAD_SHA256: KnownHash[] = [
  {
    sha256: '16d821ab91b872b0d3153db2f8ff54bc615728d05e166282f53e70229be9edc5',
    label: 'Krypton 5.5 (Fabric stealer / RAT loader)',
  },
];

/**
 * Whitelist of known safe builds (our own library / verified builds).
 * Applies only to an exact SHA-256 match – any modification of the file bypasses it.
 */
export const KNOWN_GOOD_SHA256: KnownHash[] = [
  {
    sha256: 'f10b31b072604f42175983bd9973449eb9990e310b078ae037e7af9980f9d844',
    label: '67 Client 2.0.0 (sixsevenclient, own build)',
  },
  {
    sha256: '0fbcabf608a0d9e3b21383fc05f9f7581ff756edc8dff647c12ba5f558951a76',
    label: '67 Client 2.0.3 (sixsevenclient, own build)',
  },
  {
    sha256: 'e4f6916ad6b48b6bd92e1cd6e27636b7dec27fb3fa9e862a5de8cf67556072c1',
    label: 'Corz Client 2.0.1 (corzclient, clean build)',
  },
  {
    sha256: 'fcf2cafd40221d1647557d9187906cbef4ea74706c23374e23c5696ecf471685',
    label: 'Purixy Client (Purixy Loader 0.1.0-prelaunch, visuals build)',
  },
  {
    sha256: 'd083f19d9e44b6b9350fdc89d5f39df4ba8b064b0422e537dd49ae785a42477d',
    label: 'Kuzi 1.0.0 (KuziPlus build)',
  },
];

export const KNOWN_BAD_DOMAINS: Record<string, string> = {
  'thisisafalsepositive.st': 'Krypton 5.5 – C2 for session and log exfiltration',
};

export const KNOWN_BAD_CONTRACTS: Record<string, string> = {
  '0x9c0a507300fd902787bb193d80fca5ce6e1bff9a': 'Krypton 5.5 – Polygon contract holding the C2 address',
  '0xce6d41de': 'Krypton 5.5 – marker in eth_call',
};

export const KNOWN_BAD_STRINGS: string[] = [
  'thisisafalsepositive.st',
  'prefireMc',
  'submitMinecraftLog',
  '/cdn/v2/9f4e7a2c1b8d.png',
  'ca937755-70c1-4c42-ac4e-e7097ec64baf',
];

export const KNOWN_BAD_UUIDS: Record<string, string> = {
  'ca937755-70c1-4c42-ac4e-e7097ec64baf': 'Krypton 5.5 – campaign identifier',
};

export const SUSPICIOUS_TLDS = new Set([
  'st', 'ru', 'su', 'xyz', 'top', 'click', 'shop', 'tk', 'ml', 'ga', 'cf', 'gq',
  'pw', 'buzz', 'cc', 'icu', 'rest', 'monster', 'cfd', 'sbs', 'fit', 'zip', 'mov',
]);

export const SUSPICIOUS_PATH_MARKERS = [
  'NtProfileIndex',
  'spawn.log',
  'AppHost',
  'main.py',
  'launcher_accounts',
  'launcher_profiles',
  '.minecraft',
  'AppData\\Roaming\\.minecraft',
];
