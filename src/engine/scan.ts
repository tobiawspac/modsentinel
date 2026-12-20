import { unzipSync } from 'fflate';
import { parseClass, type ClassAnalysis } from './classfile';
import {
  KNOWN_BAD_CONTRACTS,
  KNOWN_BAD_DOMAINS,
  KNOWN_BAD_SHA256,
  KNOWN_BAD_STRINGS,
  KNOWN_BAD_UUIDS,
  KNOWN_GOOD_SHA256,
  SUSPICIOUS_TLDS,
} from './iocs';
import type {
  EntryInfo,
  Finding,
  Ioc,
  ManifestInfo,
  Report,
  ScanStats,
  Severity,
  Verdict,
} from './types';

const MAX_ENTRY_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES = 320 * 1024 * 1024;
const MAX_TEXT_CHARS = 6_000_000;

const MEDIA_EXT = /\.(png|jpe?g|webp|gif|ogg|oga|wav|mp3|flac|ttf|otf)$/i;
const STANDARD_ASSET_EXT =
  /\.(json|txt|lang|mcmeta|properties|md|html?|css|js|svg|xml|fsh|vsh|glsl|obj|bin)$/i;

export function shannonEntropy(data: Uint8Array): number {
  if (data.length === 0) return 0;
  const counts = new Uint32Array(256);
  const step = data.length > 8_000_000 ? Math.ceil(data.length / 8_000_000) : 1;
  let n = 0;
  for (let i = 0; i < data.length; i += step) {
    counts[data[i]]++;
    n++;
  }
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / n;
    h -= p * Math.log2(p);
  }
  return h;
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', data as unknown as BufferSource);
  const arr = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < arr.length; i++) s += arr[i].toString(16).padStart(2, '0');
  return s;
}

/** Najde data přilepená za PNG IEND (steganografie). */
function pngTrailingBytes(data: Uint8Array): number {
  if (data.length < 16) return 0;
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  for (let i = 0; i < 8; i++) if (data[i] !== sig[i]) return 0;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let p = 8;
  while (p + 12 <= data.length) {
    const len = view.getUint32(p);
    const type = String.fromCharCode(data[p + 4], data[p + 5], data[p + 6], data[p + 7]);
    const next = p + 12 + len;
    if (next > data.length || next < p) return 0;
    if (type === 'IEND') return data.length - next;
    p = next;
  }
  return 0;
}

function lintText(text: string): string {
  // odřízni extrémně dlouhé binární smetí, ale zachovej strings
  return text.length > MAX_TEXT_CHARS ? text.slice(0, MAX_TEXT_CHARS) : text;
}

/** Krátký čitelný výstřižek okolo nálezu (deobfuskované stringy jsou slepené bez mezer). */
function snippetAround(text: string, index: number, matchLen: number): string {
  const clean = (s: string) => s.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ');
  const before = clean(text.slice(Math.max(0, index - 34), index)).trimStart();
  let hit = clean(text.slice(index, index + matchLen)).trim();
  if (hit.length > 130) hit = `${hit.slice(0, 127)}…`;
  const after = clean(text.slice(index + matchLen, index + matchLen + 52)).trimEnd();
  const head = index > 0 && before ? '…' : '';
  const tail = after ? '…' : '';
  return `${head}${before}${hit}${after}${tail}`.trim();
}

function matches(re: RegExp, text: string, limit = 6): string[] {
  const flags = re.flags.includes('g') ? re.flags : re.flags + 'g';
  const g = new RegExp(re.source, flags);
  const out: string[] = [];
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = g.exec(text)) !== null && out.length < limit && guard++ < 500000) {
    if (m[0].length > 0) {
      const snippet = snippetAround(text, m.index, m[0].length);
      if (snippet && !out.includes(snippet)) out.push(snippet);
    }
    if (m[0].length === 0) g.lastIndex++;
  }
  return out;
}

function isPlausibleHost(host: string): boolean {
  if (!host) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return host.split('.').every((o) => Number(o) <= 255);
  }
  if (host.startsWith('[')) return true;
  if (host.length > 253 || !host.includes('.')) return false;
  const labels = host.split('.');
  if (labels.some((l) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(l))) return false;
  const tld = labels[labels.length - 1];
  return /^[a-z]{2,24}$/i.test(tld);
}

/** Odřízne slepené smetí za příponou souboru v cestě URL (deobfuskované stringy bez mezer). */
function trimGluedUrlPath(u: string): string {
  return u.replace(
    /(\.(?:png|jpe?g|gif|webp|ico|svg|json|txt|html?|php|js|css|zip|jar|exe|dll|bin|dat))[A-Za-z0-9_].*$/i,
    '$1',
  );
}

function normalizeClass(name: string): string {
  return name.trim().replace(/\.class$/i, '').replace(/\//g, '.');
}

function parseManifest(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  const lines = text.replace(/\r/g, '').split('\n');
  let cur = '';
  for (const raw of lines) {
    if (raw.startsWith(' ')) {
      cur += raw.slice(1);
    } else {
      if (cur) {
        const idx = cur.indexOf(':');
        if (idx > 0) out[cur.slice(0, idx).trim()] = cur.slice(idx + 1).trim();
      }
      cur = raw;
    }
  }
  if (cur) {
    const idx = cur.indexOf(':');
    if (idx > 0) out[cur.slice(0, idx).trim()] = cur.slice(idx + 1).trim();
  }
  return out;
}

interface RuleContext {
  text: string;
  classes: ClassAnalysis[];
  classRefSet: Set<string>;
}

interface RuleDef {
  id: string;
  title: string;
  severity: Severity;
  weight: number;
  category: string;
  description: string;
  run(ctx: RuleContext): string[];
}

const RULES: RuleDef[] = [
  {
    id: 'mc-session-theft',
    title: 'Krádež Minecraft session (username, UUID, accessToken)',
    severity: 'critical',
    weight: 45,
    category: 'Krádež účtu',
    description:
      'Kód čte přihlašovací session hráče (accessToken, UUID, username) – typický cíl stealerů Minecraft účtů.',
    run: (c) =>
      matches(
        /getAccessToken|\baccessToken\b|field_1983|launcher_accounts(?:\.json)?|launcher_profiles(?:\.json)?|minecraftservices\.com\/(?:authentication|join)|session\.minecraftservices\.com/i,
        c.text,
        5,
      ),
  },
  {
    id: 'mc-session-access',
    title: 'Práce se session hráče (getSession / nick / UUID)',
    severity: 'low',
    weight: 6,
    category: 'Krádež účtu',
    description:
      'Kód čte session hráče (getSession, getUsername, getUuidOrNull). Samo o sobě je to běžné u modů zobrazujících nick, ale stealeři to kombinují s odesíláním dat.',
    run: (c) => {
      const weak = matches(/\b(?:getUuidOrNull|SessionUser|refresh_token|method_1674|method_1676)\b/, c.text, 3);
      const hasGetSession = /getSession|field_1700|method_1548|getUsername/.test(c.text);
      if (weak.length + (hasGetSession ? 1 : 0) >= 3) {
        return [...weak, ...(hasGetSession ? ['getSession / getUsername / field_1700'] : [])].slice(0, 4);
      }
      return [];
    },
  },
  {
    id: 'stealer-artifacts',
    title: 'Stealer / stahovaný Python payload',
    severity: 'critical',
    weight: 40,
    category: 'Stealer',
    description:
      'Stringy a názvy odpovídají stealeru: AppHost, main.py, portable runtime, krádež browserích dat nebo krypto peněženek.',
    run: (c) =>
      matches(
        /(?:\bstealer\b|AppHost|main\.py|portable runtime|Spawning stealer|Login Data|Local State|seed phrase|metamask|phantom wallet|exodus wallet)/i,
        c.text,
      ),
  },
  {
    id: 'process-exec',
    title: 'Spouštění externích procesů',
    severity: 'medium',
    weight: 14,
    category: 'Spuštění kódu',
    description:
      'Kód používá ProcessBuilder / Runtime.exec / powershell / cmd.exe. u modu, který má jen renderovat ve hře, je to silně podezřelé.',
    run: (c) =>
      matches(
        /ProcessBuilder|Runtime\.getRuntime\(\)\.exec|java\/lang\/ProcessBuilder|powershell(?:\.exe)?\b|cmd\.exe\s*\/c|-enc(?:odedcommand)?\b/i,
        c.text,
      ),
  },
  {
    id: 'cracked-build',
    title: 'Cracknutý / patchnutý build (auth bypass)',
    severity: 'high',
    weight: 30,
    category: 'Cizí / neznámý build',
    description:
      'Kód obsahuje markery auth bypassu nebo reverzního inženýrství („Bypassing Auth“, „Reverse Engineered by“, blokování API autora). Původní binárka byla upravena cizí osobou – nemusí obsahovat jen deklarované funkce.',
    run: (c) =>
      matches(
        /Bypassing Auth|Successfully Reverse Engineered|Reverse Engineered by|Cracked by|Auth(?:entication)? Bypass|bypass(?:ing)? (?:auth|license|premium)|Blocking api\.[A-Za-z0-9.-]+/i,
        c.text,
        4,
      ),
  },
  {
    id: 'unsafe-memory',
    title: 'sun.misc.Unsafe (obcházení konstruktorů)',
    severity: 'medium',
    weight: 10,
    category: 'Evasivní techniky',
    description:
      'Kód volá sun.misc.Unsafe (allocateInstance / theUnsafe) – typické pro loadery a cracky, které instancují třídy bez konstruktorů a mimo standardní pravidla JVM.',
    run: (c) => {
      // Netty, LWJGL, JNA a další knihovny používají Unsafe běžně – bereme jen třídy mimo ně.
      const LIB_PATH = /^(?:io\/netty|org\/lwjgl|com\/sun\/jna|net\/java\/dev\/jna|org\/sqlite|org\/bytedeco|com\/google|org\/apache|it\/unimi|net\/minecraft|com\/mojang|org\/spongepowered|net\/fabricmc)\//i;
      const out: string[] = [];
      for (const cl of c.classes) {
        if (LIB_PATH.test(cl.name)) continue;
        const all = [...cl.utf8, ...cl.classRefs, ...cl.methodRefs.map((m) => m.owner)].join('\n');
        if (!/sun[./]misc[./]Unsafe/.test(all)) continue;
        // copyMemory / getAddress používají i běžné knihovny (Sodium MemoryIntrinsics, Netty…) –
        // bereme jen obcházení konstruktoru (allocateInstance) nebo generování tříd za běhu.
        if (!/allocateInstance|defineAnonymousClass/.test(all)) continue;
        out.push(`${cl.name}: ${matches(/sun[./]misc[./]Unsafe|allocateInstance|theUnsafe|defineAnonymousClass/, all, 2).join(', ')}`);
      }
      return out.slice(0, 4);
    },
  },
  {
    id: 'blockchain-doh-c2',
    title: 'C2 přes blockchain a DNS-over-HTTPS',
    severity: 'high',
    weight: 32,
    category: 'C2 infrastruktura',
    description:
      'Adresa serveru se získává z chytrého kontraktu (eth_call nad Polygon RPC) nebo DNS-over-HTTPS (cloudflare-dns) – typická snaha utajit C2 před blacklisty.',
    run: (c) =>
      matches(
        /dns-query|cloudflare-dns\.com|eth_call|eth_getLogs|eth_blockNumber|polygon-mainnet|polygon-rpc|polygon\.drpc|api\.zan\.top|quiknode\.pro|publicnode\.com|1rpc\.io\/(?:matic|eth)|drpc\.org/i,
        c.text,
      ),
  },
  {
    id: 'exfil-endpoints',
    title: 'Exfiltrační endpointy / C2',
    severity: 'high',
    weight: 30,
    category: 'C2 infrastruktura',
    description:
      'Nalezeny endpointy pro odesílání dat (session, logy) nebo telemetrické hlavičky typické pro malware.',
    run: (c) =>
      matches(
        /\/shard\/|\/cdn\/v\d+\/|prefireMc|submitMinecraftLog|prefireId|discord\.com\/api\/webhooks|api\.telegram\.org|X-Edge-Cache-Revalidate|executionEnvironment/i,
        c.text,
      ),
  },
  {
    id: 'mc-log-exfil',
    title: 'Krádež a odesílání Minecraft logů',
    severity: 'medium',
    weight: 15,
    category: 'Exfiltrace dat',
    description:
      'Kód čte latest.log / ukládá spawn.log nebo používá skrytou složku NtProfileIndex v LOCALAPPDATA.',
    run: (c) => {
      const stealer = matches(
        /submitMinecraftLog|NtProfileIndex|AppHost_stealer\.log|DetachedLog|(?:^|[^A-Za-z])spawn\.log/i,
        c.text,
        4,
      );
      if (stealer.length > 0) return stealer;
      // Samotné latest.log je u cheatů běžné (mazání stop) – bereme jen ve stejné třídě s odesíláním dat.
      const leakers = c.classes.filter((cl) => {
        const txt = [...cl.utf8, ...cl.rebuilt, ...cl.methodRefs.map((m) => m.owner)].join('\n');
        return /latest\.log/i.test(txt) && /submitMinecraftLog|\/shard\/|webhook|multipart\/form-data|HttpURLConnection|URLConnection/i.test(txt);
      });
      if (leakers.length > 0) {
        return [...leakers.slice(0, 2).map((l) => l.name), ...matches(/latest\.log/i, c.text, 2)];
      }
      return [];
    },
  },
  {
    id: 'defense-evasion',
    title: 'Vypínání obrany / anti-debug',
    severity: 'high',
    weight: 24,
    category: 'Evasivní techniky',
    description:
      'Kód se snaží vypnout Defender (Add-MpPreference, exclusions) nebo detekovat debugger.',
    run: (c) =>
      matches(
        /Add-MpPreference|ExclusionPath|ExclusionProcess|DisableRealtimeMonitoring|IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess/i,
        c.text,
      ),
  },
  {
    id: 'persistence',
    title: 'Perzistence po restartu',
    severity: 'medium',
    weight: 16,
    category: 'Perzistence',
    description: 'Záznam do Run klíče registru, naplánovaná úloha nebo složka Startup.',
    run: (c) =>
      matches(
        /CurrentVersion\\\\Run\b|schtasks|TaskScheduler|\\\\Startup\\\\|reg\s+add\s+HKCU/i,
        c.text,
      ),
  },
  {
    id: 'native-load',
    title: 'Načítání nativního kódu / instrumentace JVM',
    severity: 'low',
    weight: 8,
    category: 'Spuštění kódu',
    description:
      'System.loadLibrary, Java agent (agentmain/premain) nebo Attach API – možné načtení nativní knihovny nebo injection.',
    run: (c) =>
      matches(
        /System\.loadLibrary|System\.load\(|NativeLibrary|loadLibrary|agentmain|premain|com\/sun\/tools\/attach|java\/lang\/instrument/i,
        c.text,
      ),
  },
  {
    id: 'crypto-ops',
    title: 'Kryptografické operace',
    severity: 'low',
    weight: 6,
    category: 'Ochrana payloadu',
    description: 'AES/GCM, SecretKeySpec nebo PBKDF2 – typické pro dešifrování zabaleného payloadu.',
    run: (c) =>
      matches(/javax\/crypto|SecretKeySpec|AES\/GCM|ChaCha20|PBKDF2/i, c.text, 4),
  },
  {
    id: 'trust-all-tls',
    title: 'Vlastní X509TrustManager (ignorování TLS certifikátů)',
    severity: 'medium',
    weight: 12,
    category: 'Evasivní techniky',
    description:
      'Mod implementuje TrustManager, který přijímá jakýkoli certifikát bez ověření – typicky kvůli ignorování neplatných TLS certifikátů C2 serveru. Ověřený pinning (porovnání otisku klíče) sem nepatří.',
    run: (c) => {
      const out: string[] = [];
      for (const cl of c.classes) {
        const all = [...cl.utf8, ...cl.classRefs, ...cl.methodRefs.map((m) => `${m.owner}.${m.name}`)].join('\n');
        if (!all.includes('javax/net/ssl/X509TrustManager')) continue;
        // pinning / validace certifikátu volá getPublicKey, getEncoded, getNotAfter, MessageDigest, hash, equals…
        const calls = cl.methodRefs.map((m) => `${m.owner}.${m.name}`).join('\n');
        const verifies =
          /getPublicKey|getEncoded|checkValidity|getNotAfter|getNotBefore|MessageDigest|Signature|KeyStore|HexFormat|fingerprint|sha256|isValid|\.verify\b|\.equals\b|\.hash\b/i.test(
            calls,
          );
        if (!verifies) out.push(`${cl.name} – checkServerTrusted bez ověření certifikátu`);
      }
      return out.slice(0, 4);
    },
  },
  {
    id: 'reflection-abuse',
    title: 'Reflexivní přístup k privatním polím/metodám',
    severity: 'low',
    weight: 6,
    category: 'Obfuskace',
    description:
      'Kód volá forName/getDeclaredFields/getDeclaredMethods a setAccessible – běžné u loaderů, které se snaží schovat přístup k session nebo Minecraftu.',
    run: (c) => {
      const hasRefl = /forName/.test(c.text) && /getDeclaredMethods|getDeclaredFields/.test(c.text) && /setAccessible/.test(c.text);
      return hasRefl ? matches(/getDeclaredMethods|getDeclaredFields|forName|setAccessible/, c.text, 3) : [];
    },
  },
  {
    id: 'base64',
    title: 'Base64 dekódování',
    severity: 'low',
    weight: 4,
    category: 'Obfuskace',
    description: 'Kód používá java.util.Base64.Decoder – často k ukrytí payloadu nebo konfigurace.',
    run: (c) =>
      [...c.classRefSet].filter((r) => r === 'java/util/Base64').map(() => 'java/util/Base64'),
  },
];

interface RawBlob {
  name: string;
  size: number;
  entropy: number;
  kind: EntryInfo['kind'];
  flag: EntryInfo['flag'];
  trailing?: number;
}

export async function scanJar(input: Uint8Array, fileName: string): Promise<Report> {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const sha256 = await sha256Hex(input);
  const baseName = fileName.split(/[\\/]/).pop() || fileName;

  let unzipped: Record<string, Uint8Array>;
  try {
    let budget = 0;
    unzipped = unzipSync(input, {
      filter: (file) => {
        if (file.name.endsWith('/')) return false;
        const size = file.originalSize ?? 0;
        if (size > MAX_ENTRY_BYTES) return false;
        if (budget + size > MAX_TOTAL_BYTES) return false;
        budget += size;
        return true;
      },
    });
  } catch (e) {
    throw new Error('Soubor není platný ZIP/JAR (nebo je poškozený).');
  }

  const names = Object.keys(unzipped).sort();
  if (names.length === 0) {
    throw new Error('Archiv je prázdný.');
  }

  const classes: ClassAnalysis[] = [];
  const entries: EntryInfo[] = [];
  const blobs: RawBlob[] = [];

  const textParts: string[] = [];
  let textLen = 0;
  const addText = (s: string) => {
    if (!s || textLen >= MAX_TEXT_CHARS) return;
    textParts.push(s);
    textLen += s.length + 1;
  };

  const stringSet = new Set<string>();
  const classRefSet = new Set<string>();
  let assets = 0;
  let totalUncompressed = 0;

  let manifestText = '';
  let fabricText = '';

  for (const name of names) {
    const bytes = unzipped[name];
    totalUncompressed += bytes.length;
    const lower = name.toLowerCase();
    let kind: EntryInfo['kind'] = 'other';
    let flag: EntryInfo['flag'] = null;
    let entropy = 0;

    if (lower.endsWith('.class')) {
      kind = 'class';
      const c = parseClass(bytes);
      if (c) {
        classes.push(c);
        for (const u of c.utf8) stringSet.add(u);
        for (const u of c.stringRefs) stringSet.add(u);
        for (const u of c.rebuilt) stringSet.add(u);
        for (const u of c.classRefs) classRefSet.add(u);
        for (const m of c.methodRefs) {
          classRefSet.add(m.owner);
          stringSet.add(m.name);
        }
        if (c.i2cCount > 0 || c.rebuilt.length > 0) {
          addText(c.rebuilt.join('\n'));
        }
      }
      entropy = bytes.length >= 4096 ? shannonEntropy(bytes) : 0;
    } else if (lower.endsWith('.jar')) {
      kind = 'nested';
      entropy = bytes.length >= 4096 ? shannonEntropy(bytes) : 0;
    } else if (/\.(dll|so|dylib|exe|scr|sys|ps1|bat|cmd|vbs|sh)$/i.test(lower)) {
      kind = 'native';
      flag = 'native';
      entropy = shannonEntropy(bytes);
      assets++;
    } else if (lower.endsWith('.png')) {
      kind = 'png';
      entropy = shannonEntropy(bytes);
      const trailing = pngTrailingBytes(bytes);
      if (trailing > 4096) {
        flag = 'png-stego';
        blobs.push({ name, size: bytes.length, entropy, kind, flag, trailing });
      }
      assets++;
    } else if (lower.endsWith('/') || bytes.length === 0) {
      kind = 'asset';
    } else {
      kind = 'asset';
      assets++;
      entropy = shannonEntropy(bytes);
      const opaqueExt = !MEDIA_EXT.test(lower) && !STANDARD_ASSET_EXT.test(lower);
      const large = bytes.length >= 1024 * 1024;
      if (opaqueExt || lower.endsWith('.tmp')) {
        if (entropy >= 7.5 && bytes.length >= 65536 && !MEDIA_EXT.test(lower)) {
          flag = 'high-entropy';
        } else if (large) {
          flag = 'large-opaque';
        }
      }
      if (flag) blobs.push({ name, size: bytes.length, entropy, kind, flag });
    }

    if (lower === 'meta-inf/manifest.mf') {
      manifestText = new TextDecoder('utf-8').decode(bytes);
      addText(manifestText);
    } else if (lower === 'fabric.mod.json') {
      fabricText = new TextDecoder('utf-8').decode(bytes);
      addText(fabricText);
    }

    entries.push({
      name,
      size: bytes.length,
      compressedSize: bytes.length, // přibližně – fflate už má rozbaleno
      entropy: Math.round(entropy * 1000) / 1000,
      kind,
      flag,
    });
  }

  // text pro regex rules: UTF8 konstanty + deobfuskované stringy + metadata + jména souborů
  for (const s of stringSet) {
    if (s.length >= 3 && textLen < MAX_TEXT_CHARS) {
      textParts.push(s);
      textLen += s.length + 1;
    }
  }
  addText(names.join('\n'));
  for (const r of classRefSet) addText(r);
  const rawText = lintText(textParts.join('\n'));

  // ---------- manifest / fabric info ----------
  const manifest: ManifestInfo | null = {};
  if (manifestText) {
    const m = parseManifest(manifestText);
    if (m['Main-Class']) manifest.mainClass = m['Main-Class'];
  }
  if (fabricText) {
    try {
      const f = JSON.parse(fabricText) as Record<string, unknown>;
      manifest.id = typeof f.id === 'string' ? f.id : undefined;
      manifest.name = typeof f.name === 'string' ? f.name : undefined;
      manifest.version = typeof f.version === 'string' ? f.version : undefined;
      manifest.environment = typeof f.environment === 'string' ? f.environment : undefined;
      const ep = f.entrypoints as Record<string, unknown> | undefined;
      if (ep) {
        for (const key of ['main', 'client', 'server']) {
          const arr = ep[key];
          if (Array.isArray(arr) && arr.length > 0 && typeof arr[0] === 'string') {
            manifest.entrypoint = String(arr[0]).replace(/^[^:]*:/, '');
            break;
          }
        }
      }
    } catch {
      // ignore
    }
  }
  const manifestInfo =
    manifest.mainClass || manifest.id || manifest.name ? manifest : null;

  // ---------- findings ----------
  const findings: Finding[] = [];

  // známé IoC
  const knownEvidence: string[] = [];
  const knownHash = KNOWN_BAD_SHA256.find((h) => h.sha256 === sha256.toLowerCase());
  if (knownHash) knownEvidence.push(`SHA-256 přesně odpovídá známému vzorku: ${knownHash.label}`);
  for (const [dom, label] of Object.entries(KNOWN_BAD_DOMAINS)) {
    if (rawText.toLowerCase().includes(dom)) knownEvidence.push(`doména ${dom} – ${label}`);
  }
  for (const [con, label] of Object.entries(KNOWN_BAD_CONTRACTS)) {
    if (rawText.toLowerCase().includes(con)) knownEvidence.push(`kontrakt ${con} – ${label}`);
  }
  for (const [uuid, label] of Object.entries(KNOWN_BAD_UUIDS)) {
    if (rawText.toLowerCase().includes(uuid)) knownEvidence.push(`UUID ${uuid} – ${label}`);
  }
  for (const s of KNOWN_BAD_STRINGS) {
    if (rawText.includes(s) && !knownEvidence.some((e) => e.includes(s))) {
      knownEvidence.push(`řetězec "${s}"`);
    }
  }
  if (knownEvidence.length > 0) {
    findings.push({
      id: 'known-sample',
      title: 'Známý malware (shoda s databází IoC)',
      severity: 'critical',
      weight: 100,
      category: 'Známý vzorek',
      description:
        'Soubor nebo jeho obsah odpovídá známému škodlivému vzorku z naší databáze (Krypton 5.5 – Fabric stealer / RAT loader).',
      evidence: knownEvidence.slice(0, 8),
    });
  }

  const ctx: RuleContext = { text: rawText, classes, classRefSet };
  for (const def of RULES) {
    let ev: string[] = [];
    try {
      ev = def.run(ctx).slice(0, 6);
    } catch {
      ev = [];
    }
    if (ev.length > 0) {
      findings.push({
        id: def.id,
        title: def.title,
        severity: def.severity,
        weight: def.weight,
        category: def.category,
        description: def.description,
        evidence: ev,
      });
    }
  }

  // kombinace: rozbalení archivu + spuštění procesu v téže třídě
  const unpackExecClasses = classes.filter((c) => {
    const refs = new Set([...c.classRefs, ...c.methodRefs.map((m) => m.owner)]);
    const txt = [...c.utf8, ...c.rebuilt].join('\n');
    const unpack =
      refs.has('java/util/zip/Inflater') || refs.has('java/util/zip/ZipInputStream') || /ZipInputStream|Inflater/.test(txt);
    const exec =
      [...refs].some((r) => r.includes('ProcessBuilder')) || /Runtime\.getRuntime\(\)\.exec/.test(txt);
    return unpack && exec;
  });
  if (unpackExecClasses.length > 0) {
    findings.push({
      id: 'unpack-exec',
      title: 'Kombinace: rozbalení payloadu + spuštění procesu',
      severity: 'critical',
      weight: 30,
      category: 'Spuštění kódu',
      description:
        'Stejná třída používá ZipInputStream/Inflater a zároveň ProcessBuilder/Runtime.exec – typický řetěz: rozbal payload → spusť ho.',
      evidence: [
        ...unpackExecClasses.slice(0, 3).map((c) => `třída ${c.name}`),
        ...matches(/Inflater|ZipInputStream|ProcessBuilder|Runtime\.getRuntime\(\)\.exec/, rawText, 3),
      ],
    });
  }

  // obfuskace přes i2c
  const i2cTotal = classes.reduce((a, c) => a + c.i2cCount, 0);
  const appendAfterI2c = classes.reduce((a, c) => a + c.appendAfterI2c, 0);
  if (i2cTotal >= 20) {
    const severe = i2cTotal >= 200;
    const top = [...classes]
      .filter((c) => c.i2cCount > 0)
      .sort((a, b) => b.i2cCount - a.i2cCount)
      .slice(0, 3)
      .map((c) => `${c.name} (${c.i2cCount}×)`);
    findings.push({
      id: 'i2c-obfuscation',
      title: 'Aritmetická obfuskace stringů (i2c + append)',
      severity: severe ? 'high' : 'medium',
      weight: severe ? 20 : 10,
      category: 'Obfuskace',
      description:
        'Stringy se skládají znak po znaku z aritmetických konstant (sipush/ldc + isub/ixor + i2c). Tímto způsobem obfuskátory skrývají URL, názvy API i session payload.',
      evidence: [
        `${i2cTotal} instrukcí i2c v ${classes.filter((c) => c.i2cCount > 0).length} třídách`,
        `append volané po i2c: ${appendAfterI2c}×`,
        ...top,
      ],
    });
  }

  // obfuskované názvy tříd
  const obfClasses = classes.filter((c) => c.looksObfuscated);
  if (obfClasses.length > 0) {
    findings.push({
      id: 'obfuscated-names',
      title: 'Obfuskované názvy tříd',
      severity: 'medium',
      weight: 10,
      category: 'Obfuskace',
      description:
        'Třídy mají náhodné názvy (podtržítka, shluky souhlásek, mix velikosti písmen), které neodpovídají běžnému modu.',
      evidence: obfClasses.slice(0, 6).map((c) => c.name),
    });
  }

  // binární payloady
  const highEntropy = blobs.filter((b) => b.flag === 'high-entropy');
  if (highEntropy.length > 0) {
    const total = highEntropy.reduce((a, b) => a + b.size, 0);
    findings.push({
      id: 'encrypted-payload',
      title: 'Šifrovaný / zabalený payload uvnitř JARu',
      severity: total >= 1024 * 512 ? 'critical' : 'high',
      weight: 30,
      category: 'Payload',
      description:
        'Neočekávaný soubor s entropií blízkou náhodné (≥ 7,5 bit/byte) – obvykle šifrovaný nebo zkomprimovaný druhý stupeň malwaru.',
      evidence: highEntropy
        .slice(0, 5)
        .map((b) => `${b.name} – ${(b.size / 1024 / 1024).toFixed(2)} MB, entropie ${b.entropy.toFixed(3)}`),
    });
  }
  const pngStego = blobs.filter((b) => b.flag === 'png-stego');
  if (pngStego.length > 0) {
    findings.push({
      id: 'png-stego',
      title: 'Data přilepená za PNG (steganografie)',
      severity: 'medium',
      weight: 18,
      category: 'Payload',
      description:
        'Za koncem PNG obrázku (IEND) jsou kilobajty dat – běžná technika pro ukrytí dalšího stupně nebo konfigurace.',
      evidence: pngStego.map(
        (b) => `${b.name} – ${b.trailing ? (b.trailing / 1024).toFixed(0) : '?'} KB dat za IEND`,
      ),
    });
  }
  const largeOpaque = blobs.filter((b) => b.flag === 'large-opaque');
  if (largeOpaque.length > 0) {
    findings.push({
      id: 'large-opaque-asset',
      title: 'Velký neznámý soubor v modu',
      severity: 'high',
      weight: 16,
      category: 'Payload',
      description:
        'V JARu je velký soubor s neobvyklou příponou (.tmp/.bin/.dat apod.), který nepatří k běžným assetům modu.',
      evidence: largeOpaque
        .slice(0, 5)
        .map((b) => `${b.name} – ${(b.size / 1024 / 1024).toFixed(2)} MB, entropie ${b.entropy.toFixed(3)}`),
    });
  }
  // nativní knihovny LWJGL/JNA a podobné jsou v pořádku – bereme jen skripty nebo neznámé binárky
  const LIB_NATIVE_PATH = /(?:^|\/)(?:org\/lwjgl|org\/lwjgl3|com\/sun\/jna|net\/java\/dev\/jna|org\/sqlite|io\/netty|org\/bytedeco)\//i;
  const NATIVE_LIB_EXT = /\.(dll|so|dylib|jnilib)$/i;
  const natives = entries.filter(
    (e) => e.kind === 'native' && !(NATIVE_LIB_EXT.test(e.name) && LIB_NATIVE_PATH.test(e.name)),
  );
  if (natives.length > 0) {
    findings.push({
      id: 'native-binary',
      title: 'Nativní binárky / skripty v JARu',
      severity: 'medium',
      weight: 10,
      category: 'Payload',
      description: 'JAR obsahuje DLL/SO/EXE nebo skripty, které se mohou spustit mimo JVM.',
      evidence: natives.slice(0, 6).map((n) => `${n.name} (${n.size} B)`),
    });
  }

  // skrytý Main-Class mimo fabric entrypoint
  if (
    manifestInfo?.mainClass &&
    manifestInfo.entrypoint &&
    normalizeClass(manifestInfo.mainClass) !== normalizeClass(manifestInfo.entrypoint)
  ) {
    findings.push({
      id: 'hidden-main-class',
      title: 'Main-Class neodpovídá Fabric entrypointu',
      severity: 'low',
      weight: 6,
      category: 'Struktura JARu',
      description:
        'Manifest deklaruje jinou Main-Class, než je entrypoint ve fabric.mod.json. Mod se tváří jako Fabric mod, ale má skrytý spouštěcí bod.',
      evidence: [
        `Manifest Main-Class: ${manifestInfo.mainClass}`,
        `Fabric entrypoint: ${manifestInfo.entrypoint}`,
      ],
    });
  }

  // ---------- URL / IoC extrakce ----------
  const iocs: Ioc[] = [];
  const seenIoc = new Set<string>();
  const pushIoc = (ioc: Ioc) => {
    const k = `${ioc.type}:${ioc.value}`;
    if (seenIoc.has(k)) return;
    seenIoc.add(k);
    iocs.push(ioc);
  };

  if (knownEvidence.length > 0) {
    pushIoc({ type: 'hash', value: sha256, note: knownHash ? knownHash.label : 'shoda se známým vzorkem', known: true });
  }
  for (const [dom, label] of Object.entries(KNOWN_BAD_DOMAINS)) {
    if (rawText.toLowerCase().includes(dom)) pushIoc({ type: 'domain', value: dom, note: label, known: true });
  }
  for (const [con, label] of Object.entries(KNOWN_BAD_CONTRACTS)) {
    if (rawText.toLowerCase().includes(con)) pushIoc({ type: 'contract', value: con, note: label, known: true });
  }
  for (const [uuid, label] of Object.entries(KNOWN_BAD_UUIDS)) {
    if (rawText.toLowerCase().includes(uuid)) pushIoc({ type: 'uuid', value: uuid, note: label, known: true });
  }

  // URL: deobfuskované stringy bývají slepené, proto kandidáta dělíme před každým dalším "http(s)://"
  const urlRe = /https?:\/\/[^\s"'<>\\)\]\}]+/gi;
  const urls = new Set<string>();
  let um: RegExpExecArray | null;
  while ((um = urlRe.exec(rawText)) !== null && urls.size < 60) {
    const rawParts = um[0].split(/(?=https?:\/\/)/i);
    for (const rawPart of rawParts) {
      let u = trimGluedUrlPath(rawPart.replace(/[.,;:!?]+$/, ''));
      if (u.length < 10) continue;
      try {
        const parsed = new URL(u);
        if (!isPlausibleHost(parsed.hostname.toLowerCase())) continue;
        u = parsed.href.replace(/\/$/, '');
        urls.add(u);
      } catch {
        // neplatná URL – přeskoč
      }
    }
  }
  const suspiciousUrls: string[] = [];
  for (const u of urls) {
    pushIoc({ type: 'url', value: u });
    try {
      const parsed = new URL(u);
      const host = parsed.hostname.toLowerCase();
      pushIoc({ type: 'domain', value: host });
      const tld = host.split('.').pop() || '';
      const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
      if (isIp || SUSPICIOUS_TLDS.has(tld) || parsed.protocol === 'http:') {
        suspiciousUrls.push(u);
      }
    } catch {
      // ignore
    }
  }
  if (suspiciousUrls.length > 0) {
    findings.push({
      id: 'suspicious-urls',
      title: 'Podezřelé URL (IP adresa, HTTP, riziková TLD)',
      severity: 'medium',
      weight: 12,
      category: 'C2 infrastruktura',
      description: 'Kód obsahuje URL na raw IP, přes nešifrované HTTP nebo na rizikové TLD (.st, .ru, .xyz, .top…).',
      evidence: suspiciousUrls.slice(0, 6),
    });
  }

  const conRe = /\b0x[a-fA-F0-9]{40}\b/g;
  let cm: RegExpExecArray | null;
  const contracts = new Set<string>();
  while ((cm = conRe.exec(rawText)) !== null && contracts.size < 10) contracts.add(cm[0]);
  for (const c of contracts) pushIoc({ type: 'contract', value: c });

  const epPatterns = [
    /\/shard\/(?:prefireMc|submitMinecraftLog)/g,
    /\/shard\/(?!(?:prefireMc|submitMinecraftLog))[A-Za-z0-9_-]{2,32}/g,
    /\/cdn\/v\d+\/[A-Za-z0-9_\/-]+?\.(?:png|jpe?g|gif|webp|bin|dat|json)/g,
  ];
  for (const epRe of epPatterns) {
    let em: RegExpExecArray | null;
    while ((em = epRe.exec(rawText)) !== null && iocs.length < 140) {
      pushIoc({ type: 'endpoint', value: em[0] });
    }
  }

  // deobfuskované stringy jsou slepené, proto bez hranic slov – hledáme konkrétní názvy souborů/složek
  const pathRe =
    /NtProfileIndex(?:[\\/][A-Za-z0-9_.-]+)?|AppHost(?:_stealer)?(?:\.exe|\.log)?|spawn\.log|main\.py|launcher_accounts\.json|launcher_profiles\.json|latest\.log/g;
  let pm: RegExpExecArray | null;
  while ((pm = pathRe.exec(rawText)) !== null && iocs.length < 160) {
    const val = pm[0].trim();
    if (val.length >= 4) pushIoc({ type: 'path', value: val, note: 'cesta / soubor používaný malwarem' });
  }

  const uuidRe = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
  let uu: RegExpExecArray | null;
  const uuids = new Set<string>();
  while ((uu = uuidRe.exec(rawText)) !== null && uuids.size < 10) uuids.add(uu[0].toLowerCase());
  for (const id of uuids) {
    if (!KNOWN_BAD_UUIDS[id]) pushIoc({ type: 'uuid', value: id });
  }

  // ---------- whitelist známých bezpečných buildů ----------
  const knownGood = KNOWN_GOOD_SHA256.find((h) => h.sha256 === sha256.toLowerCase());
  if (knownGood) {
    findings.length = 0;
    findings.push({
      id: 'known-good',
      title: 'Známý bezpečný build (whitelist)',
      severity: 'info',
      weight: 0,
      category: 'Whitelist',
      description:
        'SHA-256 souboru přesně odpovídá ověřenému bezpečnému buildu z naší whitelistu. Whitelist platí jen na přesnou shodu hashe – jakákoli úprava souboru ho obejde.',
      evidence: [knownGood.label, `SHA-256 ${sha256}`],
    });
    for (const ioc of iocs) {
      if (ioc.type === 'path') ioc.note = undefined;
    }
  }

  // ---------- skóre ----------
  const hasKnown = findings.some((f) => f.id === 'known-sample');
  // Dvousečné indikátory (obfuskace, ProcessBuilder, nativní knihovny, crypto…): samy o sobě
  // se běžně vyskytují i v legit obfuskovaných klientech, proto mají společný strop.
  const DUAL_USE = new Set([
    'process-exec',
    'native-load',
    'native-binary',
    'i2c-obfuscation',
    'obfuscated-names',
    'crypto-ops',
    'reflection-abuse',
    'unsafe-memory',
    'base64',
    'hidden-main-class',
    'mc-session-access',
    'png-stego',
  ]);
  const DUAL_USE_CAP = 40;
  const strongSum = findings
    .filter((f) => f.id !== 'known-good' && !DUAL_USE.has(f.id))
    .reduce((a, f) => a + f.weight, 0);
  const dualSum = findings.filter((f) => DUAL_USE.has(f.id)).reduce((a, f) => a + f.weight, 0);
  const rawScore = strongSum + Math.min(DUAL_USE_CAP, dualSum);
  const score = knownGood ? 0 : hasKnown ? 100 : Math.min(100, rawScore);
  let verdict: Verdict;
  if (knownGood) verdict = 'clean';
  else if (hasKnown || score >= 60) verdict = 'malicious';
  else if (score >= 25) verdict = 'suspicious';
  else verdict = 'clean';

  const sevOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || b.weight - a.weight);

  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;

  let headline: string;
  let summary: string;
  if (verdict === 'malicious') {
    headline = 'MALICIOUS – nespouštět';
    summary = hasKnown
      ? `Soubor odpovídá známému malware (${KNOWN_BAD_SHA256.find((h) => h.sha256 === sha256)?.label ?? 'Krypton rodina'}). Detekováno ${findings.length} indikací (${counts.critical} kritických, ${counts.high} vysokých).`
      : `Nalezeno ${findings.length} indikací (${counts.critical} kritických, ${counts.high} vysokých) odpovídajících stealeru / RAT loaderu. Skóre rizika ${score}/100.`;
  } else if (verdict === 'suspicious') {
    headline = 'SUSPICIOUS – buď opatrný';
    summary = `Nalezeno ${findings.length} podezřelých indikací (skóre ${score}/100). Nemusí jít nutně o malware, ale nedoporučujeme soubor spouštět bez dalšího ověření.`;
  } else if (knownGood) {
    headline = 'CLEAN – známý bezpečný build';
    summary = `SHA-256 odpovídá známému bezpečnému buildu: ${knownGood.label}. Na soubor se nevztahují žádné rizikové nálezy.`;
  } else {
    headline = 'CLEAN – bez zásadních nálezů';
    summary =
      findings.length === 0
        ? 'Statická analýza nenašla žádné známé vzory malwaru, obfuskace ani payloady.'
        : `Nalezeno jen ${findings.length} nízko-rizikových indikací (skóre ${score}/100).`;
  }

  const maxEntropy = entries.reduce((a, e) => Math.max(a, e.entropy), 0);
  const suspiciousBlobBytes = blobs.reduce((a, b) => a + b.size, 0);
  const scanMs = Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0);

  const stats: ScanStats = {
    entries: names.length,
    classes: classes.length,
    assets,
    totalUncompressed,
    i2cTotal,
    appendAfterI2c,
    obfuscatedClasses: obfClasses.length,
    maxEntropy: Math.round(maxEntropy * 1000) / 1000,
    suspiciousBlobBytes,
    urlCount: urls.size,
    knownIocHits: knownEvidence.length,
    scanMs,
  };

  const sortedEntries = [...entries].sort((a, b) => b.size - a.size).slice(0, 40);

  return {
    fileName: baseName,
    size: input.length,
    sha256,
    scannedAt: new Date().toISOString(),
    verdict,
    score,
    headline,
    summary,
    findings,
    iocs,
    entries: sortedEntries,
    stats,
    manifest: manifestInfo,
  };
}
