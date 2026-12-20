# ModSentinel

Static detector for malicious Minecraft JARs (stealers, RATs, obfuscated loaders). It analyzes the file by reading bytes only – it runs nothing, and in the browser the file is never uploaded anywhere.

## Usage

- **Web (online):** https://modsentinel.onrender.com (Render static site from the `tobiawspac/modsentinel` repo, deployed via Render CLI).
- **Web (local):** `npm run dev` → http://localhost:5199, drop a `.jar`.
- **Build:** `npm run build` (type check + static build into `dist/`), preview with `npm run preview`.
- **CLI (shared engine):**
  - `npm run scan -- <file.jar>`
  - `npm run scan -- <file.jar> --json --out report.json`
  - `--out` saves a JSON report for exactly one input; it also works with `--quiet`.
  - exit code 0 = no malicious verdicts, 1 = at least one malicious verdict, 2 = an error (takes precedence when scanning multiple files)

## What it detects

The web app can remember labels you assign to reviewed files in browser storage. Later scans show exact hash matches and shared network indicators from files labeled malicious. These are contextual hints, not proof, and do not change the engine verdict or score. Learning stays on the current browser and device, does not upload files, and can be cleared from the report. It does not train a model or change detection rules.

- **Strong signals:** Minecraft session theft (accessToken, launcher_accounts…), stealer artifacts, C2 via blockchain/DoH, exfiltration endpoints, disabling defenses, persistence, encrypted payload (entropy ≥ 7.5), the combination of unpacking + launching a process in one class, suspicious URLs.
- **Dual-use signals** (shared cap of 40 pts, cannot reach malicious on their own): ProcessBuilder/powershell, native libraries, native code loading, i2c obfuscation, obfuscated class names, crypto, reflection, Base64, hidden Main-Class, PNG data after IEND, session access.
- **Deobfuscation:** the `.class` parser emulates `bipush/sipush/ldc + isub/iadd/ixor/iand/ior/imul + i2c + append` and reconstructs hidden strings, which then feed the rules and IoC extraction.

Score = strong signals + min(40, dual-use). Verdict: `≥ 60` malicious, `≥ 25` suspicious, otherwise clean. A match in the known IoC database (Krypton 5.5) scores 100 outright.

## Whitelist

In [`src/engine/iocs.ts`](src/engine/iocs.ts) there is `KNOWN_GOOD_SHA256` – verified safe builds (67 Client 2.0.0 and 2.0.3, Corz Client 2.0.1 clean, Purixy Client, Kuzi 1.0.0). The whitelist applies only to an exact SHA-256 match; any modification of the file bypasses it. To add another build, just add its SHA-256 and a label.
