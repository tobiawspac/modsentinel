# ModSentinel

Statický detektor malicious Minecraft JARů (stealeři, RATy, obfuskované loadery). Analyzuje soubor jen čtením bajtů – nic nespouští a v prohlížeči se soubor nikam nenahrává.

## Použití

- **Web (online):** https://modsentinel.onrender.com (Render static site z repa `tobiawspac/modsentinel`, deploy přes Render CLI).
- **Web (lokálně):** `npm run dev` → http://localhost:5199, přetáhni `.jar`.
- **Build:** `npm run build` (typová kontrola + statický build do `dist/`), náhled `npm run preview`.
- **CLI (sdílené jádro):**
  - `npm run scan -- <soubor.jar>`
  - `npm run scan -- <soubor.jar> --json --out report.json`
  - exit kód 1 = malicious, 2 = chyba

## Co se detekuje

- **Silné signály:** krádež Minecraft session (accessToken, launcher_accounts…), stealer artefakty, C2 přes blockchain/DoH, exfiltrační endpointy, vypínání obrany, perzistence, šifrovaný payload (entropie ≥ 7,5), kombinace rozbalení + spuštění procesu v jedné třídě, podezřelé URL.
- **Dvousečné signály** (mají společný strop 40 b, samy o sobě nedosáhnou na malicious): ProcessBuilder/powershell, nativní knihovny, načítání nativního kódu, i2c obfuskace, obfuskované názvy tříd, crypto, reflexe, Base64, skrytý Main-Class, PNG data za IEND, čtení session.
- **Deobfuskace:** parser `.class` emuluje `bipush/sipush/ldc + isub/iadd/ixor/iand/ior/imul + i2c + append` a skládá skryté stringy, které pak vstupují do pravidel a IoC extrakce.

Skóre = silné signály + min(40, dvousečné). Verdikt: `≥ 60` malicious, `≥ 25` suspicious, jinak clean. Shoda s databází známých IoC (Krypton 5.5) dává rovnou 100.

## Whitelist

V [`src/engine/iocs.ts`](src/engine/iocs.ts) je `KNOWN_GOOD_SHA256` – ověřené bezpečné buildy (67 Client 2.0.0 a 2.0.3, Corz Client 2.0.1 clean). Whitelist platí jen na přesnou shodu SHA-256; jakákoli úprava souboru ho obejde. Pro přidání dalšího buildu stačí přidat jeho SHA-256 a popisek.
