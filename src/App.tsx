import { useCallback, useRef, useState } from 'react';
import { scanJar } from './engine/scan';
import type { Report, Verdict } from './engine/types';
import Dropzone from './components/Dropzone';
import ReportView from './components/ReportView';
import { formatBytes } from './format';

const MAX_FILE_BYTES = 256 * 1024 * 1024;

const VERDICT_DOT: Record<Verdict, string> = {
  malicious: 'dot--malicious',
  suspicious: 'dot--suspicious',
  clean: 'dot--clean',
};

export default function App() {
  const [reports, setReports] = useState<Report[]>([]);
  const [active, setActive] = useState(0);
  const [scanning, setScanning] = useState<{ name: string; size: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const scanToken = useRef(0);

  const handleFile = useCallback(async (file: File) => {
    setError(null);
    if (file.size === 0) {
      setError(`Soubor „${file.name}“ je prázdný.`);
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setError(`Soubor „${file.name}“ je příliš velký (${formatBytes(file.size)}). Limit je 256 MB.`);
      return;
    }
    const token = ++scanToken.current;
    setScanning({ name: file.name, size: file.size });
    try {
      // nech prohlížeč vykreslit stav "analyzuji" před těžkou prací
      await new Promise((r) => window.setTimeout(r, 80));
      const buf = new Uint8Array(await file.arrayBuffer());
      const report = await scanJar(buf, file.name);
      if (token !== scanToken.current) return;
      setReports((prev) => [report, ...prev].slice(0, 12));
      setActive(0);
    } catch (e) {
      if (token !== scanToken.current) return;
      setError(e instanceof Error ? e.message : 'Skenování selhalo.');
    } finally {
      if (token === scanToken.current) setScanning(null);
    }
  }, []);

  const activeReport = scanning ? null : (reports[active] ?? null);
  const hasReports = reports.length > 0;

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href="#top" onClick={(e) => e.preventDefault()}>
          <span className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 64 64" width="34" height="34">
              <path
                d="M32 8 52 16v15c0 12-8 21-20 25C20 52 12 43 12 31V16L32 8Z"
                fill="none"
                stroke="currentColor"
                strokeWidth="3.5"
              />
              <path
                d="M22 32.5 29 39l13-15"
                fill="none"
                stroke="currentColor"
                strokeWidth="4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          <span className="brand-copy">
            <strong>ModSentinel</strong>
            <span>statický detektor malicious Minecraft JARů</span>
          </span>
        </a>
        <span className="topbar-chip">
          <span className="pulse-dot" aria-hidden="true" /> běží lokálně v prohlížeči
        </span>
      </header>

      <main id="top">
        {!hasReports && !scanning && (
          <section className="hero">
            <p className="eyebrow">STEALERY · RATY · OBFUSKOVANÉ LOADERY</p>
            <h1>
              Je tenhle mod <span className="hl">bezpečný?</span>
            </h1>
            <p className="hero-lead">
              Přetáhni sem JAR a ModSentinel ho staticky prověří – bez spuštění kódu a bez odeslání
              souboru na server. Podívá se na krádež Minecraft session, skryté payloady, obfuskaci
              stringů i C2 infrastrukturu.
            </p>
          </section>
        )}

        <Dropzone onFile={handleFile} disabled={!!scanning} compact={hasReports || !!scanning} />

        {error && (
          <div className="alert alert--error" role="alert">
            <strong>Chyba:</strong> {error}
          </div>
        )}

        {scanning && (
          <section className="scanning-card" aria-live="polite">
            <div className="spinner" aria-hidden="true" />
            <div className="scanning-copy">
              <strong>Analyzuji {scanning.name}</strong>
              <span>
                {formatBytes(scanning.size)} · čtu ZIP strukturu, parsuji .class soubory, deobfuskuji
                stringy a hledám IoC…
              </span>
              <div className="scanning-bar" aria-hidden="true">
                <span />
              </div>
            </div>
          </section>
        )}

        {!hasReports && !scanning && (
          <section className="features">
            <Feature
              title="Krádež session"
              text="Hledá čtení accessTokenu, UUID a username – hlavní cíl stealerů Minecraft účtů."
            />
            <Feature
              title="Skryté payloady"
              text="Šifrované bloby, data za koncem PNG i nativní binárky ukryté uvnitř modu."
            />
            <Feature
              title="Deobfuskace i2c"
              text="Skládá stringy z aritmetiky (sipush/ldc + ixor + i2c + append), takže odhalí i skryté URL."
            />
            <Feature
              title="C2 a IoC"
              text="URL, domény, blockchain kontrakty, UUID a cesty – vše přehledně v tabulce ke zkopírování."
            />
          </section>
        )}

        {activeReport && <ReportView report={activeReport} />}

        {reports.length > 0 && (
          <section className="history">
            <h3 className="section-title">Historie skenů</h3>
            <div className="history-list">
              {reports.map((r, i) => (
                <button
                  key={`${r.sha256}-${i}`}
                  type="button"
                  className={`history-item ${i === active && !scanning ? 'is-active' : ''}`}
                  onClick={() => setActive(i)}
                >
                  <span className={`dot ${VERDICT_DOT[r.verdict]}`} aria-hidden="true" />
                  <span className="history-name mono">{r.fileName}</span>
                  <span className="history-score mono">{r.score}/100</span>
                </button>
              ))}
            </div>
          </section>
        )}

        <section className="about">
          <h3 className="section-title">Jak to funguje</h3>
          <div className="about-grid">
            <div>
              <h4>Žádný upload</h4>
              <p>
                Celá analýza proběhne v tvém prohlížeči. Soubor nikam neodesíláme a nikde ho
                neukládáme.
              </p>
            </div>
            <div>
              <h4>Bez spuštění kódu</h4>
              <p>
                Čteme jen bajty: ZIP strukturu, constant pool tříd, bytecode statistiky a metadata.
                Nic se nespouští.
              </p>
            </div>
            <div>
              <h4>Skóre rizika</h4>
              <p>
                60+ bodů znamená malicious, 25+ suspicious. Shoda s databází známých IoC (např.
                Krypton 5.5) dává rovnou 100.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="footer">
        <span>ModSentinel · statická analýza JARů bez spouštění kódu</span>
        <span className="mono">vše zůstává ve tvém prohlížeči</span>
      </footer>
    </div>
  );
}

function Feature({ title, text }: { title: string; text: string }) {
  return (
    <div className="feature">
      <h3>{title}</h3>
      <p>{text}</p>
    </div>
  );
}
