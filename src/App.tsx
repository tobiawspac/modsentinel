import { useCallback, useRef, useState } from 'react';
import { scanJar } from './engine/scan';
import type { Report, Verdict } from './engine/types';
import Dropzone from './components/Dropzone';
import ReportView from './components/ReportView';
import { formatBytes } from './format';
import { compare, readExamples, remember, STORAGE_KEY, type Example, type Label } from './learning';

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
  const [examples, setExamples] = useState<Example[]>(() => {
    try { return readExamples(window.localStorage); } catch { return []; }
  });
  const [learningError, setLearningError] = useState<string | null>(null);
  const scanToken = useRef(0);

  const handleFile = useCallback(async (file: File) => {
    setError(null);
    if (file.size === 0) {
      setError(`File "${file.name}" is empty.`);
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setError(`File "${file.name}" is too large (${formatBytes(file.size)}). The limit is 256 MB.`);
      return;
    }
    const token = ++scanToken.current;
    setScanning({ name: file.name, size: file.size });
    try {
      // let the browser paint the "analyzing" state before the heavy work
      await new Promise((r) => window.setTimeout(r, 80));
      const buf = new Uint8Array(await file.arrayBuffer());
      const report = await scanJar(buf, file.name);
      if (token !== scanToken.current) return;
      setReports((prev) => [report, ...prev].slice(0, 12));
      setActive(0);
    } catch (e) {
      if (token !== scanToken.current) return;
      setError(e instanceof Error ? e.message : 'Scan failed.');
    } finally {
      if (token === scanToken.current) setScanning(null);
    }
  }, []);

  const activeReport = scanning ? null : (reports[active] ?? null);
  const hasReports = reports.length > 0;
  const saveExamples = (next: Example[]) => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      setExamples(next);
      setLearningError(null);
    } catch { setLearningError('Could not save learning data in this browser.'); }
  };
  const mark = (label: Label) => {
    if (activeReport) saveExamples(remember(examples, activeReport, label));
  };
  const matches = activeReport ? compare(examples, activeReport) : null;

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
            <span>static detector for malicious Minecraft JARs</span>
          </span>
        </a>
        <span className="topbar-chip">
          <span className="pulse-dot" aria-hidden="true" /> runs locally in your browser
        </span>
      </header>

      <main id="top">
        {!hasReports && !scanning && (
          <section className="hero">
            <p className="eyebrow">STEALERS · RATS · OBFUSCATED LOADERS</p>
            <h1>
              Is this mod <span className="hl">safe?</span>
            </h1>
            <p className="hero-lead">
              Drop a JAR here and ModSentinel will statically inspect it – no code execution and no
              file upload to a server. It looks for Minecraft session theft, hidden payloads, string
              obfuscation and C2 infrastructure.
            </p>
          </section>
        )}

        <Dropzone onFile={handleFile} disabled={!!scanning} compact={hasReports || !!scanning} />

        {error && (
          <div className="alert alert--error" role="alert">
            <strong>Error:</strong> {error}
          </div>
        )}

        {scanning && (
          <section className="scanning-card" aria-live="polite">
            <div className="spinner" aria-hidden="true" />
            <div className="scanning-copy">
              <strong>Analyzing {scanning.name}</strong>
              <span>
                {formatBytes(scanning.size)} · reading ZIP structure, parsing .class files,
                deobfuscating strings and hunting for IoCs…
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
              title="Session theft"
              text="Looks for reads of accessToken, UUID and username – the main target of Minecraft account stealers."
            />
            <Feature
              title="Hidden payloads"
              text="Encrypted blobs, data appended after PNG images and native binaries hidden inside the mod."
            />
            <Feature
              title="i2c deobfuscation"
              text="Reconstructs strings from arithmetic (sipush/ldc + ixor + i2c + append), exposing even hidden URLs."
            />
            <Feature
              title="C2 and IoCs"
              text="URLs, domains, blockchain contracts, UUIDs and paths – all in a copyable table."
            />
          </section>
        )}

        {activeReport && matches && (
          <section className="panel" aria-label="Local learning">
            <h3 className="section-title">Local learning</h3>
            <p>Teach this browser by labeling files you have independently reviewed. Only hashes and network indicators are saved locally; files are never uploaded. Labels do not change the scan score.</p>
            <p aria-live="polite">{matches.exact ? `You previously labeled this exact file ${matches.exact.label}.` : 'This exact file has not been labeled.'}</p>
            {matches.shared.length > 0 && <p>Shared indicators with files you labeled malicious: {matches.shared.slice(0, 5).join(', ')}. Shared services can be legitimate; this is not proof of malware.</p>}
            <div className="verdict-actions">
              <button type="button" className="btn btn-ghost" onClick={() => mark('safe')}>Mark as safe</button>
              <button type="button" className="btn btn-ghost" onClick={() => mark('malicious')}>Mark as malicious</button>
              {matches.exact && <button type="button" className="btn btn-ghost" onClick={() => saveExamples(examples.filter((x) => x.hash !== activeReport.sha256))}>Forget this file</button>}
              {examples.length > 0 && <button type="button" className="btn btn-ghost" onClick={() => saveExamples([])}>Clear learning data ({examples.length})</button>}
            </div>
            {learningError && <p role="alert">{learningError}</p>}
          </section>
        )}
        {activeReport && <ReportView report={activeReport} />}

        {reports.length > 0 && (
          <section className="history">
            <h3 className="section-title">Scan history</h3>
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
          <h3 className="section-title">How it works</h3>
          <div className="about-grid">
            <div>
              <h4>No upload</h4>
              <p>
                The entire analysis runs in your browser. We never send or store your file
                anywhere.
              </p>
            </div>
            <div>
              <h4>No code execution</h4>
              <p>
                We only read bytes: ZIP structure, class constant pools, bytecode statistics and
                metadata. Nothing is executed.
              </p>
            </div>
            <div>
              <h4>Risk score</h4>
              <p>
                60+ points means malicious, 25+ suspicious. A match in the known IoC database (e.g.
                Krypton 5.5) scores 100 outright.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="footer">
        <span>ModSentinel · static JAR analysis with no code execution</span>
        <span className="mono">everything stays in your browser</span>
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
