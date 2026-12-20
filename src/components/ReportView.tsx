import { useEffect, useState } from 'react';
import type { Report } from '../engine/types';
import { copyText, formatBytes, formatDate, formatNumber, shortHash } from '../format';
import EntriesTable from './EntriesTable';
import FindingCard from './FindingCard';
import IocTable from './IocTable';
import ScoreGauge from './ScoreGauge';

const VERDICT_LABEL: Record<Report['verdict'], string> = {
  malicious: 'MALICIOUS',
  suspicious: 'SUSPICIOUS',
  clean: 'CLEAN',
};

function downloadJson(report: Report) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${report.fileName.replace(/\.(jar|zip)$/i, '')}.modsentinel.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export default function ReportView({ report }: { report: Report }) {
  const [hashCopied, setHashCopied] = useState(false);

  useEffect(() => {
    setHashCopied(false);
  }, [report.sha256]);

  const copyHash = async () => {
    if (await copyText(report.sha256)) {
      setHashCopied(true);
      window.setTimeout(() => setHashCopied(false), 1600);
    }
  };

  const { verdict, score, manifest, stats, findings, iocs, entries } = report;

  return (
    <div className={`report report--${verdict}`}>
      <section className="verdict-card">
        <div className="verdict-main">
          <div className="verdict-top">
            <span className={`verdict-badge verdict-badge--${verdict}`}>
              <VerdictIcon verdict={verdict} />
              {VERDICT_LABEL[verdict]}
            </span>
            <span className="verdict-file mono" title={report.fileName}>
              {report.fileName}
            </span>
          </div>
          <h2 className="verdict-headline">{report.headline}</h2>
          <p className="verdict-summary">{report.summary}</p>

          <dl className="file-meta">
            <div>
              <dt>Size</dt>
              <dd className="mono">{formatBytes(report.size)}</dd>
            </div>
            <div>
              <dt>Scanned</dt>
              <dd>{formatDate(report.scannedAt)}</dd>
            </div>
            <div className="file-meta-hash">
              <dt>SHA-256</dt>
              <dd>
                <code title={report.sha256}>{report.sha256}</code>
                <button type="button" className="btn btn-mini" onClick={copyHash}>
                  {hashCopied ? 'Copied' : 'Copy'}
                </button>
              </dd>
            </div>
          </dl>

          <div className="verdict-actions">
            <button type="button" className="btn btn-ghost" onClick={() => downloadJson(report)}>
              <DownloadIcon /> Download JSON report
            </button>
          </div>
        </div>
        <div className="verdict-gauge">
          <ScoreGauge score={score} verdict={verdict} />
        </div>
      </section>

      {manifest && (
        <section className="panel manifest-panel">
          <h3 className="section-title">Manifest</h3>
          <div className="manifest-chips">
            {manifest.name && (
              <span className="mchip">
                <em>name</em> {manifest.name}
              </span>
            )}
            {manifest.id && (
              <span className="mchip">
                <em>id</em> <code>{manifest.id}</code>
              </span>
            )}
            {manifest.version && (
              <span className="mchip">
                <em>version</em> <code>{manifest.version}</code>
              </span>
            )}
            {manifest.environment && (
              <span className="mchip">
                <em>environment</em> <code>{manifest.environment}</code>
              </span>
            )}
            {manifest.entrypoint && (
              <span className="mchip">
                <em>entrypoint</em> <code>{manifest.entrypoint}</code>
              </span>
            )}
            {manifest.mainClass && (
              <span className="mchip">
                <em>Main-Class</em> <code>{manifest.mainClass}</code>
              </span>
            )}
          </div>
        </section>
      )}

      <section className="stats-grid" aria-label="Scan statistics">
        <StatTile label="Files in archive" value={formatNumber(stats.entries)} />
        <StatTile label="Classes (.class)" value={formatNumber(stats.classes)} />
        <StatTile
          label="i2c instructions"
          value={formatNumber(stats.i2cTotal)}
          accent={stats.i2cTotal >= 20 ? 'warn' : undefined}
        />
        <StatTile
          label="Obfuscated classes"
          value={formatNumber(stats.obfuscatedClasses)}
          accent={stats.obfuscatedClasses > 0 ? 'warn' : undefined}
        />
        <StatTile
          label="Max entropy"
          value={stats.maxEntropy.toFixed(2)}
          accent={stats.maxEntropy >= 7.5 ? 'warn' : undefined}
        />
        <StatTile label="URLs found" value={formatNumber(stats.urlCount)} />
        <StatTile
          label="Known IoC matches"
          value={formatNumber(stats.knownIocHits)}
          accent={stats.knownIocHits > 0 ? 'danger' : undefined}
        />
        <StatTile label="Analysis time" value={`${formatNumber(stats.scanMs)} ms`} />
      </section>

      <section className="panel">
        <div className="section-head">
          <h3 className="section-title">
            Findings <span className="count-pill">{findings.length}</span>
          </h3>
        </div>
        {findings.length === 0 ? (
          <p className="empty-note">
            No findings. Static analysis found no known malware patterns, obfuscation or hidden payloads.
          </p>
        ) : (
          <div className="findings-list">
            {findings.map((f) => (
              <FindingCard key={f.id} finding={f} />
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <div className="section-head">
          <h3 className="section-title">
            IoCs – indicators <span className="count-pill">{iocs.length}</span>
          </h3>
          <span className="section-hint">domains, URLs, contracts, UUIDs, paths</span>
        </div>
        <IocTable iocs={iocs} />
      </section>

      <section className="panel">
        <div className="section-head">
          <h3 className="section-title">
            Archive contents <span className="count-pill">{stats.entries}</span>
          </h3>
          <span className="section-hint">largest {entries.length} files</span>
        </div>
        <EntriesTable entries={entries} />
      </section>

      <p className="report-foot mono">
        SHA-256 {shortHash(report.sha256, 24)} · {stats.classes} classes · {formatBytes(stats.totalUncompressed)}{' '}
        unpacked
      </p>
    </div>
  );
}

function StatTile({
  label,
  value,
  accent,
}: {
  label: string;
  value: string;
  accent?: 'warn' | 'danger';
}) {
  return (
    <div className={`stat-tile ${accent ? `stat-tile--${accent}` : ''}`}>
      <span className="stat-label">{label}</span>
      <strong className="stat-value mono">{value}</strong>
    </div>
  );
}

function VerdictIcon({ verdict }: { verdict: Report['verdict'] }) {
  if (verdict === 'clean') {
    return (
      <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="m3 8.5 3.2 3.2L13 4.5" />
      </svg>
    );
  }
  if (verdict === 'suspicious') {
    return (
      <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 3v6.5M8 12.5v.2" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m4 4 8 8M12 4l-8 8" />
    </svg>
  );
}

function DownloadIcon() {
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M8 2.5v7.5M5 7.5l3 3 3-3M3 13h10" />
    </svg>
  );
}
