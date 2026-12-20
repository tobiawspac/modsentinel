import { useState } from 'react';
import type { Ioc } from '../engine/types';
import { copyText } from '../format';

const TYPE_LABEL: Record<string, string> = {
  hash: 'hash',
  domain: 'doména',
  url: 'URL',
  contract: 'kontrakt',
  uuid: 'UUID',
  path: 'cesta',
  endpoint: 'endpoint',
  string: 'string',
};

export default function IocTable({ iocs }: { iocs: Ioc[] }) {
  const [copied, setCopied] = useState<string | null>(null);

  if (iocs.length === 0) {
    return <p className="empty-note">Žádné extrahované IoC (URL, domény, kontrakty, UUID, cesty).</p>;
  }

  const copy = async (value: string) => {
    if (await copyText(value)) {
      setCopied(value);
      window.setTimeout(() => setCopied((c) => (c === value ? null : c)), 1500);
    }
  };

  const known = iocs.filter((i) => i.known);
  const rest = iocs.filter((i) => !i.known);
  const ordered = [...known, ...rest];

  return (
    <div className="table-wrap">
      <table className="data-table ioc-table">
        <thead>
          <tr>
            <th style={{ width: '92px' }}>Typ</th>
            <th>Hodnota</th>
            <th>Poznámka</th>
            <th style={{ width: '48px' }} aria-label="Kopírovat" />
          </tr>
        </thead>
        <tbody>
          {ordered.map((ioc, i) => (
            <tr key={`${ioc.type}:${ioc.value}:${i}`} className={ioc.known ? 'row-known' : undefined}>
              <td>
                <span className={`ioc-type ioc-type--${ioc.type}`}>{TYPE_LABEL[ioc.type] ?? ioc.type}</span>
              </td>
              <td className="mono cell-break">
                {ioc.value}
                {ioc.known && <span className="known-tag">známé</span>}
              </td>
              <td className="cell-note">{ioc.note ?? ''}</td>
              <td>
                <button
                  type="button"
                  className="icon-btn"
                  title="Kopírovat hodnotu"
                  aria-label={`Kopírovat ${ioc.value}`}
                  onClick={() => copy(ioc.value)}
                >
                  {copied === ioc.value ? <CheckIcon /> : <CopyIcon />}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CopyIcon() {
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="5" y="5" width="8" height="8" rx="1.5" />
      <path d="M3 10.5V4a1 1 0 0 1 1-1h6.5" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m3.5 8.5 3 3 6-7" />
    </svg>
  );
}
