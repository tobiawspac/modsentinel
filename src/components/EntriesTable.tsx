import type { EntryInfo } from '../engine/types';
import { formatBytes } from '../format';

const KIND_LABEL: Record<EntryInfo['kind'], string> = {
  class: '.class',
  nested: 'JAR',
  native: 'native',
  png: 'PNG',
  asset: 'asset',
  other: 'jiné',
};

const FLAG_LABEL: Record<NonNullable<EntryInfo['flag']>, string> = {
  'high-entropy': 'vysoká entropie',
  'png-stego': 'data za IEND',
  'large-opaque': 'velký neznámý soubor',
  native: 'nativní binárka',
};

export default function EntriesTable({ entries }: { entries: EntryInfo[] }) {
  if (entries.length === 0) {
    return <p className="empty-note">Archiv neobsahuje žádné soubory.</p>;
  }
  return (
    <div className="table-wrap">
      <table className="data-table entries-table">
        <thead>
          <tr>
            <th>Soubor</th>
            <th style={{ width: '86px' }}>Typ</th>
            <th style={{ width: '92px' }}>Velikost</th>
            <th style={{ width: '150px' }}>Entropie</th>
            <th style={{ width: '170px' }}>Příznak</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.name} className={e.flag ? 'row-flag' : undefined}>
              <td className="mono cell-break">{e.name}</td>
              <td>
                <span className={`kind kind--${e.kind}`}>{KIND_LABEL[e.kind]}</span>
              </td>
              <td className="mono num">{formatBytes(e.size)}</td>
              <td>
                <div className="entropy-cell">
                  <div className="entropy-bar" aria-hidden="true">
                    <span style={{ width: `${Math.min(100, (e.entropy / 8) * 100)}%` }} />
                  </div>
                  <span className="mono">{e.entropy.toFixed(2)}</span>
                </div>
              </td>
              <td>
                {e.flag ? (
                  <span className={`flag flag--${e.flag}`}>{FLAG_LABEL[e.flag]}</span>
                ) : (
                  <span className="muted">–</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
