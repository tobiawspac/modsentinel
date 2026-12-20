import type { Finding, Severity } from '../engine/types';

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  info: 'info',
};

export default function FindingCard({ finding }: { finding: Finding }) {
  const { severity, title, category, description, evidence, weight, id } = finding;
  return (
    <article className={`finding finding--${severity}`} id={`finding-${id}`}>
      <div className="finding-head">
        <span className={`sev sev--${severity}`}>{SEVERITY_LABEL[severity]}</span>
        <h3 className="finding-title">{title}</h3>
        <span className="finding-weight" title="Contribution to the risk score">
          +{weight} pts
        </span>
      </div>
      <div className="finding-meta">
        <span className="chip chip--muted">{category}</span>
        <code className="finding-id">{id}</code>
      </div>
      <p className="finding-desc">{description}</p>
      {evidence.length > 0 && (
        <ul className="evidence-list">
          {evidence.map((ev, i) => (
            <li key={i}>
              <code>{ev}</code>
            </li>
          ))}
        </ul>
      )}
    </article>
  );
}
