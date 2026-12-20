import type { Verdict } from '../engine/types';

interface Props {
  score: number;
  verdict: Verdict;
}

const LABELS: Record<Verdict, string> = {
  malicious: 'Skóre rizika',
  suspicious: 'Skóre rizika',
  clean: 'Skóre rizika',
};

export default function ScoreGauge({ score, verdict }: Props) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  return (
    <div className="gauge" role="img" aria-label={`${LABELS[verdict]}: ${score} ze 100`}>
      <svg viewBox="0 0 128 128" width="132" height="132" aria-hidden="true">
        <circle cx="64" cy="64" r={r} className="gauge-track" />
        <circle
          cx="64"
          cy="64"
          r={r}
          className={`gauge-value gauge-${verdict}`}
          strokeDasharray={`${(c * pct).toFixed(1)} ${c.toFixed(1)}`}
          transform="rotate(-90 64 64)"
        />
      </svg>
      <div className="gauge-center">
        <strong>{Math.round(score)}</strong>
        <span>/100</span>
      </div>
    </div>
  );
}
