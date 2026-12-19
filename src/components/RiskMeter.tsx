import { useEffect, useState } from 'react';
import type { RiskLevel } from '../shared/types';

interface RiskMeterProps {
  score: number;
  riskLevel: RiskLevel;
  label: string;
  size?: number;
}

export function RiskMeter({ score, riskLevel, label, size = 188 }: RiskMeterProps) {
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const prefersReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) {
      setAnimatedScore(score);
      return;
    }
    let frame = 0;
    const start = performance.now();
    const duration = 680;
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setAnimatedScore(Math.round(score * eased));
      if (progress < 1) {
        frame = window.requestAnimationFrame(tick);
      }
    };
    frame = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(frame);
  }, [score]);

  const strokeWidth = 12;
  const radius = (size - strokeWidth * 2) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (animatedScore / 100) * circumference;

  const strokeColor =
    riskLevel === 'HIGH RISK'
      ? '#ef4444'
      : riskLevel === 'SUSPICIOUS'
        ? '#f97316'
        : '#22c55e';

  const glowColor =
    riskLevel === 'HIGH RISK'
      ? 'rgba(239,68,68,0.35)'
      : riskLevel === 'SUSPICIOUS'
        ? 'rgba(249,115,22,0.3)'
        : 'rgba(34,197,94,0.3)';

  const textClass =
    riskLevel === 'HIGH RISK'
      ? 'text-red-400'
      : riskLevel === 'SUSPICIOUS'
        ? 'text-orange-400'
        : 'text-emerald-400';

  return (
    <div className="relative flex flex-col items-center justify-center shrink-0">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="-rotate-90"
        style={{ filter: `drop-shadow(0 0 14px ${glowColor})` }}
        role="img"
        aria-label={`Risk score ${score} out of 100, ${riskLevel}`}
      >
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(148,163,184,0.14)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 80ms linear' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className={`font-display text-4xl font-bold tabular-nums tracking-tight ${textClass}`}>
          {animatedScore}
        </span>
        <span className="text-xs text-slate-400 font-mono tabular-nums">/ 100</span>
        <span className={`mt-1 text-xs font-semibold tracking-wide ${textClass}`}>{label}</span>
      </div>
    </div>
  );
}
