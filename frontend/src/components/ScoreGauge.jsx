import React from 'react'

const GRADE_CONFIG = {
  A: { color: '#00ff88', glow: 'rgba(0,255,136,0.4)', label: 'Excellent' },
  B: { color: '#00d4ff', glow: 'rgba(0,212,255,0.4)', label: 'Good' },
  C: { color: '#ffd700', glow: 'rgba(255,215,0,0.4)',  label: 'Fair' },
  D: { color: '#ff6b35', glow: 'rgba(255,107,53,0.4)', label: 'Poor' },
  F: { color: '#ff3366', glow: 'rgba(255,51,102,0.4)', label: 'Critical' },
}

export default function ScoreGauge({ score, grade }) {
  const cfg = GRADE_CONFIG[grade] || GRADE_CONFIG.F
  const radius = 54
  const stroke = 7
  const normalizedR = radius - stroke / 2
  const circumference = 2 * Math.PI * normalizedR
  const offset = circumference - (score / 100) * circumference

  return (
    <div className="flex flex-col items-center gap-2">
      <div className="relative" style={{ width: 140, height: 140 }}>
        {/* Glow ring */}
        <div
          className="absolute inset-0 rounded-full"
          style={{ boxShadow: `0 0 32px ${cfg.glow}`, opacity: 0.6 }}
        />

        <svg width={140} height={140} viewBox="0 0 120 120" className="rotate-[-90deg]">
          {/* Track */}
          <circle
            cx={60} cy={60} r={normalizedR}
            fill="none"
            stroke="#1e2d47"
            strokeWidth={stroke}
          />
          {/* Progress arc */}
          <circle
            cx={60} cy={60} r={normalizedR}
            fill="none"
            stroke={cfg.color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{
              transition: 'stroke-dashoffset 1.2s cubic-bezier(0.4,0,0.2,1)',
              filter: `drop-shadow(0 0 6px ${cfg.color})`,
            }}
          />
        </svg>

        {/* Center text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="text-4xl font-bold font-mono leading-none"
            style={{ color: cfg.color, textShadow: `0 0 12px ${cfg.glow}` }}
          >
            {grade}
          </span>
          <span className="text-xs text-slate-400 mt-0.5 font-mono">{score}/100</span>
        </div>
      </div>

      <div className="text-center">
        <div className="text-sm font-semibold" style={{ color: cfg.color }}>
          {cfg.label}
        </div>
        <div className="text-xs text-slate-500 mt-0.5">Security Score</div>
      </div>
    </div>
  )
}
