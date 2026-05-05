import React from 'react'
import { Loader2 } from 'lucide-react'

const STEPS = [
  { label: 'Fetch Page',     pct: 5  },
  { label: 'SSL/TLS',        pct: 15 },
  { label: 'HTTP Headers',   pct: 28 },
  { label: 'DNS Security',   pct: 40 },
  { label: 'Tech Detection', pct: 50 },
  { label: 'Exposed Files',  pct: 60 },
  { label: 'CORS',           pct: 73 },
  { label: 'Port Scan',      pct: 83 },
  { label: 'Report',         pct: 95 },
]

export default function ScanProgress({ progress, message, url }) {
  const currentStep = STEPS.findLastIndex(s => progress >= s.pct)

  return (
    <div className="w-full max-w-2xl mx-auto space-y-8 fade-in-up">
      {/* Target */}
      <div className="text-center">
        <div className="text-xs text-slate-500 font-mono mb-1 uppercase tracking-widest">Scanning</div>
        <div className="text-cyber-cyan font-mono text-base font-medium truncate">{url}</div>
      </div>

      {/* Animated scanner card */}
      <div className="relative rounded-xl border border-cyber-border bg-cyber-card overflow-hidden" style={{ height: 6 }}>
        <div
          className="absolute inset-y-0 left-0 rounded-xl progress-shimmer transition-all duration-700"
          style={{ width: `${progress}%` }}
        />
      </div>

      {/* Percent + message */}
      <div className="flex items-center justify-between text-sm font-mono">
        <div className="flex items-center gap-2 text-slate-300">
          <Loader2 size={14} className="animate-spin text-cyber-cyan" />
          <span>{message}</span>
        </div>
        <span className="text-cyber-cyan font-bold">{progress}%</span>
      </div>

      {/* Step pills */}
      <div className="grid grid-cols-3 sm:grid-cols-5 gap-2">
        {STEPS.map((step, i) => {
          const done    = progress >= step.pct
          const active  = i === currentStep && progress < 100
          return (
            <div
              key={step.label}
              className={`
                rounded-md px-2 py-1.5 text-center text-xs font-mono border transition-all duration-500
                ${done
                  ? 'border-green-500/40 bg-green-500/10 text-green-400'
                  : active
                    ? 'border-cyan-400/60 bg-cyan-400/10 text-cyan-300 border-pulse'
                    : 'border-cyber-border bg-cyber-surface text-slate-600'
                }
              `}
            >
              {active && <span className="inline-block w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse mr-1 align-middle" />}
              {done && !active && <span className="mr-1">✓</span>}
              {step.label}
            </div>
          )
        })}
      </div>

      {/* Decorative scan lines */}
      <div className="relative h-16 rounded-lg border border-cyber-border bg-cyber-surface overflow-hidden opacity-40">
        <div className="scan-beam" />
        <div className="absolute inset-0 flex items-center justify-center font-mono text-xs text-slate-600">
          {Array.from({ length: 3 }).map((_, i) => (
            <span key={i} className="mx-2">
              {`> ${['PROBING...', 'ANALYZING...', 'TESTING...'][i % 3]}`}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}
