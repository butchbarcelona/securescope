import React, { useState } from 'react'
import { ChevronDown, ChevronRight, AlertTriangle, AlertCircle, Info, Shield, Zap } from 'lucide-react'

const SEV_CONFIG = {
  critical: {
    label: 'CRITICAL',
    color: 'text-red-400',
    bg: 'bg-red-500/10',
    border: 'border-red-500/30',
    dot: 'bg-red-500',
    icon: Zap,
    iconColor: '#ff3366',
  },
  high: {
    label: 'HIGH',
    color: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/30',
    dot: 'bg-orange-500',
    icon: AlertTriangle,
    iconColor: '#ff6b35',
  },
  medium: {
    label: 'MEDIUM',
    color: 'text-yellow-400',
    bg: 'bg-yellow-500/10',
    border: 'border-yellow-500/30',
    dot: 'bg-yellow-400',
    icon: AlertCircle,
    iconColor: '#ffd700',
  },
  low: {
    label: 'LOW',
    color: 'text-blue-400',
    bg: 'bg-blue-500/10',
    border: 'border-blue-500/30',
    dot: 'bg-blue-400',
    icon: Info,
    iconColor: '#3b82f6',
  },
  info: {
    label: 'INFO',
    color: 'text-slate-400',
    bg: 'bg-slate-500/10',
    border: 'border-slate-500/20',
    dot: 'bg-slate-500',
    icon: Shield,
    iconColor: '#64748b',
  },
}

export default function FindingCard({ finding }) {
  const [open, setOpen] = useState(finding.severity === 'critical' || finding.severity === 'high')
  const cfg = SEV_CONFIG[finding.severity] || SEV_CONFIG.info
  const Icon = cfg.icon

  return (
    <div className={`rounded-lg border ${cfg.border} ${cfg.bg} overflow-hidden transition-all duration-200`}>
      {/* Header row */}
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:bg-white/5 transition-colors"
      >
        <Icon size={15} color={cfg.iconColor} className="shrink-0" />

        <span className={`font-mono text-xs font-bold tracking-widest shrink-0 ${cfg.color}`}>
          {cfg.label}
        </span>

        <span className="text-xs text-slate-300 font-medium flex-1 min-w-0 truncate">
          {finding.title}
        </span>

        <span className="text-xs text-slate-500 font-mono shrink-0 hidden sm:block">
          {finding.category}
        </span>

        {open
          ? <ChevronDown size={14} className="text-slate-500 shrink-0" />
          : <ChevronRight size={14} className="text-slate-500 shrink-0" />
        }
      </button>

      {/* Expanded body */}
      {open && (
        <div className="px-4 pb-4 space-y-3 border-t border-white/5">
          {finding.description && (
            <div className="mt-3">
              <p className="text-sm text-slate-300 leading-relaxed">{finding.description}</p>
            </div>
          )}

          {finding.evidence && (
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wider mb-1 font-mono">Evidence</div>
              <pre className="text-xs font-mono text-cyan-300 bg-black/30 rounded px-3 py-2 overflow-x-auto whitespace-pre-wrap break-all">
                {finding.evidence}
              </pre>
            </div>
          )}

          {finding.remediation && (
            <div>
              <div className="text-xs text-slate-500 uppercase tracking-wider mb-1 font-mono">Remediation</div>
              <p className="text-xs text-green-300 font-mono bg-green-900/10 border border-green-900/20 rounded px-3 py-2 leading-relaxed">
                {finding.remediation}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
