import React, { useState } from 'react'
import { Shield, RefreshCw, ExternalLink, Clock, Globe } from 'lucide-react'
import ScoreGauge from './ScoreGauge'
import FindingCard from './FindingCard'

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']

const SEV_PILL = {
  critical: 'bg-red-500/20 text-red-400 border border-red-500/30',
  high:     'bg-orange-500/20 text-orange-400 border border-orange-500/30',
  medium:   'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30',
  low:      'bg-blue-500/20 text-blue-400 border border-blue-500/30',
  info:     'bg-slate-500/20 text-slate-400 border border-slate-500/20',
}

const CATEGORIES = ['All', 'SSL/TLS', 'HTTP Headers', 'DNS Security', 'Open Ports', 'Exposed Files', 'CORS', 'Cookies', 'Technology']

export default function SecurityReport({ result, onRescan }) {
  const [filter, setFilter] = useState('All')
  const [sevFilter, setSevFilter] = useState('all')

  const findings = result.findings || []

  const filtered = findings.filter(f => {
    const catOk  = filter === 'All' || f.category === filter
    const sevOk  = sevFilter === 'all' || f.severity === sevFilter
    return catOk && sevOk
  })

  // Sort by severity
  const sorted = [...filtered].sort(
    (a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)
  )

  const scannedAt = result.scanned_at
    ? new Date(result.scanned_at).toLocaleString()
    : 'Just now'

  const hasIssues = (result.summary?.critical || 0) + (result.summary?.high || 0) > 0

  return (
    <div className="w-full max-w-4xl mx-auto space-y-8 fade-in-up">

      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Shield size={16} className="text-cyber-cyan" />
            <span className="text-xs font-mono text-cyber-cyan uppercase tracking-widest">Security Report</span>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <Globe size={14} className="text-slate-500" />
            <span className="font-mono text-slate-200 text-sm break-all">{result.url}</span>
            <a
              href={result.base_url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-slate-500 hover:text-cyber-cyan transition-colors"
            >
              <ExternalLink size={12} />
            </a>
          </div>
          <div className="flex items-center gap-1.5 mt-1">
            <Clock size={11} className="text-slate-600" />
            <span className="text-xs text-slate-600 font-mono">{scannedAt}</span>
          </div>
        </div>
        <button
          onClick={onRescan}
          className="flex items-center gap-2 px-4 py-2 rounded-lg border border-cyber-border text-slate-400 hover:text-white hover:border-cyber-cyan/50 hover:bg-cyber-cyan/5 transition-all text-sm font-mono"
        >
          <RefreshCw size={13} />
          Rescan
        </button>
      </div>

      {/* Score + Summary */}
      <div className="rounded-xl border border-cyber-border bg-cyber-card p-6 grid grid-cols-1 sm:grid-cols-2 gap-8 items-center">
        <ScoreGauge score={result.score} grade={result.grade} />

        <div className="space-y-3">
          <div className="text-xs font-mono text-slate-500 uppercase tracking-widest mb-3">Findings Summary</div>
          {SEV_ORDER.map(sev => {
            const count = result.summary?.[sev] || 0
            if (count === 0) return null
            return (
              <div key={sev} className="flex items-center gap-3">
                <span className={`inline-flex px-2 py-0.5 rounded text-xs font-mono font-bold uppercase tracking-wider ${SEV_PILL[sev]}`}>
                  {sev}
                </span>
                <div className="flex-1 h-1.5 bg-cyber-surface rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-1000"
                    style={{
                      width: `${Math.min(100, (count / findings.length) * 100 * 3)}%`,
                      backgroundColor: { critical:'#ff3366', high:'#ff6b35', medium:'#ffd700', low:'#3b82f6', info:'#475569' }[sev],
                    }}
                  />
                </div>
                <span className="text-sm font-mono font-bold text-slate-300 w-5 text-right">{count}</span>
              </div>
            )
          })}
          <div className="pt-2 border-t border-cyber-border text-xs font-mono text-slate-500">
            {findings.length} total findings
          </div>
        </div>
      </div>

      {/* Alert banner for critical issues */}
      {hasIssues && (
        <div className="rounded-lg border border-red-500/30 bg-red-500/5 px-4 py-3 flex items-start gap-3">
          <span className="text-red-400 text-lg leading-none">⚠</span>
          <div>
            <div className="text-red-400 font-semibold text-sm">Critical Issues Found</div>
            <div className="text-red-300/70 text-xs mt-0.5">
              {result.summary?.critical || 0} critical and {result.summary?.high || 0} high severity vulnerabilities require immediate attention.
            </div>
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="space-y-3">
        {/* Category filter */}
        <div className="flex flex-wrap gap-2">
          {CATEGORIES.map(cat => (
            <button
              key={cat}
              onClick={() => setFilter(cat)}
              className={`px-3 py-1 rounded-md text-xs font-mono border transition-all ${
                filter === cat
                  ? 'border-cyber-cyan/60 bg-cyber-cyan/10 text-cyber-cyan'
                  : 'border-cyber-border bg-cyber-surface text-slate-500 hover:text-slate-300'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        {/* Severity filter */}
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => setSevFilter('all')}
            className={`px-3 py-1 rounded-md text-xs font-mono border transition-all ${
              sevFilter === 'all'
                ? 'border-slate-400/60 bg-slate-400/10 text-slate-300'
                : 'border-cyber-border bg-cyber-surface text-slate-600 hover:text-slate-400'
            }`}
          >
            All Severities
          </button>
          {SEV_ORDER.map(sev => (
            <button
              key={sev}
              onClick={() => setSevFilter(sev)}
              className={`px-3 py-1 rounded-md text-xs font-mono border uppercase transition-all ${
                sevFilter === sev ? SEV_PILL[sev] : 'border-cyber-border bg-cyber-surface text-slate-600 hover:text-slate-400'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {/* Findings list */}
      <div className="space-y-2 stagger-children">
        {sorted.length === 0 ? (
          <div className="text-center py-12 text-slate-600 font-mono text-sm">
            No findings match the current filters.
          </div>
        ) : (
          sorted.map(f => <FindingCard key={f.id + f.title} finding={f} />)
        )}
      </div>

      {/* Footer disclaimer */}
      <div className="text-center text-xs text-slate-700 font-mono pb-4 border-t border-cyber-border pt-4">
        This scan is for informational purposes only. Only scan sites you own or have explicit permission to test.
      </div>
    </div>
  )
}
