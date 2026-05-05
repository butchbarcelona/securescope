import React, { useState } from 'react'
import { Search, Shield, Lock, Globe, Zap, Activity } from 'lucide-react'

const FEATURES = [
  { icon: Lock,     label: 'SSL/TLS Analysis' },
  { icon: Shield,   label: 'Security Headers' },
  { icon: Globe,    label: 'DNS Security' },
  { icon: Activity, label: 'Port Exposure' },
  { icon: Search,   label: 'Sensitive Files' },
  { icon: Zap,      label: 'CORS & Cookies' },
]

export default function ScanForm({ onSubmit, loading }) {
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')

  const handleSubmit = (e) => {
    e.preventDefault()
    const trimmed = url.trim()
    if (!trimmed) {
      setError('Enter a URL to scan')
      return
    }
    setError('')
    onSubmit(trimmed)
  }

  return (
    <div className="w-full max-w-2xl mx-auto space-y-10 fade-in-up">
      {/* Hero */}
      <div className="text-center space-y-4">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-cyber-cyan/20 bg-cyber-cyan/5 text-cyber-cyan text-xs font-mono uppercase tracking-widest mb-2">
          <span className="w-1.5 h-1.5 rounded-full bg-cyber-cyan animate-pulse" />
          Free Security Scanner
        </div>

        <h1 className="text-4xl sm:text-5xl font-bold tracking-tight">
          <span className="text-white">Secure</span>
          <span className="text-cyber-cyan text-glow-cyan">Scope</span>
        </h1>

        <p className="text-slate-400 text-base leading-relaxed max-w-lg mx-auto">
          Instant security audit for any website. SSL, headers, DNS, open ports,
          exposed files, CORS misconfigurations and more.
        </p>
      </div>

      {/* Scan input */}
      <form onSubmit={handleSubmit} className="space-y-3">
        <div className={`
          flex items-center gap-3 rounded-xl border bg-cyber-card px-4 py-3 transition-all duration-200
          ${error ? 'border-red-500/60' : 'border-cyber-border focus-within:border-cyber-cyan/60 focus-within:glow-cyan'}
        `}>
          <Globe size={18} className="text-slate-500 shrink-0" />
          <input
            type="text"
            value={url}
            onChange={e => { setUrl(e.target.value); setError('') }}
            placeholder="https://example.com"
            className="flex-1 bg-transparent text-white placeholder-slate-600 outline-none font-mono text-sm"
            autoComplete="off"
            spellCheck={false}
            disabled={loading}
          />
          <button
            type="submit"
            disabled={loading || !url.trim()}
            className={`
              flex items-center gap-2 px-5 py-2 rounded-lg font-mono text-sm font-semibold transition-all duration-200
              ${loading || !url.trim()
                ? 'bg-slate-700 text-slate-500 cursor-not-allowed'
                : 'bg-cyber-cyan text-cyber-bg hover:bg-white hover:shadow-lg hover:shadow-cyber-cyan/20 active:scale-95'
              }
            `}
          >
            {loading
              ? <><span className="w-3.5 h-3.5 border-2 border-slate-500 border-t-transparent rounded-full animate-spin" />Scanning</>
              : <><Search size={14} />Scan</>
            }
          </button>
        </div>

        {error && (
          <p className="text-red-400 text-xs font-mono pl-1">{error}</p>
        )}

        <p className="text-xs text-slate-600 font-mono text-center">
          Only scan sites you own or have explicit permission to test.
        </p>
      </form>

      {/* Feature pills */}
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
        {FEATURES.map(({ icon: Icon, label }) => (
          <div
            key={label}
            className="flex items-center gap-2.5 rounded-lg border border-cyber-border bg-cyber-card/60 px-3 py-2.5"
          >
            <Icon size={14} className="text-cyber-cyan shrink-0" />
            <span className="text-xs text-slate-400 font-mono">{label}</span>
          </div>
        ))}
      </div>

      {/* Example targets */}
      <div className="text-center space-y-2">
        <div className="text-xs text-slate-600 font-mono">Try with your own domain</div>
        <div className="flex flex-wrap justify-center gap-2">
          {['https://example.com', 'https://testphp.vulnweb.com', 'https://scanme.nmap.org'].map(u => (
            <button
              key={u}
              onClick={() => { setUrl(u); setError('') }}
              className="text-xs font-mono text-slate-500 hover:text-cyber-cyan border border-cyber-border hover:border-cyber-cyan/40 rounded px-2 py-1 transition-all"
            >
              {u.replace('https://', '')}
            </button>
          ))}
        </div>
      </div>
    </div>
  )
}
