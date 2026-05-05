import React, { useState } from 'react'
import ScanForm from './components/ScanForm'
import ScanProgress from './components/ScanProgress'
import SecurityReport from './components/SecurityReport'

const API_BASE = import.meta.env.VITE_API_URL || ''

export default function App() {
  const [phase, setPhase]     = useState('form')
  const [scanUrl, setScanUrl] = useState('')
  const [progress, setProgress] = useState(0)
  const [message, setMessage]   = useState('Initializing...')
  const [result, setResult]     = useState(null)
  const [errorMsg, setErrorMsg] = useState('')

  const startScan = async (url) => {
    setScanUrl(url)
    setProgress(0)
    setMessage('Starting scan...')
    setResult(null)
    setErrorMsg('')
    setPhase('scanning')

    try {
      const resp = await fetch(`${API_BASE}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      })

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}))
        throw new Error(err.detail || `Server error ${resp.status}`)
      }

      // Read streaming SSE response
      const reader  = resp.body.getReader()
      const decoder = new TextDecoder()
      let   buffer  = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break

        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n')
        buffer = lines.pop() // hold incomplete line

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue
          let data
          try { data = JSON.parse(line.slice(6)) } catch { continue }

          if (data.complete) {
            if (data.result) {
              setResult(data.result)
              setPhase('report')
            } else {
              setErrorMsg(data.error || 'Scan failed')
              setPhase('error')
            }
            return
          }

          setProgress(data.progress ?? 0)
          setMessage(data.message  ?? '')
        }
      }
    } catch (e) {
      setErrorMsg(e.message || 'Failed to connect to scanner')
      setPhase('error')
    }
  }

  return (
    <div className="min-h-screen grid-bg relative">
      {/* Ambient top glow */}
      <div className="fixed top-0 left-1/2 -translate-x-1/2 w-[600px] h-[200px] bg-cyber-cyan/5 blur-[80px] pointer-events-none" />

      {/* Nav */}
      <nav className="border-b border-cyber-border/50 bg-cyber-bg/80 backdrop-blur sticky top-0 z-10">
        <div className="max-w-5xl mx-auto px-4 h-12 flex items-center justify-between">
          <button onClick={() => setPhase('form')} className="flex items-center gap-2">
            <span className="text-cyber-cyan font-mono font-bold text-sm text-glow-cyan">SecureScope</span>
            <span className="hidden sm:block text-xs font-mono text-slate-600">/ web security scanner</span>
          </button>
          <div className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
            <span className="text-xs font-mono text-slate-600">Online</span>
          </div>
        </div>
      </nav>

      {/* Main */}
      <main className="max-w-5xl mx-auto px-4 py-12 sm:py-16">
        {phase === 'form' && (
          <ScanForm onSubmit={startScan} />
        )}

        {phase === 'scanning' && (
          <ScanProgress progress={progress} message={message} url={scanUrl} />
        )}

        {phase === 'report' && result && (
          <SecurityReport
            result={result}
            onRescan={() => { setPhase('form'); setScanUrl('') }}
          />
        )}

        {phase === 'error' && (
          <div className="max-w-lg mx-auto text-center space-y-6 fade-in-up">
            <div className="text-6xl">⚠</div>
            <div>
              <h2 className="text-xl font-bold text-red-400 mb-2">Scan Failed</h2>
              <p className="text-slate-400 text-sm font-mono">{errorMsg}</p>
            </div>
            <button
              onClick={() => setPhase('form')}
              className="px-6 py-2.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-300 hover:text-white hover:border-cyber-cyan/50 font-mono text-sm transition-all"
            >
              Try Again
            </button>
          </div>
        )}
      </main>
    </div>
  )
}
