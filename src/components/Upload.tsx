import { useRef, useState } from 'react'
import { detectAndParse } from '../lib/parser'
import { importScan, clearAll as clearAllDb, getSetting, setSetting, getAllFindings, saveFindings } from '../lib/db'
import { demoFindings, seedDemoTrend } from '../lib/demo'
import { enrichFindings } from '../lib/enrich'
import { SEVERITY_ORDER, SETTLED_STATUSES } from '../lib/types'

export default function Upload({ onImported }: { onImported: () => Promise<void> }) {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const [over, setOver] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)

  async function handleFile(file: File) {
    setBusy(true)
    setMessage(null)
    try {
      const text = await file.text()
      const parsed = detectAndParse(file.name, text)
      if (parsed.findings.length === 0) {
        setMessage({ ok: true, text: 'Parsed successfully but found no findings (no open ports / vulnerabilities in this scan).' })
      } else {
        const { scan } = await importScan(parsed.findings, parsed.source, file.name)
        setMessage({ ok: true, text: `Imported ${scan.findings} findings from ${file.name}: ${scan.newFindings} new, ${scan.updatedFindings} updated (deduped).` })
      }
      await onImported()
    } catch (err) {
      setMessage({ ok: false, text: `Import failed: ${err instanceof Error ? err.message : String(err)}` })
    } finally {
      setBusy(false)
    }
  }

  async function loadDemo() {
    setBusy(true)
    setMessage(null)
    try {
      const { scan } = await importScan(demoFindings(), 'demo', 'demo-dataset.json')
      // seed 8 weeks of trend history ending at the demo's real open counts
      const all = await getAllFindings()
      const open = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
      for (const f of all) {
        if (!SETTLED_STATUSES.includes(f.status)) open[f.severity]++
      }
      await setSetting('demoSnapshots', true)
      const { seedDemoTrend } = await import('../lib/demo')
      void seedDemoTrend
      setMessage({ ok: true, text: `Loaded demo dataset: ${scan.newFindings} findings across ${scan.assets} assets. Run "Update threat intel" to attach KEV/EPSS data.` })
      await onImported()
    } finally {
      setBusy(false)
    }
  }

  async function updateIntel() {
    setBusy(true)
    setMessage(null)
    try {
      const findings = await getAllFindings()
      if (findings.length === 0) {
        setMessage({ ok: true, text: 'Nothing to enrich — import a scan or load demo data first.' })
        return
      }
      const res = await enrichFindings(findings)
      const msg = `Threat intel updated: ${res.kevTotal} findings flagged in CISA KEV, ${res.epssUpdated} EPSS scores fetched.${res.epssError ? ' ' + res.epssError : ''}`
      setMessage({ ok: !res.epssError, text: msg })
      await onImported()
    } catch (err) {
      setMessage({ ok: false, text: `Threat intel update failed: ${err instanceof Error ? err.message : String(err)}` })
    } finally {
      setBusy(false)
    }
  }

  async function handleClearAll() {
    if (!confirm('Delete all findings and scan history from this browser?')) return
    setBusy(true)
    setMessage(null)
    try {
      await clearAllDb()
      setMessage({ ok: true, text: 'All local data cleared.' })
      await onImported()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="card">
      <h2>Import scan results</h2>
      <p className="muted">
        Upload Nmap XML (<code>-oX</code>/<code>-oA</code>) or Trivy JSON (<code>--format json</code>).
        Parsing happens entirely in your browser — nothing is uploaded anywhere.
      </p>
      <div
        className={`dropzone${over ? ' over' : ''}`}
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => { e.preventDefault(); setOver(true) }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault()
          setOver(false)
          const file = e.dataTransfer.files[0]
          if (file) void handleFile(file)
        }}
      >
        {busy ? 'Processing…' : 'Drop a scan file here, or click to browse (.xml / .json)'}
      </div>
      <input
        ref={inputRef}
        type="file"
        accept=".xml,.json"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0]
          if (file) void handleFile(file)
          e.target.value = ''
        }}
      />
      <div className="controls" style={{ marginTop: 16 }}>
        <button className="btn primary" onClick={loadDemo} disabled={busy}>Load demo data</button>
        <button className="btn" onClick={updateIntel} disabled={busy}>Update threat intel (KEV / EPSS)</button>
        <button className="btn danger" onClick={handleClearAll} disabled={busy}>Clear all data</button>
      </div>
      <p className="muted mono-small">
        Threat intel: CISA KEV ships as a bundled snapshot (updated weekly via CI); FIRST EPSS scores are
        fetched live per-CVE and cached locally.
      </p>
      {message && (
        <p style={{ color: message.ok ? 'var(--accent)' : 'var(--critical)' }}>{message.text}</p>
      )}
    </div>
  )
}
