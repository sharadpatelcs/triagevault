import { useRef, useState } from 'react'
import { detectAndParse } from '../lib/parser'
import { importScan, clearAll } from '../lib/db'
import { demoFindings } from '../lib/demo'
import type { Scan } from '../lib/types'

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
      setMessage({ ok: true, text: `Loaded demo dataset: ${scan.newFindings} findings across ${scan.assets} assets.` })
      await onImported()
    } finally {
      setBusy(false)
    }
  }

  async function clearAll() {
    if (!confirm('Delete all findings and scan history from this browser?')) return
    await clearAll()
    setMessage({ ok: true, text: 'All local data cleared.' })
    await onImported()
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
        <button className="btn danger" onClick={clearAll} disabled={busy}>Clear all data</button>
        <a href="https://github.com/sharadpatelcs/vulntrack/tree/main/samples" target="_blank" rel="noreferrer" className="muted" style={{ alignSelf: 'center', fontSize: 12 }}>
          sample scan files →
        </a>
      </div>
      {message && (
        <p style={{ color: message.ok ? 'var(--accent)' : 'var(--critical)' }}>{message.text}</p>
      )}
    </div>
  )
}
