import { useCallback, useEffect, useState } from 'react'
import type { Finding, Scan, Status } from './lib/types'
import { saveFindings, getAllFindings, getAllScans } from './lib/db'
import Dashboard from './components/Dashboard'
import FindingsTable from './components/FindingsTable'
import Upload from './components/Upload'

type Tab = 'dashboard' | 'findings' | 'import' | 'about'

const TABS: Array<[Tab, string]> = [
  ['dashboard', 'Dashboard'],
  ['findings', 'Findings'],
  ['import', 'Import'],
  ['about', 'About'],
]

export default function App() {
  const [tab, setTab] = useState<Tab>('dashboard')
  const [findings, setFindings] = useState<Finding[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const [loaded, setLoaded] = useState(false)

  const refresh = useCallback(async () => {
    const [f, s] = await Promise.all([getAllFindings(), getAllScans()])
    setFindings(f)
    setScans(s)
  }, [])

  useEffect(() => {
    void refresh().finally(() => setLoaded(true))
  }, [refresh])

  async function handleStatusChange(id: string, status: Status) {
    const updated = findings.map((f) => (f.id === id ? { ...f, status } : f))
    setFindings(updated)
    await saveFindings(updated.filter((f) => f.id === id))
  }

  return (
    <div className="container">
      <header className="app-header">
        <div>
          <div className="app-title">Vuln<span>Track</span></div>
          <div className="app-subtitle">client-side vulnerability management · no server · data stays in your browser</div>
        </div>
        <a href="https://github.com/sharadpatelcs/vulntrack" target="_blank" rel="noreferrer" style={{ fontSize: 12 }}>
          source on GitHub →
        </a>
      </header>

      <nav className="tabs">
        {TABS.map(([id, label]) => (
          <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </nav>

      {!loaded ? (
        <div className="empty">Loading local data…</div>
      ) : (
        <>
          {tab === 'dashboard' && <Dashboard findings={findings} scans={scans} />}
          {tab === 'findings' && <FindingsTable findings={findings} onStatusChange={handleStatusChange} />}
          {tab === 'import' && <Upload onImported={refresh} />}
          {tab === 'about' && (
            <div className="card">
              <h2>About VulnTrack</h2>
              <p>
                VulnTrack is a zero-backend vulnerability management dashboard. Import Nmap XML or Trivy
                JSON, triage findings through a remediation lifecycle, and export CSV reports — all
                client-side, persisted to IndexedDB.
              </p>
              <p><strong>Why no backend?</strong> Vulnerability data is sensitive. A client-only
              architecture means scan results never leave the browser and the tool needs zero
              infrastructure to use on real data.</p>
              <p><strong>Parsers:</strong> Nmap XML via DOMParser (open ports, service/version
              banners, NSE script output); Trivy JSON with CVSS v3 score-based severity banding.
              Findings are fingerprinted so re-imports deduplicate instead of piling up.</p>
              <p className="muted mono-small">
                Roadmap: FastAPI + Postgres backend with RBAC, scheduled scan orchestration via
                Celery workers, SLA aging, webhook fan-out, Wazuh SIEM integration.
              </p>
              <p>
                Built by <a href="https://sharadpatelcs.com" target="_blank" rel="noreferrer">Sharad Patel</a> ·{' '}
                <a href="https://github.com/sharadpatelcs/vulntrack" target="_blank" rel="noreferrer">GitHub</a> · MIT licensed
              </p>
            </div>
          )}
        </>
      )}
    </div>
  )
}
