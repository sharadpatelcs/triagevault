import { useCallback, useEffect, useState } from 'react'
import type { Finding, Scan, Status, SlaPolicy, Snapshot } from './lib/types'
import { saveFindings, getAllFindings, getAllScans, getSnapshots, getSetting } from './lib/db'
import { loadSlaPolicy, saveSlaPolicy } from './lib/sla'
import type { KevCache } from './lib/enrich'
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
  const [snapshots, setSnapshots] = useState<Snapshot[]>([])
  const [policy, setPolicy] = useState<SlaPolicy | null>(null)
  const [kevCache, setKevCache] = useState<KevCache | undefined>(undefined)
  const [loaded, setLoaded] = useState(false)

  const refresh = useCallback(async () => {
    const [f, s, snap, pol] = await Promise.all([
      getAllFindings(),
      getAllScans(),
      getSnapshots(),
      loadSlaPolicy(),
    ])
    setFindings(f)
    setScans(s)
    setSnapshots(snap)
    setPolicy(pol)
    setKevCache(await getSetting<KevCache>('kevMap'))
  }, [])

  useEffect(() => {
    void refresh().finally(() => setLoaded(true))
  }, [refresh])

  async function handleStatusChange(id: string, status: Status) {
    const updated = findings.map((f) => (f.id === id ? { ...f, status } : f))
    setFindings(updated)
    await saveFindings(updated.filter((f) => f.id === id))
  }

  async function handlePolicyChange(p: SlaPolicy) {
    setPolicy(p)
    await saveSlaPolicy(p)
  }

  return (
    <div className="container">
      <header className="app-header">
        <div>
          <div className="app-title">Triage<span>Vault</span></div>
          <div className="app-subtitle">client-side vulnerability management · no server · data stays in your browser</div>
        </div>
        <span className="muted" style={{ fontSize: 12 }}>v1.1 · risk-based prioritization</span>
      </header>

      <nav className="tabs">
        {TABS.map(([id, label]) => (
          <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </nav>

      {!loaded || !policy ? (
        <div className="empty">Loading local data…</div>
      ) : (
        <>
          {tab === 'dashboard' && (
            <Dashboard
              findings={findings}
              scans={scans}
              snapshots={snapshots}
              policy={policy}
              kevCache={kevCache}
              onPolicyChange={handlePolicyChange}
            />
          )}
          {tab === 'findings' && <FindingsTable findings={findings} policy={policy} onStatusChange={handleStatusChange} />}
          {tab === 'import' && <Upload onImported={refresh} />}
          {tab === 'about' && (
            <div className="card">
              <h2>About TriageVault</h2>
              <p>
                TriageVault is a zero-backend vulnerability management dashboard. Import Nmap XML or Trivy
                JSON, triage findings through a remediation lifecycle with SLA deadlines, and export CSV
                reports — all client-side, persisted to IndexedDB.
              </p>
              <p><strong>Risk-based prioritization:</strong> findings are scored with CVSS, then enriched
              against the CISA Known Exploited Vulnerabilities (KEV) catalog and FIRST EPSS exploitation
              probabilities — the same signals enterprise VM platforms use, computed entirely in your browser.</p>
              <p><strong>Why no backend?</strong> Vulnerability data is sensitive. A client-only architecture
              means scan results never leave the browser and the tool needs zero infrastructure to use on
              real data.</p>
              <p><strong>Parsers:</strong> Nmap XML via DOMParser (open ports, service/version banners, NSE
              script output); Trivy JSON with CVSS v3 score-based severity banding. Findings are fingerprinted
              so re-imports deduplicate instead of piling up, and every import snapshots the trend.</p>
              <p className="muted mono-small">
                Data sources: CISA KEV catalog (bundled snapshot, refreshed weekly by CI) · FIRST EPSS API ·
                NVD CVSS scores via Trivy.
              </p>
              <p className="muted mono-small">
                Roadmap: optional FastAPI backend with RBAC and scheduled scan orchestration, Jira/webhook
                fan-out, Wazuh SIEM integration.
              </p>
              <p>
                Built by <a href="https://sharadpatelcs.com" target="_blank" rel="noreferrer">Sharad Patel</a> · MIT licensed
              </p>
            </div>
          )}
        </>
      )}
    </div>
  )
}
