import type { Finding, Scan, Severity, Status } from '../lib/types'
import { SEVERITY_ORDER, STATUS_LABELS } from '../lib/types'
import { SEVERITY_COLORS } from '../lib/cvss'

function Bar({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  const pct = max === 0 ? 0 : Math.round((value / max) * 100)
  return (
    <div className="bar-row">
      <div className="bar-label">{label}</div>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
      <div className="bar-count">{value}</div>
    </div>
  )
}

const STATUS_FLOW: Status[] = ['new', 'triaged', 'in_remediation', 'verified', 'closed', 'risk_accepted']

export default function Dashboard({ findings, scans }: { findings: Finding[]; scans: Scan[] }) {
  const open = findings.filter((f) => f.status !== 'closed' && f.status !== 'risk_accepted')
  const bySeverity = (list: Finding[]) =>
    Object.fromEntries(SEVERITY_ORDER.map((s) => [s, list.filter((f) => f.severity === s).length])) as Record<Severity, number>

  const openSev = bySeverity(open)
  const maxSev = Math.max(1, ...SEVERITY_ORDER.map((s) => openSev[s]))

  const byAsset = new Map<string, number>()
  for (const f of open) {
    const key = f.hostname || f.asset
    const weight = { critical: 4, high: 3, medium: 2, low: 1, info: 0.2 }[f.severity]
    byAsset.set(key, (byAsset.get(key) ?? 0) + weight)
  }
  const topAssets = Array.from(byAsset.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5)

  if (findings.length === 0) {
    return <div className="card empty">No findings yet. Import a scan or load demo data to get started.</div>
  }

  return (
    <>
      <div className="grid-3">
        <div className="card">
          <div className="stat">
            <span className="num">{open.length}</span>
            <span className="label">Open findings</span>
          </div>
        </div>
        <div className="card">
          <div className="stat">
            <span className="num" style={{ color: 'var(--critical)' }}>{openSev.critical + openSev.high}</span>
            <span className="label">Critical + High</span>
          </div>
        </div>
        <div className="card">
          <div className="stat">
            <span className="num" style={{ color: 'var(--accent)' }}>{scans.length}</span>
            <span className="label">Scans imported</span>
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2>Open findings by severity</h2>
          {SEVERITY_ORDER.map((s) => (
            <Bar key={s} label={s} value={openSev[s]} max={maxSev} color={SEVERITY_COLORS[s]} />
          ))}
        </div>

        <div className="card">
          <h2>Remediation pipeline</h2>
          {STATUS_FLOW.map((st) => (
            <Bar
              key={st}
              label={STATUS_LABELS[st]}
              value={findings.filter((f) => f.status === st).length}
              max={Math.max(1, findings.length)}
              color={st === 'new' ? 'var(--accent)' : st === 'closed' || st === 'verified' ? '#22c55e' : 'var(--medium)'}
            />
          ))}
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2>Riskiest assets</h2>
          {topAssets.length === 0 && <p className="muted">Nothing open.</p>}
          {topAssets.map(([asset, risk]) => (
            <div key={asset} className="bar-row">
              <div className="bar-label" style={{ textTransform: 'none' }}>{asset}</div>
              <div className="bar-track">
                <div className="bar-fill" style={{ width: `${(risk / topAssets[0][1]) * 100}%`, background: 'var(--accent)' }} />
              </div>
              <div className="bar-count">{Math.round(risk)}</div>
            </div>
          ))}
          <p className="muted mono-small">Risk score = weighted sum of open findings (critical 4, high 3, medium 2, low 1, info 0.2)</p>
        </div>

        <div className="card">
          <h2>Recent imports</h2>
          {scans.slice(0, 6).map((s) => (
            <div key={s.id} className="scan-row">
              <div>
                <div>{s.fileName}</div>
                <div className="muted mono-small">
                  {new Date(s.importedAt).toLocaleString()} · {s.source}
                </div>
              </div>
              <div className="mono-small" style={{ textAlign: 'right' }}>
                <span style={{ color: 'var(--accent)' }}>+{s.newFindings} new</span>{' '}
                <span className="muted">~{s.updatedFindings} updated</span>
              </div>
            </div>
          ))}
          {scans.length === 0 && <p className="muted">No scans imported yet.</p>}
        </div>
      </div>
    </>
  )
}
