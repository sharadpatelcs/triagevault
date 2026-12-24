import { useMemo, useState } from 'react'
import type { Finding, Severity, Status, SlaPolicy } from '../lib/types'
import { SEVERITY_ORDER, STATUS_LABELS } from '../lib/types'
import { SEVERITY_COLORS } from '../lib/cvss'
import { slaInfo } from '../lib/sla'
import { downloadCsv } from '../lib/export'

const ALL_STATUSES: Status[] = ['new', 'triaged', 'in_remediation', 'verified', 'closed', 'risk_accepted']

export default function FindingsTable({
  findings,
  policy,
  onStatusChange,
}: {
  findings: Finding[]
  policy: SlaPolicy
  onStatusChange: (id: string, status: Status) => Promise<void>
}) {
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const [status, setStatus] = useState<Status | 'all'>('all')
  const [query, setQuery] = useState('')

  const filtered = useMemo(
    () =>
      findings.filter((f) => {
        if (severity !== 'all' && f.severity !== severity) return false
        if (status !== 'all' && f.status !== status) return false
        if (query) {
          const q = query.toLowerCase()
          const hay = [f.title, f.asset, f.hostname, f.cve, f.service, f.package].filter(Boolean).join(' ').toLowerCase()
          if (!hay.includes(q)) return false
        }
        return true
      }),
    [findings, severity, status, query],
  )

  return (
    <div className="card">
      <div className="controls">
        <input placeholder="Search title, host, CVE…" value={query} onChange={(e) => setQuery(e.target.value)} />
        <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity | 'all')}>
          <option value="all">All severities</option>
          {SEVERITY_ORDER.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value as Status | 'all')}>
          <option value="all">All statuses</option>
          {ALL_STATUSES.map((s) => (
            <option key={s} value={s}>{STATUS_LABELS[s]}</option>
          ))}
        </select>
        <span className="muted" style={{ marginLeft: 'auto' }}>{filtered.length} findings</span>
        <button className="btn" onClick={() => downloadCsv(filtered, policy)}>Export CSV</button>
      </div>

      {filtered.length === 0 ? (
        <div className="empty">No findings match the current filters.</div>
      ) : (
        <table className="findings">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Finding</th>
              <th>Asset</th>
              <th>Intel</th>
              <th>SLA</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((f) => {
              const sla = slaInfo(f, policy)
              return (
                <tr key={f.id}>
                  <td>
                    <span className="badge" style={{ color: SEVERITY_COLORS[f.severity], borderColor: SEVERITY_COLORS[f.severity] }}>
                      {f.severity}{f.cvss != null ? ` ${f.cvss}` : ''}
                    </span>
                  </td>
                  <td>
                    <div>{f.title}</div>
                    <div className="muted mono-small">{f.description.slice(0, 120)}{f.description.length > 120 ? '…' : ''}</div>
                    {f.cve && <div className="mono-small"><code>{f.cve}</code>{f.package ? ` · ${f.package}` : ''}</div>}
                  </td>
                  <td className="mono-small">
                    {f.hostname || f.asset}
                    {f.port != null && <div className="muted">{f.port}/{f.protocol}</div>}
                  </td>
                  <td className="mono-small">
                    {f.kev ? (
                      <span className="badge" style={{ color: 'var(--critical)', borderColor: 'var(--critical)' }} title={`Added to CISA KEV ${f.kevAdded ?? ''}`}>
                        KEV
                      </span>
                    ) : f.cve ? (
                      <span className="muted">—</span>
                    ) : (
                      <span className="muted">n/a</span>
                    )}
                    {f.epss != null && (
                      <div className="muted" title={`FIRST EPSS ${f.epssDate ?? ''}`}>EPSS {(f.epss * 100).toFixed(1)}%</div>
                    )}
                  </td>
                  <td className="mono-small">
                    {sla.state === 'none' ? (
                      <span className="muted">—</span>
                    ) : sla.state === 'overdue' ? (
                      <span style={{ color: 'var(--critical)' }}>{Math.abs(sla.daysLeft!)}d overdue</span>
                    ) : sla.state === 'due_soon' ? (
                      <span style={{ color: 'var(--medium)' }}>{sla.daysLeft}d left</span>
                    ) : (
                      <span className="muted">{sla.daysLeft}d left</span>
                    )}
                  </td>
                  <td>
                    <select
                      value={f.status}
                      onChange={(e) => onStatusChange(f.id, e.target.value as Status)}
                      style={{ background: 'var(--surface-2)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: 6, padding: '5px 8px', font: 'inherit', fontSize: 12 }}
                    >
                      {ALL_STATUSES.map((s) => (
                        <option key={s} value={s}>{STATUS_LABELS[s]}</option>
                      ))}
                    </select>
                    <div className="muted mono-small">seen {new Date(f.lastSeen).toLocaleDateString()}</div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
    </div>
  )
}
