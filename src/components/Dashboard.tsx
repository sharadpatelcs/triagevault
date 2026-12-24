import type { Finding, Scan, Severity, Snapshot, SlaPolicy } from '../lib/types'
import { SEVERITY_ORDER, STATUS_LABELS, OPEN_STATUSES } from '../lib/types'
import { SEVERITY_COLORS } from '../lib/cvss'
import { slaSummary, slaInfo, type SlaSummary } from '../lib/sla'
import type { KevCache } from '../lib/enrich'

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

const STATUS_FLOW = ['new', 'triaged', 'in_remediation', 'verified', 'closed', 'risk_accepted'] as const

/** Stacked-area trend of open findings across import snapshots. */
function TrendChart({ snapshots }: { snapshots: Snapshot[] }) {
  if (snapshots.length < 2) {
    return <p className="muted">Import at least two scans to build a trend.</p>
  }
  const W = 560, H = 180, PAD_L = 30, PAD_B = 22
  const innerW = W - PAD_L - 8, innerH = H - PAD_B - 8
  const maxTotal = Math.max(1, ...snapshots.map((s) => s.total))
  const x = (i: number) => PAD_L + (i / (snapshots.length - 1)) * innerW
  const y = (v: number) => 8 + innerH - (v / maxTotal) * innerH

  // cumulative layers, bottom-up: info -> low -> medium -> high -> critical
  const layers: Array<{ sev: Severity; tops: number[] }> = []
  let running = snapshots.map(() => 0)
  for (const sev of [...SEVERITY_ORDER].reverse()) {
    running = running.map((acc, i) => acc + snapshots[i].counts[sev])
    layers.push({ sev, tops: [...running] })
  }

  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', height: 'auto' }}>
      {layers.map((layer, li) => {
        const bottom = li === 0 ? snapshots.map(() => 0) : layers[li - 1].tops
        const pts = [
          ...layer.tops.map((v, i) => `${x(i)},${y(v)}`),
          ...bottom.map((v, i) => `${x(bottom.length - 1 - i)},${y(bottom[bottom.length - 1 - i])}`),
        ].join(' ')
        return <polygon key={layer.sev} points={pts} fill={SEVERITY_COLORS[layer.sev]} opacity={0.75} />
      })}
      <text x={PAD_L - 6} y={y(maxTotal) + 4} textAnchor="end" fontSize="10" fill="var(--muted)">{maxTotal}</text>
      <text x={PAD_L - 6} y={y(0) + 4} textAnchor="end" fontSize="10" fill="var(--muted)">0</text>
      <text x={PAD_L} y={H - 6} fontSize="10" fill="var(--muted)">{new Date(snapshots[0].date).toLocaleDateString()}</text>
      <text x={W - 8} y={H - 6} textAnchor="end" fontSize="10" fill="var(--muted)">{new Date(snapshots[snapshots.length - 1].date).toLocaleDateString()}</text>
    </svg>
  )
}

export default function Dashboard({
  findings, scans, snapshots, policy, kevCache, onPolicyChange,
}: {
  findings: Finding[]
  scans: Scan[]
  snapshots: Snapshot[]
  policy: SlaPolicy
  kevCache: KevCache | undefined
  onPolicyChange: (p: SlaPolicy) => void
}) {
  const open = findings.filter((f) => OPEN_STATUSES.includes(f.status))
  const bySeverity = (list: Finding[]) =>
    Object.fromEntries(SEVERITY_ORDER.map((s) => [s, list.filter((f) => f.severity === s).length])) as Record<Severity, number>

  const openSev = bySeverity(open)
  const maxSev = Math.max(1, ...SEVERITY_ORDER.map((s) => openSev[s]))
  const kevOpen = open.filter((f) => f.kev)
  const sla: SlaSummary = slaSummary(findings, policy)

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
            <span className="num" style={{ color: 'var(--critical)' }}>{kevOpen.length}</span>
            <span className="label">Open · exploited in wild (KEV)</span>
          </div>
        </div>
      </div>

      <div className="card">
        <h2>Open findings over time</h2>
        <TrendChart snapshots={snapshots} />
        <div className="controls" style={{ gap: 14, marginTop: 6 }}>
          {[...SEVERITY_ORDER].reverse().map((s) => (
            <span key={s} className="mono-small" style={{ color: SEVERITY_COLORS[s] }}>■ {s}</span>
          ))}
          <span className="muted mono-small" style={{ marginLeft: 'auto' }}>{snapshots.length} snapshots (one per import)</span>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2>SLA status</h2>
          <div className="grid-3">
            <div className="stat">
              <span className="num" style={{ color: 'var(--critical)' }}>{sla.overdue}</span>
              <span className="label">Overdue</span>
            </div>
            <div className="stat">
              <span className="num" style={{ color: 'var(--medium)' }}>{sla.dueSoon}</span>
              <span className="label">Due ≤7d</span>
            </div>
            <div className="stat">
              <span className="num" style={{ color: '#22c55e' }}>{sla.onTrack}</span>
              <span className="label">On track</span>
            </div>
          </div>
          <h2 style={{ marginTop: 18 }}>Policy (days to remediate)</h2>
          <div className="controls">
            {(['critical', 'high', 'medium', 'low'] as const).map((sev) => (
              <label key={sev} className="mono-small" style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                {sev}
                <select
                  value={policy[sev]}
                  onChange={(e) => onPolicyChange({ ...policy, [sev]: Number(e.target.value) })}
                  style={{ background: 'var(--surface-2)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: 6, padding: '4px 6px', font: 'inherit' }}
                >
                  {[0, 7, 15, 30, 60, 90, 180].map((d) => (
                    <option key={d} value={d}>{d === 0 ? 'off' : `${d}d`}</option>
                  ))}
                </select>
              </label>
            ))}
          </div>
          <p className="muted mono-small">info findings carry no SLA · counted against first-seen date</p>
        </div>

        <div className="card">
          <h2>Open findings by severity</h2>
          {SEVERITY_ORDER.map((s) => (
            <Bar key={s} label={s} value={openSev[s]} max={maxSev} color={SEVERITY_COLORS[s]} />
          ))}
          <h2 style={{ marginTop: 18 }}>Threat intel</h2>
          <p className="mono-small">
            KEV snapshot: {kevCache ? `${Object.keys(kevCache.map).length} CVEs · updated ${new Date(kevCache.fetchedAt).toLocaleDateString()}` : 'not loaded'}
          </p>
          <p className="muted mono-small">
            Prioritization combines CVSS, CISA KEV (known exploitation) and FIRST EPSS (exploitation probability). Update from the Import tab.
          </p>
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

export { slaInfo }
