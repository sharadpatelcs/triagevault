import type { Finding, SlaPolicy } from './types'
import { slaInfo } from './sla'

function csvCell(v: unknown): string {
  const s = String(v ?? '')
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

export function findingsToCsv(findings: Finding[], policy?: SlaPolicy): string {
  const header = [
    'asset', 'hostname', 'port', 'service', 'package', 'cve', 'title', 'severity', 'cvss',
    'kev', 'kev_date_added', 'epss', 'status', 'sla_state', 'sla_due', 'first_seen', 'last_seen', 'description',
  ]
  const rows = findings.map((f) => {
    const sla = policy ? slaInfo(f, policy) : { state: 'none' as const, dueDate: null }
    return [
      f.asset, f.hostname ?? '', f.port ?? '', f.service ?? '', f.package ?? '', f.cve ?? '',
      f.title, f.severity, f.cvss ?? '', f.kev ? 'yes' : 'no', f.kevAdded ?? '', f.epss ?? '',
      f.status, sla.state, sla.dueDate ?? '', f.firstSeen, f.lastSeen, f.description,
    ].map(csvCell).join(',')
  })
  return [header.join(','), ...rows].join('\n')
}

export function downloadCsv(findings: Finding[], policy?: SlaPolicy): void {
  const blob = new Blob([findingsToCsv(findings, policy)], { type: 'text/csv' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `triagevault-report-${new Date().toISOString().slice(0, 10)}.csv`
  a.click()
  URL.revokeObjectURL(url)
}
