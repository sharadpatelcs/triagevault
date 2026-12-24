import type { Finding } from './types'

function csvCell(v: unknown): string {
  const s = String(v ?? '')
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

export function findingsToCsv(findings: Finding[]): string {
  const header = ['asset', 'hostname', 'port', 'service', 'package', 'cve', 'title', 'severity', 'cvss', 'status', 'first_seen', 'last_seen', 'description']
  const rows = findings.map((f) =>
    [f.asset, f.hostname ?? '', f.port ?? '', f.service ?? '', f.package ?? '', f.cve ?? '', f.title, f.severity, f.cvss ?? '', f.status, f.firstSeen, f.lastSeen, f.description]
      .map(csvCell)
      .join(','),
  )
  return [header.join(','), ...rows].join('\n')
}

export function downloadCsv(findings: Finding[]): void {
  const blob = new Blob([findingsToCsv(findings)], { type: 'text/csv' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `triagevault-report-${new Date().toISOString().slice(0, 10)}.csv`
  a.click()
  URL.revokeObjectURL(url)
}
