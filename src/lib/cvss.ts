import type { Severity } from './types'

export function severityFromScore(score?: number): Severity {
  if (score == null) return 'info'
  if (score >= 9.0) return 'critical'
  if (score >= 7.0) return 'high'
  if (score >= 4.0) return 'medium'
  if (score > 0) return 'low'
  return 'info'
}

export function severityFromWord(word?: string): Severity {
  switch ((word ?? '').toUpperCase()) {
    case 'CRITICAL': return 'critical'
    case 'HIGH': return 'high'
    case 'MODERATE':
    case 'MEDIUM': return 'medium'
    case 'LOW': return 'low'
    default: return 'info'
  }
}

/** Risk heuristic for exposed services found by Nmap (no CVE data available). */
const RISKY_SERVICES = ['http', 'https-alt', 'ftp', 'telnet', 'smb', 'microsoft-ds', 'mysql', 'ms-sql', 'vnc', 'rdp', 'redis']

export function severityForService(service: string, hasVersion: boolean): Severity {
  const s = service.toLowerCase()
  if (RISKY_SERVICES.some((r) => s.includes(r))) return 'low'
  if (hasVersion) return 'low'
  return 'info'
}

export const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#38bdf8',
  info: '#64748b',
}
