export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type Status = 'new' | 'triaged' | 'in_remediation' | 'verified' | 'closed' | 'risk_accepted'

export const STATUS_LABELS: Record<Status, string> = {
  new: 'New',
  triaged: 'Triaged',
  in_remediation: 'In Remediation',
  verified: 'Verified Fixed',
  closed: 'Closed',
  risk_accepted: 'Risk Accepted',
}

export const OPEN_STATUSES: Status[] = ['new', 'triaged', 'in_remediation']
export const SETTLED_STATUSES: Status[] = ['verified', 'closed', 'risk_accepted']

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export interface Finding {
  /** stable fingerprint — re-importing a scan updates this finding instead of duplicating */
  id: string
  asset: string
  hostname?: string
  port?: number
  protocol?: string
  service?: string
  package?: string
  title: string
  description: string
  severity: Severity
  cvss?: number
  cve?: string
  source: 'nmap' | 'trivy' | 'demo'
  status: Status
  firstSeen: string
  lastSeen: string
  scanId: string
  /** threat-intel enrichment */
  kev?: boolean
  kevAdded?: string
  epss?: number
  epssDate?: string
}

export interface Scan {
  id: string
  source: Finding['source']
  fileName: string
  importedAt: string
  assets: number
  findings: number
  newFindings: number
  updatedFindings: number
}

/** point-in-time count of OPEN findings, taken on every import */
export interface Snapshot {
  date: string
  counts: Record<Severity, number>
  total: number
}

/** SLA deadlines in days per severity; 0 = no SLA */
export interface SlaPolicy {
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface ParsedFinding {
  asset: string
  hostname?: string
  port?: number
  protocol?: string
  service?: string
  package?: string
  title: string
  description: string
  severity: Severity
  cvss?: number
  cve?: string
}
