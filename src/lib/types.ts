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
