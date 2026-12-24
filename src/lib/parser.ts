import type { ParsedFinding } from './types'
import { severityFromScore, severityFromWord, severityForService } from './cvss'

export interface ParseResult {
  source: 'nmap' | 'trivy'
  findings: ParsedFinding[]
  assets: string[]
}

export function detectAndParse(fileName: string, text: string): ParseResult {
  const trimmed = text.trimStart()
  if (trimmed.startsWith('<')) return { ...parseNmapXml(text), source: 'nmap' }
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return { ...parseTrivyJson(text), source: 'trivy' }
  }
  throw new Error(`Cannot detect format of "${fileName}" — expected Nmap XML or Trivy JSON`)
}

/** Parse Nmap XML (-oX / -oA output): open ports, service banners, NSE script results. */
export function parseNmapXml(text: string): { findings: ParsedFinding[]; assets: string[] } {
  const doc = new DOMParser().parseFromString(text, 'application/xml')
  if (doc.querySelector('parsererror')) throw new Error('Invalid Nmap XML')

  const findings: ParsedFinding[] = []
  const assets: string[] = []

  for (const host of Array.from(doc.getElementsByTagName('host'))) {
    const asset = host.getElementsByTagName('address')[0]?.getAttribute('addr') ?? 'unknown'
    const hostname = host.querySelector('hostnames > hostname')?.getAttribute('name') ?? undefined
    assets.push(hostname || asset)

    for (const portEl of Array.from(host.querySelectorAll('ports > port'))) {
      const stateEl = portEl.querySelector('state')
      if (stateEl?.getAttribute('state') !== 'open') continue

      const port = Number(portEl.getAttribute('portid'))
      const protocol = portEl.getAttribute('protocol') ?? 'tcp'
      const svcEl = portEl.querySelector('service')
      const service = svcEl?.getAttribute('name') || 'unknown'
      const product = svcEl?.getAttribute('product') ?? ''
      const version = svcEl?.getAttribute('version') ?? ''
      const banner = [product, version].filter(Boolean).join(' ')

      findings.push({
        asset,
        hostname,
        port,
        protocol,
        service,
        title: `Exposed service: ${service} on ${port}/${protocol}${banner ? ` (${banner})` : ''}`,
        description: banner
          ? `Port ${port}/${protocol} is open running ${service}. Detected software: ${banner}. Verify this exposure is intended and patched.`
          : `Port ${port}/${protocol} is open running ${service}. Verify this exposure is intended.`,
        severity: severityForService(service, Boolean(banner)),
      })

      // NSE script output (e.g. vulners, smb-vuln-*, http-title)
      for (const script of Array.from(portEl.querySelectorAll('script'))) {
        const id = script.getAttribute('id') ?? 'script'
        const output = (script.getAttribute('output') ?? '').trim()
        if (!output) continue
        findings.push({
          asset,
          hostname,
          port,
          protocol,
          service,
          title: `NSE script result (${id}) on ${port}/${protocol}`,
          description: output.slice(0, 500),
          severity: id.startsWith('vuln') || id === 'vulners' ? 'medium' : 'info',
        })
      }
    }
  }

  return { findings, assets }
}

interface TrivyVuln {
  VulnerabilityID?: string
  PkgName?: string
  InstalledVersion?: string
  FixedVersion?: string
  Title?: string
  Description?: string
  Severity?: string
  CVSS?: Record<string, { V3Score?: number; V3Vector?: string }>
  CvssMetrics?: { V3Score?: number }
}

/** Parse Trivy JSON output (`trivy image/fs --format json`). */
export function parseTrivyJson(text: string): { findings: ParsedFinding[]; assets: string[] } {
  const data = JSON.parse(text) as { Results?: Array<{ Target?: string; Vulnerabilities?: TrivyVuln[] }> }
  const findings: ParsedFinding[] = []
  const assets: string[] = []

  for (const result of data.Results ?? []) {
    const target = result.Target ?? 'unknown'
    assets.push(target)

    for (const v of result.Vulnerabilities ?? []) {
      const cvss =
        v.CVSS?.nvd?.V3Score ??
        v.CVSS?.redhat?.V3Score ??
        v.CVSS?.github?.V3Score ??
        v.CvssMetrics?.V3Score
      const severity = severityFromWord(v.Severity)
      const scoreSeverity = severityFromScore(cvss)
      // trust the CVSS band when both exist; fall back to Trivy's word
      const finalSeverity: ParsedFinding['severity'] = cvss != null ? scoreSeverity : severity

      findings.push({
        asset: target,
        package: v.PkgName,
        title: v.Title || `${v.VulnerabilityID ?? 'Vulnerability'} in ${v.PkgName ?? 'package'}`,
        description:
          (v.Description ?? '').slice(0, 500) +
          (v.FixedVersion ? ` — fix available: ${v.FixedVersion} (installed: ${v.InstalledVersion ?? '?'})` : ''),
        severity: finalSeverity,
        cvss,
        cve: v.VulnerabilityID,
      })
    }
  }

  return { findings, assets }
}
