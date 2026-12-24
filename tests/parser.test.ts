import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  parseNmapXml,
  parseTrivyJson,
  detectAndParse,
} from '../src/lib/parser'
import { severityFromScore, severityFromWord } from '../src/lib/cvss'
import type { Severity } from '../src/lib/types'

const fx = (name: string) => readFileSync(join(__dirname, 'fixtures', name), 'utf-8')

describe('severity banding (CVSS v3)', () => {
  it('maps score bands correctly', () => {
    expect(severityFromScore(9.8)).toBe('critical')
    expect(severityFromScore(9.0)).toBe('critical')
    expect(severityFromScore(8.9)).toBe('high')
    expect(severityFromScore(7.0)).toBe('high')
    expect(severityFromScore(6.9)).toBe('medium')
    expect(severityFromScore(4.0)).toBe('medium')
    expect(severityFromScore(3.9)).toBe('low')
    expect(severityFromScore(0.1)).toBe('low')
    expect(severityFromScore(0)).toBe('info')
    expect(severityFromScore(undefined)).toBe('info')
  })

  it('maps trivy severity words incl. MODERATE alias', () => {
    expect(severityFromWord('CRITICAL')).toBe('critical')
    expect(severityFromWord('high')).toBe('high')
    expect(severityFromWord('MODERATE')).toBe('medium')
    expect(severityFromWord('LOW')).toBe('low')
    expect(severityFromWord('UNKNOWN')).toBe('info')
  })
})

describe('Nmap XML parser — accuracy', () => {
  const big = fx('big-nmap.xml')

  it('finds EXACTLY the number of open ports in the file (no more, no less)', () => {
    const openStateCount = (big.match(/<state state="open"\/>/g) ?? []).length
    const result = parseNmapXml(big)
    // open-port findings + NSE script findings
    const serviceFindings = result.findings.filter((f) => f.title.startsWith('Exposed service'))
    const scriptFindings = result.findings.filter((f) => f.title.startsWith('NSE script'))
    expect(serviceFindings.length).toBe(openStateCount)
    expect(scriptFindings.length).toBe(581)
    expect(result.findings.length).toBe(openStateCount + 581)
  })

  it('parses all 300 hosts as assets', () => {
    const result = parseNmapXml(big)
    expect(result.assets.length).toBe(300)
    expect(new Set(result.assets).size).toBe(300)
  })

  it('attaches hostname, port, protocol and banner to every service finding', () => {
    const result = parseNmapXml(big)
    for (const f of result.findings.filter((x) => x.title.startsWith('Exposed service'))) {
      expect(f.asset).toMatch(/^10\.\d+\.\d+\.\d+$/)
      expect(f.hostname).toMatch(/^host\d+\.lab$/)
      expect(f.port).toBeGreaterThan(0)
      expect(f.protocol).toBe('tcp')
      expect(f.service).toBeTruthy()
      expect(f.title).toContain(`${f.port}/tcp`)
    }
  })

  it('applies NSE script severity: vuln* scripts medium, others info', () => {
    const result = parseNmapXml(big)
    const mediums = result.findings.filter(
      (f) => f.title.startsWith('NSE script') && f.severity === ('medium' as Severity),
    )
    const infos = result.findings.filter(
      (f) => f.title.startsWith('NSE script') && f.severity === ('info' as Severity),
    )
    expect(mediums.length).toBe(395) // vulners + smb-vuln-* counts from fixture
    expect(infos.length).toBe(186) // http-title
  })

  it('every real homelab finding is well-formed', () => {
    const result = parseNmapXml(fx('homelab.xml'))
    expect(result.findings.length).toBe(16)
    expect(result.assets.length).toBe(6)
    for (const f of result.findings) {
      expect(['critical', 'high', 'medium', 'low', 'info']).toContain(f.severity)
      expect(f.title.length).toBeGreaterThan(5)
      expect(f.description.length).toBeGreaterThan(5)
      expect(f.asset).toMatch(/^\d+\.\d+\.\d+\.\d+$/)
    }
    // known facts from the actual scan
    const ssh = result.findings.find((f) => f.service === 'ssh')
    expect(ssh?.title).toContain('OpenSSH')
    const busybox = result.findings.find((f) => f.title.includes('BusyBox'))
    expect(busybox?.severity).toBe('low')
  })

  it('skips closed/filtered ports', () => {
    const result = parseNmapXml(fx('homelab.xml'))
    // homelab.xml has 53/80/81/443/5678/8000/8080 filtered on the Pi — none may appear
    const filtered = [1120, 80, 81, 443, 5678, 8000, 8080]
    const portsSeen = new Set(result.findings.map((f) => f.port))
    for (const p of filtered) {
      if (p === 53 || p === 80) continue // open on the router (.1)
      // .7's filtered ports must not appear for asset 192.168.1.7
      const onPi = result.findings.filter((f) => f.asset === '192.168.1.7').map((f) => f.port)
      expect(onPi).not.toContain(p)
    }
    expect(portsSeen.size).toBeGreaterThan(0)
  })

  it('rejects malformed XML with a clear error', () => {
    expect(() => parseNmapXml(fx('bad.xml'))).toThrow(/Invalid Nmap XML/)
  })
})

describe('Trivy JSON parser — accuracy', () => {
  const big = fx('big-trivy.json')

  it('finds EXACTLY the number of vulnerabilities in the file', () => {
    const data = JSON.parse(big)
    const truth = data.Results.reduce((n: number, r: { Vulnerabilities?: unknown[] }) => n + (r.Vulnerabilities?.length ?? 0), 0)
    const result = parseTrivyJson(big)
    expect(result.findings.length).toBe(truth)
    expect(result.findings.length).toBe(3000)
    expect(result.assets.length).toBe(5)
  })

  it('CVSS band overrides the severity word', () => {
    const data = JSON.parse(fx('big-trivy.json'))
    const result = parseTrivyJson(big)
    // for every vuln, the parser's severity must equal severityFromScore(nvd V3Score)
    const truthMap = new Map<string, number>()
    for (const r of data.Results) {
      for (const v of r.Vulnerabilities) truthMap.set(v.VulnerabilityID, v.CVSS.nvd.V3Score)
    }
    for (const f of result.findings) {
      expect(f.cve).toBeTruthy()
      const score = truthMap.get(f.cve!)
      expect(f.cvss).toBe(score)
      expect(f.severity).toBe(severityFromScore(score))
    }
  })

  it('falls back to severity word when CVSS is missing', () => {
    const json = JSON.stringify({
      Results: [{ Target: 'img', Vulnerabilities: [
        { VulnerabilityID: 'CVE-A', PkgName: 'p', Severity: 'HIGH' },
        { VulnerabilityID: 'CVE-B', PkgName: 'p', Severity: 'CRITICAL', CVSS: { nvd: { V3Score: 9.1 } } },
      ]}],
    })
    const result = parseTrivyJson(json)
    expect(result.findings[0].severity).toBe('high')
    expect(result.findings[0].cvss).toBeUndefined()
    expect(result.findings[1].severity).toBe('critical')
  })

  it('includes fix version info in description', () => {
    const result = parseTrivyJson(big)
    expect(result.findings[0].description).toContain('2.0.0')
  })
})

describe('format detection', () => {
  it('routes XML and JSON correctly', () => {
    expect(detectAndParse('a.xml', fx('homelab.xml')).source).toBe('nmap')
    expect(detectAndParse('b.json', fx('big-trivy.json')).source).toBe('trivy')
  })

  it('rejects unknown formats with a helpful error', () => {
    expect(() => detectAndParse('c.txt', fx('garbage.txt'))).toThrow(/Cannot detect format/)
  })
})
