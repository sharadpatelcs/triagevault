import { describe, it, expect, beforeAll } from 'vitest'
import 'fake-indexeddb/auto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { buildKevMap, parseEpssResponse } from '../src/lib/enrich'
import { slaInfo, slaSummary, DEFAULT_SLA, loadSlaPolicy, saveSlaPolicy } from '../src/lib/sla'
import { importScan, clearAll, getSnapshots } from '../src/lib/db'
import { parseNmapXml } from '../src/lib/parser'
import { seedDemoTrend } from '../src/lib/demo'
import type { Finding, SlaPolicy } from '../src/lib/types'

const fx = (name: string) => readFileSync(join(__dirname, 'fixtures', name), 'utf-8')

const mkFinding = (over: Partial<Finding>): Finding => ({
  id: 'x', asset: 'a', title: 't', description: 'd', severity: 'high',
  source: 'demo', status: 'new', firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(),
  ...over,
})

describe('KEV snapshot parsing', () => {
  it('builds a cve -> dateAdded map from the shipped snapshot format', () => {
    const kev = buildKevMap({
      fetched: '2026-12-24T00:00:00Z',
      vulns: [{ cve: 'CVE-2021-44228', added: '2021-12-10' }, { cve: 'CVE-2011-2523', added: '2021-11-03' }],
    })
    expect(Object.keys(kev.map).length).toBe(2)
    expect(kev.map['CVE-2021-44228']).toBe('2021-12-10')
    expect(kev.fetchedAt).toBe('2026-12-24T00:00:00Z')
  })

  it('the shipped public/kev.json parses and is substantial', () => {
    const raw = JSON.parse(readFileSync(join(__dirname, '..', 'public', 'kev.json'), 'utf-8'))
    const kev = buildKevMap(raw)
    expect(Object.keys(kev.map).length).toBeGreaterThan(1000)
    // spot-check famous entries
    expect(kev.map['CVE-2021-44228']).toBeTruthy() // Log4Shell
  })
})

describe('EPSS response parsing', () => {
  it('parses FIRST bulk API shape and coerces scores to numbers', () => {
    const out = parseEpssResponse({
      data: [
        { cve: 'CVE-2021-44228', epss: '0.999990000', percentile: '1.0', date: '2026-12-24' },
        { cve: 'CVE-2011-2523', epss: '0.976750000', date: '2026-12-24' },
        { cve: 'CVE-BAD' }, // missing epss -> skipped
      ],
    })
    expect(out['CVE-2021-44228'].epss).toBeCloseTo(0.99999)
    expect(out['CVE-2011-2523'].date).toBe('2026-12-24')
    expect(out['CVE-BAD']).toBeUndefined()
  })
})

describe('SLA engine', () => {
  const policy: SlaPolicy = { critical: 15, high: 30, medium: 60, low: 90, info: 0 }

  it('overdue when deadline passed', () => {
    const f = mkFinding({ severity: 'critical', firstSeen: new Date(Date.now() - 20 * 86400000).toISOString() })
    expect(slaInfo(f, policy).state).toBe('overdue')
    expect(slaInfo(f, policy).daysLeft).toBeLessThan(0)
  })

  it('due soon within 7 days, on track beyond', () => {
    const soon = mkFinding({ severity: 'critical', firstSeen: new Date(Date.now() - 11 * 86400000).toISOString() })
    expect(slaInfo(soon, policy).state).toBe('due_soon')
    const fine = mkFinding({ severity: 'critical', firstSeen: new Date().toISOString() })
    expect(slaInfo(fine, policy).state).toBe('on_track')
  })

  it('settled findings and info severity have no SLA', () => {
    const done = mkFinding({ status: 'closed', firstSeen: new Date(Date.now() - 400 * 86400000).toISOString() })
    expect(slaInfo(done, policy).state).toBe('none')
    const accepted = mkFinding({ status: 'risk_accepted' })
    expect(slaInfo(accepted, policy).state).toBe('none')
    const info = mkFinding({ severity: 'info' })
    expect(slaInfo(info, policy).state).toBe('none')
  })

  it('summary counts only actionable findings', () => {
    const findings = [
      mkFinding({ id: '1', severity: 'critical', firstSeen: new Date(Date.now() - 20 * 86400000).toISOString() }),
      mkFinding({ id: '2', severity: 'high', firstSeen: new Date(Date.now() - 28 * 86400000).toISOString() }),
      mkFinding({ id: '3', severity: 'low', firstSeen: new Date().toISOString() }),
      mkFinding({ id: '4', severity: 'high', status: 'closed' }),
    ]
    const s = slaSummary(findings, policy)
    expect(s.overdue).toBe(1)
    expect(s.dueSoon).toBe(1)
    expect(s.onTrack).toBe(1)
  })

  it('default policy loads and persists', async () => {
    await clearAll()
    expect(await loadSlaPolicy()).toEqual(DEFAULT_SLA)
    const custom: SlaPolicy = { critical: 7, high: 14, medium: 30, low: 60, info: 0 }
    await saveSlaPolicy(custom)
    expect(await loadSlaPolicy()).toEqual(custom)
  })
})

describe('trend snapshots', () => {
  beforeAll(async () => {
    await clearAll()
  })

  it('every import writes a snapshot with correct open-by-severity counts', async () => {
    const parsed = parseNmapXml(fx('homelab.xml')).findings
    await importScan(parsed, 'nmap', 'snap-test.xml')

    const snaps = await getSnapshots()
    expect(snaps.length).toBe(1)
    const total = Object.values(snaps[0].counts).reduce((a, b) => a + b, 0)
    expect(snaps[0].total).toBe(total)
    expect(snaps[0].total).toBe(16) // all 16 imported findings are open (status new)
    expect(snaps[0].counts.critical + snaps[0].counts.high).toBeGreaterThanOrEqual(0)
  })

  it('snapshots accumulate across imports, sorted by date', async () => {
    await importScan(parseNmapXml(fx('homelab.xml')).findings, 'nmap', 'snap-test-2.xml')
    const snaps = await getSnapshots()
    expect(snaps.length).toBe(2)
    const dates = snaps.map((s) => s.date)
    expect([...dates].sort()).toEqual(dates)
  })

  it('demo trend seed back-fills 8 weeks ending at current counts', () => {
    const current = { critical: 2, high: 3, medium: 4, low: 2, info: 3 }
    const snaps = seedDemoTrend(current)
    expect(snaps.length).toBe(8)
    expect(snaps[snaps.length - 1].counts).toEqual(current)
    expect(snaps[0].total).toBeLessThanOrEqual(snaps[snaps.length - 1].total)
  })
})
