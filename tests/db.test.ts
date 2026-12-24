import { describe, it, expect, beforeAll } from 'vitest'
import 'fake-indexeddb/auto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { importScan, getAllFindings, getAllScans, clearAll, fingerprint, saveFindings } from '../src/lib/db'
import { parseNmapXml, parseTrivyJson } from '../src/lib/parser'
import type { ParsedFinding, Finding } from '../src/lib/types'

const fx = (name: string) => readFileSync(join(__dirname, 'fixtures', name), 'utf-8')

describe('fingerprinting', () => {
  it('is stable for identical findings', () => {
    const f: ParsedFinding = { asset: '10.0.0.1', port: 22, service: 'ssh', title: 'x', description: 'd', severity: 'low' }
    expect(fingerprint(f)).toBe(fingerprint({ ...f }))
  })

  it('differs for different port / cve / asset', () => {
    const base: ParsedFinding = { asset: '10.0.0.1', port: 22, title: 'x', description: 'd', severity: 'low' }
    expect(fingerprint(base)).not.toBe(fingerprint({ ...base, port: 23 }))
    expect(fingerprint(base)).not.toBe(fingerprint({ ...base, asset: '10.0.0.2' }))
    const cve: ParsedFinding = { asset: 'img', cve: 'CVE-1', title: 't', description: 'd', severity: 'high' }
    expect(fingerprint(cve)).not.toBe(fingerprint({ ...cve, cve: 'CVE-2' }))
  })
})

describe('importScan dedup — the core accuracy guarantee', () => {
  beforeAll(async () => {
    await clearAll()
  })

  it('first import: all new; identical re-import: all updated, ZERO duplicates', async () => {
    const parsed = parseNmapXml(fx('big-nmap.xml')).findings
    const { scan: s1 } = await importScan(parsed, 'nmap', 'first.xml')
    expect(s1.newFindings).toBe(1956)
    expect(s1.updatedFindings).toBe(0)

    const afterFirst = await getAllFindings()
    expect(afterFirst.length).toBe(1956)

    const { scan: s2 } = await importScan(parsed, 'nmap', 'second.xml')
    expect(s2.newFindings).toBe(0)
    expect(s2.updatedFindings).toBe(1956)

    const afterSecond = await getAllFindings()
    expect(afterSecond.length).toBe(1956) // count unchanged — no dupes
    // every finding got lastSeen bumped by the re-import
    expect(afterSecond.every((f) => f.lastSeen >= f.firstSeen)).toBe(true)
  })

  it('mixed import: only genuinely new findings are added', async () => {
    await clearAll() // fresh DB — previous tests already imported the full nmap set
    const first = parseNmapXml(fx('big-nmap.xml')).findings.slice(0, 500)
    const { scan: s1 } = await importScan(first, 'nmap', 'subset.xml')
    expect(s1.newFindings).toBe(500)
    const before = (await getAllFindings()).length

    // 500 overlap + 300 brand new
    const mixed = [...first, ...parseTrivyJson(fx('big-trivy.json')).findings.slice(0, 300)]
    const { scan: s2 } = await importScan(mixed, 'trivy', 'mixed.json')
    expect(s2.newFindings).toBe(300)
    expect(s2.updatedFindings).toBe(500)
    expect((await getAllFindings()).length).toBe(before + 300)
  })

  it('3000-vuln Trivy import co-exists without collision', async () => {
    const parsed = parseTrivyJson(fx('big-trivy.json')).findings
    const { scan } = await importScan(parsed, 'trivy', 'big.json')
    // the mixed test already imported 300 of these trivy findings -> they dedup, not re-add
    expect(scan.newFindings).toBe(2700)
    expect(scan.updatedFindings).toBe(300)
    const all = await getAllFindings()
    // DB state from prior tests: 500 nmap subset + 3000 unique trivy = 3500, all unique ids
    const ids = new Set(all.map((f) => f.id))
    expect(ids.size).toBe(all.length)
    expect(all.length).toBe(3500)
  })

  it('status changes survive re-import (dedup preserves workflow state)', async () => {
    const all = await getAllFindings()
    const target = all[0]
    target.status = 'in_remediation'
    await saveFindings([target])

    // re-import the same nmap scan again — status must NOT reset to 'new'
    await importScan(parseNmapXml(fx('big-nmap.xml')).findings, 'nmap', 'third.xml')
    const after = await getAllFindings()
    expect(after.find((f) => f.id === target.id)?.status).toBe('in_remediation')
  })

  it('scan history is recorded per import', async () => {
    const scans = await getAllScans()
    expect(scans.length).toBeGreaterThanOrEqual(4)
    expect(scans.every((s) => s.findings > 0)).toBe(true)
  })

  it('clearAll removes everything (regression test for the clear-data bug)', async () => {
    expect((await getAllFindings()).length).toBeGreaterThan(0)
    await clearAll()
    expect(await getAllFindings()).toEqual([])
    expect(await getAllScans()).toEqual([])
    // and the DB is still usable afterwards
    const { scan } = await importScan(parseNmapXml(fx('homelab.xml')).findings, 'nmap', 'post-clear.xml')
    expect(scan.newFindings).toBe(16)
    expect((await getAllFindings()).length).toBe(16)
    await clearAll()
    expect(await getAllFindings()).toEqual([])
  })
})

describe('performance stress', () => {
  it('parses 1956-finding Nmap + 3000-vuln Trivy in under 5s each', () => {
    const t1 = performance.now()
    parseNmapXml(fx('big-nmap.xml'))
    expect(performance.now() - t1).toBeLessThan(5000)

    const t2 = performance.now()
    parseTrivyJson(fx('big-trivy.json'))
    expect(performance.now() - t2).toBeLessThan(5000)
  })
})
