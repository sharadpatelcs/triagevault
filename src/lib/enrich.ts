import type { Finding } from './types'
import { getSetting, setSetting, saveFindings } from './db'

const EPSS_URL = 'https://api.first.org/data/v1/epss'
const KEV_REFRESH_DAYS = 7
const DAY_MS = 86_400_000

export interface KevCache {
  map: Record<string, string> // cve -> dateAdded
  fetchedAt: string
}

/** Parse the minified KEV snapshot shipped at /kev.json ({ fetched, vulns: [{cve, added}] }). */
export function buildKevMap(json: { fetched?: string; vulns?: Array<{ cve?: string; added?: string }> }): KevCache {
  const map: Record<string, string> = {}
  for (const v of json.vulns ?? []) {
    if (v.cve) map[v.cve] = v.added ?? ''
  }
  return { map, fetchedAt: json.fetched ?? new Date().toISOString() }
}

export interface EpssEntry { epss: number; date: string }

/** Parse a FIRST EPSS bulk API response into { cve -> { epss, date } }. */
export function parseEpssResponse(json: { data?: Array<{ cve?: string; epss?: string; date?: string }> }): Record<string, EpssEntry> {
  const out: Record<string, EpssEntry> = {}
  for (const row of json.data ?? []) {
    if (row.cve && row.epss != null) {
      const score = Number(row.epss)
      if (!Number.isNaN(score)) out[row.cve] = { epss: score, date: row.date ?? '' }
    }
  }
  return out
}

function isFresh(cache: KevCache | undefined): boolean {
  if (!cache?.fetchedAt) return false
  return Date.now() - new Date(cache.fetchedAt).getTime() < KEV_REFRESH_DAYS * DAY_MS
}

/**
 * Load the KEV map — same-origin snapshot, cached in IndexedDB, refreshed at
 * most weekly (or immediately with force). No external network call at runtime.
 */
export async function loadKevMap(force = false): Promise<KevCache> {
  const cached = await getSetting<KevCache>('kevMap')
  if (!force && isFresh(cached)) return cached!

  const res = await fetch(`${import.meta.env.BASE_URL}kev.json`, { cache: 'no-cache' })
  if (!res.ok) throw new Error(`KEV snapshot fetch failed: HTTP ${res.status}`)
  const fresh = buildKevMap(await res.json())
  await setSetting('kevMap', fresh)
  return fresh
}

export interface EnrichResult {
  kevTotal: number
  epssUpdated: number
  epssError?: string
}

/**
 * Enrich findings in place and persist: stamp KEV flags from the snapshot and
 * fetch EPSS scores (batches of 100) for CVEs that don't have one yet.
 */
export async function enrichFindings(findings: Finding[], force = false): Promise<EnrichResult> {
  const kev = await loadKevMap(force)

  const withCve = findings.filter((f) => f.cve)
  const needEpss = force ? withCve : withCve.filter((f) => f.epss == null)
  let epssUpdated = 0
  let epssError: string | undefined

  const epssByCve: Record<string, EpssEntry> = {}
  for (let i = 0; i < needEpss.length; i += 100) {
    const batch = needEpss.slice(i, i + 100).map((f) => f.cve!)
    try {
      const res = await fetch(`${EPSS_URL}?cve=${batch.join(',')}`)
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      Object.assign(epssByCve, parseEpssResponse(await res.json()))
    } catch (err) {
      epssError = `EPSS fetch failed (${err instanceof Error ? err.message : String(err)}) — scores cached from earlier runs still shown`
      break
    }
  }

  for (const f of findings) {
    if (!f.cve) continue
    if (kev.map[f.cve] !== undefined) {
      f.kev = true
      f.kevAdded = kev.map[f.cve]
    } else {
      f.kev = false
      f.kevAdded = undefined
    }
    const e = epssByCve[f.cve]
    if (e) {
      f.epss = e.epss
      f.epssDate = e.date
      epssUpdated++
    }
  }

  await saveFindings(findings)
  const kevTotal = findings.filter((f) => f.kev).length
  return { kevTotal, epssUpdated, epssError }
}
