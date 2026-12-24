import type { Finding, Scan, ParsedFinding, Snapshot, Severity } from './types'
import { SEVERITY_ORDER, SETTLED_STATUSES } from './types'

const DB_NAME = 'triagevault'
const DB_VERSION = 2
let dbPromise: Promise<IDBDatabase> | null = null

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION)
    req.onupgradeneeded = () => {
      const db = req.result
      for (const store of ['findings', 'scans', 'snapshots', 'settings']) {
        if (!db.objectStoreNames.contains(store)) {
          db.createObjectStore(store, { keyPath: store === 'snapshots' ? 'date' : store === 'settings' ? 'key' : 'id' })
        }
      }
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
  return dbPromise
}

function tx<T>(store: string, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const t = db.transaction(store, mode)
        const req = fn(t.objectStore(store))
        req.onsuccess = () => resolve(req.result)
        req.onerror = () => reject(req.error)
      }),
  )
}

export async function getAllFindings(): Promise<Finding[]> {
  const rows = await tx<Finding[]>('findings', 'readonly', (s) => s.getAll() as IDBRequest<Finding[]>)
  return rows.sort((a, b) => severityRank(b) - severityRank(a) || a.asset.localeCompare(b.asset))
}

function severityRank(f: Finding): number {
  return 4 - SEVERITY_ORDER.indexOf(f.severity)
}

async function putAll<T>(store: string, rows: T[]): Promise<void> {
  const db = await openDb()
  await new Promise<void>((resolve, reject) => {
    const t = db.transaction(store, 'readwrite')
    const os = t.objectStore(store)
    for (const r of rows) os.put(r)
    t.oncomplete = () => resolve()
    t.onerror = () => reject(t.error)
  })
}

export function saveFindings(findings: Finding[]): Promise<void> {
  return putAll('findings', findings)
}

export function saveScan(scan: Scan): Promise<void> {
  return putAll('scans', [scan])
}

export async function getAllScans(): Promise<Scan[]> {
  const rows = await tx<Scan[]>('scans', 'readonly', (s) => s.getAll() as IDBRequest<Scan[]>)
  return rows.sort((a, b) => b.importedAt.localeCompare(a.importedAt))
}

export async function getSnapshots(): Promise<Snapshot[]> {
  const rows = await tx<Snapshot[]>('snapshots', 'readonly', (s) => s.getAll() as IDBRequest<Snapshot[]>)
  return rows.sort((a, b) => a.date.localeCompare(b.date))
}

export async function getSetting<T>(key: string): Promise<T | undefined> {
  const row = await tx<{ key: string; value: T } | undefined>('settings', 'readonly', (s) => s.get(key))
  return row?.value
}

export async function setSetting<T>(key: string, value: T): Promise<void> {
  return putAll('settings', [{ key, value }])
}

export async function clearAll(): Promise<void> {
  const db = await openDb()
  await new Promise<void>((resolve, reject) => {
    const t = db.transaction(['findings', 'scans', 'snapshots'], 'readwrite')
    t.objectStore('findings').clear()
    t.objectStore('scans').clear()
    t.objectStore('snapshots').clear()
    t.oncomplete = () => resolve()
    t.onerror = () => reject(t.error)
  })
}

/** Stable fingerprint so re-imports update findings instead of duplicating them. */
export function fingerprint(p: ParsedFinding): string {
  const raw = [p.asset, p.cve ?? p.port ?? '', p.service ?? '', p.title].join('|')
  let h = 5381
  for (let i = 0; i < raw.length; i++) h = ((h << 5) + h + raw.charCodeAt(i)) >>> 0
  return h.toString(16).padStart(8, '0')
}

function countOpenBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>
  for (const f of findings) {
    if (!SETTLED_STATUSES.includes(f.status)) counts[f.severity]++
  }
  return counts
}

/**
 * Import a parsed scan: new fingerprints are inserted as `new`, existing ones
 * get `lastSeen` bumped (dedup, workflow state preserved). Every import also
 * writes a trend snapshot of open findings by severity.
 */
export async function importScan(
  parsed: ParsedFinding[],
  source: Finding['source'],
  fileName: string,
): Promise<{ scan: Scan }> {
  const existing = await getAllFindings()
  const byId = new Map(existing.map((f) => [f.id, f]))
  const now = new Date().toISOString()
  const scanId = `scan-${Date.now().toString(36)}`

  let newCount = 0
  let updatedCount = 0
  const assets = new Set<string>()

  for (const p of parsed) {
    const id = fingerprint(p)
    assets.add(p.hostname || p.asset)
    const prev = byId.get(id)
    if (prev) {
      byId.set(id, { ...prev, lastSeen: now, severity: p.severity, cvss: p.cvss ?? prev.cvss })
      updatedCount++
    } else {
      byId.set(id, {
        ...p,
        id,
        source,
        status: 'new',
        firstSeen: now,
        lastSeen: now,
        scanId,
      })
      newCount++
    }
  }

  const scan: Scan = {
    id: scanId,
    source,
    fileName,
    importedAt: now,
    assets: assets.size,
    findings: parsed.length,
    newFindings: newCount,
    updatedFindings: updatedCount,
  }

  const merged = Array.from(byId.values())
  await saveFindings(merged)
  await saveScan(scan)

  const counts = countOpenBySeverity(merged)
  const snapshot: Snapshot = {
    date: now,
    counts,
    total: Object.values(counts).reduce((a, b) => a + b, 0),
  }
  await putAll('snapshots', [snapshot])

  return { scan }
}
