import type { Finding, SlaPolicy, Severity, Status } from './types'
import { SETTLED_STATUSES } from './types'
import { getSetting, setSetting } from './db'

export const DEFAULT_SLA: SlaPolicy = { critical: 15, high: 30, medium: 60, low: 90, info: 0 }
const DUE_SOON_DAYS = 7
const DAY_MS = 86_400_000

export async function loadSlaPolicy(): Promise<SlaPolicy> {
  return (await getSetting<SlaPolicy>('slaPolicy')) ?? DEFAULT_SLA
}

export async function saveSlaPolicy(policy: SlaPolicy): Promise<void> {
  return setSetting('slaPolicy', policy)
}

export interface SlaInfo {
  state: 'overdue' | 'due_soon' | 'on_track' | 'none'
  daysLeft: number | null // negative = overdue by |daysLeft|
  dueDate: string | null
}

export function slaInfo(f: Finding, policy: SlaPolicy, now = new Date()): SlaInfo {
  const days = policy[f.severity]
  if (days === 0 || SETTLED_STATUSES.includes(f.status)) {
    return { state: 'none', daysLeft: null, dueDate: null }
  }
  const due = new Date(f.firstSeen).getTime() + days * DAY_MS
  const daysLeft = Math.ceil((due - now.getTime()) / DAY_MS)
  const state = daysLeft < 0 ? 'overdue' : daysLeft <= DUE_SOON_DAYS ? 'due_soon' : 'on_track'
  return { state, daysLeft, dueDate: new Date(due).toISOString() }
}

export interface SlaSummary {
  overdue: number
  dueSoon: number
  onTrack: number
}

export function slaSummary(findings: Finding[], policy: SlaPolicy, now = new Date()): SlaSummary {
  const s: SlaSummary = { overdue: 0, dueSoon: 0, onTrack: 0 }
  for (const f of findings) {
    const info = slaInfo(f, policy, now)
    if (info.state === 'overdue') s.overdue++
    else if (info.state === 'due_soon') s.dueSoon++
    else if (info.state === 'on_track') s.onTrack++
  }
  return s
}

/** Demo-friendly helper: does this severity have an SLA at all? */
export function hasSla(policy: SlaPolicy, severity: Severity): boolean {
  return policy[severity] > 0
}
