const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? '/api/v1'

export async function getServerHealth() {
  const response = await fetch('/health')
  if (!response.ok) {
    throw new Error(`Server health check failed (${response.status})`)
  }

  const health = (await response.json()) as { status?: string }
  if (health.status !== 'ok') {
    throw new Error('Backend health check returned an unexpected response')
  }

  return health
}

export interface CloudAccount {
  platform_name: string
  key: string
  secret: string
  date?: string
}

export interface CloudTrailEvent {
  EventId?: string
  EventName?: string
  EventTime?: string
  Username?: string
  Resources?: Array<{ ResourceName?: string; ResourceType?: string }>
  CloudTrailEvent?: string
  [key: string]: unknown
}

export interface CloudTrailEventsPage {
  events: CloudTrailEvent[]
  next_token?: string | null
}

export interface S3LogObject {
  key: string
  size?: number
  last_modified?: string
  compressed: boolean
  source: string
  account?: string
  region?: string
  date?: string
}

export interface S3LogsPage {
  total: number
  offset: number
  limit: number
  has_more: boolean
  items: S3LogObject[]
}

export interface S3LogContentPage {
  key: string
  source: string
  account?: string
  region?: string
  date?: string
  format: 'json' | 'text'
  total: number
  offset: number
  limit: number
  records: unknown[]
}

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'closed' | 'false_positive'

export interface ThreatAlert {
  id: string
  rule_id: string
  rule_name: string
  description?: string | null
  technique_id?: string | null
  technique_name?: string | null
  tactic?: string | null
  severity: string
  confidence?: number | null
  hit_count: number
  event_count: number
  entity: Record<string, unknown>
  details: Record<string, unknown>
  first_seen: string
  last_seen: string
  incident_id?: string | null
}

export interface ThreatIncident {
  id: string
  title?: string | null
  status: IncidentStatus
  severity: string
  attack_tactics: string[]
  techniques: string[]
  entity: Record<string, unknown>
  first_seen?: string | null
  last_seen?: string | null
  alert_count: number
  analysis_status: string
  has_analysis: boolean
}

export interface ThreatAnalysisStep {
  stage: string
  technique_id?: string
  technique: string
  explanation: string
  evidence_event_ids?: string[]
}

export interface ThreatIncidentAnalysis {
  title: string
  summary: string
  kill_chain: ThreatAnalysisStep[]
  severity: string
  severity_rationale: string
  affected_assets: string[]
  recommended_actions: string[]
  knowledge_sources?: string[]
  confidence: number
  evidence_gaps: string[]
}

export interface ThreatIncidentDetail extends ThreatIncident {
  analysis?: ThreatIncidentAnalysis | null
  analysis_error?: string | null
}

export interface ThreatIncidentAnalysisStatus {
  id: string
  incident_status: IncidentStatus
  analysis_status: 'pending' | 'running' | 'done' | 'failed'
  analysis_error?: string | null
  analysis_attempts: number
  analysis_next_attempt_at?: string | null
  analysis?: ThreatIncidentAnalysis | null
  updated_at: string
}

export interface RagStatus {
  knowledge_ready: boolean
  pgvector_enabled: boolean
  knowledge_table_exists: boolean
  knowledge_chunks: number
  techniques: number
  embedding_models: string[]
  llm_configured: boolean
}

export interface ThreatList<T> {
  total: number
  limit: number
  offset: number
  items: T[]
}

export interface ThreatSummary {
  open_incidents_by_severity: Record<string, number>
  alerts_last_24h_by_severity: Record<string, number>
  top_rules_7d: Array<{ rule_id: string; rule_name: string; alerts: number }>
  events: { total: number; latest_event?: string | null; latest_ingest?: string | null }
}

export interface AttackCoverage {
  days: number
  tactics: Array<{ slug: string; id: string }>
  techniques: Array<{
    technique_id: string
    technique_name: string
    tactic: string
    alerts: number
    hits: number
    max_severity_rank: number
    last_seen: string
  }>
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...init?.headers,
    },
  })

  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try {
      const error = (await response.json()) as { detail?: string }
      if (error.detail) message = error.detail
    } catch {
      // Keep the HTTP status message when the server does not return JSON.
    }
    throw new Error(message)
  }

  return response.json() as Promise<T>
}

export function getAccounts() {
  return request<CloudAccount[]>('/keys/')
}

export function addAccount(account: Omit<CloudAccount, 'date'>) {
  return request<{ message: string }>('/keys/', {
    method: 'POST',
    body: JSON.stringify(account),
  })
}

export function getCloudTrailEvents(params: URLSearchParams) {
  const query = params.toString()
  return request<CloudTrailEventsPage>(`/cloudtrail/events${query ? `?${query}` : ''}`)
}

export function getS3Buckets() {
  return request<string[]>('/s3/buckets')
}

export function getS3BucketLogs(bucketName: string, params = new URLSearchParams()) {
  const query = params.toString()
  return request<S3LogsPage>(
    `/s3/buckets/${encodeURIComponent(bucketName)}/logs${query ? `?${query}` : ''}`,
  )
}

export function getS3BucketLogContent(
  bucketName: string,
  key: string,
  offset = 0,
  limit = 100,
) {
  const params = new URLSearchParams({ key, offset: String(offset), limit: String(limit) })
  return request<S3LogContentPage>(
    `/s3/buckets/${encodeURIComponent(bucketName)}/logs/content?${params.toString()}`,
  )
}

export function deleteAccount(key: string) {
  return request<{ message: string }>(`/keys/${encodeURIComponent(key)}`, {
    method: 'DELETE',
  })
}

export function getThreatAlerts() {
  return request<ThreatList<ThreatAlert>>('/alerts?limit=10')
}

export function getThreatIncidents() {
  return request<ThreatList<ThreatIncident>>('/incidents?limit=10')
}

export function getThreatIncident(id: string) {
  return request<ThreatIncidentDetail>(`/incidents/${encodeURIComponent(id)}`)
}

export function getThreatIncidentAnalysis(id: string) {
  return request<ThreatIncidentAnalysisStatus>(
    `/incidents/${encodeURIComponent(id)}/analysis`,
  )
}

export function requestThreatIncidentAnalysis(id: string) {
  return request<{ id: string; analysis_status: string; queued: boolean }>(
    `/incidents/${encodeURIComponent(id)}/analysis`,
    { method: 'POST' },
  )
}

export function getRagStatus() {
  return request<RagStatus>('/rag/status')
}

export function getThreatSummary() {
  return request<ThreatSummary>('/stats/summary')
}

export function getAttackCoverage() {
  return request<AttackCoverage>('/attack/coverage?days=30')
}

export function updateIncidentStatus(id: string, status: IncidentStatus) {
  return request<{ id: string; status: IncidentStatus }>(`/incidents/${encodeURIComponent(id)}/status`, {
    method: 'POST',
    body: JSON.stringify({ status }),
  })
}
