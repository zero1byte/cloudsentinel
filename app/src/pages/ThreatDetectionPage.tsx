import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Activity, Crosshair, RefreshCw, ShieldAlert, Siren } from 'lucide-react'
import {
  getAttackCoverage,
  getThreatIncidentAnalysis,
  getThreatAlerts,
  getThreatIncidents,
  getRagStatus,
  getThreatSummary,
  requestThreatIncidentAnalysis,
  updateIncidentStatus,
  type IncidentStatus,
  type ThreatIncidentAnalysisStatus,
  type ThreatIncident,
} from '../api/client'

const incidentStatuses: IncidentStatus[] = ['open', 'investigating', 'contained', 'closed', 'false_positive']

function countBySeverity(counts: Record<string, number> | undefined) {
  return Object.values(counts ?? {}).reduce((total, count) => total + count, 0)
}

function dateLabel(value?: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString()
}

function entityLabel(entity: Record<string, unknown>) {
  const parts = Object.entries(entity)
    .filter(([, value]) => value !== null && value !== undefined && value !== '')
    .map(([key, value]) => `${key}: ${Array.isArray(value) ? value.join(', ') : String(value)}`)
  return parts.join(' · ') || 'Unknown entity'
}

function severityClass(severity: string) {
  return `severity severity-${severity.toLowerCase()}`
}

function isSafeKnowledgeSource(value: string) {
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.hostname === 'attack.mitre.org'
  } catch {
    return false
  }
}

function DataError({ message }: { message: string }) {
  return <p className="form-message error" role="alert">{message}</p>
}

function IncidentRow({
  incident,
  onStatusChange,
  onSelect,
  disabled,
  selected,
}: {
  incident: ThreatIncident
  onStatusChange: (id: string, status: IncidentStatus) => void
  onSelect: (id: string) => void
  disabled: boolean
  selected: boolean
}) {
  return (
    <tr>
      <td>
        <button
          className="threat-incident-select"
          type="button"
          aria-expanded={selected}
          onClick={() => onSelect(incident.id)}
        >
          {incident.title || 'Correlated threat activity'}
        </button>
        <span className="threat-secondary">{entityLabel(incident.entity)}</span>
      </td>
      <td><span className={severityClass(incident.severity)}>{incident.severity}</span></td>
      <td>{incident.alert_count}</td>
      <td>{incident.attack_tactics.length ? incident.attack_tactics.join(', ') : '—'}</td>
      <td>{dateLabel(incident.last_seen)}</td>
      <td>
        <label className="sr-only" htmlFor={`incident-status-${incident.id}`}>Update incident status</label>
        <select
          id={`incident-status-${incident.id}`}
          value={incident.status}
          disabled={disabled}
          onChange={(event) => {
            const status = incidentStatuses.find((value) => value === event.target.value)
            if (status) onStatusChange(incident.id, status)
          }}
        >
          {incidentStatuses.map((status) => (
            <option key={status} value={status}>{status.replace('_', ' ')}</option>
          ))}
        </select>
      </td>
    </tr>
  )
}

function IncidentAnalysis({
  incident,
  onRequest,
  requesting,
}: {
  incident: ThreatIncidentAnalysisStatus
  onRequest: (id: string) => void
  requesting: boolean
}) {
  const canRequest = ['open', 'investigating'].includes(incident.incident_status)
  const requestButton = canRequest && incident.analysis_status !== 'running' && (
    <button
      className="button button-secondary"
      type="button"
      disabled={requesting}
      onClick={() => onRequest(incident.id)}
    >
      {requesting
        ? 'Queueing…'
        : incident.analysis
          ? 'Re-run analysis'
          : incident.analysis_status === 'failed'
            ? 'Retry analysis'
            : 'Queue analysis'}
    </button>
  )

  if (!incident.analysis) {
    return (
      <div className="threat-analysis">
        <p className="empty-state">Analysis status: {incident.analysis_status.replace('_', ' ')}.</p>
        {incident.analysis_error && <DataError message={incident.analysis_error} />}
        {requestButton}
      </div>
    )
  }

  const analysis = incident.analysis
  return (
    <div className="threat-analysis">
      <div className="threat-analysis-toolbar">
        <span>Analysis status: {incident.analysis_status.replace('_', ' ')}</span>
        {requestButton}
      </div>
      <p className="threat-analysis-disclaimer">AI-generated analysis; verify recommendations against the source evidence.</p>
      <h3>{analysis.title}</h3>
      <p>{analysis.summary}</p>
      <p><strong>Severity rationale:</strong> {analysis.severity_rationale}</p>
      <p><strong>Confidence:</strong> {Math.round(analysis.confidence * 100)}%</p>
      {analysis.kill_chain.length > 0 && (
        <div>
          <h4>Evidence-backed activity</h4>
          <ol className="threat-analysis-list">
            {analysis.kill_chain.map((step, index) => (
              <li key={`${step.technique_id ?? step.technique}-${index}`}>
                <strong>{step.stage} · {step.technique_id ? `${step.technique_id} ` : ''}{step.technique}</strong>
                <p>{step.explanation}</p>
                <span className="threat-secondary">
                  Evidence event IDs: {step.evidence_event_ids?.join(', ') || 'not recorded'}
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}
      {analysis.affected_assets.length > 0 && (
        <p><strong>Affected assets:</strong> {analysis.affected_assets.join(', ')}</p>
      )}
      {analysis.recommended_actions.length > 0 && (
        <div>
          <h4>Recommended actions</h4>
          <ul className="threat-analysis-list">
            {analysis.recommended_actions.map((action, index) => <li key={`${index}-${action}`}>{action}</li>)}
          </ul>
        </div>
      )}
      {(analysis.knowledge_sources ?? []).length > 0 && (
        <div>
          <h4>Knowledge sources</h4>
          <ul className="threat-analysis-list">
            {(analysis.knowledge_sources ?? []).map((source) => (
              <li key={source}>
                {isSafeKnowledgeSource(source)
                  ? <a href={source} target="_blank" rel="noreferrer">{source}</a>
                  : source}
              </li>
            ))}
          </ul>
        </div>
      )}
      {analysis.evidence_gaps.length > 0 && (
        <div>
          <h4>Evidence gaps</h4>
          <ul className="threat-analysis-list">
            {analysis.evidence_gaps.map((gap, index) => <li key={`${index}-${gap}`}>{gap}</li>)}
          </ul>
        </div>
      )}
    </div>
  )
}

export function ThreatDetectionPage() {
  const queryClient = useQueryClient()
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null)
  const summaryQuery = useQuery({
    queryKey: ['threat-summary'],
    queryFn: getThreatSummary,
    refetchInterval: 30000,
  })
  const ragStatusQuery = useQuery({
    queryKey: ['rag-status'],
    queryFn: getRagStatus,
    refetchInterval: 30000,
  })
  const incidentDetailQuery = useQuery({
    queryKey: ['threat-incident', selectedIncidentId],
    queryFn: () => {
      if (!selectedIncidentId) throw new Error('Select an incident to view its analysis')
      return getThreatIncidentAnalysis(selectedIncidentId)
    },
    enabled: selectedIncidentId !== null,
    refetchInterval: selectedIncidentId ? 30000 : false,
  })
  const incidentsQuery = useQuery({
    queryKey: ['threat-incidents'],
    queryFn: getThreatIncidents,
    refetchInterval: 30000,
  })
  const alertsQuery = useQuery({
    queryKey: ['threat-alerts'],
    queryFn: getThreatAlerts,
    refetchInterval: 30000,
  })
  const coverageQuery = useQuery({
    queryKey: ['attack-coverage'],
    queryFn: getAttackCoverage,
    refetchInterval: 30000,
  })
  const statusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: IncidentStatus }) => updateIncidentStatus(id, status),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['threat-incidents'] }),
        queryClient.invalidateQueries({ queryKey: ['threat-summary'] }),
        queryClient.invalidateQueries({ queryKey: ['threat-incident', selectedIncidentId] }),
      ])
    },
  })
  const analysisRetryMutation = useMutation({
    mutationFn: requestThreatIncidentAnalysis,
    onSuccess: async (_result, incidentId) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['threat-incident', incidentId] }),
        queryClient.invalidateQueries({ queryKey: ['threat-incidents'] }),
        queryClient.invalidateQueries({ queryKey: ['rag-status'] }),
      ])
    },
  })
  const summary = summaryQuery.data
  const incidents = incidentsQuery.data?.items ?? []
  const alerts = alertsQuery.data?.items ?? []
  const coverage = coverageQuery.data?.techniques ?? []

  return (
    <section className="page threat-page">
      <div className="page-heading">
        <div>
          <p className="eyebrow">SECURITY INTELLIGENCE</p>
          <h1>Threat detection</h1>
          <p className="page-description">Monitor correlated incidents, detection alerts, and observed ATT&amp;CK techniques.</p>
        </div>
        <button
          className="button button-secondary threat-refresh"
          type="button"
          onClick={() => void Promise.all([
            summaryQuery.refetch(),
            incidentsQuery.refetch(),
            alertsQuery.refetch(),
            coverageQuery.refetch(),
          ])}
        >
          <RefreshCw aria-hidden="true" />
          Refresh
        </button>
      </div>

      {statusMutation.isError && <DataError message={statusMutation.error.message} />}
      {analysisRetryMutation.isError && <DataError message={analysisRetryMutation.error.message} />}

      <div className="threat-metrics" aria-label="Threat engine summary">
        <article className="panel threat-metric">
          <span className="threat-metric-icon"><Siren aria-hidden="true" /></span>
          <span>Open incidents</span>
          <strong>{summary ? countBySeverity(summary.open_incidents_by_severity) : '—'}</strong>
        </article>
        <article className="panel threat-metric">
          <span className="threat-metric-icon"><ShieldAlert aria-hidden="true" /></span>
          <span>Alerts in 24 hours</span>
          <strong>{summary ? countBySeverity(summary.alerts_last_24h_by_severity) : '—'}</strong>
        </article>
        <article className="panel threat-metric">
          <span className="threat-metric-icon"><Activity aria-hidden="true" /></span>
          <span>Events ingested</span>
          <strong>{summary?.events.total.toLocaleString() ?? '—'}</strong>
        </article>
        <article className="panel threat-metric">
          <span className="threat-metric-icon"><Crosshair aria-hidden="true" /></span>
          <span>ATT&amp;CK techniques observed</span>
          <strong>{coverageQuery.data?.techniques.length ?? '—'}</strong>
        </article>
      </div>
      {summaryQuery.isError && <DataError message={summaryQuery.error.message} />}

      <section className="panel threat-panel rag-status-panel" aria-live="polite">
        <div className="events-heading">
          <div>
            <p className="eyebrow">RETRIEVAL AUGMENTED GENERATION</p>
            <h2>Knowledge base</h2>
          </div>
          {ragStatusQuery.data && (
            <span className={`severity ${ragStatusQuery.data.knowledge_ready ? 'severity-low' : 'severity-medium'}`}>
              {ragStatusQuery.data.knowledge_ready ? 'ready' : 'needs setup'}
            </span>
          )}
        </div>
        {ragStatusQuery.isPending && <p className="empty-state">Checking RAG services…</p>}
        {ragStatusQuery.isError && <DataError message={ragStatusQuery.error.message} />}
        {ragStatusQuery.data && (
          <div className="rag-status-details">
            <p>
              {ragStatusQuery.data.knowledge_chunks.toLocaleString()} knowledge chunks across{' '}
              {ragStatusQuery.data.techniques.toLocaleString()} techniques.
            </p>
            <p>
              pgvector: {ragStatusQuery.data.pgvector_enabled ? 'enabled' : 'not enabled'} ·{' '}
              LLM credentials: {ragStatusQuery.data.llm_configured ? 'configured' : 'not configured'}
            </p>
            {ragStatusQuery.data.embedding_models.length > 0 && (
              <p>Embedding model: {ragStatusQuery.data.embedding_models.join(', ')}</p>
            )}
          </div>
        )}
      </section>

      <section className="panel threat-panel">
        <div className="events-heading">
          <div>
            <p className="eyebrow">CORRELATED ACTIVITY</p>
            <h2>Incidents</h2>
          </div>
          {incidentsQuery.data && <span className="results-count">{incidentsQuery.data.total} total</span>}
        </div>
        {incidentsQuery.isPending && <p className="empty-state">Loading incidents…</p>}
        {incidentsQuery.isError && <DataError message={incidentsQuery.error.message} />}
        {incidentsQuery.data && incidents.length === 0 && (
          <p className="empty-state">No incidents to show yet. The threat engine will list correlated activity here.</p>
        )}
        {incidents.length > 0 && (
          <div className="threat-table-scroll">
            <table className="threat-table">
              <caption className="sr-only">Recent correlated threat incidents</caption>
              <thead>
                <tr><th scope="col">Incident</th><th scope="col">Severity</th><th scope="col">Alerts</th><th scope="col">Tactics</th><th scope="col">Last seen</th><th scope="col">Status</th></tr>
              </thead>
              <tbody>
                {incidents.map((incident) => (
                  <IncidentRow
                    key={incident.id}
                    incident={incident}
                    onStatusChange={(id, status) => statusMutation.mutate({ id, status })}
                    onSelect={(id) => setSelectedIncidentId(id)}
                    selected={selectedIncidentId === incident.id}
                    disabled={statusMutation.isPending}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedIncidentId && (
        <section className="panel threat-panel" aria-live="polite">
          <div className="events-heading">
            <div>
              <p className="eyebrow">INCIDENT INTELLIGENCE</p>
              <h2>RAG analysis</h2>
            </div>
            <button className="button button-secondary" type="button" onClick={() => setSelectedIncidentId(null)}>
              Close
            </button>
          </div>
          {incidentDetailQuery.isPending && <p className="empty-state">Loading incident analysis…</p>}
          {incidentDetailQuery.isError && <DataError message={incidentDetailQuery.error.message} />}
          {incidentDetailQuery.data && (
            <IncidentAnalysis
              incident={incidentDetailQuery.data}
              onRequest={(id) => analysisRetryMutation.mutate(id)}
              requesting={analysisRetryMutation.isPending}
            />
          )}
        </section>
      )}

      <div className="threat-detail-grid">
        <section className="panel threat-panel">
          <div className="events-heading">
            <div>
              <p className="eyebrow">DETECTION OUTPUT</p>
              <h2>Recent alerts</h2>
            </div>
            {alertsQuery.data && <span className="results-count">{alertsQuery.data.total} total</span>}
          </div>
          {alertsQuery.isPending && <p className="empty-state">Loading alerts…</p>}
          {alertsQuery.isError && <DataError message={alertsQuery.error.message} />}
          {alertsQuery.data && alerts.length === 0 && <p className="empty-state">No detection alerts yet.</p>}
          {alerts.length > 0 && (
            <div className="threat-table-scroll">
              <table className="threat-table">
                <caption className="sr-only">Recent threat-engine alerts</caption>
                <thead>
                  <tr><th scope="col">Rule</th><th scope="col">Severity</th><th scope="col">Technique</th><th scope="col">Entity</th><th scope="col">Last seen</th></tr>
                </thead>
                <tbody>
                  {alerts.map((alert) => (
                    <tr key={alert.id}>
                      <td><strong>{alert.rule_name}</strong><span className="threat-secondary">{alert.rule_id} · {alert.hit_count} hit{alert.hit_count === 1 ? '' : 's'}</span></td>
                      <td><span className={severityClass(alert.severity)}>{alert.severity}</span></td>
                      <td>{alert.technique_id ? `${alert.technique_id} ${alert.technique_name ?? ''}` : '—'}</td>
                      <td>{entityLabel(alert.entity)}</td>
                      <td>{dateLabel(alert.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel threat-panel">
          <div className="events-heading">
            <div>
              <p className="eyebrow">LAST 30 DAYS</p>
              <h2>ATT&amp;CK coverage</h2>
            </div>
            {coverageQuery.data && <span className="results-count">{coverageQuery.data.techniques.length} techniques</span>}
          </div>
          {coverageQuery.isPending && <p className="empty-state">Loading ATT&amp;CK coverage…</p>}
          {coverageQuery.isError && <DataError message={coverageQuery.error.message} />}
          {coverageQuery.data && coverage.length === 0 && <p className="empty-state">No mapped techniques observed in this period.</p>}
          {coverage.length > 0 && (
            <div className="threat-table-scroll">
              <table className="threat-table">
                <caption className="sr-only">Observed ATT&amp;CK techniques in the last 30 days</caption>
                <thead>
                  <tr><th scope="col">Technique</th><th scope="col">Tactic</th><th scope="col">Alerts</th><th scope="col">Hits</th></tr>
                </thead>
                <tbody>
                  {coverage.slice(0, 10).map((technique) => (
                    <tr key={technique.technique_id}>
                      <td><strong>{technique.technique_id}</strong><span className="threat-secondary">{technique.technique_name}</span></td>
                      <td>{technique.tactic}</td>
                      <td>{technique.alerts}</td>
                      <td>{technique.hits}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </section>
  )
}
