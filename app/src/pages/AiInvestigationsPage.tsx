import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { BrainCircuit, Database, RefreshCw, Sparkles } from 'lucide-react'
import {
  getRagStatus,
  getThreatIncidentAnalysis,
  getThreatIncidents,
  requestThreatIncidentAnalysis,
} from '../api/client'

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

function statusTone(status: string) {
  if (status === 'done') return 'severity-low'
  if (status === 'failed') return 'severity-high'
  return 'severity-medium'
}

export function AiInvestigationsPage() {
  const queryClient = useQueryClient()
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null)
  const ragStatusQuery = useQuery({
    queryKey: ['rag-status'],
    queryFn: getRagStatus,
    refetchInterval: 30000,
  })
  const incidentsQuery = useQuery({
    queryKey: ['threat-incidents'],
    queryFn: getThreatIncidents,
    refetchInterval: 30000,
  })
  const analysisQuery = useQuery({
    queryKey: ['threat-incident', selectedIncidentId],
    queryFn: () => {
      if (!selectedIncidentId) throw new Error('Select an incident to view its analysis')
      return getThreatIncidentAnalysis(selectedIncidentId)
    },
    enabled: selectedIncidentId !== null,
    refetchInterval: selectedIncidentId ? 10000 : false,
  })
  const analysisMutation = useMutation({
    mutationFn: requestThreatIncidentAnalysis,
    onSuccess: async (_result, incidentId) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['threat-incident', incidentId] }),
        queryClient.invalidateQueries({ queryKey: ['threat-incidents'] }),
      ])
      setSelectedIncidentId(incidentId)
    },
  })

  const incidents = incidentsQuery.data?.items ?? []
  const knowledgeReady = ragStatusQuery.data?.knowledge_ready ?? false
  const llmConfigured = ragStatusQuery.data?.llm_configured ?? false
  const readinessLabel = !ragStatusQuery.data
    ? 'Checking services'
    : !knowledgeReady
      ? 'Knowledge base needs setup'
      : llmConfigured
        ? 'Ready for analysis'
        : 'LLM not configured'

  return (
    <section className="page investigation-page">
      <div className="page-heading">
        <div>
          <p className="eyebrow">SECURITY INTELLIGENCE</p>
          <h1>AI investigations</h1>
          <p className="page-description">
            Enrich threat incidents with evidence-grounded analysis from your ATT&amp;CK knowledge base.
          </p>
        </div>
        <button
          className="button button-secondary threat-refresh"
          type="button"
          onClick={() => void Promise.all([
            ragStatusQuery.refetch(),
            incidentsQuery.refetch(),
            ...(selectedIncidentId ? [analysisQuery.refetch()] : []),
          ])}
        >
          <RefreshCw aria-hidden="true" />
          Refresh
        </button>
      </div>

      {analysisMutation.isError && <DataError message={analysisMutation.error.message} />}

      <section className="panel threat-panel" aria-live="polite">
        <div className="events-heading">
          <div>
            <p className="eyebrow">RETRIEVAL AUGMENTED GENERATION</p>
            <h2>RAG services</h2>
          </div>
          {ragStatusQuery.data && (
            <span className={`severity ${knowledgeReady && llmConfigured ? 'severity-low' : 'severity-medium'}`}>
              {readinessLabel}
            </span>
          )}
        </div>
        {ragStatusQuery.isPending && <p className="empty-state">Checking RAG services…</p>}
        {ragStatusQuery.isError && <DataError message={ragStatusQuery.error.message} />}
        {ragStatusQuery.data && (
          <div className="rag-readiness-grid">
            <article className="rag-readiness-item">
              <Database aria-hidden="true" />
              <span>Knowledge chunks</span>
              <strong>{ragStatusQuery.data.knowledge_chunks.toLocaleString()}</strong>
            </article>
            <article className="rag-readiness-item">
              <BrainCircuit aria-hidden="true" />
              <span>ATT&amp;CK techniques</span>
              <strong>{ragStatusQuery.data.techniques.toLocaleString()}</strong>
            </article>
            <div className="rag-readiness-details">
              <p>pgvector: {ragStatusQuery.data.pgvector_enabled ? 'enabled' : 'not enabled'}</p>
              <p>LLM credentials: {llmConfigured ? 'configured' : 'not configured'}</p>
              {ragStatusQuery.data.embedding_models.length > 0 && (
                <p>Embedding model: {ragStatusQuery.data.embedding_models.join(', ')}</p>
              )}
            </div>
          </div>
        )}
      </section>

      <section className="panel threat-panel" aria-live="polite">
        <div className="events-heading">
          <div>
            <p className="eyebrow">INCIDENT INTELLIGENCE</p>
            <h2>Recent incidents</h2>
          </div>
          {incidentsQuery.data && <span className="results-count">{incidentsQuery.data.total} total</span>}
        </div>
        {incidentsQuery.isPending && <p className="empty-state">Loading incidents…</p>}
        {incidentsQuery.isError && <DataError message={incidentsQuery.error.message} />}
        {incidentsQuery.data && incidents.length === 0 && (
          <p className="empty-state">No incidents to investigate yet. Correlated threat activity will appear here.</p>
        )}
        {incidents.length > 0 && (
          <div className="investigation-list">
            {incidents.map((incident) => {
              const isSelected = selectedIncidentId === incident.id
              const isQueued = incident.analysis_status === 'pending'
              const isRunning = incident.analysis_status === 'running'
              const canRequest = ['open', 'investigating'].includes(incident.status)
              const actionLabel = analysisMutation.isPending
                ? 'Queueing…'
                : isQueued
                  ? 'Queued'
                  : isRunning
                    ? 'Analyzing…'
                    : incident.analysis_status === 'failed'
                      ? 'Retry analysis'
                      : incident.has_analysis
                        ? 'Re-run analysis'
                        : 'Queue analysis'

              return (
                <article className={`investigation-card${isSelected ? ' is-selected' : ''}`} key={incident.id}>
                  <div className="investigation-card-main">
                    <button
                      className="investigation-select"
                      type="button"
                      aria-expanded={isSelected}
                      onClick={() => setSelectedIncidentId(isSelected ? null : incident.id)}
                    >
                      <strong>{incident.title || 'Correlated threat activity'}</strong>
                      <span>{incident.severity} severity · {incident.alert_count} alert{incident.alert_count === 1 ? '' : 's'}</span>
                    </button>
                    <span className={`severity ${statusTone(incident.analysis_status)}`}>
                      {incident.analysis_status.replace('_', ' ')}
                    </span>
                  </div>
                  <button
                    className="button button-secondary investigation-action"
                    type="button"
                    disabled={!canRequest || isQueued || isRunning || analysisMutation.isPending}
                    onClick={() => analysisMutation.mutate(incident.id)}
                  >
                    <Sparkles aria-hidden="true" />
                    {actionLabel}
                  </button>
                </article>
              )
            })}
          </div>
        )}
      </section>

      {selectedIncidentId && (
        <section className="panel threat-panel" aria-live="polite">
          <div className="events-heading">
            <div>
              <p className="eyebrow">EVIDENCE-GROUNDED RESULTS</p>
              <h2>Incident analysis</h2>
            </div>
            {analysisQuery.data && (
              <span className={`severity ${statusTone(analysisQuery.data.analysis_status)}`}>
                {analysisQuery.data.analysis_status.replace('_', ' ')}
              </span>
            )}
          </div>
          {analysisQuery.isPending && <p className="empty-state">Loading incident analysis…</p>}
          {analysisQuery.isError && <DataError message={analysisQuery.error.message} />}
          {analysisQuery.data && !analysisQuery.data.analysis && (
            <div className="threat-analysis">
              <p className="empty-state">
                {analysisQuery.data.analysis_status === 'pending'
                  ? 'Analysis is queued and will appear here when the worker finishes.'
                  : analysisQuery.data.analysis_status === 'running'
                    ? 'The analysis worker is processing this incident.'
                    : 'No analysis is available for this incident yet. Queue it above to start.'}
              </p>
              {analysisQuery.data.analysis_error && <DataError message={analysisQuery.data.analysis_error} />}
            </div>
          )}
          {analysisQuery.data?.analysis && (
            <div className="threat-analysis">
              <p className="threat-analysis-disclaimer">
                AI-generated analysis; verify conclusions and recommendations against the source evidence.
              </p>
              <h3>{analysisQuery.data.analysis.title}</h3>
              <p>{analysisQuery.data.analysis.summary}</p>
              <p><strong>Severity rationale:</strong> {analysisQuery.data.analysis.severity_rationale}</p>
              <p><strong>Confidence:</strong> {Math.round(analysisQuery.data.analysis.confidence * 100)}%</p>
              {analysisQuery.data.analysis.kill_chain.length > 0 && (
                <div>
                  <h4>Evidence-backed activity</h4>
                  <ol className="threat-analysis-list">
                    {analysisQuery.data.analysis.kill_chain.map((step, index) => (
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
              {analysisQuery.data.analysis.affected_assets.length > 0 && (
                <p><strong>Affected assets:</strong> {analysisQuery.data.analysis.affected_assets.join(', ')}</p>
              )}
              {analysisQuery.data.analysis.recommended_actions.length > 0 && (
                <div>
                  <h4>Recommended actions</h4>
                  <ul className="threat-analysis-list">
                    {analysisQuery.data.analysis.recommended_actions.map((action, index) => (
                      <li key={`${index}-${action}`}>{action}</li>
                    ))}
                  </ul>
                </div>
              )}
              {(analysisQuery.data.analysis.knowledge_sources ?? []).length > 0 && (
                <div>
                  <h4>Knowledge sources</h4>
                  <ul className="threat-analysis-list">
                    {(analysisQuery.data.analysis.knowledge_sources ?? []).map((source) => (
                      <li key={source}>
                        {isSafeKnowledgeSource(source)
                          ? <a href={source} target="_blank" rel="noreferrer">{source}</a>
                          : source}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {analysisQuery.data.analysis.evidence_gaps.length > 0 && (
                <div>
                  <h4>Evidence gaps</h4>
                  <ul className="threat-analysis-list">
                    {analysisQuery.data.analysis.evidence_gaps.map((gap, index) => (
                      <li key={`${index}-${gap}`}>{gap}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </section>
  )
}
