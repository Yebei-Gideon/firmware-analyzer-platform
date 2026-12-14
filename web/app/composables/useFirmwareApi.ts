// web/app/composables/useFirmwareApi.ts
import { useLocalStorage } from '@vueuse/core'
import type {
  AnalysisResult,
  CreateAnalysisResponse,
  RunRecord,
  Severity
} from '~/types/analysis'

export interface RecentRunEntry {
  run_id: string
  filename: string
  submitted_at: string
}

export interface SystemTelemetry {
  version: string
  queue_name: string
  queued_jobs: number
  running_jobs: number
  failed_jobs: number
  failed_job_ids: string[]
  total_runs_on_disk: number
  workspace_bytes: number
  s3_bucket: string
  s3_endpoint: string
}

export interface ConfigResponse {
  path: string
  yaml_content: string
  parsed: Record<string, unknown>
}

export interface FilePreviewResponse {
  relative_path: string
  size_bytes: number
  truncated: boolean
  mode: 'text' | 'hex'
  content: string
}

export function useFirmwareApi() {
  const config = useRuntimeConfig()
  const apiBase = String(config.public.apiBase || 'http://localhost:8080').replace(/\/$/, '')

  const recentRuns = useLocalStorage<RecentRunEntry[]>('fa:recent-runs', [])

  function rememberRun(runId: string, filename: string) {
    const filtered = recentRuns.value.filter(r => r.run_id !== runId)
    recentRuns.value = [
      { run_id: runId, filename, submitted_at: new Date().toISOString() },
      ...filtered
    ].slice(0, 15)
  }

  function forgetRun(runId: string) {
    recentRuns.value = recentRuns.value.filter(r => r.run_id !== runId)
  }

  async function uploadFirmware(file: File): Promise<CreateAnalysisResponse> {
    const formData = new FormData()
    formData.append('firmware', file)

    const res = await $fetch<CreateAnalysisResponse>(`${apiBase}/v1/analyses`, {
      method: 'POST',
      body: formData
    })
    rememberRun(res.run_id, file.name)
    return res
  }

  async function listServerAnalyses(limit = 50): Promise<RunRecord[]> {
    return await $fetch<RunRecord[]>(`${apiBase}/v1/analyses`, { query: { limit } })
  }

  async function cancelAnalysis(runId: string): Promise<{ run_id: string, status: string, stopped: boolean }> {
    return await $fetch(`${apiBase}/v1/analyses/${runId}/cancel`, {
      method: 'POST'
    })
  }

  async function deleteAnalysis(runId: string): Promise<{
    deleted: boolean
    run_id: string
    freed_bytes: number
    s3_objects_deleted: number
  }> {
    const res = await $fetch<{ deleted: boolean, run_id: string, freed_bytes: number, s3_objects_deleted: number }>(
      `${apiBase}/v1/analyses/${runId}`,
      { method: 'DELETE' }
    )
    forgetRun(runId)
    return res
  }

  async function purgeFinishedAnalyses(): Promise<{
    deleted_runs: number
    freed_bytes: number
    s3_objects_deleted: number
  }> {
    return await $fetch(`${apiBase}/v1/analyses`, {
      method: 'DELETE'
    })
  }

  async function fetchRunStatus(runId: string): Promise<RunRecord> {
    return await $fetch<RunRecord>(`${apiBase}/v1/analyses/${runId}`)
  }

  async function fetchRunResult(runId: string): Promise<AnalysisResult> {
    return await $fetch<AnalysisResult>(`${apiBase}/v1/analyses/${runId}/result`)
  }

  async function fetchRunLogs(runId: string, tail = 1000): Promise<{
    run_id: string
    line_count: number
    lines: string[]
  }> {
    return await $fetch(`${apiBase}/v1/analyses/${runId}/logs`, { query: { tail } })
  }

  async function fetchSystemTelemetry(): Promise<SystemTelemetry> {
    return await $fetch<SystemTelemetry>(`${apiBase}/v1/system`)
  }

  async function fetchDefaultsConfig(): Promise<ConfigResponse> {
    return await $fetch<ConfigResponse>(`${apiBase}/v1/config`)
  }

  async function saveDefaultsConfig(yamlContent: string): Promise<ConfigResponse> {
    return await $fetch<ConfigResponse>(`${apiBase}/v1/config`, {
      method: 'PUT',
      body: { yaml_content: yamlContent }
    })
  }

  async function previewExtractedFile(runId: string, relPath: string): Promise<FilePreviewResponse> {
    return await $fetch<FilePreviewResponse>(`${apiBase}/v1/analyses/${runId}/extracted-preview/${relPath}`)
  }

  function artifactDownloadUrl(runId: string, artifactName: string): string {
    return `${apiBase}/v1/analyses/${runId}/artifacts/${artifactName}`
  }

  function extractedFileUrl(runId: string, relPath: string): string {
    return `${apiBase}/v1/analyses/${runId}/extracted/${relPath}`
  }

  function extractedArchiveUrl(runId: string): string {
    return `${apiBase}/v1/analyses/${runId}/extracted-archive`
  }

  return {
    apiBase,
    recentRuns,
    rememberRun,
    forgetRun,
    uploadFirmware,
    listServerAnalyses,
    cancelAnalysis,
    deleteAnalysis,
    purgeFinishedAnalyses,
    fetchRunStatus,
    fetchRunResult,
    fetchRunLogs,
    fetchSystemTelemetry,
    fetchDefaultsConfig,
    saveDefaultsConfig,
    previewExtractedFile,
    artifactDownloadUrl,
    extractedFileUrl,
    extractedArchiveUrl
  }
}

export function severityBadgeColor(
  severity: Severity
): 'error' | 'warning' | 'info' | 'neutral' {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error'
    case 'MEDIUM':
      return 'warning'
    case 'LOW':
      return 'info'
    default:
      return 'neutral'
  }
}

export function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const val = bytes / Math.pow(1024, idx)
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`
}
