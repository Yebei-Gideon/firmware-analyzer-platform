// web/app/composables/useFirmwareApi.ts
import {useLocalStorage} from '@vueuse/core'
import type {
  AnalysisResult,
  CreateAnalysisResponse,
  RunRecord,
  Severity,
} from '~/types/analysis'

export interface RecentRunEntry {
  run_id: string
  filename: string
  submitted_at: string
}

export function useFirmwareApi() {
  const config = useRuntimeConfig()
  const apiBase = config.public.apiBase

  const recentRuns = useLocalStorage<RecentRunEntry[]>('fa:recent-runs', [])

  function rememberRun(runId: string, filename: string) {
    const filtered = recentRuns.value.filter((r) => r.run_id !== runId)
    recentRuns.value = [
      {run_id: runId, filename, submitted_at: new Date().toISOString()},
      ...filtered,
    ].slice(0, 15)
  }

  async function uploadFirmware(file: File): Promise<CreateAnalysisResponse> {
    const formData = new FormData()
    formData.append('firmware', file)

    const res = await $fetch<CreateAnalysisResponse>(`${apiBase}/v1/analyses`, {
      method: 'POST',
      body: formData,
    })
    rememberRun(res.run_id, file.name)
    return res
  }

  async function fetchRunStatus(runId: string): Promise<RunRecord> {
    return await $fetch<RunRecord>(`${apiBase}/v1/analyses/${runId}`)
  }

  async function fetchRunResult(runId: string): Promise<AnalysisResult> {
    return await $fetch<AnalysisResult>(`${apiBase}/v1/analyses/${runId}/result`)
  }

  function artifactDownloadUrl(runId: string, artifactName: string): string {
    return `${apiBase}/v1/analyses/${runId}/artifacts/${artifactName}`
  }

  return {
    apiBase,
    recentRuns,
    rememberRun,
    uploadFirmware,
    fetchRunStatus,
    fetchRunResult,
    artifactDownloadUrl,
  }
}

export function severityBadgeColor(
  severity: Severity,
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
