<!-- web/app/pages/runs/[id]/index.vue -->
<script setup lang="ts">
import { useClipboard, useIntervalFn } from '@vueuse/core'
import { formatBytes, severityBadgeColor, useFirmwareApi } from '~/composables/useFirmwareApi.ts'
import type { AnalysisResult, RunRecord, Severity } from '~/types/analysis.ts'

const route = useRoute()
const router = useRouter()
const toast = useToast()
const runId = computed(() => String(route.params.id))

const {
  fetchRunStatus,
  fetchRunResult,
  fetchRunLogs,
  cancelAnalysis,
  deleteAnalysis,
  artifactDownloadUrl
} = useFirmwareApi()
const { copy, copied } = useClipboard()

const runRecord = ref<RunRecord | null>(null)
const analysisResult = ref<AnalysisResult | null>(null)
const liveLogs = ref<string[]>([])
const loadError = ref<string | null>(null)
const isStopping = ref(false)
const isDeleting = ref(false)

const isTerminal = computed(
  () =>
    runRecord.value?.status === 'SUCCEEDED'
    || runRecord.value?.status === 'FAILED'
    || runRecord.value?.status === 'CANCELLED'
)

const displayTitle = computed(() => {
  const resName = analysisResult.value?.input?.filename
  if (resName && resName !== 'firmware.bin') return resName
  return runRecord.value?.filename || resName || 'Firmware Overview'
})

const recentEvents = computed(() => (runRecord.value?.events ?? []).slice(-6))

async function pollState() {
  try {
    const [status, logsRes] = await Promise.all([
      fetchRunStatus(runId.value),
      fetchRunLogs(runId.value, 100).catch(() => ({ run_id: runId.value, line_count: 0, lines: [] }))
    ])
    runRecord.value = status
    if (logsRes.lines?.length) {
      liveLogs.value = logsRes.lines
    }

    if (status.status === 'SUCCEEDED' && !analysisResult.value) {
      analysisResult.value = await fetchRunResult(runId.value)
      pause()
    } else if (status.status === 'FAILED' || status.status === 'CANCELLED') {
      pause()
    }
  } catch (err: unknown) {
    loadError.value = err instanceof Error ? err.message : 'Unable to fetch analysis run.'
    pause()
  }
}

const { pause } = useIntervalFn(pollState, 1200, { immediateCallback: true })

async function handleStop() {
  if (isStopping.value) return
  isStopping.value = true
  try {
    await cancelAnalysis(runId.value)
    toast.add({
      title: 'Analysis stopped',
      description: 'The running worker job has been cancelled.',
      color: 'warning',
      icon: 'i-lucide-octagon-x'
    })
    await pollState()
  } catch (err: unknown) {
    toast.add({
      title: 'Unable to stop run',
      description: err instanceof Error ? err.message : 'Cancel request failed.',
      color: 'error'
    })
  } finally {
    isStopping.value = false
  }
}

async function handleDelete() {
  if (isDeleting.value) return
  isDeleting.value = true
  try {
    pause()
    const res = await deleteAnalysis(runId.value)
    toast.add({
      title: 'Run deleted',
      description: `Freed ${formatBytes(res.freed_bytes)} on disk and removed ${res.s3_objects_deleted} S3 objects.`,
      color: 'success',
      icon: 'i-lucide-trash-2'
    })
    await router.push('/')
  } catch (err: unknown) {
    toast.add({
      title: 'Delete failed',
      description: err instanceof Error ? err.message : 'Unable to delete run.',
      color: 'error'
    })
  } finally {
    isDeleting.value = false
  }
}

const severityCounts = computed(() => {
  const counts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0
  }
  for (const f of analysisResult.value?.findings ?? []) {
    counts[f.severity] = (counts[f.severity] || 0) + 1
  }
  return counts
})

const totalVulns = computed(() =>
  (analysisResult.value?.components ?? []).reduce((acc, c) => acc + c.vulnerabilities.length, 0)
)
</script>

<template>
  <UDashboardPanel
    id="run-overview-panel"
    :ui="{ body: 'flex flex-col flex-1 min-h-0' }"
  >
    <template #header>
      <UDashboardNavbar :title="displayTitle">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>

        <template #right>
          <div class="flex items-center gap-2">
            <UBadge
              v-if="runRecord"
              :color="
                runRecord.status === 'SUCCEEDED'
                  ? 'success'
                  : runRecord.status === 'FAILED'
                    ? 'error'
                    : runRecord.status === 'CANCELLED'
                      ? 'neutral'
                      : 'warning'
              "
              size="sm"
            >
              {{ runRecord.status }}
            </UBadge>

            <UButton
              v-if="runRecord && !isTerminal"
              size="xs"
              color="error"
              variant="soft"
              icon="i-lucide-square"
              :loading="isStopping"
              @click="handleStop"
            >
              Stop Analysis
            </UButton>

            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              :icon="copied ? 'i-lucide-check' : 'i-lucide-copy'"
              @click="copy(runId)"
            >
              {{ copied ? 'Copied' : runId.slice(0, 8) }}
            </UButton>

            <UButton
              size="xs"
              color="error"
              variant="ghost"
              icon="i-lucide-trash-2"
              :loading="isDeleting"
              @click="handleDelete"
            >
              Delete
            </UButton>
          </div>
        </template>
      </UDashboardNavbar>

      <UDashboardToolbar v-if="analysisResult">
        <template #left>
          <div class="flex flex-wrap items-center gap-2">
            <UButton
              :to="`/runs/${runId}/findings`"
              size="xs"
              color="neutral"
              variant="soft"
              icon="i-lucide-shield-alert"
            >
              Findings ({{ analysisResult.findings.length }})
            </UButton>
            <UButton
              :to="`/runs/${runId}/sbom`"
              size="xs"
              color="neutral"
              variant="soft"
              icon="i-lucide-package-check"
            >
              SBOM ({{ analysisResult.components.length }}) &amp; CVEs ({{ totalVulns }})
            </UButton>
            <UButton
              :to="`/runs/${runId}/elf`"
              size="xs"
              color="neutral"
              variant="soft"
              icon="i-lucide-binary"
            >
              ELF Binaries ({{ analysisResult.elf_binaries.length }})
            </UButton>
            <UButton
              :to="`/runs/${runId}/files`"
              size="xs"
              color="neutral"
              variant="soft"
              icon="i-lucide-folder-tree"
            >
              Files ({{ analysisResult.extracted_files.length }})
            </UButton>
            <UButton
              :to="`/runs/${runId}/qemu`"
              size="xs"
              color="neutral"
              variant="soft"
              icon="i-lucide-cpu"
            >
              QEMU &amp; Logs
            </UButton>
          </div>
        </template>

        <template #right>
          <div class="flex items-center gap-2">
            <UButton
              :to="artifactDownloadUrl(runId, 'sbom.cdx.json')"
              target="_blank"
              size="xs"
              color="primary"
              variant="soft"
              icon="i-lucide-file-json"
            >
              CycloneDX 1.5
            </UButton>
            <UButton
              :to="artifactDownloadUrl(runId, 'result.json')"
              target="_blank"
              size="xs"
              color="neutral"
              variant="outline"
              icon="i-lucide-download"
            >
              result.json
            </UButton>
          </div>
        </template>
      </UDashboardToolbar>
    </template>

    <template #body>
      <div class="flex min-h-full flex-1 flex-col gap-6">
        <UAlert
          v-if="loadError || runRecord?.status === 'FAILED'"
          color="error"
          variant="subtle"
          icon="i-lucide-octagon-alert"
          title="Analysis Failed"
          :description="loadError || runRecord?.error || 'Worker reported a fatal error.'"
        />

        <UAlert
          v-else-if="runRecord?.status === 'CANCELLED'"
          color="warning"
          variant="subtle"
          icon="i-lucide-octagon-x"
          title="Analysis Cancelled"
          :description="runRecord?.error || 'Analysis was stopped by user.'"
        />

        <!-- Live Progress Card -->
        <UCard
          v-if="runRecord && !isTerminal"
          aria-live="polite"
          class="flex flex-1 flex-col"
          :ui="{ body: 'flex flex-1 flex-col min-h-0' }"
        >
          <div class="flex min-h-0 flex-1 flex-col gap-4">
            <div class="flex items-center justify-between">
              <div class="flex items-center gap-2">
                <UIcon
                  name="i-lucide-loader-2"
                  class="size-5 animate-spin text-primary"
                />
                <span class="font-medium text-highlighted">
                  {{ runRecord.status === 'QUEUED' ? 'Waiting for RQ worker…' : 'Analyzing firmware image…' }}
                </span>
              </div>
              <span class="font-mono text-sm font-semibold text-primary">
                {{ runRecord.progress_pct ?? 0 }}%
              </span>
            </div>

            <UProgress
              :model-value="runRecord.progress_pct ?? 0"
              color="primary"
            />

            <div
              v-if="recentEvents.length > 0"
              class="space-y-1.5 pt-2"
            >
              <div
                v-for="(ev, idx) in recentEvents"
                :key="idx"
                class="flex items-center justify-between text-xs text-muted"
              >
                <span>
                  <strong class="font-mono text-highlighted">[{{ ev.step }}]</strong>
                  {{ ev.message || ev.status }}
                </span>
                <span class="font-mono">{{ ev.progress_pct }}%</span>
              </div>
            </div>

            <pre
              v-if="liveLogs.length > 0"
              class="min-h-56 flex-1 overflow-auto rounded-lg bg-elevated p-3 font-mono text-xs text-highlighted"
            >{{ liveLogs.slice(-100).join('\n') }}</pre>
          </div>
        </UCard>

        <!-- Completed Overview -->
        <template v-if="analysisResult">
          <div class="grid grid-cols-2 gap-4 sm:grid-cols-5">
            <NuxtLink
              v-for="sev in (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[])"
              :key="sev"
              :to="`/runs/${runId}/findings`"
            >
              <UCard class="transition-colors hover:border-primary/60">
                <div class="space-y-1">
                  <UBadge
                    :color="severityBadgeColor(sev)"
                    size="xs"
                  >
                    {{ sev }}
                  </UBadge>
                  <p class="text-2xl font-bold text-highlighted">
                    {{ severityCounts[sev] }}
                  </p>
                </div>
              </UCard>
            </NuxtLink>
          </div>

          <div class="grid flex-1 gap-6 md:grid-cols-2">
            <UCard
              v-if="analysisResult.input"
              class="flex flex-col"
              :ui="{ body: 'flex-1' }"
            >
              <template #header>
                <h2 class="font-semibold text-highlighted">
                  Input Firmware Triage
                </h2>
              </template>
              <dl class="space-y-2.5 text-sm">
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    Filename
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ displayTitle }}
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    Size
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ formatBytes(analysisResult.input.size_bytes) }}
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    MIME Type
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ analysisResult.input.mime_type }}
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    Shannon Entropy
                  </dt>
                  <dd class="flex items-center gap-2 font-mono text-highlighted">
                    {{ analysisResult.input.shannon_entropy }} / 8.0
                    <UBadge
                      v-if="analysisResult.input.likely_encrypted"
                      color="warning"
                      size="xs"
                    >
                      High Entropy
                    </UBadge>
                  </dd>
                </div>
                <div class="space-y-1">
                  <dt class="text-muted">
                    SHA-256
                  </dt>
                  <dd class="break-all rounded bg-elevated px-2 py-1 font-mono text-xs text-highlighted">
                    {{ analysisResult.input.sha256 }}
                  </dd>
                </div>
              </dl>
            </UCard>

            <UCard
              class="flex flex-col"
              :ui="{ body: 'flex-1' }"
            >
              <template #header>
                <h2 class="font-semibold text-highlighted">
                  Pipeline Execution Summary
                </h2>
              </template>
              <dl class="space-y-2.5 text-sm">
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    Duration
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ analysisResult.duration_seconds }}s
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    Extracted Files
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ analysisResult.extraction_summary.total_extracted_files ?? 0 }}
                    ({{ formatBytes(analysisResult.extraction_summary.total_extracted_bytes) }})
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    Extractors Used
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ (analysisResult.extraction_summary.extractors_used ?? []).join(', ') || 'none' }}
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    SBOM Packages / CVEs
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ analysisResult.components.length }} packages &middot; {{ totalVulns }} CVEs
                  </dd>
                </div>
                <div class="flex justify-between gap-4">
                  <dt class="text-muted">
                    QEMU Probe
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{
                      analysisResult.emulation?.attempted
                        ? (analysisResult.emulation?.succeeded ? 'Verified' : 'Attempted')
                        : 'Skipped'
                    }}
                  </dd>
                </div>
              </dl>
            </UCard>
          </div>
        </template>
      </div>
    </template>
  </UDashboardPanel>
</template>
