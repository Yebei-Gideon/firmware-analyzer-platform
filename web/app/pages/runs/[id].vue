<!-- web/app/pages/runs/[id].vue -->
<script setup lang="ts">
import { useClipboard, useIntervalFn } from '@vueuse/core'
import {
  formatBytes,
  severityBadgeColor,
  useFirmwareApi
} from '~/composables/useFirmwareApi'
import type { AnalysisResult, RunRecord, Severity } from '~/types/analysis'

const route = useRoute()
const runId = computed(() => String(route.params.id))

const { fetchRunStatus, fetchRunResult, fetchRunLogs, artifactDownloadUrl } = useFirmwareApi()
const { copy, copied } = useClipboard()

const runRecord = ref<RunRecord | null>(null)
const analysisResult = ref<AnalysisResult | null>(null)
const liveLogs = ref<string[]>([])
const loadError = ref<string | null>(null)

const severityFilter = ref<'ALL' | Severity>('ALL')
const searchQuery = ref('')

const isTerminal = computed(
  () =>
    runRecord.value?.status === 'SUCCEEDED'
    || runRecord.value?.status === 'FAILED'
)

const displayTitle = computed(
  () =>
    analysisResult.value?.input?.filename
    || runRecord.value?.filename
    || 'Firmware Analysis Run'
)

const recentEvents = computed(() => (runRecord.value?.events ?? []).slice(-5))

async function pollState() {
  try {
    const [status, logsRes] = await Promise.all([
      fetchRunStatus(runId.value),
      fetchRunLogs(runId.value, 200).catch(() => ({ run_id: runId.value, line_count: 0, lines: [] }))
    ])
    runRecord.value = status
    if (logsRes.lines?.length) {
      liveLogs.value = logsRes.lines
    }

    if (status.status === 'SUCCEEDED' && !analysisResult.value) {
      analysisResult.value = await fetchRunResult(runId.value)
      pause()
    } else if (status.status === 'FAILED') {
      pause()
    }
  } catch (err: unknown) {
    loadError.value
      = err instanceof Error ? err.message : 'Unable to fetch analysis run.'
    pause()
  }
}

const { pause } = useIntervalFn(pollState, 1200, { immediateCallback: true })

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

const filteredFindings = computed(() => {
  const list = analysisResult.value?.findings ?? []
  return list.filter((f) => {
    if (severityFilter.value !== 'ALL' && f.severity !== severityFilter.value) {
      return false
    }
    if (!searchQuery.value.trim()) return true
    const q = searchQuery.value.toLowerCase()
    return (
      f.title.toLowerCase().includes(q)
      || f.description.toLowerCase().includes(q)
      || (f.file_path ?? '').toLowerCase().includes(q)
      || f.id.toLowerCase().includes(q)
    )
  })
})

const totalVulns = computed(() =>
  (analysisResult.value?.components ?? []).reduce(
    (acc, c) => acc + c.vulnerabilities.length,
    0
  )
)

const tabItems = computed(() => [
  { label: 'Overview', icon: 'i-lucide-layout-dashboard', slot: 'overview' },
  {
    label: `Findings (${analysisResult.value?.findings.length ?? 0})`,
    icon: 'i-lucide-shield-alert',
    slot: 'findings'
  },
  {
    label: `SBOM & CVEs (${analysisResult.value?.components.length ?? 0})`,
    icon: 'i-lucide-package-check',
    slot: 'sbom'
  },
  {
    label: `ELF Binaries (${analysisResult.value?.elf_binaries.length ?? 0})`,
    icon: 'i-lucide-binary',
    slot: 'elf'
  },
  {
    label: `Files & QEMU (${analysisResult.value?.extracted_files.length ?? 0})`,
    icon: 'i-lucide-folder-tree',
    slot: 'files'
  }
])
</script>

<template>
  <UContainer class="py-8 space-y-6">
    <!-- Breadcrumb & Header -->
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div class="space-y-1">
        <div class="flex items-center gap-2 text-xs text-muted">
          <NuxtLink
            to="/"
            class="hover:text-primary underline"
          >
            Analyses
          </NuxtLink>
          <span aria-hidden="true">/</span>
          <span class="font-mono">{{ runId }}</span>
          <UButton
            size="xs"
            color="neutral"
            variant="ghost"
            :icon="copied ? 'i-lucide-check' : 'i-lucide-copy'"
            :aria-label="copied ? 'Copied Run ID' : 'Copy Run ID'"
            @click="copy(runId)"
          />
        </div>

        <div class="flex items-center gap-3">
          <h1 class="text-2xl font-bold text-highlighted">
            {{ displayTitle }}
          </h1>
          <UBadge
            v-if="runRecord"
            :color="
              runRecord.status === 'SUCCEEDED'
                ? 'success'
                : runRecord.status === 'FAILED'
                  ? 'error'
                  : 'warning'
            "
            size="md"
          >
            {{ runRecord.status }}
          </UBadge>
        </div>
      </div>

      <!-- Artifact Download Actions -->
      <div
        v-if="analysisResult"
        class="flex flex-wrap items-center gap-2"
      >
        <UButton
          :to="artifactDownloadUrl(runId, 'sbom.cdx.json')"
          target="_blank"
          color="primary"
          variant="soft"
          icon="i-lucide-file-json"
          size="sm"
        >
          CycloneDX 1.5 SBOM
        </UButton>
        <UButton
          :to="artifactDownloadUrl(runId, 'result.json')"
          target="_blank"
          color="neutral"
          variant="outline"
          icon="i-lucide-download"
          size="sm"
        >
          result.json
        </UButton>
        <UButton
          :to="artifactDownloadUrl(runId, 'logs/run.log')"
          target="_blank"
          color="neutral"
          variant="outline"
          icon="i-lucide-terminal"
          size="sm"
        >
          run.log
        </UButton>
      </div>
    </div>

    <!-- Error Banner -->
    <UAlert
      v-if="loadError || runRecord?.status === 'FAILED'"
      color="error"
      variant="subtle"
      icon="i-lucide-octagon-alert"
      title="Analysis Failed"
      :description="loadError || runRecord?.error || 'Worker reported a fatal error.'"
    />

    <!-- Live Progress Card while Running -->
    <UCard
      v-if="runRecord && !isTerminal"
      aria-live="polite"
    >
      <div class="space-y-4">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-2">
            <UIcon
              name="i-lucide-loader-2"
              class="size-5 animate-spin text-primary"
              aria-hidden="true"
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
          aria-label="Firmware analysis progress"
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

        <div
          v-if="liveLogs.length > 0"
          class="space-y-1 pt-2"
        >
          <p class="text-xs font-semibold uppercase tracking-wider text-muted">
            Live Worker Log
          </p>
          <pre class="max-h-48 overflow-auto rounded-lg bg-elevated p-2.5 font-mono text-xs text-highlighted">{{
              liveLogs.slice(-25).join('\n')
          }}</pre>
        </div>
      </div>
    </UCard>

    <!-- Completed Report Tabs -->
    <UTabs
      v-if="analysisResult"
      :items="tabItems"
      class="w-full"
    >
      <!-- 1. OVERVIEW TAB -->
      <template #overview>
        <div class="pt-4 space-y-6">
          <!-- KPI Row -->
          <div class="grid grid-cols-2 gap-4 sm:grid-cols-5">
            <UCard
              v-for="sev in (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[])"
              :key="sev"
            >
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
          </div>

          <div class="grid gap-6 md:grid-cols-2">
            <!-- Input Triage Metadata -->
            <UCard v-if="analysisResult.input">
              <template #header>
                <h2 class="font-semibold text-highlighted">
                  Input Firmware Triage
                </h2>
              </template>
              <dl class="space-y-2.5 text-sm">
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

            <!-- Extraction & SBOM Summary -->
            <UCard>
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
                    SBOM Components / CVEs
                  </dt>
                  <dd class="font-mono text-highlighted">
                    {{ analysisResult.components.length }} packages &middot; {{ totalVulns }} CVEs
                  </dd>
                </div>
              </dl>
            </UCard>
          </div>
        </div>
      </template>

      <!-- 2. FINDINGS TAB -->
      <template #findings>
        <div class="pt-4 space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div
              class="flex flex-wrap items-center gap-1.5"
              role="group"
              aria-label="Filter findings by severity"
            >
              <UButton
                v-for="opt in (['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const)"
                :key="opt"
                size="xs"
                :color="severityFilter === opt ? 'primary' : 'neutral'"
                :variant="severityFilter === opt ? 'solid' : 'outline'"
                @click="severityFilter = opt"
              >
                {{ opt }}
              </UButton>
            </div>

            <UInput
              v-model="searchQuery"
              icon="i-lucide-search"
              placeholder="Search title, path, rule ID…"
              aria-label="Search findings"
              class="w-full sm:w-72"
            />
          </div>

          <div
            v-if="filteredFindings.length === 0"
            class="rounded-xl border border-default p-8 text-center text-sm text-muted"
          >
            No findings match the current filter.
          </div>

          <div
            v-else
            class="space-y-3"
          >
            <UCard
              v-for="finding in filteredFindings"
              :key="finding.id"
            >
              <div class="space-y-2">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="flex items-center gap-2">
                    <UBadge
                      :color="severityBadgeColor(finding.severity)"
                      size="sm"
                    >
                      {{ finding.severity }}
                    </UBadge>
                    <UBadge
                      color="neutral"
                      variant="outline"
                      size="xs"
                    >
                      {{ finding.category }}
                    </UBadge>
                    <h3 class="font-semibold text-highlighted">
                      {{ finding.title }}
                    </h3>
                  </div>
                  <span class="font-mono text-xs text-muted">{{ finding.id }}</span>
                </div>

                <p class="text-sm text-default">
                  {{ finding.description }}
                </p>

                <p
                  v-if="finding.file_path"
                  class="font-mono text-xs text-muted"
                >
                  File: {{ finding.file_path }}<span v-if="finding.line_number">:{{ finding.line_number }}</span>
                </p>

                <pre
                  v-if="finding.evidence"
                  class="overflow-x-auto rounded-lg bg-elevated p-2.5 font-mono text-xs text-highlighted"
                >{{ finding.evidence }}</pre>

                <p
                  v-if="finding.remediation"
                  class="text-xs text-primary"
                >
                  <strong>Remediation:</strong> {{ finding.remediation }}
                </p>
              </div>
            </UCard>
          </div>
        </div>
      </template>

      <!-- 3. SBOM & CVEs TAB -->
      <template #sbom>
        <div class="pt-4 space-y-4">
          <UTable
            :data="analysisResult.components"
            :columns="[
              { accessorKey: 'name', header: 'Package' },
              { accessorKey: 'version', header: 'Version' },
              { accessorKey: 'ecosystem', header: 'Ecosystem' },
              { accessorKey: 'purl', header: 'Package URL (purl)' },
              { accessorKey: 'vulnerabilities', header: 'CVEs' }
            ]"
          >
            <template #vulnerabilities-cell="{ row }">
              <div
                v-if="row.original.vulnerabilities.length > 0"
                class="flex flex-wrap gap-1"
              >
                <UBadge
                  v-for="v in row.original.vulnerabilities"
                  :key="v.cve_id"
                  :color="severityBadgeColor(v.severity)"
                  size="xs"
                >
                  {{ v.cve_id }}
                </UBadge>
              </div>
              <span
                v-else
                class="text-xs text-muted"
              >None</span>
            </template>
          </UTable>
        </div>
      </template>

      <!-- 4. ELF HARDENING TAB -->
      <template #elf>
        <div class="pt-4">
          <UTable
            :data="analysisResult.elf_binaries"
            :columns="[
              { accessorKey: 'relative_path', header: 'Binary Path' },
              { accessorKey: 'architecture', header: 'Arch' },
              { accessorKey: 'bits', header: 'Bits' },
              { accessorKey: 'mitigations', header: 'Mitigations (NX / PIE / RELRO / Canary)' }
            ]"
          >
            <template #mitigations-cell="{ row }">
              <div class="flex flex-wrap gap-1.5">
                <UBadge
                  :color="row.original.mitigations.nx ? 'success' : 'error'"
                  size="xs"
                >
                  NX: {{ row.original.mitigations.nx ? 'Yes' : 'No' }}
                </UBadge>
                <UBadge
                  :color="row.original.mitigations.pie ? 'success' : 'warning'"
                  size="xs"
                >
                  PIE: {{ row.original.mitigations.pie ? 'Yes' : 'No' }}
                </UBadge>
                <UBadge
                  :color="
                    row.original.mitigations.relro === 'full'
                      ? 'success'
                      : row.original.mitigations.relro === 'partial'
                        ? 'warning'
                        : 'error'
                  "
                  size="xs"
                >
                  RELRO: {{ row.original.mitigations.relro }}
                </UBadge>
                <UBadge
                  :color="row.original.mitigations.canary ? 'success' : 'error'"
                  size="xs"
                >
                  Canary: {{ row.original.mitigations.canary ? 'Yes' : 'No' }}
                </UBadge>
              </div>
            </template>
          </UTable>
        </div>
      </template>

      <!-- 5. FILES & QEMU TAB (Interactive Filesystem Tree + QEMU Probe) -->
      <template #files>
        <div class="pt-4 space-y-6">
          <UCard v-if="Object.keys(analysisResult.emulation || {}).length > 0">
            <template #header>
              <h2 class="font-semibold text-highlighted">
                QEMU User-Mode Emulation Probe
              </h2>
            </template>
            <pre class="overflow-x-auto rounded-lg bg-elevated p-3 font-mono text-xs text-highlighted">{{
                JSON.stringify(analysisResult.emulation, null, 2)
            }}</pre>
          </UCard>

          <FirmwareExtractedFileTree
            :run-id="runId"
            :files="analysisResult.extracted_files"
            :findings="analysisResult.findings"
          />
        </div>
      </template>
    </UTabs>
  </UContainer>
</template>
