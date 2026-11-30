<!-- web/app/pages/runs/[id]/qemu.vue -->
<script setup lang="ts">
import { useFirmwareApi } from '~/composables/useFirmwareApi'
import type { AnalysisResult } from '~/types/analysis'

const route = useRoute()
const runId = computed(() => String(route.params.id))
const { fetchRunResult, fetchRunLogs, artifactDownloadUrl } = useFirmwareApi()

const result = ref<AnalysisResult | null>(null)
const logs = ref<string[]>([])
const loading = ref(true)
const errorMsg = ref<string | null>(null)

onMounted(async () => {
  try {
    const [res, logData] = await Promise.all([
      fetchRunResult(runId.value),
      fetchRunLogs(runId.value, 2000).catch(() => ({ run_id: runId.value, line_count: 0, lines: [] }))
    ])
    result.value = res
    logs.value = logData.lines ?? []
  } catch (err: unknown) {
    errorMsg.value = err instanceof Error ? err.message : 'Unable to load QEMU emulation & logs.'
  } finally {
    loading.value = false
  }
})
</script>

<template>
  <UDashboardPanel id="run-qemu-panel">
    <template #header>
      <UDashboardNavbar title="QEMU User-Mode Emulation & Worker Logs">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template #right>
          <UButton
            :to="artifactDownloadUrl(runId, 'logs/run.log')"
            target="_blank"
            size="xs"
            color="neutral"
            variant="outline"
            icon="i-lucide-terminal"
          >
            Download run.log
          </UButton>
        </template>
      </UDashboardNavbar>
    </template>

    <template #body>
      <div class="space-y-6">
        <UAlert
          v-if="errorMsg"
          color="error"
          variant="subtle"
          :description="errorMsg"
        />

        <div
          v-else-if="loading"
          class="py-12 text-center text-sm text-muted"
        >
          Loading QEMU probe results and worker execution logs…
        </div>

        <template v-else-if="result">
          <UCard>
            <template #header>
              <div class="flex items-center justify-between">
                <h2 class="text-sm font-semibold text-highlighted">
                  QEMU User-Mode Emulation Probe
                </h2>
                <UBadge
                  :color="
                    result.emulation?.succeeded
                      ? 'success'
                      : result.emulation?.attempted
                        ? 'warning'
                        : 'neutral'
                  "
                  size="sm"
                >
                  {{
                    result.emulation?.succeeded
                      ? 'Succeeded'
                      : result.emulation?.attempted
                        ? 'Attempted'
                        : 'Not Attempted'
                  }}
                </UBadge>
              </div>
            </template>

            <pre class="overflow-x-auto rounded-lg bg-elevated p-4 font-mono text-xs text-highlighted">{{ JSON.stringify(result.emulation, null, 2) }}</pre>
          </UCard>

          <UCard>
            <template #header>
              <h2 class="text-sm font-semibold text-highlighted">
                Worker Pipeline Log ({{ logs.length }} lines)
              </h2>
            </template>

            <pre class="max-h-[520px] overflow-auto rounded-lg bg-elevated p-4 font-mono text-xs leading-relaxed text-highlighted">{{ logs.join('\n') || 'No log lines recorded.' }}</pre>
          </UCard>
        </template>
      </div>
    </template>
  </UDashboardPanel>
</template>
