<!-- web/app/pages/runs/[id]/findings.vue -->
<script setup lang="ts">
import { severityBadgeColor, useFirmwareApi } from '~/composables/useFirmwareApi'
import type { AnalysisResult, FindingCategory, Severity } from '~/types/analysis'

const route = useRoute()
const runId = computed(() => String(route.params.id))
const { fetchRunResult } = useFirmwareApi()

const result = ref<AnalysisResult | null>(null)
const loading = ref(true)
const errorMsg = ref<string | null>(null)

const severityFilter = ref<'ALL' | Severity>('ALL')
const categoryFilter = ref<'ALL' | FindingCategory>('ALL')
const searchQuery = ref('')

onMounted(async () => {
  try {
    result.value = await fetchRunResult(runId.value)
  } catch (err: unknown) {
    errorMsg.value = err instanceof Error ? err.message : 'Unable to load findings.'
  } finally {
    loading.value = false
  }
})

const categories = computed(() => {
  const set = new Set<FindingCategory>()
  for (const f of result.value?.findings ?? []) {
    set.add(f.category)
  }
  return ['ALL', ...Array.from(set)] as const
})

const filteredFindings = computed(() => {
  const list = result.value?.findings ?? []
  const q = searchQuery.value.trim().toLowerCase()
  return list.filter((f) => {
    if (severityFilter.value !== 'ALL' && f.severity !== severityFilter.value) return false
    if (categoryFilter.value !== 'ALL' && f.category !== categoryFilter.value) return false
    if (!q) return true
    return (
      f.title.toLowerCase().includes(q)
      || f.description.toLowerCase().includes(q)
      || (f.file_path ?? '').toLowerCase().includes(q)
      || f.id.toLowerCase().includes(q)
    )
  })
})
</script>

<template>
  <UDashboardPanel id="run-findings-panel">
    <template #header>
      <UDashboardNavbar :title="`Security Findings (${filteredFindings.length})`">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
      </UDashboardNavbar>

      <UDashboardToolbar>
        <template #left>
          <div class="flex flex-wrap items-center gap-1.5">
            <UButton
              v-for="sev in (['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const)"
              :key="sev"
              size="xs"
              :color="severityFilter === sev ? 'primary' : 'neutral'"
              :variant="severityFilter === sev ? 'solid' : 'outline'"
              @click="severityFilter = sev"
            >
              {{ sev }}
            </UButton>
          </div>
        </template>

        <template #right>
          <div class="flex flex-wrap items-center gap-2">
            <USelect
              v-model="categoryFilter"
              :items="categories as unknown as string[]"
              size="xs"
              class="w-44"
            />
            <UInput
              v-model="searchQuery"
              icon="i-lucide-search"
              size="xs"
              placeholder="Search findings or file path…"
              class="w-64"
            />
          </div>
        </template>
      </UDashboardToolbar>
    </template>

    <template #body>
      <div class="space-y-4">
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
          Loading security findings…
        </div>

        <UCard v-else-if="filteredFindings.length === 0">
          <div class="py-10 text-center text-sm text-muted">
            No findings match the active severity or search filter.
          </div>
        </UCard>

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
                <div class="flex flex-wrap items-center gap-2">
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
                  <h2 class="font-semibold text-highlighted">
                    {{ finding.title }}
                  </h2>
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
  </UDashboardPanel>
</template>
