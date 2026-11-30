<!-- web/app/pages/runs/[id]/sbom.vue -->
<script setup lang="ts">
import { severityBadgeColor, useFirmwareApi } from '~/composables/useFirmwareApi'
import type { AnalysisResult } from '~/types/analysis'

const route = useRoute()
const runId = computed(() => String(route.params.id))
const { fetchRunResult, artifactDownloadUrl } = useFirmwareApi()

const result = ref<AnalysisResult | null>(null)
const loading = ref(true)
const errorMsg = ref<string | null>(null)
const search = ref('')
const onlyVulnerable = ref(false)

onMounted(async () => {
  try {
    result.value = await fetchRunResult(runId.value)
  } catch (err: unknown) {
    errorMsg.value = err instanceof Error ? err.message : 'Unable to load SBOM.'
  } finally {
    loading.value = false
  }
})

const filteredComponents = computed(() => {
  const list = result.value?.components ?? []
  const q = search.value.trim().toLowerCase()
  return list.filter((c) => {
    if (onlyVulnerable.value && c.vulnerabilities.length === 0) return false
    if (!q) return true
    return (
      c.name.toLowerCase().includes(q)
      || c.version.toLowerCase().includes(q)
      || (c.purl ?? '').toLowerCase().includes(q)
      || c.vulnerabilities.some(v => v.cve_id.toLowerCase().includes(q))
    )
  })
})

const totalCves = computed(() =>
  (result.value?.components ?? []).reduce((sum, c) => sum + c.vulnerabilities.length, 0)
)

function cveUrl(cveId: string): string {
  const id = cveId.trim()
  if (id.toUpperCase().startsWith('CVE-')) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
}
</script>

<template>
  <UDashboardPanel id="run-sbom-panel">
    <template #header>
      <UDashboardNavbar :title="`SBOM (${filteredComponents.length}) & CVEs (${totalCves})`">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template #right>
          <UButton
            :to="artifactDownloadUrl(runId, 'sbom.cdx.json')"
            target="_blank"
            size="xs"
            color="primary"
            variant="soft"
            icon="i-lucide-file-json"
          >
            Download CycloneDX 1.5
          </UButton>
        </template>
      </UDashboardNavbar>

      <UDashboardToolbar>
        <template #left>
          <UButton
            size="xs"
            :color="onlyVulnerable ? 'error' : 'neutral'"
            :variant="onlyVulnerable ? 'solid' : 'outline'"
            icon="i-lucide-bug"
            @click="onlyVulnerable = !onlyVulnerable"
          >
            Vulnerable Packages Only
          </UButton>
        </template>
        <template #right>
          <UInput
            v-model="search"
            icon="i-lucide-search"
            size="xs"
            placeholder="Search package, purl, or CVE ID…"
            class="w-72"
          />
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
          Loading SBOM packages and OSV CVE matches…
        </div>

        <UCard v-else>
          <UTable
            :data="filteredComponents"
            :columns="[
              { accessorKey: 'name', header: 'Package' },
              { accessorKey: 'version', header: 'Version' },
              { accessorKey: 'ecosystem', header: 'Ecosystem' },
              { accessorKey: 'purl', header: 'Package URL (purl)' },
              { accessorKey: 'vulnerabilities', header: 'Matched CVEs' }
            ]"
          >
            <template #vulnerabilities-cell="{ row }">
              <div
                v-if="row.original.vulnerabilities.length > 0"
                class="flex flex-wrap gap-1"
              >
                <a
                  v-for="v in row.original.vulnerabilities"
                  :key="v.cve_id"
                  :href="cveUrl(v.cve_id)"
                  target="_blank"
                  rel="noopener noreferrer"
                  :title="v.summary || v.cve_id"
                  class="inline-flex transition-opacity hover:opacity-80"
                >
                  <UBadge
                    :color="severityBadgeColor(v.severity)"
                    size="xs"
                    class="cursor-pointer underline-offset-2 hover:underline"
                  >
                    {{ v.cve_id }}
                  </UBadge>
                </a>
              </div>
              <span
                v-else
                class="text-xs text-muted"
              >None</span>
            </template>
          </UTable>
        </UCard>
      </div>
    </template>
  </UDashboardPanel>
</template>
