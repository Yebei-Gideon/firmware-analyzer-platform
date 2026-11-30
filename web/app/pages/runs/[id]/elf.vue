<!-- web/app/pages/runs/[id]/elf.vue -->
<script setup lang="ts">
import { useFirmwareApi } from '~/composables/useFirmwareApi'
import type { AnalysisResult } from '~/types/analysis'

const route = useRoute()
const runId = computed(() => String(route.params.id))
const { fetchRunResult } = useFirmwareApi()

const result = ref<AnalysisResult | null>(null)
const loading = ref(true)
const errorMsg = ref<string | null>(null)
const search = ref('')
const onlyUnprotected = ref(false)

onMounted(async () => {
  try {
    result.value = await fetchRunResult(runId.value)
  } catch (err: unknown) {
    errorMsg.value = err instanceof Error ? err.message : 'Unable to load ELF binaries.'
  } finally {
    loading.value = false
  }
})

const filteredElfs = computed(() => {
  const list = result.value?.elf_binaries ?? []
  const q = search.value.trim().toLowerCase()
  return list.filter((e) => {
    if (onlyUnprotected.value && e.mitigations.nx && e.mitigations.pie && e.mitigations.canary) {
      return false
    }
    if (!q) return true
    return (
      e.relative_path.toLowerCase().includes(q)
      || e.architecture.toLowerCase().includes(q)
    )
  })
})
</script>

<template>
  <UDashboardPanel id="run-elf-panel">
    <template #header>
      <UDashboardNavbar :title="`ELF Binary Hardening (${filteredElfs.length})`">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
      </UDashboardNavbar>

      <UDashboardToolbar>
        <template #left>
          <UButton
            size="xs"
            :color="onlyUnprotected ? 'warning' : 'neutral'"
            :variant="onlyUnprotected ? 'solid' : 'outline'"
            icon="i-lucide-shield-off"
            @click="onlyUnprotected = !onlyUnprotected"
          >
            Missing NX / PIE / Canary Only
          </UButton>
        </template>
        <template #right>
          <UInput
            v-model="search"
            icon="i-lucide-search"
            size="xs"
            placeholder="Filter binary path or architecture…"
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
          Loading ELF binary hardening report…
        </div>

        <UCard v-else>
          <UTable
            :data="filteredElfs"
            :columns="[
              { accessorKey: 'relative_path', header: 'Binary Path' },
              { accessorKey: 'architecture', header: 'Architecture' },
              { accessorKey: 'bits', header: 'Bits' },
              { accessorKey: 'mitigations', header: 'Hardening Mitigations' }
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
        </UCard>
      </div>
    </template>
  </UDashboardPanel>
</template>
