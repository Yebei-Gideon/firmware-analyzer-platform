<!-- web/app/layouts/default.vue -->
<script setup lang="ts">
import type { NavigationMenuItem } from '@nuxt/ui'
import { useFirmwareApi } from '~/composables/useFirmwareApi'

const route = useRoute()
const router = useRouter()
const { recentRuns, listServerAnalyses } = useFirmwareApi()

const open = ref(false)
const engineStatus = ref<'checking' | 'ready' | 'degraded'>('checking')

const currentRunId = computed(() => {
  const id = route.params.id
  return typeof id === 'string' && id.length > 0 ? id : null
})

async function checkEngineHealth() {
  try {
    await $fetch('/api/readyz')
    engineStatus.value = 'ready'
  } catch {
    engineStatus.value = 'degraded'
  }
}

onMounted(async () => {
  await checkEngineHealth()
  try {
    const serverRuns = await listServerAnalyses(10)
    if (serverRuns.length > 0 && recentRuns.value.length === 0) {
      recentRuns.value = serverRuns.map(r => ({
        run_id: r.run_id,
        filename: r.filename || 'firmware.bin',
        submitted_at: r.created_at || new Date().toISOString()
      }))
    }
  } catch {
    // Ignore if backend is starting up
  }
})

const navigationGroups = computed<NavigationMenuItem[][]>(() => {
  const platformGroup: NavigationMenuItem[] = [
    {
      label: 'Upload & Runs',
      icon: 'i-lucide-upload-cloud',
      to: '/',
      active: route.path === '/',
      onSelect: () => {
        open.value = false
      }
    },
    {
      label: 'Engine & Config',
      icon: 'i-lucide-sliders-horizontal',
      to: '/system',
      active: route.path === '/system',
      onSelect: () => {
        open.value = false
      }
    }
  ]

  if (!currentRunId.value) {
    const recentItems: NavigationMenuItem[] = recentRuns.value.slice(0, 6).map(r => ({
      label: r.filename,
      icon: 'i-lucide-file-code-2',
      to: `/runs/${r.run_id}`,
      badge: r.run_id.slice(0, 6),
      onSelect: () => {
        open.value = false
      }
    }))

    return recentItems.length > 0
      ? [platformGroup, [{ label: 'Recent Runs', type: 'label' }, ...recentItems]]
      : [platformGroup]
  }

  const base = `/runs/${currentRunId.value}`
  const runGroup: NavigationMenuItem[] = [
    {
      label: `Run ${currentRunId.value.slice(0, 8)}…`,
      type: 'label'
    },
    {
      label: 'Overview',
      icon: 'i-lucide-layout-dashboard',
      to: base,
      active: route.path === base,
      onSelect: () => {
        open.value = false
      }
    },
    {
      label: 'Findings',
      icon: 'i-lucide-shield-alert',
      to: `${base}/findings`,
      active: route.path === `${base}/findings`,
      onSelect: () => {
        open.value = false
      }
    },
    {
      label: 'SBOM & CVEs',
      icon: 'i-lucide-package-check',
      to: `${base}/sbom`,
      active: route.path === `${base}/sbom`,
      onSelect: () => {
        open.value = false
      }
    },
    {
      label: 'ELF Binaries',
      icon: 'i-lucide-binary',
      to: `${base}/elf`,
      active: route.path === `${base}/elf`,
      onSelect: () => {
        open.value = false
      }
    },
    {
      label: 'Files & Preview',
      icon: 'i-lucide-folder-tree',
      to: `${base}/files`,
      active: route.path === `${base}/files`,
      onSelect: () => {
        open.value = false
      }
    },
    {
      label: 'QEMU & Logs',
      icon: 'i-lucide-cpu',
      to: `${base}/qemu`,
      active: route.path === `${base}/qemu`,
      onSelect: () => {
        open.value = false
      }
    }
  ]

  return [platformGroup, runGroup]
})

const searchGroups = computed(() => [
  {
    id: 'navigation',
    label: 'Navigation',
    items: [
      {
        id: 'nav-home',
        label: 'Upload Firmware & Runs',
        icon: 'i-lucide-upload-cloud',
        onSelect: () => router.push('/')
      },
      {
        id: 'nav-system',
        label: 'Engine Telemetry & defaults.yml',
        icon: 'i-lucide-sliders-horizontal',
        onSelect: () => router.push('/system')
      },
      ...(currentRunId.value
        ? [
            {
              id: 'run-overview',
              label: 'Run Overview',
              icon: 'i-lucide-layout-dashboard',
              onSelect: () => router.push(`/runs/${currentRunId.value}`)
            },
            {
              id: 'run-findings',
              label: 'Security Findings',
              icon: 'i-lucide-shield-alert',
              onSelect: () => router.push(`/runs/${currentRunId.value}/findings`)
            },
            {
              id: 'run-sbom',
              label: 'SBOM & CVEs',
              icon: 'i-lucide-package-check',
              onSelect: () => router.push(`/runs/${currentRunId.value}/sbom`)
            },
            {
              id: 'run-elf',
              label: 'ELF Binary Hardening',
              icon: 'i-lucide-binary',
              onSelect: () => router.push(`/runs/${currentRunId.value}/elf`)
            },
            {
              id: 'run-files',
              label: 'Extracted Files & Content Viewer',
              icon: 'i-lucide-folder-tree',
              onSelect: () => router.push(`/runs/${currentRunId.value}/files`)
            },
            {
              id: 'run-qemu',
              label: 'QEMU Emulation & Worker Logs',
              icon: 'i-lucide-cpu',
              onSelect: () => router.push(`/runs/${currentRunId.value}/qemu`)
            }
          ]
        : [])
    ]
  },
  {
    id: 'runs',
    label: 'Recent Firmware Runs',
    items: recentRuns.value.map(r => ({
      id: `run-${r.run_id}`,
      label: r.filename,
      suffix: r.run_id.slice(0, 12),
      icon: 'i-lucide-file-code-2',
      onSelect: () => router.push(`/runs/${r.run_id}`)
    }))
  }
])
</script>

<template>
  <UDashboardGroup unit="rem">
    <UDashboardSidebar
      id="firmware-sidebar"
      v-model:open="open"
      collapsible
      resizable
      class="bg-elevated/30"
    >
      <template #header="{ collapsed }">
        <NuxtLink
          to="/"
          class="flex items-center gap-2.5 px-1 py-1 min-w-0"
        >
          <div class="flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary">
            <UIcon
              name="i-lucide-cpu"
              class="size-5"
            />
          </div>
          <div
            v-if="!collapsed"
            class="min-w-0"
          >
            <p class="truncate text-sm font-bold text-highlighted">
              Firmware Analyzer
            </p>
            <p class="truncate font-mono text-[11px] text-muted">
              Security &amp; SBOM Platform
            </p>
          </div>
        </NuxtLink>
      </template>

      <template #default="{ collapsed }">
        <UDashboardSearchButton
          :collapsed="collapsed"
          class="w-full"
        />

        <UNavigationMenu
          :collapsed="collapsed"
          :items="navigationGroups"
          orientation="vertical"
          tooltip
          popover
        />
      </template>

      <template #footer="{ collapsed }">
        <div class="flex w-full items-center justify-between gap-2 px-1">
          <UBadge
            :color="engineStatus === 'ready' ? 'success' : engineStatus === 'degraded' ? 'error' : 'neutral'"
            variant="subtle"
            size="sm"
            class="truncate"
          >
            <span
              class="mr-1.5 inline-block size-2 rounded-full"
              :class="
                engineStatus === 'ready'
                  ? 'bg-success'
                  : engineStatus === 'degraded'
                    ? 'bg-error'
                    : 'bg-neutral'
              "
            />
            <span v-if="!collapsed">
              {{ engineStatus === 'ready' ? 'Engine Ready' : engineStatus === 'degraded' ? 'Engine Offline' : 'Checking…' }}
            </span>
          </UBadge>

          <UColorModeButton
            v-if="!collapsed"
            size="xs"
          />
        </div>
      </template>
    </UDashboardSidebar>

    <UDashboardSearch :groups="searchGroups" />

    <slot />
  </UDashboardGroup>
</template>
