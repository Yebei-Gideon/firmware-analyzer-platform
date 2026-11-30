<!-- web/app/pages/system.vue -->
<script setup lang="ts">
import { formatBytes, useFirmwareApi, type SystemTelemetry } from '~/composables/useFirmwareApi'

const toast = useToast()
const {
  fetchDefaultsConfig,
  saveDefaultsConfig,
  fetchSystemTelemetry,
  purgeFinishedAnalyses,
  recentRuns
} = useFirmwareApi()

const yamlText = ref('')
const initialYamlText = ref('')
const configPath = ref('/app/configs/defaults.yml')
const telemetry = ref<SystemTelemetry | null>(null)
const loading = ref(false)
const saving = ref(false)
const purging = ref(false)
const banner = ref<{ color: 'success' | 'error', text: string } | null>(null)

const hasUnsavedChanges = computed(() => yamlText.value !== initialYamlText.value)

async function loadSystemState() {
  loading.value = true
  banner.value = null
  try {
    const [cfg, sys] = await Promise.all([fetchDefaultsConfig(), fetchSystemTelemetry()])
    yamlText.value = cfg.yaml_content
    initialYamlText.value = cfg.yaml_content
    configPath.value = cfg.path
    telemetry.value = sys
  } catch (err: unknown) {
    banner.value = {
      color: 'error',
      text: err instanceof Error ? err.message : 'Unable to fetch system telemetry.'
    }
  } finally {
    loading.value = false
  }
}

async function handleSaveConfig() {
  saving.value = true
  banner.value = null
  try {
    const res = await saveDefaultsConfig(yamlText.value)
    yamlText.value = res.yaml_content
    initialYamlText.value = res.yaml_content
    banner.value = {
      color: 'success',
      text: 'Saved configs/defaults.yml. Subsequent analysis jobs will use the updated configuration.'
    }
  } catch (err: unknown) {
    banner.value = {
      color: 'error',
      text: err instanceof Error ? err.message : 'YAML configuration validation failed.'
    }
  } finally {
    saving.value = false
  }
}

function handleResetConfig() {
  yamlText.value = initialYamlText.value
  banner.value = null
}

async function handlePurgeStorage() {
  if (purging.value) return
  purging.value = true
  try {
    const res = await purgeFinishedAnalyses()
    recentRuns.value = []
    toast.add({
      title: `Purged ${res.deleted_runs} finished runs`,
      description: `Reclaimed ${formatBytes(res.freed_bytes)} on disk and removed ${res.s3_objects_deleted} S3 objects.`,
      color: 'success',
      icon: 'i-lucide-trash-2'
    })
    await loadSystemState()
  } catch (err: unknown) {
    toast.add({
      title: 'Purge failed',
      description: err instanceof Error ? err.message : 'Unable to purge workspace runs.',
      color: 'error'
    })
  } finally {
    purging.value = false
  }
}

onMounted(loadSystemState)
</script>

<template>
  <UDashboardPanel
    id="system-panel"
    :ui="{ body: 'flex flex-col flex-1 min-h-0' }"
  >
    <template #header>
      <UDashboardNavbar title="Engine Telemetry & Pipeline Defaults">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template #right>
          <div class="flex items-center gap-2">
            <UBadge
              v-if="telemetry"
              color="neutral"
              variant="subtle"
              size="xs"
              class="font-mono"
            >
              v{{ telemetry.version }}
            </UBadge>
            <UButton
              size="xs"
              color="neutral"
              variant="outline"
              icon="i-lucide-refresh-cw"
              :loading="loading"
              @click="loadSystemState"
            >
              Refresh Telemetry
            </UButton>
          </div>
        </template>
      </UDashboardNavbar>
    </template>

    <template #body>
      <div class="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-6">
        <!-- Uniform 4-Card Telemetry Row -->
        <div
          v-if="telemetry"
          class="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"
        >
          <UCard :ui="{ body: 'flex h-full flex-col justify-between gap-2' }">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-muted">RQ Worker Queue</span>
              <UIcon
                name="i-lucide-layers"
                class="size-4 text-primary"
              />
            </div>
            <div class="flex items-baseline gap-2 font-mono">
              <span class="text-2xl font-bold text-highlighted">{{ telemetry.running_jobs }}</span>
              <span class="text-xs text-muted">running</span>
              <span class="text-muted">&middot;</span>
              <span class="text-lg font-semibold text-highlighted">{{ telemetry.queued_jobs }}</span>
              <span class="text-xs text-muted">queued</span>
            </div>
            <p class="truncate font-mono text-[11px] text-muted">
              {{ telemetry.queue_name }}
            </p>
          </UCard>

          <UCard :ui="{ body: 'flex h-full flex-col justify-between gap-2' }">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-muted">Failed Jobs</span>
              <UIcon
                name="i-lucide-alert-circle"
                class="size-4"
                :class="telemetry.failed_jobs > 0 ? 'text-error' : 'text-muted'"
              />
            </div>
            <div class="flex items-baseline gap-2 font-mono">
              <span
                class="text-2xl font-bold"
                :class="telemetry.failed_jobs > 0 ? 'text-error' : 'text-highlighted'"
              >
                {{ telemetry.failed_jobs }}
              </span>
              <span class="text-xs text-muted">in registry</span>
            </div>
            <p class="truncate font-mono text-[11px] text-muted">
              {{ telemetry.failed_jobs > 0 ? `Latest: ${telemetry.failed_job_ids[0]}` : 'No worker failures' }}
            </p>
          </UCard>

          <UCard :ui="{ body: 'flex h-full flex-col justify-between gap-2' }">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-muted">Workspace Disk</span>
              <UIcon
                name="i-lucide-hard-drive"
                class="size-4 text-primary"
              />
            </div>
            <div class="flex items-baseline gap-2 font-mono">
              <span class="text-2xl font-bold text-highlighted">
                {{ formatBytes(telemetry.workspace_bytes) }}
              </span>
              <span class="text-xs text-muted">
                ({{ telemetry.total_runs_on_disk }} runs)
              </span>
            </div>
            <div class="flex items-center justify-between gap-2">
              <span class="text-[11px] text-muted">Local extracted cache</span>
              <UButton
                v-if="telemetry.total_runs_on_disk > 0"
                size="xs"
                color="error"
                variant="link"
                class="h-auto p-0 text-[11px]"
                :loading="purging"
                @click="handlePurgeStorage"
              >
                Purge finished
              </UButton>
            </div>
          </UCard>

          <UCard :ui="{ body: 'flex h-full flex-col justify-between gap-2' }">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-muted">RustFS S3 Storage</span>
              <UIcon
                name="i-lucide-database"
                class="size-4 text-primary"
              />
            </div>
            <p
              class="truncate font-mono text-lg font-bold text-highlighted"
              :title="telemetry.s3_bucket"
            >
              {{ telemetry.s3_bucket }}
            </p>
            <p
              class="truncate font-mono text-[11px] text-muted"
              :title="telemetry.s3_endpoint"
            >
              {{ telemetry.s3_endpoint }}
            </p>
          </UCard>
        </div>

        <!-- Full-Height YAML Configuration Card -->
        <UCard
          class="flex flex-1 flex-col min-h-0"
          :ui="{ body: 'flex flex-1 flex-col min-h-0 gap-4' }"
        >
          <template #header>
            <div class="flex flex-wrap items-center justify-between gap-4">
              <div class="space-y-0.5">
                <div class="flex items-center gap-2">
                  <h2 class="text-sm font-semibold text-highlighted">
                    Default Pipeline Configuration
                  </h2>
                  <code class="rounded bg-elevated px-1.5 py-0.5 font-mono text-xs text-muted">
                    {{ configPath }}
                  </code>
                  <UBadge
                    v-if="hasUnsavedChanges"
                    color="warning"
                    variant="subtle"
                    size="xs"
                  >
                    Unsaved changes
                  </UBadge>
                </div>
                <p class="text-xs text-muted">
                  Validated with Pydantic before persisting to disk. Changes apply to new analysis runs.
                </p>
              </div>

              <div class="flex items-center gap-2">
                <UButton
                  v-if="hasUnsavedChanges"
                  color="neutral"
                  variant="ghost"
                  size="sm"
                  icon="i-lucide-rotate-ccw"
                  @click="handleResetConfig"
                >
                  Discard
                </UButton>
                <UButton
                  color="primary"
                  size="sm"
                  icon="i-lucide-save"
                  :loading="saving"
                  @click="handleSaveConfig"
                >
                  Save defaults.yml
                </UButton>
              </div>
            </div>
          </template>

          <UAlert
            v-if="banner"
            :color="banner.color"
            variant="subtle"
            :description="banner.text"
          />

          <UTextarea
            v-model="yamlText"
            :rows="24"
            spellcheck="false"
            autocapitalize="off"
            autocomplete="off"
            autocorrect="off"
            class="w-full flex-1 font-mono text-xs leading-relaxed"
            :ui="{ base: 'h-full min-h-[26rem] font-mono text-xs leading-relaxed' }"
            placeholder="Loading YAML configuration..."
          />
        </UCard>
      </div>
    </template>
  </UDashboardPanel>
</template>
