<!-- web/app/pages/system.vue -->
<script setup lang="ts">
import { formatBytes, useFirmwareApi, type SystemTelemetry } from '~/composables/useFirmwareApi'

const { fetchDefaultsConfig, saveDefaultsConfig, fetchSystemTelemetry } = useFirmwareApi()

const yamlText = ref('')
const configPath = ref('/app/configs/defaults.yml')
const telemetry = ref<SystemTelemetry | null>(null)
const loading = ref(false)
const saving = ref(false)
const banner = ref<{ color: 'success' | 'error', text: string } | null>(null)

async function loadSystemState() {
  loading.value = true
  banner.value = null
  try {
    const [cfg, sys] = await Promise.all([fetchDefaultsConfig(), fetchSystemTelemetry()])
    yamlText.value = cfg.yaml_content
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

onMounted(loadSystemState)
</script>

<template>
  <UDashboardPanel id="system-panel">
    <template #header>
      <UDashboardNavbar title="Engine Telemetry & Pipeline Defaults">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template #right>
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
        </template>
      </UDashboardNavbar>
    </template>

    <template #body>
      <div class="mx-auto max-w-5xl space-y-6">
        <div
          v-if="telemetry"
          class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
        >
          <UCard>
            <p class="text-xs text-muted">
              Queue ({{ telemetry.queue_name }})
            </p>
            <p class="mt-1 font-mono text-xl font-bold text-highlighted">
              {{ telemetry.queued_jobs }} queued &middot; {{ telemetry.running_jobs }} running
            </p>
          </UCard>

          <UCard>
            <p class="text-xs text-muted">
              Failed Jobs
            </p>
            <p
              class="mt-1 font-mono text-xl font-bold"
              :class="telemetry.failed_jobs > 0 ? 'text-error' : 'text-highlighted'"
            >
              {{ telemetry.failed_jobs }}
            </p>
          </UCard>

          <UCard>
            <p class="text-xs text-muted">
              Workspace Disk Usage
            </p>
            <p class="mt-1 font-mono text-xl font-bold text-highlighted">
              {{ telemetry.total_runs_on_disk }} runs ({{ formatBytes(telemetry.workspace_bytes) }})
            </p>
          </UCard>

          <UCard>
            <p class="text-xs text-muted">
              RustFS S3 Bucket
            </p>
            <p class="mt-1 truncate font-mono text-xl font-bold text-highlighted">
              {{ telemetry.s3_bucket }}
            </p>
          </UCard>
        </div>

        <UCard>
          <template #header>
            <div class="flex items-center justify-between gap-4">
              <div>
                <h2 class="text-sm font-semibold text-highlighted">
                  Default Pipeline Configuration ({{ configPath }})
                </h2>
                <p class="text-xs text-muted">
                  Validated with Pydantic before persisting to disk.
                </p>
              </div>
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
          </template>

          <div class="space-y-4">
            <UAlert
              v-if="banner"
              :color="banner.color"
              variant="subtle"
              :description="banner.text"
            />

            <UTextarea
              v-model="yamlText"
              :rows="22"
              class="w-full font-mono text-xs"
              placeholder="Loading YAML configuration..."
            />
          </div>
        </UCard>
      </div>
    </template>
  </UDashboardPanel>
</template>
