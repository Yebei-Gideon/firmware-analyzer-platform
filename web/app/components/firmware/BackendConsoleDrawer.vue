<!-- web/app/components/firmware/BackendConsoleDrawer.vue -->
<script setup lang="ts">
import { formatBytes, useFirmwareApi, type SystemTelemetry } from '~/composables/useFirmwareApi'

const open = defineModel<boolean>('open', { default: false })

const { fetchDefaultsConfig, saveDefaultsConfig, fetchSystemTelemetry } = useFirmwareApi()

const yamlText = ref('')
const configPath = ref('/app/configs/defaults.yml')
const telemetry = ref<SystemTelemetry | null>(null)
const loading = ref(false)
const saving = ref(false)
const statusBanner = ref<{ color: 'success' | 'error', text: string } | null>(null)

async function loadAll() {
  loading.value = true
  statusBanner.value = null
  try {
    const [cfg, sys] = await Promise.all([fetchDefaultsConfig(), fetchSystemTelemetry()])
    yamlText.value = cfg.yaml_content
    configPath.value = cfg.path
    telemetry.value = sys
  } catch (err: unknown) {
    statusBanner.value = {
      color: 'error',
      text: err instanceof Error ? err.message : 'Failed to load backend state.'
    }
  } finally {
    loading.value = false
  }
}

async function handleSave() {
  saving.value = true
  statusBanner.value = null
  try {
    const updated = await saveDefaultsConfig(yamlText.value)
    yamlText.value = updated.yaml_content
    statusBanner.value = {
      color: 'success',
      text: 'Saved configs/defaults.yml — next firmware run will use these settings immediately.'
    }
  } catch (err: unknown) {
    statusBanner.value = {
      color: 'error',
      text: err instanceof Error ? err.message : 'YAML validation failed.'
    }
  } finally {
    saving.value = false
  }
}

watch(open, (val) => {
  if (val) loadAll()
})
</script>

<template>
  <USlideover
    v-model:open="open"
    title="Backend Engine & Defaults"
    description="Inspect Redis RQ worker queues, RustFS storage, and edit configs/defaults.yml live."
  >
    <template #body>
      <div class="space-y-6">
        <!-- Live Queue & Workspace Telemetry -->
        <div
          v-if="telemetry"
          class="space-y-2"
        >
          <div class="flex items-center justify-between">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-muted">
              Worker & Storage Telemetry
            </h3>
            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              icon="i-lucide-refresh-cw"
              :loading="loading"
              @click="loadAll"
            >
              Refresh
            </UButton>
          </div>

          <div class="grid grid-cols-2 gap-2.5 text-xs">
            <div class="rounded-lg border border-default bg-elevated/50 p-2.5">
              <p class="text-muted">
                RQ Queue ({{ telemetry.queue_name }})
              </p>
              <p class="mt-0.5 font-mono font-semibold text-highlighted">
                {{ telemetry.queued_jobs }} queued &middot; {{ telemetry.running_jobs }} running
              </p>
            </div>
            <div class="rounded-lg border border-default bg-elevated/50 p-2.5">
              <p class="text-muted">
                Failed Jobs
              </p>
              <p
                class="mt-0.5 font-mono font-semibold"
                :class="telemetry.failed_jobs > 0 ? 'text-error' : 'text-highlighted'"
              >
                {{ telemetry.failed_jobs }}
              </p>
            </div>
            <div class="rounded-lg border border-default bg-elevated/50 p-2.5">
              <p class="text-muted">
                Workspace (/work/runs)
              </p>
              <p class="mt-0.5 font-mono font-semibold text-highlighted">
                {{ telemetry.total_runs_on_disk }} runs ({{ formatBytes(telemetry.workspace_bytes) }})
              </p>
            </div>
            <div class="rounded-lg border border-default bg-elevated/50 p-2.5">
              <p class="text-muted">
                RustFS S3 Bucket
              </p>
              <p class="mt-0.5 truncate font-mono font-semibold text-highlighted">
                {{ telemetry.s3_bucket }}
              </p>
            </div>
          </div>
        </div>

        <!-- Live defaults.yml Editor -->
        <div class="space-y-2">
          <div class="flex items-center justify-between">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-muted">
              Pipeline Configuration ({{ configPath }})
            </h3>
          </div>

          <UAlert
            v-if="statusBanner"
            :color="statusBanner.color"
            variant="subtle"
            :description="statusBanner.text"
          />

          <UTextarea
            v-model="yamlText"
            :rows="16"
            class="w-full font-mono text-xs"
            placeholder="Loading defaults.yml..."
          />

          <div class="flex justify-end gap-2 pt-1">
            <UButton
              color="primary"
              icon="i-lucide-save"
              :loading="saving"
              @click="handleSave"
            >
              Save defaults.yml
            </UButton>
          </div>
        </div>
      </div>
    </template>
  </USlideover>
</template>
