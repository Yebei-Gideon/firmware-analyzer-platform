<!-- web/app/pages/index.vue -->
<script setup lang="ts">
import { useDropZone } from '@vueuse/core'
import { formatBytes, useFirmwareApi } from '~/composables/useFirmwareApi'
import type { RunRecord } from '~/types/analysis'

const router = useRouter()
const toast = useToast()
const {
  uploadFirmware,
  listServerAnalyses,
  cancelAnalysis,
  deleteAnalysis,
  purgeFinishedAnalyses,
  recentRuns,
  forgetRun
} = useFirmwareApi()

const dropZoneRef = ref<HTMLElement | null>(null)
const fileInputRef = ref<HTMLInputElement | null>(null)
const selectedFile = ref<File | null>(null)
const isUploading = ref(false)
const uploadError = ref<string | null>(null)

const serverRuns = ref<(RunRecord & { disk_bytes?: number })[]>([])
const loadingRuns = ref(false)
const cancellingIds = ref<Record<string, boolean>>({})
const deletingIds = ref<Record<string, boolean>>({})
const purgingAll = ref(false)

async function refreshRuns() {
  loadingRuns.value = true
  try {
    serverRuns.value = await listServerAnalyses(50)
  } catch {
    serverRuns.value = []
  } finally {
    loadingRuns.value = false
  }
}

onMounted(refreshRuns)

function handleFiles(files: File[] | FileList | null) {
  uploadError.value = null
  const file = files?.[0]
  if (!file) return
  selectedFile.value = file
}

const { isOverDropZone } = useDropZone(dropZoneRef, {
  onDrop: handleFiles,
  multiple: false
})

function onInputChange(event: Event) {
  const target = event.target as HTMLInputElement
  handleFiles(target.files)
}

async function submitFirmware() {
  if (!selectedFile.value || isUploading.value) return
  isUploading.value = true
  uploadError.value = null

  try {
    const res = await uploadFirmware(selectedFile.value)
    toast.add({
      title: 'Firmware queued for analysis',
      description: `${selectedFile.value.name} (${res.run_id.slice(0, 12)}…)`,
      color: 'success',
      icon: 'i-lucide-check-circle'
    })
    await router.push(`/runs/${res.run_id}`)
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to upload firmware binary.'
    uploadError.value = message
    toast.add({
      title: 'Upload failed',
      description: message,
      color: 'error',
      icon: 'i-lucide-alert-circle'
    })
  } finally {
    isUploading.value = false
  }
}

async function handleStopRun(runId: string) {
  if (cancellingIds.value[runId]) return
  cancellingIds.value[runId] = true
  try {
    await cancelAnalysis(runId)
    toast.add({
      title: 'Analysis stopped',
      description: `Run ${runId.slice(0, 12)}… was cancelled.`,
      color: 'warning',
      icon: 'i-lucide-octagon-x'
    })
    await refreshRuns()
  } catch (err: unknown) {
    toast.add({
      title: 'Failed to stop analysis',
      description: err instanceof Error ? err.message : 'Unable to cancel run.',
      color: 'error'
    })
  } finally {
    cancellingIds.value[runId] = false
  }
}

async function handleDeleteRun(runId: string, isOnServer: boolean) {
  if (deletingIds.value[runId]) return
  deletingIds.value[runId] = true
  try {
    if (isOnServer) {
      const res = await deleteAnalysis(runId)
      toast.add({
        title: 'Run deleted',
        description: `Freed ${formatBytes(res.freed_bytes)} on disk (${res.s3_objects_deleted} S3 objects removed).`,
        color: 'success',
        icon: 'i-lucide-trash-2'
      })
      await refreshRuns()
    } else {
      forgetRun(runId)
    }
  } catch (err: unknown) {
    toast.add({
      title: 'Delete failed',
      description: err instanceof Error ? err.message : 'Unable to delete run.',
      color: 'error'
    })
  } finally {
    deletingIds.value[runId] = false
  }
}

async function handlePurgeFinished() {
  if (purgingAll.value) return
  purgingAll.value = true
  try {
    const res = await purgeFinishedAnalyses()
    const activeIds = new Set(
      serverRuns.value
        .filter(r => r.status === 'QUEUED' || r.status === 'RUNNING')
        .map(r => r.run_id)
    )
    recentRuns.value = recentRuns.value.filter(r => activeIds.has(r.run_id))
    toast.add({
      title: `Purged ${res.deleted_runs} finished runs`,
      description: `Reclaimed ${formatBytes(res.freed_bytes)} on disk and removed ${res.s3_objects_deleted} S3 objects.`,
      color: 'success',
      icon: 'i-lucide-trash-2'
    })
    await refreshRuns()
  } catch (err: unknown) {
    toast.add({
      title: 'Cleanup failed',
      description: err instanceof Error ? err.message : 'Unable to purge runs.',
      color: 'error'
    })
  } finally {
    purgingAll.value = false
  }
}

const mergedRuns = computed(() => {
  const localNames = new Map<string, string>()
  for (const local of recentRuns.value) {
    if (local.filename && local.filename !== 'firmware.bin') {
      localNames.set(local.run_id, local.filename)
    }
  }

  const map = new Map<
    string,
    {
      run_id: string
      filename: string
      status: string
      progress_pct?: number
      disk_bytes?: number
      is_on_server: boolean
    }
  >()

  for (const r of serverRuns.value) {
    const resolvedName
      = r.filename && r.filename !== 'firmware.bin'
        ? r.filename
        : localNames.get(r.run_id) || r.filename || 'firmware.bin'
    map.set(r.run_id, {
      run_id: r.run_id,
      filename: resolvedName,
      status: r.status,
      progress_pct: r.progress_pct,
      disk_bytes: r.disk_bytes,
      is_on_server: true
    })
  }

  for (const local of recentRuns.value) {
    if (!map.has(local.run_id)) {
      map.set(local.run_id, {
        run_id: local.run_id,
        filename: local.filename,
        status: 'RECORDED',
        is_on_server: false
      })
    }
  }

  return Array.from(map.values())
})

const totalWorkspaceBytes = computed(() =>
  serverRuns.value.reduce((sum, r) => sum + (r.disk_bytes ?? 0), 0)
)
</script>

<template>
  <UDashboardPanel id="home-panel">
    <template #header>
      <UDashboardNavbar title="Firmware Analysis Workspace">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template #right>
          <UButton
            size="xs"
            color="neutral"
            variant="outline"
            icon="i-lucide-refresh-cw"
            :loading="loadingRuns"
            @click="refreshRuns"
          >
            Refresh Runs
          </UButton>
        </template>
      </UDashboardNavbar>
    </template>

    <template #body>
      <div class="mx-auto max-w-5xl space-y-8">
        <!-- Upload Card -->
        <UCard>
          <template #header>
            <div class="space-y-1">
              <h1 class="text-lg font-bold text-highlighted">
                Upload Firmware Image
              </h1>
              <p class="text-xs text-muted">
                Supports SquashFS, UBI, JFFS2, CPIO, TAR.GZ, ZIP, and monolithic binaries for recursive extraction, ELF
                auditing, CycloneDX 1.5 SBOM, OSV CVE matching, and QEMU user-mode emulation.
              </p>
            </div>
          </template>

          <form
            class="space-y-5"
            @submit.prevent="submitFirmware"
          >
            <div
              ref="dropZoneRef"
              role="button"
              tabindex="0"
              aria-label="Upload firmware binary file. Press Enter or Space to browse."
              class="relative flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-10 text-center transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
              :class="
                isOverDropZone
                  ? 'border-primary bg-primary/10'
                  : 'border-default hover:border-primary/60 bg-elevated/40'
              "
              @click="fileInputRef?.click()"
              @keydown.enter.prevent="fileInputRef?.click()"
              @keydown.space.prevent="fileInputRef?.click()"
            >
              <input
                ref="fileInputRef"
                type="file"
                class="sr-only"
                aria-hidden="true"
                tabindex="-1"
                @change="onInputChange"
              >

              <div class="mb-3 rounded-full bg-primary/10 p-3 text-primary">
                <UIcon
                  name="i-lucide-upload-cloud"
                  class="size-8"
                  aria-hidden="true"
                />
              </div>

              <template v-if="selectedFile">
                <p class="text-base font-semibold text-highlighted">
                  {{ selectedFile.name }}
                </p>
                <p class="mt-1 text-xs text-muted">
                  {{ formatBytes(selectedFile.size) }} &middot; Click or drop another file to replace
                </p>
              </template>
              <template v-else>
                <p class="text-base font-medium text-highlighted">
                  Drop your firmware binary here, or <span class="text-primary underline">browse</span>
                </p>
                <p class="mt-1 text-xs text-muted">
                  .bin, .img, .squashfs, .ubi, .jffs2, .cpio, .tar.gz, .zip (up to 512 MB)
                </p>
              </template>
            </div>

            <UAlert
              v-if="uploadError"
              color="error"
              variant="subtle"
              icon="i-lucide-alert-triangle"
              title="Upload Error"
              :description="uploadError"
            />

            <div class="flex items-center justify-between gap-4">
              <UButton
                v-if="selectedFile"
                type="button"
                color="neutral"
                variant="ghost"
                icon="i-lucide-x"
                @click="selectedFile = null"
              >
                Clear Selection
              </UButton>
              <div v-else />

              <UButton
                type="submit"
                size="md"
                color="primary"
                icon="i-lucide-play"
                :disabled="!selectedFile"
                :loading="isUploading"
              >
                {{ isUploading ? 'Uploading & Queueing…' : 'Start Firmware Analysis' }}
              </UButton>
            </div>
          </form>
        </UCard>

        <!-- Analysis Runs Table -->
        <ClientOnly>
          <UCard>
            <template #header>
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex items-center gap-2">
                  <h2 class="text-sm font-semibold text-highlighted">
                    Analysis Runs ({{ mergedRuns.length }})
                  </h2>
                  <span
                    v-if="totalWorkspaceBytes > 0"
                    class="text-xs text-muted"
                  >
                    &middot; {{ formatBytes(totalWorkspaceBytes) }} used
                  </span>
                </div>

                <div class="flex items-center gap-2">
                  <UButton
                    v-if="mergedRuns.length > 0"
                    size="xs"
                    color="error"
                    variant="soft"
                    icon="i-lucide-trash-2"
                    :loading="purgingAll"
                    @click="handlePurgeFinished"
                  >
                    Delete All Finished Runs
                  </UButton>
                </div>
              </div>
            </template>

            <div
              v-if="mergedRuns.length === 0"
              class="py-10 text-center text-xs text-muted"
            >
              No firmware analysis runs yet. Upload a firmware image above to begin.
            </div>

            <div
              v-else
              class="divide-y divide-default"
            >
              <div
                v-for="run in mergedRuns"
                :key="run.run_id"
                class="flex items-center justify-between gap-4 py-3 px-2 rounded-lg transition-colors hover:bg-elevated/60"
              >
                <NuxtLink
                  :to="`/runs/${run.run_id}`"
                  class="flex items-center gap-3 min-w-0 flex-1"
                >
                  <UIcon
                    name="i-lucide-file-code-2"
                    class="size-5 shrink-0 text-primary"
                  />
                  <div class="min-w-0">
                    <p class="truncate text-sm font-medium text-highlighted">
                      {{ run.filename }}
                    </p>
                    <p class="font-mono text-xs text-muted">
                      {{ run.run_id }}
                      <span v-if="run.disk_bytes">
                        &middot; {{ formatBytes(run.disk_bytes) }}
                      </span>
                    </p>
                  </div>
                </NuxtLink>

                <div class="flex items-center gap-2 shrink-0">
                  <UBadge
                    :color="
                      run.status === 'SUCCEEDED'
                        ? 'success'
                        : run.status === 'FAILED'
                          ? 'error'
                          : run.status === 'RUNNING' || run.status === 'QUEUED'
                            ? 'warning'
                            : 'neutral'
                    "
                    size="xs"
                  >
                    {{ run.status }}
                  </UBadge>

                  <UButton
                    v-if="run.status === 'RUNNING' || run.status === 'QUEUED'"
                    size="xs"
                    color="error"
                    variant="soft"
                    icon="i-lucide-square"
                    :loading="!!cancellingIds[run.run_id]"
                    @click.stop="handleStopRun(run.run_id)"
                  >
                    Stop
                  </UButton>

                  <UButton
                    size="xs"
                    color="neutral"
                    variant="ghost"
                    icon="i-lucide-trash-2"
                    aria-label="Delete run and free storage"
                    :loading="!!deletingIds[run.run_id]"
                    @click.stop="handleDeleteRun(run.run_id, run.is_on_server)"
                  />

                  <NuxtLink
                    :to="`/runs/${run.run_id}`"
                    class="inline-flex items-center p-1 text-muted hover:text-highlighted"
                  >
                    <UIcon
                      name="i-lucide-chevron-right"
                      class="size-4"
                    />
                  </NuxtLink>
                </div>
              </div>
            </div>
          </UCard>
        </ClientOnly>
      </div>
    </template>
  </UDashboardPanel>
</template>
