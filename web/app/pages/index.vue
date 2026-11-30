<!-- web/app/pages/index.vue -->
<script setup lang="ts">
import { useDropZone } from '@vueuse/core'
import { formatBytes, useFirmwareApi } from '~/composables/useFirmwareApi'
import type { RunRecord } from '~/types/analysis'

const router = useRouter()
const toast = useToast()
const { uploadFirmware, listServerAnalyses, recentRuns } = useFirmwareApi()

const dropZoneRef = ref<HTMLElement | null>(null)
const fileInputRef = ref<HTMLInputElement | null>(null)
const selectedFile = ref<File | null>(null)
const isUploading = ref(false)
const uploadError = ref<string | null>(null)

const serverRuns = ref<RunRecord[]>([])
const loadingRuns = ref(false)

async function refreshRuns() {
  loadingRuns.value = true
  try {
    serverRuns.value = await listServerAnalyses(30)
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
      description: `Run ID: ${res.run_id.slice(0, 12)}…`,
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

const mergedRuns = computed(() => {
  const map = new Map<string, { run_id: string, filename: string, status: string, progress_pct?: number }>()
  for (const r of serverRuns.value) {
    map.set(r.run_id, {
      run_id: r.run_id,
      filename: r.filename || 'firmware.bin',
      status: r.status,
      progress_pct: r.progress_pct
    })
  }
  for (const local of recentRuns.value) {
    if (!map.has(local.run_id)) {
      map.set(local.run_id, {
        run_id: local.run_id,
        filename: local.filename,
        status: 'RECORDED'
      })
    }
  }
  return Array.from(map.values())
})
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
              <div class="flex items-center justify-between">
                <h2 class="text-sm font-semibold text-highlighted">
                  Analysis Runs ({{ mergedRuns.length }})
                </h2>
                <UButton
                  v-if="recentRuns.length > 0"
                  size="xs"
                  color="neutral"
                  variant="ghost"
                  @click="recentRuns = []"
                >
                  Clear Local History
                </UButton>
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
              <NuxtLink
                v-for="run in mergedRuns"
                :key="run.run_id"
                :to="`/runs/${run.run_id}`"
                class="flex items-center justify-between gap-4 py-3 px-2 rounded-lg transition-colors hover:bg-elevated/60"
              >
                <div class="flex items-center gap-3 min-w-0">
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
                    </p>
                  </div>
                </div>

                <div class="flex items-center gap-3 shrink-0">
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
                  <UIcon
                    name="i-lucide-chevron-right"
                    class="size-4 text-muted"
                  />
                </div>
              </NuxtLink>
            </div>
          </UCard>
        </ClientOnly>
      </div>
    </template>
  </UDashboardPanel>
</template>
