<!-- web/app/pages/index.vue -->
<script setup lang="ts">
import {useDropZone} from '@vueuse/core'
import {formatBytes, useFirmwareApi} from '~/composables/useFirmwareApi'

const router = useRouter()
const toast = useToast()
const {uploadFirmware, recentRuns} = useFirmwareApi()

const dropZoneRef = ref<HTMLElement | null>(null)
const fileInputRef = ref<HTMLInputElement | null>(null)
const selectedFile = ref<File | null>(null)
const isUploading = ref(false)
const uploadError = ref<string | null>(null)

function handleFiles(files: File[] | FileList | null) {
  uploadError.value = null
  const file = files?.[0]
  if (!file) return
  selectedFile.value = file
}

const {isOverDropZone} = useDropZone(dropZoneRef, {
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
    const message
      = err instanceof Error ? err.message : 'Failed to upload firmware binary.'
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
</script>

<template>
  <UContainer class="py-10 space-y-10">
    <!-- Hero & Upload Card -->
    <div class="max-w-3xl mx-auto space-y-6">
      <div class="space-y-2 text-center">
        <h1 class="text-3xl font-bold tracking-tight text-highlighted sm:text-4xl">
          Firmware Security &amp; SBOM Analyzer
        </h1>
        <p class="text-base text-muted">
          Upload SquashFS, UBI, JFFS2, or archive firmware images for recursive unpacking,
          ELF hardening audits, secret scanning, CycloneDX 1.5 SBOM, and OSV CVE matching.
        </p>
      </div>

      <UCard>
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
                Supports .bin, .img, .squashfs, .ubi, .jffs2, .tar.gz, .zip (up to 512 MB)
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
              Clear
            </UButton>
            <div v-else/>

            <UButton
              type="submit"
              size="lg"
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
    </div>

    <!-- Recent Runs -->
    <ClientOnly>
      <div
        v-if="recentRuns.length > 0"
        class="max-w-3xl mx-auto space-y-3"
      >
        <div class="flex items-center justify-between">
          <h2 class="text-sm font-semibold uppercase tracking-wider text-muted">
            Recent Analysis Runs
          </h2>
          <UButton
            size="xs"
            color="neutral"
            variant="ghost"
            @click="recentRuns = []"
          >
            Clear History
          </UButton>
        </div>

        <div class="divide-y divide-default rounded-xl border border-default bg-default">
          <NuxtLink
            v-for="run in recentRuns"
            :key="run.run_id"
            :to="`/runs/${run.run_id}`"
            class="flex items-center justify-between px-4 py-3 transition-colors hover:bg-elevated/60 focus-visible:outline-2 focus-visible:outline-primary"
          >
            <div class="flex items-center gap-3 min-w-0">
              <UIcon
                name="i-lucide-file-code-2"
                class="size-5 shrink-0 text-primary"
                aria-hidden="true"
              />
              <div class="truncate">
                <p class="truncate text-sm font-medium text-highlighted">
                  {{ run.filename }}
                </p>
                <p class="font-mono text-xs text-muted">
                  {{ run.run_id }}
                </p>
              </div>
            </div>

            <div class="flex items-center gap-3 shrink-0">
              <span class="hidden sm:inline text-xs text-muted">
                {{ new Date(run.submitted_at).toLocaleString() }}
              </span>
              <UIcon
                name="i-lucide-chevron-right"
                class="size-4 text-muted"
                aria-hidden="true"
              />
            </div>
          </NuxtLink>
        </div>
      </div>
    </ClientOnly>
  </UContainer>
</template>
