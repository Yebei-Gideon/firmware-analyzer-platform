<!-- web/app/pages/runs/[id]/files.vue -->
<script setup lang="ts">
import { useClipboard } from '@vueuse/core'
import {
  formatBytes,
  useFirmwareApi,
  type FilePreviewResponse
} from '~/composables/useFirmwareApi'
import type { AnalysisResult, ExtractedFileRecord, Finding } from '~/types/analysis'

interface TreeNode {
  name: string
  path: string
  isDir: boolean
  record?: ExtractedFileRecord
  findingCount: number
  children: TreeNode[]
}

const route = useRoute()
const runId = computed(() => String(route.params.id))
const { fetchRunResult, previewExtractedFile, extractedFileUrl, extractedArchiveUrl } = useFirmwareApi()
const { copy, copied } = useClipboard()

const result = ref<AnalysisResult | null>(null)
const loading = ref(true)
const errorMsg = ref<string | null>(null)

const search = ref('')
const onlyElfs = ref(false)
const onlyWithFindings = ref(false)
const expandedPaths = ref<Set<string>>(new Set(['root']))

const isPreviewModalOpen = ref(false)
const selectedFile = ref<ExtractedFileRecord | null>(null)
const filePreview = ref<FilePreviewResponse | null>(null)
const previewLoading = ref(false)
const previewError = ref<string | null>(null)

onMounted(async () => {
  try {
    result.value = await fetchRunResult(runId.value)
  } catch (err: unknown) {
    errorMsg.value = err instanceof Error ? err.message : 'Unable to load extracted files.'
  } finally {
    loading.value = false
  }
})

async function openFileModal(file?: ExtractedFileRecord) {
  if (!file) return
  selectedFile.value = file
  isPreviewModalOpen.value = true
  filePreview.value = null
  previewError.value = null

  if (file.is_symlink) return

  previewLoading.value = true
  try {
    filePreview.value = await previewExtractedFile(runId.value, file.relative_path)
  } catch (err: unknown) {
    previewError.value = err instanceof Error ? err.message : 'Unable to load file preview.'
  } finally {
    previewLoading.value = false
  }
}

watch(isPreviewModalOpen, (open) => {
  if (!open) {
    selectedFile.value = null
  }
})

const findingsByPath = computed(() => {
  const map = new Map<string, Finding[]>()
  for (const f of result.value?.findings ?? []) {
    if (!f.file_path) continue
    const arr = map.get(f.file_path) ?? []
    arr.push(f)
    map.set(f.file_path, arr)
  }
  return map
})

const filteredFiles = computed(() => {
  const files = result.value?.extracted_files ?? []
  const q = search.value.trim().toLowerCase()
  return files.filter((f) => {
    if (onlyElfs.value && !f.is_elf) return false
    if (onlyWithFindings.value && !findingsByPath.value.has(f.relative_path)) return false
    if (q && !f.relative_path.toLowerCase().includes(q) && !f.mime_type.toLowerCase().includes(q)) {
      return false
    }
    return true
  })
})

const treeRoots = computed<TreeNode[]>(() => {
  const rootMap = new Map<string, TreeNode>()

  function getOrCreateDir(parts: string[]): TreeNode {
    const fullPath = parts.join('/')
    const existing = rootMap.get(fullPath)
    if (existing) return existing

    const node: TreeNode = {
      name: parts[parts.length - 1] || '/',
      path: fullPath,
      isDir: true,
      findingCount: 0,
      children: []
    }
    rootMap.set(fullPath, node)

    if (parts.length > 1) {
      const parent = getOrCreateDir(parts.slice(0, -1))
      parent.children.push(node)
    }
    return node
  }

  const topNodes: TreeNode[] = []

  for (const file of filteredFiles.value) {
    const normalized = file.relative_path.replace(/^\/+/, '')
    const parts = normalized.split('/')
    const fileFindings = findingsByPath.value.get(file.relative_path)?.length ?? 0

    const fileNode: TreeNode = {
      name: parts[parts.length - 1] || normalized,
      path: normalized,
      isDir: false,
      record: file,
      findingCount: fileFindings,
      children: []
    }

    if (parts.length === 1) {
      topNodes.push(fileNode)
    } else {
      const parentDir = getOrCreateDir(parts.slice(0, -1))
      parentDir.children.push(fileNode)

      for (let i = 1; i < parts.length; i++) {
        const ancestor = rootMap.get(parts.slice(0, i).join('/'))
        if (ancestor) ancestor.findingCount += fileFindings
      }
    }
  }

  for (const [path, node] of rootMap.entries()) {
    if (!path.includes('/')) {
      topNodes.push(node)
    }
  }

  function sortNodes(nodes: TreeNode[]): TreeNode[] {
    return nodes
      .sort((a, b) => {
        if (a.isDir !== b.isDir) return a.isDir ? -1 : 1
        return a.name.localeCompare(b.name)
      })
      .map(n => ({ ...n, children: sortNodes(n.children) }))
  }

  return sortNodes(topNodes)
})

const visibleRows = computed(() => {
  const rows: Array<{ node: TreeNode, depth: number }> = []
  const autoExpand = Boolean(search.value.trim() || onlyElfs.value || onlyWithFindings.value)

  function walk(nodes: TreeNode[], depth: number) {
    for (const node of nodes) {
      rows.push({ node, depth })
      if (node.isDir && (autoExpand || expandedPaths.value.has(node.path))) {
        walk(node.children, depth + 1)
      }
    }
  }

  walk(treeRoots.value, 0)
  return rows
})

function toggleDir(path: string) {
  const next = new Set(expandedPaths.value)
  if (next.has(path)) {
    next.delete(path)
  } else {
    next.add(path)
  }
  expandedPaths.value = next
}

function expandAll() {
  const allDirs = new Set<string>()
  for (const f of result.value?.extracted_files ?? []) {
    const parts = f.relative_path.split('/')
    for (let i = 1; i < parts.length; i++) {
      allDirs.add(parts.slice(0, i).join('/'))
    }
  }
  expandedPaths.value = allDirs
}

function collapseAll() {
  expandedPaths.value = new Set()
}
</script>

<template>
  <UDashboardPanel id="run-files-panel">
    <template #header>
      <UDashboardNavbar :title="`Extracted Filesystem (${filteredFiles.length} / ${result?.extracted_files.length ?? 0})`">
        <template #leading>
          <UDashboardSidebarCollapse />
        </template>
        <template #right>
          <div class="flex items-center gap-2">
            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              @click="expandAll"
            >
              Expand All
            </UButton>
            <UButton
              size="xs"
              color="neutral"
              variant="ghost"
              @click="collapseAll"
            >
              Collapse
            </UButton>
            <UButton
              :to="extractedArchiveUrl(runId)"
              target="_blank"
              size="xs"
              color="primary"
              variant="soft"
              icon="i-lucide-archive"
            >
              Download .tar.gz
            </UButton>
          </div>
        </template>
      </UDashboardNavbar>

      <UDashboardToolbar>
        <template #left>
          <div class="flex items-center gap-2">
            <UButton
              size="xs"
              :color="onlyElfs ? 'primary' : 'neutral'"
              :variant="onlyElfs ? 'solid' : 'outline'"
              icon="i-lucide-binary"
              @click="onlyElfs = !onlyElfs"
            >
              ELF Only
            </UButton>
            <UButton
              size="xs"
              :color="onlyWithFindings ? 'error' : 'neutral'"
              :variant="onlyWithFindings ? 'solid' : 'outline'"
              icon="i-lucide-shield-alert"
              @click="onlyWithFindings = !onlyWithFindings"
            >
              With Findings
            </UButton>
          </div>
        </template>
        <template #right>
          <UInput
            v-model="search"
            icon="i-lucide-search"
            size="xs"
            placeholder="Filter path or MIME type…"
            class="w-72"
          />
        </template>
      </UDashboardToolbar>
    </template>

    <template #body>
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
        Loading extracted filesystem…
      </div>

      <UCard v-else-if="filteredFiles.length === 0">
        <div class="py-12 text-center space-y-2">
          <UIcon
            name="i-lucide-folder-x"
            class="mx-auto size-8 text-muted"
          />
          <p class="text-sm font-medium text-highlighted">
            No matching files in extracted tree
          </p>
          <p class="text-xs text-muted">
            Adjust your filter criteria or click any file in the tree to inspect its contents.
          </p>
        </div>
      </UCard>

      <!-- Full-Width Hierarchical File Tree -->
      <div
        v-else
        role="tree"
        aria-label="Extracted firmware filesystem"
        class="max-h-[calc(100vh-11rem)] overflow-auto rounded-xs border border-default bg-default divide-y divide-default/50"
      >
        <div
          v-for="{ node, depth } in visibleRows"
          :key="node.path"
          role="treeitem"
          :aria-expanded="node.isDir ? expandedPaths.has(node.path) : undefined"
          :aria-selected="!node.isDir && selectedFile?.relative_path === node.path"
          tabindex="0"
          class="flex items-center justify-between gap-2 px-3 py-1.5 text-xs transition-colors cursor-pointer hover:bg-elevated/70 focus-visible:outline-1 focus-visible:outline-primary"
          :class="!node.isDir && selectedFile?.relative_path === node.path ? 'bg-primary/10 text-highlighted' : ''"
          :style="{ paddingLeft: `${depth * 16 + 12}px` }"
          @click="node.isDir ? toggleDir(node.path) : openFileModal(node.record)"
          @keydown.enter.prevent="node.isDir ? toggleDir(node.path) : openFileModal(node.record)"
        >
          <div class="flex items-center gap-1.5 min-w-0">
            <UIcon
              v-if="node.isDir"
              :name="expandedPaths.has(node.path) ? 'i-lucide-chevron-down' : 'i-lucide-chevron-right'"
              class="size-3.5 shrink-0 text-muted"
            />
            <span
              v-else
              class="w-3.5 shrink-0"
            />
            <UIcon
              :name="
                node.isDir
                  ? expandedPaths.has(node.path) ? 'i-lucide-folder-open' : 'i-lucide-folder'
                  : node.record?.is_symlink ? 'i-lucide-link' : node.record?.is_elf ? 'i-lucide-cpu' : 'i-lucide-file-text'
              "
              class="size-4 shrink-0"
              :class="node.isDir ? 'text-warning' : node.record?.is_elf ? 'text-primary' : 'text-muted'"
            />
            <span
              class="truncate font-mono"
              :class="node.isDir ? 'font-semibold text-highlighted' : 'text-default'"
            >
              {{ node.name }}
            </span>
            <UBadge
              v-if="node.record?.is_elf"
              color="primary"
              size="xs"
            >
              ELF
            </UBadge>
            <UBadge
              v-if="node.record?.is_symlink"
              color="neutral"
              variant="outline"
              size="xs"
            >
              Symlink
            </UBadge>
            <UBadge
              v-if="node.findingCount > 0"
              color="error"
              size="xs"
            >
              {{ node.findingCount }}
            </UBadge>
          </div>

          <div
            v-if="!node.isDir && node.record"
            class="flex items-center gap-4 shrink-0 text-muted font-mono"
          >
            <span class="hidden sm:inline">{{ node.record.mime_type }}</span>
            <span class="w-20 text-right">{{ formatBytes(node.record.size_bytes) }}</span>
            <UIcon
              name="i-lucide-eye"
              class="size-3.5 text-muted/70"
            />
          </div>
        </div>
      </div>

      <!-- File Content & Metadata Modal -->
      <UModal
        v-model:open="isPreviewModalOpen"
        :title="selectedFile?.relative_path.split('/').pop() || 'File Inspector'"
        :description="selectedFile?.relative_path"
        :ui="{ content: 'sm:max-w-4xl' }"
      >
        <template #body>
          <div
            v-if="selectedFile"
            class="space-y-4 text-xs"
          >
            <!-- Metadata Strip -->
            <div class="grid grid-cols-2 gap-3 sm:grid-cols-4 rounded-xs border border-default bg-elevated/40 p-3">
              <div>
                <p class="text-muted">
                  Size
                </p>
                <p class="mt-0.5 font-mono font-semibold text-highlighted">
                  {{ formatBytes(selectedFile.size_bytes) }}
                </p>
              </div>
              <div>
                <p class="text-muted">
                  MIME Type
                </p>
                <p class="mt-0.5 truncate font-mono font-semibold text-highlighted">
                  {{ selectedFile.mime_type }}
                </p>
              </div>
              <div>
                <p class="text-muted">
                  Binary Format
                </p>
                <p class="mt-0.5 font-mono font-semibold text-highlighted">
                  {{ selectedFile.is_elf ? 'ELF Executable' : selectedFile.is_symlink ? 'Symbolic Link' : 'Regular File' }}
                </p>
              </div>
              <div>
                <p class="text-muted">
                  View Mode
                </p>
                <div class="mt-0.5">
                  <UBadge
                    v-if="filePreview"
                    :color="filePreview.mode === 'text' ? 'success' : 'neutral'"
                    size="xs"
                  >
                    {{ filePreview.mode === 'text' ? 'UTF-8 Text' : 'Canonical Hex Dump' }}
                  </UBadge>
                  <span
                    v-else
                    class="font-mono text-muted"
                  >—</span>
                </div>
              </div>
            </div>

            <!-- SHA-256 Bar -->
            <div
              v-if="selectedFile.sha256"
              class="flex items-center justify-between gap-2 rounded-xs border border-default bg-elevated/60 px-3 py-2"
            >
              <div class="min-w-0">
                <span class="text-muted mr-2">SHA-256:</span>
                <span class="font-mono text-highlighted break-all">{{ selectedFile.sha256 }}</span>
              </div>
              <UButton
                size="xs"
                color="neutral"
                variant="ghost"
                :icon="copied ? 'i-lucide-check' : 'i-lucide-copy'"
                @click="copy(selectedFile.sha256)"
              />
            </div>

            <!-- Associated Findings -->
            <div
              v-if="findingsByPath.get(selectedFile.relative_path)?.length"
              class="space-y-1.5"
            >
              <p class="font-semibold text-error">
                Associated Security Findings ({{ findingsByPath.get(selectedFile.relative_path)?.length }})
              </p>
              <div
                v-for="f in findingsByPath.get(selectedFile.relative_path)"
                :key="f.id"
                class="rounded-xs border border-error/30 bg-error/5 p-2.5 space-y-1"
              >
                <p class="font-semibold text-highlighted">
                  [{{ f.severity }}] {{ f.title }}
                </p>
                <p class="text-muted">
                  {{ f.description }}
                </p>
              </div>
            </div>

            <!-- Live File Content Viewer -->
            <div
              v-if="!selectedFile.is_symlink"
              class="space-y-1.5"
            >
              <div class="flex items-center justify-between">
                <p class="font-semibold text-highlighted">
                  File Contents
                </p>
                <div class="flex items-center gap-2">
                  <span
                    v-if="filePreview?.truncated"
                    class="text-[11px] text-warning font-mono"
                  >
                    Preview truncated — download for complete file
                  </span>
                  <UButton
                    v-if="filePreview?.content"
                    size="xs"
                    color="neutral"
                    variant="ghost"
                    icon="i-lucide-copy"
                    @click="copy(filePreview.content)"
                  >
                    Copy
                  </UButton>
                </div>
              </div>

              <div
                v-if="previewLoading"
                class="flex items-center gap-2 rounded-xs border border-default bg-elevated/40 p-6 text-muted"
              >
                <UIcon
                  name="i-lucide-loader-2"
                  class="size-4 animate-spin text-primary"
                />
                <span>Reading file contents…</span>
              </div>

              <UAlert
                v-else-if="previewError"
                color="error"
                variant="subtle"
                :description="previewError"
              />

              <pre
                v-else-if="filePreview"
                class="max-h-[52vh] overflow-auto rounded-xs border border-default bg-elevated p-3 font-mono text-xs leading-relaxed text-highlighted whitespace-pre"
              >{{ filePreview.content || '(Empty 0-byte file)' }}</pre>
            </div>
          </div>
        </template>

        <template #footer>
          <div class="flex w-full items-center justify-between gap-2">
            <UButton
              color="neutral"
              variant="ghost"
              @click="isPreviewModalOpen = false"
            >
              Close
            </UButton>
            <UButton
              v-if="selectedFile && !selectedFile.is_symlink"
              :to="extractedFileUrl(runId, selectedFile.relative_path)"
              target="_blank"
              color="primary"
              icon="i-lucide-download"
            >
              Download Raw File
            </UButton>
          </div>
        </template>
      </UModal>
    </template>
  </UDashboardPanel>
</template>
