<!-- web/app/components/firmware/ExtractedFileTree.vue -->
<script setup lang="ts">
import {
  formatBytes,
  useFirmwareApi,
  type FilePreviewResponse
} from '~/composables/useFirmwareApi'
import type { ExtractedFileRecord, Finding } from '~/types/analysis'

interface TreeNode {
  name: string
  path: string
  isDir: boolean
  record?: ExtractedFileRecord
  findingCount: number
  children: TreeNode[]
}

const props = defineProps<{
  runId: string
  files: ExtractedFileRecord[]
  findings: Finding[]
}>()

const { previewExtractedFile, extractedFileUrl, extractedArchiveUrl } = useFirmwareApi()
const search = ref('')
const onlyElfs = ref(false)
const onlyWithFindings = ref(false)
const expandedPaths = ref<Set<string>>(new Set(['root']))
const selectedFile = ref<ExtractedFileRecord | null>(null)

const filePreview = ref<FilePreviewResponse | null>(null)
const previewLoading = ref(false)
const previewError = ref<string | null>(null)

watch(selectedFile, async (file) => {
  filePreview.value = null
  previewError.value = null
  if (!file || file.is_symlink) return

  previewLoading.value = true
  try {
    filePreview.value = await previewExtractedFile(props.runId, file.relative_path)
  } catch (err: unknown) {
    previewError.value = err instanceof Error ? err.message : 'Unable to load file preview.'
  } finally {
    previewLoading.value = false
  }
})

const findingsByPath = computed(() => {
  const map = new Map<string, Finding[]>()
  for (const f of props.findings) {
    if (!f.file_path) continue
    const arr = map.get(f.file_path) ?? []
    arr.push(f)
    map.set(f.file_path, arr)
  }
  return map
})

const filteredFiles = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.files.filter((f) => {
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

      // Propagate finding counts up ancestor directories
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

interface FlattenedRow {
  node: TreeNode
  depth: number
}

const visibleRows = computed<FlattenedRow[]>(() => {
  const rows: FlattenedRow[] = []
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
  for (const f of props.files) {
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
  <div class="space-y-4">
    <!-- Toolbar -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-2">
        <UInput
          v-model="search"
          icon="i-lucide-search"
          placeholder="Filter path or MIME type…"
          aria-label="Filter extracted filesystem tree"
          class="w-64 sm:w-80"
        />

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

      <div class="flex items-center gap-2">
        <span class="text-xs text-muted">
          {{ filteredFiles.length }} / {{ files.length }} files
        </span>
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
          color="neutral"
          variant="outline"
          icon="i-lucide-archive"
        >
          .tar.gz
        </UButton>
      </div>
    </div>

    <!-- Empty State -->
    <UCard v-if="files.length === 0">
      <div class="py-8 text-center space-y-2">
        <UIcon
          name="i-lucide-folder-x"
          class="mx-auto size-8 text-muted"
          aria-hidden="true"
        />
        <p class="text-sm font-medium text-highlighted">
          No extracted filesystem entries found
        </p>
        <p class="text-xs text-muted">
          The uploaded image may be encrypted, raw bootloader code, or an unrecognized container format.
        </p>
      </div>
    </UCard>

    <!-- Tree + Inspector Split Layout -->
    <div
      v-else
      class="grid gap-4 lg:grid-cols-12"
    >
      <!-- Hierarchical Tree Panel -->
      <div
        role="tree"
        aria-label="Extracted firmware filesystem"
        class="lg:col-span-6 max-h-[680px] overflow-auto rounded-xl border border-default bg-default divide-y divide-default/50"
      >
        <div
          v-for="{ node, depth } in visibleRows"
          :key="node.path"
          role="treeitem"
          :aria-expanded="node.isDir ? expandedPaths.has(node.path) : undefined"
          :aria-selected="!node.isDir && selectedFile?.relative_path === node.path"
          tabindex="0"
          class="flex items-center justify-between gap-2 px-3 py-1.5 text-xs transition-colors cursor-pointer hover:bg-elevated/70 focus-visible:outline-2 focus-visible:outline-primary"
          :class="
            !node.isDir && selectedFile?.relative_path === node.path
              ? 'bg-primary/10 text-highlighted'
              : ''
          "
          :style="{ paddingLeft: `${depth * 16 + 12}px` }"
          @click="node.isDir ? toggleDir(node.path) : (selectedFile = node.record ?? null)"
          @keydown.enter.prevent="node.isDir ? toggleDir(node.path) : (selectedFile = node.record ?? null)"
        >
          <div class="flex items-center gap-1.5 min-w-0">
            <UIcon
              v-if="node.isDir"
              :name="expandedPaths.has(node.path) ? 'i-lucide-chevron-down' : 'i-lucide-chevron-right'"
              class="size-3.5 shrink-0 text-muted"
              aria-hidden="true"
            />
            <span
              v-else
              class="w-3.5 shrink-0"
            />

            <UIcon
              :name="
                node.isDir
                  ? expandedPaths.has(node.path)
                    ? 'i-lucide-folder-open'
                    : 'i-lucide-folder'
                  : node.record?.is_symlink
                    ? 'i-lucide-link'
                    : node.record?.is_elf
                      ? 'i-lucide-cpu'
                      : 'i-lucide-file-text'
              "
              class="size-4 shrink-0"
              :class="
                node.isDir
                  ? 'text-amber-500'
                  : node.record?.is_elf
                    ? 'text-primary'
                    : 'text-muted'
              "
              aria-hidden="true"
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
            class="flex items-center gap-3 shrink-0 text-muted font-mono"
          >
            <span class="hidden sm:inline">{{ node.record.mime_type }}</span>
            <span>{{ formatBytes(node.record.size_bytes) }}</span>
          </div>
        </div>
      </div>

      <!-- Selected File Details & Live Content Viewer -->
      <UCard class="lg:col-span-6 h-fit">
        <template #header>
          <div class="flex items-center justify-between gap-2">
            <h3 class="text-sm font-semibold text-highlighted">
              File Inspector &amp; Content Viewer
            </h3>
            <UBadge
              v-if="filePreview"
              :color="filePreview.mode === 'text' ? 'success' : 'neutral'"
              variant="soft"
              size="xs"
            >
              {{ filePreview.mode === 'text' ? 'UTF-8 Text' : 'Hex Dump' }}
            </UBadge>
          </div>
        </template>

        <div
          v-if="!selectedFile"
          class="py-16 text-center text-xs text-muted"
        >
          Select any file in the tree to view its contents, SHA-256 hash, MIME type, or findings.
        </div>

        <div
          v-else
          class="space-y-4 text-xs"
        >
          <div class="space-y-1">
            <p class="text-muted">
              Relative Path
            </p>
            <p class="break-all rounded bg-elevated p-2 font-mono text-highlighted">
              {{ selectedFile.relative_path }}
            </p>
          </div>

          <div class="grid grid-cols-2 gap-2">
            <div>
              <p class="text-muted">
                Size
              </p>
              <p class="font-mono font-medium text-highlighted">
                {{ formatBytes(selectedFile.size_bytes) }}
              </p>
            </div>
            <div>
              <p class="text-muted">
                Type
              </p>
              <p class="font-mono font-medium text-highlighted">
                {{ selectedFile.mime_type }}
              </p>
            </div>
          </div>

          <div
            v-if="selectedFile.sha256"
            class="space-y-1"
          >
            <p class="text-muted">
              SHA-256
            </p>
            <p class="break-all rounded bg-elevated p-2 font-mono text-highlighted">
              {{ selectedFile.sha256 }}
            </p>
          </div>

          <!-- Live File Content Preview -->
          <div
            v-if="!selectedFile.is_symlink"
            class="space-y-1.5"
          >
            <div class="flex items-center justify-between">
              <p class="font-semibold text-highlighted">
                File Contents
              </p>
              <span
                v-if="filePreview?.truncated"
                class="text-[11px] text-warning"
              >
                Preview truncated (download for full file)
              </span>
            </div>

            <div
              v-if="previewLoading"
              class="flex items-center gap-2 rounded-lg border border-default bg-elevated/40 p-4 text-muted"
            >
              <UIcon
                name="i-lucide-loader-2"
                class="size-4 animate-spin text-primary"
                aria-hidden="true"
              />
              <span>Loading file contents…</span>
            </div>

            <UAlert
              v-else-if="previewError"
              color="error"
              variant="subtle"
              :description="previewError"
            />

            <pre
              v-else-if="filePreview"
              class="max-h-96 overflow-auto rounded-lg border border-default bg-elevated p-3 font-mono text-xs leading-relaxed text-highlighted whitespace-pre"
            >{{ filePreview.content || '(Empty 0-byte file)' }}</pre>
          </div>

          <div
            v-if="findingsByPath.get(selectedFile.relative_path)?.length"
            class="space-y-1.5"
          >
            <p class="font-semibold text-error">
              Associated Findings ({{ findingsByPath.get(selectedFile.relative_path)?.length }})
            </p>
            <div
              v-for="f in findingsByPath.get(selectedFile.relative_path)"
              :key="f.id"
              class="rounded border border-error/30 bg-error/5 p-2 space-y-1"
            >
              <p class="font-semibold text-highlighted">
                {{ f.title }}
              </p>
              <p class="text-muted">
                {{ f.description }}
              </p>
            </div>
          </div>

          <UButton
            v-if="!selectedFile.is_symlink"
            :to="extractedFileUrl(runId, selectedFile.relative_path)"
            target="_blank"
            block
            color="primary"
            variant="soft"
            icon="i-lucide-download"
            size="sm"
          >
            Download Extracted File
          </UButton>
        </div>
      </UCard>
    </div>
  </div>
</template>
