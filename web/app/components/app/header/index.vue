<!-- web/app/components/app/header/index.vue -->
<script setup lang="ts">
const { data: readyStatus } = useFetch<{ status: string }>('/api/readyz', {
  server: false,
  lazy: true
})

const isReady = computed(() => readyStatus.value?.status === 'ready')
</script>

<template>
  <UHeader
    to="/"
    title="Firmware Analyzer"
  >
    <template #title>
      <div class="flex items-center gap-2.5">
        <UIcon
          name="i-lucide-cpu"
          class="size-6 text-primary"
          aria-hidden="true"
        />
        <span class="font-semibold tracking-tight text-highlighted">
          Firmware Analyzer
        </span>
        <UBadge
          color="primary"
          variant="subtle"
          size="xs"
        >
          v0.1
        </UBadge>
      </div>
    </template>

    <template #right>
      <div class="flex items-center gap-3">
        <UBadge
          :color="isReady ? 'success' : 'warning'"
          variant="subtle"
          size="sm"
          role="status"
          :aria-label="isReady ? 'Backend services ready' : 'Checking backend readiness'"
        >
          <span
            class="mr-1.5 inline-block size-2 rounded-full"
            :class="isReady ? 'bg-success' : 'bg-warning'"
            aria-hidden="true"
          />
          {{ isReady ? 'Engine Ready' : 'Connecting...' }}
        </UBadge>

        <UColorModeButton aria-label="Toggle color theme" />
      </div>
    </template>
  </UHeader>
</template>
