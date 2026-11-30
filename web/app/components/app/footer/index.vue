<!-- web/app/components/app/footer/index.vue -->
<script setup lang="ts">
</script>

<template>
  <UFooter>
    <template #left>
      <p class="text-xs text-muted">
        Firmware Extraction, CycloneDX 1.5 SBOM &amp; Static/QEMU Analysis Engine
      </p>
    </template>

    <template #right>
      <div class="flex items-center gap-2 text-xs text-muted">
        <span>FastAPI + RQ + RustFS</span>
      </div>
    </template>
  </UFooter>
</template>
