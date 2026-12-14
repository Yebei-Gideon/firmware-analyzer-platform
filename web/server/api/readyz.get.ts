export default defineEventHandler(async (event) => {
  const config = useRuntimeConfig(event)
  const targetBase = String(
    config.apiInternalUrl || config.public.apiBase || 'http://localhost:8080'
  ).replace(/\/$/, '')
  return await $fetch(`${targetBase}/readyz`)
})
