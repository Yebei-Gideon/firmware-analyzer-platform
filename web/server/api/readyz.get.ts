// web/server/api/readyz.get.ts
import { defineEventHandler, proxyRequest } from 'h3'

export default defineEventHandler(async (event) => {
  const config = useRuntimeConfig(event)
  const targetBase = (config.apiInternalUrl || 'http://localhost:8080').replace(/\/$/, '')
  return proxyRequest(event, `${targetBase}/readyz`)
})
