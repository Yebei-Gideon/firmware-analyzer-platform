// web/nuxt.config.ts
export default defineNuxtConfig({
  modules: [
    '@nuxt/eslint',
    '@nuxt/ui',
    '@vueuse/nuxt/module'
  ],

  devtools: {
    enabled: true
  },

  app: {
    head: {
      title: 'Firmware Analyzer Platform',
      htmlAttrs: { lang: 'en' },
      meta: [
        {
          name: 'description',
          content: 'Automated firmware extraction, SBOM generation, and security static/QEMU analysis.'
        }
      ]
    }
  },

  css: ['~/assets/css/main.css'],

  ui: {
    eslint: {
      rules: {
        'no-unknown-classes': 'error',
        'no-conflicting-classes': 'error',
        'no-palette-colors': 'error'
      }
    }
  },

  runtimeConfig: {
    apiInternalUrl: process.env.NUXT_API_INTERNAL_URL || 'http://localhost:8080',
    public: {
      apiBase: '/api'
    }
  },

  eslint: {
    config: {
      stylistic: {
        commaDangle: 'never',
        braceStyle: '1tbs'
      }
    }
  }
})
