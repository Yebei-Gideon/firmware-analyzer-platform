// web/app/app.config.ts
export default defineAppConfig({
  ui: {
    colors: {
      primary: 'cyber',
      neutral: 'carbon',
      success: 'emerald',
      warning: 'amber',
      error: 'rose',
      info: 'sky'
    },
    card: {
      slots: {
        root: 'rounded-xs ring-1 ring-default bg-default/90',
        header: 'px-4 py-3',
        body: 'p-4',
        footer: 'px-4 py-3'
      }
    },
    button: {
      slots: {
        base: 'rounded-xs font-medium'
      },
      defaultVariants: {
        size: 'sm'
      }
    },
    input: {
      slots: {
        base: 'rounded-xs'
      }
    },
    select: {
      slots: {
        base: 'rounded-xs',
        content: 'rounded-xs'
      }
    },
    textarea: {
      slots: {
        base: 'rounded-xs'
      }
    },
    badge: {
      slots: {
        base: 'rounded-xs font-mono tracking-tight'
      },
      defaultVariants: {
        variant: 'subtle'
      }
    },
    alert: {
      slots: {
        root: 'rounded-xs'
      }
    },
    modal: {
      slots: {
        content: 'rounded-xs ring-1 ring-default'
      }
    },
    table: {
      slots: {
        root: 'rounded-xs',
        th: 'text-xs font-mono uppercase tracking-wider text-muted',
        td: 'text-xs'
      }
    }
  }
})
