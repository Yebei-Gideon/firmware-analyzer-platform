// web/app/app.config.ts
export default defineAppConfig({
  ui: {
    colors: {
      primary: 'green',
      neutral: 'slate',
    },
    card: {
      slots: {
        root: 'rounded-xl',
      },
    },
    badge: {
      defaultVariants: {
        variant: 'subtle',
      },
    },
  },
})
