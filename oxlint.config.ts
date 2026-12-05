import oxlint from '@mzwing/oxc-config'

const config = oxlint({
  type: 'lib',
  typescript: true,
  antislop: true,
})

export default {
  ...config,
  overrides: [
    ...(config.overrides ?? []),
    {
      // The shared config only waives this rule for `cli.ts` and `cli/`. This bin entry is
      // `src/index.ts` to match `dist/index.mjs`, and nothing imports it
      files: ['src/index.ts'],
      rules: { 'antfu/no-top-level-await': 'off' },
    },
  ],
}
