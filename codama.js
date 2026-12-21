const IDL_PATH = './program/payment_channels/idl/payment_channels.json';

export default {
  idl: IDL_PATH,
  scripts: {
    idl: [
      { from: './codama-visitors.mjs#selectVoucherFamily', args: ['ed25519'] },
      './codama-lifecycle-visitors.mjs#addLifecycleTypes',
      './codama-visitors.mjs#addGeneratedClientAccountMetadata',
      './codama-visitors.mjs#normalizeEvents',
      {
        from: './codama-visitors.mjs#writeCodamaIdl',
        args: [IDL_PATH],
      },
    ],
    js: {
      from: '@codama/renderers-js',
      args: [
        './clients/typescript',
        {
          formatCode: true,
          syncPackageJson: false,
          // Redirect number-codec imports to our guarded encoders
          // that reject unsafe-integer JS numbers at runtime. The companion
          // narrow-codama-types.mjs script handles the compile-time half.
          dependencyMap: { solanaCodecsNumbers: '../../safe-codecs.js' },
        },
      ],
    },
    rust: {
      from: '@codama/renderers-rust',
      args: ['./clients/rust', { formatCode: true, syncCargoToml: false }],
    },
  },
};
