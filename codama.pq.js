// IDL of the `pq` deployment (Solex.toml [channels.pq]): typed vouchers
// instead of Ed25519. Generated with `just generate-idl-pq`; no clients are
// rendered from it yet.
const IDL_PATH = './program/payment_channels/idl/payment_channels_pq.json';

export default {
  idl: IDL_PATH,
  scripts: {
    idl: [
      { from: './codama-visitors.mjs#selectVoucherFamily', args: ['typed'] },
      './codama-lifecycle-visitors.mjs#addLifecycleTypes',
      './codama-visitors.mjs#addGeneratedClientAccountMetadata',
      './codama-visitors.mjs#normalizeEvents',
      {
        from: './codama-visitors.mjs#writeCodamaIdl',
        args: [IDL_PATH],
      },
    ],
  },
};
