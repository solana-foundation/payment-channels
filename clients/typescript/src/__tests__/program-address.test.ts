import { type Address, createNoopSigner, getProgramDerivedAddress } from '@solana/kit';
import { describe, expect, it } from 'vitest';
import {
  getDistributeInstruction,
  getDistributeInstructionAsync,
  getEmitEventInstructionAsync,
  getOpenInstruction,
  getOpenInstructionAsync,
  PAYMENT_CHANNELS_PROGRAM_ADDRESS,
} from '../generated/index.js';

// Any valid base58 address works; system program is the easiest to grab.
const SYSTEM_ADDR = '11111111111111111111111111111111' as Address;
const OTHER_DEPLOYMENT = 'Sysvar1nstructions1111111111111111111111111' as Address;
const signer = createNoopSigner(SYSTEM_ADDR);

const openInput = {
  payer: signer,
  rentPayer: signer,
  payee: SYSTEM_ADDR,
  mint: SYSTEM_ADDR,
  authorizedSigner: SYSTEM_ADDR,
  channel: SYSTEM_ADDR,
  payerTokenAccount: SYSTEM_ADDR,
  channelTokenAccount: SYSTEM_ADDR,
  tokenProgram: SYSTEM_ADDR,
  rent: SYSTEM_ADDR,
  associatedTokenProgram: SYSTEM_ADDR,
  openArgs: { salt: 1n, deposit: 1n, gracePeriod: 1, openSlot: 1n, recipients: [] },
};

const distributeInput = {
  channel: SYSTEM_ADDR,
  payer: SYSTEM_ADDR,
  rentPayer: SYSTEM_ADDR,
  channelTokenAccount: SYSTEM_ADDR,
  payerTokenAccount: SYSTEM_ADDR,
  payeeTokenAccount: SYSTEM_ADDR,
  treasuryTokenAccount: SYSTEM_ADDR,
  mint: SYSTEM_ADDR,
  tokenProgram: SYSTEM_ADDR,
  distributeArgs: { recipients: [] },
  recipientTokenAccounts: [],
};

describe.each([
  { name: 'the declared program', config: undefined, program: PAYMENT_CHANNELS_PROGRAM_ADDRESS },
  {
    name: 'another deployment',
    config: { programAddress: OTHER_DEPLOYMENT },
    program: OTHER_DEPLOYMENT,
  },
])('default accounts for $name', ({ config, program }) => {
  const eventAuthority = async () =>
    (await getProgramDerivedAddress({ programAddress: program, seeds: ['event_authority'] }))[0];

  it('open derives eventAuthority and selfProgram from the called program', async () => {
    const instruction = await getOpenInstructionAsync(openInput, config);
    expect(instruction.programAddress).toBe(program);
    expect(instruction.accounts[12].address).toBe(await eventAuthority());
    expect(instruction.accounts[13].address).toBe(program);
  });

  it('distribute derives eventAuthority and selfProgram from the called program', async () => {
    const instruction = await getDistributeInstructionAsync(distributeInput, config);
    expect(instruction.accounts[9].address).toBe(await eventAuthority());
    expect(instruction.accounts[10].address).toBe(program);
  });

  it('emitEvent derives eventAuthority from the called program', async () => {
    const instruction = await getEmitEventInstructionAsync({}, config);
    expect(instruction.accounts[0].address).toBe(await eventAuthority());
  });

  it('the sync builders default selfProgram to the called program', async () => {
    const instruction = getOpenInstruction(
      { ...openInput, eventAuthority: await eventAuthority() },
      config,
    );
    expect(instruction.accounts[13].address).toBe(program);
    const distribute = getDistributeInstruction(
      { ...distributeInput, eventAuthority: await eventAuthority() },
      config,
    );
    expect(distribute.accounts[10].address).toBe(program);
  });
});

it('keeps accounts the caller passes', async () => {
  const instruction = await getOpenInstructionAsync(
    { ...openInput, eventAuthority: SYSTEM_ADDR, selfProgram: SYSTEM_ADDR },
    { programAddress: OTHER_DEPLOYMENT },
  );
  expect(instruction.accounts.slice(12).map(({ address }) => address)).toEqual([
    SYSTEM_ADDR,
    SYSTEM_ADDR,
  ]);
});
