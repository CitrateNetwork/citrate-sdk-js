/**
 * TOK1B address book + "not on this network" refusals.
 *
 * Since 2026-12-11 the live network on chain id 40204 is TOK1B (block 0
 * 0xe3696904…f82e). The vendored federation artifact is schema 2 (`chain.bookKind` "tok1b"):
 * the account stack is EntryPoint / PQAccount / PQAccountFactory / Paymaster, membership is
 * MemberSBTv2 / NodeGrantPool, and the r1007 wallet factory, paymaster, member token, stake
 * vault and compute marketplace contracts are not on it. A helper that needs one of those
 * refuses with NotOnThisNetworkError before any RPC call. It never falls back to an address
 * of an earlier network.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { ComputeRefunds } from '../../src/compute/refunds';
import { FEDERATION_CONTRACT } from '../../src/generated/contract';
import { predictWalletAddress, verifyWalletAddressOnChain } from '../../src/identity/wallet';
import { AA_ADDRESSES, CONTRACT_ADDRESSES, MEMBERSHIP_ADDRESSES } from '../../src/utils/constants';
import { EXPECTED_GENESIS_HASH, NotOnThisNetworkError, requireBookAddress } from '../../src/utils/network';
import * as sdk from '../../src';

const TOK1B_GENESIS = '0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e';
const R1007_GENESIS = '0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631';
const USER_ID = ('0x' + '42'.repeat(32)) as `0x${string}`;
const REPO = resolve(__dirname, '..', '..');

describe('vendored address book is the TOK1B book', () => {
  it('is schema 2, bookKind tok1b, chain 40204, with the TOK1B genesis', () => {
    expect(FEDERATION_CONTRACT.schemaVersion).toBe(2);
    expect(FEDERATION_CONTRACT.chain.bookKind).toBe('tok1b');
    expect(FEDERATION_CONTRACT.chain.chainId).toBe(40204);
    expect(FEDERATION_CONTRACT.chain.genesisHash).toBe(TOK1B_GENESIS);
    expect(EXPECTED_GENESIS_HASH).toBe(TOK1B_GENESIS);
    expect(EXPECTED_GENESIS_HASH).not.toBe(R1007_GENESIS);
    expect(FEDERATION_CONTRACT.chain.rpcUrl).toBe('https://rpc.citrate.ai');
  });

  it('names the PQ account stack and the TOK1B membership contracts', () => {
    expect(AA_ADDRESSES.EntryPoint).toBe('0x6d4179b8d1e8a0e66eefd1726782aaf7f519019c');
    expect(AA_ADDRESSES.PQAccountFactory).toBe('0x24f277ecf319748da2bf58b217b3de9009b0fa5b');
    expect(AA_ADDRESSES.PQAccount).toBe('0x9a3086fe346a8da51e17a2d89e36d5e74fdee4d8');
    expect(AA_ADDRESSES.Paymaster).toBe('0x3a515eed7191df0f8b453ecd974b6551c9a7d258');
    expect(MEMBERSHIP_ADDRESSES.MemberSBTv2).toBe('0xb35848ea81b1070849641d382b6052b486c7ad3c');
    expect(MEMBERSHIP_ADDRESSES.NodeGrantPool).toBe('0xb5033704675414a784e0b82a4d8dba7e18b635cb');
    expect(CONTRACT_ADDRESSES.ModelRegistry).toBe('0xffaaff22a2383839ae7d7ba5e8d08c192453e5ca');
    expect(CONTRACT_ADDRESSES.InferenceRouter).toBe('0x9f150242f2788d5bdea92fa61e934785574ba649');
    expect(Object.keys(CONTRACT_ADDRESSES)).toHaveLength(36);
  });

  it('has no entry for a contract that is not on TOK1B (absent, not a zero address)', () => {
    for (const gone of ['CitrateWallet', 'CitrateWalletFactory', 'CitratePaymaster', 'WebAuthnP256Validator', 'CitrateECDSAValidator']) {
      expect(Object.keys(AA_ADDRESSES)).not.toContain(gone);
    }
    expect(MEMBERSHIP_ADDRESSES.CitrateMemberSBT).toBeNull();
    expect(MEMBERSHIP_ADDRESSES.MembershipStakeVault).toBeNull();
    for (const gone of ['ComputeMarketplace', 'ComputePoolTraining', 'ComputePricingOracle', 'CitrateMemberSBT', 'ValidatorRegistry']) {
      expect(Object.keys(CONTRACT_ADDRESSES)).not.toContain(gone);
    }
    expect(JSON.stringify(FEDERATION_CONTRACT)).not.toContain('0x0000000000000000000000000000000000000000');
  });

  it('carries no r1007 address', () => {
    const blob = JSON.stringify(FEDERATION_CONTRACT).toLowerCase();
    // r1007: EntryPoint, wallet factory, wallet, paymaster, member token, stake vault, marketplace, model registry.
    for (const dead of ['0x97d5391a', '0x6ee3b590', '0x2d742b98', '0x5a1e2d73', '0x88316513', '0xd6632ea2', '0x2fec2ac1', '0x4c367f77']) {
      expect(blob).not.toContain(dead);
    }
    expect(blob).not.toContain(R1007_GENESIS);
  });
});

describe('requireBookAddress', () => {
  it('returns a book address and refuses an absent name with a typed error', () => {
    expect(requireBookAddress('aaStack', 'EntryPoint')).toBe(AA_ADDRESSES.EntryPoint);
    expect(requireBookAddress('contracts', 'ModelRegistry')).toBe(CONTRACT_ADDRESSES.ModelRegistry);
    expect(requireBookAddress('membership', 'MemberSBTv2')).toBe(MEMBERSHIP_ADDRESSES.MemberSBTv2);
    for (const [group, name] of [
      ['aaStack', 'CitrateWalletFactory'],
      ['membership', 'CitrateMemberSBT'],
      ['contracts', 'ComputeMarketplace'],
    ] as const) {
      let err: unknown;
      try {
        requireBookAddress(group, name);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(NotOnThisNetworkError);
      expect((err as NotOnThisNetworkError).code).toBe('NOT_ON_THIS_NETWORK');
      expect((err as NotOnThisNetworkError).name).toBe('NotOnThisNetworkError');
      expect((err as Error).message).toContain(`${name} is not on this network`);
      expect((err as Error).message).toContain(TOK1B_GENESIS);
      expect((err as NotOnThisNetworkError).details).toEqual({ contract: name, group, genesisHash: TOK1B_GENESIS, bookKind: 'tok1b' });
    }
  });

  it('is exported from the package root with its error', () => {
    expect((sdk as Record<string, unknown>).NotOnThisNetworkError).toBe(NotOnThisNetworkError);
    expect((sdk as Record<string, unknown>).requireBookAddress).toBe(requireBookAddress);
    expect(new NotOnThisNetworkError('x')).toBeInstanceOf(sdk.CitrateError);
  });
});

describe('r1007 smart-wallet helpers on TOK1B', () => {
  it('predictWalletAddress refuses by default: the wallet factory is not on this network', () => {
    expect(() => predictWalletAddress(USER_ID)).toThrow(NotOnThisNetworkError);
    expect(() => predictWalletAddress(USER_ID)).toThrow(/CitrateWalletFactory is not on this network/);
  });

  it('predictWalletAddress refuses when only one of factory and implementation is given', () => {
    expect(() => predictWalletAddress(USER_ID, { factory: '0x9Ac05AD65C9E8E48Fbb41dDE029512afA5346C85' })).toThrow(
      /CitrateWallet is not on this network/,
    );
    expect(() => predictWalletAddress(USER_ID, { implementation: '0x2D742B98D867Fc7363F530DD6d756622e4Eb768D' })).toThrow(
      /CitrateWalletFactory is not on this network/,
    );
  });

  it('predictWalletAddress still computes for a caller-supplied factory and implementation (pure formula)', () => {
    expect(
      predictWalletAddress(USER_ID, {
        factory: '0x9Ac05AD65C9E8E48Fbb41dDE029512afA5346C85',
        implementation: '0x2D742B98D867Fc7363F530DD6d756622e4Eb768D',
      }),
    ).toBe('0x6Ef7617980a1fe91D3449315E8D48f99A68Bb5eA');
  });

  it('verifyWalletAddressOnChain refuses by default before any RPC call', async () => {
    const calls: string[] = [];
    const provider = new Proxy(
      {},
      {
        get: (_t, prop) => {
          if (prop === 'then') return undefined;
          return async () => {
            calls.push(String(prop));
            throw new Error('the RPC must not be called');
          };
        },
      },
    );
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const err = await verifyWalletAddressOnChain(USER_ID, provider as any).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NotOnThisNetworkError);
    expect(calls).toEqual([]);
  });
});

describe('ComputeRefunds on TOK1B', () => {
  const runner = { call: async () => '0x' };

  it('refuses the book defaults: the marketplace and training pool are not on this network', () => {
    expect(() => new ComputeRefunds(runner)).toThrow(NotOnThisNetworkError);
    expect(() => new ComputeRefunds(runner)).toThrow(/ComputeMarketplace is not on this network/);
    expect(
      () => new ComputeRefunds(runner, { computeMarketplace: '0x' + '11'.repeat(20), inferenceRouter: '0x' + '22'.repeat(20) }),
    ).toThrow(/ComputePoolTraining is not on this network/);
  });

  it('takes the InferenceRouter from the book when the two absent contracts are supplied', () => {
    const c = new ComputeRefunds(runner, {
      computeMarketplace: '0x' + '11'.repeat(20),
      computePoolTraining: '0x' + '33'.repeat(20),
    });
    expect(c.addresses.inferenceRouter).toBe(CONTRACT_ADDRESSES.InferenceRouter);
  });

  it('still reports an empty caller-supplied address as MISSING_ADDRESS', () => {
    expect(() => new ComputeRefunds(runner, { computeMarketplace: '' })).toThrow(
      expect.objectContaining({ code: 'MISSING_ADDRESS' }),
    );
  });
});

describe('sync-contract shape gate', () => {
  function run(artifact: unknown) {
    const fed = mkdtempSync(join(tmpdir(), 'sdk-js-fed-'));
    mkdirSync(join(fed, 'contract'));
    writeFileSync(join(fed, 'contract', 'federation-contract.json'), JSON.stringify(artifact, null, 2) + '\n');
    return spawnSync(process.execPath, [join(REPO, 'scripts', 'sync-contract.mjs'), '--check'], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, CITRATE_FEDERATION_DIR: fed },
    });
  }

  it('accepts the vendored schema-2 artifact', () => {
    const r = run(FEDERATION_CONTRACT);
    expect(r.stderr).toBe('');
    expect(r.status).toBe(0);
  });

  it('refuses a schema-1 artifact, an unknown schema, and a schema-2 artifact that is not a tok1b book', () => {
    for (const [bad, why] of [
      [{ ...FEDERATION_CONTRACT, schemaVersion: 1 }, /schemaVersion 1/],
      [{ ...FEDERATION_CONTRACT, schemaVersion: 3 }, /schemaVersion 3/],
      [{ ...FEDERATION_CONTRACT, chain: { ...FEDERATION_CONTRACT.chain, bookKind: undefined } }, /bookKind/],
      [{ ...FEDERATION_CONTRACT, aaStack: { ...FEDERATION_CONTRACT.aaStack, EntryPoint: undefined } }, /EntryPoint/],
    ] as const) {
      const r = run(bad);
      expect(r.status).toBe(1);
      expect(r.stderr).toMatch(why);
    }
  });
});
