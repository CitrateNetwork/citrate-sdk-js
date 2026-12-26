/**
 * Precompile address sync (HUP reroll book sync).
 *
 * PRECOMPILE_ADDRESSES used to be hand-written. It is now built from
 * src/generated/precompiles.40204.ts, which scripts/sync-precompiles.mjs generates from
 * citrate-chain (core/execution/src/precompiles/mod.rs arrays + the 40204.json book's
 * `precompiles` block). These tests pin three things:
 *   1. the exported constants are exactly the generated data (plus the documented legacy keys),
 *   2. the agent precompiles (0x0112, 0x0113, 0x0121, 0x0122) are present and active from genesis,
 *   3. the mod.rs parser reads the real array shape and fails loudly on anything else.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { PRECOMPILE_ADDRESSES, CHAIN_PRECOMPILES, CHAIN_PRECOMPILE_SOURCE } from '../../src/utils/constants';
import { CHAIN_PRECOMPILE_ADDRESSES } from '../../src/generated/precompiles.40204';

interface ParsedEntry {
  path: string;
  constName: string;
  key: string;
  address: string;
  note: string | null;
}
interface Parser {
  parsePrecompileArray(src: string, arrayName: string): ParsedEntry[];
  parseAgentForkPin(src: string, chainId: number): number | null;
  buildTable(input: {
    modRs: string;
    agentForkRs: string;
    cutRs: string;
    book: { chainId: number; bookKind: string; genesisHash: string; placeholder: boolean; precompiles: Record<string, string> };
  }): {
    entries: Array<{ name: string; key: string; address: string; group: string; bridged: boolean; activeFromGenesis: boolean }>;
  };
}
// eslint-disable-next-line @typescript-eslint/no-var-requires
const parser = require('../../scripts/lib/precompiles.cjs') as Parser;

const root = join(__dirname, '..', '..');
const pad = (short: string) => '0x' + short.padStart(40, '0');

const FIXTURE_MOD_RS = `
/// doc comment
pub const PURE_PRECOMPILE_ADDRESSES: [[u8; 20]; 3] = [
    verify::addresses::TENSOR_COMMIT,          // 0x0107
    commd_fold_verify::FOLD_COMMD_VERIFY,      // 0x0130 (feature-gated verifier)
    x402::addresses::EIP712_VERIFY,            // 0x0200
];

pub const AGENT_FORK_PRECOMPILE_ADDRESSES: [[u8; 20]; 2] = [
    lora::LORA_APPLY,                    // 0x0112
    agent_ops::AGENT_OPS,                // 0x0122
];

pub const PQ_PRECOMPILE_ADDRESSES: [[u8; 20]; 2] = [
    mldsa65::MLDSA65_VERIFY,     // 0x0123
    stark_verify::STARK_VERIFY,  // 0x0131
];

pub const TOK1B_RETIRED_PRECOMPILE_ADDRESSES: [[u8; 20]; 3] = [
    standard::ECADD.0,                     // 0x06
    KZG_POINT_EVALUATION,                  // 0x0a
    commd_fold_verify::FOLD_COMMD_VERIFY,   // 0x0130
];
`;
const FIXTURE_CUT_RS = `
pub const PLACEHOLDER: bool = false;
pub const CHAIN_ID: u64 = 40204;
pub const GENESIS: [u8; 32] = [${Array(32).fill('0xab').join(', ')}];
`;
const FIXTURE_AGENT_FORK_RS = 'pub const AGENT_PRECOMPILES_PINS: &[(u64, Option<u64>)] = &[(40204, None)];';
const FIXTURE_BOOK = {
  chainId: 40204,
  bookKind: 'tok1b',
  placeholder: false,
  genesisHash: '0x' + 'ab'.repeat(32),
  precompiles: {
    ModelDeploy: pad('100'),
    TensorCommit: pad('107'),
    X402Eip712Verify: pad('200'),
    Mldsa65Verify: pad('123'),
    StarkVerify: pad('131'),
  },
};
const FIXTURE = {
  modRs: FIXTURE_MOD_RS,
  agentForkRs: FIXTURE_AGENT_FORK_RS.replace('None', 'Some(0)'),
  cutRs: FIXTURE_CUT_RS,
  book: FIXTURE_BOOK,
};

describe('mod.rs parser (fixture)', () => {
  test('reads element path, const name, key and padded address from each line', () => {
    const pure = parser.parsePrecompileArray(FIXTURE_MOD_RS, 'PURE_PRECOMPILE_ADDRESSES');
    expect(pure.map((e) => e.address)).toEqual([pad('107'), pad('130'), pad('200')]);
    expect(pure[0]).toMatchObject({ path: 'verify::addresses::TENSOR_COMMIT', constName: 'TENSOR_COMMIT', key: 'TENSOR_COMMIT' });
    expect(pure[1]?.note).toBe('feature-gated verifier');
    // x402 consts are module-qualified in the key so EIP712_VERIFY cannot collide with a future one.
    expect(pure[2]?.key).toBe('X402_EIP712_VERIFY');
    const agent = parser.parsePrecompileArray(FIXTURE_MOD_RS, 'AGENT_FORK_PRECOMPILE_ADDRESSES');
    expect(agent.map((e) => e.key)).toEqual(['LORA_APPLY', 'AGENT_OPS']);
  });

  test('fails when the array is missing', () => {
    expect(() => parser.parsePrecompileArray('fn main() {}', 'AGENT_FORK_PRECOMPILE_ADDRESSES')).toThrow(/AGENT_FORK_PRECOMPILE_ADDRESSES/);
  });

  test('fails on an element line without the // 0xNNNN address comment', () => {
    const bad = FIXTURE_MOD_RS.replace('lora::LORA_APPLY,                    // 0x0112', 'lora::LORA_APPLY,');
    expect(() => parser.parsePrecompileArray(bad, 'AGENT_FORK_PRECOMPILE_ADDRESSES')).toThrow(/unparseable/);
  });

  test('fails when the declared length disagrees with the parsed element count', () => {
    const bad = FIXTURE_MOD_RS.replace('[[u8; 20]; 2]', '[[u8; 20]; 4]');
    expect(() => parser.parsePrecompileArray(bad, 'AGENT_FORK_PRECOMPILE_ADDRESSES')).toThrow(/declares 4/);
  });

  test('reads the 40204 agent fork pin (None or Some(h))', () => {
    expect(parser.parseAgentForkPin(FIXTURE_AGENT_FORK_RS, 40204)).toBeNull();
    expect(parser.parseAgentForkPin(FIXTURE_AGENT_FORK_RS.replace('None', 'Some(0)'), 40204)).toBe(0);
    expect(() => parser.parseAgentForkPin('nothing here', 40204)).toThrow(/AGENT_PRECOMPILES_PINS/);
  });

  test.each(['None', 'Some(5000)'])('rejects an agent pin other than genesis (%s)', (pin) => {
    expect(() =>
      parser.buildTable({ ...FIXTURE, agentForkRs: FIXTURE_AGENT_FORK_RS.replace('None', pin) }),
    ).toThrow(/genesis/);
  });

  test('refuses an earlier network, rehearsal or mismatched genesis even on 40204', () => {
    for (const change of [{ bookKind: 'r1007' }, { placeholder: true }, { genesisHash: '0x' + 'cd'.repeat(32) }]) {
      expect(() => parser.buildTable({ ...FIXTURE, book: { ...FIXTURE_BOOK, ...change } })).toThrow(/TOK1B|genesis/);
    }
    expect(() => parser.buildTable({ ...FIXTURE, cutRs: FIXTURE_CUT_RS.replace('false', 'true') })).toThrow(/TOK1B/);
  });

  test('book-only entries cannot introduce a retired address or hide missing PQ support', () => {
    const precompiles = FIXTURE_BOOK.precompiles;
    for (const change of [{ OldFold: pad('130') }, { EcAdd: pad('6') }, { StarkVerify: pad('132') }]) {
      const book = { ...FIXTURE_BOOK, precompiles: { ...precompiles, ...change } };
      expect(() => parser.buildTable({ ...FIXTURE, book })).toThrow(/retired|PQ precompile/);
    }
  });

  test('buildTable merges book names with the arrays and groups every address', () => {
    const { entries } = parser.buildTable(FIXTURE);
    const byAddr = Object.fromEntries(entries.map((e) => [e.address, e]));
    expect(byAddr[pad('100')]).toMatchObject({ name: 'ModelDeploy', key: 'MODEL_DEPLOY', group: 'hosted', bridged: false });
    expect(byAddr[pad('107')]).toMatchObject({ name: 'TensorCommit', key: 'TENSOR_COMMIT', group: 'pure', bridged: true });
    expect(byAddr[pad('130')]).toBeUndefined();
    expect(byAddr[pad('123')]).toMatchObject({ name: 'Mldsa65Verify', key: 'MLDSA65_VERIFY', group: 'pq', bridged: true });
    expect(byAddr[pad('112')]).toMatchObject({ name: 'LoraApply', group: 'agent', bridged: true, activeFromGenesis: true });
    expect(entries.map((e) => e.address)).toEqual([...entries.map((e) => e.address)].sort());
  });
});

describe('PRECOMPILE_ADDRESSES is built from the generated chain table', () => {
  test('every generated entry is exported under its key with the same address', () => {
    expect(CHAIN_PRECOMPILES.length).toBeGreaterThan(0);
    const exported = PRECOMPILE_ADDRESSES as Record<string, string>;
    for (const e of CHAIN_PRECOMPILES) {
      expect(exported[e.key]).toBe(e.address);
      expect(CHAIN_PRECOMPILE_ADDRESSES[e.key as keyof typeof CHAIN_PRECOMPILE_ADDRESSES]).toBe(e.address);
    }
  });

  test('the only keys beyond the generated table are the documented legacy ones', () => {
    const generatedKeys = new Set(CHAIN_PRECOMPILES.map((e) => e.key));
    const extra = Object.keys(PRECOMPILE_ADDRESSES).filter((k) => !generatedKeys.has(k)).sort();
    expect(extra).toEqual(
      [
        'ARTIFACT',
        'GOVERNANCE',
        'INFERENCE_BATCH',
        'INFERENCE_BENCHMARK',
        'INFERENCE_DEPLOY',
        'INFERENCE_ENCRYPT',
        'INFERENCE_METADATA',
        'INFERENCE_RUN',
        'INFERENCE_VERIFY',
        'MODEL',
      ].sort(),
    );
  });

  test('legacy keys keep their addresses (backward compatible)', () => {
    expect(PRECOMPILE_ADDRESSES).toMatchObject({
      MODEL: pad('1000'),
      ARTIFACT: pad('1002'),
      GOVERNANCE: pad('1003'),
      INFERENCE_DEPLOY: pad('100'),
      INFERENCE_RUN: pad('101'),
      INFERENCE_BATCH: pad('102'),
      INFERENCE_METADATA: pad('103'),
      INFERENCE_VERIFY: pad('104'),
      INFERENCE_BENCHMARK: pad('105'),
      INFERENCE_ENCRYPT: pad('106'),
    });
  });

  test('the four agent precompiles are present and active from genesis', () => {
    const expected: Record<string, string> = {
      LORA_APPLY: pad('112'),
      LORA_MERGE: pad('113'),
      MEMORY_ANCHOR_VERIFY: pad('121'),
      AGENT_OPS: pad('122'),
    };
    for (const [key, address] of Object.entries(expected)) {
      expect((PRECOMPILE_ADDRESSES as Record<string, string>)[key]).toBe(address);
      const entry = CHAIN_PRECOMPILES.find((e) => e.key === key);
      expect(entry).toMatchObject({ address, group: 'agent', bridged: true, activeFromGenesis: true });
    }
    expect(CHAIN_PRECOMPILES.filter((e) => e.group === 'agent')).toHaveLength(4);
    expect(CHAIN_PRECOMPILE_SOURCE.chainId).toBe(40204);
    expect(CHAIN_PRECOMPILE_SOURCE.agentForkActivationHeight).toBe(0);
  });

  test('TOK1B excludes retired entries even when the pure array still lists them', () => {
    const pure = CHAIN_PRECOMPILES.filter((e) => e.group === 'pure');
    expect(pure).toHaveLength(14);
    expect(PRECOMPILE_ADDRESSES).not.toHaveProperty('FOLD_COMMD_VERIFY');
    expect(PRECOMPILE_ADDRESSES).not.toHaveProperty('INFERENCE_PROOF_VERIFY');
    for (const short of ['6', '7', '8', 'a', '108', '130']) {
      expect(Object.values(PRECOMPILE_ADDRESSES)).not.toContain(pad(short));
    }
  });

  test('both TOK1B verifiers are bridged at genesis and appear in the root book', () => {
    const pq = CHAIN_PRECOMPILES.filter((e) => e.group === 'pq');
    expect(pq).toHaveLength(2);
    expect(pq[0]).toMatchObject({ key: 'MLDSA65_VERIFY', address: pad('123'), bridged: true, activeFromGenesis: true, inBook: true });
    expect(pq[1]).toMatchObject({ key: 'STARK_VERIFY', address: pad('131'), bridged: true, activeFromGenesis: true, inBook: true });
  });

  test('the README precompile table is the generated one', () => {
    const readme = readFileSync(join(root, 'README.md'), 'utf8');
    const block = readme.match(/<!-- precompiles:begin[^>]*-->([\s\S]*?)<!-- precompiles:end -->/);
    expect(block).not.toBeNull();
    for (const e of CHAIN_PRECOMPILES) {
      expect(block?.[1]).toContain(`| \`${e.key}\` | \`${e.address}\` |`);
    }
  });
});
