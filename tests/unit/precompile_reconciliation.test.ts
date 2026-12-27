/**
 * DEVX-S3 — precompile reconciliation report (test form).
 *
 * Compare the generated TOK1B table to the independently vendored federation artifact.
 */
import { CHAIN_PRECOMPILES, CHAIN_PRECOMPILE_SOURCE, PRECOMPILES, PRECOMPILE_ADDRESSES } from '../../src/utils/constants';
import { EXPECTED_GENESIS_HASH } from '../../src/utils/network';

describe('precompile reconciliation vs the canonical artifact table', () => {
  it('legacy INFERENCE_* deploy/run/batch/metadata/benchmark/encrypt match the canonical table', () => {
    expect(PRECOMPILE_ADDRESSES.INFERENCE_DEPLOY).toBe(PRECOMPILES.ModelDeploy);
    expect(PRECOMPILE_ADDRESSES.INFERENCE_RUN).toBe(PRECOMPILES.ModelInference);
    expect(PRECOMPILE_ADDRESSES.INFERENCE_BATCH).toBe(PRECOMPILES.BatchInference);
    expect(PRECOMPILE_ADDRESSES.INFERENCE_METADATA).toBe(PRECOMPILES.ModelMetadata);
    expect(PRECOMPILE_ADDRESSES.INFERENCE_BENCHMARK).toBe(PRECOMPILES.ModelBenchmark);
    expect(PRECOMPILE_ADDRESSES.INFERENCE_ENCRYPT).toBe(PRECOMPILES.ModelEncryption);
  });

  it('DISCREPANCY: legacy INFERENCE_VERIFY (0x…0104) is NOT in the canonical table', () => {
    expect(PRECOMPILE_ADDRESSES.INFERENCE_VERIFY).toBe('0x0000000000000000000000000000000000000104');
    expect(Object.values(PRECOMPILES)).not.toContain(PRECOMPILE_ADDRESSES.INFERENCE_VERIFY);
    expect(PRECOMPILES.InferenceProofVerify).toBeUndefined();
    expect(PRECOMPILE_ADDRESSES).not.toHaveProperty('INFERENCE_PROOF_VERIFY');
  });

  it('the generated genesis and every book entry agree with the vendored federation contract', () => {
    expect(CHAIN_PRECOMPILE_SOURCE.genesisHash).toBe(EXPECTED_GENESIS_HASH);
    const inBook = CHAIN_PRECOMPILES.filter((entry) => entry.inBook);
    expect(Object.fromEntries(inBook.map((entry) => [entry.name, entry.address]))).toEqual(PRECOMPILES);
    expect(PRECOMPILE_ADDRESSES.MLDSA65_VERIFY).toBe(PRECOMPILES.Mldsa65Verify);
    expect(PRECOMPILE_ADDRESSES.STARK_VERIFY).toBe(PRECOMPILES.StarkVerify);
  });

  it('DISCREPANCY: legacy 0x1000-range state precompiles are NOT enumerated in the canonical table', () => {
    for (const addr of [PRECOMPILE_ADDRESSES.MODEL, PRECOMPILE_ADDRESSES.ARTIFACT, PRECOMPILE_ADDRESSES.GOVERNANCE]) {
      expect(Object.values(PRECOMPILES)).not.toContain(addr);
    }
  });

  it('the canonical table carries the tensor + x402 precompiles the legacy map lacked', () => {
    expect(PRECOMPILES.Ed25519Verify).toBe('0x0000000000000000000000000000000000000120');
    expect(PRECOMPILES.X402Eip712Verify).toBe('0x0000000000000000000000000000000000000200');
  });
});
