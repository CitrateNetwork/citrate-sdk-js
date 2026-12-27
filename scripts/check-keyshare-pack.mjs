#!/usr/bin/env node
/**
 * PBA-L4-001 tripwire against the BUILT artifact, not the source tree.
 *
 * Packs the package exactly as `npm publish` would (`npm pack`), unpacks the
 * tarball, loads its `dist/index.js`, and drives the public
 * `CitrateClient.deployModel` with a capturing transport:
 *   1. thresholdShares > 0 without holder keys must be refused before any send;
 *   2. with holder keys, no subset of the captured deploy calldata may
 *      reconstruct the model key (scripts/keyshare-leak-tripwire.js);
 *   3. the holders must still be able to rebuild the key from their envelopes
 *      (so the check is not passing because sharing silently broke).
 * The packed client's genesis guard stays on: a chain double answers block 0 with the
 * packed artifact's genesis, and a client on another genesis must refuse before sending.
 *
 * Usage: node scripts/check-keyshare-pack.mjs [path/to/package.tgz]
 * Without an argument it runs `npm pack` itself (requires a prior build).
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import npmInvocationModule from './npm-invocation.cjs';

const require = createRequire(import.meta.url);
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { revealsKey } = require('./keyshare-leak-tripwire.js');
const { resolveNpmInvocation } = npmInvocationModule;

function fail(msg) {
  console.error(`PBA-L4-001 pack tripwire FAILED: ${msg}`);
  process.exit(1);
}

let tarball = process.argv[2];
const tmp = mkdtempSync(path.join(repo, '.pack-check-'));
try {
  if (!tarball) {
    const npm = resolveNpmInvocation();
    const out = execFileSync(
      npm.command,
      [...npm.args, 'pack', '--silent', '--pack-destination', tmp],
      { cwd: repo, encoding: 'utf8' },
    );
    tarball = path.join(tmp, out.trim().split('\n').pop());
  }
  if (!existsSync(tarball)) fail(`tarball not found: ${tarball}`);
  const unpack = path.join(tmp, 'unpacked');
  mkdirSync(unpack);
  execFileSync('tar', ['-xzf', tarball, '-C', unpack]);
  // Unpacked under the repo so `ethers` etc. resolve from the repo's node_modules.
  const sdk = require(path.join(unpack, 'package', 'dist', 'index.js'));
  const { CitrateClient, KeyManager } = sdk;
  const pkg = require(path.join(unpack, 'package', 'package.json'));

  const OWNER = '0x' + '11'.repeat(32);
  const HOLDERS = ['0x' + '22'.repeat(32), '0x' + '33'.repeat(32), '0x' + '44'.repeat(32)];
  const MODEL = new TextEncoder().encode('proprietary-model-weights');
  const DEPLOYED_TOPIC = require('ethers').ethers.id('ModelDeployed(bytes32,address)');

  // Exercise the default TOK1B refusal separately from the explicitly pinned
  // development network on which direct deployment is available.
  // Port 1 is never a node, so nothing here can reach a real RPC.
  const GENESIS = sdk.EXPECTED_GENESIS_HASH;
  if (!/^0x[0-9a-f]{64}$/.test(String(GENESIS))) fail(`packed EXPECTED_GENESIS_HASH is not a 32-byte hash: ${GENESIS}`);
  const DEV_GENESIS = '0x' + 'ed'.repeat(32);
  function capturingClient(genesis, expectedGenesisHash) {
    const c = new CitrateClient({ rpcUrl: 'http://127.0.0.1:1', privateKey: OWNER, expectedGenesisHash });
    const seen = { block0Reads: 0, sent: [] };
    c.provider = {
      getBlock: async (tag) => {
        if (tag !== 0) throw new Error(`unexpected getBlock(${tag})`);
        seen.block0Reads += 1;
        return { hash: genesis, number: 0 };
      },
    };
    c.wallet.sendTransaction = async (tx) => {
      seen.sent.push(tx.data);
      return {
        hash: '0x' + 'ab'.repeat(32),
        wait: async () => ({ logs: [{ topics: [DEPLOYED_TOPIC], data: '0x' + 'ab'.repeat(64) }], gasUsed: 21000n }),
      };
    };
    return { client: c, seen };
  }
  const { client, seen } = capturingClient(DEV_GENESIS, DEV_GENESIS);
  const captured = seen.sent;
  const base = {
    name: 'm', modelType: sdk.ModelType.ONNX, accessType: sdk.AccessType.PUBLIC, accessPrice: 0n, encrypted: true,
    encryptionConfig: { algorithm: 'AES-256-GCM', keyDerivation: 'HKDF-SHA256', accessControl: true, thresholdShares: 2, totalShares: 3 },
  };

  // 0. the packed network guard is live: another block 0 is refused before any send
  {
    const other = capturingClient('0x' + '0'.repeat(63) + '1');
    let wrongNetwork = false;
    try {
      await other.client.deployModel(MODEL, { ...base, encrypted: false, encryptionConfig: undefined });
    } catch (e) {
      wrongNetwork = e && e.code === 'WRONG_NETWORK';
    }
    if (!wrongNetwork) fail('the packed client did not refuse an RPC on another genesis');
    if (other.seen.sent.length !== 0) fail('a transaction was sent to an RPC on another genesis');
  }

  {
    const tok1b = capturingClient(GENESIS);
    const error = await tok1b.client.deployModel(MODEL, { ...base, encrypted: false }).catch(e => e);
    if (error?.code !== 'NOT_ON_THIS_NETWORK' || tok1b.seen.sent.length) fail('direct deploy on TOK1B');
  }

  // 1. refusal without holders
  let refused = false;
  try {
    await client.deployModel(MODEL, base);
  } catch (e) {
    refused = /shareHolderPublicKeys/.test(String(e && e.message));
  }
  if (!refused) fail('thresholdShares > 0 without shareHolderPublicKeys was not refused');
  if (captured.length !== 0) fail('a transaction was sent for the refused deploy');

  // 2. holder-wrapped deploy: calldata must not reveal the key
  const holderPubs = HOLDERS.map((k) => new KeyManager(k).getPublicKey());
  const dep = await client.deployModel(MODEL, {
    ...base,
    encryptionConfig: { ...base.encryptionConfig, shareHolderPublicKeys: holderPubs },
  });
  if (captured.length !== 1) fail(`expected 1 captured tx, got ${captured.length}`);
  if (seen.block0Reads < 1) fail('the deploy was sent without the block-0 network check');
  const payload = JSON.parse(Buffer.from(captured[0].slice(2), 'hex').toString('utf8'));
  const key = await new KeyManager(OWNER).decryptKeyFromOwner(payload.metadata.encryption.encryptedKey);
  const verdict = revealsKey(captured[0], key);
  if (verdict.reveals) fail(`deploy calldata reveals the model key (${verdict.how})`);

  // 3. holders can still rebuild it off-chain
  const ownerPub = new KeyManager(OWNER).getPublicKey();
  const envs = dep.keyShareEnvelopes || [];
  if (envs.length !== 3) fail(`expected 3 key-share envelopes, got ${envs.length}`);
  const s0 = await new KeyManager(HOLDERS[0]).unwrapKeyShare(envs[0], ownerPub);
  const s1 = await new KeyManager(HOLDERS[1]).unwrapKeyShare(envs[1], ownerPub);
  const rebuilt = new KeyManager(HOLDERS[0]).reconstructKeyFromShares([s0, s1], 2);
  if (Buffer.compare(Buffer.from(rebuilt), Buffer.from(key)) !== 0) fail('holders could not rebuild the key');

  console.log(`PBA-L4-001 pack tripwire PASSED for ${pkg.name}@${pkg.version} (${path.basename(tarball)})`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
