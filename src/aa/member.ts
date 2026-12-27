/** TOK1B single-signer hybrid accounts. Wire definitions come from PQAccount.sol,
 * PQAccountFactory.sol and wallet-core/src/pq_account.rs. No secret key input. */
import { createPublicKey, verify, type JsonWebKey } from 'node:crypto';
import {
  AbiCoder,
  Interface,
  ZeroAddress,
  ZeroHash,
  concat,
  getAddress,
  getBytes,
  getCreate2Address,
  id,
  isHexString,
  keccak256,
  toQuantity,
  verifyMessage,
} from 'ethers';
import { checkNetwork, quantity, record } from './memberRpc';
import { checkMinedLocation, fromChain, lookupUnavailable } from './memberReceipt';
import { FEDERATION_CONTRACT } from '../generated/contract';
import type { Address, Hex, PackedUserOperation } from './types';
import { buildPackedUserOp, getUserOpHash, packUint128Pair, toRpcUserOperation } from './userop';

const { EntryPoint, PQAccountFactory, PQAccount, Paymaster } = FEDERATION_CONTRACT.aaStack;
const { chainId, genesisHash } = FEDERATION_CONTRACT.chain;
const coder = AbiCoder.defaultAbiCoder();
const fields = ['bytes32[]', 'address[]', 'uint8', 'uint8', 'bytes32[]', 'address[]', 'uint8', 'uint32'];
const iface = new Interface([
  `function createAccount((${fields.join(',')}),bytes32)`,
  `function getAddress((${fields.join(',')}),bytes32) view returns (address)`,
  'function execute(address,uint256,bytes)',
  'function getNonce(address,uint192) view returns (uint256)',
  'function currentConfigHash() view returns (bytes32)',
]);
const runtime = concat(['0x3d3d3d3d363d3d37363d73', PQAccount, '0x5af43d3d93803e602a57fd5bf3']);
const keyContext = 'citrate-pq-account/v1/userop';
const maxGas = 28_000_000n;

/** Predict a fresh threshold-one hybrid member with zero user salt on the active book.
 * The original deployment configuration still determines the address after a rotation. */
export function deriveMemberAccount(publicKey: Hex, cosigner: string) {
  if (!isHexString(publicKey, 1952) || /^0x0+$/.test(publicKey))
    throw new Error('Expected an ML-DSA-65 public key');
  const wallet = getAddress(cosigner);
  if (wallet === ZeroAddress) throw new Error('Missing classical co-signer');
  const cfg = [[keccak256(publicKey)], [wallet], 1, 1, [], [], 0, 0];
  const configHash = keccak256(
    coder.encode(['bytes32', ...fields], [id('citrate.pq-account.config.v1'), ...cfg]),
  );
  const salt = keccak256(concat([configHash, ZeroHash]));
  const initHash = keccak256(concat(['0x602c3d8160093d39f3', runtime]));
  const address = getCreate2Address(PQAccountFactory, salt, initHash) as Address;
  const factoryData = iface.encodeFunctionData('createAccount', [cfg, ZeroHash]) as Hex;
  const predictionCall = iface.encodeFunctionData('getAddress', [cfg, ZeroHash]) as Hex;
  return {
    address,
    configHash,
    factoryData,
    predictionCall,
    initCode: concat([PQAccountFactory, factoryData]) as Hex,
  };
}

/** Resolve JSON-RPC results, throw on transport or RPC errors, and preserve supplied headers.
 * Use dedicated authenticated endpoints over HTTPS with redirects disabled. */
export type MemberRpc = (
  method: string,
  params: unknown[],
  headers?: Record<string, string>,
) => Promise<unknown>;

export interface MemberServices {
  chain: MemberRpc;
  bundler: MemberRpc;
  sponsor: MemberRpc;
}

/** A single inclusive range on the caller's trusted TOK1B RPC. Maximum 1,000 blocks. */
export interface MemberReceiptRecovery {
  chain: MemberRpc;
  fromBlock: bigint;
  toBlock: bigint;
}

export interface PendingTransfer {
  sender: Address;
  nonce: Hex;
  userOpHash: Hex;
  validUntil: number;
}

export interface MemberTransfer {
  publicKey: Hex;
  cosigner: Address;
  to: Address;
  value: bigint;
}

export interface TransferApproval extends MemberTransfer, PendingTransfer {
  chainId: number;
  genesisHash: Hex;
  entryPoint: Address;
  context: string;
  operation: Readonly<PackedUserOperation>;
}

export interface MemberCustody {
  /** Refuse preparation while an earlier submission is unresolved. */
  pending(sender: Address): Promise<boolean>;
  /** Request explicit approval of the displayed call and sign the exact hash in both schemes. */
  approve(request: Readonly<TransferApproval>): Promise<{ mldsa: Hex; ecdsa: Hex }>;
  /** Atomically persist public facts before send. Return false if this account is already reserved.
   * Release only after reconciling receipt, nonce or expiry against the chain. */
  reserve(pending: Readonly<PendingTransfer>): Promise<boolean>;
}

function codeMatches(code: unknown): boolean {
  if (!isHexString(code, true)) return false;
  const hex = code.toLowerCase();
  return hex.startsWith(runtime) && /^0*$/.test(hex.slice(runtime.length));
}

async function nonceOf(chain: MemberRpc, sender: Address) {
  const data = iface.encodeFunctionData('getNonce', [sender, 0]);
  const word = await chain('eth_call', [{ to: EntryPoint, data }, 'latest']);
  if (!isHexString(word, 32)) throw new Error('Invalid EntryPoint nonce word');
  return BigInt(word);
}

/** Check both offline CREATE2 prediction and the on-chain factory. Only an unchanged
 * initial configuration is eligible for this single-signer transfer adapter. */
export async function inspectMemberAccount(chain: MemberRpc, publicKey: Hex, cosigner: Address) {
  const member = deriveMemberAccount(publicKey, cosigner);
  await checkNetwork(chain);
  const [prediction, code] = await Promise.all([
    chain('eth_call', [{ to: PQAccountFactory, data: member.predictionCall }, 'latest']),
    chain('eth_getCode', [member.address, 'latest']),
  ]);
  if (
    !isHexString(prediction, 32) ||
    prediction.toLowerCase() !== coder.encode(['address'], [member.address])
  ) {
    throw new Error('Factory prediction mismatch');
  }
  const deployed = code !== '0x';
  if (deployed && !codeMatches(code)) throw new Error('Unexpected account implementation');
  const initialConfig =
    !deployed ||
    (await chain('eth_call', [
      {
        to: member.address,
        data: iface.encodeFunctionData('currentConfigHash'),
      },
      'latest',
    ])) === member.configHash;
  return { ...member, deployed, initialConfig };
}

function hybrid(publicKey: Hex, mldsa: Hex, ecdsa: Hex): Hex {
  return coder.encode(['tuple(uint8,bytes,bytes)[]', 'bytes[]'], [[[0, publicKey, mldsa]], [ecdsa]]) as Hex;
}

function sponsorFields(result: unknown) {
  const pm = record(result);
  if (
    typeof pm.paymaster !== 'string' ||
    getAddress(pm.paymaster) !== getAddress(Paymaster) ||
    !isHexString(pm.paymasterData, 5273)
  )
    throw new Error('Wrong paymaster or sponsor data');
  const verification = quantity(pm.paymasterVerificationGasLimit);
  const post = quantity(pm.paymasterPostOpGasLimit);
  const data = pm.paymasterData;
  const packed = concat([Paymaster, packUint128Pair(verification, post), data]) as Hex;
  return { packed, gas: verification + post, verification, post, data };
}

async function windowEnd(chain: MemberRpc, data: string) {
  const until = Number('0x' + data.slice(2, 14));
  const after = Number('0x' + data.slice(14, 26));
  const latest = record(await chain('eth_getBlockByNumber', ['latest', false]));
  const now = quantity(latest.timestamp);
  if (now < after || now >= until) throw new Error('Sponsor approval outside its validity window');
  return until;
}

function memberPublicKey(publicKey: Hex) {
  const key = createPublicKey({
    format: 'jwk',
    key: {
      kty: 'AKP',
      alg: 'ML-DSA-65',
      pub: Buffer.from(getBytes(publicKey)).toString('base64url'),
    } as JsonWebKey,
  });
  if (String(key.asymmetricKeyType) !== 'ml-dsa-65') throw new Error('ML-DSA-65 requires Node 24.7+');
  return key;
}

function verifyApproval(
  request: TransferApproval,
  sig: { mldsa: Hex; ecdsa: Hex },
  key: ReturnType<typeof memberPublicKey>,
) {
  if (!isHexString(sig.ecdsa, 65) || !/1[bBcC]$/.test(sig.ecdsa) || !isHexString(sig.mldsa, 3309)) {
    throw new Error('Expected a hybrid account signature');
  }
  const digest = getBytes(request.userOpHash);
  const opts = { key, context: Buffer.from(keyContext) };
  if (
    verifyMessage(digest, sig.ecdsa) !== getAddress(request.cosigner) ||
    !verify(null, digest, opts, getBytes(sig.mldsa))
  )
    throw new Error('Hybrid approval failed');
  return hybrid(request.publicKey, sig.mldsa, sig.ecdsa);
}

/** Transfer SALT between deployed member accounts. No raw EOA fallback or automatic retries.
 * A successful submission remains pending until memberReceipt returns a matching outcome. */
export async function sendMemberTransfer(
  services: MemberServices,
  custody: MemberCustody,
  input: MemberTransfer,
) {
  const { chain, bundler, sponsor } = services;
  const { publicKey, cosigner, value } = input;
  const to = getAddress(input.to) as Address;
  if (typeof value !== 'bigint' || value <= 0n || value >= 1n << 128n)
    throw new Error('Invalid transfer value');
  const member = await inspectMemberAccount(chain, publicKey, cosigner);
  const sender = member.address;
  if (!member.deployed || !member.initialConfig || sender === to)
    throw new Error('Unsupported member transfer');
  if (await custody.pending(sender)) throw new Error('Unresolved member operation');
  const [dest, balance, nonce, price, network, entries] = await Promise.all([
    chain('eth_getCode', [to, 'latest']),
    chain('eth_getBalance', [sender, 'latest']),
    nonceOf(chain, sender),
    chain('eth_gasPrice', []),
    bundler('eth_chainId', []),
    bundler('eth_supportedEntryPoints', []),
  ]);
  if (!codeMatches(dest) || quantity(balance) < value) throw new Error('Recipient or balance ineligible');
  if (
    quantity(network) !== BigInt(chainId) ||
    !Array.isArray(entries) ||
    !entries.some((e) => typeof e === 'string' && e.toLowerCase() === EntryPoint.toLowerCase())
  ) {
    throw new Error('Unexpected bundler network or EntryPoint');
  }
  const key = memberPublicKey(publicKey);
  const callData = iface.encodeFunctionData('execute', [to, value, '0x']) as Hex;
  const fees = { maxFeePerGas: quantity(price), maxPriorityFeePerGas: quantity(price) };
  const base = { sender, nonce, callData, ...fees };
  // Nonzero bytes reserve the real hybrid signature's calldata cost during gas estimation only.
  const estimateSignature = hybrid(publicKey, `0x${'5a'.repeat(3309)}`, `0x${'5a'.repeat(64)}1b`);
  const initial = buildPackedUserOp({
    ...base,
    callGasLimit: 0n,
    verificationGasLimit: 10_000_000n,
    preVerificationGas: 0n,
    signature: estimateSignature,
  });
  const headers = () => ({ 'x-citrate-pq-account-creation': member.factoryData });
  const paymaster = async (method: string, op: PackedUserOperation) =>
    sponsorFields(
      await sponsor(method, [
        toRpcUserOperation(op),
        EntryPoint,
        toQuantity(chainId),
        { pqAccount: { factoryData: member.factoryData } },
      ]),
    );
  const stub = await paymaster('pm_getPaymasterStubData', initial);
  initial.paymasterAndData = stub.packed;
  const est = record(
    await bundler('eth_estimateUserOperationGas', [toRpcUserOperation(initial), EntryPoint], headers()),
  );
  const pmEstimate =
    est.paymasterVerificationGasLimit == null ? 0n : quantity(est.paymasterVerificationGasLimit);
  const pmLimit = pmEstimate > stub.verification ? pmEstimate : stub.verification;
  const zeros = BigInt(getBytes(stub.data).filter((b) => b === 0).length);
  const limits = {
    verificationGasLimit: (quantity(est.verificationGasLimit) * 130n) / 100n,
    callGasLimit: (quantity(est.callGasLimit) * 120n) / 100n,
    preVerificationGas: ((quantity(est.preVerificationGas) + 12n * zeros) * 110n) / 100n,
  };
  const gas = limits.verificationGasLimit + limits.callGasLimit + limits.preVerificationGas;
  if (!limits.verificationGasLimit || !limits.callGasLimit || gas + pmLimit + stub.post > maxGas)
    throw new Error('Invalid gas budget');
  const estimate = buildPackedUserOp({
    ...base,
    ...limits,
    paymasterAndData: concat([Paymaster, packUint128Pair(pmLimit, stub.post), stub.data]) as Hex,
    signature: estimateSignature,
  });
  const signed = await paymaster('pm_getPaymasterData', estimate);
  if (gas + signed.gas > maxGas) throw new Error('Sponsored gas cap exceeded');
  const operation = Object.freeze(buildPackedUserOp({ ...base, ...limits, paymasterAndData: signed.packed }));
  const userOpHash = getUserOpHash(operation, EntryPoint, BigInt(chainId));
  const pending = Object.freeze({
    sender,
    nonce: toQuantity(nonce) as Hex,
    userOpHash,
    validUntil: await windowEnd(chain, signed.data),
  });
  const request = Object.freeze({
    ...pending,
    publicKey,
    cosigner,
    to,
    value,
    chainId,
    genesisHash,
    entryPoint: EntryPoint,
    context: keyContext,
    operation,
  });
  const signature = verifyApproval(request, await custody.approve(request), key);
  await checkNetwork(chain);
  if ((await nonceOf(chain, sender)) !== nonce) throw new Error('Member nonce changed');
  await windowEnd(chain, signed.data);
  if ((await custody.reserve(pending)) !== true) throw new Error('Unresolved member operation');
  try {
    const result = await bundler(
      'eth_sendUserOperation',
      [toRpcUserOperation({ ...operation, signature }), EntryPoint],
      headers(),
    );
    if (result === userOpHash) return { ...pending, state: 'submitted' as const };
  } catch {
    // The bundler may have accepted the operation. Keep the journal reservation.
  }
  return { ...pending, state: 'unresolved' as const };
}

function parseBundlerReceipt(raw: unknown, pending: PendingTransfer, checkMetadata: boolean) {
  const r = record(raw);
  const tx = record(r.receipt);
  if (
    checkMetadata &&
    ((r.entryPoint !== undefined &&
      (!isHexString(r.entryPoint, 20) || getAddress(r.entryPoint) !== getAddress(EntryPoint))) ||
      (r.paymaster !== undefined &&
        (!isHexString(r.paymaster, 20) || getAddress(r.paymaster) !== getAddress(Paymaster))) ||
      (tx.to !== undefined && (!isHexString(tx.to, 20) || getAddress(tx.to) !== getAddress(EntryPoint))) ||
      (tx.status !== undefined && quantity(tx.status) !== 1n))
  )
    throw new Error('Invalid member receipt metadata');
  if (
    r.userOpHash !== pending.userOpHash ||
    typeof r.sender !== 'string' ||
    getAddress(r.sender) !== getAddress(pending.sender) ||
    quantity(r.nonce) !== quantity(pending.nonce) ||
    typeof r.success !== 'boolean' ||
    !isHexString(tx.transactionHash, 32)
  )
    throw new Error('Invalid member receipt');
  return {
    userOpHash: pending.userOpHash,
    txHash: tx.transactionHash,
    success: r.success,
    block: quantity(tx.blockNumber),
  };
}

type Receipt = ReturnType<typeof parseBundlerReceipt>;
type SourcedReceipt = Receipt & { source: 'bundler' | 'chain' };

/** Look up the exact operation with optional bounded recovery from the TOK1B EntryPoint.
 * Without options, preserve the bundler result shape and errors. With options, the
 * source identifies the evidence. Null leaves the journal pending. Never resubmits. */
export function memberReceipt(
  bundler: MemberRpc,
  pending: PendingTransfer,
  recovery: MemberReceiptRecovery,
): Promise<SourcedReceipt | null>;
export function memberReceipt(bundler: MemberRpc, pending: PendingTransfer): Promise<Receipt | null>;
export async function memberReceipt(
  bundler: MemberRpc,
  pending: PendingTransfer,
  recovery?: MemberReceiptRecovery,
) {
  const { sender, nonce, userOpHash, validUntil } = pending;
  const expected = { sender, nonce, userOpHash, validUntil };
  const range = recovery && { ...recovery };
  if (range) {
    const { fromBlock, toBlock } = range;
    if (
      typeof fromBlock !== 'bigint' ||
      typeof toBlock !== 'bigint' ||
      fromBlock < 0n ||
      toBlock < fromBlock ||
      toBlock - fromBlock >= 1000n ||
      toBlock >= 1n << 64n
    )
      throw new Error('Expected a range of 1 to 1000 blocks');
    if (!isHexString(expected.userOpHash, 32) || !isHexString(expected.sender, 20))
      throw new Error('Invalid pending operation');
    getAddress(expected.sender);
    quantity(expected.nonce);
  }
  let raw: unknown;
  try {
    raw = await bundler('eth_getUserOperationReceipt', [expected.userOpHash]);
  } catch (error) {
    if (!range || !lookupUnavailable(error)) throw error;
    return fromChain(expected, range);
  }
  if (raw === null) return range ? fromChain(expected, range) : null;
  const receipt = parseBundlerReceipt(raw, expected, Boolean(range));
  if (range) checkMinedLocation(receipt.block, receipt.txHash, expected.userOpHash);
  return range ? { ...receipt, source: 'bundler' as const } : receipt;
}
