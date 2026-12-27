import { Interface, ZeroHash, dataSlice, getAddress, isHexString, toQuantity, zeroPadValue } from 'ethers';
import { FEDERATION_CONTRACT } from '../generated/contract';
import type { PendingTransfer, MemberReceiptRecovery } from './member';
import { checkNetwork, quantity, record } from './memberRpc';
import { getUserOpHash } from './userop';
import type { Hex, PackedUserOperation } from './types';

const { EntryPoint, Paymaster } = FEDERATION_CONTRACT.aaStack;
const chainId = BigInt(FEDERATION_CONTRACT.chain.chainId);
const abi = new Interface([
  'event UserOperationEvent(bytes32 indexed userOpHash,address indexed sender,address indexed paymaster,uint256 nonce,bool success,uint256 actualGasCost,uint256 actualGasUsed)',
  'function handleOps((address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData,bytes signature)[],address)',
]);
const event = abi.getEvent('UserOperationEvent')!;

// The gate can lose its acknowledgement after acceptance. Only lookup denial,
// upstream unavailability, or transport errors permit an independent lookup.
// A dropped operation (-32004) or malformed receipt must surface to the caller.
export function lookupUnavailable(error: unknown) {
  if (typeof error !== 'object' || error === null) return false;
  const { code, name, cause } = error as { code?: unknown; name?: unknown; cause?: { code?: unknown } };
  if (typeof code === 'number') return code === -32001 || code === -32003;
  if (name === 'TimeoutError') return true;
  const transport = code ?? cause?.code;
  return (
    typeof transport === 'string' &&
    [
      'ETIMEDOUT',
      'ECONNABORTED',
      'ECONNRESET',
      'ECONNREFUSED',
      'ENOTFOUND',
      'EAI_AGAIN',
      'UND_ERR_CONNECT_TIMEOUT',
      'UND_ERR_HEADERS_TIMEOUT',
      'UND_ERR_SOCKET',
    ].includes(transport)
  );
}

// A post-genesis operation must identify a separate enclosing transaction.
export function checkMinedLocation(block: bigint, txHash: string, userOpHash: Hex) {
  const tx = txHash.toLowerCase();
  if (block === 0n || tx === ZeroHash || tx === userOpHash.toLowerCase())
    throw new Error('Invalid mined member receipt');
}

function check(ok: unknown): asserts ok {
  if (!ok) throw new Error('Inconsistent chain receipt');
}

function hash(value: unknown): Hex {
  check(isHexString(value, 32));
  return value.toLowerCase() as Hex;
}

function address(value: unknown): string {
  check(isHexString(value, 20));
  return getAddress(value).toLowerCase();
}

// One filtered query. Verify the log against the enclosing receipt, the
// actual handleOps call, and the accepting block (distinct from DAG inclusion).
export async function fromChain(
  expected: PendingTransfer,
  { chain, fromBlock, toBlock }: MemberReceiptRecovery,
) {
  await checkNetwork(chain);
  const topics = [
    event.topicHash,
    hash(expected.userOpHash),
    zeroPadValue(expected.sender, 32).toLowerCase(),
    zeroPadValue(Paymaster, 32).toLowerCase(),
  ];
  const logs = await chain('eth_getLogs', [
    {
      address: EntryPoint,
      topics: [...topics],
      fromBlock: toQuantity(fromBlock),
      toBlock: toQuantity(toBlock),
    },
  ]);
  check(Array.isArray(logs));
  if (!logs.length) return null;
  check(logs.length === 1);
  const found = record(logs[0]);
  const txHash = hash(found.transactionHash);
  const blockHash = hash(found.blockHash);
  const block = quantity(found.blockNumber);
  checkMinedLocation(block, txHash, expected.userOpHash);
  const position = quantity(found.transactionIndex);
  const logIndex = quantity(found.logIndex);
  check(block >= fromBlock && block <= toBlock);

  function checkPosition(row: Record<string, unknown>) {
    check(
      hash(row.blockHash) === blockHash &&
        quantity(row.blockNumber) === block &&
        quantity(row.transactionIndex) === position,
    );
  }
  function checkEvent(row: Record<string, unknown>) {
    checkPosition(row);
    const actual = row.topics;
    check(
      row.removed === false &&
        hash(row.transactionHash) === txHash &&
        address(row.address) === EntryPoint &&
        quantity(row.logIndex) === logIndex &&
        Array.isArray(actual) &&
        actual.length === 4 &&
        topics.every((topic, i) => hash(actual[i]) === topic) &&
        isHexString(row.data, 128),
    );
    return row.data.toLowerCase();
  }
  const data = checkEvent(found);
  const args = abi.decodeEventLog(event, data, topics);
  // Re-encode to reject non-canonical ABI booleans.
  check(abi.encodeEventLog(event, args).data === data && args.nonce === quantity(expected.nonce));

  const [receipt, transaction] = await Promise.all([
    chain('eth_getTransactionReceipt', [txHash]).then(record),
    chain('eth_getTransactionByHash', [txHash]).then(record),
  ]);
  checkPosition(receipt);
  checkPosition(transaction);
  check(
    hash(receipt.transactionHash) === txHash &&
      hash(transaction.hash) === txHash &&
      address(receipt.to) === EntryPoint &&
      address(transaction.to) === EntryPoint &&
      quantity(receipt.status) === 1n &&
      quantity(transaction.chainId) === chainId &&
      quantity(transaction.value) === 0n,
  );
  if (receipt.includingBlockHash != null || transaction.includingBlockHash != null)
    check(hash(receipt.includingBlockHash) === hash(transaction.includingBlockHash));

  check(Array.isArray(receipt.logs) && isHexString(transaction.input, true));
  const events = receipt.logs
    .map(record)
    .filter(
      (l) =>
        address(l.address) === EntryPoint &&
        Array.isArray(l.topics) &&
        l.topics[0]?.toLowerCase() === event.topicHash,
    );
  const decoded = abi.decodeFunctionData('handleOps', transaction.input);
  const ops: PackedUserOperation[] = decoded[0];
  check(
    abi.encodeFunctionData('handleOps', decoded) === transaction.input.toLowerCase() &&
      events.length === ops.length,
  );
  let matched = false;
  for (const [i, op] of ops.entries()) {
    const row = events[i]!;
    const opHash = getUserOpHash(op, EntryPoint, chainId);
    check(Array.isArray(row.topics) && hash(row.topics[1]) === opHash);
    if (opHash !== expected.userOpHash.toLowerCase()) continue;
    check(
      !matched &&
        checkEvent(row) === data &&
        address(op.sender) === address(expected.sender) &&
        op.nonce === args.nonce &&
        address(dataSlice(op.paymasterAndData, 0, 20)) === Paymaster,
    );
    matched = true;
  }
  check(matched);

  // Read the canonical height last. A reorg during the lookup must not clear
  // a journal entry merely because an old branch still has a receipt.
  const anchor = record(await chain('eth_getBlockByNumber', [toQuantity(block), false]));
  check(
    hash(anchor.hash) === blockHash &&
      quantity(anchor.number) === block &&
      Array.isArray(anchor.transactions) &&
      position < BigInt(anchor.transactions.length) &&
      hash(anchor.transactions[Number(position)]) === txHash,
  );
  return {
    source: 'chain' as const,
    userOpHash: expected.userOpHash,
    txHash,
    block,
    success: args.success as boolean,
  };
}
