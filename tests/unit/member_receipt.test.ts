import { Interface, ZeroHash, concat, toBeHex, toQuantity, zeroPadValue } from 'ethers';
import {
  BundlerRpcError,
  getUserOpHash,
  memberReceipt,
  type Hex,
  type MemberRpc,
  type PendingTransfer,
} from '../../src/aa';
import { FEDERATION_CONTRACT as fc } from '../../src/generated/contract';

const { EntryPoint: entry, Paymaster: sponsor } = fc.aaStack;
const bytes = (b: string, n: number) => ('0x' + b.repeat(n)) as Hex;
const sender = bytes('12', 20);
const txHash = bytes('34', 32);
const abi = new Interface([
  'event UserOperationEvent(bytes32 indexed,address indexed,address indexed,uint256,bool,uint256,uint256)',
  'function handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)',
]);

function fixture(success = true) {
  const make = (nonce: bigint) => ({
    sender,
    nonce,
    initCode: '0x' as Hex,
    callData: '0x1234' as Hex,
    accountGasLimits: ZeroHash as Hex,
    preVerificationGas: 100n,
    gasFees: ZeroHash as Hex,
    paymasterAndData: concat([sponsor, bytes('01', 5305)]) as Hex,
    signature: '0x3456' as Hex,
  });
  const ops = [make(5n), make(6n)];
  const hashes = ops.map((op) => getUserOpHash(op, entry, BigInt(fc.chain.chainId)));
  const pending: PendingTransfer = { sender, userOpHash: hashes[1]!, nonce: '0x6', validUntil: 10 };
  const loc = {
    transactionIndex: '0x1',
    blockNumber: '0x2a',
    blockHash: bytes('ad', 32),
    includingBlockHash: bytes('be', 32),
  };
  const input = () => abi.encodeFunctionData('handleOps', [ops.map(Object.values), sender]);
  const tx = { ...loc, hash: txHash, to: entry, chainId: '0x9d0c', value: '0x0', input: input() };
  const logs = ops.map((op, i) => ({
    ...loc,
    transactionHash: txHash,
    logIndex: toQuantity(i + 2),
    address: entry,
    removed: false,
    ...abi.encodeEventLog('UserOperationEvent', [
      hashes[i],
      sender,
      sponsor,
      op.nonce,
      i === 1 ? success : !success,
      100,
      1,
    ]),
  }));
  const receipt = { ...loc, status: '0x1', to: entry, transactionHash: txHash, logs };
  const found = structuredClone(logs[1]!);
  const indexed = [found];
  const block = { number: loc.blockNumber, hash: loc.blockHash, transactions: [ZeroHash, txHash] };
  const genesis = { hash: fc.chain.genesisHash };
  const calls: string[] = [];
  const chain: MemberRpc = async (method, params) => {
    calls.push(method);
    switch (method) {
      case 'eth_chainId':
        return '0x9d0c';
      case 'eth_getBlockByNumber':
        if (params[0] === '0x0') return genesis;
        expect(params).toEqual(['0x2a', false]);
        return block;
      case 'eth_getLogs':
        expect(params).toEqual([
          {
            address: entry,
            fromBlock: '0x1',
            toBlock: '0x3e8',
            topics: [
              abi.getEvent('UserOperationEvent')!.topicHash,
              pending.userOpHash,
              zeroPadValue(sender, 32),
              zeroPadValue(sponsor, 32),
            ],
          },
        ]);
        return indexed;
      case 'eth_getTransactionByHash':
        expect(params).toEqual([txHash]);
        return tx;
      case 'eth_getTransactionReceipt':
        expect(params).toEqual([txHash]);
        return receipt;
      default:
        throw new Error('unexpected method ' + method);
    }
  };
  const recovery = { chain, fromBlock: 1n, toBlock: 1000n };
  const lookup = (bundler: MemberRpc = async () => null) => memberReceipt(bundler, pending, recovery);
  const raw = { ...pending, receipt, success };
  return { calls, pending, raw, tx, receipt, found, indexed, genesis, block, ops, input, recovery, lookup };
}

test('default two-argument API keeps the original result shape and errors', async () => {
  const f = fixture();
  const err = new BundlerRpcError('lookup unavailable', -32001, undefined);
  await expect(
    memberReceipt(async () => {
      throw err;
    }, f.pending),
  ).rejects.toBe(err);
  expect(await memberReceipt(async () => null, f.pending)).toBeNull();
  expect(await memberReceipt(async () => f.raw, f.pending)).toStrictEqual({
    userOpHash: f.pending.userOpHash,
    txHash,
    block: 42n,
    success: true,
  });
});
test.each([true, false])(
  'bundler outcome %s is authoritative and skips all recovery calls',
  async (success) => {
    const f = fixture(success);
    await expect(f.lookup(async () => f.raw)).resolves.toStrictEqual({
      userOpHash: f.pending.userOpHash,
      txHash,
      block: 42n,
      success,
      source: 'bundler',
    });
    expect(f.calls).toEqual([]);
  },
);
test.each([-32004, -32005, -32603, -32602])('preserves explicit RPC failure %i', async (code) => {
  const f = fixture();
  const error = new BundlerRpcError('explicit failure', code, undefined);
  await expect(
    f.lookup(async () => {
      throw error;
    }),
  ).rejects.toBe(error);
  expect(f.calls).toEqual([]);
});
test('malformed or mismatched replies and other exceptions never trigger a chain lookup', async () => {
  const f = fixture();
  for (const reply of [
    undefined,
    {},
    { ...f.raw, success: 1 },
    { ...f.raw, nonce: '0x5' },
    { ...f.raw, userOpHash: ZeroHash },
  ]) {
    await expect(f.lookup(async () => reply)).rejects.toThrow();
  }
  await expect(
    f.lookup(async () => {
      throw Error('invalid receipt');
    }),
  ).rejects.toThrow('invalid receipt');
  expect(f.calls).toEqual([]);
});
test.each([
  null,
  { code: -32001 },
  { code: -32003 },
  { name: 'TimeoutError' },
  { code: 'ECONNRESET' },
  { cause: { code: 'ETIMEDOUT' } },
])('recover exact sponsored operation on lookup uncertainty %j', async (error) => {
  const f = fixture();
  const bundler = jest.fn(async (method: string, params: unknown[]) => {
    expect(method).toBe('eth_getUserOperationReceipt');
    expect(params).toEqual([f.pending.userOpHash]);
    if (error) throw error;
    return null;
  });
  expect(await f.lookup(bundler)).toStrictEqual({
    userOpHash: f.pending.userOpHash,
    txHash,
    success: true,
    block: 42n,
    source: 'chain',
  });
  expect(bundler).toHaveBeenCalledTimes(1);
  expect(f.calls).toEqual([
    'eth_chainId',
    'eth_getBlockByNumber',
    'eth_getLogs',
    'eth_getTransactionReceipt',
    'eth_getTransactionByHash',
    'eth_getBlockByNumber',
  ]);
});
test('a mined but failed inner operation is reported as failed', async () => {
  expect(await fixture(false).lookup()).toMatchObject({ source: 'chain', success: false });
});
test('empty bounded query stays pending without reading account state or retrying', async () => {
  const f = fixture();
  f.indexed.length = 0;
  await expect(f.lookup()).resolves.toBeNull();
  expect(f.calls).toEqual(['eth_chainId', 'eth_getBlockByNumber', 'eth_getLogs']);
});
test('journal and range are fixed before the first asynchronous lookup', async () => {
  const f = fixture();
  const hash = f.pending.userOpHash;
  await expect(
    f.lookup(async () => {
      f.pending.nonce = '0xaa';
      f.recovery.toBlock = 1n;
      return null;
    }),
  ).resolves.toMatchObject({ userOpHash: hash, source: 'chain' });
});
test.each([
  [-1n, 1n],
  [9n, 8n],
  [1n, 1001n],
  [1n << 64n, 1n << 64n],
])('rejects out-of-bounds block range %s to %s before RPC', async (fromBlock, toBlock) => {
  const f = fixture();
  const bundler = jest.fn(async () => null);
  await expect(memberReceipt(bundler, f.pending, { ...f.recovery, fromBlock, toBlock })).rejects.toThrow(
    'range',
  );
  expect(bundler).not.toHaveBeenCalled();
  expect(f.calls).toEqual([]);
});
const reject: [string, (f: ReturnType<typeof fixture>) => void][] = [
  [
    'wrong genesis',
    (f) => {
      f.genesis.hash = ZeroHash as Hex;
    },
  ],
  [
    'wrong network',
    (f) => {
      f.recovery.chain = async () => '0x1';
    },
  ],
  ['duplicate lookup', (f) => f.indexed.push(f.found)],
  [
    'removed event',
    (f) => {
      f.found.removed = true;
    },
  ],
  [
    'other entry point',
    (f) => {
      f.found.address = sender;
    },
  ],
  [
    'wrong sender',
    (f) => {
      f.found.topics[2] = ZeroHash;
    },
  ],
  [
    'wrong sponsor',
    (f) => {
      f.found.topics[3] = ZeroHash;
    },
  ],
  [
    'wrong hash',
    (f) => {
      f.found.topics[1] = ZeroHash;
    },
  ],
  [
    'wrong nonce',
    (f) => {
      f.pending.nonce = '0x7';
    },
  ],
  [
    'event outside request',
    (f) => {
      f.found.blockNumber = '0x1001';
    },
  ],
  [
    'noncanonical success bit',
    (f) => {
      f.found.data = concat([toBeHex(6, 32), toBeHex(2, 32), ZeroHash, ZeroHash]);
    },
  ],
  [
    'wrong receipt log data',
    (f) => {
      f.receipt.logs[1]!.data = f.receipt.logs[0]!.data;
    },
  ],
  [
    'wrong receipt log index',
    (f) => {
      f.receipt.logs[1]!.logIndex = '0x6';
    },
  ],
  [
    'missing operation event',
    (f) => {
      f.receipt.logs.shift();
    },
  ],
  [
    'reordered bundle',
    (f) => {
      f.receipt.logs.reverse();
    },
  ],
  [
    'removed receipt log',
    (f) => {
      f.receipt.logs[1]!.removed = true;
    },
  ],
  [
    'reverted bundle',
    (f) => {
      f.receipt.status = '0x0';
    },
  ],
  [
    'wrong receipt transaction',
    (f) => {
      f.receipt.transactionHash = ZeroHash as Hex;
    },
  ],
  [
    'wrong transaction index',
    (f) => {
      f.tx.transactionIndex = '0x0';
    },
  ],
  [
    'wrong including block',
    (f) => {
      f.tx.includingBlockHash = ZeroHash as Hex;
    },
  ],
  [
    'wrong accepting block',
    (f) => {
      f.receipt.blockHash = ZeroHash as Hex;
    },
  ],
  [
    'unexpected transaction network',
    (f) => {
      f.tx.chainId = '0x1';
    },
  ],
  [
    'unexpected outer amount',
    (f) => {
      f.tx.value = '0x1';
    },
  ],
  [
    'unexpected outer target',
    (f) => {
      f.tx.to = sender;
    },
  ],
  [
    'wrong input',
    (f) => {
      f.ops[1]!.callData = '0x123456';
      f.tx.input = f.input();
    },
  ],
  [
    'extra bytes',
    (f) => {
      f.tx.input += '00';
    },
  ],
  [
    'reorg',
    (f) => {
      f.block.hash = ZeroHash as Hex;
    },
  ],
  [
    'different transaction in block',
    (f) => {
      f.block.transactions.reverse();
    },
  ],
];
test.each(reject)('rejects %s', async (_, mutate) => {
  const f = fixture();
  mutate(f);
  await expect(f.lookup()).rejects.toThrow();
});
test('mutating the transport filter cannot substitute the other operation in the same bundle', async () => {
  const f = fixture();
  const original = f.recovery.chain;
  f.recovery.chain = async (method, params) => {
    if (method === 'eth_getLogs') {
      const target = f.receipt.logs[0]!;
      (params[0] as { topics: string[] }).topics[1] = target.topics[1]!;
      return [target];
    }
    return original(method, params);
  };
  // The pending hash belongs to op 2, while the observed nonce belongs to op 1.
  // Even with this inconsistent journal, a rewritten filter must not match.
  f.pending.nonce = '0x5';
  await expect(f.lookup()).rejects.toThrow('Inconsistent chain receipt');
});
test('contradictory optional bundler fields are errors, never recovery inputs', async () => {
  const f = fixture();
  for (const bad of [
    { ...f.raw, entryPoint: sender },
    { ...f.raw, paymaster: sender },
    { ...f.raw, receipt: { ...f.receipt, status: '0x0' } },
    { ...f.raw, receipt: { ...f.receipt, to: sender } },
  ]) {
    await expect(f.lookup(async () => bad)).rejects.toThrow();
  }
  expect(f.calls).toEqual([]);
});

describe.each(['genesis', 'zero transaction hash', 'operation hash'] as const)(
  'impossible mined location: %s',
  (problem) => {
    function impossible() {
      const f = fixture();
      if (problem === 'genesis') f.found.blockNumber = '0x00';
      if (problem === 'zero transaction hash') f.found.transactionHash = ZeroHash as Hex;
      if (problem === 'operation hash')
        f.found.transactionHash = `0x${f.pending.userOpHash.slice(2).toUpperCase()}`;
      f.receipt.blockNumber = f.found.blockNumber;
      f.receipt.transactionHash = f.found.transactionHash;
      return f;
    }

    test('rejects the bundler result without changing two-argument behavior or falling back', async () => {
      const f = impossible();
      const bundler = async () => f.raw;
      await expect(memberReceipt(bundler, f.pending)).resolves.toMatchObject({
        block: BigInt(f.receipt.blockNumber),
        txHash: f.receipt.transactionHash,
      });
      await expect(f.lookup(bundler)).rejects.toThrow('Invalid mined member receipt');
      expect(f.calls).toEqual([]);
    });

    test('rejects indexed location before requesting the transaction', async () => {
      const f = impossible();
      const chain = f.recovery.chain;
      const rpc = jest.fn<ReturnType<MemberRpc>, Parameters<MemberRpc>>(async (method, params) => {
        if (method === 'eth_getLogs') return f.indexed;
        return chain(method, params);
      });
      await expect(
        memberReceipt(async () => null, f.pending, { chain: rpc, fromBlock: 0n, toBlock: 42n }),
      ).rejects.toThrow('Invalid mined member receipt');
      expect(rpc.mock.calls.map(([method]) => method)).toEqual([
        'eth_chainId',
        'eth_getBlockByNumber',
        'eth_getLogs',
      ]);
    });
  },
);
