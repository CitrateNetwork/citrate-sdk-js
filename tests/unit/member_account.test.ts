import { AbiCoder, getBytes, hexlify, Wallet, ZeroHash } from 'ethers';
import { deriveMemberAccount, sendMemberTransfer, memberReceipt } from '../../src/aa/member';
import { FEDERATION_CONTRACT as fc } from '../../src/generated/contract';
import vector from '../fixtures/jws-dual-v1.json';
import { generateKeyPairSync, sign } from 'node:crypto';
import type { Address, Hex, MemberRpc, TransferApproval } from '../../src/aa';

const pk = hexlify(Buffer.from(vector.pq_jwk.pub, 'base64url')) as `0x${string}`;
const cosigner = '0x000000000000000000000000000000000000c051';
const to = '0x000000000000000000000000000000000000c052';
const runtime = '0x3d3d3d3d363d3d37363d73' + fc.aaStack.PQAccount.slice(2) + '5af43d3d93803e602a57fd5bf3';

test('refuses malformed public inputs', () => {
  expect(() => deriveMemberAccount('0x11', cosigner)).toThrow();
  expect(() => deriveMemberAccount(pk, '0x' + '00'.repeat(20))).toThrow();
});

test('offline prediction agrees with the TOK1B factory for the public vector', () => {
  const member = deriveMemberAccount(pk, cosigner);
  expect(member.address).toEqual('0x60aB5be044D6B999A2CdEaE04E5de0BC08227cc8');
  expect(member.initCode).toBe(fc.aaStack.PQAccountFactory + member.factoryData.slice(2));
});

function setup(pub: Hex = pk, wallet: Address = cosigner) {
  const m = deriveMemberAccount(pub, wallet);
  const input = { publicKey: pub, cosigner: wallet, to: to as Address, value: 1n };
  const chain: MemberRpc = async (method, params) => {
    switch (method) {
      case 'eth_chainId':
        return '0x9d0c';
      case 'eth_getBlockByNumber':
        return { hash: fc.chain.genesisHash, timestamp: '0x1000' };
      case 'eth_call': {
        const { to: target } = params[0] as { to: string };
        if (target === fc.aaStack.PQAccountFactory)
          return AbiCoder.defaultAbiCoder().encode(['address'], [m.address]);
        if (target === fc.aaStack.EntryPoint) return ZeroHash;
        return m.configHash;
      }
      case 'eth_getCode':
        return runtime;
      case 'eth_gasPrice':
        return '0x1';
      case 'eth_getBalance':
        return '0x10';
      default:
        throw new Error(method);
    }
  };
  const sponsor = jest.fn(async (_method: string, _params: unknown[]) => ({
    paymaster: fc.aaStack.Paymaster,
    paymasterVerificationGasLimit: '0x1212',
    paymasterPostOpGasLimit: '0x0',
    paymasterData: '0xffffffffffff000000000000' + '11'.repeat(5261),
  }));
  const bundler = jest.fn(async (method: string, _params: unknown[], _headers?: Record<string, string>) => {
    switch (method) {
      case 'eth_chainId':
        return '0x9d0c';
      case 'eth_supportedEntryPoints':
        return [fc.aaStack.EntryPoint];
      case 'eth_estimateUserOperationGas':
        return { verificationGasLimit: '0x20000', callGasLimit: '0x10000', preVerificationGas: '0x100' };
      default:
        throw new Error('lost response');
    }
  });
  const custody = {
    pending: jest.fn(async () => false),
    approve: jest.fn(async (_r: Readonly<TransferApproval>): Promise<{ ecdsa: Hex; mldsa: Hex }> => {
      throw new Error('cancelled');
    }),
    reserve: jest.fn(async () => true),
  };
  return { services: { chain, bundler, sponsor }, input, custody, m };
}

test('wrong network, absent recipient and pending journal all stop before sponsor or approval', async () => {
  const { services, custody, input } = setup();
  const original = services.chain;
  for (const bad of ['eth_getBlockByNumber', 'eth_getCode']) {
    services.chain = async (method, params) =>
      method === bad && (bad !== 'eth_getCode' || params[0] === to)
        ? bad === 'eth_getCode'
          ? '0x'
          : { hash: ZeroHash }
        : original(method, params);
    await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/TOK1B|Recipient/);
  }
  services.chain = original;
  custody.pending.mockResolvedValue(true);
  await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/Unresolved/);
  expect(services.sponsor).not.toHaveBeenCalled();
  expect(custody.approve).not.toHaveBeenCalled();
});

test('a rejected approval never reserves or submits', async () => {
  const { services, custody, input, m } = setup();
  const attempt = sendMemberTransfer(services, custody, input);
  if (major! > 24 || (major === 24 && minor! >= 7)) {
    await expect(attempt).rejects.toThrow(/cancelled/);
  } else {
    await expect(attempt).rejects.toThrow();
    expect(custody.approve).not.toHaveBeenCalled();
    expect(services.sponsor).not.toHaveBeenCalled();
    return;
  }
  expect(services.sponsor.mock.calls.map((c) => c[0])).toEqual([
    'pm_getPaymasterStubData',
    'pm_getPaymasterData',
  ]);
  expect(services.sponsor.mock.calls[1]![1][3]).toEqual({ pqAccount: { factoryData: m.factoryData } });
  expect(services.bundler.mock.calls.at(-1)?.[2]).toEqual({ 'x-citrate-pq-account-creation': m.factoryData });
  expect(custody.reserve).not.toHaveBeenCalled();
  expect(services.bundler.mock.calls.some((c) => c[0] === 'eth_sendUserOperation')).toBe(false);
});

const [major, minor] = process.versions.node.split('.').map(Number);
const pqTest = major! > 24 || (major === 24 && minor! >= 7) ? test : test.skip;
pqTest('unexpected paymaster and corrupt gas estimates fail closed', async () => {
  const { services, custody, input } = setup();
  const stub = await services.sponsor('stub', []);
  services.sponsor.mockResolvedValueOnce({ ...stub, paymaster: to });
  await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/paymaster/);
  services.bundler
    .mockResolvedValueOnce('0x9d0c')
    .mockResolvedValueOnce([fc.aaStack.EntryPoint])
    .mockResolvedValueOnce({
      verificationGasLimit: '0xffffff',
      callGasLimit: '0xffffff',
      preVerificationGas: '0x1',
    });
  await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/budget/);
  expect(custody.approve).not.toHaveBeenCalled();
});

(major! > 24 || (major === 24 && minor! >= 7) ? test : test.skip)(
  'dual approval precedes journal reservation and lost responses stay unresolved',
  async () => {
    const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-65' as never);
    const jwk = publicKey.export({ format: 'jwk' }) as { pub: string };
    const wallet = Wallet.createRandom();
    const { services, custody, input } = setup(
      hexlify(Buffer.from(jwk.pub, 'base64url')) as Hex,
      wallet.address as Address,
    );
    custody.approve.mockImplementation(async (r) => {
      const hash = getBytes(r.userOpHash);
      const opts = { key: privateKey, context: Buffer.from('citrate-pq-account/v1/userop') };
      return {
        ecdsa: (await wallet.signMessage(hash)) as Hex,
        mldsa: hexlify(sign(null, hash, opts)) as Hex,
      };
    });
    const sent = await sendMemberTransfer(services, custody, input);
    expect(sent.state).toBe('unresolved');
    expect(custody.reserve).toHaveBeenCalledWith(expect.objectContaining({ userOpHash: sent.userOpHash }));
    expect(services.bundler.mock.calls.filter((c) => c[0] === 'eth_sendUserOperation')).toHaveLength(1);
    expect(custody.reserve.mock.invocationCallOrder[0]).toBeLessThan(
      services.bundler.mock.invocationCallOrder.at(-1)!,
    );
    custody.reserve.mockResolvedValue(false);
    await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/Unresolved/);
    expect(services.bundler.mock.calls.filter((c) => c[0] === 'eth_sendUserOperation')).toHaveLength(1);
    const receipt = { ...sent, success: false, receipt: { transactionHash: ZeroHash, blockNumber: '0x5' } };
    expect(await memberReceipt(async () => null, sent)).toBeNull();
    expect(await memberReceipt(async () => receipt, sent)).toMatchObject({ success: false, block: 5n });
    await expect(memberReceipt(async () => ({ ...receipt, nonce: '0x1' }), sent)).rejects.toThrow(/receipt/);
  },
);

pqTest('uses chain time for expiry and requires a complete nonce word before approval', async () => {
  const { services, custody, input } = setup();
  const original = services.chain;
  services.chain = async (method, params) =>
    params[0] === 'latest' ? { timestamp: '0xffffffffffff' } : original(method, params);
  await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/validity window/);
  services.chain = async (method, params) =>
    method === 'eth_call' && (params[0] as { to: string }).to === fc.aaStack.EntryPoint
      ? '0x0'
      : original(method, params);
  await expect(sendMemberTransfer(services, custody, input)).rejects.toThrow(/nonce word/);
  expect(custody.approve).not.toHaveBeenCalled();
});
