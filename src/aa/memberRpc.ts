import type { MemberRpc } from './member';
import { FEDERATION_CONTRACT } from '../generated/contract';

const { chainId, genesisHash } = FEDERATION_CONTRACT.chain;

export function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid service result');
  return value as Record<string, unknown>;
}

export function quantity(v: unknown): bigint {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(v)) throw new Error('Invalid RPC quantity');
  return BigInt(v);
}

export async function checkNetwork(chain: MemberRpc) {
  const [network, block] = await Promise.all([
    chain('eth_chainId', []),
    chain('eth_getBlockByNumber', ['0x0', false]),
  ]);
  if (quantity(network) !== BigInt(chainId) || record(block).hash !== genesisHash) {
    throw new Error('Expected the pinned TOK1B genesis');
  }
}
