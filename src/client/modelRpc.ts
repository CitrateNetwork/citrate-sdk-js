/** Wire formats from citrate-chain/core/api/src/server.rs (citrate_listModels and citrate_getModel). */
import { CitrateError, ModelNotFoundError, ValidationError } from '../errors/CitrateError';
import type { ModelAccessPolicy, ModelInfo, ModelSummary } from '../types/Model';

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^0x[0-9a-fA-F]{64}$/;
type ListParams = [string | null, number];

function invalid(field: string): never {
  throw new CitrateError(`Invalid model RPC response at ${field}`, 'INVALID_RPC_RESPONSE');
}

function record(value: unknown, field: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) invalid(field);
  return value as Record<string, unknown>;
}

function text(value: unknown, field: string, pattern?: RegExp): string {
  if (typeof value !== 'string' || (pattern && !pattern.test(value))) invalid(field);
  return value;
}

function count(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) invalid(field);
  return value;
}

// U256 amounts are encoded as decimal strings so that JS never rounds through a Number.
function amount(value: unknown, field: string): bigint {
  const result = BigInt(text(value, field, /^[0-9]{1,78}$/));
  if (result >= 1n << 256n) invalid(field);
  return result;
}

function identity(row: Record<string, unknown>) {
  const modelId = text(row.model_id ?? row.id, 'model_id', HASH);
  if (row.id !== undefined && row.id !== modelId) invalid('id');
  return { modelId, owner: text(row.owner, 'owner', ADDRESS) };
}

function policy(value: unknown): ModelAccessPolicy {
  const { type, fee, allowed } = record(value, 'access_policy');
  switch (type) {
    case 'public':
    case 'private':
      return { type };
    case 'payPerUse':
      return { type, fee: amount(fee, 'access_policy.fee') };
    case 'restricted':
      if (!Array.isArray(allowed)) invalid('access_policy.allowed');
      return { type, allowed: allowed.map((a) => text(a, 'allowed', ADDRESS)) };
    default:
      return invalid('access_policy.type');
  }
}

export function modelListParams(owner: string | undefined, limit: number): ListParams {
  // The node silently drops malformed filters and defaults to an unbounded query.
  if (!Number.isSafeInteger(limit) || limit < 0) throw new ValidationError('limit must be a non-negative safe integer');
  if (owner !== undefined && (typeof owner !== 'string' || !/^(?:0x)?[0-9a-fA-F]{40}$/.test(owner))) {
    throw new ValidationError('owner must be a 20-byte hexadecimal address');
  }
  return [owner === undefined ? null : owner.startsWith('0x') ? owner : '0x' + owner, limit];
}

export function decodeModels(value: unknown, [owner, limit]: ListParams): ModelSummary[] {
  const { models } = record(value, 'result');
  if (!Array.isArray(models) || models.length > limit) invalid('models');
  return models.map((entry) => {
    const row = record(entry, 'models[]');
    const ids = identity(row);
    if (owner && owner.toLowerCase() !== ids.owner.toLowerCase()) invalid('owner');
    return { ...ids, name: text(row.name, 'name'), version: text(row.version, 'version') };
  });
}

export function decodeModel(value: unknown, requested: string): ModelInfo {
  if (value === null) throw new ModelNotFoundError(`Model not found: ${requested}`);
  const row = record(record(value, 'result').model, 'model');
  const ids = identity(row);
  if (ids.modelId.toLowerCase().slice(2) !== requested.toLowerCase().replace(/^0x/, '')) invalid('model_id');
  const metadata = record(row.metadata, 'metadata');
  const name = text(metadata.name, 'metadata.name');
  const usage = record(row.usage_stats, 'usage_stats');
  if (!Array.isArray(row.artifacts)) invalid('artifacts');
  const artifacts = row.artifacts.map((a) => text(a, 'artifacts[]'));
  const latestArtifact = artifacts[artifacts.length - 1] ?? null;
  if (latestArtifact !== row.latest_artifact) invalid('latest_artifact');
  return {
    ...ids,
    name,
    version: count(row.version, 'version'),
    modelHash: text(row.model_hash, 'model_hash', HASH),
    metadata: { ...metadata, name, version: text(metadata.version, 'metadata.version') },
    accessPolicy: policy(row.access_policy),
    usageStats: {
      totalInferences: count(usage.total_inferences, 'total_inferences'),
      totalGasUsed: count(usage.total_gas_used, 'total_gas_used'),
      totalFeesEarned: amount(usage.total_fees_earned, 'total_fees_earned'),
      lastUsed: count(usage.last_used, 'last_used'),
    },
    artifacts,
    latestArtifact,
  };
}
