import { CitrateClient } from '../../src/client/CitrateClient';
import { AccessType, ModelType } from '../../src/types/Model';
import { ComputeRefunds } from '../../src/compute/refunds';
import { EXPECTED_GENESIS_HASH } from '../../src/utils/network';

const id = '0x' + '12'.repeat(32);
const owner = '0x' + '34'.repeat(20);
const rpcUrl = 'http://127.0.0.1:1';
const old = '0x' + 'ab'.repeat(32);
const config = { name: 'model', modelType: ModelType.ONNX, accessType: AccessType.PUBLIC, accessPrice: 0n, encrypted: false };
const row = { id, model_id: id, owner, name: 'classifier', version: '2.7' };
// Shapes from citrate-chain/core/api/src/server.rs, citrate_getModel and citrate_listModels.
const model = {
  id, model_id: id, owner, model_hash: '0x' + '56'.repeat(32), version: 2,
  metadata: { name: row.name, version: row.version, description: 'demo', framework: 'onnx' },
  access_policy: { type: 'payPerUse', fee: '999999999999999999' },
  usage_stats: { total_inferences: 3, total_gas_used: 12000, total_fees_earned: '1234567890123456789', last_used: 88 },
  artifacts: ['bafy'], latest_artifact: 'bafy',
};

function reader(result: unknown) {
  const client = new CitrateClient({ rpcUrl });
  const rpcCall = jest.fn().mockResolvedValue(result);
  Object.assign(client, { rpcCall });
  return { client, rpcCall };
}

describe('chain model reads', () => {
  it('unwraps the live empty-list envelope and keeps the missing-owner slot', async () => {
    const { client, rpcCall } = reader({ models: [] });
    await expect(client.listModels(undefined, 1)).resolves.toEqual([]);
    expect(rpcCall).toHaveBeenCalledWith('citrate_listModels', [null, 1]);
  });

  it('returns only summary fields and preserves the metadata version string', async () => {
    const { client, rpcCall } = reader({ models: [row] });
    await expect(client.listModels(owner, 5)).resolves.toStrictEqual([
      { modelId: id, owner, name: row.name, version: '2.7' },
    ]);
    expect(rpcCall).toHaveBeenCalledWith('citrate_listModels', [owner, 5]);
  });

  it('refuses malformed filters before the node silently returns every model', async () => {
    const { client, rpcCall } = reader({ models: [] });
    await expect(client.listModels('bad')).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    await expect(client.listModels(undefined, -1)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    await expect(client.listModels(undefined, 1.5)).rejects.toMatchObject({ code: 'VALIDATION_ERROR' });
    expect(rpcCall).not.toHaveBeenCalled();
  });

  it('preserves the model state version, metadata, exact fees, usage and artifacts', async () => {
    const { client, rpcCall } = reader({ model });
    await expect(client.getModelInfo(id)).resolves.toMatchObject({
      modelId: id, owner, modelHash: model.model_hash, name: row.name, version: 2,
      metadata: model.metadata, accessPolicy: { type: 'payPerUse', fee: 999999999999999999n },
      usageStats: { totalInferences: 3, totalGasUsed: 12000, totalFeesEarned: 1234567890123456789n, lastUsed: 88 },
      artifacts: model.artifacts, latestArtifact: 'bafy',
    });
    expect(rpcCall).toHaveBeenCalledWith('citrate_getModel', [id]);
  });

  it('preserves an empty artifact list and does not invent pricing for restricted models', async () => {
    const policy = { type: 'restricted', allowed: [owner] };
    const { client } = reader({ model: { ...model, access_policy: policy, artifacts: [], latest_artifact: null } });
    const detail = await client.getModelInfo(id);
    expect(detail).toMatchObject({ accessPolicy: policy, latestArtifact: null, artifacts: [] });
    expect(detail).not.toHaveProperty('accessPrice');
  });

  it('distinguishes missing models and malformed responses', async () => {
    await expect(reader(null).client.getModelInfo(id)).rejects.toMatchObject({ code: 'MODEL_NOT_FOUND' });
    for (const result of [{}, { model: { ...model, id: old } }, { model: { ...model, usage_stats: {} } },
      { model: { ...model, access_policy: { type: 'payPerUse', fee: 123 } } }]) {
      await expect(reader(result).client.getModelInfo(id)).rejects.toMatchObject({ code: 'INVALID_RPC_RESPONSE' });
    }
    await expect(reader({ models: [null] }).client.listModels()).rejects.toMatchObject({ code: 'INVALID_RPC_RESPONSE' });
  });
});

describe('TOK1B direct write policy', () => {
  function signer(expectedGenesisHash: string | null = EXPECTED_GENESIS_HASH) {
    const client = new CitrateClient({ rpcUrl, privateKey: id, expectedGenesisHash, ipfsApiUrl: 'https://ipfs.example' });
    const getBlock = jest.fn().mockResolvedValue({ hash: EXPECTED_GENESIS_HASH });
    const sendTransaction = jest.fn().mockRejectedValue(new Error('sent'));
    const uploadToIPFS = jest.fn().mockResolvedValue('cid');
    Object.assign(client, { provider: { getBlock }, wallet: { sendTransaction }, uploadToIPFS });
    return { client, sendTransaction, getBlock, uploadToIPFS };
  }
  it.each([EXPECTED_GENESIS_HASH, null])('rejects before IPFS, contract launch or signing, pin %p', async (pin) => {
    const { client, sendTransaction, uploadToIPFS } = signer(pin);
    const unavailable = { code: 'NOT_ON_THIS_NETWORK' };
    await expect(client.deployModel(Uint8Array.of(1), config)).rejects.toMatchObject(unavailable);
    await expect(client.deployContract({ data: '0x6100' })).rejects.toMatchObject(unavailable);
    await expect(client.inference({ modelId: id, inputData: { a: 1 } })).rejects.toMatchObject(unavailable);
    await expect(client.batchInference({ modelId: id, inputs: [{ a: 1 }] })).rejects.toMatchObject(unavailable);
    expect(sendTransaction).not.toHaveBeenCalled();
    expect(uploadToIPFS).not.toHaveBeenCalled();
  });

  it('refuses wrong genesis before upload even after an earlier successful discovery', async () => {
    const { client, getBlock, uploadToIPFS } = signer(old);
    getBlock.mockResolvedValueOnce({ hash: old });
    await client.verifyNetwork();
    await expect(client.deployModel(Uint8Array.of(1), config)).rejects.toMatchObject({ code: 'WRONG_NETWORK' });
    expect(uploadToIPFS).not.toHaveBeenCalled();
  });

  it('rejects a network change during upload', async () => {
    const { client, getBlock, sendTransaction, uploadToIPFS } = signer(old);
    getBlock.mockResolvedValueOnce({ hash: old });
    await expect(client.deployModel(Uint8Array.of(1), config)).rejects.toMatchObject({ code: 'WRONG_NETWORK' });
    expect(uploadToIPFS).toHaveBeenCalledTimes(1);
    expect(sendTransaction).not.toHaveBeenCalled();
  });

  it('refuses direct refund claims before requesting the signer address, even with custom contracts', async () => {
    const runner = { getBlock: async () => ({ hash: EXPECTED_GENESIS_HASH }), call: jest.fn(),
      sendTransaction: jest.fn(), getAddress: jest.fn() };
    const refunds = new ComputeRefunds(runner, { computeMarketplace: owner, computePoolTraining: owner, inferenceRouter: owner });
    await expect(refunds.claimRefund()).rejects.toMatchObject({ code: 'NOT_ON_THIS_NETWORK' });
    expect(runner.getAddress).not.toHaveBeenCalled();
    expect(runner.sendTransaction).not.toHaveBeenCalled();
  });
});
