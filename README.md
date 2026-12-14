# @citratelabs/sdk

The TypeScript/JavaScript SDK for the [Citrate Network](https://citrate.ai), an AI-native Layer-1 BlockDAG (chain id **40204**, native token **SALT**). One package covers the whole developer surface: chain reads and signed transactions, on-chain model deployment and inference, the OpenAI-compatible inference gateway, Citrate identity (OIDC + SIWE), the ERC-4337 embedded smart wallet, entitlements, and agent memory.

Tokenomics are not yet determined; see [docs.citrate.ai](https://docs.citrate.ai).

Works in Node.js (≥ 20) and the browser. Ships ESM, CommonJS and type declarations.

```bash
npm install @citratelabs/sdk
```

## Quickstart

Start with the checked-in read-only example. It requires no private key and refuses to continue
if the RPC reports a different chain ID than the one you configured.

First query `eth_chainId` on the endpoint. Local Citrate devnet normally returns `0x539` (`1337`);
the public Citrate chain returns `0x9d0c` (`40204`). Then configure the decimal value you observed:

```bash
# macOS/Linux
CITRATE_RPC_URL=http://localhost:8545 CITRATE_CHAIN_ID=1337 npm run example:read-only
```

```powershell
# Windows PowerShell
$env:CITRATE_RPC_URL = 'http://localhost:8545'
$env:CITRATE_CHAIN_ID = '1337'
npm run example:read-only
```

Success prints one explicit result such as
`Connected: network=local-devnet chainId=1337 mode=read-only`. See
[`examples/read-only.cjs`](examples/read-only.cjs) for the complete executable flow.

## What the SDK covers

| Area | Import | Use it to |
|---|---|---|
| Chain client | `CitrateClient` | Read chain state, sign and send transactions, deploy models, run on-chain inference |
| Streaming | `WebSocketClient` | Stream inference results and subscribe to model / marketplace events |
| Inference gateway | `gateway.GatewayClient` | Call hosted models through an OpenAI-compatible API (`/v1/chat/completions`) |
| Identity | `identity.*` | Sign users in with OIDC (PKCE) or Sign-In with Ethereum, verify ID tokens, predict a user's wallet address |
| Embedded wallet | `aa.*` | Build, sign (passkey or EOA) and submit ERC-4337 user operations for a user's smart account |
| Entitlements | `entitlements.*` | Turn an identity claim into capabilities (`can(claim, 'gatewayKeys')`) |
| Contract verification | `verifyContract`, `deployAndVerify` | Verify Solidity source on CitrateScan from forge or hardhat build-info, or deploy and verify in one call |
| Memory | `memory.*` | Read and write agent memory on a citrate-memories gateway (REST or MCP) |
| Crypto | `KeyManager`, `CryptoManager`, `ShamirSecretSharing` | Keys, signing, ECDH encryption, hashing, secret sharing |
| React | `@citratelabs/sdk/react/hooks` | `useCitrateClient`, `useInference`, `useModelDeployment`, `useModelInfo`, `useModelList` |
| Network constants | `CHAIN_IDS`, `DEFAULT_RPC_URLS`, `AA_ADDRESSES`, `CONTRACT_ADDRESSES`, `PRECOMPILES`, … | Canonical addresses and endpoints (never hardcode them) |

Namespaced modules are imported as a group:

```ts
import { gateway, identity, aa, entitlements, memory } from '@citratelabs/sdk';
```

## Guides

### Connecting to the chain

```ts
const client = new CitrateClient({
  rpcUrl: ['https://rpc.citrate.ai', 'https://rpc-backup.example'], // array = automatic failover
  privateKey: process.env.CITRATE_PRIVATE_KEY,
  timeout: 30_000,
  retries: 3,
});
```

- **Failover.** Pass several RPC URLs and the client moves to the next one on a transport error (DNS, refused connection, timeout). A JSON-RPC error from a reachable node is a real answer and is returned, not retried.
- **Transport security.** Remote `http://` and `ws://` endpoints are refused, because signed transactions and keys would travel in cleartext. Loopback (`localhost`, `127.0.0.1`) is always allowed. Set `allowInsecureHttp: true` only for a trusted internal network without TLS.
- **Without a private key** the client is read-only. Signing methods throw a `CitrateError`.

Read methods: `getChainId()`, `getBalance(address?)`, `getNonce(address?)`, `getAddress()`, `getRpcUrls()`.

### Models and on-chain inference

Model operations go through the chain's AI precompiles and require a signer.

```ts
import { CitrateClient, ModelType, AccessType } from '@citratelabs/sdk';

const deployment = await client.deployModel(modelBytes, {
  name: 'sentiment-v1',
  modelType: ModelType.ONNX,
  accessType: AccessType.PAID,
  accessPrice: 10n ** 15n,   // wei per inference
  encrypted: false,
});

const result = await client.inference({
  modelId: deployment.modelId,
  inputData: { text: 'Citrate is fast' },
});
console.log(result.outputData, result.txHash, result.gasUsed);
```

| Method | What it does |
|---|---|
| `deployModel(bytes, config)` | Hashes the model, optionally encrypts it, uploads it (IPFS if `ipfsApiUrl` is set, otherwise records the content hash), and sends a deploy transaction to the `INFERENCE_DEPLOY` precompile. Returns `modelId`, `txHash`, `ipfsHash`, `gasUsed`. |
| `inference(request)` | Sends an inference transaction to the `INFERENCE_RUN` precompile and returns the output with its `txHash`. |
| `batchInference(request)` | Runs several inputs against one model. |
| `getModelInfo(modelId)` / `listModels(owner?, limit?)` | Read model metadata over JSON-RPC (`citrate_getModel`, `citrate_listModels`). |
| `purchaseModelAccess(...)` | **Disabled on purpose.** It throws, because the chain has no access-purchase precompile yet. An earlier version sent buyer funds to a precompile that never granted access. |

**Encryption fails closed.** `encrypted: true` without a configured key refuses to upload rather than falling back to plaintext. Encrypted inference also requires `recipientPublicKey`.

**Key sharing stays off-chain.** With `encryptionConfig.thresholdShares > 0` you must pass `shareHolderPublicKeys` (one distinct public key per share). Each share is wrapped to its holder and returned as `deployment.keyShareEnvelopes`; deliver those to the holders off-chain. Holders open theirs with `keyManager.unwrapKeyShare(envelope, ownerPublicKey)` and rebuild the key with `reconstructKeyFromShares(shares, threshold)`. Shares are never written to the deploy transaction (0.2.2 and earlier did that; see CHANGELOG). The key-share check on caller-supplied metadata is a safety net against accidental inclusion, not a guarantee against deliberately re-encoded data; the SDK never places key shares in metadata itself.

### Streaming inference and events

```ts
import { WebSocketClient } from '@citratelabs/sdk';

const ws = new WebSocketClient({ url: 'wss://rpc.citrate.ai/ws' });
await ws.connect();
await ws.startStreamingInference({
  modelId,
  inputData: { prompt: 'Explain GhostDAG' },
  onPartialResult: (p) => process.stdout.write(String(p.outputData?.text ?? '')),
  onComplete: (r) => console.log('\ndone', r.txHash),
  onError: console.error,
});
```

Also: `subscribeToModel(modelId)`, `unsubscribeFromModel(modelId)`, `subscribeToMarketplace()`, `sendMessage(method, params)`, `disconnect()`. The client reconnects automatically (`reconnectAttempts`, `reconnectInterval`).

`WebSocketClient` uses the platform WebSocket on `globalThis.WebSocket`. Browsers and Node.js 22+ provide it. On Node.js 20, assign a WHATWG-compatible implementation to `globalThis.WebSocket` before `connect()`; without one, `connect()` rejects with a `CitrateError` that says so.

### Inference gateway (OpenAI-compatible)

Hosted models behind `https://infer.citrate.ai`. Authenticate with a `cgk_` gateway key.

```ts
import { gateway } from '@citratelabs/sdk';

const gw = new gateway.GatewayClient({ apiKey: process.env.CITRATE_GATEWAY_API_KEY! });

const reply = await gw.chatCompletions({
  model: 'gemma-4-E4B-it-Q4_K_M',
  messages: [{ role: 'user', content: 'Say hi from Citrate' }],
});
```

Also: `listModels()`, `getUsage()`, `health()`. Errors are `gateway.GatewayError` with the HTTP `status`. Point `baseUrl` at a local gateway for development.

### Verifying contracts on CitrateScan

`verifyContract` submits source to CitrateScan, the explorer for chain 40204, through its
Etherscan-compatible API (`https://explorer.citrate.ai/api`). It sends `verifysourcecode`, polls
`checkverifystatus`, and resolves when the explorer has recompiled the source and matched it to
the code on chain. Input is a forge or hardhat build-info, or a solc standard JSON input. Only
the sources the contract's metadata lists are sent, as forge and hardhat-verify do.

```ts
import { readFileSync } from 'node:fs';
import { verifyContract, loadBuildInfo } from '@citratelabs/sdk';

// forge: `forge build --build-info` writes out/build-info/<id>.json with the compiler input.
const buildInfo = JSON.parse(readFileSync('out/build-info/<id>.json', 'utf8'));
const result = await verifyContract({
  chainId: 40204, // optional: sent as Etherscan v2 `chainid`; omit it for a local devnet explorer
  address: '0xYourContractAddress',
  buildInfo,
  contract: 'src/MyContract.sol:MyContract', // or 'MyContract' when the name is unique
  constructorArgs: '0x…', // optional: the explorer reads them from the creation transaction
});
// result.status: 'verified' | 'already_verified'

// hardhat: pass the contract artifact; loadBuildInfo (Node only) follows its .dbg.json.
const hh = await loadBuildInfo('artifacts/contracts/MyContract.sol/MyContract.json');
await verifyContract({ chainId: 40204, address: '0xYourContractAddress', buildInfo: hh.buildInfo, contract: hh.contract! });
```

`deployAndVerify` deploys the contract from the build-info through a `CitrateClient` with a
private key, using the same signer path and genesis check as every other transaction. It then
verifies the contract, passing the creation transaction hash. While the explorer has not indexed
the new contract yet, it retries the submission.

```ts
import { CitrateClient, deployAndVerify } from '@citratelabs/sdk';

const client = new CitrateClient({ rpcUrl: 'https://rpc.citrate.ai', privateKey: process.env.DEPLOYER_KEY! });
const { address, txHash, verification } = await deployAndVerify({
  client,
  chainId: 40204,
  buildInfo,
  contract: 'src/MyContract.sol:MyContract',
  args: [7n, 'hello'], // ABI-encoded with the contract's ABI from the build-info
});
```

Options:
- `chainId`: optional. When given, it is sent as Etherscan v2 `chainid` on the submission and on
  every status call. When omitted, no `chainid` is sent, so an explorer for a local devnet with
  another chain id works. This matches `citrate contract verify --chain-id`.
- `explorerUrl` (default `https://explorer.citrate.ai/api`), `apiKey` (sent as `apikey`, not
  required), `compilerVersion` (otherwise read from the contract metadata), `creationTxHash`.
- `wait: false`: return the guid without polling.
- `pollIntervalMs` (3000) and `timeoutMs` (300000) for the status polling. A transient error while
  polling (connection reset, request timeout, HTTP 5xx or 429) does not end the wait: the poll is
  retried with a backoff that doubles from `pollIntervalMs` up to `transientBackoffMaxMs` (30000),
  within `timeoutMs`. A 4xx other than 429, or a `Fail` verdict, ends it. `pollIntervalMs` is at
  least `MIN_POLL_INTERVAL_MS` (5), so 0 does not retry in a tight loop.
- `requestTimeoutMs` (60000): each explorer request is aborted after this long, or at the
  `timeoutMs` deadline while waiting, whichever comes first.
- `rateLimitRetries` (3) and `rateLimitBackoffMs` (5000) for `Max rate limit reached`. The explorer
  takes one submission per 5 s per IP, so `deployAndVerify` also waits at least
  `rateLimitBackoffMs` between resubmissions while the contract is not indexed yet
  (`indexTimeoutMs`, default 120000).

`checkVerifyStatus(guid)` and `waitForVerification(guid)` poll a job you submitted earlier; pass
the same `chainId` (or none) as the submission.

`CitrateClient.deployContract({ data, value?, gasLimit?, receiptTimeoutMs? })` waits at most
`receiptTimeoutMs` (default 120000) for the receipt and throws a `CitrateError` with code
`DEPLOY_TIMEOUT` past it, or `DEPLOY_FAILED` (with `details.txHash` and `details.blockNumber`)
when the creation reverts. ethers 6 reports a reverted transaction (status-0 receipt) as a
`CALL_EXCEPTION` from `tx.wait`; `deployContract` turns that into `DEPLOY_FAILED`.
`deployAndVerify` passes `receiptTimeoutMs`, `value` and `gasLimit` to `deployContract`.

Errors extend `VerificationError`:
- `BuildInfoError`: bad input, nothing sent. A plain `forge build` (without `--build-info`) gets
  this error, with the fix in the message.
- `VerificationFailedError`: `Fail - Unable to verify`.
- `VerificationRejectedError`: the explorer's refusal string, e.g. `Unable to locate ContractCode at 0x…`.
- `VerificationRateLimitedError`: still rate limited after retries.
- `VerificationTimeoutError`: no verdict yet. The job may still finish.
- `ExplorerResponseError`: the explorer could not be reached or gave an unexpected answer.
  `transient` is true for a transport failure, a timeout, HTTP 5xx and 429.

The explorer accepts at most 64 files and 2 MiB, inline content only.

forge and hardhat can verify against the same API directly. Two details matter on chain 40204:

- **forge:** use `--verifier custom --verifier-url https://explorer.citrate.ai/api --verifier-api-key citrate`.
  With forge 1.5.1, `--verifier etherscan` stops before sending anything ("No known Etherscan API
  URL for chain `40204`"). `--verifier-api-key` must be present, and any value works.
- **hardhat-verify:** give `etherscan.apiKey` as a per-network object (`{ citrate: "citrate" }`)
  with a `customChains` entry for chainId 40204 (`apiURL: "https://explorer.citrate.ai/api"`).
  With hardhat-verify 2.1.3 a single string `apiKey` switches it to Etherscan's v2 mode, which
  ignores `customChains` and sends the request to api.etherscan.io.

### Identity: sign in with OIDC or Ethereum

`identity.IdentityClient` talks to `auth.citrate.ai`. The issuer is pinned to the SDK's network artifact, so a spoofed discovery document can't redirect tokens elsewhere.

```ts
import { identity } from '@citratelabs/sdk';

const id = new identity.IdentityClient({
  clientId: 'your-client-id',
  redirectUri: 'https://yourapp.example/callback',
});

// 1. Send the user to the authorize URL (PKCE is generated for you)
const { url, pkce } = id.authorizeUrl({ state, nonce });

// 2. On the callback, exchange the code
const tokens = await id.exchangeCode({ code, codeVerifier: pkce.verifier, nonce });

// 3. Read the profile: user.tier and user.capabilities come from the entitlement claim
const user = await id.userInfo(tokens.accessToken);
```

- **Sign-In with Ethereum:** `const { nonce } = await id.siweChallenge()` → `identity.buildSiweMessage({ address, nonce })` → have the wallet sign it → `id.siweVerify({ message, signature })`. The result is `{ kind: 'redirect', redirectTo }` inside an OIDC login (navigate there to finish) or `{ kind: 'token', idToken, claims }` when the authority allows the headless grant.
- **Refresh:** `refresh(refreshToken, tokens.claims.sub)`. A refreshed ID token for a different `sub` is refused.
- **Verify an ID token yourself:** `identity.verifyIdToken(token, { issuer, audience, jwks, nonce })`. It checks signature, issuer, audience, `typ`, required `exp`/`iat`, expiry and nonce, and throws `IdTokenError` on any failure.
- **Smart-wallet address:** `identity.predictWalletAddress(userId)` computes the user's counterfactual wallet offline. `identity.verifyWalletAddressOnChain(userId, provider)` confirms it against the on-chain factory and throws if they differ. Convert a Citrate user id with `identity.uuidToUserId(uuid)`.

### Embedded smart wallet (ERC-4337)

Every Citrate user has one smart account (ERC-4337 v0.7, Kernel v3) at the same address on every surface. `aa` provides the pieces to act from it:

1. `uuidToUserId(citrateUserId)` → 32-byte user id
2. `predictWalletAddress(factory, walletImpl, userId)` → the account address
3. First operation only: request a deploy permit from `auth.citrate.ai/aa/enroll-validator`, then `encodeDeployFor` + `packInitCode` → `initCode`
4. `encodeExecuteSingle` / `encodeExecuteBatch` → `callData`; read the nonce from the EntryPoint
5. `buildPackedUserOp` + `packCitratePaymasterAndData` → the operation; `getUserOpHash` → its hash
6. `signUserOpWithPasskey` (WebAuthn P-256) or `signUserOpWithEoa` → signature
7. `new aa.BundlerClient()` → `sendUserOperation`, then `waitForUserOperationReceipt`

Account recovery: `guardianRecoveryDigest`, `packGuardianSignatures`, `buildRotateSignerCall`. The bundler defaults to `aa.CITRATE_BUNDLER_URL` (`https://bundler.citrate.ai/rpc`) and accepts a `bk_` API key.

### Entitlements

Five tiers: `public`, `commercial`, `commercial.kyc`, `academic`, `confidential`. Capabilities are explicit sets, never inferred from tier order.

```ts
import { entitlements } from '@citratelabs/sdk';

entitlements.normalizeTier('commercial.kyc');               // canonical tier string
entitlements.can({ tier: user.tier }, 'gatewayKeys');       // may this user mint gateway keys?
```

Capabilities: `ecosystemTx`, `gatewayKeys`, `academicData`, `confidentialDocs`. A claim may also carry `citrateRole` and `expiresAt` (access past expiry collapses to `public`). See also `capabilitiesForClaim`, `resolveCapabilities`, `DEFAULT_CAPABILITIES`.

### Agent memory

Typed clients for a [citrate-memories](https://github.com/CitrateNetwork/citrate-memories) gateway.

```ts
import { memory } from '@citratelabs/sdk';

const mem = new memory.MemoryClient({ origin: 'https://mem-gateway.example.com', idToken });
const org = mem.org('my-org');

await org.recall({ repo: 'my-agent' });
await org.search({ repo: 'my-agent', q: 'deploy runbook' });
await org.neighbors({ repo: 'my-agent', id: nodeId });
await org.assert({ /* AssertInput */ });
```

For MCP-style agent integrations use `memory.ByomMemoryClient` (`recall`, `search`, `asOf`, `verify`, `critique`, `analogy`, `assert`, `mergeDiff`, `proposeEdge`, `confirmEdge`), authenticated with a connect token.

### Crypto utilities

- `KeyManager(privateKey?)`: address and public key, `signTransaction`, ECDH `encryptData` / `decryptData`, key-share reconstruction.
- `CryptoManager`: SHA-256 hashing, HMAC, secure random bytes, hex/string helpers. PBKDF2 uses 600,000 iterations by default.
- `ShamirSecretSharing`, `splitSecretBytes`, `reconstructSecretBytes`: threshold secret sharing over GF(256).

### React

```tsx
import { useCitrateClient, useInference } from '@citratelabs/sdk/react/hooks';

const { client, isConnected, error } = useCitrateClient({ rpcUrl: 'https://rpc.citrate.ai' });
const { execute, result, isExecuting } = useInference(client);
```

React ≥ 16.8 is an optional peer dependency; the main entry point never imports it.

## Network constants

Addresses and endpoints come from a vendored network artifact (`src/generated/federation-contract.json`), so they stay correct across chain redeployments. Import them; don't copy literals. This release carries the **r1007** address book (citrate-chain `contracts/addresses/40204.json`, the root book, genesis block `0xcf686345…ba96631`).

| Constant | Value / contents |
|---|---|
| `CHAIN_IDS.TESTNET` | `40204` |
| `DEFAULT_RPC_URLS[40204]` | `['https://rpc.citrate.ai']` |
| `DEFAULT_WS_URLS[40204]` | `'wss://rpc.citrate.ai/ws'` |
| `AA_ADDRESSES` | EntryPoint, PQAccount, PQAccountFactory, Paymaster |
| `CONTRACT_ADDRESSES` | Named application contracts (ModelRegistry, …) |
| `MEMBERSHIP_ADDRESSES` | MemberSBTv2 and NodeGrantPool (the earlier network's names are `null`) |
| `PRECOMPILES` | The precompile table carried in the network artifact (book names) |
| `PRECOMPILE_ADDRESSES` | Every chain precompile by key, generated from citrate-chain (table below), plus the legacy keys |
| `CHAIN_PRECOMPILES` | The same generated table with group, bridged and activation flags |
| `EXPECTED_GENESIS_HASH` | Block-0 hash of the network the address book is for (TOK1B) |

Block explorer: <https://explorer.citrate.ai>. Maintainers refresh the artifact with `npm run sync-contract`.

### Network guard

Several networks share chain id 40204 (r1005, r1006, r1007 and TOK1B, the live one since 2026-12-11), so the chain id alone can't tell whether an RPC has the contracts in the address book. Before `CitrateClient` sends a transaction, and before `identity.verifyWalletAddressOnChain` or `compute.ComputeRefunds` use a book address, the SDK reads block 0 from the RPC and throws `WrongNetworkError` (code `WRONG_NETWORK`) unless its hash is `EXPECTED_GENESIS_HASH`. With several RPC URLs every endpoint is checked, since a transaction is broadcast to all of them. Call `client.verifyNetwork()` to check up front. For another network pass `expectedGenesisHash: '0x…'`; for a local dev chain pass `expectedGenesisHash: null`.

The address book is the TOK1B book. A contract that existed only on an earlier network has no entry in it, and a helper that needs one throws `NotOnThisNetworkError` (code `NOT_ON_THIS_NETWORK`) before any RPC call instead of using an old address. Today that covers `identity.predictWalletAddress` and `identity.verifyWalletAddressOnChain` with the book defaults (TOK1B has no CitrateWalletFactory; member accounts there are PQ accounts, which this SDK does not build yet) and `compute.ComputeRefunds` with the book defaults (no ComputeMarketplace or ComputePoolTraining). `requireBookAddress(group, name)` gives the same check for your own code.

### Precompiles

`PRECOMPILE_ADDRESSES` and `CHAIN_PRECOMPILES` are generated from citrate-chain (`core/execution/src/precompiles/mod.rs` and the `precompiles` block of `contracts/addresses/r1006/40204.json`) by `npm run sync-precompiles -- --chain ../citrate-chain`; `npm run verify:precompiles` fails on drift. Groups: `pure` and `agent` are bridged into the EVM; `hosted` is the node-served inference family. The agent precompiles are active from genesis on 40204. Legacy keys kept for compatibility: `MODEL`, `ARTIFACT`, `GOVERNANCE` (node state precompiles at `0x…1000`, `0x…1002`, `0x…1003`), `INFERENCE_DEPLOY`/`RUN`/`BATCH`/`METADATA`/`BENCHMARK`/`ENCRYPT` (aliases of the `MODEL_*` keys), and `INFERENCE_VERIFY` (`0x…0104`, retired on chain and always rejects; use `INFERENCE_PROOF_VERIFY`).

<!-- precompiles:begin (generated by `npm run sync-precompiles`; do not edit) -->
| Key | Address | Group | Name | In book |
|---|---|---|---|---|
| `MODEL_DEPLOY` | `0x0000000000000000000000000000000000000100` | hosted | ModelDeploy | yes |
| `MODEL_INFERENCE` | `0x0000000000000000000000000000000000000101` | hosted | ModelInference | yes |
| `BATCH_INFERENCE` | `0x0000000000000000000000000000000000000102` | hosted | BatchInference | yes |
| `MODEL_METADATA` | `0x0000000000000000000000000000000000000103` | hosted | ModelMetadata | yes |
| `MODEL_BENCHMARK` | `0x0000000000000000000000000000000000000105` | hosted | ModelBenchmark | yes |
| `MODEL_ENCRYPTION` | `0x0000000000000000000000000000000000000106` | hosted | ModelEncryption | yes |
| `TENSOR_COMMIT` | `0x0000000000000000000000000000000000000107` | pure | TensorCommit | yes |
| `INFERENCE_PROOF_VERIFY` | `0x0000000000000000000000000000000000000108` | pure | InferenceProofVerify | yes |
| `MERKLE_VERIFY_TENSOR` | `0x0000000000000000000000000000000000000109` | pure | MerkleVerifyTensor | yes |
| `TENSOR_MATMUL_Q16` | `0x000000000000000000000000000000000000010a` | pure | TensorMatmulQ16 | yes |
| `TENSOR_DOT_Q16` | `0x000000000000000000000000000000000000010b` | pure | TensorDotQ16 | yes |
| `TENSOR_SOFTMAX_Q16` | `0x000000000000000000000000000000000000010c` | pure | TensorSoftmaxQ16 | yes |
| `TENSOR_RELU_Q16` | `0x000000000000000000000000000000000000010d` | pure | TensorReluQ16 | yes |
| `TENSOR_LINEAR_Q16` | `0x000000000000000000000000000000000000010e` | pure | TensorLinearQ16 | yes |
| `TENSOR_TRANSPOSE_Q16` | `0x000000000000000000000000000000000000010f` | pure | TensorTransposeQ16 | yes |
| `BELNAP_AGGREGATE` | `0x0000000000000000000000000000000000000110` | pure | BelnapAggregate | yes |
| `ROUTING_INFERENCE` | `0x0000000000000000000000000000000000000111` | pure | RoutingInference | yes |
| `LORA_APPLY` | `0x0000000000000000000000000000000000000112` | agent | LoraApply | no |
| `LORA_MERGE` | `0x0000000000000000000000000000000000000113` | agent | LoraMerge | no |
| `ED25519_VERIFY` | `0x0000000000000000000000000000000000000120` | pure | Ed25519Verify | yes |
| `MEMORY_ANCHOR_VERIFY` | `0x0000000000000000000000000000000000000121` | agent | MemoryAnchorVerify | no |
| `AGENT_OPS` | `0x0000000000000000000000000000000000000122` | agent | AgentOps | no |
| `FOLD_COMMD_VERIFY` | `0x0000000000000000000000000000000000000130` | pure | FoldCommdVerify | no |
| `X402_EIP712_VERIFY` | `0x0000000000000000000000000000000000000200` | pure | X402Eip712Verify | yes |
| `X402_TRANSFER_AUTH_VERIFY` | `0x0000000000000000000000000000000000000201` | pure | X402TransferAuthVerify | yes |
| `X402_BATCH_PAYMENT_VERIFY` | `0x0000000000000000000000000000000000000202` | pure | X402BatchPaymentVerify | yes |
<!-- precompiles:end -->

## Errors

Every SDK error extends `CitrateError`: `NetworkError`, `WrongNetworkError`, `AuthenticationError`, `ValidationError`, `ModelNotFoundError`, `ModelDeploymentError`, `InferenceError`, `InsufficientFundsError`, `EncryptionError`, `TimeoutError`, `ConfigurationError`, `IPFSError`. Module clients add their own: `VerificationError` and its subclasses (see [Verifying contracts](#verifying-contracts-on-citratescan)), `gateway.GatewayError`, `memory.MemoryError`, `identity.IdentityError`, `identity.IdTokenError`, `aa.BundlerRpcError`.

## For AI agents

Read this section before generating code against this package.

- **Entry points.** Chain: `CitrateClient`. Hosted inference: `gateway.GatewayClient`. Sign-in: `identity.IdentityClient`. Smart-account transactions: `aa.*` + `aa.BundlerClient`. Memory: `memory.MemoryClient` / `memory.ByomMemoryClient`. `GatewayClient` and the other module clients are **not** top-level exports; import the namespace (`import { gateway } from '@citratelabs/sdk'`).
- **Network.** Chain id is `40204`. Take RPC URLs, contract addresses and precompile addresses from the exported constants. Never hardcode an address.
- **Calls that sign or spend** (need `privateKey`, cost gas): `deployModel`, `inference`, `batchInference`. Everything else on `CitrateClient` is a read.
- **Deliberately disabled:** `purchaseModelAccess` always throws. Don't work around it.
- **Fail-closed behavior is intentional.** An RPC whose block 0 is not `EXPECTED_GENESIS_HASH` is refused (`WrongNetworkError`), remote `http://` endpoints are refused, encryption never downgrades to plaintext, and a wallet address that doesn't match the on-chain factory throws. Surface these errors to the user; don't disable the checks.
- **Credentials.** `privateKey`, `cgk_` gateway keys, `bk_` bundler keys, ID tokens and memory connect tokens are secrets. Read them from the environment and never log them.
- **Environment variables used by examples and tests:** `CITRATE_RPC_URL`, `CITRATE_CHAIN_ID`, `CITRATE_PRIVATE_KEY`, `CITRATE_GATEWAY_API_KEY`.

## Local development

Run against a local Citrate stack instead of the public testnet:

1. Start a devnet node from [citrate-chain](https://github.com/CitrateNetwork/citrate-chain). It serves JSON-RPC on `http://localhost:8545`.
2. Verify its chain ID with the read-only example (loopback `http://` needs no opt-in):
   ```ts
   const client = new CitrateClient({
     rpcUrl: 'http://localhost:8545',
   });
   console.log(await client.getChainId()); // standard local devnet: 1337
   ```
3. Optionally run [citrate-inference-gateway](https://github.com/CitrateNetwork/citrate-inference-gateway) and pass `baseUrl: 'http://localhost:8080'` to `gateway.GatewayClient`.

### Build and test this package

```bash
git clone https://github.com/CitrateNetwork/citrate-sdk-js.git
cd citrate-sdk-js
npm install
npm run build              # tsup → dist/
npm test                   # unit tests, offline
CITRATE_RPC_URL=http://localhost:8545 CITRATE_CHAIN_ID=40204 npm run test:integration
```

## Links

- Documentation: <https://docs.citrate.ai>
- Python SDK: [citrate-sdk-python](https://github.com/CitrateNetwork/citrate-sdk-python) · Marketplace SDK: [citrate-sdk-marketplace](https://github.com/CitrateNetwork/citrate-sdk-marketplace)
- Security: [Citrate security policy](https://github.com/CitrateNetwork/.github/blob/main/SECURITY.md), or report privately through GitHub
- Contributing: [contribution guide](https://github.com/CitrateNetwork/.github/blob/main/CONTRIBUTING.md)

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
