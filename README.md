---
created: 2026-12-26T23:16:00Z
branch: feat/tok1b-sdk-20261226
author: Citrate SDK maintainers and Codex
status: candidate
sprint: SDK-TOK1B
---

# @citratelabs/sdk

> **Unpublished release candidate 0.6.0-rc.1.** The 0.5.0 npm release uses the earlier
> network. Read the [migration notes](CHANGELOG.md) before switching.

Use this TypeScript and JavaScript SDK to read the [Citrate Network](https://citrate.ai)
(TOK1B, chain ID **40204**, native token **SALT**), call the inference gateway, verify
member sessions and integrate with deployed member accounts. Use Core for enrollment
and recovery. Legacy signing and deployment helpers require a compatible development network.

Works in Node.js (≥ 20) for the base client. Dual verification and hybrid signing
checks require a Node.js runtime with ML-DSA-65 support (24.7+). This build includes
ES modules, CommonJS and type declarations. Browser support for these flows is unverified.

From the candidate checkout, build a tarball and install that exact file in your app.

```bash
npm ci
npm run build:publish
npm pack --ignore-scripts
# In your app directory
npm install /path/to/citratelabs-sdk-0.6.0-rc.1.tgz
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
| Chain client | `CitrateClient` | Read chain and model state. Direct deployment and inference require a compatible development network. |
| Streaming | `WebSocketClient` | Subscribe to new heads and pending transaction events |
| Inference gateway | `gateway.GatewayClient` | Call hosted models through an OpenAI-compatible API (`/v1/chat/completions`) |
| Identity | `identity.*` | Sign users in with OIDC (PKCE) or Sign-In with Ethereum, verify paired ID tokens and read the member binding |
| Embedded wallet | `aa.*` | Predict and inspect a PQAccount or integrate a custody adapter for member SALT transfers |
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
  timeout: 30_000,
  retries: 3,
});
await client.verifyNetwork();
```

- **Failover.** Pass several RPC URLs and the client moves to the next one on a transport error (DNS, refused connection, timeout). A JSON-RPC error from a reachable node is a real answer and is returned, not retried.
- **Transport security.** Remote `http://` and `ws://` endpoints are refused, because signed transactions and keys would travel in cleartext. Loopback (`localhost`, `127.0.0.1`) is always allowed. Set `allowInsecureHttp: true` only for a trusted internal network without TLS.
- **Without a private key** the client is read-only. Signing methods throw a `CitrateError`.

Read methods: `getChainId()`, `getBalance(address?)`, `getNonce(address?)`, `getAddress()`, `getRpcUrls()`.

### Models and on-chain inference

Read models without a signer. The chain RPC and the hosted gateway have different model catalogs.

```ts
const models = await client.listModels(undefined, 10);
for (const model of models) {
  const detail = await client.getModelInfo(model.modelId);
  console.log(model.name, model.version, detail.usageStats.totalInferences);
  if (detail.accessPolicy.type === 'payPerUse') {
    console.log(detail.accessPolicy.fee.toString());
  }
}
```

**Migrating from 0.5.** `listModels(owner?, limit?)` and `useModelList` now return
`ModelSummary[]` with `modelId`, `owner`, `name` and a metadata version string.
Use `getModelInfo(modelId)` or `useModelInfo` for the numeric state version, model hash,
metadata, artifacts, access policy and usage. Read the fee only for a pay-per-use model.
Replace `totalInferences` and `totalRevenue` with `usageStats.totalInferences` and
`usageStats.totalFeesEarned`. The chain does not include a deployment timestamp or
an encryption flag in this response. Missing models raise `ModelNotFoundError`.
Malformed RPC results raise `INVALID_RPC_RESPONSE`.

**Direct transactions.** TOK1B limits direct wallet transactions to account bootstrap and
EntryPoint calls. `deployContract`, `deployModel`, `inference`, `batchInference` and direct
compute refund claims reject this network with `NOT_ON_THIS_NETWORK` before a send or upload.
Use the [inference gateway](#inference-gateway-openai-compatible) for hosted inference.
`purchaseModelAccess` remains disabled on every network.

On an explicitly selected development network that supports direct model writes,
`deployModel(bytes, config)` uploads to IPFS when configured. Without `ipfsApiUrl` it returns
a content hash and you must arrange storage separately. Use `inference(request)` for a single
input or `batchInference(request)` for multiple inputs.

**Encryption fails closed.** `encrypted: true` without a configured key refuses to upload rather than falling back to plaintext. Encrypted inference also requires `recipientPublicKey`.

**Key sharing stays off-chain.** With `encryptionConfig.thresholdShares > 0` you must pass `shareHolderPublicKeys` (one distinct public key per share). Each share is wrapped to its holder and returned as `deployment.keyShareEnvelopes`; deliver those to the holders off-chain. Holders open theirs with `keyManager.unwrapKeyShare(envelope, ownerPublicKey)` and rebuild the key with `reconstructKeyFromShares(shares, threshold)`. Shares are never written to the deploy transaction (0.2.2 and earlier did that; see CHANGELOG). The key-share check on caller-supplied metadata is a safety net against accidental inclusion, not a guarantee against deliberately re-encoded data; the SDK never places key shares in metadata itself.

### Streaming inference and events

```ts
import { WebSocketClient } from '@citratelabs/sdk';

const ws = new WebSocketClient({ url: 'wss://rpc.citrate.ai/ws' });
ws.on('subscription', ({ subscription, result }) => console.log(subscription, result));
await ws.connect();
const id = await ws.subscribe('newHeads');
// When finished on this connection, await ws.unsubscribe(id) and call ws.disconnect().
```

The default protocol uses `eth_subscribe` and `eth_unsubscribe` for `newHeads` and
`newPendingTransactions`. Event delivery depends on the node feed. Subscription IDs are
connection-specific. Register fresh subscriptions on each `connection` event if you enable
automatic reconnect. The node currently has no delivery loop for log or sync subscriptions.

**Migration.** The old `subscribeToModel`, `unsubscribeFromModel`, `subscribeToMarketplace`
and `startStreamingInference` methods require `protocol: 'legacy'` and a server implementing
those custom methods. They reject on the default socket. Use the gateway for inference.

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

Use `verifyContract` for an existing deployment on TOK1B. `deployAndVerify` with
`CitrateClient` needs a development network that permits direct contract creation and a
matching explorer. It passes the creation hash to the explorer and retries while indexing.

```ts
import { CitrateClient, deployAndVerify } from '@citratelabs/sdk';

const devClient = new CitrateClient({
  rpcUrl: 'http://127.0.0.1:8545',
  privateKey: process.env.DEPLOYER_KEY!,
  expectedGenesisHash: process.env.DEVNET_GENESIS!,
});
const { address, txHash, verification } = await deployAndVerify({
  client: devClient,
  chainId: await devClient.getChainId(),
  explorerUrl: process.env.DEVNET_EXPLORER!,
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
  pqPin: trustedBuildPin, // first-party apps provision this independently of discovery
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
- The default scopes include `offline_access`. The authorization URL requests consent so Identity can issue a refresh token. For a session without offline access, set `scopes` to the subset you need, such as `['openid', 'profile']`.
- **Refresh:** `refresh(refreshToken, tokens.claims.sub)`. A refreshed ID token for a different `sub` is refused.
- First-party clients require `pqPin` from trusted application configuration. Each pin is `kid:base64urlPublicKey`. During rotation supply two comma-separated pins. Keep `tokens.pqSignature` paired with its exact ID token after login and refresh. A missing pin for a known first-party audience, an empty pin or an invalid pair stops the flow.
- For first-party tokens with multiple audiences, `azp` must identify the client. With a single audience, the same rule applies whenever `azp` is present.
- For independent verification, pass `identity.verifyIdToken(token, { issuer, audience, jwks, nonce, pqPin, pqSignature })`. Ordinary third-party OIDC clients can omit both PQ fields for RS256.
- With authorization, read the binding via `id.pqAccount(tokens.accessToken)` and faucet state via `id.starterSaltStatus(tokens.accessToken)`. Neither call changes account state.

### Member accounts on TOK1B

```ts
import { aa } from '@citratelabs/sdk';

const predicted = aa.deriveMemberAccount(publicKey, cosigner);
const current = await aa.inspectMemberAccount(services.chain, publicKey, cosigner);
```

Supply a hex ML-DSA-65 public key, its ECDSA cosigner address and trusted RPC transports.
Prediction uses the initial configuration. It cannot establish ownership or deployment.
The chain, bundler and sponsor transports must preserve the supplied headers, reject
redirects, use authenticated HTTPS as appropriate and return the JSON-RPC result or throw.

`aa.sendMemberTransfer(services, custody, { publicKey, cosigner, to, value })` supports
only native SALT in base units between deployed member accounts with an unchanged
sender configuration. The custody adapter checks pending operations, obtains explicit
approval for the displayed operation, returns both signatures and atomically records
the pending hash before broadcast. Keep keys in custody. A submitted or unresolved
result requires reconciliation. Check `aa.memberReceipt(services.bundler, pending)`
and reconcile against chain state before clearing the journal. Never retry blindly.

To recover a receipt after a missing response, pass an inclusive range of up to 1,000
blocks from the trusted chain. Record the block height near submission for this purpose.
If you already know the accepting height, set both bounds to that height.

```ts
const receipt = await aa.memberReceipt(services.bundler, pending, {
  chain: services.chain,
  fromBlock: submissionHeight, // bigint
  toBlock: lastHeightToCheck,  // bigint
});
```

With these options, a result has `source: 'bundler'` or `source: 'chain'`. A null
bundler result, a lookup denial (RPC code `-32001`), upstream unavailability
(`-32003`) or a recognized timeout or connection failure triggers a single chain
lookup. Preserve numeric RPC error codes on thrown errors. Malformed replies and
explicit drops propagate to the caller. Without the options, only the bundler is
queried and the original result shape is unchanged.

The chain lookup checks the network and genesis, the exact sponsored EntryPoint
event, the operation in the bundle and the transaction's position in the accepting
block. Check `receipt.success` even if the transaction succeeded. Inclusion can
precede finality. If the result is `null`, keep the journal entry pending and check
another range as needed. Neither a changed nonce nor an unavailable receipt proves
that this transfer succeeded or failed.

Use Core for initial deployment, account binding, rotation, recovery and arbitrary calls.
UUID-based prediction, Kernel permits, passkey and EOA validators are legacy paths.
Their factories are absent from the TOK1B address book. On TOK1B the deprecated
`IdentityClient.requestDeployPermit` rejects with `NotOnThisNetworkError` before
sending any request to Identity. Use `id.pqAccount(tokens.accessToken)` to read an existing binding.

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

if (!tokens.pqSignature) throw new Error('Missing verified identity signature');
const mem = new memory.MemoryClient({
  origin: 'https://mem-gateway.example.com', // use your trusted gateway
  session: { idToken: tokens.idToken, pqSignature: tokens.pqSignature },
});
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

Several networks share chain id 40204 (r1005, r1006, r1007 and TOK1B, the live one since 2026-12-11), so the chain id alone can't tell whether an RPC has the contracts in the address book. Before `CitrateClient` sends a transaction, and before `identity.verifyWalletAddressOnChain` or `compute.ComputeRefunds` use a book address, the SDK reads block 0 from the RPC and throws `WrongNetworkError` (code `WRONG_NETWORK`) unless its hash is `EXPECTED_GENESIS_HASH`. With several RPC URLs every endpoint is checked, since a transaction is broadcast to all of them. Call `client.verifyNetwork()` to check up front. Pin a different network with `expectedGenesisHash: '0x…'`. On local dev chains, `expectedGenesisHash: null` skips the read pin. Every direct write still checks block zero on every RPC, requires matching hashes and refuses TOK1B. Compute refund claims now require access to a provider with `getBlock(0)` even with custom addresses.

The address book is the TOK1B book. A contract that existed only on an earlier network has no entry in it, and a helper that needs one throws `NotOnThisNetworkError` (code `NOT_ON_THIS_NETWORK`) before any RPC call instead of using an old address. Today that covers `identity.predictWalletAddress` and `identity.verifyWalletAddressOnChain` with the book defaults (TOK1B has no CitrateWalletFactory; member accounts there are PQ accounts, which this SDK does not build yet) and `compute.ComputeRefunds` with the book defaults (no ComputeMarketplace or ComputePoolTraining). `requireBookAddress(group, name)` gives the same check for your own code.

### Precompiles

`CHAIN_PRECOMPILES` describes TOK1B. Check the network with `verifyNetwork()` before using this table. The EVM bridge includes the `pure`, `agent` and `pq` groups. The `hosted` group lists inference addresses from the root book. A listing alone does not mean a direct transaction is permitted.

**Migration.** TOK1B adds `MLDSA65_VERIFY` (`0x0123`) and `STARK_VERIFY` (`0x0131`). It retires `INFERENCE_PROOF_VERIFY` (`0x0108`) and `FOLD_COMMD_VERIFY` (`0x0130`), which are removed from the exported address map. STARK verification requires a different proof format. `PRECOMPILE_ADDRESSES` retains the legacy state keys `MODEL`, `ARTIFACT`, `GOVERNANCE`, the hosted inference aliases and the deprecated `INFERENCE_VERIFY` (`0x0104`), which always rejects.

Run `npm run sync-precompiles -- --chain ../citrate-chain` to regenerate the table from the chain's precompile arrays, agent activation pin, compiled TOK1B genesis and `contracts/addresses/40204.json`. Run `npm run verify:precompiles` to check for drift.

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
| `MLDSA65_VERIFY` | `0x0000000000000000000000000000000000000123` | pq | Mldsa65Verify | yes |
| `STARK_VERIFY` | `0x0000000000000000000000000000000000000131` | pq | StarkVerify | yes |
| `X402_EIP712_VERIFY` | `0x0000000000000000000000000000000000000200` | pure | X402Eip712Verify | yes |
| `X402_TRANSFER_AUTH_VERIFY` | `0x0000000000000000000000000000000000000201` | pure | X402TransferAuthVerify | yes |
| `X402_BATCH_PAYMENT_VERIFY` | `0x0000000000000000000000000000000000000202` | pure | X402BatchPaymentVerify | yes |
<!-- precompiles:end -->

## Errors

Every SDK error extends `CitrateError`: `NetworkError`, `WrongNetworkError`, `AuthenticationError`, `ValidationError`, `ModelNotFoundError`, `ModelDeploymentError`, `InferenceError`, `InsufficientFundsError`, `EncryptionError`, `TimeoutError`, `ConfigurationError`, `IPFSError`. Module clients add their own: `VerificationError` and its subclasses (see [Verifying contracts](#verifying-contracts-on-citratescan)), `gateway.GatewayError`, `memory.MemoryError`, `identity.IdentityError`, `identity.IdTokenError`, `aa.BundlerRpcError`.

## For AI agents

Read this section before generating code against this package.

- **Entry points.** Chain: `CitrateClient`. Hosted inference: `gateway.GatewayClient`. Sign-in: `identity.IdentityClient`. Member transfers use `aa.sendMemberTransfer` with an explicit custody adapter. Memory: `memory.MemoryClient` / `memory.ByomMemoryClient`. `GatewayClient` and the other module clients are **not** top-level exports; import the namespace (`import { gateway } from '@citratelabs/sdk'`).
- **Network.** Chain id is `40204`. Take RPC URLs, contract addresses and precompile addresses from the exported constants. Never hardcode an address.
- **Direct signing** requires a compatible development network and a key. `deployContract`, `deployModel`, `inference` and `batchInference` refuse TOK1B.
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
