---
created: 2026-12-26T23:16:00Z
branch: feat/tok1b-sdk-20261226
author: Citrate SDK maintainers and Codex
status: candidate
sprint: SDK-TOK1B
---

# Changelog

All notable changes to `@citratelabs/sdk` are documented here. This project
follows [Semantic Versioning](https://semver.org/); while it is 0.x, a patch
release may carry breaking changes when a security fix requires them.

## [Unreleased]

## [0.6.0-rc.1] (candidate)

### Changed

- Request explicit consent when authorization includes `offline_access`. First-party
  grants follow Core's authorized-party checks for both single and multiple audiences.

- Breaking, pre-1.0: the vendored address book and the genesis check move from r1007 to the TOK1B
  network (live since 2026-12-11, chain id still 40204). `EXPECTED_GENESIS_HASH` is now
  `0xe369690404ecbcaeeeca7e9706ee0398e25c8d35e49c9752ff3fa94fdcdff82e`. The federation artifact is
  schema 2 (`chain.bookKind` is `tok1b`); `npm run sync-contract` refuses any other schema.
- `AA_ADDRESSES` names the TOK1B account stack (`EntryPoint`, `PQAccount`, `PQAccountFactory`,
  `Paymaster`, `SenderCreator`, the guardian recovery modules). `MEMBERSHIP_ADDRESSES` names
  `MemberSBTv2` and `NodeGrantPool`; `CitrateMemberSBT` and `MembershipStakeVault` are `null`.
  `CONTRACT_ADDRESSES` is the 36 block-0 contracts of TOK1B.
- New `NotOnThisNetworkError` (code `NOT_ON_THIS_NETWORK`) and `requireBookAddress(group, name)`.
  A contract that is not on TOK1B has no entry in the book, and a helper that needs one refuses
  before any RPC call: `predictWalletAddress` and `verifyWalletAddressOnChain` with the book
  defaults (no CitrateWalletFactory or CitrateWallet on TOK1B), and `ComputeRefunds` with the
  book defaults (no ComputeMarketplace or ComputePoolTraining). They still work with addresses
  the caller supplies for a network that has those contracts.
- Move member integrations to `aa.deriveMemberAccount`, `aa.inspectMemberAccount` and the
  custody-based SALT transfer and receipt helpers. Keep enrollment and recovery in Core.
  On TOK1B, `IdentityClient.requestDeployPermit` now rejects with `NotOnThisNetworkError`
  before contacting Identity. The permit request remains available only with a legacy
  Kernel address book.
- Supply an optional `{ chain, fromBlock, toBlock }` to `aa.memberReceipt` for
  bounded on-chain recovery when the bundler receipt is unavailable. The new
  form distinguishes chain and bundler evidence. Two-argument calls are unchanged.
- Pass a trusted `pqPin` for first-party Identity. Retain the paired `pqSignature` on refresh
  and supply the verified pair to Memory. Dual verification requires Node 24.7+ with ML-DSA.
- `listModels` returns summaries. Use `getModelInfo` for state and usage. Use Ethereum
  new-head and pending-transaction subscriptions. Direct deployment and inference reject TOK1B.
- Use `MLDSA65_VERIFY` and `STARK_VERIFY`. The exported map drops `INFERENCE_PROOF_VERIFY`
  and `FOLD_COMMD_VERIFY`. Legacy `INFERENCE_VERIFY` is deprecated and always rejects.
- Breaking, pre-1.0: the supported Node.js floor is now 20 (`engines.node` `>=20.0.0`, README and
  CI agree). Streaming-inference stream IDs, Shamir share coefficients and `CryptoManager` (used by
  `CitrateClient` and `KeyManager`) draw from `globalThis.crypto` and fail closed without it. Node 16
  has no such global and Node 18 needs `--experimental-global-webcrypto`, so those lines were never
  working targets for those paths. (The `identity` PKCE and ID-token helpers use `node:crypto` and
  are unaffected.)
- `WebSocketClient` still needs a platform WebSocket on `globalThis.WebSocket`: browsers and
  Node.js 22+ provide one; on Node.js 20 the caller assigns one. `connect()` without it now rejects
  with a `CitrateError` naming the requirement instead of a bare `ReferenceError`.

### Fixed

- `WebSocketClient.startStreamingInference` stream IDs are 128 bits from `crypto.getRandomValues`
  instead of `Date.now()` and `Math.random()`, so two streams started in the same millisecond no
  longer share an ID and receive each other's events. Without Web Crypto the call rejects and
  nothing is sent.

## [0.5.0] - 2026-11-12: the r1007 network

Breaking, pre-1.0: the vendored address book and the genesis check move from r1006 to r1007 (live
2026-11-12T14:00Z). A client of this version refuses an r1006 node.

### Changed

- The vendored federation contract (`src/generated/federation-contract.json`) is the r1007 one
  (citrate-federation#579, built from citrate-chain's root book). `EXPECTED_GENESIS_HASH` is now
  r1007's block 0, `0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631`.
  `CitrateClient`, `identity.verifyWalletAddressOnChain` and `compute.ComputeRefunds` throw
  `WrongNetworkError` (`WRONG_NETWORK`) on an r1006 node, as they did on r1005. To keep talking to
  another network, pass `expectedGenesisHash`.
- The block-0 contract and account-abstraction addresses are unchanged (CREATE2). The 28 contracts
  deployed after block 0 (TenantHierarchy, the Quorum registries, the DefensePrime registries and
  others) moved to the r1007 post-genesis deployer's addresses. The root book folds them into
  `CONTRACT_ADDRESSES` under their own keys, for example `TenantHierarchy`.
- The deprecated shim `@citratelabs/citrate-js` 0.5.0 re-exports this version.

### Dependencies

- esbuild and tsup (dev) bumped (#39).

## [0.4.0] - 2026-11-08 — contract verification on CitrateScan

Minor release: new API only, nothing removed or changed in an incompatible way. Publish once the
CitrateScan verify API (v2) serves `verifysourcecode` / `checkverifystatus` at
`DEFAULT_EXPLORER_URL`. The deprecated shim `@citratelabs/citrate-js` 0.4.0 re-exports this
version.

### Added

- `verifyContract` and `deployAndVerify`: verify Solidity source on CitrateScan through its
  Etherscan-compatible API (`verifysourcecode`, `checkverifystatus`) from forge or hardhat
  build-info, or a standard JSON input, with polling and typed errors (`VerificationError` and
  subclasses). Also `loadBuildInfo`, `parseBuildInfo`, `prepareStandardJson`,
  `checkVerifyStatus`, `waitForVerification`, and the `verify` namespace.
- `CitrateClient.deployContract({ data, value?, gasLimit?, receiptTimeoutMs? })`: sign and send a
  contract-creation transaction after the genesis check, and wait at most `receiptTimeoutMs`
  (default 120 s, `DEFAULT_DEPLOY_RECEIPT_TIMEOUT_MS`) for the receipt (`DEPLOY_TIMEOUT` past it,
  `DEPLOY_FAILED` on a status-0 receipt).
- Verification details: `chainId` is optional (sent as `chainid` on the submission and every
  status call only when given, as `citrate contract verify --chain-id`); transient explorer errors
  (transport, timeout, HTTP 5xx and 429) are retried while waiting, with a backoff capped by
  `transientBackoffMaxMs`, and flagged by `ExplorerResponseError.transient`; each explorer request
  has a timeout (`requestTimeoutMs`, default 60 s); not-indexed resubmissions wait at least
  `rateLimitBackoffMs`.

### Fixed (review follow-ups, #41)

- `deployContract`: a reverted creation is `DEPLOY_FAILED` (with `txHash` and `blockNumber`).
  ethers 6 `tx.wait` throws `CALL_EXCEPTION` with the receipt on a status-0 receipt, so the
  status check after the wait was never reached and callers got the raw ethers error.
- `deployAndVerify` passes `receiptTimeoutMs` to `deployContract`.
- `waitForVerification`: the transient backoff exponent is clamped (`transientBackoffDelay`) and
  `pollIntervalMs` is at least `MIN_POLL_INTERVAL_MS` (5 ms), so `pollIntervalMs: 0` no longer
  retries in a tight loop and the delay can no longer become `NaN` after 1024 consecutive errors.
  A status request in flight at the `timeoutMs` deadline is cut off there instead of running up to
  `requestTimeoutMs` past it.

## [0.3.0] - 2026-10-27 — r1006 address book and a genesis guard

Held for the r1006 public cutover: publish only after rpc.citrate.ai serves r1006.

### Changed

- Address book follows the r1006 network of 40204 (genesis block
  `0xa3651a272fe411948cbb4cf7cca4cee44be4248d32ab4376cea7636821c6cdd4`). The book is citrate-chain
  `contracts/addresses/r1006/40204.json` (final since a857443e; every contract is in block 0).
  `src/generated/federation-contract.json` re-synced with `npm run sync-contract` from the
  citrate-federation gen-contract output (branch `beta/fxsdk-r1006-contract`); no hand edits.
  AA stack: `CitrateWalletFactory 0x6ee3b590…`, `CitratePaymaster 0x5a1e2d73…` (EntryPoint,
  CitrateWallet and the validators keep their addresses). Membership: `CitrateMemberSBT
  0x88316513…`, `MembershipStakeVault 0xd6632ea2…`. `predictWalletAddress` therefore returns
  r1006 counterfactual addresses.
- **Removed from `CONTRACT_ADDRESSES`** (not in r1006 block 0): `LiquidStakingPool`,
  `CitAgentTimelock`, `AppRegistry`, `AuditBundleRegistry`, `CapabilityGrant`,
  `ClassificationRegistry`, `ContradictionLedger`, `CrossOrgEnvelope`, `CrossOrgIndex`,
  `DefensePrimeComplianceRegistry`, `DefensePrimeFLScopeIndex`, `EntityRegistry`,
  `GovernanceProtocolFactory`, `GovernanceTemplateRegistry`, `MeetingRegistry`, `MoqRegistry`,
  `MultiSigEnvelope`, `PartProvenanceRegistry`, `PolicyBinding`, `QuorumAnchorRegistry`,
  `ReleaseManifestRegistry`, `RoleEscalation`, `RoleGrantTenantIndex`, `Sortition`,
  `SponsorEvidenceRegistry`, `SupplierRegistry`, `TenantHierarchy`, `TinaWorkpaperRegistry`,
  `TripwireRegistry`, `VoteAllowance`. Added: `GovernanceTimelock`, `GovernanceMultisig`,
  `GuardianTimelock`, `GuardianMultisig`, `GuardianCanceller`, `FederatedRoundLedger`,
  `PatronageLedger`, `TeamVesting_team_1`.
- Precompile table regenerated against citrate-chain e4ed35d5 and the r1006 book (no address
  changes); the CI `precompile-drift` job reads the r1006 book at that commit.

### Added

- Network guard. r1005 and r1006 share chain id 40204, so the chain id cannot tell them apart.
  `CitrateClient` reads block 0 before it sends a transaction (`deployModel`, `inference`,
  `batchInference`) and throws `WrongNetworkError` (code `WRONG_NETWORK`) unless its hash is
  `EXPECTED_GENESIS_HASH`; `client.verifyNetwork()` runs the check up front.
  `identity.verifyWalletAddressOnChain` and `compute.ComputeRefunds` run the same check before
  they use a book address. `expectedGenesisHash` (client config / options) overrides the hash;
  `null` skips the check for a local dev chain.
- The guard applies per endpoint. With several `rpcUrl`s (or a caller-supplied ethers
  `FallbackProvider` in `ComputeRefunds` / `verifyWalletAddressOnChain`) every endpoint must
  report the expected block 0, because a transaction is broadcast to all of them; a quorum is
  not enough. Nested FallbackProviders are walked down to their leaf endpoints; a provider
  shape that cannot be resolved to endpoints (a cycle, nesting deeper than 8 levels, an empty
  or non-list `providerConfigs`) is refused. An endpoint that errors, returns no block 0, or does not answer within the client
  `timeout` is a refusal. A failed check is not cached: the next call reads block 0 again.
- `scripts/sync-contract.mjs` and `scripts/check-contract-drift.sh` honour
  `CITRATE_FEDERATION_DIR`, and the sync refuses an artifact without a 32-byte `genesisHash`.

### Tests

- `r1006_network_guard.test.ts` (25 tests): the r1006 book, no r1005 address, and the guard on
  every path: wrong genesis, missing or unreadable block 0 (fails closed), a failed check not
  cached (fail then succeed reads block 0 twice; a success is then cached), opt-out, override.
- `r1006_genesis_per_endpoint.test.ts` (18 tests, loopback JSON-RPC endpoints): three endpoints
  with one on another genesis are refused and no endpoint receives the raw transaction;
  an endpoint that errors or never answers block 0 is refused; a failed endpoint is re-read;
  the same holds for a caller-supplied `FallbackProvider`, including one nested inside another
  (a signed claim never reaches the wrong-genesis leaf); unresolvable provider shapes refuse.
- `scripts/check-keyshare-pack.mjs` (packed artifact) answers block 0 with the packed
  `EXPECTED_GENESIS_HASH`, so the key-share checks run with the guard on, and it also requires
  the packed client to refuse another genesis before sending.
- `identity_wallet.test.ts` pins the r1006 `predictAddress(0x4242…)` vector `0xEFf9CC17…`
  (computed offline; the same formula reproduces r1005's live `0x6Ef76179…`, which stays pinned
  as a formula check). Re-read it from the live factory after the cutover.
- Offline client tests that stub `sendTransaction` pass `expectedGenesisHash: null` (no chain).

### Docs

- README: the r1006 book, the network guard, and "Tokenomics are not yet determined; see
  docs.citrate.ai."

### Compatibility shim

- `@citratelabs/citrate-js` 0.3.0 re-exports `@citratelabs/sdk` 0.3.0.

## [0.2.5] - 2026-10-06 — r1005 address book and generated precompiles

### Fixed

- Address book follows the r1005 re-roll of 40204 (genesis `0x1dcfc490…75f1`, citrate-chain
  2979a157). `src/generated/federation-contract.json` re-synced with `npm run sync-contract`
  from the `citrate-federation/scripts/gen-contract.mjs` output (federation #310); no hand
  edits. Membership now points at `CitrateMemberSBT 0xf8aD11f6…` /
  `MembershipStakeVault 0xA93F7f68…`. The retired cooperative entries (`PatronageLedger`,
  `ModelCooperative`, `CitrateCooperativeFactory`, `CoopDeployer`, `CoopMembershipSBT`,
  `ContributionRewardPool`, `CoopGovernor`) are no longer in the book and are no longer
  exported.
- AA stack follows the book: `CitrateWalletFactory 0x9Ac05AD6…`, `CitratePaymaster 0x804a8021…`.
  `predictWalletAddress` therefore returns post-reroll counterfactual addresses.
- `CHAIN_PRECOMPILE_SOURCE.agentForkChainPin` is now `0`: citrate-chain pins the agent
  precompiles to genesis on 40204. The CI `precompile-drift` job checks against 2979a157.

### Added

- `PRECOMPILE_ADDRESSES` is generated from citrate-chain by
  `npm run sync-precompiles -- --chain <citrate-chain>` into
  `src/generated/precompiles.40204.ts`; `npm run verify:precompiles` fails on
  drift and runs in CI (`precompile-drift`).
- New keys for every chain precompile, including the agent precompiles active
  from genesis on 40204: `LORA_APPLY` (0x0112), `LORA_MERGE` (0x0113),
  `MEMORY_ANCHOR_VERIFY` (0x0121), `AGENT_OPS` (0x0122), plus
  `FOLD_COMMD_VERIFY` (0x0130), the verify, Q16 compute, learning, Ed25519 and
  x402 sets, and `MODEL_*` names for the hosted inference family.
- `CHAIN_PRECOMPILES` / `CHAIN_PRECOMPILE_SOURCE`: the generated table with
  group, bridged and activation flags.

### Changed

- Existing `PRECOMPILE_ADDRESSES` keys and addresses are unchanged.
  `INFERENCE_VERIFY` (0x0104) is marked deprecated: the chain retired that
  address; use `INFERENCE_PROOF_VERIFY` (0x0108).

### Tests

- `identity_wallet.test.ts` re-pins the `predictAddress(0x4242…)` vector to `0x6Ef76179…`,
  re-read from the live factory on rpc.citrate.ai on 2026-10-06.

### Compatibility shim

- `@citratelabs/citrate-js` 0.2.5 re-exports `@citratelabs/sdk` 0.2.5.

## [0.2.4] - 2026-09-25 — Hardening

### Changed

- `deployModel` guards the transaction data, serialises it once, guards
  those exact bytes (duplicate object keys are refused), and sends the same
  bytes.
- The key-share guard recognises byte values and their JSON renderings.
- The key-share guard also accepts signed byte values (Int8Array, -128..255),
  matches the Buffer JSON shape whatever other keys are present, and treats
  uppercase `X`/`Y` like `x`/`y`. It is a safety net against accidental
  inclusion; the SDK never places key shares in metadata itself.

### Tests

- A differential property test runs the share guard against the strict
  `hexToBytes` parser and other known hex decoders over generated near-hex
  input.

### Compatibility shim

- `@citratelabs/citrate-js` 0.2.4 re-exports `@citratelabs/sdk` 0.2.4.

## [0.2.3] - 2026-09-25 — Pre-bounty audit remediation (SECURITY)

> **Security advisory: upgrade from 0.2.0 – 0.2.2.**
> `CitrateClient.deployModel` with `encrypted: true` and
> `encryptionConfig.thresholdShares > 0` wrote **every Shamir share of the model
> AES key** into the public `INFERENCE_DEPLOY` calldata
> (`metadata.encryption.keyShares`). Anyone reading the chain could rebuild the
> key and decrypt the model with no private key (PBA-L4-001, CRITICAL).
> Models deployed that way should be treated as disclosed: re-encrypt under a
> new key and redeploy. Deploys with `thresholdShares: 0` or no
> `encryptionConfig` were not affected. 0.2.0 – 0.2.2 are to be deprecated on
> npm with a GHSA (owner action).

### Security

- **PBA-L4-001 (CRITICAL):** key shares never enter deploy metadata or
  calldata. `thresholdShares > 0` now requires
  `encryptionConfig.shareHolderPublicKeys` (one distinct secp256k1 public key
  per share); each share is ECDH-wrapped to its holder (V2 envelope) and
  returned as `ModelDeployment.keyShareEnvelopes` / `EncryptedModelResult
  .keyShareEnvelopes` for **off-chain** delivery. Holders open theirs with
  `KeyManager.unwrapKeyShare(envelope, ownerPublicKey)`. `deployModel` refuses
  any payload carrying a key-share field. Tripwires decode the deploy calldata
  and assert no subset rebuilds the key, in the unit tests and against the
  `npm pack` tarball in CI and in the release workflow.
- **PBA-L4-005:** Shamir reconstruction validates every share (integer x in
  1..255, distinct, equal non-empty y), takes the threshold from the caller,
  and `verifyShares` checks that extra shares lie on the polynomial.
- **PBA-L3a-011:** `verifyIdToken` requires `exp` (and `iat`, and a `typ` of
  `JWT` or none, in parity with the Python SDK's PBA-L6b-029 fix).
- **PBA-L6b-027 (variant):** `verifyWalletAddressOnChain` asserts the provider's
  chain id and that the factory has code before trusting it.

- **Verifier follow-ups (still 0.2.3, unreleased):**
  - `thresholdShares: NaN` (or any non-integer) raises instead of silently
    disabling sharing.
  - `thresholdShares: 1` requires `allowSingleHolderRecovery: true`.
  - The deploy guard also refuses values shaped like shares (`{x, y}` or a
    wrapped share record), including inside JSON strings.
  - `verifyIdToken` refuses an `iat` more than the clock tolerance in the
    future.
  - The holder dedupe is pinned by a compressed/uncompressed test.
  - Note: the share envelope is the existing static-static ECDH V2 scheme,
    bound to both keys through HKDF info. It does not use a per-share
    ephemeral key.

- **Round 3 (still 0.2.3, unreleased):** the share guard matches only
  share-shaped values (x in 1..255 and a y of at least 16 bytes), so
  coordinate-like caller metadata such as `{x: 1, y: "10"}` is no longer
  refused.

### Changed (breaking)

- `IdentityClient.refresh(refreshToken, expectedSub)`: `expectedSub` is
  required; a refreshed token naming another `sub` is refused (PBA-L3a-011).
- SIWE now matches citrate-identity (PBA-L3a-012): `siweChallenge()` is a GET
  returning `{ nonce }`; build the message with `identity.buildSiweMessage(...)`;
  `siweVerify` returns `{ kind: 'redirect', redirectTo }` or
  `{ kind: 'token', idToken, claims }`. The old client POSTed to a GET-only
  route and expected tokens the server never returned, so it never worked.
- `KeyManager.reconstructKeyFromShares(shares, threshold)`: threshold is
  required.
- `CHAIN_IDS.MAINNET` (= 1, Ethereum mainnet's id) is removed (PBA-L8-016).
  Citrate runs on 40204 only.

### Compatibility shim

- `@citratelabs/citrate-js` 0.2.3 re-exports `@citratelabs/sdk` 0.2.3.
