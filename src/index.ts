/**
 * Citrate JavaScript/TypeScript SDK
 *
 * A comprehensive SDK for interacting with the Citrate AI blockchain platform.
 * Provides easy-to-use interfaces for model deployment, inference execution,
 * encryption, access control, and payment systems.
 */

export { CitrateClient, DEFAULT_DEPLOY_RECEIPT_TIMEOUT_MS } from './client/CitrateClient';
export { WebSocketClient } from './client/WebSocketClient';

// Types and interfaces
export * from './types/Model';
export * from './types/Inference';
export * from './types/Crypto';
export * from './types/Transaction';
export * from './types/Client';

// Crypto utilities
export { CryptoManager } from './crypto/CryptoManager';
export { KeyManager } from './crypto/KeyManager';
export { splitSecretBytes, reconstructSecretBytes, GF256, ShamirSecretSharing } from './crypto/FiniteField';

// Error classes
export * from './errors/CitrateError';

// Utils
export * from './utils/constants';
export * from './utils/validation';
export * from './utils/network';

// React hooks (only if React is installed)
// Import separately: import { useCitrateClient } from '@citratelabs/sdk/react/hooks'
// export * from './react/hooks'; // Commented out to avoid requiring React as dependency

// Version (kept in sync with package.json)
export { SDK_VERSION as VERSION } from './utils/constants';
// Embedded wallet (ERC-4337 v0.7 / Kernel v3) — EW-S1 WP-7
export * as aa from './aa';

// Identity authorization spine + embedded smart-account wallet (DEVX-S1).
// OIDC PKCE + SIWE, hardened ID-token verification, wallet address prediction
// (verified against the on-chain factory, never the authority), userinfo→capabilities.
export * as identity from './identity';
// Entitlement capabilities — canonical normalizeTier() + capability map (DEVX-S2, ADR-0002).
export * as entitlements from './entitlements/capabilities';
// Inference gateway — OpenAI-compatible client over infer.citrate.ai (DEVX-S2).
export * as gateway from './gateway/client';
// Memory — typed client for a citrate-memories gateway ("git for agents"):
// OIDC REST (recall/search/neighbors/verify/review/assert/layout) + BYOM MCP.
export * as memory from './memory/client';
// Contract source verification on CitrateScan (Etherscan-compatible explorer API).
export {
  verifyContract,
  deployAndVerify,
  loadBuildInfo,
  parseBuildInfo,
  prepareStandardJson,
  checkVerifyStatus,
  waitForVerification,
  VerificationError,
  BuildInfoError,
  VerificationRejectedError,
  VerificationRateLimitedError,
  VerificationFailedError,
  VerificationTimeoutError,
  ExplorerResponseError,
  DEFAULT_EXPLORER_URL,
} from './verify';
export type { VerifyContractParams, DeployAndVerifyParams, DeployAndVerifyResult, VerifyResult, VerifyStatus, BuildInfo, StandardJsonInput, ContractDeployer } from './verify';
export * as verify from './verify';
// Compute refund claims — InferenceRouter / ComputeMarketplace / ComputePoolTraining.
export * as compute from './compute';
