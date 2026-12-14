/**
 * federation-contract.ts — typed accessor over the vendored federation contract
 * artifact (DEVX-S0, ADR-0001). This is the single source of truth for chain
 * addresses, chainId, endpoints, and the entitlement tier vocabulary.
 *
 * Do NOT hand-edit `federation-contract.json`. It is synced from
 * `citrate-federation/contract/federation-contract.json` via `npm run sync-contract`,
 * which is itself generated from `citrate-chain/contracts/addresses/40204.json` +
 * `citrate-identity/src/entitlements.ts`. CI runs `npm run verify:contract`.
 */
import raw from './federation-contract.json';

/** 0x-prefixed hex string (matches the SDK/ethers address & data convention). */
export type Hex = `0x${string}`;

/**
 * The account stack of the book. Schema 2 (TOK1B) names the PQ account stack. The schema-1
 * names (CitrateWallet, CitrateWalletFactory, CitratePaymaster and the validators) are not on
 * TOK1B and are absent from the artifact: read them through `requireBookAddress`, which
 * refuses an absent name instead of returning `undefined`.
 */
export interface FederationAaStack {
  EntryPoint: Hex;
  PQAccount: Hex;
  PQAccountFactory: Hex;
  Paymaster: Hex;
  SenderCreator?: Hex;
  GuardianRecoveryModule?: Hex;
  GuardianRecoveryModuleV2?: Hex;
  /** Schema-1 names: not on TOK1B. */
  CitrateWallet?: Hex;
  CitrateWalletFactory?: Hex;
  CitratePaymaster?: Hex;
  WebAuthnP256Validator?: Hex;
  CitrateECDSAValidator?: Hex;
}

export interface FederationContract {
  /** 2 = a TOK1B book (`chain.bookKind` is "tok1b"). */
  schemaVersion: number;
  chain: {
    chainId: number;
    chainName: string;
    rpcUrl: string;
    explorerUrl: string;
    wsUrl: string;
    genesisHash: Hex;
    bookKind: 'tok1b';
  };
  /** Every contract of the book by name. A name that is not on the network is absent. */
  contracts: Record<string, Hex | undefined>;
  aaStack: FederationAaStack;
  /** `null`: the contract is not on this network. */
  membership: {
    CitrateMemberSBT: Hex | null;
    MembershipStakeVault: Hex | null;
    MemberSBTv2?: Hex;
    NodeGrantPool?: Hex;
  };
  precompiles: Record<string, Hex>;
  identity: { issuer: string; discovery: string; jwks: string; scopes: string[]; entitlementClaim: string };
  entitlements: { tiers: string[]; kycBaselineTier: string };
  gateway: { baseUrl: string; keyPrefix: string };
  provenance: {
    deployer: string | null;
    deployedAt: string | null;
    book?: string;
    genesisSource?: string;
    sourceHashes: Record<string, string>;
  };
}

export const FEDERATION_CONTRACT: FederationContract = raw as unknown as FederationContract;

/** The federation entitlement tier vocabulary (5 values; see ADR-0002). */
export type EntitlementTier = 'public' | 'commercial' | 'commercial.kyc' | 'academic' | 'confidential';
