/**
 * IdentityClient (DEVX-S1) — the turnkey Citrate authorization spine.
 *
 * Wraps the citrate-identity authority (auth.citrate.ai): OIDC PKCE + SIWE sign-in, ID-token
 * verification, userinfo (with normalized entitlement capabilities), and logout. Endpoints,
 * scopes, and the entitlement claim URI come from the federation contract artifact (DEVX-S0).
 *
 * Fail-closed and stateless: it holds no keys, verifies every ID token before trusting a
 * claim, and returns typed errors rather than guesses. `fetch` is injectable for testing.
 */
import { FEDERATION_CONTRACT } from '../generated/contract';
import { resolveCapabilities, normalizeTier, type CapabilitySet, type Tier } from '../entitlements/capabilities';
import { createPkce, type Pkce } from './pkce';
import { verifyIdToken, type IdTokenClaims, type Jwk } from './jwt';
import { NotOnThisNetworkError } from '../utils/network';
import { enforceTransportSecurity } from '../utils/transport';
import { firstPartyAudiences } from './audience';
import { parsePins } from './citrate-pqc-jws';
import { getAddress, isHexString } from 'ethers';

export class IdentityError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = 'IdentityError';
  }
}

export type FetchLike = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string; redirect?: 'error' }) => Promise<{
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
  text: () => Promise<string>;
}>;

export interface IdentityClientConfig {
  /** First-party apps must supply their trusted build-time identity key pin.
   * Requires ML-DSA support in Node 24.7+. Omit only for conventional third-party OIDC. */
  pqPin?: string | undefined;
  clientId: string;
  redirectUri: string;
  /** Defaults to the artifact scope set. */
  scopes?: string[];
  /** Injectable HTTP transport (defaults to global fetch). */
  fetch?: FetchLike;
  /**
   * Opt in to remote plaintext endpoints (SJS-B / SPY-B-009). OIDC id/access/
   * refresh tokens are bearer credentials; a remote `http://` token/userinfo/
   * jwks endpoint (e.g. from a hostile discovery document) is refused by
   * default. Loopback is always allowed. Note this guards the SDK's own fetches,
   * not the browser redirect URI.
   */
  allowInsecureHttp?: boolean;
}

interface Discovery {
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string;
  issuer: string;
}

export interface TokenSet {
  idToken: string;
  /** Detached signature returned only with an ID token verified under a trusted pin. */
  readonly pqSignature?: string;
  accessToken: string;
  refreshToken?: string;
  claims: IdTokenClaims;
}

export interface UserInfo {
  sub: string;
  walletAddress?: string;
  wallets?: string[];
  kycStatus?: string;
  /** Normalized entitlement tier (unknown collapses to public). */
  tier: Tier;
  /** Capability set derived from the tier + role (ADR-0002). */
  capabilities: CapabilitySet;
  raw: Record<string, unknown>;
}

/** Result of `siweVerify` (PBA-L3a-012). */
export type SiweVerifyResult =
  | { kind: 'redirect'; address: string; method: string; redirectTo: string }
  | { kind: 'token'; address: string; method: string; idToken: string; readonly pqSignature?: string; claims: IdTokenClaims };

/** citrate-identity rejects an Expiration Time more than 24 h out (MAX_SIWE_EXPIRATION_MS). */
const SIWE_MAX_TTL_SECONDS = 24 * 60 * 60;

/**
 * Build the EIP-4361 message the authority verifies (PBA-L3a-012). It enforces
 * what citrate-identity `verifySiweLogin` enforces: chain 40204, a mandatory
 * Expiration Time no more than 24 h out, and a `URI` whose host is the
 * authority's domain. Defaults come from the federation contract artifact.
 */
export function buildSiweMessage(opts: {
  address: string;
  nonce: string;
  statement?: string;
  /** Defaults to the authority origin. Its host must be the authority domain. */
  uri?: string;
  chainId?: number;
  /** Lifetime of the signed message; default 600 s, max 24 h. */
  ttlSeconds?: number;
  issuedAt?: Date;
}): string {
  const authority = new URL(ID.issuer);
  const domain = authority.host;
  const uri = opts.uri ?? authority.origin;
  if (new URL(uri).host !== domain) {
    throw new IdentityError(`buildSiweMessage: uri host must be the authority domain ${domain}`);
  }
  let address: string;
  try {
    // EIP-4361 requires the EIP-55 checksummed form; the server's parser rejects others.
    address = getAddress(opts.address);
  } catch {
    throw new IdentityError('buildSiweMessage: address must be a valid 20-byte hex address');
  }
  if (!/^[A-Za-z0-9]{8,}$/.test(opts.nonce)) {
    throw new IdentityError('buildSiweMessage: nonce must be the alphanumeric value from siweChallenge');
  }
  const ttl = opts.ttlSeconds ?? 600;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > SIWE_MAX_TTL_SECONDS) {
    throw new IdentityError('buildSiweMessage: ttlSeconds must be an integer in 1..86400 (the authority caps expiry at 24 h)');
  }
  const issuedAt = opts.issuedAt ?? new Date();
  const expiration = new Date(issuedAt.getTime() + ttl * 1000);
  const lines = [
    `${domain} wants you to sign in with your Ethereum account:`,
    address,
    '',
    // EIP-4361 ABNF: address LF LF [statement LF] LF "URI: ..."
    ...(opts.statement ? [opts.statement] : []),
    '',
    `URI: ${uri}`,
    'Version: 1',
    `Chain ID: ${opts.chainId ?? FEDERATION_CONTRACT.chain.chainId}`,
    `Nonce: ${opts.nonce}`,
    `Issued At: ${issuedAt.toISOString()}`,
    `Expiration Time: ${expiration.toISOString()}`,
  ];
  return lines.join('\n');
}

/** A factory deploy permit signed by the authority's identity-signer. */
export interface DeployPermit {
  digest: string;
  signature: string;
  [k: string]: unknown;
}

const ID = FEDERATION_CONTRACT.identity;

export class IdentityClient {
  private readonly fetch: FetchLike;
  private readonly scopes: string[];
  private readonly pqPin: string | undefined;
  private discovery?: Discovery;
  private jwksCache?: Jwk[];

  constructor(private readonly config: IdentityClientConfig) {
    const f = config.fetch ?? (globalThis.fetch as unknown as FetchLike | undefined);
    if (!f) throw new IdentityError('no fetch implementation available; pass config.fetch');
    if (firstPartyAudiences.has(config.clientId) || 'pqPin' in config) {
      const pin = config.pqPin;
      parsePins(pin);
      this.pqPin = pin;
    }
    this.fetch = f;
    this.scopes = config.scopes ?? ID.scopes;
  }

  /** Fetch + cache the OIDC discovery document (issuer pinned to the artifact). */
  async discover(): Promise<Discovery> {
    if (this.discovery) return this.discovery;
    const doc = (await this.getJson(ID.discovery)) as Discovery;
    if (doc.issuer !== ID.issuer) throw new IdentityError(`issuer mismatch: ${doc.issuer} != ${ID.issuer}`);
    this.discovery = doc;
    return doc;
  }

  private async getJwks(): Promise<Jwk[]> {
    if (this.jwksCache) return this.jwksCache;
    const disc = await this.discover().catch(() => undefined);
    const uri = disc?.jwks_uri ?? ID.jwks;
    const body = (await this.getJson(uri)) as { keys?: Jwk[] };
    if (!body.keys || body.keys.length === 0) throw new IdentityError('JWKS has no keys');
    this.jwksCache = body.keys;
    return body.keys;
  }

  /** Build the /auth URL. Pure once PKCE is created; the verifier stays with the caller. */
  authorizeUrl(opts: { state: string; nonce: string; pkce?: Pkce; scopes?: string[] }): { url: string; pkce: Pkce } {
    const pkce = opts.pkce ?? createPkce();
    const scopes = opts.scopes ?? this.scopes;
    const params = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      response_type: 'code',
      scope: scopes.join(' '),
      // Identity requires explicit consent before issuing a refresh token.
      ...(scopes.includes('offline_access') ? { prompt: 'consent' } : {}),
      state: opts.state,
      nonce: opts.nonce,
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
    });
    const base = this.discovery?.authorization_endpoint ?? `${ID.issuer}/auth`;
    return { url: `${base}?${params.toString()}`, pkce };
  }

  /**
   * Exchange an authorization code for tokens and verify the ID token.
   *
   * SJS-B-007 (mirrors Python SPY-B-010): `nonce` is REQUIRED. `authorizeUrl`
   * already requires it, and `verifyIdToken` only enforces the ID-token nonce
   * binding when a nonce is supplied — so an optional nonce here meant an
   * integrator who did the obvious thing (generate a nonce, put it in the URL,
   * exchange the code) got a flow that looked nonce-protected, compiled clean,
   * and silently skipped the replay/injection check on the leg that matters.
   * Making it required means the value threaded through `authorizeUrl` cannot be
   * dropped by omission. A literal empty string is rejected for the same reason.
   */
  async exchangeCode(opts: { code: string; codeVerifier: string; nonce: string }): Promise<TokenSet> {
    if (typeof opts.nonce !== 'string' || opts.nonce.length === 0) {
      throw new IdentityError(
        'exchangeCode requires a non-empty nonce — the same value passed to authorizeUrl. ' +
          'The ID-token nonce binding is the defence against token replay/injection and is ' +
          'skipped when no nonce is supplied (SJS-B-007).',
      );
    }
    const disc = await this.discover();
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: opts.code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      code_verifier: opts.codeVerifier,
    });
    const tok = (await this.postForm(disc.token_endpoint, body)) as {
      id_token: string;
      access_token: string;
      refresh_token?: string;
    };
    return this.finishTokens(tok, opts.nonce);
  }

  /**
   * Refresh with a rotating refresh token.
   *
   * PBA-L3a-011: `expectedSub` is REQUIRED — the `sub` of the session being
   * refreshed (e.g. `tokens.claims.sub`). OIDC Core 12.2 requires the refreshed
   * ID token to carry the same `sub`; a different one means the refresh token
   * was swapped or the authority is confused, and the old code adopted the new
   * identity silently.
   */
  async refresh(refreshToken: string, expectedSub: string): Promise<TokenSet> {
    if (typeof expectedSub !== 'string' || expectedSub.length === 0) {
      throw new IdentityError(
        'refresh requires expectedSub: the sub of the session being refreshed (PBA-L3a-011).',
      );
    }
    const disc = await this.discover();
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: this.config.clientId,
    });
    const tok = (await this.postForm(disc.token_endpoint, body)) as {
      id_token: string;
      access_token: string;
      refresh_token?: string;
    };
    const tokens = await this.finishTokens(tok);
    if (tokens.claims.sub !== expectedSub) {
      throw new IdentityError(
        `refresh: ID token sub changed (${tokens.claims.sub} != ${expectedSub}); refusing the refreshed session (PBA-L3a-011).`,
      );
    }
    return tokens;
  }

  private async verifiedIdentity(idToken: string, detached: unknown, nonce?: string) {
    const jwks = await this.getJwks();
    let pqSignature: string | undefined;
    if (this.pqPin) {
      if (typeof detached !== 'string' || !detached) {
        throw new IdentityError('Missing detached identity signature');
      }
      pqSignature = detached;
    }
    const claims = verifyIdToken(idToken, {
      issuer: ID.issuer, audience: this.config.clientId, jwks,
      ...(pqSignature ? { pqSignature, pqPin: this.pqPin } : {}),
      ...(nonce !== undefined ? { nonce } : {}),
    });
    return { idToken, claims, ...(pqSignature !== undefined ? { pqSignature } : {}) };
  }

  private async finishTokens(
    tok: { id_token: string; access_token: string; refresh_token?: string; citrate_pq_sig?: unknown },
    nonce?: string,
  ): Promise<TokenSet> {
    return {
      ...await this.verifiedIdentity(tok.id_token, tok.citrate_pq_sig, nonce),
      accessToken: tok.access_token,
      ...(tok.refresh_token !== undefined ? { refreshToken: tok.refresh_token } : {}),
    };
  }

  /**
   * GET /siwe/challenge — a fresh, single-use nonce.
   *
   * PBA-L3a-012: the authority serves this route on GET only and returns just
   * `{ nonce }`; the message is built client-side (`buildSiweMessage`) and
   * signed by the wallet. The old client POSTed `{ address }` and got a 404.
   */
  async siweChallenge(): Promise<{ nonce: string }> {
    const body = (await this.getJson(`${ID.issuer}/siwe/challenge`)) as { nonce?: unknown };
    if (typeof body.nonce !== 'string' || body.nonce.length < 8) {
      throw new IdentityError('siweChallenge: authority returned no nonce');
    }
    return { nonce: body.nonce };
  }

  /**
   * POST /siwe/verify with `{ message, signature }` (PBA-L3a-012).
   *
   * The authority answers in one of two shapes (citrate-identity siwe-routes.ts):
   *  - an OIDC interaction was in flight (browser, cookie present): the login is
   *    recorded and the caller must navigate to `redirectTo` to finish the
   *    authorization-code flow → `{ kind: 'redirect', ... }`;
   *  - headless direct grant (only when the authority enables it): an RS256 ID
   *    token and nothing else (no access or refresh token) →
   *    `{ kind: 'token', ... }`, verified against the JWKS before it is returned.
   * Any other outcome throws `IdentityError` carrying the authority's reason.
   */
  async siweVerify(opts: { message: string; signature: string }): Promise<SiweVerifyResult> {
    const url = `${ID.issuer}/siwe/verify`;
    enforceTransportSecurity(url, { allowInsecureHttp: this.config.allowInsecureHttp ?? false });
    const res = await this.fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: opts.message, signature: opts.signature }),
    });
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const reason = typeof body['reason'] === 'string' ? body['reason'] : String(body['error'] ?? '');
      throw new IdentityError(`POST ${url} failed: ${res.status}${reason ? ` (${reason})` : ''}`, res.status);
    }
    const address = typeof body['address'] === 'string' ? body['address'] : '';
    const method = typeof body['method'] === 'string' ? body['method'] : '';
    if (typeof body['redirectTo'] === 'string') {
      return { kind: 'redirect', address, method, redirectTo: body['redirectTo'] };
    }
    if (typeof body['id_token'] === 'string') {
      const identity = await this.verifiedIdentity(body['id_token'], body['citrate_pq_sig']);
      return { kind: 'token', address, method, ...identity };
    }
    throw new IdentityError('siweVerify: authority response has neither redirectTo nor id_token');
  }

  /** GET /userinfo — fresh claims + normalized entitlement capabilities. */
  async userInfo(accessToken: string): Promise<UserInfo> {
    const disc = await this.discover();
    const raw = (await this.getJson(disc.userinfo_endpoint, accessToken)) as Record<string, unknown>;
    const entitlement = raw[ID.entitlementClaim] as
      | { tier?: unknown; citrateRole?: string; expiresAt?: number | null }
      | undefined;
    const tier = normalizeTier(entitlement?.tier);
    // SJS-B-001 was: `{ecosystemTx,gatewayKeys,academicData,confidentialDocs}: true` for ANY
    // truthy `citrateRole`, granting confidential access to any role at any tier.
    // SJS-B-002: this inline copy also omitted the `expiresAt` fail-safe that `can()` honours,
    // so an expired claim kept full capabilities here while `can()` collapsed it to public — one
    // policy, two answers. Route through the single canonical resolver (`resolveCapabilities`,
    // the same one `can` uses) so a role escalates only via the ROLE_CAPABILITIES allowlist AND
    // an expired claim collapses to public — no inline duplicate, no divergence on expiry.
    return {
      sub: String(raw['sub'] ?? ''),
      ...(typeof raw['wallet_address'] === 'string' ? { walletAddress: raw['wallet_address'] } : {}),
      ...(Array.isArray(raw['wallets']) ? { wallets: raw['wallets'] as string[] } : {}),
      ...(typeof raw['kyc_status'] === 'string' ? { kycStatus: raw['kyc_status'] } : {}),
      tier,
      capabilities: resolveCapabilities(entitlement),
      raw,
    };
  }

  /** Read the bound PQAccount from Identity. Confirm deployment independently on chain. */
  async pqAccount(accessToken: string) {
    const view = await this.memberView('/aa/pq-account', accessToken);
    const { chainId, account, factory, deployed, configHash, factoryData, warnings } = view;
    if (chainId !== FEDERATION_CONTRACT.chain.chainId || typeof factory !== 'string' ||
        factory.toLowerCase() !== FEDERATION_CONTRACT.aaStack.PQAccountFactory.toLowerCase() ||
        !isHexString(account, 20) || !isHexString(configHash, 32) || !isHexString(factoryData, true) ||
        factoryData.length < 10 || typeof deployed !== 'boolean' || !Array.isArray(warnings) ||
        !warnings.every(w => typeof w === 'string')) throw new IdentityError('Invalid PQ account binding');
    return { chainId, account, factory, deployed, configHash, factoryData, warnings: warnings as string[] };
  }

  /** Read starter SALT eligibility. GET never claims or retries a transfer. */
  async starterSaltStatus(accessToken: string) {
    const view = await this.memberView('/faucet/starter', accessToken);
    const { state, amountWei, period, nextEligibleAt, account, userOpHash, txHash } = view;
    const states = ['eligible', 'not_verified', 'no_account', 'account_not_active', 'not_member',
      'pending', 'sent', 'refused', 'paused', 'empty'];
    if (typeof state !== 'string' || !states.includes(state) || typeof amountWei !== 'string' ||
        !/^[1-9][0-9]{0,38}$/.test(amountWei) || (period !== undefined && period !== 'once' && period !== 'daily') ||
        (account !== undefined && !isHexString(account, 20)) || (userOpHash !== undefined && !isHexString(userOpHash, 32)) ||
        ((txHash !== undefined || state === 'sent') && !isHexString(txHash, 32)) ||
        (nextEligibleAt !== undefined && (typeof nextEligibleAt !== 'string' ||
          !/(Z|[+-][0-9]{2}:[0-9]{2})$/.test(nextEligibleAt) || !Number.isFinite(Date.parse(nextEligibleAt))))) {
      throw new IdentityError('Invalid starter SALT status');
    }
    return { state, amountWei, period, nextEligibleAt, account, userOpHash, txHash };
  }

  private async memberView(route: '/aa/pq-account' | '/faucet/starter', accessToken: string) {
    if (!accessToken?.trim()) throw new IdentityError('Member access token required');
    const response = await this.fetch(ID.issuer + route, {
      method: 'GET', redirect: 'error', headers: { authorization: `Bearer ${accessToken}` },
    });
    if (!response.ok) throw new IdentityError(`GET ${route} failed: ${response.status}`, response.status);
    const view = await response.json();
    if (!view || typeof view !== 'object' || Array.isArray(view)) throw new IdentityError('Invalid member view');
    return view as Record<string, unknown>;
  }

  /**
   * @deprecated Legacy Kernel only. TOK1B throws NotOnThisNetworkError before any HTTP request.
   * POST /aa/enroll-validator — the authority signs with its identity-signer; the SDK never signs.
   * The returned permit is what the user includes in the CitrateWalletFactory.deployFor call.
   */
  async requestDeployPermit(
    opts: { userId: string; initData: string; expiresAt: number },
    accessToken: string,
  ): Promise<DeployPermit> {
    // Identity's PQ stack retires enrollment even if a book retains legacy addresses for reads.
    const { schemaVersion, chain, aaStack } = FEDERATION_CONTRACT;
    if (schemaVersion !== 1 || chain.bookKind === 'tok1b' ||
        !isHexString(aaStack.CitrateWalletFactory, 20) || !isHexString(aaStack.CitrateWallet, 20)) {
      throw new NotOnThisNetworkError(
        'Kernel enrollment is unavailable on this network. Use Core for PQAccount enrollment.',
      );
    }
    return (await this.postJson(`${ID.issuer}/aa/enroll-validator`, opts, accessToken)) as DeployPermit;
  }

  /** GET /aa/validators — the validators installed on the wallet (chain read, no auth). */
  async listValidators(userId: string): Promise<unknown> {
    return this.getJson(`${ID.issuer}/aa/validators?userId=${encodeURIComponent(userId)}`);
  }

  /** @deprecated Kernel only. GET /aa/guardians — the caller's stored guardian nomination + Kernel initConfig (Bearer). */
  async guardianConfig(accessToken: string): Promise<unknown> {
    return this.getJson(`${ID.issuer}/aa/guardians`, accessToken);
  }

  /** POST end_session/logout — fires the cross-instance revocation cascade. */
  async logout(accessToken: string): Promise<void> {
    const disc = await this.discover().catch(() => undefined);
    const url = disc?.end_session_endpoint ?? `${ID.issuer}/logout`;
    await this.postForm(url, new URLSearchParams(), accessToken);
  }

  // ── transport helpers ───────────────────────────────────────────────────────
  private async getJson(url: string, bearer?: string): Promise<unknown> {
    enforceTransportSecurity(url, { allowInsecureHttp: this.config.allowInsecureHttp ?? false });
    const res = await this.fetch(url, { method: 'GET', headers: bearer ? { authorization: `Bearer ${bearer}` } : {} });
    if (!res.ok) throw new IdentityError(`GET ${url} failed: ${res.status}`, res.status);
    return res.json();
  }

  private async postForm(url: string, body: URLSearchParams, bearer?: string): Promise<unknown> {
    enforceTransportSecurity(url, { allowInsecureHttp: this.config.allowInsecureHttp ?? false });
    const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
    if (bearer) headers['authorization'] = `Bearer ${bearer}`;
    const res = await this.fetch(url, { method: 'POST', headers, body: body.toString() });
    if (!res.ok) throw new IdentityError(`POST ${url} failed: ${res.status}`, res.status);
    return res.status === 204 ? {} : res.json();
  }

  private async postJson(url: string, obj: unknown, bearer?: string): Promise<unknown> {
    enforceTransportSecurity(url, { allowInsecureHttp: this.config.allowInsecureHttp ?? false });
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (bearer) headers['authorization'] = `Bearer ${bearer}`;
    const res = await this.fetch(url, { method: 'POST', headers, body: JSON.stringify(obj) });
    if (!res.ok) throw new IdentityError(`POST ${url} failed: ${res.status}`, res.status);
    return res.json();
  }
}
