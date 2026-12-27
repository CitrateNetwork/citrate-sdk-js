import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { IdentityClient, verifyIdToken } from '../../src/identity';
import { MemoryClient } from '../../src/memory/client';
import vector from '../fixtures/jws-dual-v1.json';

const { claims, id_token, citrate_pq_sig, pin, rsa_jwk } = vector;
const config = { clientId: claims.aud, redirectUri: 'https://example.org/callback', pqPin: pin };
const code = { code: 'code', codeVerifier: 'verifier', nonce: claims.nonce };
const issuer = claims.iss;
function client(pair: object, options = config) {
  const fetch = async (url: string) => ({
    ok: true,
    status: 200,
    text: async () => '',
    json: async () =>
      url.includes('openid-configuration')
        ? { issuer, token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks' }
        : url.endsWith('/jwks')
          ? { keys: [rsa_jwk] }
          : { access_token: 'access', id_token, ...pair },
  });
  return new IdentityClient({ ...options, fetch });
}

beforeEach(() => {
  jest.spyOn(Date, 'now').mockReturnValue((claims.iat + 1) * 1000);
});
afterEach(() => {
  jest.restoreAllMocks();
});

test('trusted session refuses missing detached signature on every grant', async () => {
  const c = client({});
  await expect(c.exchangeCode(code)).rejects.toThrow(/signature/i);
  await expect(c.refresh('refresh', claims.sub)).rejects.toThrow(/signature/i);
  await expect(c.siweVerify({ message: 'message', signature: 'signature' })).rejects.toThrow(/signature/i);
});

test('never silently falls back to RS256 for an empty pin', () => {
  expect(() => client({}, { ...config, pqPin: '' })).toThrow();
});

test('identity verifier matches the upstream source at 37b956ce', () => {
  expect(
    createHash('sha256')
      .update(readFileSync(join(__dirname, '../../src/identity/citrate-pqc-jws.ts')))
      .digest('hex'),
  ).toBe('ff91452eec7c8711d69ca7cf381f1525b79d2f91a9c28a11f2becc596655c05c');
});

const [major, minor] = process.versions.node.split('.').map(Number);
const supportsDual = major! > 24 || (major === 24 && minor! >= 7);
(supportsDual ? test : test.skip)(
  'first-party login, refresh, SIWE and Memories use the exact verified pair',
  async () => {
    const c = client({ citrate_pq_sig });
    const session = await c.exchangeCode(code);
    expect(session.claims).toEqual(claims);
    expect(session.pqSignature).toBe(citrate_pq_sig);
    expect((await c.refresh('refresh', claims.sub)).pqSignature).toBe(citrate_pq_sig);
    expect(await c.siweVerify({ message: 'message', signature: 'signature' })).toMatchObject({
      kind: 'token',
      pqSignature: citrate_pq_sig,
      claims,
    });
    await expect(c.refresh('refresh', 'different')).rejects.toThrow(/sub changed/);
    await expect(c.exchangeCode({ ...code, nonce: 'different' })).rejects.toThrow(/nonce/);
    await expect(
      client({ citrate_pq_sig }, { ...config, clientId: 'other' }).exchangeCode(code),
    ).rejects.toThrow(/aud/);
    const fetch = jest.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({}),
      text: async () => '',
    }));
    const gateway = new MemoryClient({
      origin: 'https://trusted.example.org',
      session: { idToken: session.idToken, pqSignature: session.pqSignature! },
      fetch,
    });
    await gateway.org('group').layout();
    expect(fetch).toHaveBeenCalledWith(
      'https://trusted.example.org/api/orgs/group/layout',
      expect.objectContaining({
        redirect: 'error',
        headers: { authorization: 'Bearer ' + id_token, 'X-Citrate-PQ-Sig': citrate_pq_sig },
      }),
    );
    await gateway.health();
    expect(fetch).toHaveBeenLastCalledWith('https://trusted.example.org/api/health', { method: 'GET' });
  },
);

test('wrong pinned key, altered signature and unsupported runtimes all fail closed', async () => {
  await expect(
    client({ citrate_pq_sig }, { ...config, pqPin: 'other:' + pin.split(':')[1] }).exchangeCode(code),
  ).rejects.toThrow();
  const [head, sig] = citrate_pq_sig.split('.');
  await expect(
    client({ citrate_pq_sig: head + '.' + (sig![0] === 'A' ? 'B' : 'A') + sig!.slice(1) }).exchangeCode(code),
  ).rejects.toThrow();
  if (major! < 24) {
    await expect(client({ citrate_pq_sig }).exchangeCode(code)).rejects.toThrow();
  }
  expect(
    () =>
      new MemoryClient({
        origin: 'http://gateway.example',
        allowInsecureHttp: true,
        session: { idToken: id_token, pqSignature: citrate_pq_sig },
      }),
  ).toThrow(/HTTPS/);
});

test('member reads only contact the two expected Identity routes and reject a different factory', async () => {
  const routes: string[] = [];
  const fetch = async (url: string, init?: { method?: string; headers?: Record<string, string> }) => {
    routes.push(url);
    expect(init?.method).toBe('GET');
    expect(init?.headers?.authorization).toBe('Bearer member');
    return {
      ok: true,
      status: 200,
      text: async () => '',
      json: async () =>
        url.endsWith('/faucet/starter')
          ? { state: 'eligible', amountWei: '1234', period: 'daily' }
          : {
              chainId: 40204,
              factory: '0x' + '11'.repeat(20),
              deployed: true,
              account: '0x' + '22'.repeat(20),
              configHash: '0x' + '33'.repeat(32),
              factoryData: '0x01020304',
              warnings: [],
            },
    };
  };
  const c = new IdentityClient({ ...config, fetch });
  expect(await c.starterSaltStatus('member')).toEqual({
    state: 'eligible',
    amountWei: '1234',
    period: 'daily',
  });
  await expect(c.pqAccount('member')).rejects.toThrow(/binding/);
  expect(routes).toEqual([issuer + '/faucet/starter', issuer + '/aa/pq-account']);
});

test('first-party audiences require a build pin and paired signature even when omitted', () => {
  for (const audience of ['citrate-core', 'citrate-wallet-extension']) {
    expect(() => new IdentityClient({ clientId: audience, redirectUri: config.redirectUri })).toThrow(/pin/i);
    expect(() => verifyIdToken(id_token, { issuer, audience, jwks: [rsa_jwk] })).toThrow(/signature/i);
  }
  expect(() => new IdentityClient({ ...config, pqPin: undefined })).toThrow(/pin/i);
});

(supportsDual ? test : test.skip)('first-party grants use the Core authorized-party rules', () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const pq = generateKeyPairSync('ml-dsa-65' as never);
  const key = pq.publicKey.export({ format: 'jwk' }) as { pub?: string };
  const b64 = (data: unknown) => Buffer.from(JSON.stringify(data)).toString('base64url');
  const audience = claims.aud;
  const rsaHead = b64({ alg: 'RS256', kid: 'rsa', typ: 'JWT' });
  const pqHead = b64({ alg: 'ML-DSA-65', kid: 'pq', typ: 'JWT' });
  function verify(aud: unknown, azp?: unknown) {
    const payload = b64({ ...claims, aud, azp });
    const input = `${rsaHead}.${payload}`;
    const rsaSig = sign('RSA-SHA256', Buffer.from(input), rsa.privateKey).toString('base64url');
    const pqSig = sign(null, Buffer.from(`${pqHead}.${payload}`), pq.privateKey).toString('base64url');
    return verifyIdToken(`${input}.${rsaSig}`, {
      issuer,
      audience,
      nonce: claims.nonce,
      jwks: [{ ...rsa.publicKey.export({ format: 'jwk' }), kty: 'RSA', kid: 'rsa' }],
      pqPin: `pq:${key.pub}`,
      pqSignature: `${pqHead}.${pqSig}`,
    });
  }
  expect(verify([audience]).sub).toBe(claims.sub);
  expect(verify([audience, 'another'], audience).sub).toBe(claims.sub);
  expect(() => verify([audience, 'another'])).toThrow(/azp/);
  expect(() => verify([audience, 'another'], 'another')).toThrow(/azp/);
  expect(() => verify(audience, 'another')).toThrow(/azp/);
  expect(() => verify([audience, 1], audience)).toThrow(/aud/);
});
