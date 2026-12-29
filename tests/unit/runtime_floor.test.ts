/**
 * The supported Node floor must be one where the SDK's randomness source
 * exists by default.
 *
 * Stream IDs (WebSocketClient), Shamir coefficients (FiniteField) and every
 * CryptoManager operation draw from `globalThis.crypto` and fail closed when
 * it is absent. Node exposes that global by default only from 19 on (16 has
 * none, 18 needs --experimental-global-webcrypto). A floor below that
 * advertises runtimes on which `new CitrateClient()` works but every crypto
 * call and every `startStreamingInference` rejects.
 *
 * These tests keep package.json, the lockfile, the README and the CI matrix
 * on one floor, and pin that floor at or above the first LTS line with the
 * global (20).
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const root = join(__dirname, '..', '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
const readme = readFileSync(join(root, 'README.md'), 'utf8');

/** First Node LTS whose default runtime has globalThis.crypto.getRandomValues. */
const FIRST_LTS_WITH_GLOBAL_WEBCRYPTO = 20;

function floorMajor(range: string): number {
  const m = /^>=\s*(\d+)(?:\.\d+){0,2}$/.exec(range.trim());
  if (!m) throw new Error(`engines.node must be a plain ">=N" range, got ${JSON.stringify(range)}`);
  return Number(m[1]);
}

describe('supported Node floor', () => {
  const floor = floorMajor(pkg.engines.node);

  test('engines.node starts at a Node line that exposes globalThis.crypto by default', () => {
    expect(floor).toBeGreaterThanOrEqual(FIRST_LTS_WITH_GLOBAL_WEBCRYPTO);
  });

  test('the lockfile root package carries the same engines range', () => {
    expect(lock.packages[''].engines.node).toBe(pkg.engines.node);
  });

  test('the README states the same floor', () => {
    const m = /Works in Node\.js \(≥ (\d+)/.exec(readme);
    expect(m).not.toBeNull();
    expect(Number(m![1])).toBe(floor);
  });

  test('every CI setup-node version is at or above the floor', () => {
    const dir = join(root, '.github', 'workflows');
    const versions: number[] = [];
    for (const f of readdirSync(dir).filter((n) => /\.ya?ml$/.test(n))) {
      const text = readFileSync(join(dir, f), 'utf8');
      for (const m of text.matchAll(/node-version:\s*['"]?(\d+)/g)) versions.push(Number(m[1]));
    }
    expect(versions.length).toBeGreaterThan(0);
    expect(Math.min(...versions)).toBeGreaterThanOrEqual(floor);
  });

  test('every CI setup-node version is at least Node 22 (tsup 9 floor)', () => {
    const dir = join(root, '.github', 'workflows');
    const versions: number[] = [];
    for (const f of readdirSync(dir).filter((n) => /\.ya?ml$/.test(n))) {
      const text = readFileSync(join(dir, f), 'utf8');
      for (const m of text.matchAll(/node-version:\s*['"]?(\d+)/g)) versions.push(Number(m[1]));
    }
    expect(versions.length).toBeGreaterThan(0);
    expect(Math.min(...versions)).toBeGreaterThanOrEqual(22);
  });

  test('no runtime error message points users at a Node line without the global', () => {
    const src = readFileSync(join(root, 'src', 'crypto', 'CryptoManager.ts'), 'utf8');
    expect(src).not.toMatch(/Node(?:\.js)? (?:>= ?)?1[0-8](?:\.\d+)?\+?\b/);
  });
});
