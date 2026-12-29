// Resolve both npm channels before either package can be published.
// This step runs at the repository root and writes only a fixed channel to GITHUB_ENV.
import { readFileSync } from 'node:fs';

const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
const shim = JSON.parse(readFileSync('compat/citrate-js/package.json', 'utf8'));
const ref = process.env.GITHUB_REF ?? '';
const refType = process.env.GITHUB_REF_TYPE;
if ((refType && refType !== 'tag') || !ref.startsWith('refs/tags/v')) {
  throw new Error('Publishing requires a v* tag ref (got ' + (ref || 'unset') + ')');
}
if (ref !== 'refs/tags/v' + version) {
  throw new Error('Release tag does not match the SDK version');
}
if (shim.version !== version || shim.dependencies?.['@citratelabs/sdk'] !== version) {
  throw new Error('The migration shim must match and pin this SDK release');
}

// npm validates the complete version. Build metadata never determines the channel.
const [base] = version.split('+');
const match = /^\d+\.\d+\.\d+(?:-([0-9A-Za-z.-]+))?$/.exec(base);
if (!match) throw new Error('Expected a semantic SDK version');
const prerelease = match[1];
const channel = !prerelease ? 'latest' : prerelease.split('.')[0] === 'rc' ? 'rc' : 'next';
console.log('NPM_DIST_TAG=' + channel);
