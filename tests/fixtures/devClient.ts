import { CitrateClient, type CitrateClientConfig } from '../../src/client/CitrateClient';

/** A development block zero for tests which capture wallet sends without running a node. */
export function devClient(config: CitrateClientConfig): CitrateClient {
  const client = new CitrateClient(config);
  const block = { hash: '0x' + 'ed'.repeat(32) };
  Object.assign(client, { provider: { getBlock: async () => block } });
  return client;
}
