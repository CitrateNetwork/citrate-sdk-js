/**
 * WebSocketClient uses the platform WebSocket. Node.js has it as a global by
 * default only from 22 on, but the supported floor is 20, so on Node 20 a
 * caller must install one (globalThis.WebSocket) before connect().
 *
 * Without one, connect() used to reject with a bare ReferenceError
 * ("WebSocket is not defined") from evaluating `WebSocket.OPEN`. It must
 * reject with a CitrateError that names the requirement, and the README's
 * streaming section must say so.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { WebSocketClient } from '../../src/client/WebSocketClient';
import { CitrateError } from '../../src/errors/CitrateError';

describe('WebSocketClient without a platform WebSocket', () => {
  it('connect() rejects with a CitrateError naming the requirement', async () => {
    const g = globalThis as { WebSocket?: unknown };
    const saved = Object.getOwnPropertyDescriptor(g, 'WebSocket');
    Object.defineProperty(g, 'WebSocket', { value: undefined, configurable: true, writable: true });
    try {
      const client = new WebSocketClient({ url: 'ws://127.0.0.1:1', reconnectAttempts: 0 });
      const attempt = client.connect();
      await expect(attempt).rejects.toBeInstanceOf(CitrateError);
      await expect(attempt).rejects.toThrow(/globalThis\.WebSocket/);
      // A failed precondition must not leave the client stuck "connecting".
      await expect(client.connect()).rejects.toThrow(/globalThis\.WebSocket/);
    } finally {
      if (saved) Object.defineProperty(g, 'WebSocket', saved);
      else delete g.WebSocket;
    }
  });
});

describe('README streaming section', () => {
  it('states the WebSocket runtime requirement', () => {
    const readme = readFileSync(join(__dirname, '..', '..', 'README.md'), 'utf8');
    const start = readme.indexOf('### Streaming inference and events');
    const end = readme.indexOf('\n### ', start + 1);
    expect(start).toBeGreaterThan(-1);
    const section = readme.slice(start, end);
    expect(section).toMatch(/globalThis\.WebSocket/);
    expect(section).toMatch(/Node\.js 22/);
  });
});
