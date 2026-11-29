/**
 * WebSocketClient uses the platform WebSocket. Node.js has it as a global by
 * default only from 22 on, but the supported floor is 20, so on Node 20 a
 * caller must install one (globalThis.WebSocket) before connect().
 *
 * Without one, connect() used to reject with a bare ReferenceError or
 * TypeError from evaluating `WebSocket.OPEN`. It must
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

describe('WebSocketClient with an assigned WebSocket implementation', () => {
  it('connect() uses globalThis.WebSocket and resolves when it opens', async () => {
    const opened: string[] = [];
    class FakeWebSocket {
      static readonly OPEN = 1;
      readyState = 0;
      onopen: (() => void) | null = null;
      onmessage: ((e: { data: string }) => void) | null = null;
      onclose: ((e: { code: number; reason: string; wasClean: boolean }) => void) | null = null;
      onerror: ((e: unknown) => void) | null = null;
      constructor(url: string) {
        opened.push(url);
        queueMicrotask(() => {
          this.readyState = FakeWebSocket.OPEN;
          this.onopen?.();
        });
      }
      send(): void {}
      close(): void {
        this.readyState = 3;
      }
    }
    const g = globalThis as { WebSocket?: unknown };
    const saved = Object.getOwnPropertyDescriptor(g, 'WebSocket');
    Object.defineProperty(g, 'WebSocket', { value: FakeWebSocket, configurable: true, writable: true });
    const client = new WebSocketClient({ url: 'ws://127.0.0.1:1', timeout: 50, pingInterval: 60_000 });
    try {
      await expect(client.connect()).resolves.toBeUndefined();
      expect(opened).toEqual(['ws://127.0.0.1:1']);
      // Already open: a second connect() is a no-op, not a second socket.
      await client.connect();
      expect(opened).toHaveLength(1);
    } finally {
      client.disconnect();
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
