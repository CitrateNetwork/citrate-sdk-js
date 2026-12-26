import { WebSocketClient } from '../../src/client/WebSocketClient';

// Reproduce a platform socket with the JSON-RPC shape in core/api/src/eth_subscriptions.rs.
class Socket {
  static readonly OPEN = 1;
  static latest: Socket;
  readyState = 0;
  onopen?: () => void;
  onclose?: (e: { code: number; reason: string; wasClean: boolean }) => void;
  onmessage?: (e: { data: string }) => void;
  sent: string[] = [];

  constructor() {
    Socket.latest = this;
    queueMicrotask(() => {
      this.readyState = Socket.OPEN;
      this.onopen?.();
    });
  }
  send(data: string) { this.sent.push(data); }
  receive(msg: unknown) { this.onmessage?.({ data: JSON.stringify({ jsonrpc: '2.0', ...msg as object }) }); }
  close() {
    this.readyState = 3;
    this.onclose?.({ code: 1006, wasClean: false, reason: 'closed' });
  }
}

describe('Ethereum-compatible event RPC', () => {
  const g = globalThis as { WebSocket?: unknown };
  const original = Object.getOwnPropertyDescriptor(g, 'WebSocket');
  let client: WebSocketClient;
  beforeEach(async () => {
    Object.defineProperty(g, 'WebSocket', { configurable: true, value: Socket });
    client = new WebSocketClient({ url: 'ws://127.0.0.1:1234', reconnectAttempts: 0, timeout: 200 });
    await client.connect();
  });
  afterEach(() => {
    client.disconnect();
    if (original) Object.defineProperty(g, 'WebSocket', original);
    else delete g.WebSocket;
  });

  it('sends standard subscriptions, routes notification data and returns unsubscribe status', async () => {
    const ws = Socket.latest;
    const onEvent = jest.fn();
    client.on('subscription', onEvent);
    const subscription = client.subscribe('newHeads');
    expect(JSON.parse(ws.sent[0]!)).toStrictEqual({
      jsonrpc: '2.0', method: 'eth_subscribe', params: ['newHeads'], id: '1',
    });
    ws.receive({ id: '1', result: '0x1' });
    await expect(subscription).resolves.toBe('0x1');
    const params = { subscription: '0x1', result: { number: '0x1a' } };
    ws.receive({ method: 'eth_subscription', params });
    expect(onEvent).toHaveBeenCalledWith(params);
    const removed = client.unsubscribe('0x1');
    expect(JSON.parse(ws.sent[1]!)).toMatchObject({ method: 'eth_unsubscribe', params: ['0x1'] });
    ws.receive({ id: '2', result: false });
    await expect(removed).resolves.toBe(false);
  });

  it('does not silently accept invalid IDs or status responses', async () => {
    const sub = client.subscribe('newPendingTransactions');
    Socket.latest.receive({ id: '1', result: true });
    await expect(sub).rejects.toMatchObject({ code: 'INVALID_RPC_RESPONSE' });
    const unsub = client.unsubscribe('0x2');
    Socket.latest.receive({ id: '2', result: 'true' });
    await expect(unsub).rejects.toMatchObject({ code: 'INVALID_RPC_RESPONSE' });
  });

  it('refuses unsupported topics and legacy sends instead of uploading private prompts', async () => {
    await expect(client.subscribe('logs' as 'newHeads')).rejects.toMatchObject({ code: 'UNSUPPORTED_SUBSCRIPTION' });
    await expect(client.startStreamingInference({ modelId: 'm', inputData: { text: 'private' } })).rejects.toMatchObject({ code: 'UNSUPPORTED_SUBSCRIPTION' });
    await expect(client.subscribeToModel('m')).rejects.toMatchObject({ code: 'UNSUPPORTED_SUBSCRIPTION' });
    await expect(client.subscribeToMarketplace()).rejects.toMatchObject({ code: 'UNSUPPORTED_SUBSCRIPTION' });
    expect(Socket.latest.sent).toEqual([]);
  });

  it('rejects outstanding requests on network close', async () => {
    const sub = client.subscribe('newHeads');
    Socket.latest.close();
    await expect(sub).rejects.toThrow('Connection closed');
  });

  it('signals a deliberate disconnect once without reusing the old subscription', async () => {
    const closed = jest.fn();
    client.on('disconnection', closed);
    const oldSocket = Socket.latest;
    const pending = client.subscribe('newHeads');
    client.disconnect();
    client.disconnect();
    await expect(pending).rejects.toThrow('Connection closed');
    expect(closed).toHaveBeenCalledTimes(1);
    expect(closed).toHaveBeenCalledWith(expect.objectContaining({
      type: 'disconnection', data: { code: 1000, reason: 'Client disconnect' },
    }));
    await client.connect();
    oldSocket.close();
    expect(client.isConnected()).toBe(true);
    expect(closed).toHaveBeenCalledTimes(1);
  });

  it('refuses insecure remote sockets', () => {
    expect(() => new WebSocketClient({ url: 'ws://rpc.example.com/ws' })).toThrow(/remote plaintext/);
  });
});
