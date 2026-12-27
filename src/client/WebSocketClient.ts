/**
 * WebSocket client for real-time Citrate communication
 */

import EventEmitter from 'eventemitter3';
import { enforceTransportSecurity } from '../utils/transport';
import { InferenceResult } from '../types/Inference';
import { CitrateError } from '../errors/CitrateError';

export interface WebSocketClientConfig {
  url: string;
  /** The node serves Ethereum subscriptions. Use legacy only for an explicit custom server. */
  protocol?: 'ethereum' | 'legacy';
  allowInsecureHttp?: boolean;
  reconnectAttempts?: number;
  reconnectInterval?: number;
  pingInterval?: number;
  timeout?: number;
}

export interface StreamingInferenceOptions {
  modelId: string;
  inputData: Record<string, any>;
  onPartialResult?: (partial: Partial<InferenceResult>) => void;
  onComplete?: (result: InferenceResult) => void;
  onError?: (error: Error) => void;
  encrypted?: boolean;
  maxTokens?: number;
  temperature?: number;
}

/** 16 random bytes from Web Crypto as lowercase hex. Fails closed if absent. */
function randomStreamToken(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c || typeof c.getRandomValues !== 'function') {
    throw new CitrateError('WebSocketClient requires Web Crypto getRandomValues for stream IDs');
  }
  const bytes = c.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export class WebSocketClient extends EventEmitter {
  private ws: WebSocket | null = null;
  private config: Required<WebSocketClientConfig>;
  private reconnectAttempts = 0;
  private pingTimer?: number;
  private reconnectTimer?: ReturnType<typeof setTimeout>;
  private isConnecting = false;
  private messageId = 0;
  private pendingRequests = new Map<string, {
    resolve: (value: any) => void;
    reject: (error: Error) => void;
    timeout: number;
  }>();

  constructor(config: WebSocketClientConfig) {
    super();

    if (!/^wss?:\/\//i.test(config.url)) throw new CitrateError('Expected a ws:// or wss:// URL');
    const allowInsecureHttp = config.allowInsecureHttp ?? false;
    this.config = {
      url: enforceTransportSecurity(config.url, { allowInsecureHttp }),
      protocol: config.protocol ?? 'ethereum',
      allowInsecureHttp,
      reconnectAttempts: config.reconnectAttempts ?? 5,
      reconnectInterval: config.reconnectInterval ?? 5000,
      pingInterval: config.pingInterval ?? 30000,
      timeout: config.timeout ?? 30000
    };
  }

  /**
   * Connect to WebSocket
   */
  async connect(): Promise<void> {
    // The platform WebSocket is a global in browsers and in Node.js 22+. On
    // Node.js 20 (the supported floor) the caller installs one first.
    if (typeof (globalThis as { WebSocket?: unknown }).WebSocket !== 'function') {
      throw new CitrateError(
        'WebSocketClient needs a WHATWG WebSocket on globalThis.WebSocket. Browsers and ' +
          'Node.js 22+ provide one; on Node.js 20, assign an implementation before connect().',
      );
    }

    if (this.ws?.readyState === WebSocket.OPEN) {
      return;
    }

    if (this.isConnecting) {
      throw new CitrateError('Connection already in progress');
    }

    clearTimeout(this.reconnectTimer);
    this.isConnecting = true;

    return new Promise((resolve, reject) => {
      try {
        const socket = new WebSocket(this.config.url);
        this.ws = socket;
        const deadline = setTimeout(() => {
          if (this.ws !== socket || !this.isConnecting) return;
          this.isConnecting = false;
          reject(new CitrateError('Connection timeout'));
          socket.close();
        }, this.config.timeout);

        socket.onopen = () => {
          clearTimeout(deadline);
          if (this.ws !== socket) return;
          this.isConnecting = false;
          this.reconnectAttempts = 0;
          if (this.config.protocol === 'legacy') this.startPing();
          this.emit('connection', { type: 'connection', timestamp: Date.now() });
          resolve();
        };

        socket.onmessage = (event) => {
          if (this.ws === socket) this.handleMessage(event.data);
        };

        socket.onclose = (event) => {
          clearTimeout(deadline);
          reject(new CitrateError('Connection closed'));
          if (this.ws !== socket) return;
          this.ws = null;
          this.isConnecting = false;
          this.stopPing();
          this.rejectPending();
          this.emit('disconnection', {
            type: 'disconnection',
            data: { code: event.code, reason: event.reason },
            timestamp: Date.now()
          });

          if (!event.wasClean && this.reconnectAttempts < this.config.reconnectAttempts) {
            this.scheduleReconnect();
          }
        };

        socket.onerror = () => {
          clearTimeout(deadline);
          if (this.ws !== socket) return;
          this.isConnecting = false;
          const citrateError = new CitrateError('WebSocket error');
          this.emit('error', {
            type: 'error',
            data: citrateError,
            timestamp: Date.now()
          });
          reject(citrateError);
        };

      } catch (error) {
        this.isConnecting = false;
        reject(error instanceof Error ? error : new CitrateError('Connection failed'));
      }
    });
  }

  /**
   * Disconnect from WebSocket
   */
  disconnect(): void {
    this.stopPing();

    clearTimeout(this.reconnectTimer);
    const socket = this.ws;
    this.ws = null;
    this.isConnecting = false;
    this.rejectPending();
    if (socket) {
      // The onclose handler ignores detached sockets, including this deliberate close.
      const data = { code: 1000, reason: 'Client disconnect' };
      socket.close(data.code, data.reason);
      this.emit('disconnection', { type: 'disconnection', data, timestamp: Date.now() });
    }
  }

  private rejectPending(): void {
    for (const request of this.pendingRequests.values()) {
      clearTimeout(request.timeout);
      request.reject(new CitrateError('Connection closed'));
    }
    this.pendingRequests.clear();
  }

  /**
   * Check if connected
   */
  isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  /**
   * Send message and wait for response
   */
  async sendMessage<T = any>(method: string, params: any[] = []): Promise<T> {
    if (!this.isConnected()) {
      throw new CitrateError('WebSocket not connected');
    }

    const id = (++this.messageId).toString();
    const message = {
      jsonrpc: '2.0',
      method,
      params,
      id
    };

    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pendingRequests.delete(id);
        reject(new CitrateError('Request timeout'));
      }, this.config.timeout) as unknown as number;

      this.pendingRequests.set(id, { resolve, reject, timeout });

      try {
        this.ws!.send(JSON.stringify(message));
      } catch (error) {
        clearTimeout(timeout);
        this.pendingRequests.delete(id);
        reject(error);
      }
    });
  }

  /**
   * Data source: the node's EthSubscriptionServer. Only the heads and pending
   * channels currently emit notifications. IDs expire when the socket closes.
   */
  async subscribe(topic: 'newHeads' | 'newPendingTransactions'): Promise<string> {
    if (this.config.protocol !== 'ethereum' || (topic !== 'newHeads' && topic !== 'newPendingTransactions')) {
      throw new CitrateError('Choose newHeads or newPendingTransactions on the Ethereum socket', 'UNSUPPORTED_SUBSCRIPTION');
    }
    const id = await this.sendMessage<unknown>('eth_subscribe', [topic]);
    if (typeof id !== 'string' || !/^0x[0-9a-f]+$/i.test(id)) {
      throw new CitrateError('Invalid eth_subscribe ID', 'INVALID_RPC_RESPONSE');
    }
    return id;
  }

  async unsubscribe(id: string): Promise<boolean> {
    if (this.config.protocol !== 'ethereum' || typeof id !== 'string' || !/^0x[0-9a-f]+$/i.test(id)) {
      throw new CitrateError('Expected a hexadecimal Ethereum subscription ID', 'INVALID_ARGUMENT');
    }
    const removed = await this.sendMessage<unknown>('eth_unsubscribe', [id]);
    if (typeof removed !== 'boolean') throw new CitrateError('Invalid eth_unsubscribe status', 'INVALID_RPC_RESPONSE');
    return removed;
  }

  private requireLegacy(): void {
    if (this.config.protocol !== 'legacy') {
      throw new CitrateError(
        'This method requires an explicit legacy server. Use subscribe() for chain events or the inference gateway for prompts.',
        'UNSUPPORTED_SUBSCRIPTION',
      );
    }
  }

  /** @deprecated Custom servers only. Use the inference gateway with TOK1B. */
  async startStreamingInference(options: StreamingInferenceOptions): Promise<void> {
    this.requireLegacy();
    if (!this.isConnected()) {
      throw new CitrateError('WebSocket not connected');
    }

    // Events are routed to this stream's callbacks by streamId, so the ID must
    // be unique per stream and not guessable: 128 bits from Web Crypto, never
    // the clock or Math.random.
    const streamId = `stream_${randomStreamToken()}`;

    // Set up event listeners for this stream
    const handlePartialResult = (data: any) => {
      if (data.streamId === streamId && options.onPartialResult) {
        options.onPartialResult(data.partial);
      }
    };

    const handleComplete = (data: any) => {
      if (data.streamId === streamId) {
        this.off('inferencePartial', handlePartialResult);
        this.off('inferenceComplete', handleComplete);
        this.off('inferenceError', handleError);

        if (options.onComplete) {
          options.onComplete(data.result);
        }
      }
    };

    const handleError = (data: any) => {
      if (data.streamId === streamId) {
        this.off('inferencePartial', handlePartialResult);
        this.off('inferenceComplete', handleComplete);
        this.off('inferenceError', handleError);

        if (options.onError) {
          options.onError(new CitrateError(data.error));
        }
      }
    };

    this.on('inferencePartial', handlePartialResult);
    this.on('inferenceComplete', handleComplete);
    this.on('inferenceError', handleError);

    // Start streaming inference
    await this.sendMessage('citrate_startStreamingInference', [{
      streamId,
      modelId: options.modelId,
      inputData: options.inputData,
      encrypted: options.encrypted || false,
      maxTokens: options.maxTokens,
      temperature: options.temperature
    }]);
  }

  /** @deprecated Custom servers only. Use subscribe() for TOK1B chain events. */
  async subscribeToModel(modelId: string): Promise<void> {
    this.requireLegacy();
    await this.sendMessage('citrate_subscribeModel', [modelId]);
  }

  /** @deprecated Custom servers only. Use subscribe() for TOK1B chain events. */
  async unsubscribeFromModel(modelId: string): Promise<void> {
    this.requireLegacy();
    await this.sendMessage('citrate_unsubscribeModel', [modelId]);
  }

  /** @deprecated Custom servers only. Use subscribe() for TOK1B chain events. */
  async subscribeToMarketplace(): Promise<void> {
    this.requireLegacy();
    await this.sendMessage('citrate_subscribeMarketplace', []);
  }

  /**
   * Handle incoming messages
   */
  private handleMessage(data: string): void {
    try {
      const message = JSON.parse(data);

      // Handle RPC responses
      if (message.id && this.pendingRequests.has(message.id)) {
        const request = this.pendingRequests.get(message.id)!;
        this.pendingRequests.delete(message.id);
        clearTimeout(request.timeout);

        if (message.error) {
          request.reject(new CitrateError(message.error.message));
        } else {
          request.resolve(message.result);
        }
        return;
      }

      // Handle notifications/events
      if (message.method) {
        this.handleNotification(message.method, message.params);
      }

    } catch (error) {
      this.emit('error', {
        type: 'error',
        data: new CitrateError('Failed to parse WebSocket message'),
        timestamp: Date.now()
      });
    }
  }

  /**
   * Handle WebSocket notifications
   */
  private handleNotification(method: string, params: any): void {
    if (method === 'eth_subscription') {
      if (typeof params?.subscription !== 'string' || !/^0x[0-9a-f]+$/i.test(params.subscription) ||
          !Object.prototype.hasOwnProperty.call(params, 'result')) {
        throw new CitrateError('Invalid subscription notification', 'INVALID_RPC_RESPONSE');
      }
      this.emit('subscription', params);
      return;
    }
    switch (method) {
      case 'citrate_inferencePartial':
        this.emit('inferencePartial', params);
        break;

      case 'citrate_inferenceComplete':
        this.emit('inferenceComplete', params);
        break;

      case 'citrate_inferenceError':
        this.emit('inferenceError', params);
        break;

      case 'citrate_modelDeployed':
        this.emit('modelDeployed', params);
        break;

      case 'citrate_modelUpdated':
        this.emit('modelUpdated', params);
        break;

      case 'citrate_marketplaceSale':
        this.emit('marketplaceSale', params);
        break;

      default:
        this.emit('message', {
          type: 'message',
          data: { method, params },
          timestamp: Date.now()
        });
    }
  }

  /**
   * Start ping timer
   */
  private startPing(): void {
    this.pingTimer = setInterval(() => {
      if (this.isConnected() && this.ws) {
        // Send a ping message (WebSocket standard doesn't have ping method)
        // Using a custom ping message instead
        try {
          this.ws.send(JSON.stringify({ type: 'ping', timestamp: Date.now() }));
        } catch (error) {
          // Ignore ping errors
        }
      }
    }, this.config.pingInterval) as unknown as number;
  }

  /**
   * Stop ping timer
   */
  private stopPing(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      delete (this as any).pingTimer;
    }
  }

  /**
   * Schedule reconnection attempt
   */
  private scheduleReconnect(): void {
    this.reconnectAttempts++;

    this.reconnectTimer = setTimeout(() => {
      if (this.reconnectAttempts <= this.config.reconnectAttempts) {
        this.connect().catch(() => {
          // Reconnection failed, will try again if attempts remain
        });
      }
    }, this.config.reconnectInterval);
  }
}