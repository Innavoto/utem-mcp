/**
 * Tests for the SSE transport HTTP server.
 *
 * Exercises the real Node `http` server on an ephemeral port (no mocking of
 * `node:http`) with a real `McpServer` instance, so these tests prove an
 * actual client can establish the SSE stream and POST a JSON-RPC message —
 * not just that functions were called.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import {
  startSseServer,
  SSE_PATH,
  MESSAGES_PATH,
  HEALTH_PATH,
  type SseServerHandle,
} from '../../src/transport/sse-server.js';
import type { ServerConfig } from '../../src/types/common.js';

function baseConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    baseUrl: 'https://utem.innavoto.com/api/proxy',
    apiPathPrefix: '',
    authMode: 'api-key',
    apiKey: 'test-key',
    tenantId: '1',
    enabledModules: ['scan-engine'],
    transport: 'sse',
    ssePort: 0, // ephemeral — avoids port collisions between test files
    sseHost: '127.0.0.1',
    logLevel: 'error',
    cacheTtlSeconds: 60,
    rateLimitRpm: 120,
    ...overrides,
  };
}

/**
 * Reads Server-Sent-Events off a fetch Response body until `predicate` matches
 * an event, or timeout. By default the underlying reader is cancelled once the
 * predicate matches (closing the SSE connection) — pass `keepOpen: true` when
 * the test needs the SSE session to stay alive for a follow-up POST.
 */
async function readUntil(
  body: ReadableStream<Uint8Array>,
  predicate: (chunk: string) => boolean,
  opts: { timeoutMs?: number; keepOpen?: boolean } = {},
): Promise<string> {
  const { timeoutMs = 2000, keepOpen = false } = opts;
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    void reader.cancel();
  }, timeoutMs);

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      if (predicate(buffer)) return buffer;
    }
    throw new Error(`SSE stream ended before predicate matched. Buffer: ${buffer}`);
  } finally {
    clearTimeout(timer);
    if (keepOpen && !timedOut) {
      reader.releaseLock();
    } else {
      await reader.cancel().catch(() => undefined);
    }
  }
}

describe('SSE transport', () => {
  let handle: SseServerHandle;
  let server: McpServer;

  beforeEach(() => {
    server = new McpServer({ name: 'utem-mcp-test', version: '0.0.0-test' });
  });

  afterEach(async () => {
    await handle?.close();
  });

  it('starts an HTTP server bound to a real port', async () => {
    handle = await startSseServer(server, baseConfig());

    expect(handle.port).toBeGreaterThan(0);
    expect(handle.httpServer.listening).toBe(true);
    expect(handle.connectionCount()).toBe(0);
  });

  it('serves a health check with the current connection count', async () => {
    handle = await startSseServer(server, baseConfig());

    const res = await fetch(`http://127.0.0.1:${handle.port}${HEALTH_PATH}`);
    expect(res.status).toBe(200);
    const json = (await res.json()) as { status: string; connections: number };
    expect(json.status).toBe('ok');
    expect(json.connections).toBe(0);
  });

  it('establishes an SSE stream on GET /sse and hands back a sessionId', async () => {
    handle = await startSseServer(server, baseConfig());

    const res = await fetch(`http://127.0.0.1:${handle.port}${SSE_PATH}`, {
      headers: { Accept: 'text/event-stream' },
    });

    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    expect(res.body).not.toBeNull();

    const chunk = await readUntil(res.body!, (buf) => buf.includes('event: endpoint'));
    expect(chunk).toMatch(/event: endpoint\ndata: \/messages\?sessionId=[a-f0-9-]+/);
    expect(handle.connectionCount()).toBe(1);
  });

  it('accepts a client JSON-RPC message via POST /messages?sessionId=...', async () => {
    handle = await startSseServer(server, baseConfig());

    const sseRes = await fetch(`http://127.0.0.1:${handle.port}${SSE_PATH}`, {
      headers: { Accept: 'text/event-stream' },
    });
    const endpointChunk = await readUntil(sseRes.body!, (buf) => buf.includes('event: endpoint'), {
      keepOpen: true,
    });
    const match = endpointChunk.match(/data: (\/messages\?sessionId=[a-f0-9-]+)/);
    expect(match).not.toBeNull();
    const relativeEndpoint = match![1];

    const postRes = await fetch(`http://127.0.0.1:${handle.port}${relativeEndpoint}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });

    expect(postRes.status).toBe(202);
  });

  it('rejects POST /messages with an unknown or missing sessionId', async () => {
    handle = await startSseServer(server, baseConfig());

    const res = await fetch(`http://127.0.0.1:${handle.port}${MESSAGES_PATH}?sessionId=does-not-exist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });

    expect(res.status).toBe(400);

    const noSessionRes = await fetch(`http://127.0.0.1:${handle.port}${MESSAGES_PATH}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(noSessionRes.status).toBe(400);
  });

  it('returns 404 for unknown paths', async () => {
    handle = await startSseServer(server, baseConfig());

    const res = await fetch(`http://127.0.0.1:${handle.port}/not-a-real-path`);
    expect(res.status).toBe(404);
  });

  it('drops the transport from the connection count on disconnect', async () => {
    handle = await startSseServer(server, baseConfig());

    const controller = new AbortController();
    const res = await fetch(`http://127.0.0.1:${handle.port}${SSE_PATH}`, {
      headers: { Accept: 'text/event-stream' },
      signal: controller.signal,
    });
    await readUntil(res.body!, (buf) => buf.includes('event: endpoint'));
    expect(handle.connectionCount()).toBe(1);

    controller.abort();

    // Give the server a tick to observe the socket close.
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(handle.connectionCount()).toBe(0);
  });

  it('close() shuts down all transports and the HTTP server, and is idempotent', async () => {
    handle = await startSseServer(server, baseConfig());
    const port = handle.port;

    await fetch(`http://127.0.0.1:${port}${SSE_PATH}`, {
      headers: { Accept: 'text/event-stream' },
    }).then((res) => readUntil(res.body!, (buf) => buf.includes('event: endpoint')));

    expect(handle.connectionCount()).toBe(1);

    await handle.close();
    expect(handle.httpServer.listening).toBe(false);

    await expect(handle.close()).resolves.toBeUndefined();

    await expect(fetch(`http://127.0.0.1:${port}${HEALTH_PATH}`)).rejects.toThrow();
  });

  it('binds to the configured host and port', async () => {
    handle = await startSseServer(server, baseConfig({ ssePort: 0, sseHost: '127.0.0.1' }));
    const address = handle.httpServer.address();
    expect(address).not.toBeNull();
    if (address && typeof address === 'object') {
      expect(address.address).toBe('127.0.0.1');
    }
  });
});
