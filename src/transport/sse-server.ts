/**
 * SSE (Server-Sent Events) transport.
 *
 * Starts a plain Node HTTP server exposing:
 *   - GET  /sse       — establishes the SSE stream (server -> client events)
 *   - POST /messages  — client -> server JSON-RPC messages (?sessionId=<id>)
 *   - GET  /health     — liveness probe (connection count)
 *
 * Wraps the MCP SDK's `SSEServerTransport`, which owns the per-connection
 * session bookkeeping (see `@modelcontextprotocol/sdk/server/sse.js`). This
 * module only owns HTTP routing, the session -> transport map, and clean
 * shutdown — mirroring how `StdioServerTransport` is wired in `index.ts`.
 */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ServerConfig } from '../types/common.js';
import { logger } from '../core/logger.js';

export const SSE_PATH = '/sse';
export const MESSAGES_PATH = '/messages';
export const HEALTH_PATH = '/health';

export interface SseServerHandle {
  /** The underlying Node HTTP server (useful for tests / introspection). */
  httpServer: http.Server;
  /** The actual bound port (resolves ephemeral port 0 to its real value). */
  port: number;
  /** Number of currently connected SSE clients. */
  connectionCount: () => number;
  /** Closes all active SSE transports, then the HTTP server. Idempotent. */
  close: () => Promise<void>;
}

/**
 * Starts the SSE transport HTTP server and wires it to `server`.
 *
 * Each GET /sse request opens one long-lived SSE stream backed by its own
 * `SSEServerTransport` + MCP server connection (one session per client).
 * POST /messages carries the client's JSON-RPC requests, routed to the
 * right transport via the `sessionId` query parameter that the SDK hands
 * back on the initial `endpoint` SSE event.
 */
export async function startSseServer(
  server: McpServer,
  config: ServerConfig,
): Promise<SseServerHandle> {
  const transports = new Map<string, SSEServerTransport>();

  const httpServer = http.createServer((req, res) => {
    handleRequest(server, transports, req, res).catch((error: unknown) => {
      logger.error('SSE request handling failed', {
        error: error instanceof Error ? error.message : String(error),
      });
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
      }
      if (!res.writableEnded) {
        res.end('Internal server error');
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => reject(error);
    httpServer.once('error', onError);
    httpServer.listen(config.ssePort, config.sseHost, () => {
      httpServer.removeListener('error', onError);
      resolve();
    });
  });

  const address = httpServer.address() as AddressInfo;

  logger.info('SSE transport listening', {
    host: config.sseHost,
    port: address.port,
    ssePath: SSE_PATH,
    messagesPath: MESSAGES_PATH,
  });

  let closed = false;

  return {
    httpServer,
    port: address.port,
    connectionCount: () => transports.size,
    close: async () => {
      if (closed) return;
      closed = true;

      await Promise.all(
        Array.from(transports.values()).map((transport) =>
          transport.close().catch((error: unknown) => {
            logger.warn('Error closing SSE transport', {
              sessionId: transport.sessionId,
              error: error instanceof Error ? error.message : String(error),
            });
          }),
        ),
      );
      transports.clear();

      await new Promise<void>((resolve, reject) => {
        httpServer.close((error) => (error ? reject(error) : resolve()));
      });

      logger.info('SSE transport closed');
    },
  };
}

async function handleRequest(
  server: McpServer,
  transports: Map<string, SSEServerTransport>,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);

  if (req.method === 'GET' && url.pathname === SSE_PATH) {
    const transport = new SSEServerTransport(MESSAGES_PATH, res);
    transports.set(transport.sessionId, transport);

    transport.onclose = (): void => {
      transports.delete(transport.sessionId);
      logger.info('SSE client disconnected', { sessionId: transport.sessionId });
    };
    transport.onerror = (error: Error): void => {
      logger.error('SSE transport error', {
        sessionId: transport.sessionId,
        error: error.message,
      });
    };

    await server.connect(transport);
    logger.info('SSE client connected', {
      sessionId: transport.sessionId,
      connections: transports.size,
    });
    return;
  }

  if (req.method === 'POST' && url.pathname === MESSAGES_PATH) {
    const sessionId = url.searchParams.get('sessionId');
    const transport = sessionId ? transports.get(sessionId) : undefined;

    if (!transport) {
      logger.warn('SSE message for unknown session', { sessionId });
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Unknown or missing sessionId');
      return;
    }

    await transport.handlePostMessage(req, res);
    return;
  }

  if (req.method === 'GET' && url.pathname === HEALTH_PATH) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', connections: transports.size }));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
}
