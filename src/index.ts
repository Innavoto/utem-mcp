#!/usr/bin/env node

/**
 * UTEM MCP Server — Entry Point
 *
 * Unified Threat Exposure Management for Claude.
 * Exposes 146 security tools via the Model Context Protocol.
 */

import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { loadConfig } from './core/config.js';
import { setLogLevel, logger } from './core/logger.js';
import { createServer } from './server.js';
import { startSseServer, type SseServerHandle } from './transport/sse-server.js';

async function main(): Promise<void> {
  const config = loadConfig();
  setLogLevel(config.logLevel);

  logger.info('Starting UTEM MCP Server', {
    baseUrl: config.baseUrl,
    authMode: config.authMode,
    transport: config.transport,
    modules: config.enabledModules,
  });

  const server = createServer(config);

  if (config.transport === 'sse') {
    const sse = await startSseServer(server, config);
    logger.info('UTEM MCP Server running on SSE', {
      host: config.sseHost,
      port: sse.port,
    });
    registerShutdownHandlers(sse);
  } else {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    logger.info('UTEM MCP Server running on stdio');
  }
}

function registerShutdownHandlers(sse: SseServerHandle): void {
  let shuttingDown = false;

  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;

    logger.info('Shutting down SSE transport', { signal });
    sse
      .close()
      .catch((error: unknown) => {
        logger.error('Error during SSE shutdown', {
          error: error instanceof Error ? error.message : String(error),
        });
      })
      .finally(() => process.exit(0));
  };

  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

main().catch((error) => {
  console.error('Fatal error:', error);
  process.exit(1);
});
