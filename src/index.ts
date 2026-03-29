#!/usr/bin/env node

/**
 * UTEM MCP Server — Entry Point
 *
 * Unified Threat Exposure Management for Claude.
 * Exposes ~100 security tools via the Model Context Protocol.
 */

import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { loadConfig } from './core/config.js';
import { setLogLevel, logger } from './core/logger.js';
import { createServer } from './server.js';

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

  if (config.transport === 'stdio') {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    logger.info('UTEM MCP Server running on stdio');
  } else {
    // SSE transport — future implementation
    logger.error('SSE transport not yet implemented, falling back to stdio');
    const transport = new StdioServerTransport();
    await server.connect(transport);
  }
}

main().catch((error) => {
  console.error('Fatal error:', error);
  process.exit(1);
});
