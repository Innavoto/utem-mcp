/**
 * Server configuration — loads from environment variables.
 */

import { z } from 'zod';
import type { ServerConfig } from '../types/common.js';
import { ConfigError } from './errors.js';

const ALL_MODULES = [
  'scan-engine',
  'exposure-manager',
  'attack-path',
  'api-security',
  'cloud-assets',
  'compliance',
  'threat-intel',
  'platform-ops',
  'agent-redteam',
  'truetest',
  'certwatch',
  'dataflow',
  'sspm',
  'hackerspoint',
  'stride',
] as const;

const configSchema = z.object({
  baseUrl: z.string().url(),
  apiPathPrefix: z.string(),
  authMode: z.enum(['api-key', 'oauth']),
  apiKey: z.string().optional(),
  oauth: z
    .object({
      clientId: z.string(),
      clientSecret: z.string(),
      tokenUrl: z.string().url(),
      realm: z.string().optional(),
    })
    .optional(),
  tenantId: z.string(),
  serviceJwtSecret: z.string().optional(),
  enabledModules: z.array(z.string()).min(1),
  transport: z.enum(['stdio', 'sse']),
  ssePort: z.number().int().min(0).max(65535),
  sseHost: z.string().min(1),
  logLevel: z.enum(['debug', 'info', 'warn', 'error']),
  cacheTtlSeconds: z.number().int().min(0).max(3600),
  rateLimitRpm: z.number().int().min(1).max(10000),
});

export function loadConfig(): ServerConfig {
  const env = process.env;

  const modulesStr = env.UTEM_MODULES?.trim();
  const enabledModules = modulesStr
    ? modulesStr.split(',').map((m) => m.trim())
    : [...ALL_MODULES];

  const raw: ServerConfig = {
    baseUrl: env.UTEM_BASE_URL || 'https://utem.innavoto.com/api/proxy',
    apiPathPrefix: env.UTEM_API_PATH_PREFIX ?? '',
    authMode: (env.UTEM_AUTH_MODE as ServerConfig['authMode']) || 'api-key',
    apiKey: env.UTEM_API_KEY,
    tenantId: env.UTEM_TENANT_ID || '1',
    serviceJwtSecret: env.UTEM_SERVICE_JWT_SECRET,
    oauth:
      env.UTEM_CLIENT_ID && env.UTEM_CLIENT_SECRET
        ? {
            clientId: env.UTEM_CLIENT_ID,
            clientSecret: env.UTEM_CLIENT_SECRET,
            tokenUrl:
              env.UTEM_TOKEN_URL ||
              `${env.UTEM_BASE_URL || 'https://api.utem.innavoto.com'}/api/v1/auth/login`,
            realm: env.UTEM_OAUTH_REALM,
          }
        : undefined,
    enabledModules,
    transport: (env.UTEM_TRANSPORT as ServerConfig['transport']) || 'stdio',
    ssePort: parseInt(env.UTEM_SSE_PORT || '3100', 10),
    sseHost: env.UTEM_SSE_HOST || '127.0.0.1',
    logLevel: (env.UTEM_LOG_LEVEL as ServerConfig['logLevel']) || 'info',
    cacheTtlSeconds: parseInt(env.UTEM_CACHE_TTL || '60', 10),
    rateLimitRpm: parseInt(env.UTEM_RATE_LIMIT || '120', 10),
  };

  const result = configSchema.safeParse(raw);
  if (!result.success) {
    const issues = result.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`);
    throw new ConfigError(`Invalid configuration:\n${issues.join('\n')}`);
  }

  // Validate auth requirements
  if (raw.authMode === 'api-key' && !raw.apiKey) {
    throw new ConfigError('UTEM_API_KEY is required when auth mode is "api-key"');
  }
  if (raw.authMode === 'oauth' && !raw.oauth) {
    throw new ConfigError(
      'UTEM_CLIENT_ID and UTEM_CLIENT_SECRET are required when auth mode is "oauth"',
    );
  }

  return raw;
}

export { ALL_MODULES };
