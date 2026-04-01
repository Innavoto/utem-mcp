import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { loadConfig, ALL_MODULES } from '../../src/core/config.js';
import { ConfigError } from '../../src/core/errors.js';

describe('loadConfig', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    // Clone env so we can mutate freely
    process.env = { ...originalEnv };
    // Clear all UTEM_ vars
    for (const key of Object.keys(process.env)) {
      if (key.startsWith('UTEM_')) delete process.env[key];
    }
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it('loads from env vars correctly', () => {
    process.env.UTEM_BASE_URL = 'https://custom.example.com';
    process.env.UTEM_API_KEY = 'test-key-123';
    process.env.UTEM_AUTH_MODE = 'api-key';
    process.env.UTEM_LOG_LEVEL = 'debug';
    process.env.UTEM_CACHE_TTL = '120';
    process.env.UTEM_RATE_LIMIT = '60';

    const config = loadConfig();

    expect(config.baseUrl).toBe('https://custom.example.com');
    expect(config.apiKey).toBe('test-key-123');
    expect(config.authMode).toBe('api-key');
    expect(config.logLevel).toBe('debug');
    expect(config.cacheTtlSeconds).toBe(120);
    expect(config.rateLimitRpm).toBe(60);
  });

  it('uses defaults for base URL, log level, cache TTL, and rate limit', () => {
    process.env.UTEM_API_KEY = 'test-key';

    const config = loadConfig();

    expect(config.baseUrl).toBe('https://utem.innavoto.com/api/proxy');
    expect(config.logLevel).toBe('info');
    expect(config.cacheTtlSeconds).toBe(60);
    expect(config.rateLimitRpm).toBe(120);
    expect(config.transport).toBe('stdio');
  });

  it('throws ConfigError when API key missing in api-key mode', () => {
    process.env.UTEM_AUTH_MODE = 'api-key';
    // No UTEM_API_KEY set

    expect(() => loadConfig()).toThrow(ConfigError);
    expect(() => loadConfig()).toThrow('UTEM_API_KEY is required');
  });

  it('throws ConfigError when OAuth creds missing in oauth mode', () => {
    process.env.UTEM_AUTH_MODE = 'oauth';
    // No UTEM_CLIENT_ID or UTEM_CLIENT_SECRET set

    expect(() => loadConfig()).toThrow(ConfigError);
    expect(() => loadConfig()).toThrow('UTEM_CLIENT_ID and UTEM_CLIENT_SECRET are required');
  });

  it('parses UTEM_MODULES comma-separated list', () => {
    process.env.UTEM_API_KEY = 'test-key';
    process.env.UTEM_MODULES = 'scan-engine, compliance, threat-intel';

    const config = loadConfig();

    expect(config.enabledModules).toEqual(['scan-engine', 'compliance', 'threat-intel']);
  });

  it('defaults to all modules when UTEM_MODULES not set', () => {
    process.env.UTEM_API_KEY = 'test-key';

    const config = loadConfig();

    expect(config.enabledModules).toEqual([...ALL_MODULES]);
    expect(config.enabledModules).toHaveLength(ALL_MODULES.length);
  });

  it('validates base URL format (rejects non-URL)', () => {
    process.env.UTEM_API_KEY = 'test-key';
    process.env.UTEM_BASE_URL = 'not-a-url';

    expect(() => loadConfig()).toThrow(ConfigError);
    expect(() => loadConfig()).toThrow('Invalid configuration');
  });

  it('accepts valid OAuth configuration', () => {
    process.env.UTEM_AUTH_MODE = 'oauth';
    process.env.UTEM_CLIENT_ID = 'client-123';
    process.env.UTEM_CLIENT_SECRET = 'secret-456';
    process.env.UTEM_TOKEN_URL = 'https://auth.example.com/token';

    const config = loadConfig();

    expect(config.authMode).toBe('oauth');
    expect(config.oauth).toEqual({
      clientId: 'client-123',
      clientSecret: 'secret-456',
      tokenUrl: 'https://auth.example.com/token',
      realm: undefined,
    });
  });
});
