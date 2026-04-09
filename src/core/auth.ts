/**
 * AuthManager — handles API Key, Service Token, and OAuth/JWT authentication.
 */

import axios from 'axios';
import crypto from 'node:crypto';
import type { ServerConfig, TokenInfo } from '../types/common.js';
import { AuthError } from './errors.js';
import { logger } from './logger.js';

const TOKEN_REFRESH_BUFFER_MS = 30_000; // Refresh 30s before expiry

/** Generate a signed service JWT using HMAC-SHA256 (matches UTEM ServiceAuthMiddleware). */
function generateServiceToken(secret: string, serviceName: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({
    sub: process.env.UTEM_SERVICE_USER_ID || '65897',
    type: 'access',
    service: serviceName,
    iat: now,
    exp: now + 3600,
    realm_access: { roles: ['admin', 'service'] },
  })).toString('base64url');
  const signature = crypto.createHmac('sha256', secret)
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${signature}`;
}

export class AuthManager {
  private tokenInfo: TokenInfo | null = null;
  private refreshing: Promise<void> | null = null;
  private serviceToken: string | null = null;

  constructor(private config: ServerConfig) {
    // Pre-generate service token if secret is available
    if (config.serviceJwtSecret) {
      this.serviceToken = generateServiceToken(config.serviceJwtSecret, 'utem-mcp');
      logger.info('Service JWT token generated for inter-service auth');
      process.stderr.write(`[UTEM-MCP] Service token generated (${this.serviceToken.length} chars)\n`);
    } else {
      process.stderr.write(`[UTEM-MCP] WARNING: No serviceJwtSecret — APM/SSPM tools will fail\n`);
    }
  }

  async getHeaders(): Promise<Record<string, string>> {
    const headers: Record<string, string> = {};

    // Always include service token if available (for APM, CVE Scanner, etc.)
    if (this.serviceToken) {
      headers['X-Service-Token'] = this.serviceToken;
    }

    if (this.config.authMode === 'api-key') {
      if (!this.config.apiKey) throw new AuthError('API key not configured');
      headers['X-API-Key'] = this.config.apiKey;
      process.stderr.write(`[UTEM-MCP] Headers: ${Object.keys(headers).join(', ')}\n`);
      return headers;
    }

    // OAuth mode
    await this.ensureValidToken();
    if (!this.tokenInfo) throw new AuthError('Failed to obtain access token');
    return { Authorization: `Bearer ${this.tokenInfo.accessToken}` };
  }

  private async ensureValidToken(): Promise<void> {
    if (this.tokenInfo && Date.now() < this.tokenInfo.expiresAt - TOKEN_REFRESH_BUFFER_MS) {
      return; // Token still valid
    }

    // If already refreshing, wait for that to finish
    if (this.refreshing) {
      await this.refreshing;
      return;
    }

    if (this.tokenInfo?.refreshToken) {
      this.refreshing = this.refreshToken();
    } else {
      this.refreshing = this.authenticate();
    }

    try {
      await this.refreshing;
    } finally {
      this.refreshing = null;
    }
  }

  private async authenticate(): Promise<void> {
    const oauth = this.config.oauth;
    if (!oauth) throw new AuthError('OAuth configuration missing');

    logger.debug('Authenticating with OAuth', { tokenUrl: oauth.tokenUrl });

    try {
      const response = await axios.post(oauth.tokenUrl, {
        client_id: oauth.clientId,
        client_secret: oauth.clientSecret,
        grant_type: 'client_credentials',
        ...(oauth.realm && { realm: oauth.realm }),
      });

      const { access_token, refresh_token, expires_in } = response.data;
      this.tokenInfo = {
        accessToken: access_token,
        refreshToken: refresh_token,
        expiresAt: Date.now() + (expires_in || 3600) * 1000,
      };

      logger.info('OAuth authentication successful');
    } catch (error) {
      const msg =
        error instanceof Error ? error.message : 'Unknown authentication error';
      throw new AuthError(`OAuth authentication failed: ${msg}`);
    }
  }

  private async refreshToken(): Promise<void> {
    const oauth = this.config.oauth;
    if (!oauth || !this.tokenInfo?.refreshToken) {
      return this.authenticate();
    }

    logger.debug('Refreshing OAuth token');

    try {
      const response = await axios.post(oauth.tokenUrl, {
        grant_type: 'refresh_token',
        refresh_token: this.tokenInfo.refreshToken,
        client_id: oauth.clientId,
      });

      const { access_token, refresh_token, expires_in } = response.data;
      this.tokenInfo = {
        accessToken: access_token,
        refreshToken: refresh_token || this.tokenInfo.refreshToken,
        expiresAt: Date.now() + (expires_in || 3600) * 1000,
      };

      logger.debug('Token refreshed successfully');
    } catch {
      logger.warn('Token refresh failed, re-authenticating');
      this.tokenInfo = null;
      return this.authenticate();
    }
  }
}
