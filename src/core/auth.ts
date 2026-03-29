/**
 * AuthManager — handles API Key and OAuth/JWT authentication.
 */

import axios from 'axios';
import type { ServerConfig, TokenInfo } from '../types/common.js';
import { AuthError } from './errors.js';
import { logger } from './logger.js';

const TOKEN_REFRESH_BUFFER_MS = 30_000; // Refresh 30s before expiry

export class AuthManager {
  private tokenInfo: TokenInfo | null = null;
  private refreshing: Promise<void> | null = null;

  constructor(private config: ServerConfig) {}

  async getHeaders(): Promise<Record<string, string>> {
    if (this.config.authMode === 'api-key') {
      if (!this.config.apiKey) throw new AuthError('API key not configured');
      return { Authorization: `Bearer ${this.config.apiKey}` };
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
