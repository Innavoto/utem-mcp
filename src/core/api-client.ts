/**
 * UtemApiClient — HTTP client with auth, caching, rate limiting, and retry.
 */

import axios, { type AxiosInstance, type AxiosRequestConfig } from 'axios';
import type { ServerConfig } from '../types/common.js';
import { AuthManager } from './auth.js';
import { CacheLayer } from './cache.js';
import { RateLimiter } from './rate-limiter.js';
import { ApiError, AuthError } from './errors.js';
import { logger } from './logger.js';

const MAX_RETRIES = 3;
const RETRY_BASE_MS = 1000;

export class UtemApiClient {
  private http: AxiosInstance;
  private auth: AuthManager;
  private cache: CacheLayer;
  private rateLimiter: RateLimiter;
  private apiPathPrefix: string;
  private config: ServerConfig;

  constructor(config: ServerConfig) {
    this.config = config;
    this.auth = new AuthManager(config);
    this.cache = new CacheLayer(config.cacheTtlSeconds);
    this.rateLimiter = new RateLimiter(config.rateLimitRpm);
    this.apiPathPrefix = config.apiPathPrefix;

    this.http = axios.create({
      baseURL: config.baseUrl,
      timeout: 30_000,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  /** Rewrite /api/v1/... paths to use the configured prefix. */
  private rewritePath(path: string): string {
    // Modules use /api/v1/scans, /api/v1/compliance/*, etc.
    // For proxy mode (prefix=''), strip /api/v1 → /scans
    // For direct mode (prefix='/api/v1'), keep as-is
    if (path.startsWith('/api/v1/')) {
      return this.apiPathPrefix + path.slice(7); // strip '/api/v1'
    }
    return this.apiPathPrefix + path;
  }

  async get<T>(path: string, params?: Record<string, unknown>): Promise<T> {
    const url = this.rewritePath(path);
    const cacheKey = `GET:${url}:${JSON.stringify(params || {})}`;
    const cached = this.cache.get<T>(cacheKey);
    if (cached !== null) {
      logger.debug('Cache hit', { path: url });
      return cached;
    }

    const result = await this.request<T>({ method: 'GET', url, params });
    this.cache.set(cacheKey, result);
    return result;
  }

  async post<T>(path: string, data?: unknown): Promise<T> {
    const url = this.rewritePath(path);
    this.cache.invalidate(`GET:${url}*`);
    return this.request<T>({ method: 'POST', url, data });
  }

  async put<T>(path: string, data?: unknown): Promise<T> {
    const url = this.rewritePath(path);
    this.cache.invalidate(`GET:${url}*`);
    return this.request<T>({ method: 'PUT', url, data });
  }

  async delete(path: string): Promise<void> {
    const url = this.rewritePath(path);
    this.cache.invalidate(`GET:${url}*`);
    await this.request<void>({ method: 'DELETE', url });
  }

  async patch<T>(path: string, data?: unknown): Promise<T> {
    const url = this.rewritePath(path);
    this.cache.invalidate(`GET:${url}*`);
    return this.request<T>({ method: 'PATCH', url, data });
  }

  private async request<T>(config: AxiosRequestConfig, attempt = 1): Promise<T> {
    await this.rateLimiter.acquire();

    try {
      const headers = await this.auth.getHeaders();
      const tenantHeaders: Record<string, string> = {};
      if (this.config.tenantId) {
        tenantHeaders['X-Tenant-ID'] = this.config.tenantId;
      }
      const response = await this.http.request<T>({
        ...config,
        headers: { ...config.headers, ...headers, ...tenantHeaders },
      });
      return response.data;
    } catch (error) {
      if (!axios.isAxiosError(error)) throw error;

      const status = error.response?.status;

      // 401: try re-auth once
      if (status === 401 && attempt === 1) {
        logger.warn('Got 401, re-authenticating');
        this.auth = new AuthManager(this.config);
        return this.request<T>(config, attempt + 1);
      }

      // 429: rate limited
      if (status === 429) {
        const retryAfter = parseInt(
          error.response?.headers?.['retry-after'] || '5',
          10,
        );
        logger.warn('Rate limited, waiting', { retryAfterSec: retryAfter });
        await new Promise((r) => setTimeout(r, retryAfter * 1000));
        return this.request<T>(config, attempt + 1);
      }

      // 5xx: retry with backoff
      if (status && status >= 500 && attempt <= MAX_RETRIES) {
        const delay = RETRY_BASE_MS * Math.pow(2, attempt - 1);
        logger.warn('Server error, retrying', { status, attempt, delayMs: delay });
        await new Promise((r) => setTimeout(r, delay));
        return this.request<T>(config, attempt + 1);
      }

      // Build error message — always produce a readable string
      let detail: string;
      const data = error.response?.data;
      if (data && typeof data === 'object' && 'detail' in data) {
        const rawDetail = (data as { detail: unknown }).detail;
        detail = typeof rawDetail === 'string'
          ? rawDetail
          : JSON.stringify(rawDetail);
      } else if (data && typeof data === 'object') {
        detail = JSON.stringify(data);
      } else if (typeof data === 'string') {
        detail = data;
      } else {
        detail = error.message;
      }

      if (status === 401) throw new AuthError(detail);
      throw new ApiError(detail, status || 0, data);
    }
  }

  clearCache(): void {
    this.cache.clear();
  }
}
