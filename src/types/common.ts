/**
 * Common types shared across the UTEM MCP Server.
 */

export type AuthMode = 'api-key' | 'oauth';
export type TransportMode = 'stdio' | 'sse';
export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export type CloudProvider =
  | 'aws'
  | 'gcp'
  | 'azure'
  | 'vmware'
  | 'hyperv'
  | 'openstack'
  | 'nutanix';

export interface OAuthConfig {
  clientId: string;
  clientSecret: string;
  tokenUrl: string;
  realm?: string;
}

export interface ServerConfig {
  baseUrl: string;
  apiPathPrefix: string; // '/api/v1' for direct, '' for proxy
  authMode: AuthMode;
  apiKey?: string;
  oauth?: OAuthConfig;
  tenantId: string;
  serviceJwtSecret?: string;
  enabledModules: string[];
  transport: TransportMode;
  ssePort: number;
  sseHost: string;
  logLevel: LogLevel;
  cacheTtlSeconds: number;
  rateLimitRpm: number;
}

export interface TokenInfo {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface UtemErrorResponse {
  detail: string;
  error_code?: string;
}

export enum JobStatus {
  PENDING = 'pending',
  RUNNING = 'running',
  COMPLETED = 'completed',
  FAILED = 'failed',
  CANCELLED = 'cancelled',
}

export interface Job {
  id: string;
  type: string;
  status: JobStatus;
  progress: number;
  createdAt: Date;
  updatedAt: Date;
  result?: unknown;
  error?: string;
}

export interface CacheEntry<T = unknown> {
  value: T;
  expiresAt: number;
}
