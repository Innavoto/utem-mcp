/**
 * Custom error classes for the UTEM MCP Server.
 */

export class UtemError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode?: number,
  ) {
    super(message);
    this.name = 'UtemError';
  }
}

export class AuthError extends UtemError {
  constructor(message: string) {
    super(message, 'AUTH_ERROR', 401);
    this.name = 'AuthError';
  }
}

export class ConfigError extends UtemError {
  constructor(message: string) {
    super(message, 'CONFIG_ERROR');
    this.name = 'ConfigError';
  }
}

export class RateLimitError extends UtemError {
  constructor(public readonly retryAfterMs: number) {
    super(`Rate limited. Retry after ${retryAfterMs}ms`, 'RATE_LIMIT', 429);
    this.name = 'RateLimitError';
  }
}

export class ApiError extends UtemError {
  constructor(
    message: string,
    statusCode: number,
    public readonly responseBody?: unknown,
  ) {
    super(message, 'API_ERROR', statusCode);
    this.name = 'ApiError';
  }
}

export function formatErrorForMcp(error: unknown): string {
  if (error instanceof UtemError) {
    return `[${error.code}] ${error.message}`;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}
