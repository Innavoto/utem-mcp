import { describe, it, expect } from 'vitest';
import {
  UtemError,
  AuthError,
  ConfigError,
  RateLimitError,
  ApiError,
  formatErrorForMcp,
} from '../../src/core/errors.js';

describe('UtemError', () => {
  it('has code and statusCode', () => {
    const error = new UtemError('test error', 'TEST_CODE', 500);

    expect(error.message).toBe('test error');
    expect(error.code).toBe('TEST_CODE');
    expect(error.statusCode).toBe(500);
    expect(error.name).toBe('UtemError');
    expect(error).toBeInstanceOf(Error);
  });

  it('statusCode is optional', () => {
    const error = new UtemError('no status', 'NO_STATUS');

    expect(error.statusCode).toBeUndefined();
  });
});

describe('AuthError', () => {
  it('defaults to 401 status code', () => {
    const error = new AuthError('unauthorized');

    expect(error.code).toBe('AUTH_ERROR');
    expect(error.statusCode).toBe(401);
    expect(error.name).toBe('AuthError');
    expect(error).toBeInstanceOf(UtemError);
  });
});

describe('ConfigError', () => {
  it('has CONFIG_ERROR code', () => {
    const error = new ConfigError('bad config');

    expect(error.code).toBe('CONFIG_ERROR');
    expect(error.name).toBe('ConfigError');
    expect(error.statusCode).toBeUndefined();
    expect(error).toBeInstanceOf(UtemError);
  });
});

describe('RateLimitError', () => {
  it('stores retryAfterMs and has 429 status', () => {
    const error = new RateLimitError(5000);

    expect(error.retryAfterMs).toBe(5000);
    expect(error.statusCode).toBe(429);
    expect(error.code).toBe('RATE_LIMIT');
    expect(error.name).toBe('RateLimitError');
    expect(error.message).toContain('5000ms');
  });
});

describe('ApiError', () => {
  it('stores responseBody and status code', () => {
    const body = { detail: 'not found', error_code: 'NOT_FOUND' };
    const error = new ApiError('not found', 404, body);

    expect(error.statusCode).toBe(404);
    expect(error.responseBody).toEqual(body);
    expect(error.code).toBe('API_ERROR');
    expect(error.name).toBe('ApiError');
  });

  it('responseBody is optional', () => {
    const error = new ApiError('server error', 500);

    expect(error.responseBody).toBeUndefined();
  });
});

describe('formatErrorForMcp', () => {
  it('formats UtemError with code prefix', () => {
    const error = new UtemError('something broke', 'BROKEN', 500);

    expect(formatErrorForMcp(error)).toBe('[BROKEN] something broke');
  });

  it('formats AuthError', () => {
    const error = new AuthError('token expired');

    expect(formatErrorForMcp(error)).toBe('[AUTH_ERROR] token expired');
  });

  it('formats ConfigError', () => {
    const error = new ConfigError('missing key');

    expect(formatErrorForMcp(error)).toBe('[CONFIG_ERROR] missing key');
  });

  it('formats RateLimitError', () => {
    const error = new RateLimitError(3000);

    expect(formatErrorForMcp(error)).toBe('[RATE_LIMIT] Rate limited. Retry after 3000ms');
  });

  it('formats ApiError', () => {
    const error = new ApiError('not found', 404);

    expect(formatErrorForMcp(error)).toBe('[API_ERROR] not found');
  });

  it('formats plain Error (no code prefix)', () => {
    const error = new Error('plain error');

    expect(formatErrorForMcp(error)).toBe('plain error');
  });

  it('formats non-Error values via String()', () => {
    expect(formatErrorForMcp('string error')).toBe('string error');
    expect(formatErrorForMcp(42)).toBe('42');
    expect(formatErrorForMcp(null)).toBe('null');
  });
});
