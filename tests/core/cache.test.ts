import { describe, it, expect, beforeEach, vi } from 'vitest';
import { CacheLayer } from '../../src/core/cache.js';

describe('CacheLayer', () => {
  let cache: CacheLayer;

  beforeEach(() => {
    cache = new CacheLayer(60); // 60 second TTL
  });

  it('get() returns null for missing key', () => {
    expect(cache.get('nonexistent')).toBeNull();
  });

  it('set() then get() returns value', () => {
    cache.set('key1', { data: 'hello' });

    const result = cache.get<{ data: string }>('key1');
    expect(result).toEqual({ data: 'hello' });
  });

  it('expired entries return null', () => {
    // Create cache with 1-second TTL
    const shortCache = new CacheLayer(1);
    shortCache.set('key1', 'value1');

    // Advance time past TTL
    vi.useFakeTimers();
    vi.advanceTimersByTime(2000);

    expect(shortCache.get('key1')).toBeNull();

    vi.useRealTimers();
  });

  it('invalidate() with wildcard pattern removes matching keys', () => {
    cache.set('scan:list:all', [1, 2, 3]);
    cache.set('scan:detail:1', { id: 1 });
    cache.set('exposure:list', [4, 5]);

    cache.invalidate('scan:*');

    expect(cache.get('scan:list:all')).toBeNull();
    expect(cache.get('scan:detail:1')).toBeNull();
    expect(cache.get('exposure:list')).toEqual([4, 5]);
  });

  it('clear() empties cache', () => {
    cache.set('key1', 'value1');
    cache.set('key2', 'value2');
    expect(cache.size).toBe(2);

    cache.clear();

    expect(cache.size).toBe(0);
    expect(cache.get('key1')).toBeNull();
  });

  it('size property reflects number of entries', () => {
    expect(cache.size).toBe(0);

    cache.set('a', 1);
    cache.set('b', 2);
    cache.set('c', 3);

    expect(cache.size).toBe(3);
  });

  it('TTL of 0 disables caching (set is a no-op)', () => {
    const noCache = new CacheLayer(0);

    noCache.set('key1', 'value1');

    expect(noCache.get('key1')).toBeNull();
    expect(noCache.size).toBe(0);
  });
});
