import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLimiter } from '../src/limits.js';

test('limiter enforces both caps and releases only once', () => {
  const limiter = createLimiter({ maxConnections: 2, maxPerIp: 1 });
  const release = limiter.acquire('a');
  assert.equal(limiter.acquire('a'), null);
  const other = limiter.acquire('b');
  assert.equal(limiter.acquire('c'), null);
  release();
  release();
  assert.deepEqual(limiter.snapshot(), { total: 1, rejected: 2, addresses: 1 });
  other();
  assert.deepEqual(limiter.snapshot(), { total: 0, rejected: 2, addresses: 0 });
});

test('limiter counts several connections from one address', () => {
  const limiter = createLimiter({ maxConnections: 5, maxPerIp: 2 });
  const releases = [limiter.acquire('a'), limiter.acquire('a')];
  releases[0]();
  assert.deepEqual(limiter.snapshot(), { total: 1, rejected: 0, addresses: 1 });
  releases[1]();
  assert.deepEqual(limiter.snapshot(), { total: 0, rejected: 0, addresses: 0 });
});

test('limiter caps unknown addresses only by the total', () => {
  const limiter = createLimiter({ maxConnections: 3, maxPerIp: 1 });
  const releases = [limiter.acquire(null), limiter.acquire(null), limiter.acquire(null)];
  assert.ok(releases.every(Boolean));
  assert.equal(limiter.acquire(null), null);
  assert.deepEqual(limiter.snapshot(), { total: 3, rejected: 1, addresses: 0 });
  for (const release of releases) release();
  assert.deepEqual(limiter.snapshot(), { total: 0, rejected: 1, addresses: 0 });
});
