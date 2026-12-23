import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loadConfig, parseListeners } from '../src/config.js';

test('config has safe defaults', () => {
  const config = loadConfig({});
  assert.equal(config.host, '127.0.0.1');
  assert.equal(config.capturePasswords, false);
  assert.equal(config.webhookUrl, null);
  assert.equal(config.listeners.length, 4);
});

test('config reads good values', () => {
  const config = loadConfig({
    HONEYPOT_HOST: '::1',
    HONEYPOT_MAX_PER_IP: '3',
    HONEYPOT_CAPTURE_PASSWORDS: 'true',
    HONEYPOT_WEBHOOK_URL: 'http://127.0.0.1:9/hook',
  });
  assert.equal(config.maxPerIp, 3);
  assert.equal(config.capturePasswords, true);
  assert.equal(config.webhookUrl, 'http://127.0.0.1:9/hook');
});

test('listeners may repeat port 0', () => {
  assert.equal(parseListeners('ssh:0, ftp:0,').length, 2);
});

test('config rejects bad values', () => {
  const bad = [
    { HONEYPOT_HOST: 'example.com' },
    { HONEYPOT_LISTENERS: ',' },
    { HONEYPOT_LISTENERS: 'ssh' },
    { HONEYPOT_LISTENERS: 'smtp:25' },
    { HONEYPOT_LISTENERS: 'constructor:25' },
    { HONEYPOT_LISTENERS: 'ssh:99999' },
    { HONEYPOT_LISTENERS: 'ssh:22,ftp:22' },
    { HONEYPOT_MAX_PER_IP: '0' },
    { HONEYPOT_IDLE_MS: '1.5' },
    { HONEYPOT_CAPTURE_PASSWORDS: 'yes' },
    { HONEYPOT_WEBHOOK_URL: 'not a url' },
    { HONEYPOT_WEBHOOK_URL: 'http://example.com/hook' },
  ];
  for (const env of bad) {
    assert.throws(() => loadConfig(env), { code: 'BAD_CONFIG' }, JSON.stringify(env));
  }
});
