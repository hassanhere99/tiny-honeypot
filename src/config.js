import { isIP } from 'node:net';
import { SERVICES } from './services.js';

const fail = (message) => {
  throw Object.assign(new Error(message), { code: 'BAD_CONFIG' });
};

const integer = (env, key, fallback, { min, max }) => {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    fail(`${key} must be a whole number from ${min} to ${max}, got "${raw}"`);
  }
  return value;
};

const boolean = (env, key, fallback) => {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  return fail(`${key} must be "true" or "false", got "${raw}"`);
};

/** "ssh:2222,http:8080" -> [{ service: 'ssh', port: 2222 }, ...] */
export const parseListeners = (text) => {
  const listeners = text
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const match = /^([a-z]+):(\d{1,5})$/.exec(part);
      if (!match) return fail(`Bad listener "${part}", expected service:port`);
      const [, service, portText] = match;
      const port = Number(portText);
      if (!Object.hasOwn(SERVICES, service)) {
        fail(`Unknown service "${service}", choose from ${Object.keys(SERVICES).join(', ')}`);
      }
      if (port > 65535) fail(`Port out of range in "${part}"`);
      return { service, port };
    });

  if (listeners.length === 0) fail('HONEYPOT_LISTENERS is empty');
  // Port 0 means "any free port", so it may repeat.
  const fixed = listeners.map(({ port }) => port).filter((port) => port !== 0);
  if (new Set(fixed).size !== fixed.length) fail('Two listeners share a port');
  return listeners;
};

const webhook = (raw) => {
  if (!raw) return null;
  if (!URL.canParse(raw)) fail('HONEYPOT_WEBHOOK_URL is not a valid URL');
  const url = new URL(raw);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    fail('HONEYPOT_WEBHOOK_URL must use https');
  }
  return url.href;
};

export const loadConfig = (env = process.env) => {
  const host = env.HONEYPOT_HOST || '127.0.0.1';
  if (!isIP(host)) fail(`HONEYPOT_HOST must be an IP address, got "${host}"`);

  return Object.freeze({
    host,
    listeners: parseListeners(
      env.HONEYPOT_LISTENERS || 'ssh:2222,telnet:2323,http:8080,ftp:2121',
    ),
    logFile: env.HONEYPOT_LOG_FILE || './data/events.jsonl',
    logMaxBytes: integer(env, 'HONEYPOT_LOG_MAX_BYTES', 10_000_000, { min: 1_000, max: 1e9 }),
    logMaxFiles: integer(env, 'HONEYPOT_LOG_MAX_FILES', 5, { min: 1, max: 100 }),
    maxConnections: integer(env, 'HONEYPOT_MAX_CONNECTIONS', 200, { min: 1, max: 10_000 }),
    maxPerIp: integer(env, 'HONEYPOT_MAX_PER_IP', 10, { min: 1, max: 10_000 }),
    idleMs: integer(env, 'HONEYPOT_IDLE_MS', 10_000, { min: 50, max: 600_000 }),
    sessionMs: integer(env, 'HONEYPOT_SESSION_MS', 30_000, { min: 50, max: 600_000 }),
    capturePasswords: boolean(env, 'HONEYPOT_CAPTURE_PASSWORDS', false),
    webhookUrl: webhook(env.HONEYPOT_WEBHOOK_URL),
    alertCooldownMs: integer(env, 'HONEYPOT_ALERT_COOLDOWN_MS', 300_000, { min: 0, max: 864e5 }),
  });
};
