import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { createAlerter } from '../src/alerts.js';

const hit = (ip) => ({ ip, service: 'ssh', port: 22 });

test('alerter sends once per address per cooldown and survives failures', async () => {
  let clock = 0;
  const sent = [];
  const errors = [];
  const alerter = createAlerter({
    url: 'https://hooks.test/x',
    cooldownMs: 100,
    now: () => clock,
    send: async (_url, options) => {
      sent.push(JSON.parse(options.body));
      return { ok: sent.length !== 2, status: 500 };
    },
    onError: (error) => errors.push(error.message),
  });
  alerter.notify(hit('1.1.1.1'));
  alerter.notify(hit('1.1.1.1'));
  clock = 100;
  alerter.notify(hit('1.1.1.1'));
  await alerter.flush();
  assert.deepEqual(sent, Array(2).fill({ text: 'Honeypot hit: 1.1.1.1 connected to ssh on port 22' }));
  assert.deepEqual(errors, ['Webhook answered 500']);
});

test('alerter limits requests in flight and does not lose the skipped address', async () => {
  const waiting = [];
  const alerter = createAlerter({
    url: 'https://hooks.test/x',
    cooldownMs: 1_000,
    send: () => new Promise((resolve) => waiting.push(resolve)),
  });
  for (let n = 0; n < 50; n += 1) alerter.notify(hit(`10.0.0.${n}`));
  assert.equal(waiting.length, 20);
  waiting.forEach((resolve) => resolve({ ok: true }));
  await alerter.flush();
  alerter.notify(hit('10.0.0.49'));
  assert.equal(waiting.length, 21);
  waiting.at(-1)({ ok: true });
  await alerter.flush();
});

test('alerter posts to a real local webhook', async (t) => {
  const bodies = [];
  const server = createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      bodies.push(body);
      response.end('ok');
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const errors = [];
  const alerter = createAlerter({
    url: `http://127.0.0.1:${server.address().port}/`,
    cooldownMs: 0,
    onError: (error) => errors.push(error),
  });
  alerter.notify(hit('1.1.1.1'));
  await alerter.flush();
  assert.equal(bodies.length, 1);
  assert.deepEqual(errors, []);
});

test('alerter sends nothing for an unknown address', async () => {
  const alerter = createAlerter({
    url: 'https://hooks.test/x',
    cooldownMs: 1_000,
    send: () => assert.fail('sent'),
    onError: (error) => assert.fail(error),
  });
  alerter.notify(hit(null));
  await alerter.flush();
});

test('alerter without a URL does nothing', async () => {
  const alerter = createAlerter({ url: null, cooldownMs: 0, send: () => assert.fail('sent') });
  alerter.notify(hit('1.1.1.1'));
  await alerter.flush();
});
