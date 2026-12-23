import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { loadConfig } from '../src/config.js';
import { normalizeIp, startHoneypot } from '../src/server.js';

const setup = async (t, env = {}, options = {}) => {
  const dir = await mkdtemp(join(tmpdir(), 'honeypot-'));
  const logFile = join(dir, 'events.jsonl');
  const honeypot = await startHoneypot(
    loadConfig({
      HONEYPOT_LISTENERS: 'ssh:0,telnet:0,http:0,ftp:0',
      HONEYPOT_LOG_FILE: logFile,
      ...env,
    }),
    options,
  );
  t.after(async () => {
    await honeypot.stop();
    await rm(dir, { recursive: true });
  });
  const port = (name) => honeypot.addresses.find(({ service }) => service === name).port;
  const events = async () => {
    await honeypot.flush();
    return (await readFile(logFile, 'utf8')).split('\n').filter(Boolean).map(JSON.parse);
  };
  const disconnects = async (count) => {
    await waitFor(
      async () => (await events()).filter((e) => e.type === 'disconnect').length >= count,
    );
    return (await events()).filter((e) => e.type === 'disconnect');
  };
  return { honeypot, port, events, disconnects, logFile };
};

/** Connects, sends text, and resolves with everything received once closed. */
const talk = (port, text = '') =>
  new Promise((resolve) => {
    let received = '';
    const socket = connect(port, '127.0.0.1', () => text && socket.write(text, 'latin1'));
    socket.on('data', (chunk) => (received += chunk));
    socket.on('error', () => {});
    socket.on('close', () => resolve(received));
  });

/** The server logs `disconnect` just after the client sees the close. */
const waitFor = async (check) => {
  for (let n = 0; n < 500; n += 1) {
    if (await check()) return;
    await sleep(10);
  }
  assert.fail('condition was never met');
};

test('normalizeIp unwraps mapped IPv4', () => {
  assert.equal(normalizeIp('::ffff:10.0.0.1'), '10.0.0.1');
  assert.equal(normalizeIp('2001:db8::1'), '2001:db8::1');
  assert.equal(normalizeIp(undefined), null);
});

test('logs a full session without the password by default', async (t) => {
  const { port, events, disconnects } = await setup(t);
  await talk(port('ftp'), 'USER bob\r\nPASS secret\r\nQUIT\r\n');
  await disconnects(1);

  const all = await events();
  assert.deepEqual(
    all.map(({ type }) => type),
    ['connection', 'auth_attempt', 'disconnect'],
  );
  assert.equal(all[1].passwordLength, 6);
  assert.equal(all[2].reason, 'completed');
  assert.equal(new Set(all.map(({ session }) => session)).size, 1);
});

/** One way of sending "hunter2" per place a password can turn up. */
const leaks = [
  ['ssh', 'hunter2\r\n'],
  ['telnet', 'root\r\0hunter2\r\0'],
  ['telnet', '\r\nroot\r\nhunter2\r\n'],
  ['ftp', ' PASS hunter2\r\nPASShunter2\r\nUSER a\rPASS hunter2\r\nQUIT\r\n'],
  ['http', 'GET /?pw=hunter2 HTTP/1.1\r\n\r\n'],
  ['http', 'GET /?pw=hunter2 oops HTTP/1.1\r\n\r\n'],
  ['http', `GET / HTTP/1.1\r\nAuthorization: Basic ${btoa('a:hunter2')}\r\n\r\n`],
  ['http', `GET /?pw=hunter2${'a'.repeat(20_000)}`],
  ['ftp', `PASS hunter2${'a'.repeat(20_000)}`],
];

test('no kind of input puts a password in the log by default', async (t) => {
  const { port, logFile, disconnects } = await setup(t, { HONEYPOT_IDLE_MS: '150' });
  for (const [service, text] of leaks) await talk(port(service), text);
  await disconnects(leaks.length);
  const raw = await readFile(logFile, 'utf8');
  assert.equal(raw.includes('hunter2'), false);
  assert.equal(raw.includes(btoa('a:hunter2')), false);
});

test('logs passwords only when asked to', async (t) => {
  const { port, events } = await setup(t, { HONEYPOT_CAPTURE_PASSWORDS: 'true' });
  await talk(port('ftp'), 'USER bob\r\nPASS secret\r\nQUIT\r\n');
  assert.equal((await events())[1].password, 'secret');
});

test('the client gets the whole HTTP reply while it is still sending', async (t) => {
  const { port, disconnects } = await setup(t);
  for (let n = 0; n < 10; n += 1) {
    const socket = connect(port('http'), '127.0.0.1');
    let received = '';
    const errors = [];
    socket.on('data', (chunk) => (received += chunk));
    socket.on('error', (error) => errors.push(error.code));
    socket.write('POST / HTTP/1.1\r\nContent-Length: 4000000\r\n\r\n');
    socket.write('a'.repeat(4_000_000));
    await once(socket, 'close');
    assert.match(received, /401 Unauthorized[\s\S]*<\/html>$/);
    assert.deepEqual(errors, []);
  }
  await disconnects(10);
});

test('a client that never hangs up is still closed after the reply', async (t) => {
  const { honeypot, port, disconnects } = await setup(t);
  const socket = connect({ port: port('http'), host: '127.0.0.1', allowHalfOpen: true });
  t.after(() => socket.destroy());
  socket.on('error', () => {});
  socket.resume();
  socket.write('GET / HTTP/1.1\r\n\r\n');
  const [event] = await disconnects(1);
  assert.equal(event.reason, 'completed');
  assert.equal(honeypot.stats().total, 0);
});

test('drops oversized input and idle clients', async (t) => {
  const { port, disconnects } = await setup(t, { HONEYPOT_IDLE_MS: '80' });
  await talk(port('http'), 'A'.repeat(20_000));
  await talk(port('telnet'), `\xff\xfa${'A'.repeat(20_000)}`);
  await talk(port('telnet'));
  const reasons = (await disconnects(3)).map((e) => e.reason);
  assert.deepEqual(reasons, ['too_much_data', 'too_much_data', 'idle_timeout']);
});

test('a client that drips bytes still hits the session limit', async (t) => {
  const { port, disconnects } = await setup(t, { HONEYPOT_SESSION_MS: '150' });
  const socket = connect(port('http'), '127.0.0.1');
  socket.on('error', () => {});
  const drip = setInterval(() => socket.write('a'), 20);
  t.after(() => clearInterval(drip));
  await once(socket, 'close');
  clearInterval(drip);
  const [event] = await disconnects(1);
  assert.equal(event.reason, 'session_timeout');
});

test('rejects connections over the per-address limit', async (t) => {
  const { honeypot, port, events } = await setup(t, { HONEYPOT_MAX_PER_IP: '1' });
  const first = connect(port('telnet'), '127.0.0.1');
  await once(first, 'data');
  assert.equal(await talk(port('telnet')), '');
  assert.equal(honeypot.stats().rejected, 1);
  assert.equal((await events()).length, 1);
  first.destroy();
});

test('frees every slot after many connections, including resets', async (t) => {
  const { honeypot, port, events } = await setup(t, {
    HONEYPOT_MAX_PER_IP: '1000',
    HONEYPOT_MAX_CONNECTIONS: '1000',
  });
  const services = ['ssh', 'telnet', 'http', 'ftp'];
  await Promise.all(
    Array.from({ length: 200 }, async (_, n) => {
      const socket = connect(port(services[n % 4]), '127.0.0.1');
      socket.on('error', () => {});
      await once(socket, 'connect');
      if (n % 3 === 0) socket.resetAndDestroy();
      else if (n % 3 === 1) {
        socket.write('GET / HTTP/1.1\r\n\r\n');
        socket.resetAndDestroy();
      } else socket.destroy();
    }),
  );
  await waitFor(async () => {
    const all = await events();
    const opened = all.filter((e) => e.type === 'connection').length;
    const closed = all.filter((e) => e.type === 'disconnect').length;
    return opened > 0 && opened === closed && honeypot.stats().total === 0;
  });
  assert.equal(honeypot.stats().addresses, 0);
});

test('connections without an address are logged as null and capped only in total', async (t) => {
  const { honeypot, port, events } = await setup(
    t,
    {
      HONEYPOT_MAX_PER_IP: '1',
      HONEYPOT_MAX_CONNECTIONS: '3',
      HONEYPOT_WEBHOOK_URL: 'https://hooks.test/x',
    },
    { peerAddress: () => undefined, send: () => assert.fail('sent an alert') },
  );
  const clients = [1, 2, 3].map(() => connect(port('telnet'), '127.0.0.1'));
  t.after(() => clients.forEach((socket) => socket.destroy()));
  await Promise.all(clients.map((socket) => once(socket, 'data')));
  assert.equal(await talk(port('telnet')), '');
  assert.deepEqual(honeypot.stats(), { total: 3, rejected: 1, addresses: 0, droppedEvents: 0 });
  assert.deepEqual(
    (await events()).map(({ ip }) => ip),
    [null, null, null],
  );
});

test('clients that reset at once are logged with their address or with null', async (t) => {
  const alerts = [];
  const { honeypot, port, events } = await setup(
    t,
    {
      HONEYPOT_MAX_PER_IP: '1000',
      HONEYPOT_MAX_CONNECTIONS: '1000',
      HONEYPOT_WEBHOOK_URL: 'https://hooks.test/x',
    },
    {
      send: async (_url, { body }) => {
        alerts.push(JSON.parse(body).text);
        return { ok: true };
      },
    },
  );
  await Promise.all(
    Array.from({ length: 100 }, async () => {
      const socket = connect(port('http'), '127.0.0.1');
      socket.on('error', () => {});
      await once(socket, 'connect');
      socket.write('GET');
      socket.resetAndDestroy();
    }),
  );
  const connections = async () => (await events()).filter((e) => e.type === 'connection');
  await waitFor(async () => (await connections()).length === 100 && honeypot.stats().total === 0);

  // Timing decides how many still have an address, so either value is right.
  for (const { ip } of await connections()) assert.ok(ip === '127.0.0.1' || ip === null, ip);
  assert.ok(alerts.every((text) => text.includes('127.0.0.1')));
});

test('stop ends open sessions promptly and logs each one', async (t) => {
  const { honeypot, port, logFile } = await setup(t);
  const clients = ['ssh', 'telnet', 'ftp'].map((name) => {
    const socket = connect({ port: port(name), host: '127.0.0.1', allowHalfOpen: true });
    socket.on('error', () => {});
    return socket;
  });
  t.after(() => clients.forEach((socket) => socket.destroy()));
  await Promise.all(clients.map((socket) => once(socket, 'data')));

  // With the log idle, nothing but stop() itself can make it wait for the last events.
  await honeypot.flush();
  const startedAt = Date.now();
  await honeypot.stop();
  assert.ok(Date.now() - startedAt < 1_000);
  // Read the file directly: stop() itself must have written everything.
  const closed = readFileSync(logFile, 'utf8')
    .split('\n')
    .filter((line) => line.includes('"type":"disconnect"'))
    .map((line) => JSON.parse(line));
  assert.deepEqual(closed.map((e) => e.reason), ['shutdown', 'shutdown', 'shutdown']);
  assert.equal(honeypot.stats().total, 0);
});

test('alerts carry only the address, service and port', async (t) => {
  const bodies = [];
  const { port, honeypot } = await setup(
    t,
    { HONEYPOT_WEBHOOK_URL: 'https://hooks.test/x' },
    {
      send: async (_url, { body }) => {
        bodies.push(JSON.parse(body));
        return { ok: true };
      },
    },
  );
  await talk(port('ftp'), 'USER evil\r\nPASS hunter2\r\nQUIT\r\n');
  await honeypot.stop();
  assert.deepEqual(bodies, [
    { text: `Honeypot hit: 127.0.0.1 connected to ftp on port ${port('ftp')}` },
  ]);
});

test('fails cleanly when a port is taken', async (t) => {
  const { port, logFile } = await setup(t);
  await assert.rejects(
    startHoneypot(
      loadConfig({
        HONEYPOT_LISTENERS: `ssh:0,http:${port('http')}`,
        HONEYPOT_LOG_FILE: `${logFile}.other`,
      }),
    ),
    { code: 'EADDRINUSE' },
  );
});
