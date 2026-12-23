import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MAX_LINES, SERVICES, clean, redact } from '../src/services.js';

/** Feeds chunks through a service the way the server does. */
const run = (name, chunks) =>
  chunks.reduce(
    (acc, chunk) => {
      if (acc.close) return acc;
      const result = SERVICES[name].step(acc.state, chunk);
      return {
        state: result.state,
        reply: acc.reply + (result.reply ?? ''),
        events: [...acc.events, ...(result.events ?? [])],
        close: result.close ?? false,
      };
    },
    { state: SERVICES[name].initial, reply: '', events: [], close: false },
  );

const logins = (events) =>
  events
    .filter(({ type }) => type === 'auth_attempt')
    .map(({ username, password }) => [username, password]);

/** What would be stored with password capture off. */
const stored = (events) => JSON.stringify(events.map(redact));

test('clean escapes control characters and limits length', () => {
  assert.equal(clean('\x1b[31mred\n'), '\\x1b[31mred\\x0a');
  assert.equal(clean('a'.repeat(999)).length, 256);
});

test('redact removes both secret fields and nothing else', () => {
  assert.deepEqual(redact({ type: 't', password: 'p', raw: 'r', passwordLength: 1 }), {
    type: 't',
    passwordLength: 1,
  });
});

test('ssh records the client banner and closes', () => {
  const { events, close } = run('ssh', ['SSH-2.0-', 'Go\r\n']);
  assert.equal(events[0].banner, 'SSH-2.0-Go');
  assert.equal(close, true);
});

test('ssh does not store a line that is not an SSH banner', () => {
  const { events } = run('ssh', ['PASS hunter2\r\n']);
  assert.equal(events[0].banner, null);
  assert.equal(events[0].lineLength, 12);
  assert.equal(stored(events).includes('hunter2'), false);
});

test('telnet handles split input, negotiation bytes and three attempts', () => {
  const { events, close } = run('telnet', [
    '\xff\xfd\x01ro',
    'ot\r\nhunter2\r\n',
    'admin\r\nadmin\r\n',
    'x\r\ny\r\n',
  ]);
  assert.deepEqual(logins(events), [
    ['root', 'hunter2'],
    ['admin', 'admin'],
    ['x', 'y'],
  ]);
  assert.equal(close, true);
});

const lineEndings = {
  'CR NUL': ['root\r\0hunter2\r\0admin\r\0pw\r\0'],
  'bare CR': ['root\rhunter2\radmin\rpw\r'],
  'CR LF split across packets': ['root\r', '\nhunter2\r', '\nadmin\r', '\npw\r', '\n'],
  'CR NUL split across packets': ['root\r', '\0hunter2\r', '\0admin\r', '\0pw\r'],
  'negotiation between CR and LF': ['root\r', '\xff\xfd\x01', '\nhunter2\r\nadmin\r\npw\r\n'],
  'one byte per packet': [...'root\r\nhunter2\r\nadmin\r\npw\r\n'],
  // A window-size report whose width and height are CR and LF.
  'subnegotiation full of line breaks': [
    '\xff\xfa\x1f\x00\r\x00\n\xff\xf0root\r\nhunter2\r\nadmin\r\npw\r\n',
  ],
  'negotiation split byte by byte': [
    ...'\xff\xfa\x1f\x00\n\x00\r\xff\xf0\xff\xfb\x01root\r\nhunter2\r\nadmin\r\npw\r\n',
  ],
};

for (const [name, chunks] of Object.entries(lineEndings)) {
  test(`telnet keeps names and passwords apart: ${name}`, () => {
    assert.deepEqual(logins(run('telnet', chunks).events), [
      ['root', 'hunter2'],
      ['admin', 'pw'],
    ]);
  });
}

test('telnet ignores empty names, so a password is never taken for a name', () => {
  const { events, reply } = run('telnet', ['\r\n\r\nroot\r\nhunter2\r\n']);
  assert.deepEqual(logins(events), [['root', 'hunter2']]);
  assert.match(reply, /^login: login: Password: /);
});

test('telnet keeps an escaped 0xFF byte and holds an unfinished sequence', () => {
  assert.deepEqual(logins(run('telnet', ['a\xff\xffb\r\nc\r\n']).events), [['a\\xffb', 'c']]);
  assert.equal(run('telnet', ['\xff\xfa\x1f']).state.pending, '\xff\xfa\x1f');
});

test('ftp records logins and known commands', () => {
  const { events, reply, close } = run('ftp', ['SYST\r\nUSER bob\r\nPASS a b\r\nQUIT\r\n']);
  assert.equal(events[0].command, 'SYST');
  assert.deepEqual(logins(events), [['bob', 'a b']]);
  assert.match(reply, /221 Goodbye/);
  assert.equal(close, true);
});

test('ftp closes after three wrong passwords', () => {
  const { events, close } = run('ftp', ['PASS a\r\nPASS b\r\nPASS c\r\nPASS d\r\n']);
  assert.equal(events.length, 3);
  assert.equal(close, true);
});

const oddPasswords = [
  ' PASS hunter2\r\n',
  'PASShunter2\r\n',
  'PAS hunter2\r\n',
  'P\x00ASS hunter2\r\n',
  '\xff\xf4PASS hunter2\r\n',
  'hunter2\r\n',
  'USER bob\rPASS hunter2\r\n',
  'USER bob\r\0PASS hunter2\r\n',
  'PASS\thunter2\r\n',
  'pass hunter2\r\n',
];

test('ftp never stores a mistyped password', () => {
  for (const input of oddPasswords) {
    const { events } = run('ftp', [input]);
    assert.ok(events.length > 0, JSON.stringify(input));
    assert.equal(stored(events).includes('hunter2'), false, JSON.stringify(input));
  }
});

test('a flood of lines closes the session after a fixed number of events', () => {
  for (const name of ['ftp', 'telnet']) {
    const { events, close } = run(name, ['x\r\n'.repeat(10_000)]);
    assert.ok(events.length <= MAX_LINES, name);
    assert.equal(close, true, name);
  }
});

test('the line limit counts across packets', () => {
  const { events, close } = run('ftp', Array(MAX_LINES + 5).fill('NOOP\r\n'));
  assert.equal(events.length, MAX_LINES);
  assert.equal(close, true);
});

const basic = (text) => `Basic ${Buffer.from(text).toString('base64')}`;

test('http waits for full headers and decodes basic auth', () => {
  const { events, reply } = run('http', [
    'GET /wp-login.php HTTP/1.1\r\nHost: x\r\n',
    `User-Agent: bot\r\nAuthorization: ${basic('admin:pa:ss')}\r\n\r\n`,
  ]);
  assert.equal(events[0].path, '/wp-login.php');
  assert.equal(events[0].userAgent, 'bot');
  assert.equal(events[1].password, 'pa:ss');
  assert.match(reply, /^HTTP\/1\.1 401/);
});

test('http accepts bare line feeds and sends no body for HEAD', () => {
  const { events, reply } = run('http', ['HEAD / HTTP/1.0\nHost: x\n\n']);
  assert.equal(events[0].host, 'x');
  assert.match(reply, /\r\n\r\n$/);
});

test('http keeps passwords in the target out of stored events', () => {
  const targets = [
    '/login?password=hunter2',
    '/login;pw=hunter2',
    '/login&pass=hunter2',
    '/a#hunter2',
    'http://bob:hunter2@example.test/x',
    'bob:hunter2@example.test:443',
  ];
  for (const target of targets) {
    const { events } = run('http', [`GET ${target} HTTP/1.1\r\n\r\n`]);
    assert.equal(events[0].type, 'http_request');
    assert.equal(stored(events).includes('hunter2'), false, target);
  }
  const { events } = run('http', ['GET http://bob:x@example.test/a?b=1 HTTP/1.1\r\n\r\n']);
  assert.equal(events[0].path, 'http://example.test/a');
  assert.equal(events[0].raw, 'http://bob:x@example.test/a?b=1');
});

test('http does not store a malformed request line or host userinfo', () => {
  for (const line of [
    'GET /?p=hunter2 x HTTP/1.1',
    'PASS hunter2',
    `GET /?p=hunter2${'a'.repeat(9_000)}`,
  ]) {
    const { events, reply } = run('http', [`${line}\r\n\r\n`]);
    assert.equal(events[0].type, 'malformed_request');
    assert.equal(stored(events).includes('hunter2'), false, line.slice(0, 40));
    assert.match(reply, /^HTTP\/1\.1 400/);
  }
  const { events } = run('http', ['GET / HTTP/1.1\r\nHost: bob:hunter2@h\r\n\r\n']);
  assert.equal(stored(events).includes('hunter2'), false);
});

test('http survives garbage and hostile header names', () => {
  assert.equal(run('http', ['\x16\x03\x01\r\n\r\n']).events[0].type, 'malformed_request');
  const { events } = run('http', ['GET / HTTP/1.1\r\n__proto__: x\r\n\r\n']);
  assert.equal(events[0].userAgent, '');
});
