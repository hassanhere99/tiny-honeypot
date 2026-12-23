import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));

const run = (args, env = {}) =>
  new Promise((resolve) => {
    execFile(
      process.execPath,
      [CLI, ...args],
      { env: { ...process.env, ...env }, timeout: 5_000 },
      (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }),
    );
  });

test('prints usage, failing for an unknown command', async () => {
  assert.equal((await run(['--help'])).code, 0);
  const unknown = await run(['nope']);
  assert.equal(unknown.code, 1);
  assert.match(unknown.stdout, /Usage:/);
});

test('start reports a bad setting and exits 1', async () => {
  const { code, stderr } = await run(['start'], { HONEYPOT_IDLE_MS: 'soon' });
  assert.equal(code, 1);
  assert.equal(JSON.parse(stderr).code, 'BAD_CONFIG');
});

test('start serves, then exits 0 on SIGTERM with a client still connected', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'honeypot-'));
  const logFile = join(dir, 'events.jsonl');
  const child = spawn(process.execPath, [CLI, 'start'], {
    env: { ...process.env, HONEYPOT_LISTENERS: 'ftp:0', HONEYPOT_LOG_FILE: logFile },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  t.after(async () => {
    child.kill('SIGKILL');
    await rm(dir, { recursive: true, force: true });
  });
  const [line] = await once(createInterface({ input: child.stderr }), 'line');
  const socket = connect(JSON.parse(line).addresses[0].port, '127.0.0.1');
  socket.on('error', () => {});
  await once(socket, 'data');

  child.kill('SIGTERM');
  const [code] = await once(child, 'exit', { signal: AbortSignal.timeout(3_000) });
  assert.equal(code, 0);
  assert.match(await readFile(logFile, 'utf8'), /"reason":"shutdown"/);
});

test('stats summarizes the log, and explains a missing one', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'honeypot-'));
  t.after(() => rm(dir, { recursive: true }));
  const env = { HONEYPOT_LOG_FILE: join(dir, 'events.jsonl') };

  const missing = await run(['stats'], env);
  assert.equal(missing.code, 1);
  assert.match(JSON.parse(missing.stderr).message, /No event log/);

  await writeFile(env.HONEYPOT_LOG_FILE, '{"type":"connection","ip":"1.1.1.1","service":"ftp"}\n');
  assert.match((await run(['stats'], env)).stdout, /Connections: +1/);
  assert.equal(JSON.parse((await run(['stats', '--json'], env)).stdout).uniqueIps, 1);
});
