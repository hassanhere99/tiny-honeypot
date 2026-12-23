import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createEventLog } from '../src/event-log.js';

const setup = async (t, options) => {
  const dir = await mkdtemp(join(tmpdir(), 'honeypot-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'events.jsonl');
  const log = await createEventLog({ file, maxBytes: 100, maxFiles: 3, ...options });
  return { dir, file, log };
};

const numbers = async (file) =>
  (await readFile(file, 'utf8')).split('\n').filter(Boolean).map((line) => JSON.parse(line).n);

test('rotates, keeps the newest events and never exceeds its file count', async (t) => {
  const { dir, file, log } = await setup(t);
  for (let n = 0; n < 50; n += 1) {
    log.write({ n, pad: 'x'.repeat(20) });
    if (n % 7 === 0) await log.flush();
    assert.ok((await readdir(dir)).length <= 3);
  }
  await log.flush();

  const names = (await readdir(dir)).sort();
  assert.deepEqual(names, ['events.jsonl', 'events.jsonl.1', 'events.jsonl.2']);
  for (const name of names) assert.ok((await stat(join(dir, name))).size <= 100);
  const kept = [];
  for (const name of [...names].reverse()) kept.push(...(await numbers(join(dir, name))));
  assert.deepEqual(kept, Array.from({ length: kept.length }, (_, i) => 50 - kept.length + i));
  assert.equal((await numbers(file)).at(-1), 49);
  assert.equal(log.dropped(), 0);
});

test('keeps a single file when maxFiles is 1', async (t) => {
  const { dir, log } = await setup(t, { maxFiles: 1 });
  for (let n = 0; n < 20; n += 1) log.write({ n });
  await log.flush();
  assert.deepEqual(await readdir(dir), ['events.jsonl']);
});

test('removes rotated files beyond a lowered limit, and nothing else', async (t) => {
  const { dir, file } = await setup(t);
  for (const suffix of ['1', '2', '7', 'bak']) await writeFile(`${file}.${suffix}`, 'x\n');
  await createEventLog({ file, maxBytes: 100, maxFiles: 2 });
  assert.deepEqual((await readdir(dir)).sort(), [
    'events.jsonl',
    'events.jsonl.1',
    'events.jsonl.bak',
  ]);
});

test('counts an existing file towards the size limit', async (t) => {
  const { file } = await setup(t);
  await writeFile(file, `{"n":0,"pad":"${'x'.repeat(80)}"}\n`);
  const log = await createEventLog({ file, maxBytes: 100, maxFiles: 3 });
  log.write({ n: 1 });
  await log.flush();
  assert.deepEqual(await numbers(file), [1]);
});

test('flush waits for events written while it is waiting', async (t) => {
  const { file, log } = await setup(t, { maxBytes: 1_000_000 });
  log.write({ n: 0 });
  const flushed = log.flush();
  for (let n = 1; n < 500; n += 1) log.write({ n });
  await flushed;
  assert.equal((await numbers(file)).length, 500);
});

test('drops events beyond the queue limit instead of growing', async (t) => {
  const { file, log } = await setup(t, { maxBytes: 10_000_000 });
  for (let n = 0; n < 25_000; n += 1) log.write({ n });
  await log.flush();
  // One batch being written plus one full queue.
  assert.equal((await numbers(file)).length + log.dropped(), 25_000);
  assert.ok(log.dropped() >= 14_000);
});

test('reports write failures, counts the lost events and recovers', async (t) => {
  const errors = [];
  const { file, log } = await setup(t, { onError: (error) => errors.push(error.code) });
  await rm(file);
  await mkdir(file);
  log.write({ n: 1 });
  await log.flush();
  assert.equal(log.dropped(), 1);
  assert.equal(errors.length, 1);

  await rm(file, { recursive: true });
  log.write({ n: 2 });
  await log.flush();
  assert.equal((await readFile(file, 'utf8')).includes('"n":2'), true);
});

test('fails at startup when the log cannot be written', async (t) => {
  const { dir } = await setup(t);
  await assert.rejects(createEventLog({ file: dir, maxBytes: 100, maxFiles: 3 }), {
    code: 'EISDIR',
  });
});
