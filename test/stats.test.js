import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { formatSummary, summarize, summarizeFile } from '../src/stats.js';

const LINES = [
  '{"type":"connection","ip":"1.1.1.1","service":"ssh"}',
  '{"type":"connection","ip":"1.1.1.1","service":"http"}',
  '{"type":"auth_attempt","username":"root"}',
  '{"type":"auth_attempt","username":""}',
  '{"type":"http_request","path":"/admin"}',
  '',
  'null',
  '{"type":"conn',
];

test('stats counts events and tolerates broken lines', async () => {
  const summary = await summarize(LINES);
  assert.equal(summary.connections, 2);
  assert.equal(summary.uniqueIps, 1);
  assert.equal(summary.authAttempts, 2);
  assert.equal(summary.invalidLines, 1);
  assert.deepEqual(summary.topIps, [{ name: '1.1.1.1', hits: 2 }]);
  const text = formatSummary(summary);
  assert.match(text, /Unreadable lines: 1/);
  assert.match(text, /1 {2}root/);
  assert.match(text, /\(empty\)/);
  assert.match(text, /\/admin/);
});

test('stats counts unknown addresses apart from the others', async () => {
  const summary = await summarize([
    '{"type":"connection","ip":null,"service":"http"}',
    '{"type":"connection","ip":null,"service":"http"}',
    '{"type":"connection","ip":"1.1.1.1","service":"ssh"}',
  ]);
  assert.equal(summary.connections, 3);
  assert.equal(summary.uniqueIps, 1);
  assert.equal(summary.unknownAddresses, 2);
  assert.deepEqual(summary.topIps, [{ name: '1.1.1.1', hits: 1 }]);
  assert.match(formatSummary(summary), /^Address unknown: 2$/m);
});

test('stats leaves out empty sections', async () => {
  assert.equal(
    formatSummary(await summarize([])),
    'Connections:     0\nUnique IPs:      0\nLogin attempts:  0',
  );
});

test('stats reads a file, and rejects when there is none', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'honeypot-'));
  t.after(() => rm(dir, { recursive: true }));
  const file = join(dir, 'events.jsonl');
  await writeFile(file, LINES.join('\r\n'));
  assert.equal((await summarizeFile(file, { limit: 1 })).connections, 2);
  await assert.rejects(summarizeFile(`${file}.missing`), { code: 'ENOENT' });
});
