#!/usr/bin/env node
import { loadConfig } from '../src/config.js';
import { startHoneypot } from '../src/server.js';
import { formatSummary, summarizeFile } from '../src/stats.js';

const USAGE = `Usage:
  tiny-honeypot start           Run the honeypot (settings come from HONEYPOT_* variables)
  tiny-honeypot stats [--json]  Summarize the current event log`;

const log = (level, message, extra = {}) =>
  process.stderr.write(
    `${JSON.stringify({ time: new Date().toISOString(), level, message, ...extra })}\n`,
  );

const fatal = (error) => {
  log('fatal', error.message, { code: error.code });
  process.exitCode = 1;
};

const start = async () => {
  const honeypot = await startHoneypot(loadConfig(), {
    onError: (error) => log('error', error.message, { code: error.code }),
  });

  let stopping = false;
  const shutdown = async (signal) => {
    if (stopping) return;
    stopping = true;
    log('info', 'stopping', { signal, ...honeypot.stats() });
    await honeypot.stop().catch(fatal);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  // Logged last: whoever waits for this line may send a signal straight away.
  log('info', 'listening', { addresses: honeypot.addresses });
};

const stats = async (args) => {
  const { logFile } = loadConfig();
  const summary = await summarizeFile(logFile).catch((error) => {
    if (error.code !== 'ENOENT') throw error;
    throw Object.assign(new Error(`No event log at ${logFile} yet`), { code: error.code });
  });
  console.log(args.includes('--json') ? JSON.stringify(summary, null, 2) : formatSummary(summary));
};

const main = async ([command, ...args]) => {
  if (command === 'start') return start();
  if (command === 'stats') return stats(args);
  console.log(USAGE);
  process.exitCode = ['help', '--help', '-h'].includes(command) ? 0 : 1;
};

main(process.argv.slice(2)).catch(fatal);
