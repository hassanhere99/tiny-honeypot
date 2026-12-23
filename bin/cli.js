#!/usr/bin/env node
import { loadConfig } from '../src/config.js';
import { startHoneypot } from '../src/server.js';

const USAGE = `Usage:
  tiny-honeypot start           Run the honeypot (settings come from HONEYPOT_* variables)`;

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

const main = async ([command]) => {
  if (command === 'start') return start();
  console.log(USAGE);
  process.exitCode = ['help', '--help', '-h'].includes(command) ? 0 : 1;
};

main(process.argv.slice(2)).catch(fatal);
