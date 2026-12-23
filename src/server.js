import { randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { createAlerter } from './alerts.js';
import { createEventLog } from './event-log.js';
import { createLimiter } from './limits.js';
import { MAX_BUFFER, SERVICES, redact } from './services.js';

/** How long a client gets to read the last reply and hang up. */
const LINGER_MS = 1_000;

/**
 * ::ffff:10.0.0.1 and 10.0.0.1 are the same machine. A client that reset the
 * connection before it was handled has no address left to ask for: that is null.
 */
export const normalizeIp = (address) => address?.replace(/^::ffff:(?=\d+\.)/i, '') ?? null;

const handleConnection = (socket, serviceName, context) => {
  const { config, limiter, record, alerter, sessions, peerAddress } = context;
  let reason = 'client_closed';
  // First, so that no socket is ever without an error listener.
  socket.on('error', (error) => {
    if (!done) reason = error.code ?? 'socket_error';
  });
  let done = false;

  const ip = normalizeIp(peerAddress(socket));
  const release = limiter.acquire(ip);
  // Rejections are counted, not logged: logging them would hand a flood the disk.
  if (!release) return socket.destroy();

  const service = SERVICES[serviceName];
  const startedAt = Date.now();
  const port = socket.localPort;
  const base = { session: randomUUID(), service: serviceName, ip, port };
  let state = service.initial;
  let bytesIn = 0;
  let linger = null;

  const log = (event) => record({ ...base, ...event });

  const abort = (why) => {
    if (!done) reason = why;
    done = true;
    socket.destroy();
  };

  const finish = (why, reply = '') => {
    done = true;
    reason = why;
    socket.end(reply, 'latin1');
    // Destroying a socket with unread input resets it, which can lose the reply.
    // So keep reading (and ignoring) until the client hangs up, but not for long.
    linger = setTimeout(() => socket.destroy(), LINGER_MS);
  };

  // The idle timer resets on traffic. This one does not, so drip-feeding bytes
  // cannot hold a slot open.
  const deadline = setTimeout(() => abort('session_timeout'), config.sessionMs);
  socket.setTimeout(config.idleMs, () => abort('idle_timeout'));

  socket.on('data', (chunk) => {
    if (done) return;
    bytesIn += chunk.length;
    const result = service.step(state, chunk.toString('latin1'));
    state = result.state;
    for (const event of result.events ?? []) {
      log(config.capturePasswords ? event : redact(event));
    }
    const buffered = state.buffer.length + (state.pending?.length ?? 0);
    if (result.close) finish('completed', result.reply);
    else if (buffered > MAX_BUFFER) finish('too_much_data');
    else if (result.reply) socket.write(result.reply, 'latin1');
  });

  const closed = new Promise((resolve) => {
    socket.on('close', () => {
      clearTimeout(deadline);
      clearTimeout(linger);
      sessions.delete(end);
      release();
      log({ type: 'disconnect', reason, bytesIn, durationMs: Date.now() - startedAt });
      resolve();
    });
  });
  /** Ends this session now; resolves once its last event has been recorded. */
  const end = () => {
    abort('shutdown');
    return closed;
  };
  sessions.add(end);

  log({ type: 'connection', remotePort: socket.remotePort });
  alerter.notify({ ip, service: serviceName, port });
  if (service.greeting) socket.write(service.greeting, 'latin1');
};

const listen = (server, port, host) =>
  new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

const closeServer = (server) => new Promise((resolve) => server.close(() => resolve()));

export const startHoneypot = async (
  config,
  { onError = () => {}, send, peerAddress = (socket) => socket.remoteAddress } = {},
) => {
  const eventLog = await createEventLog({
    file: config.logFile,
    maxBytes: config.logMaxBytes,
    maxFiles: config.logMaxFiles,
    onError,
  });
  const limiter = createLimiter(config);
  const alerter = createAlerter({
    url: config.webhookUrl,
    cooldownMs: config.alertCooldownMs,
    onError,
    send,
  });
  const sessions = new Set();
  const running = [];
  const record = (event) => eventLog.write({ time: new Date().toISOString(), ...event });

  const context = { config, limiter, record, alerter, sessions, peerAddress };

  const stop = async () => {
    const closing = running.map(({ server }) => closeServer(server));
    // A server can report itself closed before its sockets have logged the end.
    await Promise.all([...closing, ...[...sessions].map((end) => end())]);
    await Promise.all([eventLog.flush(), alerter.flush()]);
  };

  try {
    for (const { service, port } of config.listeners) {
      const server = createServer((socket) => handleConnection(socket, service, context));
      await listen(server, port, config.host);
      server.on('error', onError);
      running.push({ server, service, port: server.address().port });
    }
  } catch (error) {
    await stop();
    throw error;
  }

  return {
    addresses: running.map(({ service, port }) => ({ service, host: config.host, port })),
    stats: () => ({ ...limiter.snapshot(), droppedEvents: eventLog.dropped() }),
    flush: eventLog.flush,
    stop,
  };
};
