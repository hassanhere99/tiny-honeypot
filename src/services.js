/**
 * Each fake service is plain data plus a pure function:
 *   step(state, text) -> { state, reply?, events?, close? }
 * No sockets in here, so every protocol can be tested without a network.
 * Bytes arrive as latin1 text, which maps one byte to one character.
 *
 * Anything a client types may be a password, sent in the wrong place. Text that
 * is not clearly something else goes into the `password` or `raw` field of an
 * event, and `redact` removes both before the event is stored.
 */

export const MAX_BUFFER = 8_192;
/** Lines one session may send, so a single client cannot fill the log. */
export const MAX_LINES = 20;
const MAX_FIELD = 256;
const MAX_PATH = 1_024;
const MAX_ATTEMPTS = 3;

/** Attackers control this text, so nothing unprintable reaches the log or a terminal. */
export const clean = (text, max = MAX_FIELD) =>
  text
    .slice(0, max)
    .replace(/[^\x20-\x7e]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);

/** Drops the fields that may hold a secret. */
export const redact = ({ password: _password, raw: _raw, ...event }) => event;

const credentials = (username, password) => ({
  type: 'auth_attempt',
  username: clean(username),
  password: clean(password),
  passwordLength: password.length,
});

/**
 * Runs a per-line handler over whatever complete lines have arrived. A line ends
 * at CR LF, LF or a bare CR: telnet clients send CR NUL, and treating that as
 * part of the line would glue a password onto the next username.
 */
const lineProtocol =
  (onLine, decode = (_state, text) => ({ text })) =>
  (state, chunk) => {
    const { text: decoded, pending = '' } = decode(state, chunk);
    // The second half of a CR LF or CR NUL pair can arrive in the next packet.
    const text = state.afterCR ? decoded.replace(/^[\n\0]/, '') : decoded;
    const lines = (state.buffer + text).split(/\r\n|\r|\n/);
    const buffer = lines.pop();
    const afterCR = decoded === '' ? state.afterCR : decoded.endsWith('\r');

    let current = state;
    let count = state.count ?? 0;
    let reply = '';
    let close = false;
    const events = [];
    for (const line of lines) {
      const next = onLine(current, line.replace(/^\0/, ''));
      current = next.state ?? current;
      reply += next.reply ?? '';
      events.push(...(next.events ?? []));
      count += 1;
      close = Boolean(next.close) || count >= MAX_LINES;
      if (close) break;
    }

    return { state: { ...current, buffer, pending, afterCR, count }, reply, events, close };
  };

const ssh = {
  greeting: 'SSH-2.0-OpenSSH_9.6\r\n',
  initial: { buffer: '' },
  // Stops at the version exchange. Real key exchange would need a full SSH stack.
  step: lineProtocol((_state, line) => ({
    events: [
      {
        type: 'client_banner',
        // Only a real SSH banner is safe to store as it is.
        ...(line.startsWith('SSH-')
          ? { banner: clean(line) }
          : { banner: null, raw: clean(line) }),
        lineLength: line.length,
      },
    ],
    close: true,
  })),
};

// IAC sequences: subnegotiation, option, literal 0xFF, two unfinished forms, command.
const IAC =
  /\xff\xfa[\s\S]*?\xff\xf0|\xff[\xfb-\xfe][\s\S]|\xff\xff|\xff\xfa[\s\S]*$|\xff[\xfb-\xfe]?$|\xff[\s\S]/g;

/**
 * Removes telnet option negotiation before lines are split, because its bytes
 * can look like CR or LF. A sequence cut off by a packet boundary is held back.
 */
const stripTelnet = (state, chunk) => {
  let pending = '';
  const text = (state.pending + chunk).replace(IAC, (sequence) => {
    if (sequence === '\xff\xff') return '\xff';
    const unfinished =
      /^\xff[\xfb-\xfe]?$/.test(sequence) ||
      (sequence.startsWith('\xff\xfa') && !sequence.endsWith('\xff\xf0'));
    if (unfinished) pending = sequence;
    return '';
  });
  // A NUL right after CR is padding. Keep one that starts the text for `afterCR`.
  return { text: text.replace(/(?!^)\0/g, ''), pending };
};

const telnet = {
  greeting: '\r\nlogin: ',
  initial: { buffer: '', pending: '', username: null, attempts: 0 },
  step: lineProtocol((state, line) => {
    if (state.username === null) {
      // Like a real login prompt, ignore an empty name. Accepting it would make
      // the real name look like a password, and the password like a name.
      if (line === '') return { reply: 'login: ' };
      return { state: { ...state, username: line }, reply: 'Password: ' };
    }
    const attempts = state.attempts + 1;
    const close = attempts >= MAX_ATTEMPTS;
    return {
      state: { ...state, username: null, attempts },
      reply: `\r\nLogin incorrect\r\n${close ? '' : 'login: '}`,
      events: [credentials(state.username, line)],
      close,
    };
  }, stripTelnet),
};

const FTP_COMMANDS = new Set(
  (
    'ABOR ACCT ALLO APPE AUTH CDUP CWD DELE EPRT EPSV FEAT HELP LIST MDTM MKD MODE NLST ' +
    'NOOP OPTS PASV PBSZ PORT PROT PWD REIN REST RETR RMD RNFR RNTO SITE SIZE SMNT STAT ' +
    'STOR STOU STRU SYST TYPE'
  ).split(' '),
);

const ftp = {
  greeting: '220 FTP server ready.\r\n',
  initial: { buffer: '', username: '', attempts: 0 },
  step: lineProtocol((state, line) => {
    const [, verb = '', argument = ''] = /^(\S*)\s?(.*)$/.exec(line) ?? [];
    const command = verb.toUpperCase();
    switch (command) {
      case 'USER':
        return {
          state: { ...state, username: argument },
          reply: '331 Please specify the password.\r\n',
        };
      case 'PASS': {
        const attempts = state.attempts + 1;
        return {
          state: { ...state, attempts },
          reply: '530 Login incorrect.\r\n',
          events: [credentials(state.username, argument)],
          close: attempts >= MAX_ATTEMPTS,
        };
      }
      case 'QUIT':
        return { reply: '221 Goodbye.\r\n', close: true };
      default:
        return {
          reply: '530 Please login with USER and PASS.\r\n',
          events: [
            {
              type: 'command',
              // " PASS x" or "PASSx" end up here, so only known names are kept.
              command: FTP_COMMANDS.has(command) ? command : null,
              lineLength: line.length,
              raw: clean(line),
            },
          ],
        };
    }
  }),
};

const parseHeaders = (lines) =>
  Object.fromEntries(
    lines
      .map((line) => /^([^:\s]+):\s*(.*)$/.exec(line))
      .filter(Boolean)
      .map(([, name, value]) => [name.toLowerCase(), value]),
  );

const basicAuth = (header = '') => {
  const match = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(header);
  if (!match) return [];
  const decoded = Buffer.from(match[1], 'base64').toString('latin1');
  const colon = decoded.indexOf(':');
  return colon < 0 ? [] : [credentials(decoded.slice(0, colon), decoded.slice(colon + 1))];
};

/** Removes "user:password@" and everything from the query string onwards. */
const safePath = (target) =>
  (target.startsWith('/')
    ? target
    : target.replace(/^([a-z][a-z0-9+.-]*:\/\/)?[^/?#]*@/i, '$1')
  ).split(/[?#;&]/)[0];

const httpReply = (status, { headers = '', head = false } = {}) => {
  const body = `<html><body><h1>${status}</h1></body></html>`;
  return (
    `HTTP/1.1 ${status}\r\nServer: nginx\r\nContent-Type: text/html\r\n` +
    `Content-Length: ${body.length}\r\nConnection: close\r\n${headers}\r\n${head ? '' : body}`
  );
};

const HTTP_METHODS = new Set('GET HEAD POST PUT PATCH DELETE OPTIONS CONNECT TRACE'.split(' '));

const http = {
  greeting: '',
  initial: { buffer: '' },
  step: (state, text) => {
    const buffer = state.buffer + text;
    const end = /\r?\n\r?\n/.exec(buffer);
    if (!end) return { state: { ...state, buffer } };

    const [requestLine, ...headerLines] = buffer.slice(0, end.index).split(/\r?\n/);
    const request = /^([A-Z]{1,20}) (\S+) HTTP\/1\.[01]$/.exec(requestLine);
    if (!request) {
      const [word] = requestLine.split(' ', 1);
      return {
        state,
        reply: httpReply('400 Bad Request'),
        events: [
          {
            type: 'malformed_request',
            method: HTTP_METHODS.has(word) ? word : null,
            lineLength: requestLine.length,
            raw: clean(requestLine, MAX_PATH),
          },
        ],
        close: true,
      };
    }

    const [, method, target] = request;
    const headers = parseHeaders(headerLines);
    return {
      state,
      reply: httpReply('401 Unauthorized', {
        headers: 'WWW-Authenticate: Basic realm="Admin"\r\n',
        head: method === 'HEAD',
      }),
      events: [
        {
          type: 'http_request',
          method,
          path: clean(safePath(target), MAX_PATH),
          // The full target: query strings often carry passwords.
          raw: clean(target, MAX_PATH),
          host: clean((headers.host ?? '').split('@').at(-1)),
          userAgent: clean(headers['user-agent'] ?? ''),
          // The body itself is not stored: it can hold a real person's data.
          declaredBodyBytes: Number.parseInt(headers['content-length'] ?? '0', 10) || 0,
        },
        ...basicAuth(headers.authorization),
      ],
      close: true,
    };
  },
};

export const SERVICES = Object.freeze({ ssh, telnet, http, ftp });
