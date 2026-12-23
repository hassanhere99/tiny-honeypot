# tiny-honeypot

A small, low-interaction honeypot for Node.js. It pretends to be SSH, Telnet, HTTP and FTP servers and logs whoever connects. Nothing legitimate should ever touch it, so every hit is worth a look.

It only listens. It never connects back to, probes or scans a visitor. The one outgoing request it can make is the optional webhook alert, to a URL you choose.

No runtime dependencies. No classes: the protocols are pure functions, and sockets live in one file.

## Run it

Needs Node.js 22 or newer.

```bash
npm start            # listens on 127.0.0.1 only
npm run stats        # summary of what it caught
```

Try it from another terminal:

```bash
curl -u admin:admin http://127.0.0.1:8080/wp-login.php
```

`npm run stats -- --json` prints the same summary as JSON. It reads the current log file, not the rotated ones.

### With Docker

```bash
docker compose up -d --build
docker compose exec honeypot node bin/cli.js stats
```

Compose listens on all interfaces: 2222 for SSH, and the standard ports 23, 80 and 21 for Telnet, HTTP and FTP. The container runs as an unprivileged user with a read-only filesystem, no capabilities and a volume for the log.

## What gets logged

One JSON object per line, in `data/events.jsonl`:

```json
{"time":"2026-01-01T00:00:00.000Z","session":"…","service":"ftp","ip":"203.0.113.9","port":2121,"type":"auth_attempt","username":"root","passwordLength":6}
```

| Type | Extra fields |
|---|---|
| `connection` | `remotePort` (absent if `ip` is null) |
| `client_banner` | `banner` (null unless it starts with `SSH-`), `lineLength` |
| `auth_attempt` | `username`, `passwordLength` |
| `command` | `command` (a known FTP command, or null), `lineLength` |
| `http_request` | `method`, `path`, `host`, `userAgent`, `declaredBodyBytes` |
| `malformed_request` | `method`, `lineLength` |
| `disconnect` | `reason`, `bytesIn`, `durationMs` |

### Passwords

Passwords are **not** stored by default, only their length, because a colleague who mistypes a hostname would otherwise leave a real one in your log. That also covers text that might be a password sent in the wrong place:

- FTP command arguments, and unknown FTP commands.
- Query strings, `;` and `&` parameters, fragments and `user:password@` in HTTP targets.
- Malformed HTTP request lines, and SSH lines that are not a banner.

This loses detail you may want, such as exploit payloads in query strings. `HONEYPOT_CAPTURE_PASSWORDS=true` stores all of it: passwords in `password`, and the original text in `raw`.

It cannot cover everything. Usernames, HTTP paths, `Host`, `User-Agent` and SSH banners are stored as sent, so a secret typed into one of those is stored too. A username typed with its password on one line, or a password typed at the `login:` prompt, looks like a username.

HTTP bodies, cookies and other headers are never stored.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `HONEYPOT_HOST` | `127.0.0.1` (`0.0.0.0` in the Docker image) | Address to listen on |
| `HONEYPOT_LISTENERS` | `ssh:2222,telnet:2323,http:8080,ftp:2121` | `service:port` pairs; port 0 picks a free one |
| `HONEYPOT_LOG_FILE` | `./data/events.jsonl` | Event log |
| `HONEYPOT_LOG_MAX_BYTES` | `10000000` | Rotate at this size |
| `HONEYPOT_LOG_MAX_FILES` | `5` | Log files kept in total. Older rotated files are deleted, also at startup |
| `HONEYPOT_MAX_CONNECTIONS` | `200` | Open connections overall |
| `HONEYPOT_MAX_PER_IP` | `10` | Open connections per address |
| `HONEYPOT_IDLE_MS` | `10000` | Close after this much silence |
| `HONEYPOT_SESSION_MS` | `30000` | Close after this long, whatever happens |
| `HONEYPOT_CAPTURE_PASSWORDS` | `false` | Store passwords and raw text |
| `HONEYPOT_WEBHOOK_URL` | none | Slack-style webhook for alerts (https, or http to localhost) |
| `HONEYPOT_ALERT_COOLDOWN_MS` | `300000` | At most one alert per address in this window |

`compose.yaml` passes only `HONEYPOT_WEBHOOK_URL` through; add others under `environment`.

An alert contains the visitor's address, the service and the port, and nothing the visitor typed.

## Design

```
socket ─> server.js ─> services.js   (state, text) -> { state, reply, events, close }
             │
             ├─> limits.js      connection caps
             ├─> event-log.js   bounded queue, rotating file
             └─> alerts.js      webhook with a cooldown
```

- **Everything is bounded.** Memory, disk, open sockets, lines per session, session time and webhook requests in flight all have caps, because the people connecting are hostile.
- **Attacker text is escaped** before it is logged, so it cannot inject terminal codes.
- **Rejected connections are counted, not logged**, so a flood of them cannot use the log against you. The count is printed at shutdown.
- **Replies arrive whole.** After its last reply the server ignores further input for up to a second before closing, because closing on unread data resets the connection.

## Limits

- This is a *low-interaction* honeypot. SSH stops after the version exchange, so it catches scanners but not SSH passwords. A person who looks closely will spot it as fake.
- A patient flood of accepted connections still fills the log, and rotation then removes the oldest events. Ship the log elsewhere if you must keep it.
- Events are dropped, and counted, if the disk cannot keep up.
- A client which resets instantly may be logged without its address (`"ip": null`): the system no longer has it by the time Node asks. Such a connection raises no alert, has no per-address limit (the overall cap applies) and is counted as "Address unknown" by `stats`. You need a packet capture or a firewall log to catch those.
- Per-address limits treat each IPv6 address separately. The overall cap still applies.
- Behind a proxy or some Docker network modes, you will see the proxy's address instead of the client's.

## Deploy it safely

Put it on its own machine or VLAN with no route to anything you care about and no credentials on disk. Block outbound traffic except your webhook. Get permission before running it on a network you do not own. IP addresses can count as personal data, so set a retention period.

## Development

```bash
npm ci
npm run check   # lint + tests with coverage limits
```

## License

MIT
