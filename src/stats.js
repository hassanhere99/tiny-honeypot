import { open } from 'node:fs/promises';
import { createInterface } from 'node:readline';

const add = (map, key) => map.set(key, (map.get(key) ?? 0) + 1);

const top = (map, count) =>
  [...map]
    .sort(([a, x], [b, y]) => y - x || String(a).localeCompare(String(b)))
    .slice(0, count)
    .map(([name, hits]) => ({ name, hits }));

/** Streams the log, so its size does not matter. Broken lines are counted, not fatal. */
export const summarize = async (lines, { limit = 10 } = {}) => {
  const counts = { ips: new Map(), services: new Map(), usernames: new Map(), paths: new Map() };
  let connections = 0;
  let authAttempts = 0;
  let unknownAddresses = 0;
  let invalidLines = 0;

  for await (const line of lines) {
    if (!line.trim()) continue;
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      invalidLines += 1;
      continue;
    }
    if (event?.type === 'connection') {
      connections += 1;
      if (typeof event.ip === 'string') add(counts.ips, event.ip);
      else unknownAddresses += 1;
      add(counts.services, event.service);
    } else if (event?.type === 'auth_attempt') {
      authAttempts += 1;
      add(counts.usernames, event.username);
    } else if (event?.type === 'http_request') {
      add(counts.paths, event.path);
    }
  }

  return {
    connections,
    uniqueIps: counts.ips.size,
    authAttempts,
    unknownAddresses,
    invalidLines,
    topIps: top(counts.ips, limit),
    topServices: top(counts.services, limit),
    topUsernames: top(counts.usernames, limit),
    topPaths: top(counts.paths, limit),
  };
};

export const summarizeFile = async (file, options) => {
  // Opened first, so a missing file rejects here and not inside the line reader.
  const handle = await open(file);
  const input = handle.createReadStream();
  return summarize(createInterface({ input, crlfDelay: Infinity }), options);
};

const section = (title, rows) =>
  rows.length === 0
    ? []
    : ['', title, ...rows.map(({ name, hits }) => `  ${String(hits).padStart(6)}  ${name || '(empty)'}`)];

export const formatSummary = (summary) =>
  [
    `Connections:     ${summary.connections}`,
    `Unique IPs:      ${summary.uniqueIps}`,
    ...(summary.unknownAddresses ? [`Address unknown: ${summary.unknownAddresses}`] : []),
    `Login attempts:  ${summary.authAttempts}`,
    ...(summary.invalidLines ? [`Unreadable lines: ${summary.invalidLines}`] : []),
    ...section('Top IPs', summary.topIps),
    ...section('Services', summary.topServices),
    ...section('Usernames tried', summary.topUsernames),
    ...section('HTTP paths', summary.topPaths),
  ].join('\n');
