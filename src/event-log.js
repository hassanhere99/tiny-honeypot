import { appendFile, mkdir, readdir, rename, rm, stat } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';

const MAX_QUEUE = 10_000;

const sizeOf = async (file) => {
  try {
    return (await stat(file)).size;
  } catch (error) {
    if (error.code === 'ENOENT') return 0;
    throw error;
  }
};

const moveIfPresent = async (from, to) => {
  try {
    await rename(from, to);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
};

/** events.jsonl -> events.jsonl.1 -> events.jsonl.2 ... the oldest is removed. */
const rotate = async (file, maxFiles) => {
  if (maxFiles === 1) return rm(file, { force: true });
  await rm(`${file}.${maxFiles - 1}`, { force: true });
  for (let n = maxFiles - 2; n >= 1; n -= 1) await moveIfPresent(`${file}.${n}`, `${file}.${n + 1}`);
  return moveIfPresent(file, `${file}.1`);
};

/** Removes rotated files left over from a run with a higher `maxFiles`. */
const prune = async (file, maxFiles) => {
  const prefix = `${basename(file)}.`;
  const extra = (await readdir(dirname(file))).filter((name) => {
    const suffix = name.slice(prefix.length);
    return name.startsWith(prefix) && /^[1-9]\d*$/.test(suffix) && Number(suffix) >= maxFiles;
  });
  await Promise.all(extra.map((name) => rm(join(dirname(file), name), { force: true })));
};

/**
 * Append-only JSON Lines log. Disk use is capped by rotation and memory by the
 * queue limit, so a flood of connections cannot fill either one.
 */
export const createEventLog = async ({ file, maxBytes, maxFiles, onError = () => {} }) => {
  await mkdir(dirname(file), { recursive: true });
  // Fail at startup, not at the first visitor, if the file cannot be written.
  await appendFile(file, '', { mode: 0o600 });
  await prune(file, maxFiles);
  let size = await sizeOf(file);
  let queue = [];
  let dropped = 0;
  let writing = null;

  const writeBatch = async (lines) => {
    let chunk = '';
    let chunkBytes = 0;
    let written = 0;
    const flushChunk = async () => {
      if (!chunk) return;
      await appendFile(file, chunk, { mode: 0o600 });
      size += chunkBytes;
      written += chunk.split('\n').length - 1;
      chunk = '';
      chunkBytes = 0;
    };

    try {
      for (const line of lines) {
        const bytes = Buffer.byteLength(line);
        if (size + chunkBytes > 0 && size + chunkBytes + bytes > maxBytes) {
          await flushChunk();
          await rotate(file, maxFiles);
          size = 0;
        }
        chunk += line;
        chunkBytes += bytes;
      }
      await flushChunk();
    } catch (error) {
      dropped += lines.length - written;
      onError(error);
    }
  };

  const drain = async () => {
    while (queue.length > 0) {
      const batch = queue;
      queue = [];
      await writeBatch(batch);
    }
    writing = null;
  };

  const write = (event) => {
    if (queue.length >= MAX_QUEUE) {
      dropped += 1;
      return;
    }
    queue.push(`${JSON.stringify(event)}\n`);
    writing ??= drain();
  };

  const flush = async () => {
    while (writing) await writing;
  };

  return { write, flush, dropped: () => dropped };
};
