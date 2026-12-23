const MAX_TRACKED = 10_000;
const MAX_IN_FLIGHT = 20;

/**
 * Posts one short message per address per cooldown window. The `text` field works
 * with Slack-style webhooks. Only the address, service and port are sent, never
 * text the attacker typed.
 */
export const createAlerter = ({
  url,
  cooldownMs,
  now = Date.now,
  send = fetch,
  onError = () => {},
}) => {
  if (!url) return { notify: () => {}, flush: async () => {} };

  const lastSent = new Map();
  const pending = new Set();

  const post = async ({ ip, service, port }) => {
    const response = await send(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: `Honeypot hit: ${ip} connected to ${service} on port ${port}` }),
      signal: AbortSignal.timeout(5_000),
      redirect: 'error',
    });
    // The answer is not needed; letting go of it frees the connection.
    await response.body?.cancel();
    if (!response.ok) throw new Error(`Webhook answered ${response.status}`);
  };

  const notify = (hit) => {
    // Without an address there is nothing to act on, and no cooldown to spend.
    if (hit.ip === null) return;
    const time = now();
    const previous = lastSent.get(hit.ip);
    if (previous !== undefined && time - previous < cooldownMs) return;
    // A flood from many addresses must not open unlimited outgoing requests.
    if (pending.size >= MAX_IN_FLIGHT) return;

    // Maps keep insertion order, so the first key is the oldest entry.
    lastSent.delete(hit.ip);
    if (lastSent.size >= MAX_TRACKED) lastSent.delete(lastSent.keys().next().value);
    lastSent.set(hit.ip, time);

    const request = post(hit)
      .catch(onError)
      .finally(() => pending.delete(request));
    pending.add(request);
  };

  return { notify, flush: async () => void (await Promise.all(pending)) };
};
