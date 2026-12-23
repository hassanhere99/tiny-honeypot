/** Counts open connections in total and per address. */
export const createLimiter = ({ maxConnections, maxPerIp }) => {
  const perIp = new Map();
  let total = 0;
  let rejected = 0;

  const acquire = (ip) => {
    const current = perIp.get(ip) ?? 0;
    if (total >= maxConnections || current >= maxPerIp) {
      rejected += 1;
      return null;
    }
    perIp.set(ip, current + 1);
    total += 1;

    let released = false;
    return () => {
      if (released) return;
      released = true;
      total -= 1;
      const left = perIp.get(ip) - 1;
      if (left === 0) perIp.delete(ip);
      else perIp.set(ip, left);
    };
  };

  return { acquire, snapshot: () => ({ total, rejected, addresses: perIp.size }) };
};
