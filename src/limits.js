/**
 * Counts open connections in total and per address. A null address is unknown:
 * such connections count towards the total only, as they are not one visitor.
 */
export const createLimiter = ({ maxConnections, maxPerIp }) => {
  const perIp = new Map();
  let total = 0;
  let rejected = 0;

  const acquire = (ip) => {
    const known = ip !== null;
    const current = perIp.get(ip) ?? 0;
    if (total >= maxConnections || (known && current >= maxPerIp)) {
      rejected += 1;
      return null;
    }
    if (known) perIp.set(ip, current + 1);
    total += 1;

    let released = false;
    return () => {
      if (released) return;
      released = true;
      total -= 1;
      if (!known) return;
      const left = perIp.get(ip) - 1;
      if (left === 0) perIp.delete(ip);
      else perIp.set(ip, left);
    };
  };

  return { acquire, snapshot: () => ({ total, rejected, addresses: perIp.size }) };
};
