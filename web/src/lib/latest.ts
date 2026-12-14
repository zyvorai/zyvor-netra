/** Hands out a ticket per request; only the newest ticket is still current, so a slow older response can be dropped. */
export function latestTicket(): () => () => boolean {
  let n = 0;
  return () => {
    const mine = ++n;
    return () => mine === n;
  };
}
