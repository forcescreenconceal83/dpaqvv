// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
/** Only fragments are accepted. Remove even malformed secrets from this history entry. */
export function takeEmailToken({ location, history }: Pick<Window, "location" | "history">) {
  const tokens = new URLSearchParams(location.hash.slice(1)).getAll("token");
  if (location.hash || location.search) history.replaceState(null, "", location.pathname);
  return tokens.length === 1 && /^[\w-]{1,200}$/.test(tokens[0]) ? tokens[0] : null;
}
