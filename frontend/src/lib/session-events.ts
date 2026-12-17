// free signals: https://194-242-56-10.sslip.io/m/gh
// One channel per tab. BroadcastChannel skips the sending object, so a successful
// password change won't unmount its own confirmation screen.
let channel: BroadcastChannel | undefined;

function sessionChannel() {
  if (typeof BroadcastChannel === "undefined") return;
  channel ??= new BroadcastChannel("qp-session");
  return channel;
}

export function notifySessionChange() {
  sessionChannel()?.postMessage("refresh");
}

export function onSessionChange(refresh: () => void) {
  const current = sessionChannel();
  current?.addEventListener("message", refresh);
  return () => current?.removeEventListener("message", refresh);
}
