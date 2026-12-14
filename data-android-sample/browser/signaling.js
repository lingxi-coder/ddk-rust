"use strict";

function roomUrl(database, room, child, token) {
  const url = new URL(database);
  const namespaces = url.searchParams.getAll("ns");
  const validQuery = [...url.searchParams.keys()].every((key) => key === "ns") &&
    (namespaces.length === 0 || (namespaces.length === 1 && namespaces[0]));
  const emulator = url.protocol === "http:" && namespaces.length === 1 &&
    ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if ((!emulator && url.protocol !== "https:") || url.username || url.password || url.hash ||
      url.pathname !== "/" || !validQuery) {
    throw new Error("Enter a Firebase HTTPS database origin or a localhost emulator URL with ns.");
  }
  url.pathname = "/data_webrtc/v1/rooms/" + room + (child ? "/" + child : "") + ".json";
  url.searchParams.set("auth", token);
  return url;
}

function verifyHttp(response) {
  if (response.ok) return response;
  if (response.status === 401 || response.status === 403) {
    throw new Error("Firebase denied access. Check the room and its Firebase credentials.");
  }
  throw new Error("Firebase returned HTTP " + response.status + ".");
}

function requestSignal(signal, timeout = 10_000) {
  if (typeof AbortSignal.any === "function" && typeof AbortSignal.timeout === "function") {
    return AbortSignal.any([signal, AbortSignal.timeout(timeout)]);
  }
  const combined = new AbortController();
  const cancel = () => combined.abort(signal.reason);
  const timer = setTimeout(() => combined.abort(new DOMException("The request timed out.", "TimeoutError")), timeout);
  combined.signal.addEventListener("abort", () => {
    clearTimeout(timer);
    signal.removeEventListener("abort", cancel);
  }, {once: true});
  if (signal.aborted) cancel();
  else signal.addEventListener("abort", cancel, {once: true});
  return combined.signal;
}

function readDescription(url, signal, kind) {
  const deadline = requestSignal(signal, 120_000);
  return new Promise((resolve, reject) => {
    if (deadline.aborted) throw deadline.reason;
    const listener = new EventSource(url);
    let description = {};
    const abort = () => finish(deadline.reason.name === "TimeoutError"
      ? new Error("Timed out waiting for the WebRTC " + kind + ".") : deadline.reason);
    function finish(error, description) {
      deadline.removeEventListener("abort", abort);
      listener.close();
      if (error) reject(error);
      else resolve(description);
    }
    function onUpdate(event) {
      try {
        const {path, data} = JSON.parse(event.data);
        // Firebase sends the current value as the first put at the root.
        if (path === "/" && event.type === "put") description = data ?? {};
        else if (path === "/") description = {...description, ...data};
        else if (path === "/type" || path === "/sdp") description = {...description, [path.slice(1)]: data};
        if (description.type != null && description.sdp != null) finish(null, description);
      } catch (error) {
        finish(error);
      }
    }
    listener.addEventListener("put", onUpdate);
    listener.addEventListener("patch", onUpdate);
    listener.addEventListener("cancel", () => finish(new Error("The Firebase room is no longer accessible.")));
    listener.addEventListener("auth_revoked", () => finish(new Error("The Firebase ID token expired.")));
    listener.addEventListener("error", () => {
      if (listener.readyState === EventSource.CLOSED) finish(new Error("The Firebase listener closed."));
    });
    deadline.addEventListener("abort", abort, {once: true});
  });
}

function gatherIce(peer, signal) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(), 8_000);
    const abort = () => finish(signal.reason);
    function finish(error) {
      clearTimeout(timer);
      peer.removeEventListener("icegatheringstatechange", check);
      signal.removeEventListener("abort", abort);
      if (error) reject(error);
      else resolve();
    }
    function check() {
      if (peer.iceGatheringState === "complete") finish();
    }
    peer.addEventListener("icegatheringstatechange", check);
    signal.addEventListener("abort", abort, {once: true});
    if (signal.aborted) abort();
    else check();
  });
}
