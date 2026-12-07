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

async function readDescription(url, signal, kind) {
  const value = await fetch(url, {signal, cache: "no-store"}).then(verifyHttp).then(r => r.json());
  if (value !== null) return value;

  return new Promise((resolve, reject) => {
    const listener = new EventSource(url);
    const timer = setTimeout(() => finish(new Error("Timed out waiting for the WebRTC " + kind + ".")), 120_000);
    const abort = () => finish(signal.reason);
    function finish(error, description) {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      listener.close();
      if (error) reject(error);
      else resolve(description);
    }
    async function onUpdate(event) {
      try {
        const update = JSON.parse(event.data);
        const description = event.type === "put" && update.path === "/" ? update.data :
          await fetch(url, {signal, cache: "no-store"}).then(verifyHttp).then(r => r.json());
        if (description !== null) finish(null, description);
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
    signal.addEventListener("abort", abort, {once: true});
    if (signal.aborted) abort();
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
