"use strict";

const form = document.querySelector("#join-form");
const databaseInput = document.querySelector("#database-url");
const roomInput = document.querySelector("#room-id");
const tokenInput = document.querySelector("#id-token");
const iceInput = document.querySelector("#ice-servers");
const joinButton = document.querySelector("#join");
const leaveButton = document.querySelector("#leave");
const video = document.querySelector("#camera");
const emptyState = document.querySelector("#empty-state");
const status = document.querySelector("#connection-status");
let active = null;

const params = new URLSearchParams(location.search);
databaseInput.value = params.get("database") || "";
roomInput.value = params.get("room") || "";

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
  url.pathname = "/data_webrtc/v1/rooms/" + room + "/" + child + ".json";
  url.searchParams.set("auth", token);
  return url;
}

function verifyHttp(response) {
  if (response.ok) return response;
  if (response.status === 401 || response.status === 403) {
    throw new Error("Firebase denied access. Check the room ID and the invited viewer token.");
  }
  throw new Error("Firebase returned HTTP " + response.status + ".");
}

async function readOffer(url, signal) {
  const value = await fetch(url, {signal, cache: "no-store"}).then(verifyHttp).then(r => r.json());
  if (value !== null) return value;

  return new Promise((resolve, reject) => {
    const listener = new EventSource(url);
    const timer = setTimeout(() => finish(new Error("Timed out waiting for the Android offer.")), 120_000);
    const abort = () => finish(signal.reason);
    function finish(error, offer) {
      clearTimeout(timer);
      signal.removeEventListener("abort", abort);
      listener.close();
      if (error) reject(error);
      else resolve(offer);
    }
    async function onUpdate(event) {
      try {
        const update = JSON.parse(event.data);
        const offer = event.type === "put" && update.path === "/" ? update.data :
          await fetch(url, {signal, cache: "no-store"}).then(verifyHttp).then(r => r.json());
        if (offer !== null) finish(null, offer);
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

function release(session, message) {
  if (!session || active !== session) return;
  active = null;
  session.abort.abort();
  session.peer?.close();
  video.srcObject = null;
  emptyState.hidden = false;
  joinButton.disabled = false;
  leaveButton.disabled = true;
  status.textContent = message;
}

async function join(event) {
  event.preventDefault();
  if (active) return;
  const session = {abort: new AbortController(), peer: null};
  const {signal} = session.abort;
  active = session;
  joinButton.disabled = true;
  leaveButton.disabled = false;
  try {
    const id = roomInput.value.trim().toLowerCase();
    if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) {
      throw new Error("Enter the Room ID shown on Android.");
    }
    const token = tokenInput.value.trim();
    const offerUrl = roomUrl(databaseInput.value, id, "offer", token);
    const answerUrl = roomUrl(databaseInput.value, id, "answer", token);
    const iceServers = JSON.parse(iceInput.value.trim() || "[]");
    if (!Array.isArray(iceServers)) throw new Error("ICE servers must be a JSON array.");
    status.textContent = "Waiting for Android";
    const offer = await readOffer(offerUrl, signal);
    if (offer?.type !== "offer" || typeof offer.sdp !== "string") {
      throw new Error("The Firebase room contains an invalid SDP offer.");
    }
    signal.throwIfAborted();
    const peer = new RTCPeerConnection({iceServers});
    session.peer = peer;
    peer.addEventListener("track", (trackEvent) => {
      if (active !== session || trackEvent.track.kind !== "video") return;
      video.srcObject = new MediaStream([trackEvent.track]);
    });
    peer.addEventListener("connectionstatechange", () => {
      if (active !== session) return;
      if (peer.connectionState === "failed" || peer.connectionState === "closed") {
        release(session, "WebRTC connection ended. Create a new room on Android to reconnect.");
      } else if (peer.connectionState === "disconnected") {
        status.textContent = "Connection interrupted";
      } else if (peer.connectionState === "connected") {
        status.textContent = video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA ? "Live" : "Connected. Waiting for video.";
      }
    });
    status.textContent = "Connecting video";
    await peer.setRemoteDescription(offer);
    await peer.setLocalDescription(await peer.createAnswer());
    await gatherIce(peer, signal);
    const answer = peer.localDescription;
    if (!answer?.sdp.includes("a=candidate:")) throw new Error("No ICE candidate gathered. Check STUN/TURN settings.");
    await fetch(answerUrl, {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({type: "answer", sdp: answer.sdp}), signal,
    }).then(verifyHttp);
    tokenInput.value = "";
  } catch (error) {
    if (active === session) release(session,
      error instanceof SyntaxError ? "Check the ICE servers JSON and Firebase response." : error.message);
  }
}

video.addEventListener("loadeddata", () => {
  if (active && video.srcObject) {
    emptyState.hidden = true;
    status.textContent = "Live";
  }
});
form.addEventListener("submit", join);
leaveButton.addEventListener("click", () => release(active, "Disconnected"));
window.addEventListener("pagehide", () => { if (active) release(active, "Disconnected"); });
