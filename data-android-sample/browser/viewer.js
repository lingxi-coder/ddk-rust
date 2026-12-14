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

function setStatus(message) {
  if (status.textContent !== message) status.textContent = message;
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
  setStatus(message);
}

async function receiveVideo(session, offer, iceServers) {
  const {signal} = session.abort;
  signal.throwIfAborted();
  const peer = new RTCPeerConnection({iceServers});
  session.peer = peer;
  peer.addEventListener("track", ({track}) => {
    if (track.kind === "video") video.srcObject = new MediaStream([track]);
  }, {signal});
  peer.addEventListener("connectionstatechange", () => {
    if (peer.connectionState === "failed" || peer.connectionState === "closed") {
      release(session, "WebRTC connection ended. Create a new room on Android to reconnect.");
    } else if (peer.connectionState === "disconnected") {
      setStatus("Connection interrupted");
    } else if (peer.connectionState === "connected") {
      setStatus(video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA ?
        "Live" : "Connected. Waiting for video.");
    }
  }, {signal});
  setStatus("Connecting video");
  await peer.setRemoteDescription(offer);
  await peer.setLocalDescription(await peer.createAnswer());
  await gatherIce(peer, signal);
  const answer = peer.localDescription;
  if (!answer?.sdp.includes("a=candidate:")) throw new Error("No ICE candidate gathered. Check STUN/TURN settings.");
  return {type: answer.type, sdp: answer.sdp};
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
    setStatus("Waiting for Android");
    const offer = await readDescription(offerUrl, signal, "offer");
    if (offer?.type !== "offer" || typeof offer.sdp !== "string") {
      throw new Error("The Firebase room contains an invalid SDP offer.");
    }
    const answer = await receiveVideo(session, offer, iceServers);
    await fetch(answerUrl, {
      method: "PUT", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(answer), signal: requestSignal(signal),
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
    if (active.peer?.connectionState === "connected") setStatus("Live");
  }
});
form.addEventListener("submit", join);
leaveButton.addEventListener("click", () => release(active, "Disconnected"));
window.addEventListener("pagehide", () => { if (active) release(active, "Disconnected"); });
