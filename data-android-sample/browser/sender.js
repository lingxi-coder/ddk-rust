"use strict";

const form = document.querySelector("#send-form");
const database = document.querySelector("#database-url");
const publisher = document.querySelector("#publisher-uid");
const receiver = document.querySelector("#android-uid");
const token = document.querySelector("#id-token");
const iceInput = document.querySelector("#ice-servers");
const roomLabel = document.querySelector("#room-label");
const roomInput = document.querySelector("#room-id");
const startButton = document.querySelector("#start-send");
const stopButton = document.querySelector("#stop-send");
const video = document.querySelector("#camera");
const placeholder = document.querySelector("#empty-state");
const status = document.querySelector("#connection-status");
let active = null;

function showStatus(message) {
  if (status.textContent !== message) status.textContent = message;
}

function stop(session, message) {
  if (!session || active !== session) return;
  active = null;
  session.abort.abort();
  session.peer?.close();
  session.stream?.getTracks().forEach(track => track.stop());
  video.srcObject = null;
  placeholder.hidden = false;
  roomInput.value = "";
  roomInput.hidden = true;
  roomLabel.hidden = true;
  startButton.disabled = false;
  stopButton.disabled = true;
  showStatus(message);
  session.created?.finally(() => fetch(session.roomUrl, {
    method: "DELETE", keepalive: true, signal: AbortSignal.timeout(4_000),
  }))
    .catch(() => {});
}

async function publish(event) {
  event.preventDefault();
  if (active) return;
  const session = {abort: new AbortController()};
  active = session;
  const {signal} = session.abort;
  startButton.disabled = true;
  stopButton.disabled = false;
  try {
    if (!navigator.mediaDevices?.getUserMedia) throw new Error("Open the sender on HTTPS or localhost to use the camera.");
    const room = crypto.randomUUID();
    const credential = token.value.trim();
    const offererUid = publisher.value.trim();
    const answererUid = receiver.value.trim();
    if (!credential || !offererUid || !answererUid) throw new Error("Enter both Firebase UIDs and the browser's token.");
    session.roomUrl = roomUrl(database.value, room, null, credential);
    const offerUrl = roomUrl(database.value, room, "offer", credential);
    const answerUrl = roomUrl(database.value, room, "answer", credential);
    const iceServers = JSON.parse(iceInput.value.trim() || "[]");
    if (!Array.isArray(iceServers)) throw new Error("ICE servers must be a JSON array.");
    const codecs = RTCRtpReceiver.getCapabilities("video").codecs.filter(codec =>
      codec.mimeType.toLowerCase() === "video/h264" &&
      /(?:^|;)\s*packetization-mode=1(?:;|$)/.test(codec.sdpFmtpLine || ""));
    if (!codecs.length) throw new Error("This browser cannot send the required H.264 format.");

    showStatus("Opening camera");
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: false, video: {width: {ideal: 1280}, height: {ideal: 720}, frameRate: {ideal: 30}},
    });
    if (signal.aborted) {
      stream.getTracks().forEach(track => track.stop());
      return;
    }
    session.stream = stream;
    const track = stream.getVideoTracks()[0];
    track.addEventListener("ended", () => stop(session, "The camera was disconnected."), {signal});
    video.srcObject = stream;
    placeholder.hidden = true;

    const peer = new RTCPeerConnection({iceServers});
    session.peer = peer;
    const media = peer.addTransceiver(track, {direction: "sendonly", streams: [stream]});
    media.setCodecPreferences(codecs);
    peer.addEventListener("connectionstatechange", () => {
      if (peer.connectionState === "connected") showStatus("Sending live video");
      else if (peer.connectionState === "disconnected") showStatus("Connection interrupted");
      else if (peer.connectionState === "failed" || peer.connectionState === "closed") {
        stop(session, "WebRTC connection ended. Start a new room to reconnect.");
      }
    }, {signal});

    session.created = fetch(session.roomUrl, {
      method: "PUT", headers: {"Content-Type": "application/json"}, signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({offererUid, answererUid, createdAt: {".sv": "timestamp"}}),
    }).then(verifyHttp);
    await session.created;
    signal.throwIfAborted();
    await peer.setLocalDescription(await peer.createOffer());
    await gatherIce(peer, signal);
    const offer = peer.localDescription;
    if (!offer?.sdp.includes("a=candidate:")) throw new Error("No ICE candidate gathered. Check STUN/TURN settings.");
    await fetch(offerUrl, {
      method: "PUT", headers: {"Content-Type": "application/json"}, signal: requestSignal(signal),
      body: JSON.stringify({type: offer.type, sdp: offer.sdp}),
    }).then(verifyHttp);
    roomInput.value = room;
    roomLabel.hidden = false;
    roomInput.hidden = false;
    token.value = "";
    showStatus("Waiting for Android to join");
    const answer = await readDescription(answerUrl, signal, "answer");
    if (answer?.type !== "answer" || typeof answer.sdp !== "string") {
      throw new Error("The Firebase room contains an invalid SDP answer.");
    }
    await peer.setRemoteDescription(answer);
  } catch (error) {
    stop(session, error instanceof SyntaxError ? "Check the ICE servers JSON and Firebase response." : error.message);
  }
}

form.addEventListener("submit", publish);
stopButton.addEventListener("click", () => stop(active, "Disconnected"));
window.addEventListener("pagehide", () => stop(active, "Disconnected"));
