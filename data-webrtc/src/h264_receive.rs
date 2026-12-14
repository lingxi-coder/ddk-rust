use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtc::rtp::Packet;

use crate::ReceivedRtp;

const REORDER_PACKETS: i64 = 256;
const REORDER_TIME: Duration = Duration::from_millis(120);
pub const MAX_H264_FRAME_BYTES: usize = 4 * 1024 * 1024;
const START_CODE: [u8; 4] = [0, 0, 0, 1];
const MAX_PICTURE_FRAGMENTS: usize = 4096;

/// A complete H.264 picture from one RTP track, in Annex B format.
pub struct H264RtpFrame<P = Bytes> {
    pub bytes: P,
    pub timestamp: u32,
    pub lost_packets: u16,
}

pub enum H264RtpPayload {
    Contiguous(Bytes),
    Fragmented(H264RtpFragments),
}

/// Annex B headers and retained slices of the RTP payloads in decoding order.
#[derive(Default)]
pub struct H264RtpFragments {
    parts: Vec<H264NalFragment>,
    size: usize,
}

pub struct H264NalFragment {
    prefix: [u8; 5],
    prefix_len: u8,
    payload: Bytes,
}

impl H264NalFragment {
    pub fn annex_b_parts(&self) -> [&[u8]; 2] {
        [&self.prefix[..usize::from(self.prefix_len)], &self.payload]
    }

    /// The NAL type on its first fragment. FU-A continuations have no header.
    pub fn nal_type(&self) -> Option<u8> {
        match self.prefix_len {
            5 => Some(self.prefix[4] & 0x1f),
            4 => Some(self.payload[0] & 0x1f),
            _ => None,
        }
    }
}

impl H264RtpFragments {
    pub fn annex_b_len(&self) -> usize {
        self.size
    }

    pub fn nals(&self) -> impl Iterator<Item = &[H264NalFragment]> {
        let mut remaining = self.parts.as_slice();
        std::iter::from_fn(move || {
            if remaining.is_empty() {
                return None;
            }
            let end = remaining[1..]
                .iter()
                .position(|part| part.prefix_len != 0)
                .map_or(remaining.len(), |index| index + 1);
            let (nal, next) = remaining.split_at(end);
            remaining = next;
            Some(nal)
        })
    }

    fn flatten(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.size);
        for chunk in self.parts.iter().flat_map(H264NalFragment::annex_b_parts) {
            bytes.extend_from_slice(chunk);
        }
        bytes
    }
}

/// Reorders RFC 6184 single NAL, STAP-A and FU-A packets. A contiguous picture
/// is ready at its marker, and a hole expires even when the sender goes quiet.
#[derive(Default)]
pub struct H264RtpReceiver {
    retain_fragments: bool,
    ssrc: Option<u32>,
    next: Option<i64>,
    packets: BTreeMap<i64, Packet>,
    packet_bytes: usize,
    gap_since: Option<Instant>,
    picture: Option<Picture>,
    damaged_timestamp: Option<u32>,
    last_marker: Option<u32>,
    lost_packets: u16,
    discontinuity: bool,
}

struct Picture {
    timestamp: u32,
    started_at: Instant,
    bytes: Vec<u8>,
    fragments: Option<H264RtpFragments>,
    fragment_nal: Option<u8>,
}

impl H264RtpReceiver {
    /// Keep each payload as a slice until the decoder can supply its input buffer.
    pub fn retaining_fragments() -> Self {
        Self {
            retain_fragments: true,
            ..Self::default()
        }
    }

    pub fn ssrc(&self) -> Option<u32> {
        self.ssrc
    }

    pub fn push(&mut self, packet: ReceivedRtp) {
        let at = packet.at;
        self.push_packet(at, packet.into_packet());
    }

    fn push_packet(&mut self, at: Instant, packet: Packet) {
        if *self.ssrc.get_or_insert(packet.header.ssrc) != packet.header.ssrc {
            return;
        }
        let seq = packet.header.sequence_number;
        let reference = self
            .next
            .or_else(|| self.packets.first_key_value().map(|(&seq, _)| seq));
        let sequence = reference.map_or(i64::from(seq), |near| {
            near + i64::from(seq.wrapping_sub(near as u16) as i16)
        });
        if self.next.is_some_and(|next| sequence < next) || self.packets.contains_key(&sequence) {
            return;
        }
        if reference.is_some_and(|near| (sequence - near).abs() >= REORDER_PACKETS)
            || self.packets.len() >= REORDER_PACKETS as usize
            || self.packet_bytes + packet.payload.len() > MAX_H264_FRAME_BYTES
        {
            self.drop_picture(1);
            self.packets.clear();
            self.packet_bytes = 0;
            self.next = None;
            self.gap_since = None;
        }
        if packet.payload.len() <= MAX_H264_FRAME_BYTES {
            self.packet_bytes += packet.payload.len();
            self.packets.insert(sequence, packet);
            self.gap_since.get_or_insert(at);
        }
    }

    /// The next wall-clock deadline, even when no more RTP packets arrive.
    pub fn deadline(&self) -> Option<Instant> {
        self.gap_since
            .into_iter()
            .chain(self.picture.as_ref().map(|picture| picture.started_at))
            .min()
            .map(|at| at + REORDER_TIME)
    }

    pub fn take_discontinuity(&mut self) -> bool {
        std::mem::take(&mut self.discontinuity)
    }

    pub fn pop(&mut self) -> Option<H264RtpFrame> {
        self.pop_at(Instant::now())
    }

    fn pop_at(&mut self, now: Instant) -> Option<H264RtpFrame> {
        let frame = self.pop_payload_at(now)?;
        let bytes = match frame.bytes {
            H264RtpPayload::Contiguous(bytes) => bytes,
            H264RtpPayload::Fragmented(fragments) => fragments.flatten().into(),
        };
        Some(H264RtpFrame {
            bytes,
            timestamp: frame.timestamp,
            lost_packets: frame.lost_packets,
        })
    }

    pub fn pop_payload(&mut self) -> Option<H264RtpFrame<H264RtpPayload>> {
        self.pop_payload_at(Instant::now())
    }

    fn pop_payload_at(&mut self, now: Instant) -> Option<H264RtpFrame<H264RtpPayload>> {
        loop {
            if self
                .picture
                .as_ref()
                .is_some_and(|picture| now >= picture.started_at + REORDER_TIME)
            {
                self.drop_picture(1);
            }
            let Some((&first, packet)) = self.packets.first_key_value() else {
                self.gap_since = None;
                return None;
            };
            let expired = self
                .gap_since
                .is_some_and(|since| now >= since + REORDER_TIME);
            if let Some(next) = self.next {
                if first != next {
                    if !expired {
                        return None;
                    }
                    self.drop_picture((first - next).clamp(1, i64::from(u16::MAX)) as u16);
                    // Without a boundary, the first buffered packet can be the tail of a lost picture.
                    let packet = &self.packets[&first];
                    if !starts_picture(&packet.payload) {
                        self.damaged_timestamp = Some(packet.header.timestamp);
                    }
                }
            } else if !starts_partition(&packet.payload) && !expired {
                return None;
            }
            let packet = self.packets.pop_first().expect("first RTP packet exists").1;
            self.packet_bytes -= packet.payload.len();
            if self.packets.is_empty() {
                self.gap_since = None;
            }
            self.next = Some(first + 1);
            let timestamp = packet.header.timestamp;
            if packet.payload.is_empty() || self.last_marker == Some(timestamp) {
                continue;
            }
            if self
                .picture
                .as_ref()
                .is_some_and(|picture| picture.timestamp != timestamp)
            {
                self.drop_picture(1);
            }
            if self.damaged_timestamp == Some(timestamp) {
                continue;
            }
            let picture = self.picture.get_or_insert_with(|| Picture {
                timestamp,
                started_at: now,
                bytes: Vec::new(),
                fragments: self.retain_fragments.then(H264RtpFragments::default),
                fragment_nal: None,
            });
            if !picture.append(&packet.payload)
                || (packet.header.marker && picture.fragment_nal.is_some())
            {
                self.drop_picture(1);
                continue;
            }
            if packet.header.marker {
                let picture = self.picture.take().expect("marker follows a picture");
                self.damaged_timestamp = None;
                self.last_marker = Some(timestamp);
                return Some(H264RtpFrame {
                    bytes: picture.fragments.map_or_else(
                        || H264RtpPayload::Contiguous(picture.bytes.into()),
                        H264RtpPayload::Fragmented,
                    ),
                    timestamp,
                    lost_packets: std::mem::take(&mut self.lost_packets),
                });
            }
        }
    }

    fn drop_picture(&mut self, lost_packets: u16) {
        if let Some(picture) = self.picture.take() {
            self.damaged_timestamp = Some(picture.timestamp);
        }
        self.lost_packets = self.lost_packets.saturating_add(lost_packets);
        self.discontinuity = true;
    }
}

impl Picture {
    fn append_bytes(&mut self, prefix: &[u8], bytes: &[u8], packet: &Bytes) -> bool {
        if let Some(fragments) = &mut self.fragments {
            let size = fragments.size + prefix.len() + bytes.len();
            if size > MAX_H264_FRAME_BYTES {
                return false;
            }
            if size == fragments.size {
                return true;
            }
            if fragments.parts.len() < MAX_PICTURE_FRAGMENTS {
                let mut header = [0; 5];
                header[..prefix.len()].copy_from_slice(prefix);
                fragments.parts.push(H264NalFragment {
                    prefix: header,
                    prefix_len: prefix.len() as u8,
                    payload: packet.slice_ref(bytes),
                });
                fragments.size = size;
                return true;
            }
            // Tiny RTP fragments can exhaust descriptor space before the byte limit.
            self.bytes = fragments.flatten();
            self.fragments = None;
        }
        let size = self.bytes.len() + prefix.len() + bytes.len();
        if size > MAX_H264_FRAME_BYTES {
            return false;
        }
        if size > self.bytes.capacity() {
            let capacity = size.next_power_of_two().min(MAX_H264_FRAME_BYTES);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(prefix);
        self.bytes.extend_from_slice(bytes);
        true
    }

    fn append(&mut self, payload: &Bytes) -> bool {
        let [header, rest @ ..] = payload.as_ref() else {
            return false;
        };
        if header & 0x80 != 0 {
            return false;
        }
        match header & 0x1f {
            1..=23 if self.fragment_nal.is_none() => {
                self.append_bytes(&START_CODE, payload, payload)
            }
            24 if self.fragment_nal.is_none() && !rest.is_empty() => {
                let mut nals = rest;
                while !nals.is_empty() {
                    let [high, low, data @ ..] = nals else {
                        return false;
                    };
                    let size = usize::from(u16::from_be_bytes([*high, *low]));
                    let Some((nal, remaining)) = data.split_at_checked(size) else {
                        return false;
                    };
                    if !nal.first().is_some_and(|header| {
                        header & 0x80 == 0 && (1..=23).contains(&(header & 0x1f))
                    }) || !self.append_bytes(&START_CODE, nal, payload)
                    {
                        return false;
                    }
                    nals = remaining;
                }
                true
            }
            28 => {
                let [fragment, data @ ..] = rest else {
                    return false;
                };
                let nal = (header & 0xe0) | (fragment & 0x1f);
                if !(1..=23).contains(&(nal & 0x1f)) || fragment & 0x20 != 0 {
                    return false;
                }
                match (fragment & 0xc0, self.fragment_nal) {
                    (0x80, None) => {
                        self.fragment_nal = Some(nal);
                        self.append_bytes(&[0, 0, 0, 1, nal], data, payload)
                    }
                    (0 | 0x40, Some(previous)) if nal == previous => {
                        if fragment & 0x40 != 0 {
                            self.fragment_nal = None;
                        }
                        self.append_bytes(&[], data, payload)
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

fn starts_partition(payload: &[u8]) -> bool {
    match payload {
        [header, fragment, ..] if header & 0x1f == 28 => fragment & 0x80 != 0,
        [header, ..] => header & 0x1f != 28,
        [] => true,
    }
}

fn starts_picture(payload: &[u8]) -> bool {
    match payload {
        [header, fragment, ..] if header & 0x1f == 28 => {
            fragment & 0x80 != 0 && fragment & 0x1f == 5
        }
        [header, ..] => matches!(header & 0x1f, 5 | 7 | 9 | 24),
        [] => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(
        sequence_number: u16,
        timestamp: u32,
        marker: bool,
        payload: &'static [u8],
    ) -> Packet {
        Packet {
            header: rtc::rtp::Header {
                sequence_number,
                timestamp,
                marker,
                ssrc: 42,
                ..Default::default()
            },
            payload: Bytes::from_static(payload),
        }
    }

    #[test]
    fn marker_completes_the_last_picture_without_another_packet() {
        let mut receiver = H264RtpReceiver::default();
        let now = Instant::now();
        receiver.push_packet(
            now,
            packet(1, 9, false, &[24, 0, 2, 0x67, 1, 0, 2, 0x68, 2]),
        );
        assert!(receiver.pop_at(now).is_none());
        receiver.push_packet(now, packet(2, 9, true, &[0x65, 3]));
        let frame = receiver.pop_at(now).unwrap();
        assert_eq!(frame.timestamp, 9);
        assert_eq!(
            frame.bytes[..],
            [
                0, 0, 0, 1, 0x67, 1, 0, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 3
            ]
        );
        assert!(receiver.deadline().is_none());
    }

    #[test]
    fn reorders_fu_a_across_sequence_wrap_and_ignores_duplicate_packets() {
        let mut receiver = H264RtpReceiver::default();
        let now = Instant::now();
        receiver.push_packet(now, packet(0, 9, true, &[0x7c, 0x45, 3]));
        assert!(receiver.pop_at(now).is_none());
        receiver.push_packet(now, packet(u16::MAX - 1, 9, false, &[0x7c, 0x85, 1]));
        assert!(receiver.pop_at(now).is_none());
        receiver.push_packet(now, packet(u16::MAX - 1, 9, false, &[0x7c, 0x85, 1]));
        receiver.push_packet(now, packet(u16::MAX, 9, false, &[0x7c, 0x05, 2]));
        assert_eq!(
            receiver.pop_at(now).unwrap().bytes[..],
            [0, 0, 0, 1, 0x65, 1, 2, 3]
        );
        assert!(receiver.pop_at(now).is_none());
    }

    #[test]
    fn retains_aggregation_and_reordered_fragments_as_annex_b_nals() {
        let now = Instant::now();
        let mut receiver = H264RtpReceiver::retaining_fragments();
        receiver.push_packet(
            now,
            packet(10, 9, false, &[24, 0, 2, 0x67, 1, 0, 2, 0x68, 2]),
        );
        receiver.push_packet(now, packet(12, 9, true, &[0x7c, 0x45, 4]));
        assert!(receiver.pop_payload_at(now).is_none());
        let start = packet(11, 9, false, &[0x7c, 0x85, 3]);
        let original = start.payload.clone();
        receiver.push_packet(now, start);
        let H264RtpPayload::Fragmented(fragments) = receiver.pop_payload_at(now).unwrap().bytes
        else {
            panic!("expected retained RTP slices");
        };
        let nals: Vec<_> = fragments.nals().collect();
        assert_eq!(
            nals.iter()
                .map(|nal| nal[0].nal_type().unwrap())
                .collect::<Vec<_>>(),
            [7, 8, 5]
        );
        assert_eq!(nals[2][0].payload.as_ptr(), original[2..].as_ptr());
        assert_eq!(
            fragments.flatten(),
            [
                0, 0, 0, 1, 0x67, 1, 0, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 3, 4
            ]
        );
    }

    #[test]
    fn incomplete_picture_expires_without_traffic_and_next_idr_recovers() {
        let mut receiver = H264RtpReceiver::default();
        let now = Instant::now();
        receiver.push_packet(now, packet(1, 9, false, &[0x7c, 0x85, 1]));
        assert!(receiver.pop_at(now).is_none());
        let deadline = receiver.deadline().unwrap();
        assert!(receiver.pop_at(deadline).is_none());
        assert!(receiver.take_discontinuity());
        assert!(receiver.deadline().is_none());
        receiver.push_packet(deadline, packet(3, 9, true, &[0x7c, 0x45, 3]));
        receiver.push_packet(deadline, packet(4, 12, true, &[0x65, 42]));
        let frame = receiver.pop_at(deadline + REORDER_TIME).unwrap();
        assert_eq!(frame.bytes[..], [0, 0, 0, 1, 0x65, 42]);
        assert!(frame.lost_packets > 0);
    }

    #[test]
    fn rejects_invalid_aggregation_and_caps_growth_before_appending() {
        let mut receiver = H264RtpReceiver::default();
        let now = Instant::now();
        receiver.push_packet(now, packet(1, 9, true, &[24, 0, 2, 0x67, 1, 0]));
        assert!(receiver.pop_at(now).is_none());
        assert!(receiver.take_discontinuity());
        let mut picture = Picture {
            timestamp: 0,
            started_at: now,
            bytes: vec![0; MAX_H264_FRAME_BYTES - 4],
            fragments: None,
            fragment_nal: None,
        };
        assert!(!picture.append(&Bytes::from_static(&[0x61])));
        assert_eq!(picture.bytes.len(), MAX_H264_FRAME_BYTES - 4);
    }
}
