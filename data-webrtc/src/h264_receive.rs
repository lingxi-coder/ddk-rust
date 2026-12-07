use std::time::{Duration, Instant};

use bytes::Bytes;
use rtc::media::io::sample_builder::SampleBuilder;
use rtc::rtp::{codec::h264::H264Packet, packetizer::Depacketizer};
use rtc::shared::error::{Error, Result};

use crate::ReceivedRtp;

/// A complete H.264 picture from one RTP track, in Annex B format.
pub struct H264RtpFrame {
    pub bytes: Bytes,
    pub timestamp: u32,
    pub lost_packets: u16,
}

/// Reorders and depacketizes one RFC 6184 track. Encoded pictures usually become
/// available when the first packet of the following picture arrives.
pub struct H264RtpReceiver {
    ssrc: Option<u32>,
    samples: SampleBuilder<AvcPayload>,
}

impl Default for H264RtpReceiver {
    fn default() -> Self {
        Self {
            ssrc: None,
            samples: SampleBuilder::new(256, AvcPayload::default(), 90_000)
                .with_max_time_delay(Duration::from_millis(120)),
        }
    }
}

impl H264RtpReceiver {
    pub fn ssrc(&self) -> Option<u32> {
        self.ssrc
    }

    pub fn push(&mut self, packet: ReceivedRtp) {
        let Ok(rtp) = packet.packet() else { return };
        if *self.ssrc.get_or_insert(rtp.header.ssrc) == rtp.header.ssrc {
            self.samples.push(packet.at, rtp);
        }
    }

    pub fn pop(&mut self) -> Option<H264RtpFrame> {
        let sample = self.samples.pop(Instant::now())?;
        Some(H264RtpFrame {
            bytes: sample.data,
            timestamp: sample.packet_timestamp,
            lost_packets: sample
                .prev_dropped_packets
                .saturating_sub(sample.prev_padding_packets),
        })
    }
}

/// Guard the upstream parser's length reads and reset incomplete FU-A fragments.
#[derive(Default)]
struct AvcPayload {
    inner: H264Packet,
    fragmenting: bool,
}

impl Depacketizer for AvcPayload {
    fn depacketize(&mut self, payload: &Bytes) -> Result<Bytes> {
        let Some(&header) = payload.first() else {
            return Err(Error::ErrShortPacket);
        };
        match header & 0x1f {
            24 if !valid_stap_a(&payload[1..]) => return Err(Error::ErrShortPacket),
            28 => {
                let Some(&fragment) = payload.get(1) else {
                    return Err(Error::ErrShortPacket);
                };
                if fragment & 0x80 != 0 {
                    self.inner = H264Packet::default();
                } else if !self.fragmenting {
                    return Err(Error::ErrShortPacket);
                }
                self.fragmenting = fragment & 0x40 == 0;
            }
            _ if self.fragmenting => {
                self.inner = H264Packet::default();
                self.fragmenting = false;
            }
            _ => {}
        }
        self.inner.depacketize(payload)
    }

    fn is_partition_head(&self, payload: &Bytes) -> bool {
        self.inner.is_partition_head(payload)
    }

    fn is_partition_tail(&self, marker: bool, payload: &Bytes) -> bool {
        self.inner.is_partition_tail(marker, payload)
    }
}

fn valid_stap_a(mut nals: &[u8]) -> bool {
    while !nals.is_empty() {
        let [high, low, data @ ..] = nals else {
            return false;
        };
        let size = u16::from_be_bytes([*high, *low]) as usize;
        if size == 0 || size > data.len() {
            return false;
        }
        nals = &data[size..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_stap_lengths_and_discards_a_fragment_missing_its_start() {
        let mut payload = AvcPayload::default();
        assert!(
            payload
                .depacketize(&Bytes::from_static(&[24, 0, 2, 0x67, 1, 0]))
                .is_err()
        );
        assert!(
            payload
                .depacketize(&Bytes::from_static(&[28, 0x45, 1]))
                .is_err()
        );
        assert!(
            payload
                .depacketize(&Bytes::from_static(&[28, 0x85, 1]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            payload
                .depacketize(&Bytes::from_static(&[28, 0x45, 2]))
                .unwrap(),
            &[0, 0, 0, 1, 5, 1, 2][..]
        );
    }
}
