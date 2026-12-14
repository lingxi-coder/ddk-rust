//! Converts H.264 encoder output into self-contained Annex B access units at each IDR.

use bytes::Bytes;
use h264_reader::nal::{
    Nal, RefNal,
    sps::{FrameMbsFlags, SeqParameterSet},
};

const START_CODE: [u8; 4] = [0, 0, 0, 1];
const MAX_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of NAL units accepted in one access unit.
pub const MAX_ANNEX_B_NALS: usize = 1024;
/// Maximum encoded size of one SPS or PPS, excluding its Annex B start code.
pub const MAX_PARAMETER_BYTES: usize = 64 * 1024;

/// Codec configuration for one H.264 encoding stream.
#[derive(Default)]
pub struct AnnexB {
    sps: Vec<u8>,
    pps: Vec<u8>,
    dimensions: Option<(u32, u32)>,
    generation: u64,
}

pub struct AccessUnit {
    /// One access unit with four-byte Annex B start codes.
    pub bytes: Vec<u8>,
    /// Whether this access unit contains an IDR picture.
    pub idr: bool,
}

impl AnnexB {
    /// Parameter sets with Annex B start codes for a platform decoder's configuration.
    pub fn decoder_config(&self) -> Option<[Vec<u8>; 2]> {
        if self.sps.is_empty() || self.pps.is_empty() {
            return None;
        }
        Some([&self.sps, &self.pps].map(|parameter_set| {
            let mut data = Vec::with_capacity(START_CODE.len() + parameter_set.len());
            append(&mut data, parameter_set);
            data
        }))
    }

    /// Cropped picture dimensions from the most recent H.264 sequence parameter set.
    pub fn dimensions(&self) -> Option<(u32, u32)> {
        self.dimensions
    }

    pub fn configuration_generation(&self) -> u64 {
        self.generation
    }

    pub fn has_decoder_config(&self) -> bool {
        self.dimensions.is_some() && !self.pps.is_empty()
    }

    /// Cache the parameter sets from encoder configuration or an in-band update.
    /// Accepts Annex B and four-byte length-prefixed encoder buffers.
    pub fn update_parameter_sets(&mut self, data: &[u8]) {
        if let Some(nals) = nals(data) {
            self.remember_parameters(&nals);
        }
    }

    /// Normalize one picture. When `require_idr` is set, skip inter frames until an
    /// IDR with both parameter sets is available for a decoder to resume.
    pub fn access_unit(&mut self, data: &[u8], require_idr: bool) -> Option<AccessUnit> {
        let nals = nals(data)?;
        self.remember_parameters(&nals);
        let idr = nals.iter().any(|nal| kind(nal) == 5);
        if require_idr && !idr || !nals.iter().any(|nal| matches!(kind(nal), 1..=5)) {
            return None;
        }
        Some(AccessUnit {
            bytes: self.normalized(nals, idr)?,
            idr,
        })
    }

    /// Reuse the depacketizer allocation when a complete Annex B picture already
    /// carries the configuration it needs. Missing IDR configuration is prepended.
    pub fn received_picture(&mut self, data: Bytes, require_idr: bool) -> Option<(Bytes, bool)> {
        let nals = annex_b_nals(&data)?;
        self.remember_parameters(&nals);
        let first_slice = nals.iter().position(|nal| matches!(kind(nal), 1..=5))?;
        let idr = nals[first_slice..].iter().any(|nal| kind(nal) == 5);
        if (require_idr && !idr) || !self.has_decoder_config() {
            return None;
        }
        if !idr
            || [&self.sps, &self.pps]
                .into_iter()
                .all(|set| nals[..first_slice].contains(&set.as_slice()))
        {
            return Some((data, idr));
        }
        Some((self.normalized(nals, idr)?.into(), idr))
    }

    fn normalized(&self, nals: Vec<&[u8]>, idr: bool) -> Option<Vec<u8>> {
        let parameter_size = if idr {
            if self.sps.is_empty() || self.pps.is_empty() {
                return None;
            }
            self.sps.len() + self.pps.len() + 2 * START_CODE.len()
        } else {
            0
        };
        let size = parameter_size
            + nals
                .iter()
                .filter(|nal| !matches!(kind(nal), 7 | 8))
                .map(|nal| nal.len() + START_CODE.len())
                .sum::<usize>();
        if size > MAX_BYTES {
            return None;
        }
        let mut bytes = Vec::with_capacity(size);
        if idr {
            append(&mut bytes, &self.sps);
            append(&mut bytes, &self.pps);
        }
        for nal in nals {
            if !matches!(kind(nal), 7 | 8) {
                append(&mut bytes, nal);
            }
        }
        Some(bytes)
    }

    fn remember_parameters(&mut self, nals: &[&[u8]]) {
        for nal in nals {
            match kind(nal) {
                7 if self.sps != *nal => {
                    self.sps.clear();
                    self.dimensions = None;
                    if nal.len() <= MAX_PARAMETER_BYTES {
                        self.sps.extend_from_slice(nal);
                        self.dimensions = decoder_dimensions(nal);
                    }
                    self.generation += 1;
                }
                8 if self.pps != *nal => {
                    self.pps.clear();
                    if nal.len() <= MAX_PARAMETER_BYTES {
                        self.pps.extend_from_slice(nal);
                    }
                    self.generation += 1;
                }
                _ => {}
            }
        }
    }
}

fn decoder_dimensions(nal: &[u8]) -> Option<(u32, u32)> {
    let sps = SeqParameterSet::from_bits(RefNal::new(nal, &[], true).rbsp_bits()).ok()?;
    let width = sps
        .pic_width_in_mbs_minus1
        .checked_add(1)?
        .checked_mul(16)?;
    let mbs_height = if matches!(sps.frame_mbs_flags, FrameMbsFlags::Frames) {
        16
    } else {
        32
    };
    let height = sps
        .pic_height_in_map_units_minus1
        .checked_add(1)?
        .checked_mul(mbs_height)?;
    let pixels = width.checked_mul(height)?;
    let buffers = sps
        .vui_parameters
        .as_ref()
        .and_then(|vui| vui.bitstream_restrictions.as_ref())
        .map_or(sps.max_num_ref_frames, |restriction| {
            restriction.max_dec_frame_buffering
        })
        .max(1);
    if width > 4096
        || height > 4096
        || pixels > 4096 * 2304
        || buffers > 16
        || pixels.checked_mul(buffers)? > 64 * 1024 * 1024
    {
        return None;
    }
    sps.pixel_dimensions()
        .ok()
        .filter(|&(w, h)| w > 0 && h > 0 && w <= width && h <= height)
}

fn kind(nal: &[u8]) -> u8 {
    nal[0] & 0x1f
}

fn append(out: &mut Vec<u8>, nal: &[u8]) {
    out.extend_from_slice(&START_CODE);
    out.extend_from_slice(nal);
}

fn nals(data: &[u8]) -> Option<Vec<&[u8]>> {
    if data.len() > MAX_BYTES {
        return None;
    }
    // A length in the 256..511 range starts with the same bytes as a short start code.
    // Recognize length-prefixed input only when the full packet can be parsed that way.
    if let Some(units) = length_delimited(data) {
        return Some(units);
    }
    annex_b_nals(data)
}

fn annex_b_nals(data: &[u8]) -> Option<Vec<&[u8]>> {
    if data.len() > MAX_BYTES
        || (!data.starts_with(&START_CODE) && !data.starts_with(&START_CODE[1..]))
    {
        return None;
    }
    let mut units = Vec::new();
    let mut offset = 0;
    let mut begin = None;
    while offset + 3 <= data.len() {
        let rest = &data[offset..];
        let prefix = if rest.starts_with(&START_CODE) {
            4
        } else if rest.starts_with(&START_CODE[1..]) {
            3
        } else {
            offset += 1;
            continue;
        };
        if let Some(start) = begin
            && offset > start
        {
            if units.len() == MAX_ANNEX_B_NALS {
                return None;
            }
            units.push(&data[start..offset]);
        }
        offset += prefix;
        begin = Some(offset);
    }
    if let Some(start) = begin
        && start < data.len()
    {
        if units.len() == MAX_ANNEX_B_NALS {
            return None;
        }
        units.push(&data[start..]);
    }
    (!units.is_empty()).then_some(units)
}

fn length_delimited(mut data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut units = Vec::new();
    while !data.is_empty() {
        let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
        let end = 4_usize.checked_add(len)?;
        let nal = data.get(4..end)?;
        if nal.is_empty() || !matches!(kind(nal), 1..=23) || nal[0] & 0x80 != 0 {
            return None;
        }
        if units.len() == MAX_ANNEX_B_NALS {
            return None;
        }
        units.push(nal);
        data = data.get(end..)?;
    }
    (!units.is_empty()).then_some(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_parameter_sets_at_idr_and_discards_deltas_after_a_gap() {
        let mut avc = AnnexB::default();
        avc.update_parameter_sets(&[0, 0, 0, 1, 0x67, 0x42, 0, 0, 1, 0x68, 1]);
        assert!(avc.access_unit(&[0, 0, 1, 0x61, 3], true).is_none());
        let frame = avc.access_unit(&[0, 0, 0, 2, 0x65, 4], true).unwrap();
        assert!(frame.idr);
        assert_eq!(
            frame.bytes,
            [
                0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 1, 0, 0, 0, 1, 0x65, 4
            ]
        );
        assert!(avc.access_unit(&[0, 0, 0, 9, 0x61], false).is_none());
    }

    #[test]
    fn understands_length_prefix_that_starts_with_annex_b_bytes() {
        let mut data = Vec::from(300_u32.to_be_bytes());
        data.extend(std::iter::repeat_n(0x61, 300));
        assert_eq!(nals(&data).unwrap(), vec![&data[4..]]);
    }

    #[test]
    fn received_picture_reuses_bytes_and_unchanged_configuration() {
        let mut avc = AnnexB::default();
        let idr = Bytes::from_static(&[
            0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0xd9, 0x00, 0xa0, 0x2f, 0xf9, 0x70, 0x16, 0xd4,
            0xa0, 0, 0, 3, 0, 0x20, 0, 0, 7, 0x91, 0xe2, 0xc5, 0xc9, 0, 0, 0, 1, 0x68, 0xcb, 0x83,
            0xcb, 0x20, 0, 0, 0, 1, 0x65, 0x80,
        ]);
        let received = avc.received_picture(idr.clone(), true).unwrap();
        assert!(received.1);
        assert_eq!(received.0.as_ptr(), idr.as_ptr());
        assert_eq!(avc.dimensions(), Some((640, 360)));
        let generation = avc.configuration_generation();
        avc.received_picture(idr, false).unwrap();
        assert_eq!(avc.configuration_generation(), generation);
        let delta = Bytes::from_static(&[0, 0, 0, 1, 0x61, 0x80]);
        assert!(avc.received_picture(delta.clone(), true).is_none());
        assert_eq!(
            avc.received_picture(delta.clone(), false)
                .unwrap()
                .0
                .as_ptr(),
            delta.as_ptr()
        );
    }
}
