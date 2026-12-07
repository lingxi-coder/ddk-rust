//! Converts H.264 encoder output into self-contained Annex B access units at each IDR.

use h264_reader::nal::{Nal, RefNal, sps::SeqParameterSet};

const START_CODE: [u8; 4] = [0, 0, 0, 1];

/// Codec configuration for one H.264 encoding stream.
#[derive(Default)]
pub struct AnnexB {
    sps: Vec<u8>,
    pps: Vec<u8>,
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
        if self.sps.is_empty() {
            return None;
        }
        SeqParameterSet::from_bits(RefNal::new(&self.sps, &[], true).rbsp_bits())
            .ok()?
            .pixel_dimensions()
            .ok()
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
        let mut bytes = Vec::with_capacity(data.len() + self.sps.len() + self.pps.len() + 8);
        if idr {
            // Repeat both sets before every IDR, including after sender queue loss.
            if self.sps.is_empty() || self.pps.is_empty() {
                return None;
            }
            append(&mut bytes, &self.sps);
            append(&mut bytes, &self.pps);
        }
        for nal in nals {
            if !matches!(kind(nal), 7 | 8) {
                append(&mut bytes, nal);
            }
        }
        Some(AccessUnit { bytes, idr })
    }

    fn remember_parameters(&mut self, nals: &[&[u8]]) {
        for nal in nals {
            match kind(nal) {
                7 if self.sps != *nal => self.sps = nal.to_vec(),
                8 if self.pps != *nal => self.pps = nal.to_vec(),
                _ => {}
            }
        }
    }
}

fn kind(nal: &[u8]) -> u8 {
    nal[0] & 0x1f
}

fn append(out: &mut Vec<u8>, nal: &[u8]) {
    out.extend_from_slice(&START_CODE);
    out.extend_from_slice(nal);
}

fn nals(data: &[u8]) -> Option<Vec<&[u8]>> {
    // A length in the 256..511 range starts with the same bytes as a short start code.
    // Recognize length-prefixed input only when the full packet can be parsed that way.
    if let Some(units) = length_delimited(data) {
        return Some(units);
    }
    if !data.starts_with(&START_CODE) && !data.starts_with(&START_CODE[1..]) {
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
            units.push(&data[start..offset]);
        }
        offset += prefix;
        begin = Some(offset);
    }
    if let Some(start) = begin
        && start < data.len()
    {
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
}
