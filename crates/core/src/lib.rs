// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of Open5GS `lib/proto/types.c` (identity helpers).
// Original C code: Copyright (C) 2019-2025 by Sukchan Lee <acetcom@gmail.com>.

//! Core 3GPP identity types shared by every network function.
//!
//! This crate is the Rust counterpart of the identity helpers in Open5GS
//! `lib/proto/types.c`. Every type validates its input on construction, so
//! a value that exists is always well formed.

#![forbid(unsafe_code)]

use std::fmt;

/// Errors produced while parsing or building identities.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An MCC outside `000..=999`.
    #[error("invalid MCC {0}")]
    InvalidMcc(u16),
    /// An MNC that does not fit its declared length.
    #[error("invalid MNC {mnc} for length {len}")]
    InvalidMnc {
        /// The MNC value.
        mnc: u16,
        /// The declared MNC length (2 or 3).
        len: u8,
    },
    /// A string that is not made of decimal digits only.
    #[error("invalid digit string {0:?}")]
    InvalidDigits(String),
    /// A hexadecimal string of the wrong size or alphabet.
    #[error("invalid hex string {0:?}")]
    InvalidHex(String),
    /// A value outside its allowed range.
    #[error("{field} out of range: {value}")]
    OutOfRange {
        /// Name of the field.
        field: &'static str,
        /// The rejected value.
        value: u32,
    },
    /// A malformed `type-value` identity such as `imsi-001010000000001`.
    #[error("invalid identity {0:?}")]
    InvalidIdentity(String),
    /// A malformed DNS-label encoded FQDN.
    #[error("invalid FQDN encoding")]
    InvalidFqdn,
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Maximum number of digits in an IMSI (TS 23.003).
pub const MAX_IMSI_BCD_LEN: usize = 15;
/// Maximum number of digits in an IMEISV (TS 23.003).
pub const MAX_IMEISV_BCD_LEN: usize = 16;
/// Maximum FQDN length accepted by the decoder.
pub const MAX_FQDN_LEN: usize = 256;

// ---------------------------------------------------------------------------
// PLMN identity
// ---------------------------------------------------------------------------

/// A PLMN identity: Mobile Country Code plus Mobile Network Code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlmnId {
    mcc: u16,
    mnc: u16,
    mnc_len: u8,
}

impl PlmnId {
    /// Builds a PLMN identity, rejecting out-of-range values.
    ///
    /// Port of `ogs_plmn_id_build()`.
    pub fn new(mcc: u16, mnc: u16, mnc_len: u8) -> Result<Self> {
        if mcc > 999 {
            return Err(Error::InvalidMcc(mcc));
        }
        let max = match mnc_len {
            2 => 99,
            3 => 999,
            _ => return Err(Error::InvalidMnc { mnc, len: mnc_len }),
        };
        if mnc > max {
            return Err(Error::InvalidMnc { mnc, len: mnc_len });
        }
        Ok(Self { mcc, mnc, mnc_len })
    }

    /// Parses decimal MCC and MNC strings. The MNC length is taken from the
    /// string, so `"70"` and `"070"` are different networks.
    pub fn from_strings(mcc: &str, mnc: &str) -> Result<Self> {
        let mcc_v = parse_digits(mcc, 3, 3)?;
        let mnc_v = parse_digits(mnc, 2, 3)?;
        // parse_digits bounds the length to 2..=3, so this cannot truncate.
        let mnc_len = u8::try_from(mnc.len()).map_err(|_| Error::InvalidDigits(mnc.into()))?;
        Self::new(mcc_v, mnc_v, mnc_len)
    }

    /// Mobile Country Code.
    pub fn mcc(&self) -> u16 {
        self.mcc
    }

    /// Mobile Network Code.
    pub fn mnc(&self) -> u16 {
        self.mnc
    }

    /// Number of MNC digits (2 or 3).
    pub fn mnc_len(&self) -> u8 {
        self.mnc_len
    }

    /// MCC as a zero-padded three digit string.
    pub fn mcc_string(&self) -> String {
        format!("{:03}", self.mcc)
    }

    /// MNC as a zero-padded string of its own length.
    pub fn mnc_string(&self) -> String {
        if self.mnc_len == 2 {
            format!("{:02}", self.mnc)
        } else {
            format!("{:03}", self.mnc)
        }
    }

    fn digits(&self) -> ([u8; 3], [u8; 3]) {
        let d = |v: u16, p: u16| ((v / p) % 10) as u8;
        let mcc = [d(self.mcc, 100), d(self.mcc, 10), d(self.mcc, 1)];
        let mnc = [d(self.mnc, 100), d(self.mnc, 10), d(self.mnc, 1)];
        (mcc, mnc)
    }

    /// Encodes the identity in the TBCD layout used by NGAP, GTP, PFCP and
    /// Diameter (`ogs_plmn_id_t`).
    pub fn to_bytes(&self) -> [u8; 3] {
        let (mcc, mnc) = self.digits();
        if self.mnc_len == 2 {
            [
                (mcc[1] << 4) | mcc[0],
                0xf0 | mcc[2],
                (mnc[2] << 4) | mnc[1],
            ]
        } else {
            [
                (mcc[1] << 4) | mcc[0],
                (mnc[0] << 4) | mcc[2],
                (mnc[2] << 4) | mnc[1],
            ]
        }
    }

    /// Decodes the TBCD layout produced by [`PlmnId::to_bytes`].
    pub fn from_bytes(b: [u8; 3]) -> Result<Self> {
        let (mcc1, mcc2, mcc3) = (b[0] & 0x0f, b[0] >> 4, b[1] & 0x0f);
        let (mnc1, mnc2, mnc3) = (b[1] >> 4, b[2] & 0x0f, b[2] >> 4);
        check_digits(&[mcc1, mcc2, mcc3, mnc2, mnc3])?;
        let mcc = u16::from(mcc1) * 100 + u16::from(mcc2) * 10 + u16::from(mcc3);
        if mnc1 == 0xf {
            Self::new(mcc, u16::from(mnc2) * 10 + u16::from(mnc3), 2)
        } else {
            check_digits(&[mnc1])?;
            let mnc = u16::from(mnc1) * 100 + u16::from(mnc2) * 10 + u16::from(mnc3);
            Self::new(mcc, mnc, 3)
        }
    }

    /// Encodes the identity in the TS 24.008 NAS layout
    /// (`ogs_nas_plmn_id_t`), which orders three digit MNCs differently.
    pub fn to_nas_bytes(&self) -> [u8; 3] {
        let (mcc, mnc) = self.digits();
        if self.mnc_len == 2 {
            [
                (mcc[1] << 4) | mcc[0],
                0xf0 | mcc[2],
                (mnc[2] << 4) | mnc[1],
            ]
        } else {
            [
                (mcc[1] << 4) | mcc[0],
                (mnc[2] << 4) | mcc[2],
                (mnc[1] << 4) | mnc[0],
            ]
        }
    }

    /// Decodes the TS 24.008 NAS layout produced by [`PlmnId::to_nas_bytes`].
    pub fn from_nas_bytes(b: [u8; 3]) -> Result<Self> {
        let (mcc1, mcc2, mcc3) = (b[0] & 0x0f, b[0] >> 4, b[1] & 0x0f);
        check_digits(&[mcc1, mcc2, mcc3])?;
        let mcc = u16::from(mcc1) * 100 + u16::from(mcc2) * 10 + u16::from(mcc3);
        let (d1, d2, d3) = (b[2] & 0x0f, b[2] >> 4, b[1] >> 4);
        if d3 == 0xf {
            check_digits(&[d1, d2])?;
            Self::new(mcc, u16::from(d1) * 10 + u16::from(d2), 2)
        } else {
            check_digits(&[d1, d2, d3])?;
            let mnc = u16::from(d1) * 100 + u16::from(d2) * 10 + u16::from(d3);
            Self::new(mcc, mnc, 3)
        }
    }

    /// Serving network name used in 5G AKA key derivation (TS 24.501 9.12.1).
    pub fn serving_network_name(&self) -> String {
        format!("5G:mnc{:03}.mcc{:03}.3gppnetwork.org", self.mnc, self.mcc)
    }

    /// Home network domain (TS 23.003 28.2).
    pub fn home_network_domain(&self) -> String {
        format!("5gc.mnc{:03}.mcc{:03}.3gppnetwork.org", self.mnc, self.mcc)
    }

    /// NRF FQDN in the home network domain.
    pub fn nrf_fqdn(&self) -> String {
        format!("nrf.{}", self.home_network_domain())
    }

    /// NSSF FQDN in the home network domain.
    pub fn nssf_fqdn(&self) -> String {
        format!("nssf.{}", self.home_network_domain())
    }

    /// DNN operator identifier (TS 23.003 9.1.2).
    pub fn dnn_oi(&self) -> String {
        format!("mnc{:03}.mcc{:03}.gprs", self.mnc, self.mcc)
    }
}

impl fmt::Display for PlmnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.mcc_string(), self.mnc_string())
    }
}

fn check_digits(d: &[u8]) -> Result<()> {
    if d.iter().all(|x| *x <= 9) {
        Ok(())
    } else {
        Err(Error::InvalidDigits(format!("{d:?}")))
    }
}

fn parse_digits(s: &str, min: usize, max: usize) -> Result<u16> {
    if s.len() < min || s.len() > max || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidDigits(s.into()));
    }
    s.parse().map_err(|_| Error::InvalidDigits(s.into()))
}

// ---------------------------------------------------------------------------
// AMF identifier
// ---------------------------------------------------------------------------

/// AMF identifier: region (8 bits), set (10 bits) and pointer (6 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AmfId {
    region: u8,
    set: u16,
    pointer: u8,
}

impl AmfId {
    /// Builds an AMF identifier. Port of `ogs_amf_id_build()`.
    pub fn new(region: u8, set: u16, pointer: u8) -> Result<Self> {
        if set > 0x3ff {
            return Err(Error::OutOfRange {
                field: "amf set id",
                value: u32::from(set),
            });
        }
        if pointer > 0x3f {
            return Err(Error::OutOfRange {
                field: "amf pointer",
                value: u32::from(pointer),
            });
        }
        Ok(Self {
            region,
            set,
            pointer,
        })
    }

    /// AMF region identifier.
    pub fn region(&self) -> u8 {
        self.region
    }

    /// AMF set identifier (10 bits).
    pub fn set(&self) -> u16 {
        self.set
    }

    /// AMF pointer (6 bits).
    pub fn pointer(&self) -> u8 {
        self.pointer
    }

    /// Wire encoding (3 octets).
    pub fn to_bytes(&self) -> [u8; 3] {
        [
            self.region,
            (self.set >> 2) as u8,
            (((self.set & 0x3) as u8) << 6) | self.pointer,
        ]
    }

    /// Decodes the 3 octet wire encoding.
    pub fn from_bytes(b: [u8; 3]) -> Self {
        Self {
            region: b[0],
            set: (u16::from(b[1]) << 2) | u16::from(b[2] >> 6),
            pointer: b[2] & 0x3f,
        }
    }

    /// Parses the six hex digit form, e.g. `"cafe00"`.
    /// Port of `ogs_amf_id_from_string()`.
    pub fn from_hex(s: &str) -> Result<Self> {
        let v = hex::decode(s).map_err(|_| Error::InvalidHex(s.into()))?;
        let b: [u8; 3] = v.try_into().map_err(|_| Error::InvalidHex(s.into()))?;
        Ok(Self::from_bytes(b))
    }

    /// Six hex digit form. Port of `ogs_amf_id_to_string()`.
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }
}

/// Globally unique AMF identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guami {
    /// Serving PLMN.
    pub plmn_id: PlmnId,
    /// AMF identifier.
    pub amf_id: AmfId,
}

// ---------------------------------------------------------------------------
// S-NSSAI
// ---------------------------------------------------------------------------

/// Value used by Open5GS to mean "no slice differentiator".
pub const S_NSSAI_NO_SD_VALUE: u32 = 0x00ff_ffff;

/// Single Network Slice Selection Assistance Information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SNssai {
    /// Slice/Service Type.
    pub sst: u8,
    /// Optional 24-bit Slice Differentiator.
    pub sd: Option<u32>,
}

impl SNssai {
    /// Builds an S-NSSAI, rejecting an SD wider than 24 bits.
    /// `0xffffff` is stored as "no SD", as in Open5GS.
    pub fn new(sst: u8, sd: Option<u32>) -> Result<Self> {
        match sd {
            Some(v) if v > S_NSSAI_NO_SD_VALUE => Err(Error::OutOfRange {
                field: "sd",
                value: v,
            }),
            Some(S_NSSAI_NO_SD_VALUE) => Ok(Self { sst, sd: None }),
            other => Ok(Self { sst, sd: other }),
        }
    }

    /// SD as six hex digits, or `None`. Port of `ogs_s_nssai_sd_to_string()`.
    pub fn sd_string(&self) -> Option<String> {
        self.sd.map(|v| format!("{v:06x}"))
    }

    /// Parses an SD hex string. Port of `ogs_s_nssai_sd_from_string()`.
    pub fn sd_from_string(s: &str) -> Result<Option<u32>> {
        if s.is_empty() || s.len() > 6 {
            return Err(Error::InvalidHex(s.into()));
        }
        let v = u32::from_str_radix(s, 16).map_err(|_| Error::InvalidHex(s.into()))?;
        Ok(if v == S_NSSAI_NO_SD_VALUE {
            None
        } else {
            Some(v)
        })
    }
}

// ---------------------------------------------------------------------------
// SUPI / typed identities
// ---------------------------------------------------------------------------

/// SUPI type prefix for IMSI based identities.
pub const SUPI_TYPE_IMSI: &str = "imsi";
/// SUPI type prefix for NAI based identities.
pub const SUPI_TYPE_NAI: &str = "nai";

/// Splits a `type-value` identity (`imsi-001010000000001`).
///
/// Port of `ogs_id_get_type_value()`: both parts must be non-empty and an
/// extra `-` component is rejected.
pub fn split_identity(s: &str) -> Result<(&str, &str)> {
    let (t, v) = s
        .split_once('-')
        .ok_or_else(|| Error::InvalidIdentity(s.into()))?;
    if t.is_empty() || v.is_empty() || v.contains('-') {
        return Err(Error::InvalidIdentity(s.into()));
    }
    Ok((t, v))
}

/// Returns the value part of a `type-value` identity.
///
/// Port of `ogs_id_get_value()`: the second `-` separated token, ignoring
/// anything after a further `-`.
pub fn identity_value(s: &str) -> Result<&str> {
    let mut it = s.split('-');
    let _type = it.next();
    match it.next() {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(Error::InvalidIdentity(s.into())),
    }
}

/// True when `s` is 1..=`max_len` decimal digits. Port of
/// `ogs_bcd_string_is_valid()`.
pub fn bcd_string_is_valid(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_digit())
}

/// Port of `ogs_imsi_bcd_is_valid()`.
pub fn imsi_bcd_is_valid(s: &str) -> bool {
    bcd_string_is_valid(s, MAX_IMSI_BCD_LEN)
}

/// Port of `ogs_imeisv_bcd_is_valid()`.
pub fn imeisv_bcd_is_valid(s: &str) -> bool {
    bcd_string_is_valid(s, MAX_IMEISV_BCD_LEN)
}

/// Returns the IMSI digits of an IMSI-type SUPI, `Ok(None)` for any other
/// valid SUPI type, and an error for a malformed IMSI SUPI.
///
/// Port of `ogs_supi_to_imsi_bcd()`.
pub fn supi_to_imsi_bcd(supi: &str) -> Result<Option<&str>> {
    let (t, v) = split_identity(supi)?;
    if t != SUPI_TYPE_IMSI {
        return Ok(None);
    }
    if !imsi_bcd_is_valid(v) {
        return Err(Error::InvalidIdentity(supi.into()));
    }
    Ok(Some(v))
}

/// Valid PDU session identities are 1..=15 (TS 24.007 11.2.3.1b).
pub fn pdu_session_id_is_valid(psi: u8) -> bool {
    (1..=15).contains(&psi)
}

// ---------------------------------------------------------------------------
// TBCD
// ---------------------------------------------------------------------------

/// Packs a decimal string into TBCD (low nibble first, `0xF` filler).
/// Port of `ogs_bcd_to_buffer()` with input validation added.
pub fn bcd_to_buffer(digits: &str) -> Result<Vec<u8>> {
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidDigits(digits.into()));
    }
    let d: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    Ok(d.chunks(2)
        .map(|c| match c {
            [lo, hi] => (hi << 4) | lo,
            [lo] => 0xf0 | lo,
            _ => 0xff,
        })
        .collect())
}

/// Unpacks TBCD into a decimal string, stopping at the first filler.
/// Port of `ogs_buffer_to_bcd()` with nibble validation added.
pub fn buffer_to_bcd(buf: &[u8]) -> Result<String> {
    let mut out = String::with_capacity(buf.len() * 2);
    for &b in buf {
        for nib in [b & 0x0f, b >> 4] {
            match nib {
                0..=9 => out.push(char::from(b'0' + nib)),
                0xf => return Ok(out),
                _ => return Err(Error::InvalidDigits(hex::encode(buf))),
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// FQDN (DNS label encoding, TS 23.003 / RFC 1035)
// ---------------------------------------------------------------------------

/// Encodes a dotted FQDN into length-prefixed labels. Port of
/// `ogs_fqdn_build()`; empty labels and labels over 63 octets are rejected.
pub fn fqdn_build(name: &str) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() >= MAX_FQDN_LEN {
        return Err(Error::InvalidFqdn);
    }
    let mut out = Vec::with_capacity(name.len() + 1);
    for label in name.split('.') {
        let len = u8::try_from(label.len()).map_err(|_| Error::InvalidFqdn)?;
        if len == 0 || len > 63 {
            return Err(Error::InvalidFqdn);
        }
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    Ok(out)
}

/// Decodes length-prefixed labels into a dotted FQDN. Port of
/// `ogs_fqdn_parse()`, keeping its bounds check.
pub fn fqdn_parse(buf: &[u8]) -> Result<String> {
    if buf.is_empty() || buf.len() > MAX_FQDN_LEN {
        return Err(Error::InvalidFqdn);
    }
    let mut labels = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let len = usize::from(buf[i]);
        i += 1;
        if len == 0 {
            break;
        }
        let end = i + len;
        if end > buf.len() {
            return Err(Error::InvalidFqdn);
        }
        let label = std::str::from_utf8(&buf[i..end]).map_err(|_| Error::InvalidFqdn)?;
        labels.push(label);
        i = end;
    }
    if labels.is_empty() {
        return Err(Error::InvalidFqdn);
    }
    Ok(labels.join("."))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn plmn_two_digit_mnc() {
        let p = PlmnId::new(999, 70, 2).unwrap();
        assert_eq!(p.to_bytes(), [0x99, 0xf9, 0x07]);
        assert_eq!(p.to_nas_bytes(), [0x99, 0xf9, 0x07]);
        assert_eq!(PlmnId::from_bytes(p.to_bytes()).unwrap(), p);
        assert_eq!(PlmnId::from_nas_bytes(p.to_nas_bytes()).unwrap(), p);
        assert_eq!(p.to_string(), "99970");
        assert_eq!(p.serving_network_name(), "5G:mnc070.mcc999.3gppnetwork.org");
    }

    #[test]
    fn plmn_three_digit_mnc_layouts_differ() {
        let p = PlmnId::new(310, 410, 3).unwrap();
        // NGAP / GTP / PFCP order
        assert_eq!(p.to_bytes(), [0x13, 0x40, 0x01]);
        // TS 24.008 NAS order
        assert_eq!(p.to_nas_bytes(), [0x13, 0x00, 0x14]);
        assert_eq!(PlmnId::from_bytes(p.to_bytes()).unwrap(), p);
        assert_eq!(PlmnId::from_nas_bytes(p.to_nas_bytes()).unwrap(), p);
        assert_eq!(p.to_string(), "310410");
    }

    #[test]
    fn plmn_rejects_bad_input() {
        assert!(PlmnId::new(1000, 1, 2).is_err());
        assert!(PlmnId::new(1, 100, 2).is_err());
        assert!(PlmnId::new(1, 1, 4).is_err());
        assert!(PlmnId::from_strings("99", "70").is_err());
        assert!(PlmnId::from_strings("999", "7a").is_err());
        assert!(PlmnId::from_bytes([0xaa, 0xf9, 0x07]).is_err());
        assert_eq!(PlmnId::from_strings("001", "001").unwrap().mnc_len(), 3);
    }

    #[test]
    fn amf_id_round_trip() {
        let a = AmfId::new(0xca, 0x3f8, 0x00).unwrap();
        assert_eq!(a.to_hex(), "cafe00");
        assert_eq!(AmfId::from_hex("cafe00").unwrap(), a);
        assert!(AmfId::new(0, 0x400, 0).is_err());
        assert!(AmfId::new(0, 0, 0x40).is_err());
        assert!(AmfId::from_hex("cafe").is_err());
    }

    #[test]
    fn s_nssai() {
        let s = SNssai::new(1, Some(0x010203)).unwrap();
        assert_eq!(s.sd_string().as_deref(), Some("010203"));
        assert_eq!(SNssai::new(1, Some(0xffffff)).unwrap().sd, None);
        assert!(SNssai::new(1, Some(0x1000000)).is_err());
        assert_eq!(SNssai::sd_from_string("ffffff").unwrap(), None);
    }

    #[test]
    fn identities() {
        assert_eq!(
            split_identity("imsi-999700000000001").unwrap(),
            ("imsi", "999700000000001")
        );
        assert!(split_identity("imsi-1-2").is_err());
        assert!(split_identity("imsi-").is_err());
        assert_eq!(identity_value("imsi-1-2").unwrap(), "1");
        assert_eq!(
            supi_to_imsi_bcd("imsi-999700000000001").unwrap(),
            Some("999700000000001")
        );
        assert_eq!(supi_to_imsi_bcd("nai-user@example.org").unwrap(), None);
        assert!(supi_to_imsi_bcd("imsi-1234567890123456").is_err());
        assert!(pdu_session_id_is_valid(1) && !pdu_session_id_is_valid(0));
    }

    #[test]
    fn tbcd() {
        let b = bcd_to_buffer("0000000001").unwrap();
        assert_eq!(b, [0x00, 0x00, 0x00, 0x00, 0x10]);
        assert_eq!(buffer_to_bcd(&b).unwrap(), "0000000001");
        let odd = bcd_to_buffer("123").unwrap();
        assert_eq!(odd, [0x21, 0xf3]);
        assert_eq!(buffer_to_bcd(&odd).unwrap(), "123");
        assert!(buffer_to_bcd(&[0xa1]).is_err());
    }

    #[test]
    fn fqdn() {
        let enc = fqdn_build("upf.open5gs.org").unwrap();
        assert_eq!(enc[0], 3);
        assert_eq!(fqdn_parse(&enc).unwrap(), "upf.open5gs.org");
        assert!(fqdn_parse(&[10, b'a']).is_err());
        assert!(fqdn_build("a..b").is_err());
    }
}
