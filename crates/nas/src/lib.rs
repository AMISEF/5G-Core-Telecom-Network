// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of parts of Open5GS `lib/nas/5gs` (types.h, conv.c, decoder.c,
// encoder.c) and `lib/nas/common`.
// Original C code: Copyright (C) 2019-2025 by Sukchan Lee <acetcom@gmail.com>.

//! 5GS Non-Access-Stratum messages (3GPP TS 24.501).
//!
//! Implemented so far:
//!
//! * plain 5GMM, security-protected 5GMM and 5GSM headers;
//! * the 5GS mobile identity IE (SUCI, 5G-GUTI, IMEI, IMEISV, 5G-S-TMSI)
//!   and the SUCI/SUPI string forms used across the SBI;
//! * Registration Request (mandatory part), Identity Request,
//!   Authentication Request and Authentication Response.
//!
//! Every decoder checks lengths before reading and returns an error on
//! malformed input instead of panicking.

#![forbid(unsafe_code)]

use a5gc_core::{AmfId, PlmnId};

/// Extended protocol discriminators (TS 24.007 11.2.3.1.1A).
pub mod epd {
    /// 5GS mobility management.
    pub const FIVEGMM: u8 = 0x7e;
    /// 5GS session management.
    pub const FIVEGSM: u8 = 0x2e;
}

/// Security header types (TS 24.501 9.3.1).
pub mod security_header_type {
    /// Plain 5GS NAS message, not security protected.
    pub const PLAIN: u8 = 0;
    /// Integrity protected.
    pub const INTEGRITY_PROTECTED: u8 = 1;
    /// Integrity protected and ciphered.
    pub const INTEGRITY_PROTECTED_AND_CIPHERED: u8 = 2;
    /// Integrity protected with new 5G NAS security context.
    pub const INTEGRITY_PROTECTED_WITH_NEW_CONTEXT: u8 = 3;
    /// Integrity protected and ciphered with new 5G NAS security context.
    pub const INTEGRITY_PROTECTED_AND_CIPHERED_WITH_NEW_CONTEXT: u8 = 4;
}

/// 5GMM message types (TS 24.501 Table 9.7.1).
pub mod gmm_msg {
    /// Registration request.
    pub const REGISTRATION_REQUEST: u8 = 0x41;
    /// Registration accept.
    pub const REGISTRATION_ACCEPT: u8 = 0x42;
    /// Registration complete.
    pub const REGISTRATION_COMPLETE: u8 = 0x43;
    /// Registration reject.
    pub const REGISTRATION_REJECT: u8 = 0x44;
    /// Deregistration request (UE originating).
    pub const DEREGISTRATION_REQUEST_FROM_UE: u8 = 0x45;
    /// Deregistration accept (UE originating).
    pub const DEREGISTRATION_ACCEPT_FROM_UE: u8 = 0x46;
    /// Deregistration request (UE terminated).
    pub const DEREGISTRATION_REQUEST_TO_UE: u8 = 0x47;
    /// Deregistration accept (UE terminated).
    pub const DEREGISTRATION_ACCEPT_TO_UE: u8 = 0x48;
    /// Service request.
    pub const SERVICE_REQUEST: u8 = 0x4c;
    /// Service reject.
    pub const SERVICE_REJECT: u8 = 0x4d;
    /// Service accept.
    pub const SERVICE_ACCEPT: u8 = 0x4e;
    /// Configuration update command.
    pub const CONFIGURATION_UPDATE_COMMAND: u8 = 0x54;
    /// Configuration update complete.
    pub const CONFIGURATION_UPDATE_COMPLETE: u8 = 0x55;
    /// Authentication request.
    pub const AUTHENTICATION_REQUEST: u8 = 0x56;
    /// Authentication response.
    pub const AUTHENTICATION_RESPONSE: u8 = 0x57;
    /// Authentication reject.
    pub const AUTHENTICATION_REJECT: u8 = 0x58;
    /// Authentication failure.
    pub const AUTHENTICATION_FAILURE: u8 = 0x59;
    /// Authentication result.
    pub const AUTHENTICATION_RESULT: u8 = 0x5a;
    /// Identity request.
    pub const IDENTITY_REQUEST: u8 = 0x5b;
    /// Identity response.
    pub const IDENTITY_RESPONSE: u8 = 0x5c;
    /// Security mode command.
    pub const SECURITY_MODE_COMMAND: u8 = 0x5d;
    /// Security mode complete.
    pub const SECURITY_MODE_COMPLETE: u8 = 0x5e;
    /// Security mode reject.
    pub const SECURITY_MODE_REJECT: u8 = 0x5f;
    /// 5GMM status.
    pub const GMM_STATUS: u8 = 0x64;
    /// UL NAS transport.
    pub const UL_NAS_TRANSPORT: u8 = 0x67;
    /// DL NAS transport.
    pub const DL_NAS_TRANSPORT: u8 = 0x68;
}

/// 5GSM message types (TS 24.501 Table 9.7.2).
pub mod gsm_msg {
    /// PDU session establishment request.
    pub const PDU_SESSION_ESTABLISHMENT_REQUEST: u8 = 0xc1;
    /// PDU session establishment accept.
    pub const PDU_SESSION_ESTABLISHMENT_ACCEPT: u8 = 0xc2;
    /// PDU session establishment reject.
    pub const PDU_SESSION_ESTABLISHMENT_REJECT: u8 = 0xc3;
    /// PDU session modification request.
    pub const PDU_SESSION_MODIFICATION_REQUEST: u8 = 0xc9;
    /// PDU session release request.
    pub const PDU_SESSION_RELEASE_REQUEST: u8 = 0xd1;
    /// PDU session release command.
    pub const PDU_SESSION_RELEASE_COMMAND: u8 = 0xd3;
    /// PDU session release complete.
    pub const PDU_SESSION_RELEASE_COMPLETE: u8 = 0xd4;
    /// 5GSM status.
    pub const GSM_STATUS: u8 = 0xd6;
}

/// Type of identity values (TS 24.501 9.11.3.4).
pub mod identity_type {
    /// No identity.
    pub const NO_IDENTITY: u8 = 0;
    /// SUCI.
    pub const SUCI: u8 = 1;
    /// 5G-GUTI.
    pub const GUTI: u8 = 2;
    /// IMEI.
    pub const IMEI: u8 = 3;
    /// 5G-S-TMSI.
    pub const S_TMSI: u8 = 4;
    /// IMEISV.
    pub const IMEISV: u8 = 5;
}

/// SUCI protection schemes (TS 33.501 Annex C).
pub mod protection_scheme {
    /// Null scheme: the MSIN is sent in clear.
    pub const NULL: u8 = 0;
    /// ECIES profile A (Curve25519).
    pub const PROFILE_A: u8 = 1;
    /// ECIES profile B (secp256r1).
    pub const PROFILE_B: u8 = 2;
}

/// Errors returned by the codec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The buffer ended early.
    #[error("truncated NAS message")]
    Truncated,
    /// Unknown extended protocol discriminator.
    #[error("unknown protocol discriminator {0:#04x}")]
    UnknownEpd(u8),
    /// A message of another type was expected.
    #[error("unexpected message type {0:#04x}")]
    UnexpectedMessage(u8),
    /// An IE is malformed.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A value does not fit its field.
    #[error("{0} too long")]
    TooLong(&'static str),
    /// The identity cannot be turned into a SUPI (protected or non-IMSI).
    #[error("SUPI not derivable from this identity")]
    NoSupi,
}

type Result<T> = std::result::Result<T, Error>;

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if buf.len() < n {
        return Err(Error::Truncated);
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

fn take_u8(buf: &mut &[u8]) -> Result<u8> {
    Ok(take(buf, 1)?[0])
}

fn plmn3(b: &[u8]) -> Result<[u8; 3]> {
    b.try_into().map_err(|_| Error::Truncated)
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

/// The header of a NAS message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// Plain 5GMM message.
    Gmm {
        /// 5GMM message type.
        message_type: u8,
    },
    /// Security protected 5GMM message; the plain message follows.
    Protected {
        /// Security header type (1..=4).
        security_header_type: u8,
        /// Message authentication code.
        mac: [u8; 4],
        /// NAS sequence number.
        seq: u8,
    },
    /// 5GSM message.
    Gsm {
        /// PDU session identity.
        pdu_session_id: u8,
        /// Procedure transaction identity.
        pti: u8,
        /// 5GSM message type.
        message_type: u8,
    },
}

impl Header {
    /// Decodes a header and returns it with the remaining octets.
    pub fn decode(mut buf: &[u8]) -> Result<(Self, &[u8])> {
        let epd_v = take_u8(&mut buf)?;
        match epd_v {
            epd::FIVEGMM => {
                let sht = take_u8(&mut buf)? & 0x0f;
                if sht == security_header_type::PLAIN {
                    let message_type = take_u8(&mut buf)?;
                    Ok((Header::Gmm { message_type }, buf))
                } else if sht <= 4 {
                    let mac: [u8; 4] = take(&mut buf, 4)?
                        .try_into()
                        .map_err(|_| Error::Truncated)?;
                    let seq = take_u8(&mut buf)?;
                    Ok((
                        Header::Protected {
                            security_header_type: sht,
                            mac,
                            seq,
                        },
                        buf,
                    ))
                } else {
                    Err(Error::Malformed("security header type"))
                }
            }
            epd::FIVEGSM => {
                let pdu_session_id = take_u8(&mut buf)?;
                let pti = take_u8(&mut buf)?;
                let message_type = take_u8(&mut buf)?;
                Ok((
                    Header::Gsm {
                        pdu_session_id,
                        pti,
                        message_type,
                    },
                    buf,
                ))
            }
            other => Err(Error::UnknownEpd(other)),
        }
    }

    /// Encodes the header.
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            Header::Gmm { message_type } => vec![epd::FIVEGMM, 0, message_type],
            Header::Protected {
                security_header_type,
                mac,
                seq,
            } => {
                let mut v = vec![epd::FIVEGMM, security_header_type & 0x0f];
                v.extend_from_slice(&mac);
                v.push(seq);
                v
            }
            Header::Gsm {
                pdu_session_id,
                pti,
                message_type,
            } => {
                vec![epd::FIVEGSM, pdu_session_id, pti, message_type]
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5GS mobile identity
// ---------------------------------------------------------------------------

/// Subscription Concealed Identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suci {
    /// SUPI format: 0 = IMSI, 1 = network specific identifier.
    pub supi_format: u8,
    /// Home network PLMN.
    pub plmn: PlmnId,
    /// Routing indicator, 1 to 4 digits.
    pub routing_indicator: String,
    /// Protection scheme identifier (see [`protection_scheme`]).
    pub protection_scheme: u8,
    /// Home network public key identifier.
    pub hn_public_key_id: u8,
    /// Scheme output: the TBCD MSIN for the null scheme, ciphertext otherwise.
    pub scheme_output: Vec<u8>,
}

impl Suci {
    /// The SUCI string used on the SBI, e.g.
    /// `suci-0-999-70-0000-0-0-0000000001`.
    /// Port of `ogs_nas_5gs_suci_from_mobile_identity()`.
    pub fn to_suci_string(&self) -> Result<String> {
        let output = if self.protection_scheme == protection_scheme::NULL {
            a5gc_core::buffer_to_bcd(&self.scheme_output)
                .map_err(|_| Error::Malformed("scheme output"))?
        } else {
            hex::encode(&self.scheme_output)
        };
        Ok(format!(
            "suci-{}-{}-{}-{}-{}-{}-{}",
            self.supi_format,
            self.plmn.mcc_string(),
            self.plmn.mnc_string(),
            self.routing_indicator,
            self.protection_scheme,
            self.hn_public_key_id,
            output
        ))
    }

    /// The SUPI for a null-scheme, IMSI-format SUCI, e.g.
    /// `imsi-999700000000001`. Protected SUCIs must be de-concealed by the
    /// UDM (SIDF) instead.
    pub fn to_supi(&self) -> Result<String> {
        if self.supi_format != 0 || self.protection_scheme != protection_scheme::NULL {
            return Err(Error::NoSupi);
        }
        let msin = a5gc_core::buffer_to_bcd(&self.scheme_output)
            .map_err(|_| Error::Malformed("scheme output"))?;
        let supi = format!("imsi-{}{}", self.plmn, msin);
        if a5gc_core::supi_to_imsi_bcd(&supi).is_err() {
            return Err(Error::Malformed("IMSI length"));
        }
        Ok(supi)
    }
}

/// The 5GS mobile identity IE (TS 24.501 9.11.3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MobileIdentity {
    /// No identity.
    NoIdentity,
    /// SUCI.
    Suci(Suci),
    /// 5G-GUTI.
    Guti {
        /// PLMN of the AMF.
        plmn: PlmnId,
        /// AMF identifier.
        amf_id: AmfId,
        /// 5G-TMSI.
        tmsi: u32,
    },
    /// IMEI (15 digits).
    Imei(String),
    /// IMEISV (16 digits).
    Imeisv(String),
    /// 5G-S-TMSI.
    STmsi {
        /// AMF set identifier (10 bits).
        amf_set: u16,
        /// AMF pointer (6 bits).
        amf_pointer: u8,
        /// 5G-TMSI.
        tmsi: u32,
    },
}

impl MobileIdentity {
    /// Encodes the IE value (without IEI or length).
    pub fn encode_value(&self) -> Result<Vec<u8>> {
        match self {
            MobileIdentity::NoIdentity => Ok(vec![identity_type::NO_IDENTITY]),
            MobileIdentity::Suci(s) => {
                let mut v = vec![((s.supi_format & 0x07) << 4) | identity_type::SUCI];
                v.extend_from_slice(&s.plmn.to_nas_bytes());
                let ri = s.routing_indicator.as_bytes();
                if ri.is_empty() || ri.len() > 4 || !ri.iter().all(u8::is_ascii_digit) {
                    return Err(Error::Malformed("routing indicator"));
                }
                let digit = |i: usize| ri.get(i).map_or(0x0f, |c| c - b'0');
                v.push((digit(1) << 4) | digit(0));
                v.push((digit(3) << 4) | digit(2));
                v.push(s.protection_scheme & 0x0f);
                v.push(s.hn_public_key_id);
                v.extend_from_slice(&s.scheme_output);
                Ok(v)
            }
            MobileIdentity::Guti { plmn, amf_id, tmsi } => {
                let mut v = vec![0xf0 | identity_type::GUTI];
                v.extend_from_slice(&plmn.to_nas_bytes());
                v.extend_from_slice(&amf_id.to_bytes());
                v.extend_from_slice(&tmsi.to_be_bytes());
                Ok(v)
            }
            MobileIdentity::Imei(d) => encode_digits(identity_type::IMEI, d, 15),
            MobileIdentity::Imeisv(d) => encode_digits(identity_type::IMEISV, d, 16),
            MobileIdentity::STmsi {
                amf_set,
                amf_pointer,
                tmsi,
            } => {
                if *amf_set > 0x3ff || *amf_pointer > 0x3f {
                    return Err(Error::Malformed("5G-S-TMSI"));
                }
                let mut v = vec![0xf0 | identity_type::S_TMSI];
                v.push((amf_set >> 2) as u8);
                v.push((((amf_set & 0x3) as u8) << 6) | amf_pointer);
                v.extend_from_slice(&tmsi.to_be_bytes());
                Ok(v)
            }
        }
    }

    /// Decodes the IE value (without IEI or length).
    pub fn decode_value(v: &[u8]) -> Result<Self> {
        let mut buf = v;
        let first = take_u8(&mut buf)?;
        match first & 0x07 {
            identity_type::NO_IDENTITY => Ok(MobileIdentity::NoIdentity),
            identity_type::SUCI => {
                let supi_format = (first >> 4) & 0x07;
                if supi_format != 0 {
                    return Err(Error::Malformed(
                        "SUCI: only the IMSI SUPI format is supported",
                    ));
                }
                let plmn = PlmnId::from_nas_bytes(plmn3(take(&mut buf, 3)?)?)
                    .map_err(|_| Error::Malformed("SUCI PLMN"))?;
                let ri = take(&mut buf, 2)?;
                let mut routing_indicator = String::new();
                for nib in [ri[0] & 0x0f, ri[0] >> 4, ri[1] & 0x0f, ri[1] >> 4] {
                    match nib {
                        0..=9 => routing_indicator.push(char::from(b'0' + nib)),
                        0x0f => break,
                        _ => return Err(Error::Malformed("routing indicator")),
                    }
                }
                if routing_indicator.is_empty() {
                    // Open5GS treats an all-filler routing indicator as "0".
                    routing_indicator.push('0');
                }
                let protection_scheme = take_u8(&mut buf)? & 0x0f;
                let hn_public_key_id = take_u8(&mut buf)?;
                if buf.is_empty() {
                    return Err(Error::Malformed("SUCI scheme output"));
                }
                Ok(MobileIdentity::Suci(Suci {
                    supi_format,
                    plmn,
                    routing_indicator,
                    protection_scheme,
                    hn_public_key_id,
                    scheme_output: buf.to_vec(),
                }))
            }
            identity_type::GUTI => {
                let plmn = PlmnId::from_nas_bytes(plmn3(take(&mut buf, 3)?)?)
                    .map_err(|_| Error::Malformed("5G-GUTI PLMN"))?;
                let amf_id = AmfId::from_bytes(plmn3(take(&mut buf, 3)?)?);
                let t = take(&mut buf, 4)?;
                let tmsi = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
                Ok(MobileIdentity::Guti { plmn, amf_id, tmsi })
            }
            identity_type::IMEI => Ok(MobileIdentity::Imei(decode_digits(first, buf)?)),
            identity_type::IMEISV => Ok(MobileIdentity::Imeisv(decode_digits(first, buf)?)),
            identity_type::S_TMSI => {
                let b = take(&mut buf, 6)?;
                let amf_set = (u16::from(b[0]) << 2) | u16::from(b[1] >> 6);
                let amf_pointer = b[1] & 0x3f;
                let tmsi = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                Ok(MobileIdentity::STmsi {
                    amf_set,
                    amf_pointer,
                    tmsi,
                })
            }
            _ => Err(Error::Malformed("type of identity")),
        }
    }

    /// Encodes as LV-E (2-octet length then value), the form used by
    /// mandatory mobile identity IEs.
    pub fn encode_lv_e(&self) -> Result<Vec<u8>> {
        let value = self.encode_value()?;
        let len = u16::try_from(value.len()).map_err(|_| Error::TooLong("mobile identity"))?;
        let mut v = len.to_be_bytes().to_vec();
        v.extend(value);
        Ok(v)
    }
}

fn encode_digits(kind: u8, digits: &str, len: usize) -> Result<Vec<u8>> {
    let d = digits.as_bytes();
    if d.len() != len || !d.iter().all(u8::is_ascii_digit) {
        return Err(Error::Malformed("IMEI/IMEISV digits"));
    }
    let odd = d.len() % 2 == 1;
    let mut v = vec![((d[0] - b'0') << 4) | (u8::from(odd) << 3) | kind];
    let rest: Vec<u8> = d[1..].iter().map(|c| c - b'0').collect();
    for pair in rest.chunks(2) {
        match pair {
            [lo, hi] => v.push((hi << 4) | lo),
            [lo] => v.push(0xf0 | lo),
            _ => {}
        }
    }
    Ok(v)
}

fn decode_digits(first: u8, rest: &[u8]) -> Result<String> {
    let odd = first & 0x08 != 0;
    let mut out = String::new();
    let d1 = first >> 4;
    if d1 > 9 {
        return Err(Error::Malformed("IMEI digit"));
    }
    out.push(char::from(b'0' + d1));
    for (i, b) in rest.iter().enumerate() {
        let last = i + 1 == rest.len();
        for (j, nib) in [b & 0x0f, b >> 4].into_iter().enumerate() {
            if last && j == 1 && !odd {
                if nib != 0x0f {
                    return Err(Error::Malformed("IMEI filler"));
                }
                continue;
            }
            if nib > 9 {
                return Err(Error::Malformed("IMEI digit"));
            }
            out.push(char::from(b'0' + nib));
        }
    }
    Ok(out)
}

fn decode_lv_e(buf: &mut &[u8]) -> Result<MobileIdentity> {
    let l = take(buf, 2)?;
    let len = usize::from(u16::from_be_bytes([l[0], l[1]]));
    MobileIdentity::decode_value(take(buf, len)?)
}

// ---------------------------------------------------------------------------
// 5GMM messages
// ---------------------------------------------------------------------------

/// Registration Request (TS 24.501 8.2.6), mandatory part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRequest {
    /// 5GS registration type, including the follow-on request bit (0x08).
    pub registration_type: u8,
    /// NAS key set identifier, including the type-of-security-context bit.
    pub ngksi: u8,
    /// 5GS mobile identity.
    pub mobile_identity: MobileIdentity,
    /// Optional IEs, not yet decoded, in wire order.
    pub optional_ies: Vec<u8>,
}

impl RegistrationRequest {
    /// Initial registration.
    pub const INITIAL: u8 = 1;
    /// Mobility registration updating.
    pub const MOBILITY_UPDATING: u8 = 2;
    /// Periodic registration updating.
    pub const PERIODIC_UPDATING: u8 = 3;
    /// Emergency registration.
    pub const EMERGENCY: u8 = 4;

    /// Decodes a complete plain message including its header.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let (header, mut body) = Header::decode(buf)?;
        match header {
            Header::Gmm {
                message_type: gmm_msg::REGISTRATION_REQUEST,
            } => {}
            Header::Gmm { message_type } => return Err(Error::UnexpectedMessage(message_type)),
            _ => return Err(Error::Malformed("registration request header")),
        }
        let b = take_u8(&mut body)?;
        let mobile_identity = decode_lv_e(&mut body)?;
        Ok(Self {
            registration_type: b & 0x0f,
            ngksi: b >> 4,
            mobile_identity,
            optional_ies: body.to_vec(),
        })
    }

    /// Encodes a complete plain message including its header.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = Header::Gmm {
            message_type: gmm_msg::REGISTRATION_REQUEST,
        }
        .encode();
        v.push(((self.ngksi & 0x0f) << 4) | (self.registration_type & 0x0f));
        v.extend(self.mobile_identity.encode_lv_e()?);
        v.extend_from_slice(&self.optional_ies);
        Ok(v)
    }
}

/// Identity Request (TS 24.501 8.2.21).
pub fn identity_request(identity: u8) -> Vec<u8> {
    let mut v = Header::Gmm {
        message_type: gmm_msg::IDENTITY_REQUEST,
    }
    .encode();
    v.push(identity & 0x07);
    v
}

const IEI_RAND: u8 = 0x21;
const IEI_AUTN: u8 = 0x20;
const IEI_RES: u8 = 0x2d;

/// Authentication Request (TS 24.501 8.2.1) for 5G AKA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationRequest {
    /// ngKSI.
    pub ngksi: u8,
    /// ABBA parameter (usually `[0, 0]`).
    pub abba: Vec<u8>,
    /// RAND.
    pub rand: [u8; 16],
    /// AUTN.
    pub autn: [u8; 16],
}

impl AuthenticationRequest {
    /// Encodes a complete plain message.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let abba_len = u8::try_from(self.abba.len()).map_err(|_| Error::TooLong("ABBA"))?;
        if abba_len < 2 {
            return Err(Error::Malformed("ABBA"));
        }
        let mut v = Header::Gmm {
            message_type: gmm_msg::AUTHENTICATION_REQUEST,
        }
        .encode();
        v.push(self.ngksi & 0x0f);
        v.push(abba_len);
        v.extend_from_slice(&self.abba);
        v.push(IEI_RAND);
        v.extend_from_slice(&self.rand);
        v.push(IEI_AUTN);
        v.push(16);
        v.extend_from_slice(&self.autn);
        Ok(v)
    }

    /// Decodes a complete plain message.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let (header, mut body) = Header::decode(buf)?;
        match header {
            Header::Gmm {
                message_type: gmm_msg::AUTHENTICATION_REQUEST,
            } => {}
            Header::Gmm { message_type } => return Err(Error::UnexpectedMessage(message_type)),
            _ => return Err(Error::Malformed("authentication request header")),
        }
        let ngksi = take_u8(&mut body)? & 0x0f;
        let abba_len = usize::from(take_u8(&mut body)?);
        if abba_len < 2 {
            return Err(Error::Malformed("ABBA"));
        }
        let abba = take(&mut body, abba_len)?.to_vec();
        let mut rand = None;
        let mut autn = None;
        while !body.is_empty() {
            match take_u8(&mut body)? {
                IEI_RAND => {
                    rand = Some(
                        take(&mut body, 16)?
                            .try_into()
                            .map_err(|_| Error::Truncated)?,
                    );
                }
                IEI_AUTN => {
                    let len = usize::from(take_u8(&mut body)?);
                    if len != 16 {
                        return Err(Error::Malformed("AUTN"));
                    }
                    autn = Some(
                        take(&mut body, 16)?
                            .try_into()
                            .map_err(|_| Error::Truncated)?,
                    );
                }
                _ => return Err(Error::Malformed("unknown IE in authentication request")),
            }
        }
        Ok(Self {
            ngksi,
            abba,
            rand: rand.ok_or(Error::Malformed("RAND missing"))?,
            autn: autn.ok_or(Error::Malformed("AUTN missing"))?,
        })
    }
}

/// Authentication Response (TS 24.501 8.2.2) carrying RES*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResponse {
    /// RES* computed by the UE.
    pub res_star: Option<[u8; 16]>,
}

impl AuthenticationResponse {
    /// Encodes a complete plain message.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Header::Gmm {
            message_type: gmm_msg::AUTHENTICATION_RESPONSE,
        }
        .encode();
        if let Some(r) = self.res_star {
            v.push(IEI_RES);
            v.push(16);
            v.extend_from_slice(&r);
        }
        v
    }

    /// Decodes a complete plain message. Unknown optional TLV IEs are skipped.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let (header, mut body) = Header::decode(buf)?;
        match header {
            Header::Gmm {
                message_type: gmm_msg::AUTHENTICATION_RESPONSE,
            } => {}
            Header::Gmm { message_type } => return Err(Error::UnexpectedMessage(message_type)),
            _ => return Err(Error::Malformed("authentication response header")),
        }
        let mut res_star = None;
        while !body.is_empty() {
            let iei = take_u8(&mut body)?;
            let len = usize::from(take_u8(&mut body)?);
            let value = take(&mut body, len)?;
            if iei == IEI_RES {
                if len != 16 {
                    return Err(Error::Malformed("RES*"));
                }
                res_star = Some(value.try_into().map_err(|_| Error::Truncated)?);
            }
        }
        Ok(Self { res_star })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn null_suci() -> Suci {
        Suci {
            supi_format: 0,
            plmn: PlmnId::new(999, 70, 2).unwrap(),
            routing_indicator: "0000".into(),
            protection_scheme: protection_scheme::NULL,
            hn_public_key_id: 0,
            scheme_output: a5gc_core::bcd_to_buffer("0000000001").unwrap(),
        }
    }

    #[test]
    fn registration_request_with_null_suci() {
        // Initial registration from a UE using a null-scheme SUCI, as sent by
        // UERANSIM against the Open5GS default PLMN 999-70.
        let wire = [
            0x7e, 0x00, 0x41, 0x79, 0x00, 0x0d, 0x01, 0x99, 0xf9, 0x07, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x10,
        ];
        let rr = RegistrationRequest::decode(&wire).unwrap();
        assert_eq!(rr.registration_type, 0x09); // initial + follow-on request
        assert_eq!(rr.ngksi, 0x07); // no key available
        let MobileIdentity::Suci(s) = &rr.mobile_identity else {
            panic!("not a SUCI")
        };
        assert_eq!(*s, null_suci());
        assert_eq!(
            s.to_suci_string().unwrap(),
            "suci-0-999-70-0000-0-0-0000000001"
        );
        assert_eq!(s.to_supi().unwrap(), "imsi-999700000000001");
        assert_eq!(rr.encode().unwrap(), wire);
    }

    #[test]
    fn protected_suci_has_no_supi() {
        let mut s = null_suci();
        s.protection_scheme = protection_scheme::PROFILE_A;
        s.scheme_output = vec![0xab; 8];
        assert_eq!(s.to_supi(), Err(Error::NoSupi));
        assert!(s
            .to_suci_string()
            .unwrap()
            .ends_with("-1-0-abababababababab"));
    }

    #[test]
    fn guti_and_s_tmsi_round_trip() {
        let guti = MobileIdentity::Guti {
            plmn: PlmnId::new(310, 410, 3).unwrap(),
            amf_id: AmfId::new(0xca, 0x3f8, 0).unwrap(),
            tmsi: 0xdead_beef,
        };
        let v = guti.encode_value().unwrap();
        assert_eq!(v.len(), 11);
        assert_eq!(v[0], 0xf2);
        assert_eq!(MobileIdentity::decode_value(&v).unwrap(), guti);

        let s = MobileIdentity::STmsi {
            amf_set: 0x3f8,
            amf_pointer: 1,
            tmsi: 7,
        };
        assert_eq!(
            MobileIdentity::decode_value(&s.encode_value().unwrap()).unwrap(),
            s
        );
    }

    #[test]
    fn imei_and_imeisv_round_trip() {
        let imeisv = MobileIdentity::Imeisv("4370816125816151".into());
        let v = imeisv.encode_value().unwrap();
        assert_eq!(v[0] & 0x0f, identity_type::IMEISV); // even number of digits
        assert_eq!(v.last().unwrap() >> 4, 0x0f);
        assert_eq!(MobileIdentity::decode_value(&v).unwrap(), imeisv);

        let imei = MobileIdentity::Imei("490154203237518".into());
        let v = imei.encode_value().unwrap();
        assert_eq!(v[0] & 0x08, 0x08); // odd
        assert_eq!(MobileIdentity::decode_value(&v).unwrap(), imei);
        assert!(MobileIdentity::Imei("123".into()).encode_value().is_err());
    }

    #[test]
    fn authentication_round_trip() {
        let req = AuthenticationRequest {
            ngksi: 0,
            abba: vec![0, 0],
            rand: [1; 16],
            autn: [2; 16],
        };
        let wire = req.encode().unwrap();
        assert_eq!(&wire[..6], &[0x7e, 0x00, 0x56, 0x00, 0x02, 0x00]);
        assert_eq!(AuthenticationRequest::decode(&wire).unwrap(), req);

        let rsp = AuthenticationResponse {
            res_star: Some([9; 16]),
        };
        assert_eq!(AuthenticationResponse::decode(&rsp.encode()).unwrap(), rsp);
    }

    #[test]
    fn headers() {
        let p = Header::Protected {
            security_header_type: 2,
            mac: [1, 2, 3, 4],
            seq: 5,
        };
        let wire = p.encode();
        let (d, rest) = Header::decode(&wire).unwrap();
        assert_eq!(d, p);
        assert!(rest.is_empty());
        let g = Header::Gsm {
            pdu_session_id: 1,
            pti: 2,
            message_type: 0xc1,
        };
        assert_eq!(Header::decode(&g.encode()).unwrap().0, g);
        assert_eq!(
            identity_request(identity_type::SUCI),
            [0x7e, 0x00, 0x5b, 0x01]
        );
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(Header::decode(&[0x7f, 0, 0]), Err(Error::UnknownEpd(0x7f)));
        assert_eq!(
            Header::decode(&[0x7e, 0x0f, 0]),
            Err(Error::Malformed("security header type"))
        );
        assert_eq!(Header::decode(&[0x7e]), Err(Error::Truncated));
        // Mobile identity length larger than the message.
        assert_eq!(
            RegistrationRequest::decode(&[0x7e, 0, 0x41, 0x79, 0x00, 0x40, 0x01]),
            Err(Error::Truncated)
        );
        // Wrong message type.
        assert_eq!(
            RegistrationRequest::decode(&[0x7e, 0, 0x42, 0x79, 0, 1, 0]),
            Err(Error::UnexpectedMessage(0x42))
        );
        // SUCI without scheme output.
        assert!(MobileIdentity::decode_value(&[0x01, 0x99, 0xf9, 0x07, 0, 0, 0, 0]).is_err());
        // AUTN with the wrong length.
        let mut bad = AuthenticationRequest {
            ngksi: 0,
            abba: vec![0, 0],
            rand: [0; 16],
            autn: [0; 16],
        }
        .encode()
        .unwrap();
        let autn_len_pos = bad.len() - 17;
        bad[autn_len_pos] = 15;
        assert!(AuthenticationRequest::decode(&bad).is_err());
    }
}
