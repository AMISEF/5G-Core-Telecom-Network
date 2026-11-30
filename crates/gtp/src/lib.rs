// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of the GTP-U v1 header handling in Open5GS `lib/gtp/v1` and
// `lib/gtp/util.c`.
// Original C code: Copyright (C) 2019-2025 by Sukchan Lee <acetcom@gmail.com>.

//! GTP-U version 1 (3GPP TS 29.281).
//!
//! The decoder treats every input as hostile: lengths are checked against
//! the buffer before use, the extension header chain is bounded, and no
//! input can make it panic or allocate without limit.

#![forbid(unsafe_code)]

/// Well-known UDP port for GTP-U.
pub const GTPU_PORT: u16 = 2152;
/// Length of the mandatory GTP-U header.
pub const MANDATORY_HEADER_LEN: usize = 8;
/// Length of the optional sequence/N-PDU/next-extension block.
pub const OPTIONAL_HEADER_LEN: usize = 4;
/// Longest extension header chain the decoder accepts.
pub const MAX_EXTENSION_HEADERS: usize = 16;

/// GTP-U message types (TS 29.281 6.1).
pub mod msg_type {
    /// Echo Request.
    pub const ECHO_REQUEST: u8 = 1;
    /// Echo Response.
    pub const ECHO_RESPONSE: u8 = 2;
    /// Error Indication.
    pub const ERROR_INDICATION: u8 = 26;
    /// Supported Extension Headers Notification.
    pub const SUPPORTED_EXTENSION_HEADERS_NOTIFICATION: u8 = 31;
    /// End Marker.
    pub const END_MARKER: u8 = 254;
    /// G-PDU (user data).
    pub const G_PDU: u8 = 255;
}

/// Extension header types (TS 29.281 5.2.1).
pub mod ext_type {
    /// No more extension headers.
    pub const NO_MORE: u8 = 0x00;
    /// UDP port.
    pub const UDP_PORT: u8 = 0x40;
    /// PDU Session Container (TS 38.415).
    pub const PDU_SESSION_CONTAINER: u8 = 0x85;
    /// PDCP PDU number.
    pub const PDCP_PDU_NUMBER: u8 = 0xc0;
}

/// Information element types used in GTP-U signalling messages.
pub mod ie_type {
    /// Recovery (TS 29.281 8.2).
    pub const RECOVERY: u8 = 14;
    /// Tunnel Endpoint Identifier Data I (TS 29.281 8.3).
    pub const TEID_DATA_I: u8 = 16;
    /// GTP-U Peer Address (TS 29.281 8.4).
    pub const GTPU_PEER_ADDRESS: u8 = 133;
}

const FLAG_VERSION_1: u8 = 0x20;
const FLAG_PT: u8 = 0x10;
const FLAG_E: u8 = 0x04;
const FLAG_S: u8 = 0x02;
const FLAG_PN: u8 = 0x01;

/// Errors returned by the codec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The buffer ended before the structure being decoded.
    #[error("truncated packet")]
    Truncated,
    /// Not a GTP-U v1 header (wrong version or protocol type).
    #[error("unsupported version or protocol type (flags {0:#04x})")]
    Unsupported(u8),
    /// The length field disagrees with the packet.
    #[error("length field {field} exceeds available {available} octets")]
    BadLength {
        /// Value of the length field.
        field: usize,
        /// Octets present after the mandatory header.
        available: usize,
    },
    /// An extension header is malformed.
    #[error("malformed extension header")]
    BadExtension,
    /// The extension chain is longer than [`MAX_EXTENSION_HEADERS`].
    #[error("too many extension headers")]
    TooManyExtensions,
    /// The message to encode does not fit a 16-bit length field.
    #[error("message too large")]
    TooLarge,
}

/// One GTP-U extension header.
///
/// On the wire an extension header is `length (in 4-octet units) ||
/// content || next type`, so `content.len() + 2` must be a multiple of 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionHeader {
    /// Extension header type (see [`ext_type`]).
    pub kind: u8,
    /// Content octets, excluding the length and next-type octets.
    pub content: Vec<u8>,
}

impl ExtensionHeader {
    /// Builds a PDU Session Container (TS 38.415) carrying a QFI.
    ///
    /// `uplink` selects UL PDU SESSION INFORMATION (PDU type 1) instead of
    /// DL PDU SESSION INFORMATION (PDU type 0).
    pub fn pdu_session_container(uplink: bool, qfi: u8) -> Self {
        let pdu_type: u8 = if uplink { 1 } else { 0 };
        Self {
            kind: ext_type::PDU_SESSION_CONTAINER,
            content: vec![pdu_type << 4, qfi & 0x3f],
        }
    }

    /// Reads `(uplink, qfi)` from a PDU Session Container.
    pub fn as_pdu_session_container(&self) -> Option<(bool, u8)> {
        if self.kind != ext_type::PDU_SESSION_CONTAINER || self.content.len() < 2 {
            return None;
        }
        let pdu_type = self.content[0] >> 4;
        Some((pdu_type == 1, self.content[1] & 0x3f))
    }
}

/// A decoded GTP-U header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Message type (see [`msg_type`]).
    pub msg_type: u8,
    /// Tunnel endpoint identifier.
    pub teid: u32,
    /// Sequence number, present when the S flag is set.
    pub seq: Option<u16>,
    /// N-PDU number, present when the PN flag is set.
    pub npdu: Option<u8>,
    /// Extension headers, in order.
    pub extensions: Vec<ExtensionHeader>,
}

impl Header {
    /// A G-PDU header for `teid` without optional fields.
    pub fn gpdu(teid: u32) -> Self {
        Self {
            msg_type: msg_type::G_PDU,
            teid,
            seq: None,
            npdu: None,
            extensions: Vec::new(),
        }
    }

    /// QFI of the first PDU Session Container, if any.
    pub fn qfi(&self) -> Option<u8> {
        self.extensions
            .iter()
            .find_map(ExtensionHeader::as_pdu_session_container)
            .map(|(_, qfi)| qfi)
    }

    fn has_optional(&self) -> bool {
        self.seq.is_some() || self.npdu.is_some() || !self.extensions.is_empty()
    }

    /// Encodes the header followed by `payload`.
    pub fn encode(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut flags = FLAG_VERSION_1 | FLAG_PT;
        if !self.extensions.is_empty() {
            flags |= FLAG_E;
        }
        if self.seq.is_some() {
            flags |= FLAG_S;
        }
        if self.npdu.is_some() {
            flags |= FLAG_PN;
        }

        let mut body = Vec::with_capacity(OPTIONAL_HEADER_LEN + payload.len() + 8);
        if self.has_optional() {
            body.extend_from_slice(&self.seq.unwrap_or(0).to_be_bytes());
            body.push(self.npdu.unwrap_or(0));
            body.push(
                self.extensions
                    .first()
                    .map_or(ext_type::NO_MORE, |e| e.kind),
            );
            for (i, ext) in self.extensions.iter().enumerate() {
                let total = ext.content.len() + 2;
                if total % 4 != 0 {
                    return Err(Error::BadExtension);
                }
                let units = u8::try_from(total / 4).map_err(|_| Error::BadExtension)?;
                body.push(units);
                body.extend_from_slice(&ext.content);
                body.push(
                    self.extensions
                        .get(i + 1)
                        .map_or(ext_type::NO_MORE, |e| e.kind),
                );
            }
        }
        body.extend_from_slice(payload);

        let length = u16::try_from(body.len()).map_err(|_| Error::TooLarge)?;
        let mut out = Vec::with_capacity(MANDATORY_HEADER_LEN + body.len());
        out.push(flags);
        out.push(self.msg_type);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.teid.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes a GTP-U packet and returns the header and the payload.
    ///
    /// Octets after `8 + length` (for example UDP padding) are ignored, as
    /// in Open5GS.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        if buf.len() < MANDATORY_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let flags = buf[0];
        if flags & 0xf0 != FLAG_VERSION_1 | FLAG_PT {
            return Err(Error::Unsupported(flags));
        }
        let msg_type = buf[1];
        let length = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let teid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let available = buf.len() - MANDATORY_HEADER_LEN;
        if length > available {
            return Err(Error::BadLength {
                field: length,
                available,
            });
        }
        let body = &buf[MANDATORY_HEADER_LEN..MANDATORY_HEADER_LEN + length];

        let mut header = Self {
            msg_type,
            teid,
            seq: None,
            npdu: None,
            extensions: Vec::new(),
        };
        if flags & (FLAG_E | FLAG_S | FLAG_PN) == 0 {
            return Ok((header, body));
        }
        if body.len() < OPTIONAL_HEADER_LEN {
            return Err(Error::Truncated);
        }
        if flags & FLAG_S != 0 {
            header.seq = Some(u16::from_be_bytes([body[0], body[1]]));
        }
        if flags & FLAG_PN != 0 {
            header.npdu = Some(body[2]);
        }
        let mut next = if flags & FLAG_E != 0 {
            body[3]
        } else {
            ext_type::NO_MORE
        };
        let mut pos = OPTIONAL_HEADER_LEN;
        while next != ext_type::NO_MORE {
            if header.extensions.len() == MAX_EXTENSION_HEADERS {
                return Err(Error::TooManyExtensions);
            }
            let units = usize::from(*body.get(pos).ok_or(Error::Truncated)?);
            if units == 0 {
                return Err(Error::BadExtension);
            }
            let end = pos + units * 4;
            if end > body.len() {
                return Err(Error::Truncated);
            }
            header.extensions.push(ExtensionHeader {
                kind: next,
                content: body[pos + 1..end - 1].to_vec(),
            });
            next = body[end - 1];
            pos = end;
        }
        Ok((header, &body[pos..]))
    }
}

/// Builds an Echo Request with sequence number `seq` (TS 29.281 7.2.1).
pub fn echo_request(seq: u16) -> Result<Vec<u8>, Error> {
    Header {
        msg_type: msg_type::ECHO_REQUEST,
        teid: 0,
        seq: Some(seq),
        npdu: None,
        extensions: Vec::new(),
    }
    .encode(&[])
}

/// Builds the Echo Response for a decoded Echo Request (TS 29.281 7.2.2).
///
/// The Recovery IE is included with a restart counter of zero, as the
/// specification requires for GTP-U. Returns `None` for other messages.
pub fn echo_response(request: &Header) -> Option<Result<Vec<u8>, Error>> {
    if request.msg_type != msg_type::ECHO_REQUEST {
        return None;
    }
    let header = Header {
        msg_type: msg_type::ECHO_RESPONSE,
        teid: 0,
        seq: Some(request.seq.unwrap_or(0)),
        npdu: None,
        extensions: Vec::new(),
    };
    Some(header.encode(&[ie_type::RECOVERY, 0]))
}

/// Builds an End Marker for `teid` (TS 29.281 7.3.2).
pub fn end_marker(teid: u32) -> Result<Vec<u8>, Error> {
    Header {
        msg_type: msg_type::END_MARKER,
        teid,
        seq: None,
        npdu: None,
        extensions: Vec::new(),
    }
    .encode(&[])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn plain_gpdu_round_trip() {
        let pkt = Header::gpdu(0x0102_0304).encode(b"hello").unwrap();
        assert_eq!(&pkt[..8], &[0x30, 0xff, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04]);
        let (h, payload) = Header::decode(&pkt).unwrap();
        assert_eq!(h, Header::gpdu(0x0102_0304));
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn gpdu_with_pdu_session_container() {
        let mut h = Header::gpdu(7);
        h.extensions
            .push(ExtensionHeader::pdu_session_container(false, 9));
        let pkt = h.encode(&[0x45, 0x00]).unwrap();
        // flags: version 1, PT, E
        assert_eq!(pkt[0], 0x34);
        // optional block: seq 0, npdu 0, next = PDU session container
        assert_eq!(&pkt[8..12], &[0, 0, 0, 0x85]);
        // extension: 1 unit, PDU type 0, QFI 9, no more
        assert_eq!(&pkt[12..16], &[1, 0x00, 0x09, 0x00]);
        let (d, payload) = Header::decode(&pkt).unwrap();
        assert_eq!(d.qfi(), Some(9));
        assert_eq!(d.seq, None);
        assert_eq!(payload, &[0x45, 0x00]);
    }

    #[test]
    fn echo_exchange() {
        let req = echo_request(0x1234).unwrap();
        let (h, _) = Header::decode(&req).unwrap();
        assert_eq!(h.msg_type, msg_type::ECHO_REQUEST);
        assert_eq!(h.seq, Some(0x1234));
        let rsp = echo_response(&h).unwrap().unwrap();
        let (r, ies) = Header::decode(&rsp).unwrap();
        assert_eq!(r.msg_type, msg_type::ECHO_RESPONSE);
        assert_eq!(r.seq, Some(0x1234));
        assert_eq!(ies, &[ie_type::RECOVERY, 0]);
        assert!(echo_response(&Header::gpdu(1)).is_none());
    }

    #[test]
    fn trailing_padding_is_ignored() {
        let mut pkt = end_marker(5).unwrap();
        pkt.extend_from_slice(&[0, 0, 0]);
        let (h, payload) = Header::decode(&pkt).unwrap();
        assert_eq!(h.msg_type, msg_type::END_MARKER);
        assert!(payload.is_empty());
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(Header::decode(&[0x30, 0xff, 0]), Err(Error::Truncated));
        assert_eq!(
            Header::decode(&[0x50, 0xff, 0, 0, 0, 0, 0, 1]),
            Err(Error::Unsupported(0x50))
        );
        assert!(matches!(
            Header::decode(&[0x30, 0xff, 0, 9, 0, 0, 0, 1, 0]),
            Err(Error::BadLength { .. })
        ));
        // E flag set but optional block missing.
        assert_eq!(
            Header::decode(&[0x34, 0xff, 0, 0, 0, 0, 0, 1]),
            Err(Error::Truncated)
        );
        // Zero-length extension header.
        assert_eq!(
            Header::decode(&[0x34, 0xff, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0x85, 0, 0, 0, 0]),
            Err(Error::BadExtension)
        );
        // Extension header running past the end.
        assert_eq!(
            Header::decode(&[0x34, 0xff, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0x85, 3, 0, 0, 0]),
            Err(Error::Truncated)
        );
        // Badly sized extension content on encode.
        let mut h = Header::gpdu(1);
        h.extensions.push(ExtensionHeader {
            kind: 0x85,
            content: vec![1],
        });
        assert_eq!(h.encode(&[]), Err(Error::BadExtension));
    }

    #[test]
    fn extension_chain_is_bounded() {
        let mut pkt = vec![0x34, 0xff, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x40];
        for _ in 0..=MAX_EXTENSION_HEADERS {
            pkt.extend_from_slice(&[1, 0, 0, 0x40]);
        }
        let len = u16::try_from(pkt.len() - 8).unwrap().to_be_bytes();
        pkt[2] = len[0];
        pkt[3] = len[1];
        assert_eq!(Header::decode(&pkt), Err(Error::TooManyExtensions));
    }
}
