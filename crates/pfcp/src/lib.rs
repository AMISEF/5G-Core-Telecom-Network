// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of the PFCP header, IE and node-message handling in Open5GS
// `lib/pfcp` (message.h, types.h, build.c, handler.c).
// Original C code: Copyright (C) 2019-2025 by Sukchan Lee <acetcom@gmail.com>.

//! Packet Forwarding Control Protocol (3GPP TS 29.244) for the N4 interface
//! between SMF and UPF.
//!
//! The crate has two layers:
//!
//! * a generic TLV layer ([`Message`], [`Ie`]) that can carry every PFCP
//!   message, including grouped and vendor-specific IEs;
//! * typed IEs ([`NodeId`], [`FSeid`], causes, timestamps) and builders for
//!   the node-level procedures (heartbeat, association setup/release).
//!
//! Decoding never trusts a length field: every length is checked against
//! the remaining buffer before use.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

/// Well-known UDP port for PFCP.
pub const PFCP_PORT: u16 = 8805;
/// The only PFCP version defined so far.
pub const PFCP_VERSION: u8 = 1;
/// Offset between the NTP epoch (1900) and the Unix epoch (1970), seconds.
pub const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// PFCP message types (TS 29.244 Table 7.3-1).
pub mod msg_type {
    /// Heartbeat Request.
    pub const HEARTBEAT_REQUEST: u8 = 1;
    /// Heartbeat Response.
    pub const HEARTBEAT_RESPONSE: u8 = 2;
    /// PFD Management Request.
    pub const PFD_MANAGEMENT_REQUEST: u8 = 3;
    /// PFD Management Response.
    pub const PFD_MANAGEMENT_RESPONSE: u8 = 4;
    /// Association Setup Request.
    pub const ASSOCIATION_SETUP_REQUEST: u8 = 5;
    /// Association Setup Response.
    pub const ASSOCIATION_SETUP_RESPONSE: u8 = 6;
    /// Association Update Request.
    pub const ASSOCIATION_UPDATE_REQUEST: u8 = 7;
    /// Association Update Response.
    pub const ASSOCIATION_UPDATE_RESPONSE: u8 = 8;
    /// Association Release Request.
    pub const ASSOCIATION_RELEASE_REQUEST: u8 = 9;
    /// Association Release Response.
    pub const ASSOCIATION_RELEASE_RESPONSE: u8 = 10;
    /// Version Not Supported Response.
    pub const VERSION_NOT_SUPPORTED_RESPONSE: u8 = 11;
    /// Node Report Request.
    pub const NODE_REPORT_REQUEST: u8 = 12;
    /// Node Report Response.
    pub const NODE_REPORT_RESPONSE: u8 = 13;
    /// Session Set Deletion Request.
    pub const SESSION_SET_DELETION_REQUEST: u8 = 14;
    /// Session Set Deletion Response.
    pub const SESSION_SET_DELETION_RESPONSE: u8 = 15;
    /// Session Establishment Request.
    pub const SESSION_ESTABLISHMENT_REQUEST: u8 = 50;
    /// Session Establishment Response.
    pub const SESSION_ESTABLISHMENT_RESPONSE: u8 = 51;
    /// Session Modification Request.
    pub const SESSION_MODIFICATION_REQUEST: u8 = 52;
    /// Session Modification Response.
    pub const SESSION_MODIFICATION_RESPONSE: u8 = 53;
    /// Session Deletion Request.
    pub const SESSION_DELETION_REQUEST: u8 = 54;
    /// Session Deletion Response.
    pub const SESSION_DELETION_RESPONSE: u8 = 55;
    /// Session Report Request.
    pub const SESSION_REPORT_REQUEST: u8 = 56;
    /// Session Report Response.
    pub const SESSION_REPORT_RESPONSE: u8 = 57;

    /// True for session-level messages, which carry a SEID.
    pub fn is_session(t: u8) -> bool {
        (50..=57).contains(&t)
    }

    /// True for request messages. Types 1..=10 use odd numbers for
    /// requests; 12..=17 and the session range 50..=57 use even numbers.
    pub fn is_request(t: u8) -> bool {
        match t {
            1..=10 => t % 2 == 1,
            12..=17 | 50..=57 => t % 2 == 0,
            _ => false,
        }
    }
}

/// IE types used by this crate (TS 29.244 Table 8.1.2-1).
pub mod ie_type {
    /// Create PDR (grouped).
    pub const CREATE_PDR: u16 = 1;
    /// PDI (grouped).
    pub const PDI: u16 = 2;
    /// Create FAR (grouped).
    pub const CREATE_FAR: u16 = 3;
    /// Cause.
    pub const CAUSE: u16 = 19;
    /// Source Interface.
    pub const SOURCE_INTERFACE: u16 = 20;
    /// F-TEID.
    pub const F_TEID: u16 = 21;
    /// UP Function Features.
    pub const UP_FUNCTION_FEATURES: u16 = 43;
    /// Apply Action.
    pub const APPLY_ACTION: u16 = 44;
    /// PDR ID.
    pub const PDR_ID: u16 = 56;
    /// F-SEID.
    pub const F_SEID: u16 = 57;
    /// Node ID.
    pub const NODE_ID: u16 = 60;
    /// CP Function Features.
    pub const CP_FUNCTION_FEATURES: u16 = 89;
    /// Recovery Time Stamp.
    pub const RECOVERY_TIME_STAMP: u16 = 96;
    /// FAR ID.
    pub const FAR_ID: u16 = 108;
    /// Offending IE.
    pub const OFFENDING_IE: u16 = 40;
}

/// Cause values (TS 29.244 Table 8.2.1-1).
pub mod cause {
    /// Request accepted (success).
    pub const REQUEST_ACCEPTED: u8 = 1;
    /// More usage report to send.
    pub const MORE_USAGE_REPORT_TO_SEND: u8 = 2;
    /// Request rejected (reason not specified).
    pub const REQUEST_REJECTED: u8 = 64;
    /// Session context not found.
    pub const SESSION_CONTEXT_NOT_FOUND: u8 = 65;
    /// Mandatory IE missing.
    pub const MANDATORY_IE_MISSING: u8 = 66;
    /// Conditional IE missing.
    pub const CONDITIONAL_IE_MISSING: u8 = 67;
    /// Invalid length.
    pub const INVALID_LENGTH: u8 = 68;
    /// Mandatory IE incorrect.
    pub const MANDATORY_IE_INCORRECT: u8 = 69;
    /// No established PFCP association.
    pub const NO_ESTABLISHED_PFCP_ASSOCIATION: u8 = 72;
    /// No resources available.
    pub const NO_RESOURCES_AVAILABLE: u8 = 75;
    /// Service not supported.
    pub const SERVICE_NOT_SUPPORTED: u8 = 76;
    /// System failure.
    pub const SYSTEM_FAILURE: u8 = 77;
}

/// Errors returned by the codec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The buffer ended before the structure being decoded.
    #[error("truncated message")]
    Truncated,
    /// The peer speaks another PFCP version; answer with
    /// [`version_not_supported_response`].
    #[error("unsupported PFCP version {version}")]
    UnsupportedVersion {
        /// Version found in the header.
        version: u8,
        /// Sequence number, needed for the response.
        seq: u32,
    },
    /// A length field disagrees with the buffer.
    #[error("bad length")]
    BadLength,
    /// The message or an IE is too large for its 16-bit length field.
    #[error("message too large")]
    TooLarge,
    /// A sequence number does not fit 24 bits.
    #[error("sequence number out of range")]
    BadSequence,
    /// A mandatory IE is missing.
    #[error("mandatory IE {0} missing")]
    MissingIe(u16),
    /// An IE value is malformed.
    #[error("IE {0} is malformed")]
    BadIe(u16),
}

/// PFCP message header (TS 29.244 7.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Message type (see [`msg_type`]).
    pub msg_type: u8,
    /// Session endpoint identifier; present for session messages.
    pub seid: Option<u64>,
    /// 24-bit sequence number.
    pub seq: u32,
    /// Message priority (0..=15) when the MP flag is set.
    pub priority: Option<u8>,
}

/// A single information element. Grouped IEs keep their children encoded in
/// `value`; use [`Ie::children`] to decode them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ie {
    /// IE type. Types with the top bit set are vendor-specific and carry the
    /// enterprise ID as the first two octets of `value`.
    pub kind: u16,
    /// Value octets.
    pub value: Vec<u8>,
}

impl Ie {
    /// Builds an IE.
    pub fn new(kind: u16, value: Vec<u8>) -> Self {
        Self { kind, value }
    }

    /// Builds a grouped IE from its children.
    pub fn grouped(kind: u16, children: &[Ie]) -> Result<Self, Error> {
        let mut value = Vec::new();
        for c in children {
            c.encode_into(&mut value)?;
        }
        Ok(Self { kind, value })
    }

    /// Decodes the children of a grouped IE.
    pub fn children(&self) -> Result<Vec<Ie>, Error> {
        decode_ies(&self.value)
    }

    /// True for vendor-specific IEs.
    pub fn is_enterprise(&self) -> bool {
        self.kind & 0x8000 != 0
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let len = u16::try_from(self.value.len()).map_err(|_| Error::TooLarge)?;
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.value);
        Ok(())
    }
}

fn decode_ies(mut buf: &[u8]) -> Result<Vec<Ie>, Error> {
    let mut ies = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 4 {
            return Err(Error::Truncated);
        }
        let kind = u16::from_be_bytes([buf[0], buf[1]]);
        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let end = 4 + len;
        if end > buf.len() {
            return Err(Error::BadLength);
        }
        if kind & 0x8000 != 0 && len < 2 {
            return Err(Error::BadIe(kind));
        }
        ies.push(Ie {
            kind,
            value: buf[4..end].to_vec(),
        });
        buf = &buf[end..];
    }
    Ok(ies)
}

/// A PFCP message: header plus top-level IEs in wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Message header.
    pub header: Header,
    /// Top-level IEs.
    pub ies: Vec<Ie>,
}

impl Message {
    /// Builds a node-level message (no SEID).
    pub fn node(msg_type: u8, seq: u32, ies: Vec<Ie>) -> Self {
        Self {
            header: Header {
                msg_type,
                seid: None,
                seq,
                priority: None,
            },
            ies,
        }
    }

    /// Builds a session-level message.
    pub fn session(msg_type: u8, seid: u64, seq: u32, ies: Vec<Ie>) -> Self {
        Self {
            header: Header {
                msg_type,
                seid: Some(seid),
                seq,
                priority: None,
            },
            ies,
        }
    }

    /// First IE of `kind`.
    pub fn find(&self, kind: u16) -> Option<&Ie> {
        self.ies.iter().find(|ie| ie.kind == kind)
    }

    /// First IE of `kind`, or [`Error::MissingIe`].
    pub fn require(&self, kind: u16) -> Result<&Ie, Error> {
        self.find(kind).ok_or(Error::MissingIe(kind))
    }

    /// Decoded Node ID IE.
    pub fn node_id(&self) -> Result<NodeId, Error> {
        NodeId::decode(&self.require(ie_type::NODE_ID)?.value)
    }

    /// Decoded Cause IE.
    pub fn cause(&self) -> Result<u8, Error> {
        let ie = self.require(ie_type::CAUSE)?;
        ie.value
            .first()
            .copied()
            .ok_or(Error::BadIe(ie_type::CAUSE))
    }

    /// Decoded Recovery Time Stamp IE (NTP seconds).
    pub fn recovery_time_stamp(&self) -> Result<u32, Error> {
        let ie = self.require(ie_type::RECOVERY_TIME_STAMP)?;
        let b: [u8; 4] = ie
            .value
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::BadIe(ie_type::RECOVERY_TIME_STAMP))?;
        Ok(u32::from_be_bytes(b))
    }

    /// Decoded F-SEID IE.
    pub fn f_seid(&self) -> Result<FSeid, Error> {
        FSeid::decode(&self.require(ie_type::F_SEID)?.value)
    }

    /// Encodes the message.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.header.seq > 0x00ff_ffff {
            return Err(Error::BadSequence);
        }
        let mut body = Vec::new();
        if let Some(seid) = self.header.seid {
            body.extend_from_slice(&seid.to_be_bytes());
        }
        let seq = self.header.seq.to_be_bytes();
        body.extend_from_slice(&seq[1..]);
        body.push(self.header.priority.map_or(0, |p| (p & 0x0f) << 4));
        for ie in &self.ies {
            ie.encode_into(&mut body)?;
        }

        let mut flags = PFCP_VERSION << 5;
        if self.header.priority.is_some() {
            flags |= 0x02;
        }
        if self.header.seid.is_some() {
            flags |= 0x01;
        }
        let length = u16::try_from(body.len()).map_err(|_| Error::TooLarge)?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(flags);
        out.push(self.header.msg_type);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes a message. Octets after the declared length are ignored.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() < 8 {
            return Err(Error::Truncated);
        }
        let flags = buf[0];
        let version = flags >> 5;
        let has_seid = flags & 0x01 != 0;
        let has_priority = flags & 0x02 != 0;
        let msg_type = buf[1];
        let length = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if 4 + length > buf.len() {
            return Err(Error::BadLength);
        }
        let body = &buf[4..4 + length];

        let (seid, rest) = if has_seid {
            if body.len() < 12 {
                return Err(Error::Truncated);
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&body[..8]);
            (Some(u64::from_be_bytes(b)), &body[8..])
        } else {
            if body.len() < 4 {
                return Err(Error::Truncated);
            }
            (None, body)
        };
        let seq = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]);
        if version != PFCP_VERSION {
            return Err(Error::UnsupportedVersion { version, seq });
        }
        let priority = has_priority.then_some(rest[3] >> 4);
        let ies = decode_ies(&rest[4..])?;
        Ok(Self {
            header: Header {
                msg_type,
                seid,
                seq,
                priority,
            },
            ies,
        })
    }
}

/// Node ID (TS 29.244 8.2.38).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeId {
    /// IPv4 address.
    Ipv4(Ipv4Addr),
    /// IPv6 address.
    Ipv6(Ipv6Addr),
    /// Fully qualified domain name.
    Fqdn(String),
}

impl NodeId {
    /// Encodes the IE value.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Ok(match self {
            NodeId::Ipv4(a) => {
                let mut v = vec![0];
                v.extend_from_slice(&a.octets());
                v
            }
            NodeId::Ipv6(a) => {
                let mut v = vec![1];
                v.extend_from_slice(&a.octets());
                v
            }
            NodeId::Fqdn(name) => {
                let mut v = vec![2];
                v.extend(a5gc_core::fqdn_build(name).map_err(|_| Error::BadIe(ie_type::NODE_ID))?);
                v
            }
        })
    }

    /// Decodes the IE value.
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let bad = Error::BadIe(ie_type::NODE_ID);
        let (&t, rest) = v.split_first().ok_or(bad.clone())?;
        match t & 0x0f {
            0 => {
                let b: [u8; 4] = rest.get(..4).and_then(|s| s.try_into().ok()).ok_or(bad)?;
                Ok(NodeId::Ipv4(Ipv4Addr::from(b)))
            }
            1 => {
                let b: [u8; 16] = rest.get(..16).and_then(|s| s.try_into().ok()).ok_or(bad)?;
                Ok(NodeId::Ipv6(Ipv6Addr::from(b)))
            }
            2 => Ok(NodeId::Fqdn(a5gc_core::fqdn_parse(rest).map_err(|_| bad)?)),
            _ => Err(bad),
        }
    }

    /// Wraps the value in a Node ID IE.
    pub fn to_ie(&self) -> Result<Ie, Error> {
        Ok(Ie::new(ie_type::NODE_ID, self.encode()?))
    }
}

/// Fully qualified SEID (TS 29.244 8.2.37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FSeid {
    /// Session endpoint identifier.
    pub seid: u64,
    /// IPv4 address of the node.
    pub ipv4: Option<Ipv4Addr>,
    /// IPv6 address of the node.
    pub ipv6: Option<Ipv6Addr>,
}

impl FSeid {
    /// Encodes the IE value.
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u8;
        if self.ipv4.is_some() {
            flags |= 0x02;
        }
        if self.ipv6.is_some() {
            flags |= 0x01;
        }
        let mut v = vec![flags];
        v.extend_from_slice(&self.seid.to_be_bytes());
        if let Some(a) = self.ipv4 {
            v.extend_from_slice(&a.octets());
        }
        if let Some(a) = self.ipv6 {
            v.extend_from_slice(&a.octets());
        }
        v
    }

    /// Decodes the IE value.
    pub fn decode(v: &[u8]) -> Result<Self, Error> {
        let bad = || Error::BadIe(ie_type::F_SEID);
        let flags = *v.first().ok_or_else(bad)?;
        let seid_b: [u8; 8] = v
            .get(1..9)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad)?;
        let mut pos = 9;
        let ipv4 = if flags & 0x02 != 0 {
            let b: [u8; 4] = v
                .get(pos..pos + 4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(bad)?;
            pos += 4;
            Some(Ipv4Addr::from(b))
        } else {
            None
        };
        let ipv6 = if flags & 0x01 != 0 {
            let b: [u8; 16] = v
                .get(pos..pos + 16)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(bad)?;
            Some(Ipv6Addr::from(b))
        } else {
            None
        };
        if ipv4.is_none() && ipv6.is_none() {
            return Err(bad());
        }
        Ok(Self {
            seid: u64::from_be_bytes(seid_b),
            ipv4,
            ipv6,
        })
    }
}

/// Converts Unix seconds to the 32-bit NTP seconds used by Recovery Time
/// Stamp (wrapping in 2036, as the field itself does).
pub fn unix_to_ntp(unix_seconds: u64) -> u32 {
    ((unix_seconds + NTP_UNIX_OFFSET) & 0xffff_ffff) as u32
}

fn recovery_ie(ntp: u32) -> Ie {
    Ie::new(ie_type::RECOVERY_TIME_STAMP, ntp.to_be_bytes().to_vec())
}

fn cause_ie(c: u8) -> Ie {
    Ie::new(ie_type::CAUSE, vec![c])
}

/// Heartbeat Request (TS 29.244 7.4.2.1).
pub fn heartbeat_request(seq: u32, recovery_ntp: u32) -> Message {
    Message::node(
        msg_type::HEARTBEAT_REQUEST,
        seq,
        vec![recovery_ie(recovery_ntp)],
    )
}

/// Heartbeat Response (TS 29.244 7.4.2.2).
pub fn heartbeat_response(seq: u32, recovery_ntp: u32) -> Message {
    Message::node(
        msg_type::HEARTBEAT_RESPONSE,
        seq,
        vec![recovery_ie(recovery_ntp)],
    )
}

/// Association Setup Request sent by the CP function (TS 29.244 7.4.4.1).
pub fn association_setup_request(
    seq: u32,
    node_id: &NodeId,
    recovery_ntp: u32,
    cp_function_features: Option<&[u8]>,
) -> Result<Message, Error> {
    let mut ies = vec![node_id.to_ie()?, recovery_ie(recovery_ntp)];
    if let Some(f) = cp_function_features {
        ies.push(Ie::new(ie_type::CP_FUNCTION_FEATURES, f.to_vec()));
    }
    Ok(Message::node(msg_type::ASSOCIATION_SETUP_REQUEST, seq, ies))
}

/// Association Setup Response sent by the UP function (TS 29.244 7.4.4.2).
pub fn association_setup_response(
    seq: u32,
    node_id: &NodeId,
    cause_value: u8,
    recovery_ntp: u32,
    up_function_features: Option<&[u8]>,
) -> Result<Message, Error> {
    let mut ies = vec![
        node_id.to_ie()?,
        cause_ie(cause_value),
        recovery_ie(recovery_ntp),
    ];
    if let Some(f) = up_function_features {
        ies.push(Ie::new(ie_type::UP_FUNCTION_FEATURES, f.to_vec()));
    }
    Ok(Message::node(
        msg_type::ASSOCIATION_SETUP_RESPONSE,
        seq,
        ies,
    ))
}

/// Association Release Request (TS 29.244 7.4.4.5).
pub fn association_release_request(seq: u32, node_id: &NodeId) -> Result<Message, Error> {
    Ok(Message::node(
        msg_type::ASSOCIATION_RELEASE_REQUEST,
        seq,
        vec![node_id.to_ie()?],
    ))
}

/// Association Release Response (TS 29.244 7.4.4.6).
pub fn association_release_response(
    seq: u32,
    node_id: &NodeId,
    cause_value: u8,
) -> Result<Message, Error> {
    Ok(Message::node(
        msg_type::ASSOCIATION_RELEASE_RESPONSE,
        seq,
        vec![node_id.to_ie()?, cause_ie(cause_value)],
    ))
}

/// Version Not Supported Response (TS 29.244 7.4.4.7).
pub fn version_not_supported_response(seq: u32) -> Message {
    Message::node(msg_type::VERSION_NOT_SUPPORTED_RESPONSE, seq, Vec::new())
}

/// Checks the mandatory IEs of the node-level messages this crate builds,
/// returning the cause a receiver should answer with on failure.
pub fn check_mandatory(msg: &Message) -> Result<(), u8> {
    let need: &[u16] = match msg.header.msg_type {
        msg_type::HEARTBEAT_REQUEST | msg_type::HEARTBEAT_RESPONSE => {
            &[ie_type::RECOVERY_TIME_STAMP]
        }
        msg_type::ASSOCIATION_SETUP_REQUEST => &[ie_type::NODE_ID, ie_type::RECOVERY_TIME_STAMP],
        msg_type::ASSOCIATION_SETUP_RESPONSE => &[
            ie_type::NODE_ID,
            ie_type::CAUSE,
            ie_type::RECOVERY_TIME_STAMP,
        ],
        msg_type::ASSOCIATION_RELEASE_REQUEST => &[ie_type::NODE_ID],
        msg_type::ASSOCIATION_RELEASE_RESPONSE => &[ie_type::NODE_ID, ie_type::CAUSE],
        _ => &[],
    };
    for kind in need {
        if msg.find(*kind).is_none() {
            return Err(cause::MANDATORY_IE_MISSING);
        }
    }
    if msg.find(ie_type::NODE_ID).is_some() && msg.node_id().is_err() {
        return Err(cause::MANDATORY_IE_INCORRECT);
    }
    if msg.find(ie_type::RECOVERY_TIME_STAMP).is_some() && msg.recovery_time_stamp().is_err() {
        return Err(cause::INVALID_LENGTH);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_wire_format() {
        let msg = heartbeat_request(0x0a0b0c, 0x1122_3344);
        let bytes = msg.encode().unwrap();
        assert_eq!(
            bytes,
            [
                0x20, 0x01, 0x00, 0x0c, // version 1, type, length 12
                0x0a, 0x0b, 0x0c, 0x00, // seq, spare
                0x00, 0x60, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44, // Recovery Time Stamp
            ]
        );
        let d = Message::decode(&bytes).unwrap();
        assert_eq!(d, msg);
        assert_eq!(d.recovery_time_stamp().unwrap(), 0x1122_3344);
        assert!(check_mandatory(&d).is_ok());
    }

    #[test]
    fn session_header_carries_seid() {
        let msg = Message::session(msg_type::SESSION_DELETION_REQUEST, 0xdead_beef, 7, vec![]);
        let bytes = msg.encode().unwrap();
        assert_eq!(bytes[0], 0x21);
        assert_eq!(&bytes[4..12], &0xdead_beef_u64.to_be_bytes());
        assert_eq!(Message::decode(&bytes).unwrap(), msg);
        assert!(msg_type::is_session(msg.header.msg_type));
        assert!(msg_type::is_request(msg_type::SESSION_DELETION_REQUEST));
        assert!(!msg_type::is_request(msg_type::SESSION_DELETION_RESPONSE));
        assert!(msg_type::is_request(msg_type::HEARTBEAT_REQUEST));
        assert!(msg_type::is_request(msg_type::NODE_REPORT_REQUEST));
        assert!(!msg_type::is_request(
            msg_type::VERSION_NOT_SUPPORTED_RESPONSE
        ));
    }

    #[test]
    fn association_setup_round_trip() {
        let node = NodeId::Fqdn("smf.5gc.mnc070.mcc999.3gppnetwork.org".into());
        let req = association_setup_request(1, &node, unix_to_ntp(0), Some(&[0x01])).unwrap();
        let d = Message::decode(&req.encode().unwrap()).unwrap();
        assert_eq!(d.node_id().unwrap(), node);
        assert_eq!(d.recovery_time_stamp().unwrap(), 2_208_988_800);
        assert!(check_mandatory(&d).is_ok());

        let up = NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 7));
        let rsp = association_setup_response(1, &up, cause::REQUEST_ACCEPTED, 5, Some(&[0x10, 0]))
            .unwrap();
        let d = Message::decode(&rsp.encode().unwrap()).unwrap();
        assert_eq!(d.cause().unwrap(), cause::REQUEST_ACCEPTED);
        assert_eq!(d.node_id().unwrap(), up);
    }

    #[test]
    fn f_seid_and_grouped_ies() {
        let f = FSeid {
            seid: 42,
            ipv4: Some(Ipv4Addr::LOCALHOST),
            ipv6: None,
        };
        assert_eq!(FSeid::decode(&f.encode()).unwrap(), f);
        assert!(FSeid::decode(&[0x00, 0, 0, 0, 0, 0, 0, 0, 1]).is_err());

        let pdr = Ie::grouped(
            ie_type::CREATE_PDR,
            &[
                Ie::new(ie_type::PDR_ID, vec![0, 1]),
                Ie::new(ie_type::FAR_ID, vec![0, 0, 0, 1]),
            ],
        )
        .unwrap();
        let children = pdr.children().unwrap();
        assert_eq!(children.len(), 2);
        assert_eq!(children[1].kind, ie_type::FAR_ID);
    }

    #[test]
    fn version_mismatch_reports_sequence() {
        let mut bytes = heartbeat_request(99, 0).encode().unwrap();
        bytes[0] = 0x40; // version 2
        assert_eq!(
            Message::decode(&bytes),
            Err(Error::UnsupportedVersion {
                version: 2,
                seq: 99
            })
        );
        let rsp = version_not_supported_response(99).encode().unwrap();
        assert_eq!(rsp[1], msg_type::VERSION_NOT_SUPPORTED_RESPONSE);
    }

    #[test]
    fn rejects_malformed_input() {
        assert_eq!(Message::decode(&[0x20, 1, 0]), Err(Error::Truncated));
        assert_eq!(
            Message::decode(&[0x20, 1, 0, 40, 0, 0, 1, 0]),
            Err(Error::BadLength)
        );
        // IE length running past the end of the message.
        assert_eq!(
            Message::decode(&[0x20, 1, 0, 8, 0, 0, 1, 0, 0, 96, 0, 9]),
            Err(Error::BadLength)
        );
        // Missing mandatory IE.
        let empty = Message::node(msg_type::ASSOCIATION_SETUP_REQUEST, 1, vec![]);
        assert_eq!(check_mandatory(&empty), Err(cause::MANDATORY_IE_MISSING));
        // Broken Node ID value.
        let bad = Message::node(
            msg_type::ASSOCIATION_RELEASE_REQUEST,
            1,
            vec![Ie::new(ie_type::NODE_ID, vec![0, 1])],
        );
        assert_eq!(check_mandatory(&bad), Err(cause::MANDATORY_IE_INCORRECT));
        // Oversized sequence number.
        assert_eq!(
            heartbeat_request(0x0100_0000, 0).encode(),
            Err(Error::BadSequence)
        );
    }
}
