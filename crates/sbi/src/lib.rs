// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust counterpart of the OpenAPI models that Open5GS generates under
// `lib/sbi/openapi` and the helpers in `lib/sbi/conv.c`.
// Original C code: Copyright (C) 2019-2025 by Sukchan Lee <acetcom@gmail.com>.

//! Service Based Interface data models (3GPP TS 29.510, TS 29.571).
//!
//! The models use serde with the camelCase field names of the 3GPP OpenAPI
//! documents. Fields this port does not model yet are kept in `extra`, so
//! a profile survives a register/discover round trip unchanged.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// API roots.
pub mod path {
    /// NF management service of the NRF.
    pub const NNRF_NFM: &str = "/nnrf-nfm/v1";
    /// NF discovery service of the NRF.
    pub const NNRF_DISC: &str = "/nnrf-disc/v1";
    /// NF instances resource.
    pub const NF_INSTANCES: &str = "nf-instances";
}

/// Media types used on the SBI.
pub mod media_type {
    /// JSON.
    pub const JSON: &str = "application/json";
    /// JSON Patch (RFC 6902).
    pub const JSON_PATCH: &str = "application/json-patch+json";
    /// Problem details (RFC 7807).
    pub const PROBLEM: &str = "application/problem+json";
}

/// Network function types (TS 29.510 6.1.6.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[allow(missing_docs)]
pub enum NfType {
    Nrf,
    Udm,
    Amf,
    Smf,
    Ausf,
    Nef,
    Pcf,
    Smsf,
    Nssf,
    Udr,
    Lmf,
    Gmlc,
    #[serde(rename = "5G_EIR")]
    FiveGEir,
    Sepp,
    Upf,
    #[serde(rename = "N3IWF")]
    N3iwf,
    Af,
    Udsf,
    Bsf,
    Chf,
    Nwdaf,
    Pcscf,
    Cbcf,
    Hss,
    Ucmf,
    SorAf,
    Spaf,
    Mme,
    Scsas,
    Scef,
    Scp,
    Nssaaf,
    Icscf,
    Scscf,
    Dra,
    ImsAs,
    Aanf,
    Nsacf,
    Easdf,
    Dccf,
    MbSmf,
    Tsctsf,
    Adrf,
    GbaBsf,
    Cef,
    MbUpf,
}

impl NfType {
    /// The wire name, e.g. `"AMF"`.
    pub fn as_str(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    /// Parses a wire name such as `"AMF"` (used for query parameters).
    pub fn parse(s: &str) -> Option<Self> {
        serde_json::from_value(Value::String(s.to_owned())).ok()
    }
}

/// NF status (TS 29.510 6.1.6.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NfStatus {
    /// Registered and discoverable.
    Registered,
    /// Temporarily not serving.
    Suspended,
    /// Registered but hidden from discovery.
    Undiscoverable,
}

/// PLMN identity as used on the SBI (TS 29.571 5.4.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlmnId {
    /// Three digit MCC.
    pub mcc: String,
    /// Two or three digit MNC.
    pub mnc: String,
}

impl PlmnId {
    /// Converts to the validated core type.
    pub fn to_core(&self) -> Option<a5gc_core::PlmnId> {
        a5gc_core::PlmnId::from_strings(&self.mcc, &self.mnc).ok()
    }

    /// Converts from the core type.
    pub fn from_core(p: &a5gc_core::PlmnId) -> Self {
        Self {
            mcc: p.mcc_string(),
            mnc: p.mnc_string(),
        }
    }
}

/// S-NSSAI as used on the SBI (TS 29.571 5.4.4.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Snssai {
    /// Slice/Service Type.
    pub sst: u8,
    /// Slice Differentiator, six hex digits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sd: Option<String>,
}

/// An IP endpoint of an NF service (TS 29.510 6.1.6.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IpEndPoint {
    /// IPv4 address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_address: Option<String>,
    /// IPv6 address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_address: Option<String>,
    /// Transport protocol, e.g. `TCP`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// Port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// An NF service instance (TS 29.510 6.1.6.2.3), partially modelled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NfService {
    /// Service instance identifier.
    pub service_instance_id: String,
    /// Service name, e.g. `nudm-sdm`.
    pub service_name: String,
    /// `http` or `https`.
    pub scheme: String,
    /// Service status.
    pub nf_service_status: NfStatus,
    /// FQDN of the service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// IP endpoints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_end_points: Vec<IpEndPoint>,
    /// NF types allowed to use this service.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_nf_types: Vec<NfType>,
    /// Remaining attributes (versions, apiPrefix, priority, ...).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// NF profile (TS 29.510 6.1.6.2.2), partially modelled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NfProfile {
    /// NF instance identifier (a UUID).
    pub nf_instance_id: String,
    /// NF type.
    pub nf_type: NfType,
    /// NF status.
    pub nf_status: NfStatus,
    /// Heartbeat interval in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heart_beat_timer: Option<i64>,
    /// PLMNs served by the NF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plmn_list: Option<Vec<PlmnId>>,
    /// Slices served by the NF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s_nssais: Option<Vec<Snssai>>,
    /// FQDN of the NF.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    /// IPv4 addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<String>,
    /// IPv6 addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<String>,
    /// NF types allowed to discover this NF; empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_nf_types: Vec<NfType>,
    /// Priority for selection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Static capacity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity: Option<u16>,
    /// Current load, 0..=100.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load: Option<u8>,
    /// Services offered (array form).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nf_services: Vec<NfService>,
    /// Whether the NF supports Annex B profile change responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nf_profile_changes_support_ind: Option<bool>,
    /// Remaining attributes (amfInfo, smfInfo, nfServiceList, ...).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl NfProfile {
    /// True when `requester` may discover this NF (empty list means all).
    /// Port of `ogs_sbi_nf_instance_is_allowed_nf_type()`.
    pub fn allows(&self, requester: NfType) -> bool {
        self.allowed_nf_types.is_empty() || self.allowed_nf_types.contains(&requester)
    }

    /// True when the profile names at least one reachable endpoint.
    pub fn has_usable_endpoint(&self) -> bool {
        let non_empty = |s: &Option<String>| s.as_deref().is_some_and(|v| !v.is_empty());
        non_empty(&self.fqdn)
            || !self.ipv4_addresses.is_empty()
            || !self.ipv6_addresses.is_empty()
            || self.nf_services.iter().any(|s| {
                non_empty(&s.fqdn)
                    || s.ip_end_points
                        .iter()
                        .any(|e| non_empty(&e.ipv4_address) || non_empty(&e.ipv6_address))
            })
    }

    /// True when the NF offers the named service.
    pub fn offers_service(&self, name: &str) -> bool {
        self.nf_services.iter().any(|s| s.service_name == name)
    }
}

/// JSON Patch operation (RFC 6902).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(missing_docs)]
pub enum PatchOperation {
    Add,
    Copy,
    Move,
    Remove,
    Replace,
    Test,
}

/// One JSON Patch item (TS 29.571 5.2.4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchItem {
    /// Operation.
    pub op: PatchOperation,
    /// JSON pointer to the target.
    pub path: String,
    /// Source pointer for copy/move.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// New value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

/// Problem details (RFC 7807, TS 29.571 5.2.4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProblemDetails {
    /// Problem type URI.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub problem_type: Option<String>,
    /// Short summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// HTTP status code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Human readable explanation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// URI of the failing request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Application error cause.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
}

impl ProblemDetails {
    /// Builds a problem with status, detail and request URI.
    pub fn new(status: u16, detail: impl Into<String>, instance: impl Into<String>) -> Self {
        Self {
            status: Some(status),
            detail: Some(detail.into()),
            instance: Some(instance.into()),
            ..Self::default()
        }
    }
}

/// NF discovery result (TS 29.510 6.2.6.2.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    /// How long the result may be cached, in seconds.
    pub validity_period: u32,
    /// Matching profiles.
    pub nf_instances: Vec<NfProfile>,
    /// Total number of matches when the result was limited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_nf_inst_complete: Option<u32>,
}

/// A hyperlink (TS 29.571 5.2.4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// Target URI.
    pub href: String,
}

/// Links object of the NF list retrieval response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Links {
    /// One link per NF instance.
    pub items: Vec<Link>,
    /// Link to the collection itself.
    #[serde(rename = "self")]
    pub self_link: Link,
}

/// Response body of `GET /nnrf-nfm/v1/nf-instances` (TS 29.510 6.1.6.2.13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UriList {
    /// Links.
    #[serde(rename = "_links")]
    pub links: Links,
    /// Total number of instances.
    #[serde(rename = "totalItemCount", skip_serializing_if = "Option::is_none")]
    pub total_item_count: Option<u32>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn amf_json() -> Value {
        json!({
            "nfInstanceId": "0b6e9c3c-6f3c-41ee-9a52-5b5f3fdc6a01",
            "nfType": "AMF",
            "nfStatus": "REGISTERED",
            "heartBeatTimer": 10,
            "plmnList": [{"mcc": "999", "mnc": "70"}],
            "ipv4Addresses": ["127.0.0.5"],
            "allowedNfTypes": ["SMF", "SCP"],
            "nfServices": [{
                "serviceInstanceId": "1",
                "serviceName": "namf-comm",
                "versions": [{"apiVersionInUri": "v1", "apiFullVersion": "1.0.0"}],
                "scheme": "http",
                "nfServiceStatus": "REGISTERED",
                "ipEndPoints": [{"ipv4Address": "127.0.0.5", "port": 7777}]
            }],
            "amfInfo": {"amfSetId": "3f8", "amfRegionId": "ca"}
        })
    }

    #[test]
    fn profile_round_trip_keeps_unknown_fields() {
        let p: NfProfile = serde_json::from_value(amf_json()).unwrap();
        assert_eq!(p.nf_type, NfType::Amf);
        assert!(p.extra.contains_key("amfInfo"));
        assert!(p.nf_services[0].extra.contains_key("versions"));
        assert_eq!(serde_json::to_value(&p).unwrap(), amf_json());
    }

    #[test]
    fn profile_helpers() {
        let p: NfProfile = serde_json::from_value(amf_json()).unwrap();
        assert!(p.allows(NfType::Smf));
        assert!(!p.allows(NfType::Udm));
        assert!(p.has_usable_endpoint());
        assert!(p.offers_service("namf-comm"));
        assert_eq!(
            p.plmn_list.as_ref().unwrap()[0]
                .to_core()
                .unwrap()
                .to_string(),
            "99970"
        );
    }

    #[test]
    fn nf_type_names() {
        assert_eq!(NfType::FiveGEir.as_str(), "5G_EIR");
        assert_eq!(NfType::parse("N3IWF"), Some(NfType::N3iwf));
        assert_eq!(NfType::parse("SOR_AF"), Some(NfType::SorAf));
        assert_eq!(NfType::parse("NOPE"), None);
    }

    #[test]
    fn rejects_unknown_type_or_status() {
        let mut v = amf_json();
        v["nfType"] = json!("TOASTER");
        assert!(serde_json::from_value::<NfProfile>(v).is_err());
        let mut v = amf_json();
        v["nfStatus"] = json!("SLEEPING");
        assert!(serde_json::from_value::<NfProfile>(v).is_err());
    }

    #[test]
    fn patch_and_problem() {
        let items: Vec<PatchItem> = serde_json::from_value(json!([
            {"op": "replace", "path": "/nfStatus", "value": "REGISTERED"}
        ]))
        .unwrap();
        assert_eq!(items[0].op, PatchOperation::Replace);
        let p = ProblemDetails::new(404, "Not found", "/x");
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            json!({"status": 404, "detail": "Not found", "instance": "/x"})
        );
    }
}
