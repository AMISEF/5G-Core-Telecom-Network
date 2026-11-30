// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 AMISEF
//
// Rust port of Open5GS `src/nrf` (context.c, nnrf-handler.c, nf-sm.c,
// nrf-sm.c, timer.c).
// Original C code: Copyright (C) 2019-2024 by Sukchan Lee <acetcom@gmail.com>.

//! Network Repository Function (3GPP TS 29.510).
//!
//! Implemented services:
//!
//! | Method | Path | Operation |
//! |---|---|---|
//! | `PUT`    | `/nnrf-nfm/v1/nf-instances/{id}` | NFRegister / full update |
//! | `PATCH`  | `/nnrf-nfm/v1/nf-instances/{id}` | NFUpdate and heartbeat |
//! | `GET`    | `/nnrf-nfm/v1/nf-instances/{id}` | NFProfileRetrieval |
//! | `DELETE` | `/nnrf-nfm/v1/nf-instances/{id}` | NFDeregister |
//! | `GET`    | `/nnrf-nfm/v1/nf-instances`      | NFListRetrieval |
//! | `GET`    | `/nnrf-disc/v1/nf-instances`     | NFDiscover |
//!
//! An NF that stops sending heartbeats is removed after its heartbeat
//! interval plus a configurable margin, as `nrf_nf_state_registered()` does
//! in Open5GS.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use a5gc_sbi::{
    media_type, path, Link, Links, NfProfile, NfStatus, NfType, PatchItem, PatchOperation, PlmnId,
    ProblemDetails, SearchResult, UriList,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use tokio::sync::RwLock;

/// Largest request body the NRF accepts.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
/// Largest number of PLMNs accepted in one profile or patch.
pub const MAX_PLMNS: usize = 16;
/// Largest heartbeat interval accepted from an NF, in seconds.
pub const MAX_HEARTBEAT_SECS: i64 = 86_400;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Errors raised while loading the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Path of the file.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The YAML is invalid.
    #[error("invalid configuration: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// A value is out of range.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// MCC and MNC are read as the raw YAML scalar text, so `mnc: 01` keeps its
/// leading zero exactly as in Open5GS configuration files.
#[derive(Debug, Clone, Deserialize)]
struct RawPlmn {
    mcc: String,
    mnc: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RawServing {
    plmn_id: RawPlmn,
}

#[derive(Debug, Clone, Deserialize)]
struct RawServer {
    address: String,
    #[serde(default = "default_port")]
    port: u16,
}

fn default_port() -> u16 {
    7777
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawSbi {
    #[serde(default)]
    server: Vec<RawServer>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawNrf {
    #[serde(default)]
    serving: Vec<RawServing>,
    #[serde(default)]
    sbi: RawSbi,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawNfInstanceTime {
    heartbeat: Option<u64>,
    no_heartbeat_margin: Option<u64>,
    validity: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawTime {
    #[serde(default)]
    nf_instance: RawNfInstanceTime,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawMax {
    nf_instances: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawGlobal {
    #[serde(default)]
    max: RawMax,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawLogger {
    level: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct RawConfig {
    #[serde(default)]
    logger: RawLogger,
    #[serde(default)]
    global: RawGlobal,
    #[serde(default)]
    nrf: RawNrf,
    #[serde(default)]
    time: RawTime,
}

/// Validated NRF configuration. The YAML layout follows Open5GS `nrf.yaml`.
#[derive(Debug, Clone)]
pub struct Config {
    /// Log filter, e.g. `info`.
    pub log_level: String,
    /// PLMNs served by this NRF. Empty means "accept any PLMN".
    pub serving_plmns: Vec<a5gc_core::PlmnId>,
    /// SBI listen addresses.
    pub servers: Vec<SocketAddr>,
    /// Heartbeat interval given to NFs that do not ask for one.
    pub heartbeat: Duration,
    /// Grace period after a missed heartbeat before an NF is removed.
    pub no_heartbeat_margin: Duration,
    /// `validityPeriod` of discovery results, in seconds.
    pub validity_secs: u32,
    /// Most NF instances kept at once.
    pub max_nf_instances: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            serving_plmns: Vec::new(),
            servers: vec![SocketAddr::from(([127, 0, 0, 10], 7777))],
            heartbeat: Duration::from_secs(10),
            no_heartbeat_margin: Duration::from_secs(1),
            validity_secs: 3600,
            max_nf_instances: 4096,
        }
    }
}

impl Config {
    /// Parses and validates a YAML document.
    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = serde_yaml::from_str(text)?;
        let mut cfg = Config::default();
        if let Some(level) = raw.logger.level {
            cfg.log_level = level;
        }
        for s in &raw.nrf.serving {
            let (mcc, mnc) = (&s.plmn_id.mcc, &s.plmn_id.mnc);
            let p = a5gc_core::PlmnId::from_strings(mcc, mnc)
                .map_err(|e| ConfigError::Invalid(format!("serving plmn_id {mcc}/{mnc}: {e}")))?;
            cfg.serving_plmns.push(p);
        }
        if !raw.nrf.sbi.server.is_empty() {
            cfg.servers.clear();
            for s in &raw.nrf.sbi.server {
                let ip = s
                    .address
                    .parse()
                    .map_err(|_| ConfigError::Invalid(format!("sbi address {:?}", s.address)))?;
                cfg.servers.push(SocketAddr::new(ip, s.port));
            }
        }
        let t = &raw.time.nf_instance;
        if let Some(h) = t.heartbeat {
            if h == 0 {
                return Err(ConfigError::Invalid(
                    "time.nf_instance.heartbeat must be > 0".into(),
                ));
            }
            cfg.heartbeat = Duration::from_secs(h);
        }
        if let Some(m) = t.no_heartbeat_margin {
            cfg.no_heartbeat_margin = Duration::from_secs(m);
        }
        if let Some(v) = t.validity {
            cfg.validity_secs = v;
        }
        if let Some(n) = raw.global.max.nf_instances {
            if n == 0 {
                return Err(ConfigError::Invalid(
                    "global.max.nf_instances must be > 0".into(),
                ));
            }
            cfg.max_nf_instances = n;
        }
        Ok(cfg)
    }

    /// Reads and validates a YAML file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_yaml(&text)
    }

    fn base_uri(&self) -> String {
        self.servers
            .first()
            .map_or_else(String::new, |a| format!("http://{a}"))
    }

    fn plmn_allowed(&self, list: &[PlmnId]) -> bool {
        if self.serving_plmns.is_empty() {
            return true;
        }
        list.iter()
            .filter_map(PlmnId::to_core)
            .any(|p| self.serving_plmns.contains(&p))
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NfInstance {
    profile: NfProfile,
    heartbeat: Duration,
    last_seen: Instant,
}

/// Shared NRF state: the NF instance registry and the configuration.
#[derive(Debug, Clone)]
pub struct Nrf {
    cfg: Arc<Config>,
    instances: Arc<RwLock<HashMap<String, NfInstance>>>,
}

impl Nrf {
    /// Creates an empty registry.
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg: Arc::new(cfg),
            instances: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Number of registered NF instances.
    pub async fn len(&self) -> usize {
        self.instances.read().await.len()
    }

    /// True when no NF is registered.
    pub async fn is_empty(&self) -> bool {
        self.instances.read().await.is_empty()
    }

    /// Removes every NF whose heartbeat expired at `now`; returns their ids.
    /// Port of the `nrf_timer_nf_instance_no_heartbeat` handling.
    pub async fn expire_stale(&self, now: Instant) -> Vec<String> {
        let margin = self.cfg.no_heartbeat_margin;
        let mut map = self.instances.write().await;
        let stale: Vec<String> = map
            .iter()
            .filter(|(_, nf)| now.saturating_duration_since(nf.last_seen) > nf.heartbeat + margin)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stale {
            map.remove(id);
            tracing::info!(nf_instance_id = %id, "NF de-registered: no heartbeat");
        }
        stale
    }

    /// Builds the HTTP router.
    pub fn router(&self) -> Router {
        let nfm = format!("{}/{}", path::NNRF_NFM, path::NF_INSTANCES);
        let disc = format!("{}/{}", path::NNRF_DISC, path::NF_INSTANCES);
        Router::new()
            .route(&nfm, get(list_instances))
            .route(
                &format!("{nfm}/{{id}}"),
                get(get_instance)
                    .put(register)
                    .patch(update)
                    .delete(deregister),
            )
            .route(&disc, get(discover))
            .fallback(not_found)
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(self.clone())
    }
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

fn json_response(
    status: StatusCode,
    body: &impl serde::Serialize,
    ctype: &'static str,
) -> Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => (status, [(header::CONTENT_TYPE, ctype)], bytes).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "response serialisation failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn problem(status: StatusCode, detail: impl Into<String>, uri: &Uri) -> Response {
    let p = ProblemDetails::new(status.as_u16(), detail, uri.path());
    json_response(status, &p, media_type::PROBLEM)
}

async fn not_found(uri: Uri) -> Response {
    problem(StatusCode::NOT_FOUND, "Unknown resource", &uri)
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("json"))
}

/// True for the canonical textual UUID form `8-4-4-4-12` (RFC 9562), which
/// TS 29.571 requires for `NfInstanceId`.
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

// ---------------------------------------------------------------------------
// NF management
// ---------------------------------------------------------------------------

/// Port of `nrf_nnrf_handle_nf_register()`.
async fn register(
    State(nrf): State<Nrf>,
    UrlPath(id): UrlPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_json(&headers) {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected application/json",
            &uri,
        );
    }
    let mut profile: NfProfile = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return problem(
                StatusCode::BAD_REQUEST,
                format!("Invalid NFProfile: {e}"),
                &uri,
            )
        }
    };
    if !is_uuid(&id) {
        return problem(
            StatusCode::BAD_REQUEST,
            "NF instance id is not a UUID",
            &uri,
        );
    }
    if profile.nf_instance_id != id {
        return problem(
            StatusCode::BAD_REQUEST,
            "NFProfile.nfInstanceId does not match URI",
            &uri,
        );
    }
    // Reject non-positive or absurd heartBeatTimer before it reaches the timer.
    if let Some(h) = profile.heart_beat_timer {
        if h <= 0 || h > MAX_HEARTBEAT_SECS {
            return problem(StatusCode::BAD_REQUEST, "Invalid heartBeatTimer", &uri);
        }
    }
    if let Some(list) = &profile.plmn_list {
        if list.is_empty() || list.len() > MAX_PLMNS || !nrf.cfg.plmn_allowed(list) {
            return problem(StatusCode::BAD_REQUEST, "PLMN-ID not allowed", &uri);
        }
    }
    if !profile.has_usable_endpoint() {
        return problem(
            StatusCode::BAD_REQUEST,
            "NFProfile has no usable endpoint",
            &uri,
        );
    }
    // TS 29.510 Table 6.1.6.2.2-1: without plmnList, the PLMNs of the NRF apply.
    if profile.plmn_list.is_none() && !nrf.cfg.serving_plmns.is_empty() {
        profile.plmn_list = Some(
            nrf.cfg
                .serving_plmns
                .iter()
                .map(PlmnId::from_core)
                .collect(),
        );
    }
    let heartbeat = profile
        .heart_beat_timer
        .and_then(|h| u64::try_from(h).ok())
        .map_or(nrf.cfg.heartbeat, Duration::from_secs);
    profile.heart_beat_timer = i64::try_from(heartbeat.as_secs()).ok();

    let mut map = nrf.instances.write().await;
    let created = !map.contains_key(&id);
    if created && map.len() >= nrf.cfg.max_nf_instances {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "NF instance limit reached",
            &uri,
        );
    }
    map.insert(
        id.clone(),
        NfInstance {
            profile: profile.clone(),
            heartbeat,
            last_seen: Instant::now(),
        },
    );
    drop(map);

    tracing::info!(
        nf_instance_id = %id,
        nf_type = %profile.nf_type.as_str(),
        "NF {}",
        if created { "registered" } else { "re-registered" }
    );
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut rsp = json_response(status, &profile, media_type::JSON);
    if created {
        let location = format!("{}{}", nrf.cfg.base_uri(), uri.path());
        if let Ok(v) = HeaderValue::from_str(&location) {
            rsp.headers_mut().insert(header::LOCATION, v);
        }
    }
    rsp
}

/// Port of the PATCH branch of `nrf_nnrf_handle_nf_update()`.
async fn update(
    State(nrf): State<Nrf>,
    UrlPath(id): UrlPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_json(&headers) {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected application/json-patch+json",
            &uri,
        );
    }
    let items: Vec<PatchItem> = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return problem(
                StatusCode::BAD_REQUEST,
                format!("Invalid PatchItemList: {e}"),
                &uri,
            )
        }
    };

    let mut map = nrf.instances.write().await;
    let Some(nf) = map.get_mut(&id) else {
        return problem(StatusCode::NOT_FOUND, "NF instance not found", &uri);
    };
    // Validate every item first so a bad patch changes nothing.
    let mut status = nf.profile.nf_status;
    let mut load = nf.profile.load;
    let mut plmns = nf.profile.plmn_list.clone();
    for item in &items {
        if item.op != PatchOperation::Replace {
            tracing::warn!(op = ?item.op, path = %item.path, "ignoring PatchItem");
            continue;
        }
        let value = item.value.clone().unwrap_or(serde_json::Value::Null);
        match item.path.as_str() {
            "/nfStatus" => match serde_json::from_value::<NfStatus>(value) {
                Ok(s) => status = s,
                Err(_) => {
                    return problem(StatusCode::BAD_REQUEST, "Invalid value for /nfStatus", &uri)
                }
            },
            "/load" => match value.as_u64().and_then(|v| u8::try_from(v).ok()) {
                Some(v) if v <= 100 => load = Some(v),
                _ => return problem(StatusCode::BAD_REQUEST, "Invalid value for /load", &uri),
            },
            "/plmnList" => match serde_json::from_value::<Vec<PlmnId>>(value) {
                Ok(list)
                    if !list.is_empty()
                        && list.len() <= MAX_PLMNS
                        && list.iter().all(|p| p.to_core().is_some())
                        && nrf.cfg.plmn_allowed(&list) =>
                {
                    plmns = Some(list);
                }
                _ => return problem(StatusCode::BAD_REQUEST, "Invalid value for /plmnList", &uri),
            },
            other => tracing::debug!(path = %other, "PatchItem path not handled"),
        }
    }
    nf.profile.nf_status = status;
    nf.profile.load = load;
    nf.profile.plmn_list = plmns;
    nf.last_seen = Instant::now();
    StatusCode::NO_CONTENT.into_response()
}

/// Port of `nrf_nnrf_handle_nf_profile_retrieval()`.
async fn get_instance(State(nrf): State<Nrf>, UrlPath(id): UrlPath<String>, uri: Uri) -> Response {
    match nrf.instances.read().await.get(&id) {
        Some(nf) => json_response(StatusCode::OK, &nf.profile, media_type::JSON),
        None => problem(StatusCode::NOT_FOUND, "NF instance not found", &uri),
    }
}

/// NFDeregister (handled by `nrf_nf_state_registered()` in Open5GS).
async fn deregister(State(nrf): State<Nrf>, UrlPath(id): UrlPath<String>, uri: Uri) -> Response {
    if nrf.instances.write().await.remove(&id).is_some() {
        tracing::info!(nf_instance_id = %id, "NF de-registered");
        StatusCode::NO_CONTENT.into_response()
    } else {
        problem(StatusCode::NOT_FOUND, "NF instance not found", &uri)
    }
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(rename = "nf-type")]
    nf_type: Option<String>,
    limit: Option<usize>,
}

/// Port of `nrf_nnrf_handle_nf_list_retrieval()`.
async fn list_instances(
    State(nrf): State<Nrf>,
    uri: Uri,
    query: Result<Query<ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(q)) = query else {
        return problem(StatusCode::BAD_REQUEST, "Invalid query", &uri);
    };
    let filter = match q.nf_type.as_deref().map(NfType::parse) {
        Some(None) => return problem(StatusCode::BAD_REQUEST, "Invalid nf-type", &uri),
        Some(t) => t,
        None => None,
    };
    let base = format!(
        "{}{}/{}",
        nrf.cfg.base_uri(),
        path::NNRF_NFM,
        path::NF_INSTANCES
    );
    let map = nrf.instances.read().await;
    let mut ids: Vec<&String> = map
        .iter()
        .filter(|(_, nf)| filter.is_none_or(|t| nf.profile.nf_type == t))
        .map(|(id, _)| id)
        .collect();
    ids.sort();
    let total = ids.len();
    let items = ids
        .into_iter()
        .take(q.limit.unwrap_or(usize::MAX))
        .map(|id| Link {
            href: format!("{base}/{id}"),
        })
        .collect();
    let body = UriList {
        links: Links {
            items,
            self_link: Link { href: base },
        },
        total_item_count: u32::try_from(total).ok(),
    };
    json_response(StatusCode::OK, &body, media_type::JSON)
}

// ---------------------------------------------------------------------------
// NF discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DiscoverQuery {
    #[serde(rename = "target-nf-type")]
    target_nf_type: Option<String>,
    #[serde(rename = "requester-nf-type")]
    requester_nf_type: Option<String>,
    #[serde(rename = "target-nf-instance-id")]
    target_nf_instance_id: Option<String>,
    #[serde(rename = "service-names")]
    service_names: Option<String>,
    limit: Option<usize>,
}

/// Port of `nrf_nnrf_handle_nf_discover()` (same-PLMN discovery).
async fn discover(
    State(nrf): State<Nrf>,
    uri: Uri,
    query: Result<Query<DiscoverQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(q)) = query else {
        return problem(StatusCode::BAD_REQUEST, "Invalid query", &uri);
    };
    let Some(target) = q.target_nf_type.as_deref() else {
        return problem(StatusCode::BAD_REQUEST, "No target-nf-type", &uri);
    };
    let Some(requester) = q.requester_nf_type.as_deref() else {
        return problem(StatusCode::BAD_REQUEST, "No requester-nf-type", &uri);
    };
    let (Some(target), Some(requester)) = (NfType::parse(target), NfType::parse(requester)) else {
        return problem(StatusCode::BAD_REQUEST, "Invalid NF type", &uri);
    };
    let services: Vec<&str> = q
        .service_names
        .as_deref()
        .map(|s| s.split(',').filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();

    let map = nrf.instances.read().await;
    let mut matches: Vec<&NfProfile> = map
        .values()
        .map(|nf| &nf.profile)
        .filter(|p| p.nf_status == NfStatus::Registered)
        .filter(|p| p.nf_type == target)
        .filter(|p| p.allows(requester))
        .filter(|p| {
            q.target_nf_instance_id
                .as_deref()
                .is_none_or(|id| p.nf_instance_id == id)
        })
        .filter(|p| services.is_empty() || services.iter().any(|s| p.offers_service(s)))
        .collect();
    matches.sort_by(|a, b| {
        a.priority
            .unwrap_or(u16::MAX)
            .cmp(&b.priority.unwrap_or(u16::MAX))
            .then_with(|| a.nf_instance_id.cmp(&b.nf_instance_id))
    });
    let total = matches.len();
    let limited = q.limit.is_some_and(|l| l < total);
    let result = SearchResult {
        validity_period: nrf.cfg.validity_secs,
        nf_instances: matches
            .into_iter()
            .take(q.limit.unwrap_or(usize::MAX))
            .cloned()
            .collect(),
        num_nf_inst_complete: if limited {
            u32::try_from(total).ok()
        } else {
            None
        },
    };
    tracing::debug!(
        requester = %requester.as_str(),
        target = %target.as_str(),
        found = result.nf_instances.len(),
        "NF discover"
    );
    let mut rsp = json_response(StatusCode::OK, &result, media_type::JSON);
    if let Ok(v) = HeaderValue::from_str(&format!("max-age={}", nrf.cfg.validity_secs)) {
        rsp.headers_mut().insert(header::CACHE_CONTROL, v);
    }
    rsp
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/// Serves the NRF on every configured address until Ctrl-C, running the
/// heartbeat supervisor in the background.
pub async fn run(cfg: Config) -> std::io::Result<()> {
    let nrf = Nrf::new(cfg);
    let app = nrf.router();

    let supervisor = nrf.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            supervisor.expire_stale(Instant::now()).await;
        }
    });

    let mut servers = Vec::new();
    for addr in nrf.cfg.servers.iter().copied() {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(%addr, "NRF SBI server listening (HTTP/1.1 and h2c)");
        let app = app.clone();
        servers.push(tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
        }));
    }
    for s in servers {
        match s.await {
            Ok(r) => r?,
            Err(e) => tracing::error!(error = %e, "server task failed"),
        }
    }
    tracing::info!("NRF stopped");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    const AMF_ID: &str = "0b6e9c3c-6f3c-41ee-9a52-5b5f3fdc6a01";
    const SMF_ID: &str = "5c3a7d8e-1111-4c2b-8f00-aa00bb00cc01";

    fn nrf() -> Nrf {
        let cfg = Config::from_yaml(
            "nrf:\n  serving:\n    - plmn_id:\n        mcc: 999\n        mnc: 70\n",
        )
        .unwrap();
        Nrf::new(cfg)
    }

    fn profile(id: &str, nf_type: &str) -> Value {
        json!({
            "nfInstanceId": id,
            "nfType": nf_type,
            "nfStatus": "REGISTERED",
            "ipv4Addresses": ["127.0.0.5"],
            "nfServices": [{
                "serviceInstanceId": "1",
                "serviceName": "namf-comm",
                "scheme": "http",
                "nfServiceStatus": "REGISTERED"
            }]
        })
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<(&str, Value)>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        let body = match body {
            Some((ctype, v)) => {
                req = req.header(header::CONTENT_TYPE, ctype);
                Body::from(serde_json::to_vec(&v).unwrap())
            }
            None => Body::empty(),
        };
        let rsp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = rsp.status();
        let headers = rsp.headers().clone();
        let bytes = rsp.into_body().collect().await.unwrap().to_bytes();
        let v = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, headers, v)
    }

    fn nf_uri(id: &str) -> String {
        format!("/nnrf-nfm/v1/nf-instances/{id}")
    }

    #[tokio::test]
    async fn register_discover_update_deregister() {
        let nrf = nrf();
        let app = nrf.router();

        let (s, h, body) = call(
            &app,
            "PUT",
            &nf_uri(AMF_ID),
            Some(("application/json", profile(AMF_ID, "AMF"))),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert!(h[header::LOCATION].to_str().unwrap().ends_with(AMF_ID));
        assert_eq!(body["heartBeatTimer"], 10);
        assert_eq!(body["plmnList"], json!([{"mcc": "999", "mnc": "70"}]));

        // Re-registration returns 200.
        let (s, _, _) = call(
            &app,
            "PUT",
            &nf_uri(AMF_ID),
            Some(("application/json", profile(AMF_ID, "AMF"))),
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        let (s, h, body) = call(
            &app,
            "GET",
            "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMF&service-names=namf-comm",
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(h[header::CACHE_CONTROL], "max-age=3600");
        assert_eq!(body["nfInstances"][0]["nfInstanceId"], AMF_ID);

        // Heartbeat / status change through PATCH.
        let patch = json!([{"op": "replace", "path": "/nfStatus", "value": "SUSPENDED"}]);
        let (s, _, _) = call(
            &app,
            "PATCH",
            &nf_uri(AMF_ID),
            Some(("application/json-patch+json", patch)),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);

        // A suspended NF is not discoverable.
        let (_, _, body) = call(
            &app,
            "GET",
            "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMF",
            None,
        )
        .await;
        assert_eq!(body["nfInstances"], json!([]));

        let (s, _, _) = call(&app, "DELETE", &nf_uri(AMF_ID), None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, _, body) = call(&app, "GET", &nf_uri(AMF_ID), None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(body["status"], 404);
        assert!(nrf.is_empty().await);
    }

    #[tokio::test]
    async fn register_validation() {
        let app = nrf().router();
        let put = |p: Value| {
            let app = app.clone();
            async move {
                call(&app, "PUT", &nf_uri(AMF_ID), Some(("application/json", p)))
                    .await
                    .0
            }
        };

        let mut p = profile(AMF_ID, "AMF");
        p["nfInstanceId"] = json!(SMF_ID);
        assert_eq!(put(p).await, StatusCode::BAD_REQUEST);

        let mut p = profile(AMF_ID, "AMF");
        p["heartBeatTimer"] = json!(0);
        assert_eq!(put(p).await, StatusCode::BAD_REQUEST);

        let mut p = profile(AMF_ID, "AMF");
        p["plmnList"] = json!([{"mcc": "001", "mnc": "01"}]);
        assert_eq!(put(p).await, StatusCode::BAD_REQUEST);

        let mut p = profile(AMF_ID, "AMF");
        p.as_object_mut().unwrap().remove("ipv4Addresses");
        p.as_object_mut().unwrap().remove("nfServices");
        assert_eq!(put(p).await, StatusCode::BAD_REQUEST);

        let mut p = profile(AMF_ID, "AMF");
        p["nfType"] = json!("TOASTER");
        assert_eq!(put(p).await, StatusCode::BAD_REQUEST);

        let (s, _, _) = call(
            &app,
            "PUT",
            "/nnrf-nfm/v1/nf-instances/not-a-uuid",
            Some(("application/json", profile("not-a-uuid", "AMF"))),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        let (s, _, _) = call(
            &app,
            "PUT",
            &nf_uri(AMF_ID),
            Some(("text/plain", profile(AMF_ID, "AMF"))),
        )
        .await;
        assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn discovery_filters() {
        let app = nrf().router();
        let mut amf = profile(AMF_ID, "AMF");
        amf["allowedNfTypes"] = json!(["SMF"]);
        call(
            &app,
            "PUT",
            &nf_uri(AMF_ID),
            Some(("application/json", amf)),
        )
        .await;
        call(
            &app,
            "PUT",
            &nf_uri(SMF_ID),
            Some(("application/json", profile(SMF_ID, "SMF"))),
        )
        .await;

        let disc = |q: &str| {
            let app = app.clone();
            let uri = format!("/nnrf-disc/v1/nf-instances?{q}");
            async move { call(&app, "GET", &uri, None).await }
        };
        // allowedNfTypes excludes UDM.
        let (_, _, b) = disc("target-nf-type=AMF&requester-nf-type=UDM").await;
        assert_eq!(b["nfInstances"], json!([]));
        // Unknown service name.
        let (_, _, b) =
            disc("target-nf-type=AMF&requester-nf-type=SMF&service-names=nudm-sdm").await;
        assert_eq!(b["nfInstances"], json!([]));
        // Missing / bad parameters.
        assert_eq!(
            disc("requester-nf-type=SMF").await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(disc("target-nf-type=AMF").await.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            disc("target-nf-type=X&requester-nf-type=SMF").await.0,
            StatusCode::BAD_REQUEST
        );

        let (s, _, b) = call(&app, "GET", "/nnrf-nfm/v1/nf-instances?nf-type=SMF", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["totalItemCount"], 1);
        assert!(b["_links"]["items"][0]["href"]
            .as_str()
            .unwrap()
            .ends_with(SMF_ID));
    }

    #[tokio::test]
    async fn bad_patch_changes_nothing() {
        let nrf = nrf();
        let app = nrf.router();
        call(
            &app,
            "PUT",
            &nf_uri(AMF_ID),
            Some(("application/json", profile(AMF_ID, "AMF"))),
        )
        .await;
        let patch = json!([
            {"op": "replace", "path": "/nfStatus", "value": "SUSPENDED"},
            {"op": "replace", "path": "/load", "value": 250}
        ]);
        let (s, _, _) = call(
            &app,
            "PATCH",
            &nf_uri(AMF_ID),
            Some(("application/json-patch+json", patch)),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (_, _, b) = call(&app, "GET", &nf_uri(AMF_ID), None).await;
        assert_eq!(b["nfStatus"], "REGISTERED");

        let (s, _, _) = call(
            &app,
            "PATCH",
            &nf_uri(SMF_ID),
            Some(("application/json-patch+json", json!([]))),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn missed_heartbeat_removes_nf() {
        let nrf = nrf();
        let app = nrf.router();
        let mut p = profile(AMF_ID, "AMF");
        p["heartBeatTimer"] = json!(5);
        call(&app, "PUT", &nf_uri(AMF_ID), Some(("application/json", p))).await;
        assert!(nrf.expire_stale(Instant::now()).await.is_empty());
        let later = Instant::now() + Duration::from_secs(7);
        assert_eq!(nrf.expire_stale(later).await, vec![AMF_ID.to_string()]);
        assert_eq!(nrf.len().await, 0);
    }

    #[test]
    fn uuid_validation() {
        assert!(is_uuid(AMF_ID));
        assert!(is_uuid("0B6E9C3C-6F3C-41EE-9A52-5B5F3FDC6A01"));
        assert!(!is_uuid("0b6e9c3c6f3c41ee9a525b5f3fdc6a01"));
        assert!(!is_uuid("0b6e9c3c-6f3c-41ee-9a52-5b5f3fdc6a0g"));
        assert!(!is_uuid("../../etc/passwd"));
        assert!(!is_uuid(""));
    }

    #[test]
    fn config_parsing() {
        let cfg = Config::from_yaml(
            "logger:\n  level: debug\nnrf:\n  serving:\n    - plmn_id:\n        mcc: 001\n        mnc: 01\n  sbi:\n    server:\n      - address: 127.0.0.10\n        port: 7777\ntime:\n  nf_instance:\n    heartbeat: 20\n",
        )
        .unwrap();
        assert_eq!(cfg.log_level, "debug");
        assert_eq!(cfg.serving_plmns[0].to_string(), "00101");
        assert_eq!(cfg.heartbeat, Duration::from_secs(20));
        assert!(Config::from_yaml("nrf:\n  sbi:\n    server:\n      - address: nope\n").is_err());
        assert!(Config::from_yaml("time:\n  nf_instance:\n    heartbeat: 0\n").is_err());
    }
}
