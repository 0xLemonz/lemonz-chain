//! Stateless JSON API surface for the pool (`/v1/pool/*`).
//!
//! * No cookies, no sessions, no client-IP logging or `X-Forwarded-For` echo.
//! * Every POST body is scanned by [`reject_secret_fields`] — `spending_key`, `view_key`,
//!   `seed`, `ivk`, `ovk`, `qsk`, … are rejected before dispatch.
//! * Signed endpoints (`lease`, `status`, `payout`) require `auth: {device_id, nonce,
//!   timestamp, signature}` over the exact raw body bytes.
//! * `payout` accepts only the device's registered `zu…` address (`E-0401` on `tu…`).

use crate::coordinator::{
    now_unix, pool_status_json, reject_secret_fields, LeaseRequest, PoolCoordinator,
    RegisterDeviceRequest,
};
use crate::device::SignedRequestAuth;
use crate::error::PoolError;
use crate::lease::Lease;
use crate::payout::validate_zu_address;
use lec_json::{parse, JsonValue};

/// Result of an API request.
#[derive(Clone, Debug)]
pub struct ApiResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl ApiResponse {
    pub fn json(status: u16, v: JsonValue) -> Self {
        ApiResponse {
            status,
            content_type: "application/json",
            body: v.encode().into_bytes(),
        }
    }

    pub fn error(e: &PoolError) -> Self {
        let body = JsonValue::Object(vec![
            ("ok".into(), JsonValue::Bool(false)),
            (
                "error".into(),
                JsonValue::Object(vec![
                    ("lec_code".into(), JsonValue::Str(e.code().into())),
                    ("message".into(), JsonValue::Str(e.to_string())),
                    (
                        "retryable".into(),
                        JsonValue::Bool(matches!(
                            e,
                            PoolError::RateLimited
                                | PoolError::NodeRpc(_)
                                | PoolError::Transport(_)
                                | PoolError::Internal(_)
                        )),
                    ),
                ]),
            ),
        ]);
        ApiResponse::json(e.http_status(), body)
    }

    pub fn ok(result: JsonValue) -> Self {
        ApiResponse::json(
            200,
            JsonValue::Object(vec![
                ("ok".into(), JsonValue::Bool(true)),
                ("result".into(), result),
            ]),
        )
    }
}

fn get_str<'a>(v: &'a JsonValue, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

fn get_opt_u64(v: &JsonValue, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| x.as_u64())
}

/// Split a signed request envelope `{ "auth": {...}, "payload": {...} }` and return the
/// canonical payload bytes covered by the signature.
fn split_envelope(v: JsonValue) -> Result<(SignedRequestAuth, JsonValue, Vec<u8>), PoolError> {
    let auth = parse_auth(&v)?;
    let payload = v
        .get("payload")
        .cloned()
        .ok_or(PoolError::InvalidRequest("missing payload object"))?;
    if payload.as_object().is_none() {
        return Err(PoolError::InvalidRequest("payload must be a JSON object"));
    }
    let payload_bytes = payload.encode().into_bytes();
    Ok((auth, payload, payload_bytes))
}

fn parse_auth(v: &JsonValue) -> Result<SignedRequestAuth, PoolError> {
    let a = v
        .get("auth")
        .ok_or(PoolError::InvalidRequest("missing auth object"))?;
    Ok(SignedRequestAuth {
        device_id: get_str(a, "device_id")
            .ok_or(PoolError::InvalidRequest("auth.device_id missing"))?
            .to_string(),
        nonce: get_opt_u64(a, "nonce").ok_or(PoolError::InvalidRequest("auth.nonce missing"))?,
        timestamp: get_opt_u64(a, "timestamp")
            .ok_or(PoolError::InvalidRequest("auth.timestamp missing"))?,
        signature: get_str(a, "signature")
            .ok_or(PoolError::InvalidRequest("auth.signature missing"))?
            .to_string(),
    })
}

pub fn lease_json(l: &Lease) -> JsonValue {
    JsonValue::Object(vec![
        ("lease_id".into(), JsonValue::Str(l.lease_id.clone())),
        ("status".into(), JsonValue::Str(l.status.as_str().into())),
        (
            "worker_pool_id".into(),
            JsonValue::Str(l.worker_pool_id.clone()),
        ),
        (
            "requested_hps".into(),
            JsonValue::Int(l.requested_hps as i128),
        ),
        ("nominal_hps".into(), JsonValue::Int(l.nominal_hps as i128)),
        (
            "allocated_workers".into(),
            JsonValue::Array(
                l.allocated_workers
                    .iter()
                    .map(|w| JsonValue::Str(w.clone()))
                    .collect(),
            ),
        ),
        (
            "effective_hps_5m".into(),
            JsonValue::Int(l.effective_hps_5m as i128),
        ),
        (
            "accepted_shares".into(),
            JsonValue::Int(l.accepted_shares as i128),
        ),
        (
            "rejected_shares".into(),
            JsonValue::Int(l.rejected_shares as i128),
        ),
        ("est_lec_lem".into(), JsonValue::Int(l.est_lec_lem as i128)),
        (
            "accrued_lem".into(),
            JsonValue::Int(l.accrued_lem.min(i128::MAX as u128) as i128),
        ),
        (
            "pool_fee_bps".into(),
            JsonValue::Int(l.pool_fee_bps as i128),
        ),
        (
            "duration_epochs".into(),
            JsonValue::Int(l.duration_epochs as i128),
        ),
        ("started_at".into(), JsonValue::Int(l.started_at as i128)),
        ("expires_at".into(), JsonValue::Int(l.expires_at as i128)),
        (
            "payout_address".into(),
            JsonValue::Str(l.payout_address.clone()),
        ),
    ])
}

/// Handle one stateless API call. `method` is `GET`/`POST`; `path` excludes the query string.
pub fn handle_api_request(
    coord: &mut PoolCoordinator,
    method: &str,
    path: &str,
    body: &[u8],
    now: u64,
) -> ApiResponse {
    match dispatch(coord, method, path, body, now) {
        Ok(resp) => resp,
        Err(e) => ApiResponse::error(&e),
    }
}

fn dispatch(
    coord: &mut PoolCoordinator,
    method: &str,
    path: &str,
    body: &[u8],
    now: u64,
) -> Result<ApiResponse, PoolError> {
    match (method, path) {
        ("GET", "/v1/pool/pins") => {
            let manifest = coord
                .config
                .pins
                .as_ref()
                .ok_or(PoolError::Expired("no signed pin manifest configured"))?;
            Ok(ApiResponse::json(200, manifest.to_json()))
        }
        ("GET", "/v1/pool/health") => {
            let height = coord
                .jobs
                .back()
                .map(|j| j.height.saturating_sub(1))
                .unwrap_or(0);
            let config_sequence = coord
                .config
                .pins
                .as_ref()
                .map(|p| p.config_sequence)
                .unwrap_or(0);
            Ok(ApiResponse::ok(JsonValue::Object(vec![
                ("ok".into(), JsonValue::Bool(true)),
                ("height".into(), JsonValue::Int(height as i128)),
                (
                    "config_sequence".into(),
                    JsonValue::Int(config_sequence as i128),
                ),
            ])))
        }
        ("GET", "/v1/pool/status") => {
            let status = coord.pool_status(None, now)?;
            Ok(ApiResponse::ok(pool_status_json(&status)))
        }
        ("POST", "/v1/pool/register") => post_register(coord, body, now),
        ("POST", "/v1/pool/lease") => post_lease(coord, path, body, now),
        ("POST", "/v1/pool/status") => post_status(coord, path, body, now),
        ("POST", "/v1/pool/payout") => post_payout(coord, path, body, now),
        _ => Err(PoolError::InvalidRequest("unknown route")),
    }
}

fn parse_body(body: &[u8]) -> Result<JsonValue, PoolError> {
    let s = std::str::from_utf8(body).map_err(|_| PoolError::InvalidRequest("non-utf8 body"))?;
    let v = parse(s).map_err(|_| PoolError::InvalidRequest("invalid JSON body"))?;
    if v.as_object().is_none() {
        return Err(PoolError::InvalidRequest("JSON body must be an object"));
    }
    // Hard rule: never accept spend/view/seed key material over the API.
    reject_secret_fields(&v)?;
    Ok(v)
}

fn post_register(
    coord: &mut PoolCoordinator,
    body: &[u8],
    now: u64,
) -> Result<ApiResponse, PoolError> {
    let v = parse_body(body)?;
    let req = RegisterDeviceRequest {
        device_name: get_str(&v, "device_name")
            .ok_or(PoolError::InvalidRequest("device_name missing"))?
            .to_string(),
        scheme: get_str(&v, "scheme")
            .ok_or(PoolError::InvalidRequest("scheme missing"))?
            .to_string(),
        public_key_hex: get_str(&v, "public_key")
            .ok_or(PoolError::InvalidRequest("public_key missing"))?
            .to_string(),
        payout_address: get_str(&v, "payout_address")
            .ok_or(PoolError::InvalidRequest("payout_address missing"))?
            .to_string(),
        nonce: get_opt_u64(&v, "nonce").ok_or(PoolError::InvalidRequest("nonce missing"))?,
        timestamp: get_opt_u64(&v, "timestamp")
            .ok_or(PoolError::InvalidRequest("timestamp missing"))?,
        signature_hex: get_str(&v, "signature")
            .ok_or(PoolError::InvalidRequest("signature missing"))?
            .to_string(),
    };
    let rec = coord.register_device(&req, now)?;
    Ok(ApiResponse::ok(JsonValue::Object(vec![
        ("device_id".into(), JsonValue::Str(rec.device_id)),
        ("scheme".into(), JsonValue::Str(rec.scheme.tag().into())),
        ("payout_address".into(), JsonValue::Str(rec.payout_address)),
        (
            "device_status".into(),
            JsonValue::Str(rec.status.as_str().into()),
        ),
        (
            "registered_at".into(),
            JsonValue::Int(rec.registered_at as i128),
        ),
    ])))
}

fn post_lease(
    coord: &mut PoolCoordinator,
    path: &str,
    body: &[u8],
    now: u64,
) -> Result<ApiResponse, PoolError> {
    let v = parse_body(body)?;
    let (auth, v, payload_bytes) = split_envelope(v)?;
    let device_id = coord.authenticate("POST", path, &payload_bytes, &auth, now)?;
    let op = get_str(&v, "op").ok_or(PoolError::InvalidRequest("op missing"))?;
    match op {
        "request" => {
            let req = LeaseRequest {
                worker_pool_id: get_str(&v, "worker_pool_id")
                    .ok_or(PoolError::InvalidRequest("worker_pool_id missing"))?
                    .to_string(),
                requested_hps: get_opt_u64(&v, "requested_hps")
                    .ok_or(PoolError::InvalidRequest("requested_hps missing"))?,
                duration_epochs: get_opt_u64(&v, "duration_epochs")
                    .ok_or(PoolError::InvalidRequest("duration_epochs missing"))?
                    as u32,
                payout_address: get_str(&v, "payout_address")
                    .ok_or(PoolError::InvalidRequest("payout_address missing"))?
                    .to_string(),
                ack_pool_fee_bps: get_opt_u64(&v, "ack_pool_fee_bps")
                    .ok_or(PoolError::InvalidRequest("ack_pool_fee_bps missing"))?
                    as u32,
            };
            let lease = coord.request_lease(&device_id, &req, now)?;
            Ok(ApiResponse::json(201, {
                // `LeaseAccepted` fields per Blueprint §8.6.6.
                let mut fields = match lease_json(&lease) {
                    JsonValue::Object(f) => f,
                    _ => Vec::new(),
                };
                fields.push(("ok".into(), JsonValue::Bool(true)));
                JsonValue::Object(fields)
            }))
        }
        "heartbeat" => {
            let lease_id =
                get_str(&v, "lease_id").ok_or(PoolError::InvalidRequest("lease_id missing"))?;
            let lease = coord.lease_heartbeat(&device_id, lease_id, now)?;
            Ok(ApiResponse::ok(lease_json(&lease)))
        }
        "stop" => {
            let lease_id =
                get_str(&v, "lease_id").ok_or(PoolError::InvalidRequest("lease_id missing"))?;
            let status = coord.stop_lease(&device_id, lease_id, now)?;
            Ok(ApiResponse::ok(JsonValue::Object(vec![(
                "status".into(),
                JsonValue::Str(status.as_str().into()),
            )])))
        }
        "change_payout_address" => {
            let new_addr = get_str(&v, "new_payout_address")
                .ok_or(PoolError::InvalidRequest("new_payout_address missing"))?;
            let change = coord.request_payout_address_change(&device_id, new_addr, now)?;
            Ok(ApiResponse::ok(JsonValue::Object(vec![
                ("status".into(), JsonValue::Str("pending_change".into())),
                (
                    "effective_at".into(),
                    JsonValue::Int(change.effective_at as i128),
                ),
            ])))
        }
        "cancel_payout_address_change" => {
            coord.cancel_payout_address_change(&device_id)?;
            Ok(ApiResponse::ok(JsonValue::Object(vec![(
                "status".into(),
                JsonValue::Str("cancelled".into()),
            )])))
        }
        _ => Err(PoolError::InvalidRequest("unknown lease op")),
    }
}

fn post_status(
    coord: &mut PoolCoordinator,
    path: &str,
    body: &[u8],
    now: u64,
) -> Result<ApiResponse, PoolError> {
    let v = parse_body(body)?;
    let (auth, _payload, payload_bytes) = split_envelope(v)?;
    let device_id = coord.authenticate("POST", path, &payload_bytes, &auth, now)?;
    let status = coord.pool_status(Some(&device_id), now)?;
    Ok(ApiResponse::ok(pool_status_json(&status)))
}

fn post_payout(
    coord: &mut PoolCoordinator,
    path: &str,
    body: &[u8],
    now: u64,
) -> Result<ApiResponse, PoolError> {
    let v = parse_body(body)?;
    let (auth, v, payload_bytes) = split_envelope(v)?;
    let device_id = coord.authenticate("POST", path, &payload_bytes, &auth, now)?;
    let op = get_str(&v, "op").ok_or(PoolError::InvalidRequest("op missing"))?;
    match op {
        "request" => {
            // Optional `payout_address` must equal the registered effective zu address.
            if let Some(addr) = get_str(&v, "payout_address") {
                validate_zu_address(addr, coord.config.network)?;
                let registered = coord
                    .devices
                    .get(&device_id)
                    .map(|d| d.payout_address.clone())
                    .ok_or(PoolError::DeviceNotFound)?;
                if addr != registered {
                    return Err(PoolError::InvalidPayoutAddress(
                        "payout must go to the device's registered zu address",
                    ));
                }
            }
            let amount = get_opt_u64(&v, "amount_lem");
            let ticket = coord.request_payout(&device_id, amount, now)?;
            Ok(ApiResponse::json(202, {
                JsonValue::Object(vec![
                    ("ok".into(), JsonValue::Bool(true)),
                    (
                        "payout_ticket".into(),
                        JsonValue::Object(vec![
                            ("ticket_id".into(), JsonValue::Str(ticket.ticket_id)),
                            (
                                "payout_address".into(),
                                JsonValue::Str(ticket.payout_address),
                            ),
                            (
                                "amount_lem".into(),
                                JsonValue::Int(ticket.amount_lem as i128),
                            ),
                            (
                                "requested_at".into(),
                                JsonValue::Int(ticket.requested_at as i128),
                            ),
                            ("state".into(), JsonValue::Str("QUEUED".into())),
                        ]),
                    ),
                ])
            }))
        }
        "flush" => {
            let caller_addr = coord
                .devices
                .get(&device_id)
                .map(|d| d.payout_address.clone())
                .unwrap_or_default();
            let flushed = coord.flush_payouts(now)?;
            let result = match flushed {
                None => JsonValue::Null,
                Some(f) => {
                    // Only the caller's own receipt lines are returned (no other device's address).
                    let receipts: Vec<JsonValue> = f
                        .receipts
                        .iter()
                        .filter(|r| r.payout_address == caller_addr)
                        .map(|r| {
                            JsonValue::Object(vec![
                                ("payout_id".into(), JsonValue::Str(hex::encode(r.payout_id))),
                                ("txid".into(), JsonValue::Str(hex::encode(r.txid))),
                                (
                                    "payout_address".into(),
                                    JsonValue::Str(r.payout_address.clone()),
                                ),
                                ("amount_lem".into(), JsonValue::Int(r.amount_lem as i128)),
                                ("total_lem".into(), JsonValue::Int(r.total_lem as i128)),
                                ("fee_lem".into(), JsonValue::Int(r.fee_lem as i128)),
                                (
                                    "action_count".into(),
                                    JsonValue::Int(r.action_count as i128),
                                ),
                                (
                                    "pool_signature".into(),
                                    JsonValue::Str(hex::encode(&r.pool_signature)),
                                ),
                            ])
                        })
                        .collect();
                    JsonValue::Object(vec![
                        ("payout_id".into(), JsonValue::Str(hex::encode(f.payout_id))),
                        ("txid".into(), JsonValue::Str(hex::encode(f.txid))),
                        ("total_lem".into(), JsonValue::Int(f.total_lem as i128)),
                        ("fee_lem".into(), JsonValue::Int(f.fee_lem as i128)),
                        (
                            "action_count".into(),
                            JsonValue::Int(f.action_count as i128),
                        ),
                        ("receipts".into(), JsonValue::Array(receipts)),
                    ])
                }
            };
            Ok(ApiResponse::ok(result))
        }
        _ => Err(PoolError::InvalidRequest("unknown payout op")),
    }
}

/// Convenience: current UNIX time (used by servers and tests).
pub fn current_time() -> u64 {
    now_unix()
}
