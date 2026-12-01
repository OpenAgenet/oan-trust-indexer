// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Mutex;

use crate::domain::{SubjectType, is_subject_authorized};
use crate::store::{Store, status_code_from_label};
use crate::sync::SyncService;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub sync_service: Arc<SyncService>,
}

#[derive(Debug, Deserialize)]
struct SubjectQuery {
    subject_type: Option<u8>,
    status: Option<String>,
    domain: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GovernanceAtQuery {
    at_ms: u64,
}

#[derive(Debug, Deserialize)]
struct CredentialStatusQuery {
    subject_type: String,
    subject_did: String,
    credential_id: Option<String>,
    did_document_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RevocationCheckQuery {
    issuer_did: String,
    credential_id_digest: String,
}

#[derive(Debug, Deserialize)]
struct RevocationEventsQuery {
    issuer_did: Option<String>,
    after_checkpoint: Option<u64>,
    after_transaction_index: Option<u64>,
    after_event_seq: Option<u64>,
    limit: Option<u64>,
}

fn subject_type_code(value: &str) -> Option<u8> {
    match value {
        "registrar" => Some(SubjectType::Registrar.code()),
        "discovery" => Some(SubjectType::Discovery.code()),
        "vc_issuer" => Some(SubjectType::VcIssuer.code()),
        _ => None,
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/summary", get(summary))
        .route("/v1/status", get(status))
        .route("/v1/initializations", get(initializations))
        .route("/v1/subjects", get(subjects))
        .route("/v1/registrars", get(registrars))
        .route("/v1/discoveries", get(discoveries))
        .route("/v1/vc-issuers", get(vc_issuers))
        .route("/v1/subjects/{subject_type}/{subject_did}", get(subject))
        .route(
            "/v1/subjects/{subject_type}/{subject_did}/authorized",
            get(authorized),
        )
        .route(
            "/v1/subjects/{subject_type}/{subject_did}/governance-active",
            get(governance_active),
        )
        .route(
            "/v1/subjects/{subject_type}/{subject_did}/governance-at",
            get(governance_at),
        )
        .route("/v1/credential-status", get(credential_status))
        .route("/v1/revocations/check", get(revocation_check))
        .route("/v1/revocations/events", get(revocation_events))
        .route("/v1/events", get(events))
        .route("/v1/raw-events", get(raw_events))
        .route("/v1/admin/sync-once", post(sync_once))
        .with_state(state)
}

async fn revocation_events(
    State(state): State<AppState>,
    Query(query): Query<RevocationEventsQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if query.issuer_did.as_deref().is_some_and(|issuer| {
        issuer.is_empty() || issuer.len() > 256 || !issuer.starts_with("did:oan:")
    }) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if query.after_transaction_index.is_some() != query.after_event_seq.is_some()
        || query.after_transaction_index.is_some() && query.after_checkpoint.is_none()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let after = query.after_checkpoint.map(|checkpoint| {
        (
            checkpoint,
            query.after_transaction_index.unwrap_or(i64::MAX as u64),
            query.after_event_seq.unwrap_or(i64::MAX as u64),
        )
    });
    let limit = query.limit.unwrap_or(100).clamp(1, 1_000);
    let store = state.store.lock().await;
    let records = store
        .revocation_events(query.issuer_did.as_deref(), after, limit)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({
        "events": records,
        "nextCursor": records.last().map(|record| json!({
            "checkpoint": record.checkpoint,
            "transactionIndex": record.transaction_index,
            "eventSeq": record.event_seq,
        })),
    })))
}

async fn revocation_check(
    State(state): State<AppState>,
    Query(query): Query<RevocationCheckQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let issuer_did = query.issuer_did.trim();
    let digest = query
        .credential_id_digest
        .trim()
        .strip_prefix("0x")
        .unwrap_or(query.credential_id_digest.trim())
        .to_ascii_lowercase();
    if issuer_did.is_empty()
        || issuer_did.len() > 256
        || !issuer_did.starts_with("did:oan:")
        || digest.len() != 64
        || !digest.bytes().all(|value| value.is_ascii_hexdigit())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let store = state.store.lock().await;
    let result = store
        .revocation_check(issuer_did, &digest, now_ms())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        serde_json::to_value(result).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    ))
}

async fn health(State(state): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.store.lock().await;
    let status = store
        .status()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let revocation_streams = store
        .revocation_health_summary(now_ms())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let healthy = !status.sequence_gap_detected && !status.digest_gap_detected;
    Ok(Json(json!({
        "healthy": healthy,
        "sequence_gap_detected": status.sequence_gap_detected,
        "digest_gap_detected": status.digest_gap_detected,
        "last_processed_checkpoint": status.last_processed_checkpoint,
        "last_sync_at_ms": status.last_sync_at_ms,
        "revocation_streams": revocation_streams
    })))
}

async fn status(State(state): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.store.lock().await;
    let status = store
        .status()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        serde_json::to_value(status).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    ))
}

async fn summary(State(state): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.store.lock().await;
    let summary = store
        .summary()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        serde_json::to_value(summary).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    ))
}

async fn initializations(
    State(state): State<AppState>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let limit = query.limit.unwrap_or(10).clamp(1, 100);
    let store = state.store.lock().await;
    let initializations = store
        .initializations(limit)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({ "initializations": initializations })))
}

async fn subjects(
    State(state): State<AppState>,
    Query(query): Query<SubjectQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let status = query.status.as_deref().and_then(status_code_from_label);
    let store = state.store.lock().await;
    let subjects = store
        .subjects(query.subject_type, status, query.domain.as_deref())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({ "subjects": subjects })))
}

async fn registrars(
    State(state): State<AppState>,
    Query(query): Query<SubjectQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    role_subjects(state, SubjectType::Registrar.code(), query).await
}

async fn discoveries(
    State(state): State<AppState>,
    Query(query): Query<SubjectQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    role_subjects(state, SubjectType::Discovery.code(), query).await
}

async fn vc_issuers(
    State(state): State<AppState>,
    Query(query): Query<SubjectQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    role_subjects(state, SubjectType::VcIssuer.code(), query).await
}

async fn role_subjects(
    state: AppState,
    subject_type: u8,
    query: SubjectQuery,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let status = query.status.as_deref().and_then(status_code_from_label);
    let store = state.store.lock().await;
    let subjects = store
        .subjects(Some(subject_type), status, query.domain.as_deref())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({ "subjects": subjects })))
}

async fn subject(
    State(state): State<AppState>,
    Path((subject_type, subject_did)): Path<(u8, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.store.lock().await;
    let subject = store
        .subject(subject_type, &subject_did)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match subject {
        Some(subject) => Ok(Json(
            serde_json::to_value(subject).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        )),
        None => Err(StatusCode::NOT_FOUND),
    }
}

async fn authorized(
    State(state): State<AppState>,
    Path((subject_type, subject_did)): Path<(u8, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    subject_governance_decision(state, subject_type, subject_did).await
}

async fn governance_active(
    State(state): State<AppState>,
    Path((subject_type, subject_did)): Path<(u8, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    subject_governance_decision(state, subject_type, subject_did).await
}

async fn governance_at(
    State(state): State<AppState>,
    Path((subject_type, subject_did)): Path<(u8, String)>,
    Query(query): Query<GovernanceAtQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if query.at_ms > i64::MAX as u64 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let store = state.store.lock().await;
    let event = store
        .governance_event_at(subject_type, &subject_did, query.at_ms)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let Some(event) = event else {
        return Ok(Json(json!({
            "authorized": false,
            "status": "unknown",
            "reason": "historical_state_not_found",
            "subject_type_code": subject_type,
            "subject_did": subject_did,
            "at_ms": query.at_ms,
            "source": "governance_events",
        })));
    };
    let authorized = event.subject_status_label == "active"
        && (event.effective_from_ms == 0 || query.at_ms >= event.effective_from_ms)
        && (event.expires_at_ms == 0 || query.at_ms < event.expires_at_ms);
    Ok(Json(json!({
        "authorized": authorized,
        "status": event.subject_status_label,
        "reason": if authorized { "active_at_requested_time" } else { "inactive_at_requested_time" },
        "subject_type_code": event.subject_type,
        "subject_did": event.subject_did,
        "at_ms": query.at_ms,
        "effective_from_ms": event.effective_from_ms,
        "expires_at_ms": event.expires_at_ms,
        "sequence": event.sequence,
        "event_digest": event.event_digest,
        "emitted_at_ms": event.emitted_at_ms,
        "source": "governance_events",
    })))
}

async fn credential_status(
    State(state): State<AppState>,
    Query(query): Query<CredentialStatusQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let Some(subject_type) = subject_type_code(&query.subject_type) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let store = state.store.lock().await;
    let subject = store
        .subject(subject_type, &query.subject_did)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let Some(subject) = subject else {
        return Ok(Json(json!({
            "status": "unknown",
            "reason": "not_found",
            "credential_id": query.credential_id,
            "subject_did": query.subject_did,
            "subject_type": query.subject_type,
        })));
    };
    if let Some(expected_hash) = query.did_document_hash.as_deref()
        && !subject.metadata_hash.is_empty()
        && subject.metadata_hash != expected_hash
    {
        return Ok(Json(json!({
            "status": "unknown",
            "reason": "binding_hash_mismatch",
            "credential_id": query.credential_id,
            "subject_did": subject.subject_did,
            "subject_type": subject.subject_type,
            "sequence": subject.last_sequence,
            "event_digest": subject.last_event_digest,
            "updated_at_ms": subject.updated_at_ms,
        })));
    }
    if query.credential_id.is_some() {
        return Ok(Json(json!({
            "status": "unknown",
            "reason": "credential_id_binding_unavailable",
            "credential_id": query.credential_id,
            "subject_did": subject.subject_did,
            "subject_type": subject.subject_type,
            "metadata_hash": subject.metadata_hash,
            "sequence": subject.last_sequence,
            "event_digest": subject.last_event_digest,
            "policy_hash": subject.policy_hash,
            "updated_at_ms": subject.updated_at_ms,
        })));
    }
    let decision = is_subject_authorized(Some(&subject), now_ms());
    Ok(Json(json!({
        "status": if decision.authorized { "active" } else { subject.status_label.as_str() },
        "reason": decision.reason,
        "credential_id": query.credential_id,
        "subject_did": subject.subject_did,
        "subject_type": subject.subject_type,
        "subject_type_label": subject.subject_type_label,
        "metadata_hash": subject.metadata_hash,
        "sequence": subject.last_sequence,
        "event_digest": subject.last_event_digest,
        "policy_hash": subject.policy_hash,
        "updated_at_ms": subject.updated_at_ms,
    })))
}

async fn subject_governance_decision(
    state: AppState,
    subject_type: u8,
    subject_did: String,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.store.lock().await;
    let subject = store
        .subject(subject_type, &subject_did)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut decision = is_subject_authorized(subject.as_ref(), now_ms());
    if subject.is_none() {
        decision.subject_type_code = subject_type;
        decision.subject_type = SubjectType::from_code(subject_type).label();
        decision.subject_did = subject_did;
    }
    Ok(Json(json!({
        "governance_active": decision.authorized,
        "authorized": decision.authorized,
        "reason": decision.reason,
        "subject_type": decision.subject_type,
        "subject_type_code": decision.subject_type_code,
        "subject_did": decision.subject_did,
        "status": decision.status,
        "effective_from_ms": decision.effective_from_ms,
        "expires_at_ms": decision.expires_at_ms,
        "metadata_hash": subject.as_ref().map(|value| value.metadata_hash.clone()),
        "sequence": subject.as_ref().map(|value| value.last_sequence),
        "event_digest": subject.as_ref().map(|value| value.last_event_digest.clone()),
        "policy_hash": subject.as_ref().map(|value| value.policy_hash.clone()),
        "updated_at_ms": subject.as_ref().map(|value| value.updated_at_ms),
        "scope": "chain_governance_state_only",
        "note": "This decision does not verify Root-issued authorization VCs."
    })))
}

async fn events(
    State(state): State<AppState>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let store = state.store.lock().await;
    let events = store
        .governance_events(limit)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({ "events": events })))
}

async fn raw_events(
    State(state): State<AppState>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let store = state.store.lock().await;
    let events = store
        .raw_events(limit)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({ "events": events })))
}

async fn sync_once(State(state): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    let summary = state
        .sync_service
        .sync_once()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(
        serde_json::to_value(summary).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    ))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use serde_json::Value;
    use tokio::sync::Mutex;
    use tower::ServiceExt;

    use super::*;
    use crate::config::IndexerConfig;
    use crate::domain::{GovernanceExecutionEvent, SubjectStatus, SuiEventEnvelope, action_label};
    use async_trait::async_trait;

    use crate::event_source::{BulletinEventSource, EventCursor, EventPage};
    use crate::store::Store;
    use crate::sync::SyncService;

    struct NoopEventSource;

    #[async_trait]
    impl BulletinEventSource for NoopEventSource {
        async fn fetch_page(&self, _cursor: Option<EventCursor>) -> anyhow::Result<EventPage> {
            Ok(EventPage {
                source: self.source_name().to_string(),
                ..EventPage::default()
            })
        }

        async fn latest_checkpoint(&self) -> anyhow::Result<Option<u64>> {
            Ok(None)
        }

        fn source_name(&self) -> &'static str {
            "test_noop"
        }
    }

    fn envelope(tx: &str, sequence: u64) -> SuiEventEnvelope {
        SuiEventEnvelope {
            tx_digest: tx.to_string(),
            event_seq: 0,
            package_id: "0xpackage".to_string(),
            event_type: "0xpackage::bulletin::GovernanceExecutionEvent".to_string(),
            checkpoint: Some(sequence),
            timestamp_ms: Some(1000),
            cursor_tx_digest: tx.to_string(),
            cursor_event_seq: 0,
            parsed_json: serde_json::json!({}),
            raw_json: serde_json::json!({}),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn governance(
        sequence: u64,
        event_type: u8,
        subject_type: u8,
        subject_did: &str,
        status: u8,
        domains: Vec<String>,
        previous: &str,
        digest: &str,
    ) -> GovernanceExecutionEvent {
        GovernanceExecutionEvent {
            event_type,
            event_label: action_label(event_type),
            sequence,
            root_authority_did: "did:oan:AGRT:test".to_string(),
            proposal_id: sequence,
            committee_type: 2,
            target_address: "0xabc".to_string(),
            subject_did: subject_did.to_string(),
            subject_type,
            subject_type_label: SubjectType::from_code(subject_type).label(),
            subject_status: status,
            subject_status_label: SubjectStatus::from_code(status).label(),
            authorized_domains: domains,
            effective_from_ms: 0,
            expires_at_ms: 0,
            policy_hash: "policy".to_string(),
            metadata_hash: "metadata".to_string(),
            previous_event_digest: previous.to_string(),
            event_digest: digest.to_string(),
            emitted_at_ms: 1000 + sequence,
        }
    }

    fn test_app() -> axum::Router {
        let store = Store::open_in_memory().unwrap();
        store.migrate().unwrap();
        store
            .upsert_static_config("0xpackage", Some("0xbulletin"))
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-1", 1),
                &governance(
                    1,
                    21,
                    SubjectType::Registrar.code(),
                    "did:oan:2Xr85:Edi352G96M7kgMB84enoEG2mj8AsDm3u",
                    SubjectStatus::Active.code(),
                    vec!["technology".to_string()],
                    "",
                    "d1",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-2", 2),
                &governance(
                    2,
                    31,
                    SubjectType::Discovery.code(),
                    "did:oan:2Xr85:HFmAwgn99Lf6jDhHfzfainfDSMKbzigY",
                    SubjectStatus::Active.code(),
                    vec!["*".to_string()],
                    "d1",
                    "d2",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-3", 3),
                &governance(
                    3,
                    24,
                    SubjectType::Registrar.code(),
                    "did:oan:INRG:revoked",
                    SubjectStatus::Revoked.code(),
                    vec![],
                    "d2",
                    "d3",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-4", 4),
                &governance(
                    4,
                    41,
                    SubjectType::VcIssuer.code(),
                    "did:oan:INVC:active",
                    SubjectStatus::Active.code(),
                    vec![],
                    "d3",
                    "d4",
                ),
            )
            .unwrap();
        store
            .apply_governance_event(
                &envelope("tx-5", 5),
                &governance(
                    5,
                    33,
                    SubjectType::Discovery.code(),
                    "did:oan:INDS:suspended",
                    SubjectStatus::Suspended.code(),
                    vec!["paused.openagenet.local".to_string()],
                    "d4",
                    "d5",
                ),
            )
            .unwrap();

        let shared_store = Arc::new(Mutex::new(store));
        let config = IndexerConfig::default();
        let sync_service = Arc::new(SyncService::new(
            config,
            Arc::new(NoopEventSource),
            Arc::clone(&shared_store),
        ));
        router(AppState {
            store: shared_store,
            sync_service,
        })
    }

    async fn get_json(app: axum::Router, uri: &str) -> (StatusCode, Value) {
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn api_reports_summary_and_role_filters() {
        let app = test_app();
        let (status, summary) = get_json(app.clone(), "/v1/summary").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(summary["governance_event_count"], 5);
        assert_eq!(summary["active_registrar_count"], 1);
        assert_eq!(summary["active_discovery_count"], 1);
        assert_eq!(summary["active_vc_issuer_count"], 1);

        let (status, registrars) = get_json(app.clone(), "/v1/registrars?status=active").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(registrars["subjects"].as_array().unwrap().len(), 1);
        assert_eq!(
            registrars["subjects"][0]["subject_did"],
            "did:oan:2Xr85:Edi352G96M7kgMB84enoEG2mj8AsDm3u"
        );

        let (status, discoveries) = get_json(app, "/v1/discoveries?status=active&domain=*").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(discoveries["subjects"].as_array().unwrap().len(), 1);
        assert_eq!(
            discoveries["subjects"][0]["subject_did"],
            "did:oan:2Xr85:HFmAwgn99Lf6jDhHfzfainfDSMKbzigY"
        );
    }

    #[tokio::test]
    async fn api_reports_vc_issuers_and_status_filters() {
        let app = test_app();
        let (status, issuers) = get_json(app.clone(), "/v1/vc-issuers?status=active").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(issuers["subjects"].as_array().unwrap().len(), 1);
        assert_eq!(issuers["subjects"][0]["subject_did"], "did:oan:INVC:active");

        let (status, suspended) = get_json(app.clone(), "/v1/subjects?status=suspended").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(suspended["subjects"].as_array().unwrap().len(), 1);
        assert_eq!(
            suspended["subjects"][0]["subject_did"],
            "did:oan:INDS:suspended"
        );

        let (status, unmatched_domain) = get_json(
            app,
            "/v1/discoveries?status=active&domain=paused.openagenet.local",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(unmatched_domain["subjects"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn api_governance_active_scope_is_chain_state_only() {
        let app = test_app();
        let (status, active) = get_json(
            app.clone(),
            "/v1/subjects/1/did%3Aoan%3A2Xr85%3AEdi352G96M7kgMB84enoEG2mj8AsDm3u/governance-active",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(active["governance_active"], true);
        assert_eq!(active["authorized"], true);
        assert_eq!(active["scope"], "chain_governance_state_only");

        let (status, revoked) = get_json(
            app,
            "/v1/subjects/1/did%3Aoan%3AINRG%3Arevoked/governance-active",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(revoked["governance_active"], false);
        assert_eq!(revoked["reason"], "revoked");
    }

    #[tokio::test]
    async fn api_governance_at_is_subject_scoped_and_time_bounded() {
        let app = test_app();
        let (status, active) = get_json(
            app.clone(),
            "/v1/subjects/1/did%3Aoan%3A2Xr85%3AEdi352G96M7kgMB84enoEG2mj8AsDm3u/governance-at?at_ms=1001",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(active["authorized"], true);
        assert_eq!(active["status"], "active");
        assert_eq!(active["sequence"], 1);
        assert_eq!(active["event_digest"], "d1");
        assert_eq!(active["source"], "governance_events");

        let (status, before_first_event) = get_json(
            app.clone(),
            "/v1/subjects/1/did%3Aoan%3A2Xr85%3AEdi352G96M7kgMB84enoEG2mj8AsDm3u/governance-at?at_ms=1000",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(before_first_event["authorized"], false);
        assert_eq!(before_first_event["status"], "unknown");
        assert_eq!(before_first_event["reason"], "historical_state_not_found");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/subjects/1/did%3Aoan%3Atest/governance-at?at_ms=18446744073709551615")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn api_reports_not_found_governance_decision_without_404() {
        let app = test_app();
        let (status, missing) =
            get_json(app, "/v1/subjects/3/did:oan:INVC:missing/governance-active").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(missing["governance_active"], false);
        assert_eq!(missing["reason"], "not_found");
        assert_eq!(missing["subject_type"], "vc_issuer");
        assert_eq!(missing["subject_did"], "did:oan:INVC:missing");
    }

    #[tokio::test]
    async fn api_reports_credential_status_binding_and_unknown_states() {
        let app = test_app();
        let (status, active) = get_json(
            app.clone(),
            "/v1/credential-status?subject_type=registrar&subject_did=did%3Aoan%3A2Xr85%3AEdi352G96M7kgMB84enoEG2mj8AsDm3u&did_document_hash=metadata",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(active["status"], "active");
        assert_eq!(active["metadata_hash"], "metadata");
        assert_eq!(active["sequence"], 1);
        assert_eq!(active["event_digest"], "d1");

        let (status, unbound) = get_json(
            app.clone(),
            "/v1/credential-status?subject_type=registrar&subject_did=did%3Aoan%3A2Xr85%3AEdi352G96M7kgMB84enoEG2mj8AsDm3u&credential_id=urn%3Aoan%3Avc%3A1&did_document_hash=metadata",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(unbound["status"], "unknown");
        assert_eq!(unbound["reason"], "credential_id_binding_unavailable");
        assert_eq!(unbound["credential_id"], "urn:oan:vc:1");

        let (status, mismatch) = get_json(
            app.clone(),
            "/v1/credential-status?subject_type=registrar&subject_did=did%3Aoan%3A2Xr85%3AEdi352G96M7kgMB84enoEG2mj8AsDm3u&did_document_hash=wrong",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(mismatch["status"], "unknown");
        assert_eq!(mismatch["reason"], "binding_hash_mismatch");

        let (status, missing) = get_json(
            app,
            "/v1/credential-status?subject_type=registrar&subject_did=did%3Aoan%3AINRG%3Amissing",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(missing["status"], "unknown");
        assert_eq!(missing["reason"], "not_found");
    }

    #[tokio::test]
    async fn credential_status_requires_stable_string_subject_type() {
        let app = test_app();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/credential-status?subject_type=1&subject_did=did%3Aoan%3AINRG%3Amissing")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn revocation_check_validates_digest_and_reports_not_enabled() {
        let app = test_app();
        let (status, body) = get_json(
            app.clone(),
            &format!(
                "/v1/revocations/check?issuer_did={}&credential_id_digest={}",
                "did%3Aoan%3AINRG%3Atest",
                "11".repeat(32)
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], false);
        assert_eq!(body["status"], "not_enabled");
        assert_eq!(body["streamHealth"], "not_enabled");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/revocations/check?issuer_did=did%3Aoan%3AINRG%3Atest&credential_id_digest=xyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn revocation_event_feed_is_bounded_and_health_is_separate() {
        let app = test_app();
        let (status, body) = get_json(
            app.clone(),
            "/v1/revocations/events?issuer_did=did%3Aoan%3AINRG%3Atest&limit=5000",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["events"], json!([]));
        for path in [
            "/v1/revocations/events?after_checkpoint=10&after_transaction_index=2",
            "/v1/revocations/events?after_transaction_index=2&after_event_seq=0",
            "/v1/revocations/events?issuer_did=not-a-did",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let (status, checkpoint_cursor) = get_json(
            app.clone(),
            "/v1/revocations/events?after_checkpoint=10&limit=1",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(checkpoint_cursor["events"], json!([]));
        let (status, health) = get_json(app, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health["revocation_streams"]["issuerCount"], 0);
        assert_eq!(health["revocation_streams"]["stale"], false);
    }
}
