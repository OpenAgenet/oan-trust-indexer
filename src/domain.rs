// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const EVENT_BULLETIN_INITIALIZED: &str = "BulletinInitializedEvent";
pub const EVENT_GOVERNANCE_EXECUTION: &str = "GovernanceExecutionEvent";
pub const EVENT_CREDENTIAL_REVOKED: &str = "CredentialRevoked";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectType {
    None,
    Registrar,
    Discovery,
    VcIssuer,
    Unknown(u8),
}

impl SubjectType {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::None,
            1 => Self::Registrar,
            2 => Self::Discovery,
            3 => Self::VcIssuer,
            value => Self::Unknown(value),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Registrar => 1,
            Self::Discovery => 2,
            Self::VcIssuer => 3,
            Self::Unknown(value) => value,
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Registrar => "registrar".to_string(),
            Self::Discovery => "discovery".to_string(),
            Self::VcIssuer => "vc_issuer".to_string(),
            Self::Unknown(value) => format!("unknown_{value}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectStatus {
    None,
    Active,
    Suspended,
    Revoked,
    Unknown(u8),
}

impl SubjectStatus {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::None,
            1 => Self::Active,
            2 => Self::Suspended,
            3 => Self::Revoked,
            value => Self::Unknown(value),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Active => 1,
            Self::Suspended => 2,
            Self::Revoked => 3,
            Self::Unknown(value) => value,
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::None => "none".to_string(),
            Self::Active => "active".to_string(),
            Self::Suspended => "suspended".to_string(),
            Self::Revoked => "revoked".to_string(),
            Self::Unknown(value) => format!("unknown_{value}"),
        }
    }
}

pub fn action_label(code: u8) -> String {
    match code {
        1 => "meta_add",
        2 => "meta_disable",
        3 => "meta_enable",
        4 => "meta_remove",
        11 => "admin_add",
        12 => "admin_disable",
        13 => "admin_enable",
        14 => "admin_remove",
        15 => "admin_threshold_update",
        21 => "registrar_authorize",
        22 => "registrar_suspend",
        23 => "registrar_recover",
        24 => "registrar_revoke",
        25 => "registrar_domains_update",
        31 => "discovery_authorize",
        32 => "discovery_domains_update",
        33 => "discovery_suspend",
        34 => "discovery_recover",
        35 => "discovery_revoke",
        41 => "vc_issuer_authorize",
        42 => "vc_issuer_suspend",
        43 => "vc_issuer_recover",
        44 => "vc_issuer_revoke",
        51 => "root_did_rotate",
        61 => "root_revocation_address_set",
        62 => "root_revocation_address_disable",
        63 => "root_issuer_state_create",
        71 => "issuer_root_proxy",
        72 => "issuer_root_or_issuer",
        73 => "issuer_direct",
        74 => "issuer_revocation_disable",
        _ => return format!("unknown_{code}"),
    }
    .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiEventEnvelope {
    pub tx_digest: String,
    pub event_seq: u64,
    pub package_id: String,
    pub event_type: String,
    pub checkpoint: Option<u64>,
    pub timestamp_ms: Option<u64>,
    pub cursor_tx_digest: String,
    pub cursor_event_seq: u64,
    pub parsed_json: Value,
    pub raw_json: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulletinInitializedEvent {
    pub tx_digest: Option<String>,
    pub event_seq: Option<u64>,
    pub checkpoint: Option<u64>,
    pub timestamp_ms: Option<u64>,
    pub root_authority_did: String,
    pub meta_admins: Vec<String>,
    pub admins: Vec<String>,
    pub admin_threshold: u64,
    pub publisher: String,
    pub package_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawEventRecord {
    pub tx_digest: String,
    pub event_seq: u64,
    pub checkpoint: Option<u64>,
    pub package_id: String,
    pub event_type: String,
    pub timestamp_ms: Option<u64>,
    pub raw_json: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustSummary {
    pub status: crate::store::IndexerStatus,
    pub initialization_count: u64,
    pub raw_event_count: u64,
    pub governance_event_count: u64,
    pub registrar_count: u64,
    pub discovery_count: u64,
    pub vc_issuer_count: u64,
    pub active_registrar_count: u64,
    pub active_discovery_count: u64,
    pub active_vc_issuer_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceExecutionEvent {
    pub event_type: u8,
    pub event_label: String,
    pub sequence: u64,
    pub root_authority_did: String,
    pub proposal_id: u64,
    pub committee_type: u8,
    pub target_address: String,
    pub subject_did: String,
    pub subject_type: u8,
    pub subject_type_label: String,
    pub subject_status: u8,
    pub subject_status_label: String,
    pub authorized_domains: Vec<String>,
    pub effective_from_ms: u64,
    pub expires_at_ms: u64,
    pub policy_hash: String,
    pub metadata_hash: String,
    pub previous_event_digest: String,
    pub event_digest: String,
    pub emitted_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialRevokedEvent {
    pub issuer_state_id: String,
    pub credential_id_digest: String,
    pub issuer_sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRevocationRecord {
    pub issuer_state_id: String,
    pub issuer_sequence: u64,
    pub issuer_did: String,
    pub credential_id_digest: String,
    pub transaction_digest: String,
    pub event_seq: u64,
    pub checkpoint: u64,
    pub transaction_index: u64,
    pub sender: String,
    pub timestamp_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevocationHealthSummary {
    pub issuer_count: u64,
    pub complete_count: u64,
    pub gap_count: u64,
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevocationCheck {
    pub enabled: bool,
    pub revoked: bool,
    pub status: String,
    pub issuer_did: String,
    pub credential_id_digest: String,
    pub issuer_state_id: Option<String>,
    pub issuer_sequence: Option<u64>,
    pub checkpoint: Option<u64>,
    pub transaction_digest: Option<String>,
    pub stream_health: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectState {
    pub subject_type: u8,
    pub subject_type_label: String,
    pub subject_did: String,
    pub status: u8,
    pub status_label: String,
    pub authorized_domains: Vec<String>,
    pub policy_hash: String,
    pub metadata_hash: String,
    pub effective_from_ms: u64,
    pub expires_at_ms: u64,
    pub version: u64,
    pub updated_at_ms: u64,
    pub last_sequence: u64,
    pub last_event_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationDecision {
    pub authorized: bool,
    pub reason: String,
    pub subject_type: String,
    pub subject_type_code: u8,
    pub subject_did: String,
    pub status: Option<String>,
    pub effective_from_ms: Option<u64>,
    pub expires_at_ms: Option<u64>,
}

pub fn is_subject_authorized(state: Option<&SubjectState>, now_ms: u64) -> AuthorizationDecision {
    match state {
        None => AuthorizationDecision {
            authorized: false,
            reason: "not_found".to_string(),
            subject_type: "unknown".to_string(),
            subject_type_code: 0,
            subject_did: String::new(),
            status: None,
            effective_from_ms: None,
            expires_at_ms: None,
        },
        Some(state) => {
            let active = state.status == SubjectStatus::Active.code();
            let effective = state.effective_from_ms == 0 || now_ms >= state.effective_from_ms;
            let not_expired = state.expires_at_ms == 0 || now_ms < state.expires_at_ms;
            let (authorized, reason) = if !active {
                (false, state.status_label.clone())
            } else if !effective {
                (false, "not_yet_effective".to_string())
            } else if !not_expired {
                (false, "expired".to_string())
            } else {
                (true, "active".to_string())
            };
            AuthorizationDecision {
                authorized,
                reason,
                subject_type: state.subject_type_label.clone(),
                subject_type_code: state.subject_type,
                subject_did: state.subject_did.clone(),
                status: Some(state.status_label.clone()),
                effective_from_ms: Some(state.effective_from_ms),
                expires_at_ms: Some(state.expires_at_ms),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BULLETIN_MOVE_SOURCE: &str =
        include_str!("../../oan-bulletin-contracts/Sui/move-package/sources/bulletin.move");

    fn active_state(effective_from_ms: u64, expires_at_ms: u64) -> SubjectState {
        SubjectState {
            subject_type: SubjectType::Registrar.code(),
            subject_type_label: SubjectType::Registrar.label(),
            subject_did: "did:oan:INRG:test".to_string(),
            status: SubjectStatus::Active.code(),
            status_label: SubjectStatus::Active.label(),
            authorized_domains: vec![],
            policy_hash: String::new(),
            metadata_hash: String::new(),
            effective_from_ms,
            expires_at_ms,
            version: 1,
            updated_at_ms: 0,
            last_sequence: 1,
            last_event_digest: "digest".to_string(),
        }
    }

    #[test]
    fn active_window_is_inclusive_at_start_and_exclusive_at_expiry() {
        let state = active_state(100, 200);
        assert_eq!(
            is_subject_authorized(Some(&state), 99).reason,
            "not_yet_effective"
        );
        assert!(is_subject_authorized(Some(&state), 100).authorized);
        assert!(is_subject_authorized(Some(&state), 199).authorized);
        assert_eq!(is_subject_authorized(Some(&state), 200).reason, "expired");
    }

    #[test]
    fn zero_expiry_means_no_expiration() {
        let state = active_state(100, 0);
        assert!(is_subject_authorized(Some(&state), u64::MAX).authorized);
    }

    #[test]
    fn inactive_statuses_are_not_governance_active() {
        let mut state = active_state(0, 0);
        state.status = SubjectStatus::Suspended.code();
        state.status_label = SubjectStatus::Suspended.label();
        assert_eq!(
            is_subject_authorized(Some(&state), 1000).reason,
            "suspended"
        );

        state.status = SubjectStatus::Revoked.code();
        state.status_label = SubjectStatus::Revoked.label();
        assert_eq!(is_subject_authorized(Some(&state), 1000).reason, "revoked");
    }

    #[test]
    fn action_labels_match_current_bulletin_contract_action_codes() {
        let expected = [
            (1, "meta_add"),
            (2, "meta_disable"),
            (3, "meta_enable"),
            (4, "meta_remove"),
            (11, "admin_add"),
            (12, "admin_disable"),
            (13, "admin_enable"),
            (14, "admin_remove"),
            (15, "admin_threshold_update"),
            (21, "registrar_authorize"),
            (22, "registrar_suspend"),
            (23, "registrar_recover"),
            (24, "registrar_revoke"),
            (25, "registrar_domains_update"),
            (31, "discovery_authorize"),
            (32, "discovery_domains_update"),
            (33, "discovery_suspend"),
            (34, "discovery_recover"),
            (35, "discovery_revoke"),
            (41, "vc_issuer_authorize"),
            (42, "vc_issuer_suspend"),
            (43, "vc_issuer_recover"),
            (44, "vc_issuer_revoke"),
            (51, "root_did_rotate"),
            (61, "root_revocation_address_set"),
            (62, "root_revocation_address_disable"),
            (63, "root_issuer_state_create"),
            (71, "issuer_root_proxy"),
            (72, "issuer_root_or_issuer"),
            (73, "issuer_direct"),
            (74, "issuer_revocation_disable"),
        ];
        for (code, label) in expected {
            assert_eq!(action_label(code), label);
        }
        assert_eq!(action_label(99), "unknown_99");
    }

    #[test]
    fn subject_codes_match_current_bulletin_contract_constants() {
        assert_eq!(
            parse_contract_u8_const("SUBJECT_NONE"),
            SubjectType::None.code()
        );
        assert_eq!(
            parse_contract_u8_const("SUBJECT_REGISTRAR"),
            SubjectType::Registrar.code()
        );
        assert_eq!(
            parse_contract_u8_const("SUBJECT_DISCOVERY"),
            SubjectType::Discovery.code()
        );
        assert_eq!(
            parse_contract_u8_const("SUBJECT_VC_ISSUER"),
            SubjectType::VcIssuer.code()
        );
        assert_eq!(
            parse_contract_u8_const("SUBJECT_ACTIVE"),
            SubjectStatus::Active.code()
        );
        assert_eq!(
            parse_contract_u8_const("SUBJECT_SUSPENDED"),
            SubjectStatus::Suspended.code()
        );
        assert_eq!(
            parse_contract_u8_const("SUBJECT_REVOKED"),
            SubjectStatus::Revoked.code()
        );
    }

    #[test]
    fn action_labels_cover_all_current_bulletin_contract_action_constants() {
        let expected = [
            ("ACTION_META_ADD", "meta_add"),
            ("ACTION_META_DISABLE", "meta_disable"),
            ("ACTION_META_ENABLE", "meta_enable"),
            ("ACTION_META_REMOVE", "meta_remove"),
            ("ACTION_ADMIN_ADD", "admin_add"),
            ("ACTION_ADMIN_DISABLE", "admin_disable"),
            ("ACTION_ADMIN_ENABLE", "admin_enable"),
            ("ACTION_ADMIN_REMOVE", "admin_remove"),
            ("ACTION_ADMIN_THRESHOLD_UPDATE", "admin_threshold_update"),
            ("ACTION_REGISTRAR_AUTHORIZE", "registrar_authorize"),
            ("ACTION_REGISTRAR_SUSPEND", "registrar_suspend"),
            ("ACTION_REGISTRAR_RECOVER", "registrar_recover"),
            ("ACTION_REGISTRAR_REVOKE", "registrar_revoke"),
            (
                "ACTION_REGISTRAR_DOMAINS_UPDATE",
                "registrar_domains_update",
            ),
            ("ACTION_DISCOVERY_AUTHORIZE", "discovery_authorize"),
            (
                "ACTION_DISCOVERY_DOMAINS_UPDATE",
                "discovery_domains_update",
            ),
            ("ACTION_DISCOVERY_SUSPEND", "discovery_suspend"),
            ("ACTION_DISCOVERY_RECOVER", "discovery_recover"),
            ("ACTION_DISCOVERY_REVOKE", "discovery_revoke"),
            ("ACTION_VC_ISSUER_AUTHORIZE", "vc_issuer_authorize"),
            ("ACTION_VC_ISSUER_SUSPEND", "vc_issuer_suspend"),
            ("ACTION_VC_ISSUER_RECOVER", "vc_issuer_recover"),
            ("ACTION_VC_ISSUER_REVOKE", "vc_issuer_revoke"),
            (
                "ACTION_ROOT_REVOCATION_ADDRESS_SET",
                "root_revocation_address_set",
            ),
            (
                "ACTION_ROOT_REVOCATION_ADDRESS_DISABLE",
                "root_revocation_address_disable",
            ),
            (
                "ACTION_ROOT_ISSUER_STATE_CREATE",
                "root_issuer_state_create",
            ),
            ("ACTION_ISSUER_ROOT_PROXY", "issuer_root_proxy"),
            ("ACTION_ISSUER_ROOT_OR_ISSUER", "issuer_root_or_issuer"),
            ("ACTION_ISSUER_DIRECT", "issuer_direct"),
            (
                "ACTION_ISSUER_REVOCATION_DISABLE",
                "issuer_revocation_disable",
            ),
        ];

        for (contract_const, label) in expected {
            assert_eq!(action_label(parse_contract_u8_const(contract_const)), label);
        }
    }

    #[test]
    fn decoded_event_models_match_current_bulletin_contract_event_fields() {
        assert_eq!(
            parse_contract_struct_fields("GovernanceExecutionEvent"),
            vec![
                "event_type",
                "sequence",
                "root_authority_did",
                "proposal_id",
                "committee_type",
                "target_address",
                "subject_did",
                "subject_type",
                "subject_status",
                "authorized_domains",
                "effective_from_ms",
                "expires_at_ms",
                "policy_hash",
                "metadata_hash",
                "previous_event_digest",
                "event_digest",
                "emitted_at_ms",
            ]
        );
        assert_eq!(
            parse_contract_struct_fields("BulletinInitializedEvent"),
            vec![
                "root_authority_did",
                "meta_admins",
                "admins",
                "admin_threshold",
                "publisher",
                "package_address",
            ]
        );
        assert_eq!(
            parse_contract_struct_fields("CredentialRevoked"),
            vec!["issuer_state_id", "credential_id_digest", "issuer_sequence"]
        );
    }

    fn parse_contract_u8_const(name: &str) -> u8 {
        let prefix = format!("const {name}: u8 = ");
        BULLETIN_MOVE_SOURCE
            .lines()
            .find_map(|line| line.trim().strip_prefix(&prefix))
            .and_then(|value| value.trim_end_matches(';').parse::<u8>().ok())
            .unwrap_or_else(|| panic!("missing u8 contract const {name}"))
    }

    fn parse_contract_struct_fields(name: &str) -> Vec<&'static str> {
        let start = format!("public struct {name} has copy, drop {{");
        let mut in_struct = false;
        let mut fields = Vec::new();
        for line in BULLETIN_MOVE_SOURCE.lines() {
            let trimmed = line.trim();
            if trimmed == start {
                in_struct = true;
                continue;
            }
            if in_struct && trimmed == "}" {
                break;
            }
            if in_struct {
                let field = trimmed
                    .split_once(':')
                    .map(|(field, _)| field.trim())
                    .filter(|field| !field.is_empty())
                    .unwrap_or_else(|| panic!("invalid field line in {name}: {trimmed}"));
                fields.push(field);
            }
        }
        assert!(!fields.is_empty(), "missing contract struct {name}");
        fields
    }
}
