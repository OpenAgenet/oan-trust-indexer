// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use anyhow::Context;
use prost_types::{Timestamp, Value as ProstValue, value::Kind};
use serde_json::{Map, Number, Value};
use sui_rpc::field::{FieldMask, FieldMaskUtil};
use sui_rpc::proto::sui::rpc::v2::{GetCheckpointRequest, GetServiceInfoRequest};

use crate::domain::SuiEventEnvelope;

#[derive(Clone)]
pub struct SuiGrpcClient {
    client: sui_rpc::Client,
}

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    #[allow(dead_code)]
    pub chain_id: Option<String>,
    #[allow(dead_code)]
    pub chain: Option<String>,
    pub checkpoint_height: Option<u64>,
}

impl SuiGrpcClient {
    pub fn new(endpoint: String, _timeout_ms: u64) -> anyhow::Result<Self> {
        let client = sui_rpc::Client::new(endpoint)?;
        Ok(Self { client })
    }

    pub async fn service_info(&self) -> anyhow::Result<ServiceInfo> {
        let mut client = self.client.clone().ledger_client();
        let response = client
            .get_service_info(GetServiceInfoRequest::default())
            .await?;
        let info = response.into_inner();
        Ok(ServiceInfo {
            chain_id: info.chain_id,
            chain: info.chain,
            checkpoint_height: info.checkpoint_height,
        })
    }

    pub async fn checkpoint_events(
        &self,
        emitting_package_ids: &[String],
        checkpoint: u64,
    ) -> anyhow::Result<Vec<SuiEventEnvelope>> {
        let mut client = self.client.clone().ledger_client();
        let mut request = GetCheckpointRequest::by_sequence_number(checkpoint);
        request.read_mask = Some(FieldMask::from_paths([
            "sequence_number",
            "digest",
            "transactions.digest",
            "transactions.events.events.package_id",
            "transactions.events.events.module",
            "transactions.events.events.sender",
            "transactions.events.events.event_type",
            "transactions.events.events.json",
            "transactions.checkpoint",
            "transactions.timestamp",
        ]));
        let response = client.get_checkpoint(request).await?;
        let checkpoint = response
            .into_inner()
            .checkpoint
            .context("gRPC checkpoint response missing checkpoint")?;
        let sequence = checkpoint.sequence_number.unwrap_or_default();
        let mut envelopes = Vec::new();
        for transaction in checkpoint.transactions {
            let tx_digest = transaction.digest.unwrap_or_default();
            let timestamp_ms = transaction
                .timestamp
                .as_ref()
                .map(timestamp_to_millis)
                .transpose()?;
            if let Some(events) = transaction.events {
                for (event_index, event) in events.events.into_iter().enumerate() {
                    let package_id = event.package_id.unwrap_or_default();
                    if !emitting_package_ids.iter().any(|id| id == &package_id) {
                        continue;
                    }
                    if event.module.as_deref() != Some("bulletin") {
                        continue;
                    }
                    let event_type = event.event_type.unwrap_or_default();
                    let parsed_json = event
                        .json
                        .as_deref()
                        .map(prost_value_to_json)
                        .transpose()?
                        .unwrap_or(Value::Null);
                    let raw_json = serde_json::json!({
                        "checkpoint": sequence,
                        "transactionDigest": tx_digest,
                        "eventIndex": event_index,
                        "packageId": package_id,
                        "module": "bulletin",
                        "sender": event.sender,
                        "type": event_type,
                        "parsedJson": parsed_json,
                    });
                    envelopes.push(SuiEventEnvelope {
                        tx_digest: tx_digest.clone(),
                        event_seq: event_index as u64,
                        package_id: package_id.clone(),
                        event_type,
                        checkpoint: Some(sequence),
                        timestamp_ms,
                        cursor_tx_digest: tx_digest.clone(),
                        cursor_event_seq: event_index as u64,
                        parsed_json,
                        raw_json,
                    });
                }
            }
        }
        Ok(envelopes)
    }
}

fn timestamp_to_millis(timestamp: &Timestamp) -> anyhow::Result<u64> {
    let seconds = u64::try_from(timestamp.seconds).context("negative checkpoint timestamp")?;
    let nanos = u64::try_from(timestamp.nanos).context("negative checkpoint timestamp nanos")?;
    Ok(seconds.saturating_mul(1000) + nanos / 1_000_000)
}

fn prost_value_to_json(value: &ProstValue) -> anyhow::Result<Value> {
    Ok(match value.kind.as_ref() {
        None | Some(Kind::NullValue(_)) => Value::Null,
        Some(Kind::NumberValue(number)) => Number::from_f64(*number)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Some(Kind::StringValue(text)) => Value::String(text.clone()),
        Some(Kind::BoolValue(value)) => Value::Bool(*value),
        Some(Kind::StructValue(value)) => {
            let mut map = Map::new();
            for (key, value) in &value.fields {
                map.insert(key.clone(), prost_value_to_json(value)?);
            }
            Value::Object(map)
        }
        Some(Kind::ListValue(value)) => {
            let mut items = Vec::with_capacity(value.values.len());
            for item in &value.values {
                items.push(prost_value_to_json(item)?);
            }
            Value::Array(items)
        }
    })
}

pub fn parse_u64_field(value: &Value, name: &str) -> anyhow::Result<u64> {
    value
        .get(name)
        .and_then(parse_u64_value)
        .with_context(|| format!("missing or invalid u64 field: {name}"))
}

pub fn parse_u8_field(value: &Value, name: &str) -> anyhow::Result<u8> {
    let parsed = parse_u64_field(value, name)?;
    u8::try_from(parsed).with_context(|| format!("field {name} out of u8 range"))
}

pub fn parse_string_field(value: &Value, name: &str) -> anyhow::Result<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .with_context(|| format!("missing string field: {name}"))
}

pub fn parse_string_vec_field(value: &Value, name: &str) -> anyhow::Result<Vec<String>> {
    let items = value
        .get(name)
        .and_then(Value::as_array)
        .with_context(|| format!("missing array field: {name}"))?;
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(ToString::to_string)
                .with_context(|| format!("field {name} contains non-string item"))
        })
        .collect()
}

fn parse_u64_value(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_f64().map(|v| v as u64)),
        Value::String(text) => text.parse::<u64>().ok(),
        _ => None,
    }
}
