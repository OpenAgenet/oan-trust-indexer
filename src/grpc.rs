// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use anyhow::Context;
use prost_types::{Timestamp, Value as ProstValue, value::Kind};
use serde_json::{Map, Number, Value};
use sui_rpc::field::{FieldMask, FieldMaskUtil};
use sui_rpc::proto::sui::rpc::v2::{
    GetCheckpointRequest, GetServiceInfoRequest, GetTransactionRequest,
};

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
        request.read_mask = Some(checkpoint_read_mask());
        let response = client.get_checkpoint(request).await?;
        let checkpoint = response
            .into_inner()
            .checkpoint
            .context("gRPC checkpoint response missing checkpoint")?;
        let sequence = checkpoint.sequence_number.unwrap_or_default();
        let checkpoint_objects = checkpoint.objects.as_ref().map(|set| &set.objects);
        let mut envelopes = Vec::new();
        for (transaction_index, transaction) in checkpoint.transactions.into_iter().enumerate() {
            let tx_digest = transaction.digest.unwrap_or_default();
            let transaction_sender = transaction
                .transaction
                .as_ref()
                .and_then(|value| value.sender.clone());
            let object_changes = transaction
                .objects
                .as_ref()
                .map(|set| &set.objects)
                .or(checkpoint_objects)
                .into_iter()
                .flatten()
                .filter(|object| object.previous_transaction.as_deref() == Some(&tx_digest))
                .map(object_change_json)
                .collect::<anyhow::Result<Vec<_>>>()?;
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
                    if event.sender.as_deref() != transaction_sender.as_deref() {
                        anyhow::bail!(
                            "event sender does not match transaction sender for {tx_digest}"
                        );
                    }
                    let parsed_json = event
                        .json
                        .as_deref()
                        .map(prost_value_to_json)
                        .transpose()?
                        .unwrap_or(Value::Null);
                    let raw_json = serde_json::json!({
                        "checkpoint": sequence,
                        "transactionDigest": tx_digest,
                        "transactionIndex": transaction_index,
                        "eventIndex": event_index,
                        "packageId": package_id,
                        "module": "bulletin",
                        "sender": event.sender,
                        "transactionSender": transaction_sender,
                        "objectChanges": object_changes,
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

    pub async fn transaction_context(&self, tx_digest: &str) -> anyhow::Result<Value> {
        let mut client = self.client.clone().ledger_client();
        let mut request = GetTransactionRequest::default();
        request.digest = Some(tx_digest.to_string());
        request.read_mask = Some(transaction_read_mask());
        let transaction = client
            .get_transaction(request)
            .await?
            .into_inner()
            .transaction
            .context("gRPC transaction response missing transaction")?;
        let sender = transaction
            .transaction
            .and_then(|value| value.sender)
            .context("gRPC transaction response missing sender")?;
        let checkpoint = transaction
            .checkpoint
            .context("gRPC transaction response missing checkpoint")?;
        let transaction_index = self.transaction_index(checkpoint, tx_digest).await?;
        let object_changes = transaction
            .objects
            .map(|set| set.objects)
            .unwrap_or_default()
            .into_iter()
            .filter(|object| object.previous_transaction.as_deref() == Some(tx_digest))
            .map(|object| object_change_json(&object))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(serde_json::json!({
            "sender": sender,
            "checkpoint": checkpoint,
            "transactionIndex": transaction_index,
            "objectChanges": object_changes,
        }))
    }

    async fn transaction_index(&self, checkpoint: u64, tx_digest: &str) -> anyhow::Result<u64> {
        let mut client = self.client.clone().ledger_client();
        let mut request = GetCheckpointRequest::by_sequence_number(checkpoint);
        request.read_mask = Some(FieldMask::from_paths(["transactions.digest"]));
        let checkpoint = client
            .get_checkpoint(request)
            .await?
            .into_inner()
            .checkpoint
            .context("gRPC checkpoint response missing checkpoint")?;
        checkpoint
            .transactions
            .iter()
            .position(|transaction| transaction.digest.as_deref() == Some(tx_digest))
            .and_then(|index| u64::try_from(index).ok())
            .context("transaction missing from its confirmed checkpoint")
    }
}

fn checkpoint_read_mask() -> FieldMask {
    FieldMask::from_paths([
        "sequence_number",
        "digest",
        "transactions.digest",
        "transactions.transaction.sender",
        "transactions.events.events.package_id",
        "transactions.events.events.module",
        "transactions.events.events.sender",
        "transactions.events.events.event_type",
        "transactions.events.events.json",
        "transactions.checkpoint",
        "transactions.timestamp",
        "objects.objects.object_id",
        "objects.objects.object_type",
        "objects.objects.previous_transaction",
        "objects.objects.json",
    ])
}

fn transaction_read_mask() -> FieldMask {
    FieldMask::from_paths([
        "digest",
        "transaction.sender",
        "checkpoint",
        "objects.objects.object_id",
        "objects.objects.object_type",
        "objects.objects.previous_transaction",
        "objects.objects.json",
    ])
}

fn object_change_json(object: &sui_rpc::proto::sui::rpc::v2::Object) -> anyhow::Result<Value> {
    Ok(serde_json::json!({
        "objectId": object.object_id,
        "objectType": object.object_type,
        "json": object.json.as_deref().map(prost_value_to_json).transpose()?.unwrap_or(Value::Null),
    }))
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

#[cfg(test)]
mod tests {
    use sui_rpc::proto::sui::rpc::v2::{Checkpoint, ExecutedTransaction};

    use super::*;

    #[test]
    fn checkpoint_read_mask_matches_sui_grpc_schema() {
        checkpoint_read_mask().validate::<Checkpoint>().unwrap();
    }

    #[test]
    fn transaction_read_mask_matches_sui_grpc_schema() {
        transaction_read_mask()
            .validate::<ExecutedTransaction>()
            .unwrap();
    }
}
