//! Standalone four-slot pre-fold JSON settings admission (`admit_relayer_submission_settings` and `admit_relayer_submission_settings_bytes`) for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    PinnedTlsProfileView, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView,
};
use serde_json::{Map, Value};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    is_action_sponsorable_on_free_path,
};

use super::interface::{
    DEFAULT_BACKOFF_MULTIPLIER, DEFAULT_INITIAL_BACKOFF_MILLIS, DEFAULT_MAX_BACKOFF_MILLIS,
    DEFAULT_MAX_GLOBAL_WINDOW_UNITS, DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW,
    DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS, DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS,
    DEFAULT_QUOTA_WINDOW_DURATION_SECONDS, DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS,
    DEFAULT_RELAYER_RESPONSE_BODY_BYTES, DEFAULT_RELAYER_RETRY_ATTEMPTS,
    MAX_RELAYER_SETTINGS_JSON_BYTES, PINNED_MLDSA87_COMMITMENT_HEX_BYTES, RelayerEndpointUrl,
    RelayerEndpointUrlConstructorParams, RelayerLiabilityCeilings,
    RelayerLiabilityCeilingsConstructorParams, RelayerRetryBackoffPolicy,
    RelayerRetryBackoffPolicyConstructorParams, RelayerSettingsAdmissionDeps,
    RelayerSettingsAdmissionParams, RelayerSettingsAdmissionPayload,
    RelayerSettingsAdmissionReturn, RelayerSettingsField, RelayerSettingsJsonValueType,
    RelayerSettingsRawBytesPayload, RelayerSettingsSchemaVersion, RelayerSubmissionSettings,
    RelayerSubmissionSettingsConstructorParams, RelayerSubmissionSettingsError,
};

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn decode_pinned_commitment_hex(
    raw_hex: &str,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], RelayerSubmissionSettingsError> {
    if raw_hex.len() != PINNED_MLDSA87_COMMITMENT_HEX_BYTES {
        return Err(
            RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                byte_length: raw_hex.len(),
            },
        );
    }
    let bytes = raw_hex.as_bytes();
    let mut decoded = [0_u8; BYTES64_IDENTIFIER_BYTES];
    for (index, slot) in decoded.iter_mut().enumerate() {
        let hi_idx = index.checked_mul(2).ok_or(
            RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                byte_length: raw_hex.len(),
            },
        )?;
        let lo_idx = hi_idx.checked_add(1).ok_or(
            RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                byte_length: raw_hex.len(),
            },
        )?;
        let hi = bytes
            .get(hi_idx)
            .copied()
            .and_then(decode_lower_hex_nibble)
            .ok_or(
                RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                    byte_length: raw_hex.len(),
                },
            )?;
        let lo = bytes
            .get(lo_idx)
            .copied()
            .and_then(decode_lower_hex_nibble)
            .ok_or(
                RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                    byte_length: raw_hex.len(),
                },
            )?;
        let shifted = hi.checked_mul(16).ok_or(
            RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                byte_length: raw_hex.len(),
            },
        )?;
        *slot = shifted.checked_add(lo).ok_or(
            RelayerSubmissionSettingsError::InvalidPinnedKeyCommitmentHex {
                byte_length: raw_hex.len(),
            },
        )?;
    }
    Ok(decoded)
}

fn require_text(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
) -> Result<&str, RelayerSubmissionSettingsError> {
    let value = map
        .get(field.name())
        .ok_or(RelayerSubmissionSettingsError::MissingRequiredSettingsField { field })?;
    value
        .as_str()
        .ok_or(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field,
            expected_type: RelayerSettingsJsonValueType::Text,
        })
}

fn optional_text(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
) -> Result<Option<&str>, RelayerSubmissionSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(Some)
        .ok_or(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field,
            expected_type: RelayerSettingsJsonValueType::Text,
        })
}

fn optional_u64(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
    default_value: u64,
) -> Result<u64, RelayerSubmissionSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default_value);
    };
    value
        .as_u64()
        .ok_or(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field,
            expected_type: RelayerSettingsJsonValueType::UnsignedInteger,
        })
}

fn optional_u32_saturating_for_bounds(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
    default_value: u32,
) -> Result<u32, RelayerSubmissionSettingsError> {
    let raw = optional_u64(map, field, u64::from(default_value))?;
    Ok(u32::try_from(raw).unwrap_or(u32::MAX))
}

fn optional_u8_saturating_for_bounds(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
    default_value: u8,
) -> Result<u8, RelayerSubmissionSettingsError> {
    let raw = optional_u64(map, field, u64::from(default_value))?;
    Ok(u8::try_from(raw).unwrap_or(u8::MAX))
}

fn optional_usize_saturating_for_bounds(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
    default_value: usize,
) -> Result<usize, RelayerSubmissionSettingsError> {
    let Some(value) = map.get(field.name()) else {
        return Ok(default_value);
    };
    let raw = value
        .as_u64()
        .ok_or(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field,
            expected_type: RelayerSettingsJsonValueType::UnsignedInteger,
        })?;
    Ok(usize::try_from(raw).unwrap_or(usize::MAX))
}

fn optional_string_set<T, F>(
    map: &Map<String, Value>,
    field: RelayerSettingsField,
    mut parse: F,
) -> Result<Option<BTreeSet<T>>, RelayerSubmissionSettingsError>
where
    T: Ord,
    F: FnMut(&str) -> Result<T, RelayerSubmissionSettingsError>,
{
    let Some(value) = map.get(field.name()) else {
        return Ok(None);
    };
    let Some(items) = value.as_array() else {
        return Err(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
            field,
            expected_type: RelayerSettingsJsonValueType::StringArray,
        });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(RelayerSubmissionSettingsError::InvalidSettingsFieldType {
                field,
                expected_type: RelayerSettingsJsonValueType::StringArray,
            });
        };
        let parsed = parse(text)?;
        if !set.insert(parsed) {
            return Err(RelayerSubmissionSettingsError::DuplicateArrayEntry {
                field,
                entry_name: text.to_owned(),
            });
        }
    }
    Ok(Some(set))
}

fn validate_max_document_bytes(
    max_document_bytes: usize,
) -> Result<(), RelayerSubmissionSettingsError> {
    if !(1..=MAX_RELAYER_SETTINGS_JSON_BYTES).contains(&max_document_bytes) {
        return Err(RelayerSubmissionSettingsError::InvalidMaxDocumentBytes {
            actual_bytes: max_document_bytes,
            max_bytes: MAX_RELAYER_SETTINGS_JSON_BYTES,
        });
    }
    Ok(())
}

/// Narrows an untrusted parsed `serde_json::Value` configuration document into a strictly data-only [`RelayerSubmissionSettings`] ahead of the DAG fold.
pub fn admit_relayer_submission_settings(
    _deps: &RelayerSettingsAdmissionDeps,
    params: RelayerSettingsAdmissionParams,
    payload: RelayerSettingsAdmissionPayload<'_>,
) -> RelayerSettingsAdmissionReturn {
    validate_max_document_bytes(params.max_document_bytes)?;
    let Some(map) = payload.document.as_object() else {
        return Err(RelayerSubmissionSettingsError::SettingsDocumentNotObject);
    };
    for key in map.keys() {
        if RelayerSettingsField::try_from_name(key).is_err() {
            return Err(RelayerSubmissionSettingsError::UnknownSettingsField {
                field_name: key.clone(),
            });
        }
    }
    let schema_version_text = require_text(map, RelayerSettingsField::SchemaVersion)?;
    let endpoint_url_text = require_text(map, RelayerSettingsField::EndpointUrl)?;
    let commitment_hex_text =
        require_text(map, RelayerSettingsField::PinnedMlDsa87KeyCommitmentHex)?;

    let schema_version = RelayerSettingsSchemaVersion::try_from_name(schema_version_text)?;
    let endpoint_url = RelayerEndpointUrl::try_new(RelayerEndpointUrlConstructorParams {
        raw_url: endpoint_url_text.to_owned(),
    })?;
    let pinned_commitment = decode_pinned_commitment_hex(commitment_hex_text)?;
    let fallback_floor_group =
        match optional_text(map, RelayerSettingsField::TlsFallbackFloorGroup)? {
            Some(text) => TlsKeyExchangeGroupIdentifier::try_from_name(text)
                .map_err(RelayerSubmissionSettingsError::KeyCommitment)?,
            None => TlsKeyExchangeGroupIdentifier::X25519MlKem768,
        };
    let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        view: TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
            primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
            fallback_floor_group,
            cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
            peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
            classical_only_ecdhe_enabled: false,
            kyber_draft_enabled: false,
            fips203_ek_validation_required: true,
            hedged_encapsulation_rng_required: true,
            zero_rtt_early_data_enabled: false,
            pinned_peer_scheme: SignatureSchemeId::MlDsa87,
            pinned_mldsa87_key_commitment: pinned_commitment,
        }),
    })
    .map_err(RelayerSubmissionSettingsError::KeyCommitment)?;

    let accepted_chain_namespaces =
        optional_string_set(map, RelayerSettingsField::AcceptedChainNamespaces, |text| {
            Caip2ChainNamespace::try_from_name(text)
                .map_err(RelayerSubmissionSettingsError::IntentAndVoucherForms)
        })?
        .unwrap_or_else(|| {
            BTreeSet::from([Caip2ChainNamespace::Eip155, Caip2ChainNamespace::ChainPq])
        });

    let accepted_sponsorship_envelope_forms = optional_string_set(
        map,
        RelayerSettingsField::AcceptedSponsorshipEnvelopeForms,
        |text| {
            SponsorshipEnvelopeFormDescriptor::try_from_name(text)
                .map_err(RelayerSubmissionSettingsError::SubmissionDeclaration)
        },
    )?
    .unwrap_or_else(|| {
        SponsorshipEnvelopeFormDescriptor::ALL
            .into_iter()
            .filter(|form| accepted_chain_namespaces.contains(&form.caip2_namespace()))
            .collect()
    });

    let accepted_quota_allowance_forms = optional_string_set(
        map,
        RelayerSettingsField::AcceptedQuotaAllowanceForms,
        |text| {
            QuotaAllowanceFormDescriptor::try_from_name(text)
                .map_err(RelayerSubmissionSettingsError::SubmissionDeclaration)
        },
    )?
    .unwrap_or_else(|| {
        if accepted_chain_namespaces.contains(&Caip2ChainNamespace::ChainPq) {
            BTreeSet::from(QuotaAllowanceFormDescriptor::ALL)
        } else {
            BTreeSet::new()
        }
    });

    let accepted_actions =
        optional_string_set(map, RelayerSettingsField::AcceptedActions, |text| {
            IntentActionKind::try_from_name(text)
                .map_err(RelayerSubmissionSettingsError::IntentAndVoucherForms)
        })?
        .unwrap_or_else(|| {
            IntentActionKind::ALL
                .into_iter()
                .filter(|&action| is_action_sponsorable_on_free_path(action))
                .collect()
        });

    let supported_confirmation_tiers = optional_string_set(
        map,
        RelayerSettingsField::SupportedConfirmationTiers,
        |text| {
            SettlementTierIdentifier::try_from_name(text)
                .map_err(RelayerSubmissionSettingsError::DeploymentIdentity)
        },
    )?
    .unwrap_or_else(|| BTreeSet::from(SettlementTierIdentifier::ALL));

    let liability_ceilings =
        RelayerLiabilityCeilings::try_new(RelayerLiabilityCeilingsConstructorParams {
            max_per_intent_sponsor_units: optional_u64(
                map,
                RelayerSettingsField::MaxPerIntentSponsorUnits,
                DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS,
            )?,
            max_per_identity_window_units: optional_u64(
                map,
                RelayerSettingsField::MaxPerIdentityWindowUnits,
                DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS,
            )?,
            max_global_window_units: optional_u64(
                map,
                RelayerSettingsField::MaxGlobalWindowUnits,
                DEFAULT_MAX_GLOBAL_WINDOW_UNITS,
            )?,
            quota_window_duration_seconds: optional_u64(
                map,
                RelayerSettingsField::QuotaWindowDurationSeconds,
                DEFAULT_QUOTA_WINDOW_DURATION_SECONDS,
            )?,
            max_intents_per_identity_per_window: optional_u32_saturating_for_bounds(
                map,
                RelayerSettingsField::MaxIntentsPerIdentityPerWindow,
                DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW,
            )?,
        })?;

    let retry_backoff =
        RelayerRetryBackoffPolicy::try_new(RelayerRetryBackoffPolicyConstructorParams {
            request_deadline_millis: optional_u64(
                map,
                RelayerSettingsField::RequestDeadlineMillis,
                DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS,
            )?,
            max_retry_attempts: optional_u8_saturating_for_bounds(
                map,
                RelayerSettingsField::MaxRetryAttempts,
                DEFAULT_RELAYER_RETRY_ATTEMPTS,
            )?,
            initial_backoff_millis: optional_u64(
                map,
                RelayerSettingsField::InitialBackoffMillis,
                DEFAULT_INITIAL_BACKOFF_MILLIS,
            )?,
            max_backoff_millis: optional_u64(
                map,
                RelayerSettingsField::MaxBackoffMillis,
                DEFAULT_MAX_BACKOFF_MILLIS,
            )?,
            backoff_multiplier: optional_u8_saturating_for_bounds(
                map,
                RelayerSettingsField::BackoffMultiplier,
                DEFAULT_BACKOFF_MULTIPLIER,
            )?,
        })?;

    let max_call_payload_bytes = optional_usize_saturating_for_bounds(
        map,
        RelayerSettingsField::MaxCallPayloadBytes,
        MAX_INTENT_CALL_PAYLOAD_BYTES,
    )?;
    let max_response_body_bytes = optional_usize_saturating_for_bounds(
        map,
        RelayerSettingsField::MaxResponseBodyBytes,
        DEFAULT_RELAYER_RESPONSE_BODY_BYTES,
    )?;

    RelayerSubmissionSettings::try_new(RelayerSubmissionSettingsConstructorParams {
        schema_version,
        endpoint_url,
        tls_profile,
        accepted_chain_namespaces,
        accepted_sponsorship_envelope_forms,
        accepted_quota_allowance_forms,
        accepted_actions,
        supported_confirmation_tiers,
        liability_ceilings,
        retry_backoff,
        max_call_payload_bytes,
        max_response_body_bytes,
    })
}

/// Bounds raw untrusted JSON settings bytes ahead of UTF-8/JSON parsing (`XA-01`) and delegates to [`admit_relayer_submission_settings`].
pub fn admit_relayer_submission_settings_bytes(
    deps: &RelayerSettingsAdmissionDeps,
    params: RelayerSettingsAdmissionParams,
    payload: RelayerSettingsRawBytesPayload<'_>,
) -> RelayerSettingsAdmissionReturn {
    validate_max_document_bytes(params.max_document_bytes)?;
    if payload.raw_json.is_empty() {
        return Err(RelayerSubmissionSettingsError::EmptySettingsDocument);
    }
    if payload.raw_json.len() > params.max_document_bytes {
        return Err(
            RelayerSubmissionSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: payload.raw_json.len(),
                max_bytes: params.max_document_bytes,
            },
        );
    }
    let document: Value = serde_json::from_slice(payload.raw_json)
        .map_err(|_| RelayerSubmissionSettingsError::InvalidSettingsJsonSyntax)?;
    admit_relayer_submission_settings(
        deps,
        params,
        RelayerSettingsAdmissionPayload {
            document: &document,
        },
    )
}
