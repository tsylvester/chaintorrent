//! Untrusted JSON byte and `serde_json::Value` pre-fold configuration admission for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};
use protocol_products::key_commitment::{
    PinnedTlsProfileView, ReplayKeyingModeIdentifier, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use serde_json::{Map, Value};
use submission_port::declaration::{
    QuotaAllowanceFormDescriptor, is_action_sponsorable_on_free_path,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_INITIAL_BACKOFF_MILLIS, DEFAULT_LIABILITY_WINDOW_SECONDS,
    DEFAULT_MAX_BACKOFF_MILLIS, DEFAULT_MAX_CALL_PAYLOAD_BYTES,
    DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW, DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
    DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, DEFAULT_MAX_WIRE_RESPONSE_BYTES,
    MAX_SETTINGS_DOCUMENT_BYTES, PINNED_KEY_COMMITMENT_HEX_BYTES, PaymasterEndpointUrl,
    PaymasterEndpointUrlConstructorParams, PaymasterLiabilityBounds,
    PaymasterLiabilityBoundsConstructorParams, PaymasterRetryBackoffPolicy,
    PaymasterRetryBackoffPolicyConstructorParams, PaymasterSettingKey,
    PaymasterSettingsAdmissionReturn, PaymasterSettingsConfigurationRefusal,
    PaymasterSettingsSchemaVersion, PaymasterSubmissionSettings,
    PaymasterSubmissionSettingsConstructorParams,
};

fn decode_lowercase_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10_u8)),
        _ => None,
    }
}

fn decode_pinned_key_commitment_hex(
    raw_hex: &str,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], PaymasterSettingsConfigurationRefusal> {
    let bytes = raw_hex.as_bytes();
    if bytes.len() != PINNED_KEY_COMMITMENT_HEX_BYTES {
        return Err(
            PaymasterSettingsConfigurationRefusal::InvalidPinnedKeyCommitmentHex {
                byte_length: bytes.len(),
            },
        );
    }
    let mut decoded = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(
            PaymasterSettingsConfigurationRefusal::InvalidPinnedKeyCommitmentHex {
                byte_length: bytes.len(),
            },
        );
    }
    for (dst, pair) in decoded.iter_mut().zip(pairs.iter()) {
        let Some(hi) = decode_lowercase_hex_nibble(pair[0]) else {
            return Err(
                PaymasterSettingsConfigurationRefusal::InvalidPinnedKeyCommitmentHex {
                    byte_length: bytes.len(),
                },
            );
        };
        let Some(lo) = decode_lowercase_hex_nibble(pair[1]) else {
            return Err(
                PaymasterSettingsConfigurationRefusal::InvalidPinnedKeyCommitmentHex {
                    byte_length: bytes.len(),
                },
            );
        };
        *dst = hi.wrapping_shl(4) | lo;
    }
    Ok(decoded)
}

fn optional_u64(
    map: &Map<String, Value>,
    field: PaymasterSettingKey,
    default: u64,
) -> Result<u64, PaymasterSettingsConfigurationRefusal> {
    match map.get(field.name()) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType { field }),
    }
}

fn optional_usize(
    map: &Map<String, Value>,
    field: PaymasterSettingKey,
    default: usize,
) -> Result<usize, PaymasterSettingsConfigurationRefusal> {
    match map.get(field.name()) {
        None => Ok(default),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })?;
            usize::try_from(raw)
                .map_err(|_| PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })
        }
    }
}

fn optional_u32(
    map: &Map<String, Value>,
    field: PaymasterSettingKey,
    default: u32,
) -> Result<u32, PaymasterSettingsConfigurationRefusal> {
    match map.get(field.name()) {
        None => Ok(default),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })?;
            u32::try_from(raw)
                .map_err(|_| PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })
        }
    }
}

fn optional_u8(
    map: &Map<String, Value>,
    field: PaymasterSettingKey,
    default: u8,
) -> Result<u8, PaymasterSettingsConfigurationRefusal> {
    match map.get(field.name()) {
        None => Ok(default),
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })?;
            u8::try_from(raw)
                .map_err(|_| PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })
        }
    }
}

fn admit_policy_guards(
    map: &Map<String, Value>,
) -> Result<(), PaymasterSettingsConfigurationRefusal> {
    if let Some(val) = map.get(PaymasterSettingKey::ZeroRttEarlyDataEnabled.name()) {
        let enabled =
            val.as_bool()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                    field: PaymasterSettingKey::ZeroRttEarlyDataEnabled,
                })?;
        if enabled {
            return Err(PaymasterSettingsConfigurationRefusal::ZeroRttForbidden);
        }
    }
    if let Some(val) = map.get(PaymasterSettingKey::AllowNonzeroPaid.name()) {
        let enabled =
            val.as_bool()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                    field: PaymasterSettingKey::AllowNonzeroPaid,
                })?;
        if enabled {
            return Err(PaymasterSettingsConfigurationRefusal::NonzeroPaidSponsorshipForbidden);
        }
    }
    if let Some(val) = map.get(PaymasterSettingKey::ReplayKeyingMode.name()) {
        let mode_str =
            val.as_str()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                    field: PaymasterSettingKey::ReplayKeyingMode,
                })?;
        let mode = ReplayKeyingModeIdentifier::try_from_name(mode_str)
            .map_err(PaymasterSettingsConfigurationRefusal::KeyCommitment)?;
        if mode != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(
                PaymasterSettingsConfigurationRefusal::InvalidReplayKeyingMode {
                    actual_mode: mode,
                },
            );
        }
    }
    Ok(())
}

fn admit_tls_profile(
    map: &Map<String, Value>,
) -> Result<TlsProfileDescriptor, PaymasterSettingsConfigurationRefusal> {
    let fallback_floor_group = match map.get(PaymasterSettingKey::TlsFallbackFloorGroup.name()) {
        None => TlsKeyExchangeGroupIdentifier::X25519MlKem768,
        Some(val) => {
            let raw =
                val.as_str()
                    .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                        field: PaymasterSettingKey::TlsFallbackFloorGroup,
                    })?;
            TlsKeyExchangeGroupIdentifier::try_from_name(raw)
                .map_err(PaymasterSettingsConfigurationRefusal::KeyCommitment)?
        }
    };

    let params = match map.get(PaymasterSettingKey::PinnedMlDsa87KeyCommitmentHex.name()) {
        Some(val) => {
            let raw_hex =
                val.as_str()
                    .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                        field: PaymasterSettingKey::PinnedMlDsa87KeyCommitmentHex,
                    })?;
            let pinned_mldsa87_key_commitment = decode_pinned_key_commitment_hex(raw_hex)?;
            TlsProfileDescriptorConstructorParams {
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
                    pinned_mldsa87_key_commitment,
                }),
            }
        }
        None => TlsProfileDescriptorConstructorParams {
            form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
                primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                fallback_floor_group,
                cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
                peer_authentication_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
                classical_only_ecdhe_enabled: false,
                kyber_draft_enabled: false,
                fips203_ek_validation_required: true,
                hedged_encapsulation_rng_required: true,
                zero_rtt_early_data_enabled: false,
            }),
        },
    };
    TlsProfileDescriptor::try_new(params)
        .map_err(PaymasterSettingsConfigurationRefusal::KeyCommitment)
}

pub(super) fn admit_from_bytes(raw_json: &[u8]) -> PaymasterSettingsAdmissionReturn {
    if raw_json.is_empty() {
        return Err(PaymasterSettingsConfigurationRefusal::EmptyDocument);
    }
    if raw_json.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(
            PaymasterSettingsConfigurationRefusal::DocumentExceedsMaxBytes {
                actual_bytes: raw_json.len(),
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
            },
        );
    }
    let parsed: Value = serde_json::from_slice(raw_json).map_err(|_| {
        PaymasterSettingsConfigurationRefusal::InvalidJsonSyntax {
            byte_length: raw_json.len(),
        }
    })?;
    admit_from_value(&parsed)
}

pub(super) fn admit_from_value(document: &Value) -> PaymasterSettingsAdmissionReturn {
    let Some(map) = document.as_object() else {
        return Err(PaymasterSettingsConfigurationRefusal::RootNotJsonObject);
    };
    for key in map.keys() {
        if PaymasterSettingKey::try_from_name(key).is_err() {
            return Err(PaymasterSettingsConfigurationRefusal::UnknownSettingKey {
                unrecognized_key: key.clone(),
            });
        }
    }

    let schema_version_val = map.get(PaymasterSettingKey::SchemaVersion.name()).ok_or(
        PaymasterSettingsConfigurationRefusal::MissingRequiredField {
            field: PaymasterSettingKey::SchemaVersion,
        },
    )?;
    let schema_version_str = schema_version_val.as_str().ok_or(
        PaymasterSettingsConfigurationRefusal::InvalidFieldType {
            field: PaymasterSettingKey::SchemaVersion,
        },
    )?;
    let schema_version = PaymasterSettingsSchemaVersion::try_from_name(schema_version_str)
        .map_err(
            |_| PaymasterSettingsConfigurationRefusal::UnsupportedSchemaVersion {
                unrecognized_version: schema_version_str.to_owned(),
            },
        )?;

    admit_policy_guards(map)?;

    let endpoint_val = map.get(PaymasterSettingKey::EndpointUrl.name()).ok_or(
        PaymasterSettingsConfigurationRefusal::MissingRequiredField {
            field: PaymasterSettingKey::EndpointUrl,
        },
    )?;
    let endpoint_str =
        endpoint_val
            .as_str()
            .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                field: PaymasterSettingKey::EndpointUrl,
            })?;
    let endpoint_url = PaymasterEndpointUrl::try_new(PaymasterEndpointUrlConstructorParams {
        raw_url: endpoint_str.to_owned(),
    })?;

    let chain_ids_val = map
        .get(PaymasterSettingKey::AdmittedChainIds.name())
        .ok_or(
            PaymasterSettingsConfigurationRefusal::MissingRequiredField {
                field: PaymasterSettingKey::AdmittedChainIds,
            },
        )?;
    let chain_ids_arr = chain_ids_val.as_array().ok_or(
        PaymasterSettingsConfigurationRefusal::InvalidFieldType {
            field: PaymasterSettingKey::AdmittedChainIds,
        },
    )?;
    let mut admitted_chain_ids = BTreeSet::new();
    for entry in chain_ids_arr {
        let chain_text =
            entry
                .as_str()
                .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                    field: PaymasterSettingKey::AdmittedChainIds,
                })?;
        let chain_id = Caip2ChainId::try_from_caip2_text(chain_text)
            .map_err(PaymasterSettingsConfigurationRefusal::IntentAndVoucherForms)?;
        admitted_chain_ids.insert(chain_id);
    }

    let has_chain_pq = admitted_chain_ids
        .iter()
        .any(|id| id.namespace() == Caip2ChainNamespace::ChainPq);
    let accepted_quota_allowance_forms =
        match map.get(PaymasterSettingKey::AcceptedQuotaAllowanceForms.name()) {
            None => {
                if has_chain_pq {
                    QuotaAllowanceFormDescriptor::ALL.into_iter().collect()
                } else {
                    BTreeSet::new()
                }
            }
            Some(val) => {
                let arr = val.as_array().ok_or(
                    PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                        field: PaymasterSettingKey::AcceptedQuotaAllowanceForms,
                    },
                )?;
                let mut forms = BTreeSet::new();
                for entry in arr {
                    let name = entry.as_str().ok_or(
                        PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                            field: PaymasterSettingKey::AcceptedQuotaAllowanceForms,
                        },
                    )?;
                    let form = QuotaAllowanceFormDescriptor::try_from_name(name)
                        .map_err(PaymasterSettingsConfigurationRefusal::SubmissionDeclaration)?;
                    forms.insert(form);
                }
                forms
            }
        };

    let accepted_actions = match map.get(PaymasterSettingKey::AcceptedActions.name()) {
        None => IntentActionKind::ALL
            .into_iter()
            .filter(|&action| is_action_sponsorable_on_free_path(action))
            .collect(),
        Some(val) => {
            let arr =
                val.as_array()
                    .ok_or(PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                        field: PaymasterSettingKey::AcceptedActions,
                    })?;
            let mut actions = BTreeSet::new();
            for entry in arr {
                let name = entry.as_str().ok_or(
                    PaymasterSettingsConfigurationRefusal::InvalidFieldType {
                        field: PaymasterSettingKey::AcceptedActions,
                    },
                )?;
                let action = IntentActionKind::try_from_name(name)
                    .map_err(PaymasterSettingsConfigurationRefusal::IntentAndVoucherForms)?;
                actions.insert(action);
            }
            actions
        }
    };

    let tls_profile = admit_tls_profile(map)?;
    let max_call_payload_bytes = optional_usize(
        map,
        PaymasterSettingKey::MaxCallPayloadBytes,
        DEFAULT_MAX_CALL_PAYLOAD_BYTES,
    )?;
    let max_wire_response_bytes = optional_usize(
        map,
        PaymasterSettingKey::MaxWireResponseBytes,
        DEFAULT_MAX_WIRE_RESPONSE_BYTES,
    )?;

    let liability_bounds =
        PaymasterLiabilityBounds::try_new(PaymasterLiabilityBoundsConstructorParams {
            max_sponsor_units_per_intent: optional_u64(
                map,
                PaymasterSettingKey::MaxSponsorUnitsPerIntent,
                DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
            )?,
            max_sponsor_units_per_identity_window: optional_u64(
                map,
                PaymasterSettingKey::MaxSponsorUnitsPerIdentityWindow,
                DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW,
            )?,
            max_global_sponsor_units_per_window: optional_u64(
                map,
                PaymasterSettingKey::MaxGlobalSponsorUnitsPerWindow,
                DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW,
            )?,
            liability_window_seconds: optional_u64(
                map,
                PaymasterSettingKey::LiabilityWindowSeconds,
                DEFAULT_LIABILITY_WINDOW_SECONDS,
            )?,
            max_sponsored_intents_per_identity_window: optional_u32(
                map,
                PaymasterSettingKey::MaxSponsoredIntentsPerIdentityWindow,
                DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
            )?,
        })?;

    let retry_backoff =
        PaymasterRetryBackoffPolicy::try_new(PaymasterRetryBackoffPolicyConstructorParams {
            call_deadline_millis: optional_u64(
                map,
                PaymasterSettingKey::CallDeadlineMillis,
                DEFAULT_CALL_DEADLINE_MILLIS,
            )?,
            max_retry_attempts: optional_u8(
                map,
                PaymasterSettingKey::MaxRetryAttempts,
                DEFAULT_MAX_RETRY_ATTEMPTS,
            )?,
            initial_backoff_millis: optional_u64(
                map,
                PaymasterSettingKey::InitialBackoffMillis,
                DEFAULT_INITIAL_BACKOFF_MILLIS,
            )?,
            max_backoff_millis: optional_u64(
                map,
                PaymasterSettingKey::MaxBackoffMillis,
                DEFAULT_MAX_BACKOFF_MILLIS,
            )?,
        })?;

    PaymasterSubmissionSettings::try_new(PaymasterSubmissionSettingsConstructorParams {
        schema_version,
        endpoint_url,
        tls_profile,
        admitted_chain_ids,
        accepted_quota_allowance_forms,
        accepted_actions,
        max_call_payload_bytes,
        max_wire_response_bytes,
        liability_bounds,
        retry_backoff,
    })
}
