//! Untrusted JSON entry-value decoders for network, identity, privacy, updates, diagnostics, and advanced value domains in [`super`].

use artifact_verifier_port::declaration::{ArtifactUpdateChannel, ArtifactVerifierIdentifier};
use custody_port::declaration::{CustodyIdentifier, CustodyRecoveryMode, DeviceRole};
use discovery_port::declaration::DiscoveryIdentifier;
use publisher_proof_port::declaration::PublisherProofIdentifier;
use serde_json::Value;
use transport_port::declaration::TransportIdentifier;
use wallet_port::declaration::WalletIdentifier;

use crate::declaration::{
    AdapterDeadlinesAndRetriesConfig, AdapterDeadlinesAndRetriesConfigConstructorParams,
    InstrumentationLevelIdentifier, LogLevelIdentifier, PeerConnectionLimitsConfig,
    PeerConnectionLimitsConfigConstructorParams, PreParseIntakeBoundsConfig,
    PreParseIntakeBoundsConfigConstructorParams, SettingIdentifier, SettingValueDomainKind,
    WorkerPoolSizesConfig, WorkerPoolSizesConfigConstructorParams,
};
use crate::error::SettingsDocumentParseFailureKind;

use super::interface_identifiers::SettingValueReturn;
use super::interface_values_paths::{
    ValidatedTrackerUrlList, ValidatedTrackerUrlListConstructorParams,
};
use super::interface_values_policies::{
    SettingValue, ValidatedJobConcurrency, ValidatedJobConcurrencyConstructorParams,
    ValidatedMetricsRetentionHours, ValidatedMetricsRetentionHoursConstructorParams,
};
use super::json_codec_decode_issuance::{
    decode_ipc_endpoint_config, decode_publisher_issuance_policy, decode_trace_export_config,
};
use super::json_codec_decode_policies::{
    check_object_keys, declaration_error, decode_device_pairing_policy, decode_https_url_array,
    decode_identifier_from_str, decode_member_set, decode_u8_field, decode_u16_field,
    decode_u32_field, parse_failure, req_u64, require_str,
};
use super::json_codec_encode::{DISCLOSURE_REPLAY_ACTION_TAG, RESERVED_UNAVAILABLE_CONSENT_TAG};

pub(super) fn decode_tail_domain(
    setting: SettingIdentifier,
    domain: SettingValueDomainKind,
    raw: &Value,
) -> SettingValueReturn {
    match domain {
        SettingValueDomainKind::TransportMemberSet => Ok(SettingValue::TransportMemberSet(
            decode_member_set(setting, raw, TransportIdentifier::try_from_name)?,
        )),
        SettingValueDomainKind::DiscoveryMemberSet => Ok(SettingValue::DiscoveryMemberSet(
            decode_member_set(setting, raw, DiscoveryIdentifier::try_from_name)?,
        )),
        SettingValueDomainKind::TrackerUrlList => {
            let urls = decode_https_url_array(setting, raw)?;
            Ok(SettingValue::TrackerUrlList(
                ValidatedTrackerUrlList::try_new(ValidatedTrackerUrlListConstructorParams {
                    urls,
                })?,
            ))
        }
        SettingValueDomainKind::PeerConnectionLimits => {
            let map =
                check_object_keys(setting, raw, &["max_global_peers", "max_peers_per_swarm"])?;
            let cfg =
                PeerConnectionLimitsConfig::try_new(PeerConnectionLimitsConfigConstructorParams {
                    max_global_peers: decode_u16_field(
                        setting,
                        req_u64(setting, map, "max_global_peers")?,
                    )?,
                    max_peers_per_swarm: decode_u16_field(
                        setting,
                        req_u64(setting, map, "max_peers_per_swarm")?,
                    )?,
                })
                .map_err(|err| declaration_error(setting, err))?;
            Ok(SettingValue::PeerConnectionLimits(cfg))
        }
        SettingValueDomainKind::CustodyMember => Ok(SettingValue::CustodyMember(
            decode_identifier_from_str(setting, raw, CustodyIdentifier::try_from_name)?,
        )),
        SettingValueDomainKind::DeviceRole => Ok(SettingValue::DeviceRole(
            decode_identifier_from_str(setting, raw, DeviceRole::try_from_name)?,
        )),
        SettingValueDomainKind::DevicePairingPolicy => decode_device_pairing_policy(setting, raw),
        SettingValueDomainKind::OptionalWalletMember => match raw {
            Value::Null => Ok(SettingValue::OptionalWalletMember(None)),
            Value::String(_) => Ok(SettingValue::OptionalWalletMember(Some(
                decode_identifier_from_str(setting, raw, WalletIdentifier::try_from_name)?,
            ))),
            Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                ))
            }
        },
        SettingValueDomainKind::CustodyRecoveryMode => Ok(SettingValue::CustodyRecoveryMode(
            decode_identifier_from_str(setting, raw, CustodyRecoveryMode::try_from_name)?,
        )),
        SettingValueDomainKind::PublisherIssuancePolicy => {
            decode_publisher_issuance_policy(setting, raw)
        }
        SettingValueDomainKind::PublisherProofPreference => {
            Ok(SettingValue::PublisherProofPreference(
                decode_identifier_from_str(setting, raw, PublisherProofIdentifier::try_from_name)?,
            ))
        }
        SettingValueDomainKind::InstrumentationLevel => Ok(SettingValue::InstrumentationLevel(
            decode_identifier_from_str(
                setting,
                raw,
                InstrumentationLevelIdentifier::try_from_name,
            )?,
        )),
        SettingValueDomainKind::DisclosureReplayAction => {
            if require_str(setting, raw)? == DISCLOSURE_REPLAY_ACTION_TAG {
                Ok(SettingValue::DisclosureReplayAction)
            } else {
                Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                ))
            }
        }
        SettingValueDomainKind::UpdateChannel => Ok(SettingValue::UpdateChannel(
            decode_identifier_from_str(setting, raw, ArtifactUpdateChannel::try_from_name)?,
        )),
        SettingValueDomainKind::ArtifactVerifierMemberSet => {
            Ok(SettingValue::ArtifactVerifierMemberSet(decode_member_set(
                setting,
                raw,
                ArtifactVerifierIdentifier::try_from_name,
            )?))
        }
        SettingValueDomainKind::ReservedUnavailableConsent => {
            if require_str(setting, raw)? == RESERVED_UNAVAILABLE_CONSENT_TAG {
                Ok(SettingValue::ReservedUnavailableConsent)
            } else {
                Err(parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                ))
            }
        }
        SettingValueDomainKind::LogLevel => Ok(SettingValue::LogLevel(decode_identifier_from_str(
            setting,
            raw,
            LogLevelIdentifier::try_from_name,
        )?)),
        SettingValueDomainKind::TraceExportTarget => decode_trace_export_config(setting, raw),
        SettingValueDomainKind::MetricsRetention => {
            let raw_hours = raw.as_u64().ok_or_else(|| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                )
            })?;
            let validated = ValidatedMetricsRetentionHours::try_new(
                ValidatedMetricsRetentionHoursConstructorParams {
                    hours: decode_u32_field(setting, raw_hours)?,
                },
            )?;
            Ok(SettingValue::MetricsRetention(validated))
        }
        SettingValueDomainKind::WorkerPoolSizes => {
            let map = check_object_keys(
                setting,
                raw,
                &[
                    "attempt_workers",
                    "decryption_workers",
                    "max_concurrent_jobs",
                ],
            )?;
            let cfg = WorkerPoolSizesConfig::try_new(WorkerPoolSizesConfigConstructorParams {
                attempt_workers: decode_u16_field(
                    setting,
                    req_u64(setting, map, "attempt_workers")?,
                )?,
                decryption_workers: decode_u16_field(
                    setting,
                    req_u64(setting, map, "decryption_workers")?,
                )?,
                max_concurrent_jobs: decode_u16_field(
                    setting,
                    req_u64(setting, map, "max_concurrent_jobs")?,
                )?,
            })
            .map_err(|err| declaration_error(setting, err))?;
            Ok(SettingValue::WorkerPoolSizes(cfg))
        }
        SettingValueDomainKind::JobConcurrency => {
            let raw_jobs = raw.as_u64().ok_or_else(|| {
                parse_failure(
                    setting,
                    SettingsDocumentParseFailureKind::UnexpectedFieldType,
                )
            })?;
            let validated =
                ValidatedJobConcurrency::try_new(ValidatedJobConcurrencyConstructorParams {
                    max_concurrent_jobs: decode_u16_field(setting, raw_jobs)?,
                })?;
            Ok(SettingValue::JobConcurrency(validated))
        }
        SettingValueDomainKind::PreParseIntakeBounds => {
            let map = check_object_keys(
                setting,
                raw,
                &[
                    "settings_document_max_bytes",
                    "ipc_frame_max_bytes",
                    "loopback_request_max_bytes",
                ],
            )?;
            let cfg =
                PreParseIntakeBoundsConfig::try_new(PreParseIntakeBoundsConfigConstructorParams {
                    settings_document_max_bytes: decode_u32_field(
                        setting,
                        req_u64(setting, map, "settings_document_max_bytes")?,
                    )?,
                    ipc_frame_max_bytes: decode_u32_field(
                        setting,
                        req_u64(setting, map, "ipc_frame_max_bytes")?,
                    )?,
                    loopback_request_max_bytes: decode_u32_field(
                        setting,
                        req_u64(setting, map, "loopback_request_max_bytes")?,
                    )?,
                })
                .map_err(|err| declaration_error(setting, err))?;
            Ok(SettingValue::PreParseIntakeBounds(cfg))
        }
        SettingValueDomainKind::AdapterDeadlinesAndRetries => {
            let map = check_object_keys(
                setting,
                raw,
                &[
                    "adapter_deadline_millis",
                    "max_retry_attempts",
                    "retry_base_backoff_millis",
                    "shutdown_drain_deadline_millis",
                ],
            )?;
            let cfg = AdapterDeadlinesAndRetriesConfig::try_new(
                AdapterDeadlinesAndRetriesConfigConstructorParams {
                    adapter_deadline_millis: req_u64(setting, map, "adapter_deadline_millis")?,
                    max_retry_attempts: decode_u8_field(
                        setting,
                        req_u64(setting, map, "max_retry_attempts")?,
                    )?,
                    retry_base_backoff_millis: req_u64(setting, map, "retry_base_backoff_millis")?,
                    shutdown_drain_deadline_millis: req_u64(
                        setting,
                        map,
                        "shutdown_drain_deadline_millis",
                    )?,
                },
            )
            .map_err(|err| declaration_error(setting, err))?;
            Ok(SettingValue::AdapterDeadlinesAndRetries(cfg))
        }
        SettingValueDomainKind::IpcEndpointConfig => decode_ipc_endpoint_config(setting, raw),
        SettingValueDomainKind::StoreRootPath
        | SettingValueDomainKind::CasQuota
        | SettingValueDomainKind::SeedHostQuota
        | SettingValueDomainKind::BooleanToggle
        | SettingValueDomainKind::VoluntaryHoldingPolicy
        | SettingValueDomainKind::ChainNetworkProfile
        | SettingValueDomainKind::RpcEndpointList
        | SettingValueDomainKind::EndpointUrl
        | SettingValueDomainKind::NetworkContractBindings
        | SettingValueDomainKind::OptionalSettlementTier
        | SettingValueDomainKind::HedgedResolutionTiming
        | SettingValueDomainKind::LoopbackPort
        | SettingValueDomainKind::RedirectScope
        | SettingValueDomainKind::RedirectMemberSet
        | SettingValueDomainKind::CanonicalRegistryHost
        | SettingValueDomainKind::BandwidthLimit
        | SettingValueDomainKind::IdleCpuLimit
        | SettingValueDomainKind::ScheduleWindowList
        | SettingValueDomainKind::FirewallPortSelection
        | SettingValueDomainKind::FirewallInterfaceScope
        | SettingValueDomainKind::FirewallPortMappingPolicy
        | SettingValueDomainKind::FirewallConsentPolicy
        | SettingValueDomainKind::SeedHostMember
        | SettingValueDomainKind::OptionalEndpointUrl
        | SettingValueDomainKind::ObjectSeedingDirective => Err(parse_failure(
            setting,
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        )),
    }
}
