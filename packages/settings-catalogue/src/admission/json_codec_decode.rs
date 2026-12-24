//! Exhaustive `49`-domain untrusted JSON entry-value boundary decoder [`SettingValue::try_new`] in [`super`].

use cas_port::declaration::{
    CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaFormDescriptor, CasQuotaMode,
};
use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortSelectionMode,
};
use package_host_port::declaration::{
    CanonicalRegistryHost, CanonicalRegistryHostConstructorParams,
};
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use redirect_port::declaration::{RedirectIdentifier, RedirectScope};
use seed_host_port::declaration::{
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostIdentifier,
    SeedHostQuotaMode, VoluntaryHoldingPolicy,
};
use serde_json::Value;

use crate::declaration::{
    BandwidthLimitDescriptor, BandwidthLimitMode, BytesPerSecondLimit,
    BytesPerSecondLimitConstructorParams, ChainNetworkProfileIdentifier,
    HedgedResolutionTimingConfig, HedgedResolutionTimingConfigConstructorParams,
    IdleCpuLimitDescriptor, IdleCpuLimitMode, IdleCpuPercentLimit,
    IdleCpuPercentLimitConstructorParams, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParams, SettingValueDomainKind, SettingsLoopbackPort,
    SettingsLoopbackPortConstructorParams,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, SettingsCatalogueError, SettingsConstraintViolationKind,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::interface_identifiers::SettingValueReturn;
use super::interface_values_paths::{
    ValidatedExplicitFirewallPortRange, ValidatedExplicitFirewallPortRangeConstructorParams,
    ValidatedFirewallPortSelection, ValidatedHttpsEndpointUrl,
    ValidatedHttpsEndpointUrlConstructorParams, ValidatedRpcEndpointList,
    ValidatedRpcEndpointListConstructorParams, ValidatedScheduleWindowList,
    ValidatedScheduleWindowListConstructorParams, ValidatedServiceEndpointUrl,
    ValidatedServiceEndpointUrlConstructorParams, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParams,
};
use super::interface_values_policies::{SettingValue, SettingValueJsonConstructorParams};
use super::json_codec_decode_policies::{
    check_object_keys, declaration_error, decode_https_url_array, decode_identifier_from_str,
    decode_member_set, decode_network_contract_bindings, decode_per_object_seeding_policy,
    decode_u8_field, decode_u16_field, parse_failure, req_str, req_u64, require_str,
};
use super::json_codec_decode_tail::decode_tail_domain;
use super::values_paths::setting_failure_context;

impl SettingValue {
    /// Narrows an untrusted `serde_json::Value` into a validated [`SettingValue`] by exhaustive dispatch over `params.setting.catalogue_entry().value_domain` (`XA-01`, `ST-03`, `ST-08`).
    pub fn try_new(params: SettingValueJsonConstructorParams<'_>) -> SettingValueReturn {
        let setting = params.setting;
        let raw = params.raw_value;
        let domain = setting.catalogue_entry().value_domain;
        match domain {
            SettingValueDomainKind::StoreRootPath => {
                let map = check_object_keys(setting, raw, &["path_syntax", "path"])?;
                let path_syntax =
                    PathSyntaxKind::try_from_name(req_str(setting, map, "path_syntax")?).map_err(
                        |_| {
                            parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                            )
                        },
                    )?;
                let raw_path = req_str(setting, map, "path")?.to_owned();
                let store_root = setting.store_root_kind().unwrap_or(StoreRootKind::Config);
                Ok(Self::StoreRootPath(ValidatedStoreRootPath::try_new(
                    ValidatedStoreRootPathConstructorParams {
                        store_root,
                        path_syntax,
                        raw_path,
                    },
                )?))
            }
            SettingValueDomainKind::CasQuota => {
                let map = check_object_keys(setting, raw, &["mode", "max_retained_bytes"])?;
                let mode =
                    CasQuotaMode::try_from_name(req_str(setting, map, "mode")?).map_err(|_| {
                        parse_failure(
                            setting,
                            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                        )
                    })?;
                match mode {
                    CasQuotaMode::UnboundedRetention => {
                        if map.contains_key("max_retained_bytes") {
                            return Err(parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            ));
                        }
                        Ok(Self::CasQuota(CasQuotaFormDescriptor::UnboundedRetention))
                    }
                    CasQuotaMode::BoundedBytes => {
                        let max_retained_bytes = req_u64(setting, map, "max_retained_bytes")?;
                        let quota = CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
                            max_retained_bytes,
                        })
                        .map_err(|_| {
                            SettingsCatalogueError::from_local_refusal(
                                LocalRefusalSettingsErrorParams {
                                    cause: SettingsLocalRefusalCause::ConstraintViolation {
                                        setting,
                                        violation: SettingsConstraintViolationKind::OutOfBounds,
                                        expected_domain: Some(SettingValueDomainKind::CasQuota),
                                        bound_field: None,
                                    },
                                    context: setting_failure_context(setting),
                                    unconsumed_single_use_input: None,
                                },
                            )
                        })?;
                        Ok(Self::CasQuota(CasQuotaFormDescriptor::BoundedBytes {
                            max_retained_bytes: quota,
                        }))
                    }
                }
            }
            SettingValueDomainKind::SeedHostQuota => {
                let map = check_object_keys(setting, raw, &["mode", "max_bytes"])?;
                let mode = SeedHostQuotaMode::try_from_name(req_str(setting, map, "mode")?)
                    .map_err(|_| {
                        parse_failure(
                            setting,
                            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                        )
                    })?;
                let max_bytes = match map.get("max_bytes") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v.as_u64().ok_or_else(|| {
                        parse_failure(
                            setting,
                            SettingsDocumentParseFailureKind::UnexpectedFieldType,
                        )
                    })?),
                };
                let quota =
                    SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
                        mode,
                        max_bytes,
                    })
                    .map_err(|_| {
                        SettingsCatalogueError::from_local_refusal(
                            LocalRefusalSettingsErrorParams {
                                cause: SettingsLocalRefusalCause::ConstraintViolation {
                                    setting,
                                    violation: SettingsConstraintViolationKind::OutOfBounds,
                                    expected_domain: Some(SettingValueDomainKind::SeedHostQuota),
                                    bound_field: None,
                                },
                                context: setting_failure_context(setting),
                                unconsumed_single_use_input: None,
                            },
                        )
                    })?;
                Ok(Self::SeedHostQuota(quota))
            }
            SettingValueDomainKind::BooleanToggle => {
                raw.as_bool().map(Self::BooleanToggle).ok_or_else(|| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    )
                })
            }
            SettingValueDomainKind::VoluntaryHoldingPolicy => Ok(Self::VoluntaryHoldingPolicy(
                decode_identifier_from_str(setting, raw, VoluntaryHoldingPolicy::try_from_name)?,
            )),
            SettingValueDomainKind::ChainNetworkProfile => {
                Ok(Self::ChainNetworkProfile(decode_identifier_from_str(
                    setting,
                    raw,
                    ChainNetworkProfileIdentifier::try_from_name,
                )?))
            }
            SettingValueDomainKind::RpcEndpointList => {
                let endpoints = decode_https_url_array(setting, raw)?;
                Ok(Self::RpcEndpointList(ValidatedRpcEndpointList::try_new(
                    ValidatedRpcEndpointListConstructorParams { endpoints },
                )?))
            }
            SettingValueDomainKind::EndpointUrl => {
                let s = require_str(setting, raw)?;
                Ok(Self::EndpointUrl(ValidatedHttpsEndpointUrl::try_new(
                    ValidatedHttpsEndpointUrlConstructorParams {
                        setting,
                        raw_url: s.to_owned(),
                    },
                )?))
            }
            SettingValueDomainKind::NetworkContractBindings => {
                decode_network_contract_bindings(setting, raw)
            }
            SettingValueDomainKind::OptionalSettlementTier => match raw {
                Value::Null => Ok(Self::OptionalSettlementTier(None)),
                Value::String(_) => Ok(Self::OptionalSettlementTier(Some(
                    decode_identifier_from_str(
                        setting,
                        raw,
                        SettlementTierIdentifier::try_from_name,
                    )?,
                ))),
                Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                    Err(parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    ))
                }
            },
            SettingValueDomainKind::HedgedResolutionTiming => {
                let map = check_object_keys(
                    setting,
                    raw,
                    &[
                        "stage_delay_millis",
                        "source_deadline_millis",
                        "stage_five_grant_wait_millis",
                    ],
                )?;
                let cfg = HedgedResolutionTimingConfig::try_new(
                    HedgedResolutionTimingConfigConstructorParams {
                        stage_delay_millis: req_u64(setting, map, "stage_delay_millis")?,
                        source_deadline_millis: req_u64(setting, map, "source_deadline_millis")?,
                        stage_five_grant_wait_millis: req_u64(
                            setting,
                            map,
                            "stage_five_grant_wait_millis",
                        )?,
                    },
                )
                .map_err(|err| declaration_error(setting, err))?;
                Ok(Self::HedgedResolutionTiming(cfg))
            }
            SettingValueDomainKind::LoopbackPort => {
                let raw_port = raw.as_u64().ok_or_else(|| {
                    parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    )
                })?;
                let port = decode_u16_field(setting, raw_port)?;
                let validated =
                    SettingsLoopbackPort::try_new(SettingsLoopbackPortConstructorParams { port })
                        .map_err(|err| declaration_error(setting, err))?;
                Ok(Self::LoopbackPort(validated))
            }
            SettingValueDomainKind::RedirectScope => Ok(Self::RedirectScope(
                decode_identifier_from_str(setting, raw, RedirectScope::from_name)?,
            )),
            SettingValueDomainKind::RedirectMemberSet => Ok(Self::RedirectMemberSet(
                decode_member_set(setting, raw, RedirectIdentifier::from_name)?,
            )),
            SettingValueDomainKind::CanonicalRegistryHost => {
                let origin = require_str(setting, raw)?.to_owned();
                if let Some(after_scheme) = origin
                    .strip_prefix("https://")
                    .or_else(|| origin.strip_prefix("http://"))
                {
                    let authority = after_scheme
                        .find(['/', '?', '#'])
                        .and_then(|idx| after_scheme.get(..idx))
                        .unwrap_or(after_scheme);
                    if authority.contains('@') {
                        return Err(SettingsCatalogueError::from_local_refusal(
                            LocalRefusalSettingsErrorParams {
                                cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                                    material_kind: None,
                                    custody_class: None,
                                },
                                context: setting_failure_context(setting),
                                unconsumed_single_use_input: None,
                            },
                        ));
                    }
                }
                let host = CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams {
                    origin,
                })
                .map_err(|_| {
                    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                        cause: SettingsLocalRefusalCause::ConstraintViolation {
                            setting,
                            violation:
                                SettingsConstraintViolationKind::InvalidEndpointOrRegistryUrl,
                            expected_domain: Some(SettingValueDomainKind::CanonicalRegistryHost),
                            bound_field: None,
                        },
                        context: setting_failure_context(setting),
                        unconsumed_single_use_input: None,
                    })
                })?;
                Ok(Self::CanonicalRegistryHost(host))
            }
            SettingValueDomainKind::BandwidthLimit => {
                let map = check_object_keys(setting, raw, &["mode", "max_bytes_per_second"])?;
                let mode = BandwidthLimitMode::try_from_name(req_str(setting, map, "mode")?)
                    .map_err(|_| {
                        parse_failure(
                            setting,
                            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                        )
                    })?;
                match mode {
                    BandwidthLimitMode::Unlimited => {
                        if map.contains_key("max_bytes_per_second") {
                            return Err(parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            ));
                        }
                        Ok(Self::BandwidthLimit(BandwidthLimitDescriptor::Unlimited))
                    }
                    BandwidthLimitMode::BoundedBytesPerSecond => {
                        let max_bytes_per_second =
                            BytesPerSecondLimit::try_new(BytesPerSecondLimitConstructorParams {
                                max_bytes_per_second: req_u64(
                                    setting,
                                    map,
                                    "max_bytes_per_second",
                                )?,
                            })
                            .map_err(|err| declaration_error(setting, err))?;
                        Ok(Self::BandwidthLimit(
                            BandwidthLimitDescriptor::BoundedBytesPerSecond {
                                max_bytes_per_second,
                            },
                        ))
                    }
                }
            }
            SettingValueDomainKind::IdleCpuLimit => {
                let map = check_object_keys(setting, raw, &["mode", "max_percent"])?;
                let mode = IdleCpuLimitMode::try_from_name(req_str(setting, map, "mode")?)
                    .map_err(|_| {
                        parse_failure(
                            setting,
                            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                        )
                    })?;
                match mode {
                    IdleCpuLimitMode::Unlimited => {
                        if map.contains_key("max_percent") {
                            return Err(parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            ));
                        }
                        Ok(Self::IdleCpuLimit(IdleCpuLimitDescriptor::Unlimited))
                    }
                    IdleCpuLimitMode::BoundedPercent => {
                        let raw_pct = req_u64(setting, map, "max_percent")?;
                        let max_percent =
                            IdleCpuPercentLimit::try_new(IdleCpuPercentLimitConstructorParams {
                                max_percent: decode_u8_field(setting, raw_pct)?,
                            })
                            .map_err(|err| declaration_error(setting, err))?;
                        Ok(Self::IdleCpuLimit(IdleCpuLimitDescriptor::BoundedPercent {
                            max_percent,
                        }))
                    }
                }
            }
            SettingValueDomainKind::ScheduleWindowList => {
                let Some(arr) = raw.as_array() else {
                    return Err(parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    ));
                };
                let mut windows = Vec::with_capacity(arr.len());
                for item in arr {
                    let map = check_object_keys(
                        setting,
                        item,
                        &["start_minute_of_day", "end_minute_of_day"],
                    )?;
                    let start =
                        decode_u16_field(setting, req_u64(setting, map, "start_minute_of_day")?)?;
                    let end =
                        decode_u16_field(setting, req_u64(setting, map, "end_minute_of_day")?)?;
                    let window =
                        SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
                            start_minute_of_day: start,
                            end_minute_of_day: end,
                        })
                        .map_err(|err| declaration_error(setting, err))?;
                    windows.push(window);
                }
                Ok(Self::ScheduleWindowList(
                    ValidatedScheduleWindowList::try_new(
                        ValidatedScheduleWindowListConstructorParams { windows },
                    )?,
                ))
            }
            SettingValueDomainKind::FirewallPortSelection => {
                let map =
                    check_object_keys(setting, raw, &["mode", "port", "start_port", "end_port"])?;
                let mode = FirewallPortSelectionMode::try_from_name(req_str(setting, map, "mode")?)
                    .map_err(|_| {
                        parse_failure(
                            setting,
                            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
                        )
                    })?;
                match mode {
                    FirewallPortSelectionMode::Random => {
                        if map.len() != 1 {
                            return Err(parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            ));
                        }
                        Ok(Self::FirewallPortSelection(
                            ValidatedFirewallPortSelection::Random,
                        ))
                    }
                    FirewallPortSelectionMode::ExplicitPort => {
                        if map.contains_key("start_port") || map.contains_key("end_port") {
                            return Err(parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            ));
                        }
                        let raw_p = req_u64(setting, map, "port")?;
                        let port =
                            SettingsLoopbackPort::try_new(SettingsLoopbackPortConstructorParams {
                                port: decode_u16_field(setting, raw_p)?,
                            })
                            .map_err(|err| declaration_error(setting, err))?;
                        Ok(Self::FirewallPortSelection(
                            ValidatedFirewallPortSelection::ExplicitPort { port },
                        ))
                    }
                    FirewallPortSelectionMode::ExplicitRange => {
                        if map.contains_key("port") {
                            return Err(parse_failure(
                                setting,
                                SettingsDocumentParseFailureKind::UnexpectedFieldType,
                            ));
                        }
                        let start_port =
                            SettingsLoopbackPort::try_new(SettingsLoopbackPortConstructorParams {
                                port: decode_u16_field(
                                    setting,
                                    req_u64(setting, map, "start_port")?,
                                )?,
                            })
                            .map_err(|err| declaration_error(setting, err))?;
                        let end_port =
                            SettingsLoopbackPort::try_new(SettingsLoopbackPortConstructorParams {
                                port: decode_u16_field(
                                    setting,
                                    req_u64(setting, map, "end_port")?,
                                )?,
                            })
                            .map_err(|err| declaration_error(setting, err))?;
                        let range = ValidatedExplicitFirewallPortRange::try_new(
                            ValidatedExplicitFirewallPortRangeConstructorParams {
                                start_port,
                                end_port,
                            },
                        )?;
                        Ok(Self::FirewallPortSelection(
                            ValidatedFirewallPortSelection::ExplicitRange { range },
                        ))
                    }
                }
            }
            SettingValueDomainKind::FirewallInterfaceScope => Ok(Self::FirewallInterfaceScope(
                decode_identifier_from_str(setting, raw, FirewallInterfaceScope::try_from_name)?,
            )),
            SettingValueDomainKind::FirewallPortMappingPolicy => {
                Ok(Self::FirewallPortMappingPolicy(decode_identifier_from_str(
                    setting,
                    raw,
                    FirewallPortMappingPolicy::try_from_name,
                )?))
            }
            SettingValueDomainKind::FirewallConsentPolicy => Ok(Self::FirewallConsentPolicy(
                decode_identifier_from_str(setting, raw, FirewallConsentPolicy::try_from_name)?,
            )),
            SettingValueDomainKind::SeedHostMember => Ok(Self::SeedHostMember(
                decode_identifier_from_str(setting, raw, SeedHostIdentifier::try_from_name)?,
            )),
            SettingValueDomainKind::OptionalEndpointUrl => match raw {
                Value::Null => Ok(Self::OptionalEndpointUrl(None)),
                Value::String(s) => Ok(Self::OptionalEndpointUrl(Some(
                    ValidatedServiceEndpointUrl::try_new(
                        ValidatedServiceEndpointUrlConstructorParams {
                            setting,
                            raw_url: s.clone(),
                        },
                    )?,
                ))),
                Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                    Err(parse_failure(
                        setting,
                        SettingsDocumentParseFailureKind::UnexpectedFieldType,
                    ))
                }
            },
            SettingValueDomainKind::ObjectSeedingDirective => {
                decode_per_object_seeding_policy(setting, raw)
            }
            SettingValueDomainKind::TransportMemberSet
            | SettingValueDomainKind::DiscoveryMemberSet
            | SettingValueDomainKind::TrackerUrlList
            | SettingValueDomainKind::PeerConnectionLimits
            | SettingValueDomainKind::CustodyMember
            | SettingValueDomainKind::DeviceRole
            | SettingValueDomainKind::DevicePairingPolicy
            | SettingValueDomainKind::OptionalWalletMember
            | SettingValueDomainKind::CustodyRecoveryMode
            | SettingValueDomainKind::PublisherIssuancePolicy
            | SettingValueDomainKind::PublisherProofPreference
            | SettingValueDomainKind::InstrumentationLevel
            | SettingValueDomainKind::DisclosureReplayAction
            | SettingValueDomainKind::UpdateChannel
            | SettingValueDomainKind::ArtifactVerifierMemberSet
            | SettingValueDomainKind::ReservedUnavailableConsent
            | SettingValueDomainKind::LogLevel
            | SettingValueDomainKind::TraceExportTarget
            | SettingValueDomainKind::MetricsRetention
            | SettingValueDomainKind::WorkerPoolSizes
            | SettingValueDomainKind::JobConcurrency
            | SettingValueDomainKind::PreParseIntakeBounds
            | SettingValueDomainKind::AdapterDeadlinesAndRetries
            | SettingValueDomainKind::IpcEndpointConfig => decode_tail_domain(setting, domain, raw),
        }
    }
}
