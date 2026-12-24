//! Per-setting and effective cross-setting invariant checks (settlement tier, member sets, store roots, composition policy, and `PCN-CACHE-ONLY-MODE`) for [`super::admit_settings_mutation`] and [`super::AdmittedSettingsSnapshot::try_new`].

use std::collections::BTreeMap;

use custody_port::declaration::DeviceRole;
use firewall_port::declaration::FirewallPortMappingPolicy;
use seed_host_port::declaration::SeedHostIdentifier;

use crate::declaration::{
    ConsentItemIdentifier, InstrumentationLevelIdentifier, SettingExposureIdentifier,
    SettingIdentifier, SettingValueDomainKind, SettingsSurfaceIdentifier,
    TraceExportTargetIdentifier,
};
use crate::error::{
    CacheOnlyConflictKind, SettingsCatalogueError, SettingsConstraintViolationKind,
    SettingsLocalRefusalCause,
};

use super::admit_mutation::refuse;
use super::interface_mutation::SettingsAdmissionPolicyContext;
use super::interface_values_paths::{UpdateStoreRootPathParams, ValidatedStoreRootSet};
use super::interface_values_policies::SettingValue;

fn empty_member_set_refusal(
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    setting: SettingIdentifier,
    expected_domain: SettingValueDomainKind,
) -> SettingsCatalogueError {
    refuse(
        policy,
        surface,
        Some(setting),
        Some(setting.catalogue_entry().scope),
        SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: SettingsConstraintViolationKind::EmptyRequiredMemberSet,
            expected_domain: Some(expected_domain),
            bound_field: None,
        },
        None,
    )
}

pub(super) fn check_setting_entry_rules(
    setting: SettingIdentifier,
    value: &SettingValue,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<(), SettingsCatalogueError> {
    check_setting_entry_rules_inner(setting, value, policy, surface, true)
}

pub(super) fn check_readonly_snapshot_entry_rules(
    setting: SettingIdentifier,
    value: &SettingValue,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<(), SettingsCatalogueError> {
    check_setting_entry_rules_inner(setting, value, policy, surface, false)
}

fn check_setting_entry_rules_inner(
    setting: SettingIdentifier,
    value: &SettingValue,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    enforce_root_device_only: bool,
) -> Result<(), SettingsCatalogueError> {
    let entry = setting.catalogue_entry();
    if setting == SettingIdentifier::ConsentWebsiteAccountLink {
        return Err(refuse(
            policy,
            surface,
            Some(setting),
            Some(entry.scope),
            SettingsLocalRefusalCause::ReservedUnavailableConsentItem {
                setting,
                consent_item: ConsentItemIdentifier::AccountLink,
            },
            None,
        ));
    }
    if !entry.apply_mode.is_mutable() {
        return Err(refuse(
            policy,
            surface,
            Some(setting),
            Some(entry.scope),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting,
                violation: SettingsConstraintViolationKind::ImmutableInformationalSetting,
                expected_domain: Some(entry.value_domain),
                bound_field: None,
            },
            None,
        ));
    }
    if enforce_root_device_only
        && entry.exposure == SettingExposureIdentifier::RootDeviceOnly
        && policy.device_role() == DeviceRole::Reader
    {
        return Err(refuse(
            policy,
            surface,
            Some(setting),
            Some(entry.scope),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting,
                violation: SettingsConstraintViolationKind::RootDeviceOnlySetting,
                expected_domain: Some(entry.value_domain),
                bound_field: None,
            },
            None,
        ));
    }
    if value.value_domain() != entry.value_domain {
        return Err(refuse(
            policy,
            surface,
            Some(setting),
            Some(entry.scope),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting,
                violation: SettingsConstraintViolationKind::ValueDomainMismatch,
                expected_domain: Some(entry.value_domain),
                bound_field: None,
            },
            None,
        ));
    }
    if setting == SettingIdentifier::StricterLocalSettlementTier
        && let SettingValue::OptionalSettlementTier(Some(local_tier)) = value
        && (!local_tier.satisfies_minimum(policy.deployment_minimum_tier())
            || local_tier
                .validate_for_deployment_pricing(policy.deployment_is_priced())
                .is_err())
    {
        return Err(refuse(
            policy,
            surface,
            Some(setting),
            Some(entry.scope),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting,
                violation: SettingsConstraintViolationKind::LooserLocalSettlementTier,
                expected_domain: Some(SettingValueDomainKind::OptionalSettlementTier),
                bound_field: None,
            },
            None,
        ));
    }
    if setting == SettingIdentifier::RedirectedPackageManagers
        && let SettingValue::RedirectMemberSet(set) = value
        && set.is_empty()
    {
        return Err(empty_member_set_refusal(
            policy,
            surface,
            setting,
            entry.value_domain,
        ));
    }
    if setting == SettingIdentifier::EnabledTransportMembers
        && let SettingValue::TransportMemberSet(set) = value
        && set.is_empty()
    {
        return Err(empty_member_set_refusal(
            policy,
            surface,
            setting,
            entry.value_domain,
        ));
    }
    if setting == SettingIdentifier::EnabledDiscoveryMembers
        && let SettingValue::DiscoveryMemberSet(set) = value
        && set.is_empty()
    {
        return Err(empty_member_set_refusal(
            policy,
            surface,
            setting,
            entry.value_domain,
        ));
    }
    if setting == SettingIdentifier::UpdatesArtifactVerificationPolicy
        && let SettingValue::ArtifactVerifierMemberSet(set) = value
        && set.is_empty()
    {
        return Err(empty_member_set_refusal(
            policy,
            surface,
            setting,
            entry.value_domain,
        ));
    }
    Ok(())
}

const fn is_identity_or_publisher_setting(setting: SettingIdentifier) -> bool {
    matches!(
        setting,
        SettingIdentifier::IdentityCustodyMember
            | SettingIdentifier::IdentityDeviceRole
            | SettingIdentifier::IdentityDevicePairingAction
            | SettingIdentifier::IdentityExternalWalletProvider
            | SettingIdentifier::IdentityRecoveryMethod
            | SettingIdentifier::PublisherIssuancePolicy
            | SettingIdentifier::PublisherSeedCustody
            | SettingIdentifier::PublisherProofClassPreference
    )
}

fn composition_refusal(
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    setting: SettingIdentifier,
) -> SettingsCatalogueError {
    refuse(
        policy,
        surface,
        Some(setting),
        None,
        SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
            expected_domain: Some(setting.catalogue_entry().value_domain),
            bound_field: None,
        },
        None,
    )
}

fn cache_only_refusal(
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
    conflicting_setting: SettingIdentifier,
    conflict: CacheOnlyConflictKind,
) -> SettingsCatalogueError {
    refuse(
        policy,
        surface,
        Some(conflicting_setting),
        None,
        SettingsLocalRefusalCause::CacheOnlyModeConflict {
            conflicting_setting,
            conflict,
        },
        None,
    )
}

pub(super) fn check_effective_invariants(
    updates: &BTreeMap<SettingIdentifier, SettingValue>,
    policy: &SettingsAdmissionPolicyContext,
    surface: SettingsSurfaceIdentifier,
) -> Result<(ValidatedStoreRootSet, bool), SettingsCatalogueError> {
    let mut store_root_updates: Vec<(
        platform_paths_port::declaration::StoreRootKind,
        super::interface_values_paths::ValidatedStoreRootPath,
    )> = Vec::new();
    for (setting, value) in updates {
        if let (Some(root_kind), SettingValue::StoreRootPath(path)) =
            (setting.store_root_kind(), value)
        {
            store_root_updates.push((root_kind, path.clone()));
        }
    }

    let effective_roots = if store_root_updates.is_empty() {
        policy.current_store_roots().clone()
    } else if store_root_updates.len() == 1 {
        let mut iter = store_root_updates.into_iter();
        let (root, new_path) = iter.next().ok_or_else(|| {
            composition_refusal(policy, surface, SettingIdentifier::ConfigDirectoryRoot)
        })?;
        policy
            .current_store_roots()
            .with_updated_root(UpdateStoreRootPathParams { root, new_path })?
    } else {
        let mut roots = BTreeMap::new();
        for root in platform_paths_port::declaration::StoreRootKind::ALL {
            roots.insert(root, policy.current_store_roots().get(root).clone());
        }
        for (root, path) in store_root_updates {
            roots.insert(root, path);
        }
        ValidatedStoreRootSet::try_new(
            super::interface_values_paths::ValidatedStoreRootSetConstructorParams {
                path_syntax: policy.path_syntax(),
                roots,
            },
        )?
    };

    let effective_network_profile = if let Some(SettingValue::ChainNetworkProfile(profile)) =
        updates.get(&SettingIdentifier::ChainNetworkProfile)
    {
        *profile
    } else {
        policy.current_network_profile()
    };
    let effective_external_wallet = if let Some(SettingValue::OptionalWalletMember(wallet)) =
        updates.get(&SettingIdentifier::IdentityExternalWalletProvider)
    {
        *wallet
    } else {
        policy.current_external_wallet()
    };
    let effective_publisher_policy = if let Some(SettingValue::PublisherIssuancePolicy(p)) =
        updates.get(&SettingIdentifier::PublisherIssuancePolicy)
    {
        p
    } else {
        policy.current_publisher_issuance_policy()
    };
    let effective_seed_host = if let Some(SettingValue::SeedHostMember(m)) =
        updates.get(&SettingIdentifier::SeedHostMember)
    {
        *m
    } else {
        policy.current_seed_host_member()
    };
    let effective_rqbit_present = if let Some(SettingValue::OptionalEndpointUrl(opt)) =
        updates.get(&SettingIdentifier::SeedHostRqbitHttpEndpoint)
    {
        opt.is_some()
    } else {
        policy.current_rqbit_endpoint_present()
    };
    let effective_instrumentation = if let Some(SettingValue::InstrumentationLevel(level)) =
        updates.get(&SettingIdentifier::PrivacyInstrumentationLevel)
    {
        *level
    } else {
        policy.current_instrumentation_level()
    };
    let effective_trace_target = if let Some(SettingValue::TraceExportTarget(cfg)) =
        updates.get(&SettingIdentifier::DiagnosticsTraceExportTarget)
    {
        cfg.target()
    } else {
        policy.current_trace_export_target()
    };

    if let Some(wallet) = effective_external_wallet
        && !wallet.admits_caip2_namespace(effective_network_profile.caip2_namespace())
    {
        return Err(composition_refusal(
            policy,
            surface,
            SettingIdentifier::IdentityExternalWalletProvider,
        ));
    }

    if !effective_publisher_policy.admits_chain(effective_network_profile.chain_identifier()) {
        return Err(composition_refusal(
            policy,
            surface,
            SettingIdentifier::PublisherIssuancePolicy,
        ));
    }

    let rqbit_compatible = match effective_seed_host {
        SeedHostIdentifier::Owned => !effective_rqbit_present,
        SeedHostIdentifier::Rqbit => effective_rqbit_present,
    };
    if !rqbit_compatible {
        return Err(composition_refusal(
            policy,
            surface,
            SettingIdentifier::SeedHostRqbitHttpEndpoint,
        ));
    }

    let export_active = effective_instrumentation == InstrumentationLevelIdentifier::Export;
    let trace_active = effective_trace_target != TraceExportTargetIdentifier::None;
    if export_active != trace_active {
        let attr_setting = if updates.contains_key(&SettingIdentifier::DiagnosticsTraceExportTarget)
        {
            SettingIdentifier::DiagnosticsTraceExportTarget
        } else {
            SettingIdentifier::PrivacyInstrumentationLevel
        };
        return Err(composition_refusal(policy, surface, attr_setting));
    }

    if let Some(SettingValue::NetworkContractBindings(bindings)) =
        updates.get(&SettingIdentifier::NetworkContractAddressesAndFreezeRoots)
        && bindings.get(effective_network_profile).is_none()
    {
        return Err(composition_refusal(
            policy,
            surface,
            SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
        ));
    }

    let effective_cache_only_mode = if let Some(SettingValue::BooleanToggle(flag)) =
        updates.get(&SettingIdentifier::CacheOnlyMode)
    {
        *flag
    } else {
        policy.current_cache_only_mode()
    };
    let effective_auto_grants = if let Some(SettingValue::BooleanToggle(flag)) =
        updates.get(&SettingIdentifier::AutomaticGrantRequests)
    {
        *flag
    } else {
        policy.current_automatic_grant_requests()
    };
    let effective_prefetch = if let Some(SettingValue::BooleanToggle(flag)) =
        updates.get(&SettingIdentifier::PrefetchCiphertextPendingGrants)
    {
        *flag
    } else {
        policy.current_prefetch_ciphertext()
    };
    let effective_first_finder = if let Some(SettingValue::BooleanToggle(flag)) =
        updates.get(&SettingIdentifier::FirstFinderBootstrapAllowed)
    {
        *flag
    } else {
        policy.current_first_finder_bootstrap()
    };
    let effective_port_mapping = if let Some(SettingValue::FirewallPortMappingPolicy(p)) =
        updates.get(&SettingIdentifier::SeedingPortMappingPolicy)
    {
        *p
    } else {
        policy.current_port_mapping_policy()
    };

    if effective_cache_only_mode {
        if effective_auto_grants {
            return Err(cache_only_refusal(
                policy,
                surface,
                SettingIdentifier::AutomaticGrantRequests,
                CacheOnlyConflictKind::AutomaticGrantRequestsEnabled,
            ));
        }
        if effective_prefetch {
            return Err(cache_only_refusal(
                policy,
                surface,
                SettingIdentifier::PrefetchCiphertextPendingGrants,
                CacheOnlyConflictKind::CiphertextPrefetchEnabled,
            ));
        }
        if effective_first_finder {
            return Err(cache_only_refusal(
                policy,
                surface,
                SettingIdentifier::FirstFinderBootstrapAllowed,
                CacheOnlyConflictKind::NetworkOrChainActivityEnabled,
            ));
        }
        if effective_port_mapping == FirewallPortMappingPolicy::On {
            return Err(cache_only_refusal(
                policy,
                surface,
                SettingIdentifier::SeedingPortMappingPolicy,
                CacheOnlyConflictKind::NetworkOrChainActivityEnabled,
            ));
        }
        if export_active || trace_active {
            let conflicting_setting = if trace_active {
                SettingIdentifier::DiagnosticsTraceExportTarget
            } else {
                SettingIdentifier::PrivacyInstrumentationLevel
            };
            return Err(cache_only_refusal(
                policy,
                surface,
                conflicting_setting,
                CacheOnlyConflictKind::NetworkOrChainActivityEnabled,
            ));
        }
        for &setting in updates.keys() {
            if is_identity_or_publisher_setting(setting) {
                return Err(cache_only_refusal(
                    policy,
                    surface,
                    setting,
                    CacheOnlyConflictKind::IdentityOperationDisallowed,
                ));
            }
        }
    }

    Ok((effective_roots, effective_cache_only_mode))
}
