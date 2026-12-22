//! Canonical accepted producer-contract and consumer-contract fixture matrices supporting [`super::mock`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::acceptance::{
    InstallStageAcceptancePlanParams, InstallStageAcceptancePlanParamsOverrides,
    build_install_stage_acceptance_plan_params,
};
use crate::declaration::{
    FirstRunClosureDisclosure, IdentityOnboardingMode, InstallConsentFormDescriptorOverrides,
    InstallConsentItem, InstallControlSurface, InstallOperatingMode, InstallOperationKind,
    InstallStageIdentifier, InstallStageInputSlot, InstallStagePlanParamsOverrides,
    InstallStoreRootKind, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, OnboardingEntrySurface,
    RedirectConsentDecision, RedirectFormDescriptor, RedirectScopeKind, RepairComponentKind,
    RepairFormDescriptorOverrides, SupportedPackageManager, SwarmClientProvisioningMode,
    TargetOperatingSystem, UninstallPreservationPolicy, build_install_consent_form_descriptor,
    build_install_stage_plan_params, build_repair_form_descriptor,
};
use crate::error::{
    InstallStageRefusalDetail, UnconsumedInstallStageInputEntry, UnconsumedInstallStageInputs,
};
use crate::port::{
    ArtifactBundleInputOverrides, ConsentRecordInput, ConsentRecordInputOverrides,
    InstallStageInput, InstallStageInputOverrides, InstallStageInvocationEnvelope,
    InstallStagePortPayload, InstallStagePortPayloadOverrides, MAX_CONSENT_INTERACTION_TRACE_LEN,
    MAX_INSTALL_ARTIFACT_BYTES, MIN_RELEASE_SEQUENCE, OnboardingSecretInputOverrides,
    RedirectConfigInputOverrides, RepairRequestInputOverrides, StoreRootLayoutInputOverrides,
    UninstallRequestInputOverrides, build_artifact_bundle_input, build_composition_plan_input,
    build_consent_record_input, build_install_stage_input, build_install_stage_port_payload,
    build_onboarding_secret_input, build_redirect_config_input, build_repair_request_input,
    build_store_root_layout_input, build_uninstall_request_input, build_update_manifest_input,
};

use super::interface_contract::{
    InstallStageConsumerAcceptedCase, InstallStageConsumerRefusalCase,
    InstallStageProducerContractCase,
};

const ONBOARDING_SECRET_64_BYTES: usize = 64_usize;
const MISMATCHED_SECRET_32_BYTES: usize = 32_usize;

pub(super) fn onboarding_single_use_wrapper(declared_byte_length: usize) -> SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            },
        }),
        material: None,
    })
}

pub(super) fn expected_unconsumed_onboarding_secret(
    declared_byte_length: usize,
) -> UnconsumedInstallStageInputs {
    UnconsumedInstallStageInputs::single(UnconsumedInstallStageInputEntry {
        slot: InstallStageInputSlot::OnboardingSecret,
        input: onboarding_single_use_wrapper(declared_byte_length),
    })
}

fn full_networked_consent(redirect_decision: RedirectConsentDecision) -> ConsentRecordInput {
    let mut item_decisions = BTreeMap::new();
    let _ = item_decisions.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::PackageManagerRedirect,
        redirect_decision,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::AutomaticGrantRequests,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::CiphertextPrefetch,
        RedirectConsentDecision::Declined,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::CustodyUserPresence,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::RecoveryConfirmation,
        RedirectConsentDecision::Accepted,
    );
    build_consent_record_input(ConsentRecordInputOverrides {
        form: Some(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::FullNetworked),
                item_decisions: Some(item_decisions),
                closure_disclosure: Some(
                    FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling,
                ),
            },
        )),
        recorded_at_unix_millis: None,
        interaction_trace: None,
    })
}

fn cache_only_consent(interaction_trace: Option<Vec<InstallConsentItem>>) -> ConsentRecordInput {
    let mut item_decisions = BTreeMap::new();
    let _ = item_decisions.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::PackageManagerRedirect,
        RedirectConsentDecision::Declined,
    );
    build_consent_record_input(ConsentRecordInputOverrides {
        form: Some(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::CacheOnly),
                item_decisions: Some(item_decisions),
                closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
            },
        )),
        recorded_at_unix_millis: None,
        interaction_trace,
    })
}

fn plan_with_stage(
    stage_overrides: InstallStagePlanParamsOverrides,
) -> InstallStageAcceptancePlanParams {
    build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
        stage_params: Some(build_install_stage_plan_params(stage_overrides)),
        wired_inner_families: None,
        finality_ordering: None,
    })
}

fn fresh_payload(input: InstallStageInput) -> InstallStagePortPayload {
    build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        idempotency_key: None,
        reclaimed_fencing_token: None,
        envelope: Some(InstallStageInvocationEnvelope::Fresh(Box::new(input))),
    })
}

pub(super) fn default_admitted_clean_install_payload() -> InstallStagePortPayload {
    fresh_payload(build_install_stage_input(InstallStageInputOverrides {
        consent_record: Some(Some(full_networked_consent(
            RedirectConsentDecision::Accepted,
        ))),
        ..Default::default()
    }))
}

pub(super) fn canonical_producer_contract_cases() -> Vec<InstallStageProducerContractCase> {
    let clean_full = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            control_surface: Some(InstallControlSurface::Cli),
            operation: Some(InstallOperationKind::CleanInstall),
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            swarm_provisioning: Some(SwarmClientProvisioningMode::OwnedDefault),
            identity_onboarding: Some(IdentityOnboardingMode::CreateNewIdentity),
            ..Default::default()
        }),
        payload: default_admitted_clean_install_payload(),
    };

    let clean_cache_only = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
            control_surface: Some(InstallControlSurface::DesktopTauri),
            operation: Some(InstallOperationKind::CleanInstall),
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            swarm_provisioning: Some(SwarmClientProvisioningMode::OwnedDefault),
            identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            consent_record: Some(Some(cache_only_consent(None))),
            redirect_config: Some(Some(build_redirect_config_input(
                RedirectConfigInputOverrides {
                    form: Some(RedirectFormDescriptor::DeclinedNoMutation),
                    ..Default::default()
                },
            ))),
            onboarding_secret: Some(None),
            ..Default::default()
        })),
    };

    let reinstall = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
            control_surface: Some(InstallControlSurface::VsCodeExtension),
            operation: Some(InstallOperationKind::IdempotentReinstall),
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            swarm_provisioning: Some(SwarmClientProvisioningMode::OptionalThirdPartyDelegated),
            identity_onboarding: Some(IdentityOnboardingMode::ImportExistingIdentity),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            consent_record: Some(Some(full_networked_consent(
                RedirectConsentDecision::Declined,
            ))),
            redirect_config: Some(Some(build_redirect_config_input(
                RedirectConfigInputOverrides {
                    form: Some(RedirectFormDescriptor::DeclinedNoMutation),
                    ..Default::default()
                },
            ))),
            onboarding_secret: Some(None),
            ..Default::default()
        })),
    };

    let resume_interrupted = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            control_surface: Some(InstallControlSurface::DaemonIpc),
            operation: Some(InstallOperationKind::ResumeInterrupted),
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            ..Default::default()
        }),
        payload: default_admitted_clean_install_payload(),
    };

    let store_migration = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
            control_surface: Some(InstallControlSurface::Cli),
            operation: Some(InstallOperationKind::StoreRootMigration),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(None),
            store_root_layout: Some(Some(build_store_root_layout_input(
                StoreRootLayoutInputOverrides {
                    repointed_roots: Some(BTreeSet::from([InstallStoreRootKind::PlaintextCas])),
                    ..Default::default()
                },
            ))),
            consent_record: Some(None),
            redirect_config: Some(None),
            composition_plan: Some(None),
            onboarding_secret: Some(None),
            ..Default::default()
        })),
    };

    let repair = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            control_surface: Some(InstallControlSurface::DesktopTauri),
            operation: Some(InstallOperationKind::Repair),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(None),
            store_root_layout: Some(None),
            consent_record: Some(None),
            redirect_config: Some(None),
            composition_plan: Some(None),
            onboarding_secret: Some(None),
            repair_request: Some(Some(build_repair_request_input(
                RepairRequestInputOverrides {
                    form: Some(build_repair_form_descriptor(
                        RepairFormDescriptorOverrides {
                            target_components: Some(BTreeSet::from([
                                RepairComponentKind::ServiceRegistration,
                            ])),
                            invoking_surface: Some(InstallControlSurface::DesktopTauri),
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
    };

    let signed_update = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
            control_surface: Some(InstallControlSurface::DaemonIpc),
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(Some(build_artifact_bundle_input(Default::default()))),
            store_root_layout: Some(None),
            consent_record: Some(None),
            redirect_config: Some(None),
            composition_plan: Some(Some(build_composition_plan_input(Default::default()))),
            onboarding_secret: Some(None),
            update_manifest: Some(Some(build_update_manifest_input(Default::default()))),
            ..Default::default()
        })),
    };

    let uninstall = InstallStageProducerContractCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            control_surface: Some(InstallControlSurface::Cli),
            operation: Some(InstallOperationKind::StatePreservingUninstall),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(None),
            store_root_layout: Some(None),
            consent_record: Some(None),
            redirect_config: Some(None),
            composition_plan: Some(None),
            onboarding_secret: Some(None),
            uninstall_request: Some(Some(build_uninstall_request_input(
                UninstallRequestInputOverrides {
                    preservation_policy: Some(
                        UninstallPreservationPolicy::PreserveUserStateDefault,
                    ),
                    explicit_removal_confirmed: Some(false),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
    };

    vec![
        clean_full,
        clean_cache_only,
        reinstall,
        resume_interrupted,
        store_migration,
        repair,
        signed_update,
        uninstall,
    ]
}

pub(super) fn canonical_consumer_accepted_cases() -> Vec<InstallStageConsumerAcceptedCase> {
    let at_min_bounds = InstallStageConsumerAcceptedCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
            control_surface: Some(InstallControlSurface::Cli),
            operation: Some(InstallOperationKind::CleanInstall),
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            active_probe_timeout_millis: Some(MIN_ACTIVE_PROBE_TIMEOUT_MILLIS),
            checkpoint_lease_ttl_millis: Some(MIN_CHECKPOINT_LEASE_TTL_MILLIS),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(Some(build_artifact_bundle_input(
                ArtifactBundleInputOverrides {
                    release_sequence: Some(MIN_RELEASE_SEQUENCE),
                    artifact_byte_length: Some(1_u64),
                    ..Default::default()
                },
            ))),
            consent_record: Some(Some(full_networked_consent(
                RedirectConsentDecision::Accepted,
            ))),
            redirect_config: Some(Some(build_redirect_config_input(
                RedirectConfigInputOverrides {
                    form: Some(RedirectFormDescriptor::AcceptedWithBackup {
                        package_manager: SupportedPackageManager::Npm,
                        scope: RedirectScopeKind::User,
                    }),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
    };

    let at_max_bounds = InstallStageConsumerAcceptedCase {
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            entry_surface: Some(OnboardingEntrySurface::NpmBootstrap),
            control_surface: Some(InstallControlSurface::DaemonIpc),
            operation: Some(InstallOperationKind::CleanInstall),
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
            active_probe_timeout_millis: Some(MAX_ACTIVE_PROBE_TIMEOUT_MILLIS),
            checkpoint_lease_ttl_millis: Some(MAX_CHECKPOINT_LEASE_TTL_MILLIS),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(Some(build_artifact_bundle_input(
                ArtifactBundleInputOverrides {
                    artifact_byte_length: Some(MAX_INSTALL_ARTIFACT_BYTES),
                    ..Default::default()
                },
            ))),
            consent_record: Some(Some(cache_only_consent(Some(vec![
                InstallConsentItem::OsPermissionOrFirewall;
                MAX_CONSENT_INTERACTION_TRACE_LEN
            ])))),
            redirect_config: Some(Some(build_redirect_config_input(
                RedirectConfigInputOverrides {
                    form: Some(RedirectFormDescriptor::DeclinedNoMutation),
                    ..Default::default()
                },
            ))),
            onboarding_secret: Some(None),
            ..Default::default()
        })),
    };

    vec![at_min_bounds, at_max_bounds]
}

pub(super) fn default_consumer_refusal_case() -> InstallStageConsumerRefusalCase {
    InstallStageConsumerRefusalCase {
        identifier: InstallStageIdentifier::Coordinator,
        acceptance_plan_params: build_install_stage_acceptance_plan_params(Default::default()),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(Some(build_artifact_bundle_input(
                ArtifactBundleInputOverrides {
                    operating_system: Some(TargetOperatingSystem::MacOs),
                    ..Default::default()
                },
            ))),
            consent_record: Some(Some(full_networked_consent(
                RedirectConsentDecision::Accepted,
            ))),
            ..Default::default()
        })),
        expected_refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::ArtifactBundle,
        }),
        expected_unconsumed_inputs: expected_unconsumed_onboarding_secret(
            ONBOARDING_SECRET_64_BYTES,
        ),
    }
}

pub(super) fn canonical_consumer_refusal_cases() -> Vec<InstallStageConsumerRefusalCase> {
    let unaccepted_descriptor = default_consumer_refusal_case();

    let wrapper_form_mismatch = InstallStageConsumerRefusalCase {
        identifier: InstallStageIdentifier::Coordinator,
        acceptance_plan_params: build_install_stage_acceptance_plan_params(Default::default()),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            consent_record: Some(Some(full_networked_consent(
                RedirectConsentDecision::Accepted,
            ))),
            onboarding_secret: Some(Some(build_onboarding_secret_input(
                OnboardingSecretInputOverrides {
                    secret_material: Some(onboarding_single_use_wrapper(
                        MISMATCHED_SECRET_32_BYTES,
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
        expected_refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::OnboardingSecret,
        }),
        expected_unconsumed_inputs: expected_unconsumed_onboarding_secret(
            MISMATCHED_SECRET_32_BYTES,
        ),
    };

    let cache_only_secret_refusal = InstallStageConsumerRefusalCase {
        identifier: InstallStageIdentifier::Coordinator,
        acceptance_plan_params: plan_with_stage(InstallStagePlanParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
            ..Default::default()
        }),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            consent_record: Some(Some(cache_only_consent(None))),
            redirect_config: Some(Some(build_redirect_config_input(
                RedirectConfigInputOverrides {
                    form: Some(RedirectFormDescriptor::DeclinedNoMutation),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })),
        expected_refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::OnboardingSecret,
        }),
        expected_unconsumed_inputs: expected_unconsumed_onboarding_secret(
            ONBOARDING_SECRET_64_BYTES,
        ),
    };

    let out_of_bound_runtime_payload = InstallStageConsumerRefusalCase {
        identifier: InstallStageIdentifier::Coordinator,
        acceptance_plan_params: build_install_stage_acceptance_plan_params(Default::default()),
        payload: fresh_payload(build_install_stage_input(InstallStageInputOverrides {
            artifact_bundle: Some(Some(build_artifact_bundle_input(
                ArtifactBundleInputOverrides {
                    release_sequence: Some(0_u64),
                    artifact_byte_length: Some(MAX_INSTALL_ARTIFACT_BYTES.saturating_add(1_u64)),
                    ..Default::default()
                },
            ))),
            consent_record: Some(Some(full_networked_consent(
                RedirectConsentDecision::Accepted,
            ))),
            ..Default::default()
        })),
        expected_refusal_detail: None,
        expected_unconsumed_inputs: expected_unconsumed_onboarding_secret(
            ONBOARDING_SECRET_64_BYTES,
        ),
    };

    vec![
        unaccepted_descriptor,
        wrapper_form_mismatch,
        cache_only_secret_refusal,
        out_of_bound_runtime_payload,
    ]
}
