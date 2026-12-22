//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for port call parameters, ten typed input slot records, [`InstallStageInput`], and [`InstallStagePortPayload`] (zero closed-enum builders, zero `port_substitute`).

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, ReleaseCompatibilitySetConstructorParamsOverrides,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
    build_compatibility_statement_product, build_release_compatibility_set_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment, build_did_document_anchor,
    build_handshake_key_commitment, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{MerkleRoot, build_merkle_root};

use crate::declaration::{
    ArtifactSignatureScheme, ConfigurableEndpointRole, InstallCompositionFormDescriptor,
    InstallConsentFormDescriptor, InstallConsentItem, InstallStagePlanParams, InstallStoreRootKind,
    OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor, RedirectFormDescriptor,
    RedirectScopeKind, RepairFormDescriptor, ServiceFacilityKind, StoreRootLayoutFormDescriptor,
    SupportedPackageManager, TargetCpuArchitecture, TargetOperatingSystem,
    UninstallPreservationPolicy, UpdateFormDescriptor, build_install_composition_form_descriptor,
    build_install_consent_form_descriptor, build_install_stage_plan_params,
    build_onboarding_secret_form_descriptor, build_platform_target_form_descriptor,
    build_repair_form_descriptor, build_store_root_layout_form_descriptor,
    build_update_form_descriptor,
};

use super::interface_inputs::{
    ArtifactBundleInput, CompositionPlanInput, ConsentRecordInput, InstallStageInput,
    InstallStageInvocationEnvelope, InstallStagePortParams, InstallStagePortPayload,
    MIN_RELEASE_SEQUENCE, OnboardingSecretInput, PlatformContextInput, RedirectConfigInput,
    RepairRequestInput, StoreRootLayoutInput, UninstallRequestInput, UpdateManifestInput,
};

const DEFAULT_ARTIFACT_BYTE_LENGTH: u64 = 4_194_304_u64;
const DEFAULT_CONSENT_RECORDED_AT_UNIX_MILLIS: u64 = 1_740_000_000_000_u64;
const DEFAULT_ONBOARDING_SECRET_BYTE_LENGTH: usize = 64_usize;
const DEFAULT_UPDATE_TARGET_RELEASE_SEQUENCE: u64 = 2_u64;

fn default_onboarding_single_use_wrapper() -> SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: DEFAULT_ONBOARDING_SECRET_BYTE_LENGTH,
            },
        }),
        material: None,
    })
}

/// Optional field overrides for [`build_install_stage_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStagePortParamsOverrides {
    /// Optional replacement validated stage plan parameters.
    pub plan_params: Option<InstallStagePlanParams>,
}

/// Builds a valid [`InstallStagePortParams`] using default clean-install plan parameters.
#[must_use]
pub fn build_install_stage_port_params(
    overrides: InstallStagePortParamsOverrides,
) -> InstallStagePortParams {
    InstallStagePortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_install_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_platform_context_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlatformContextInputOverrides {
    /// Optional replacement platform target form descriptor.
    pub form: Option<PlatformTargetFormDescriptor>,
    /// Optional replacement detected package manager set.
    pub detected_package_managers: Option<BTreeSet<SupportedPackageManager>>,
    /// Optional replacement detected service facility set.
    pub detected_service_facilities: Option<BTreeSet<ServiceFacilityKind>>,
    /// Optional replacement privilege elevation availability flag.
    pub elevation_available: Option<bool>,
    /// Optional replacement custody integration availability flag.
    pub custody_integration_available: Option<bool>,
    /// Optional replacement wallet integration availability flag.
    pub wallet_integration_available: Option<bool>,
}

/// Builds a valid [`PlatformContextInput`] aligned with Linux `x86_64`, `SystemdUser`, and `Npm`.
#[must_use]
pub fn build_platform_context_input(
    overrides: PlatformContextInputOverrides,
) -> PlatformContextInput {
    PlatformContextInput {
        form: overrides
            .form
            .unwrap_or_else(|| build_platform_target_form_descriptor(Default::default())),
        detected_package_managers: overrides.detected_package_managers.unwrap_or_else(|| {
            let mut managers = BTreeSet::new();
            managers.insert(SupportedPackageManager::Npm);
            managers
        }),
        detected_service_facilities: overrides.detected_service_facilities.unwrap_or_else(|| {
            let mut facilities = BTreeSet::new();
            facilities.insert(ServiceFacilityKind::SystemdUser);
            facilities
        }),
        elevation_available: overrides.elevation_available.unwrap_or(false),
        custody_integration_available: overrides.custody_integration_available.unwrap_or(true),
        wallet_integration_available: overrides.wallet_integration_available.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_artifact_bundle_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactBundleInputOverrides {
    /// Optional replacement target operating system.
    pub operating_system: Option<TargetOperatingSystem>,
    /// Optional replacement target CPU architecture.
    pub architecture: Option<TargetCpuArchitecture>,
    /// Optional replacement artifact signature verifier.
    pub artifact_verifier: Option<ArtifactSignatureScheme>,
    /// Optional replacement authenticated artifact Merkle root.
    pub artifact_root: Option<MerkleRoot>,
    /// Optional replacement signer key commitment.
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement anti-downgrade release sequence number.
    pub release_sequence: Option<u64>,
    /// Optional replacement declared artifact byte length.
    pub artifact_byte_length: Option<u64>,
}

/// Builds a valid [`ArtifactBundleInput`] for Linux `x86_64` verified by `Sigstore`.
#[must_use]
pub fn build_artifact_bundle_input(overrides: ArtifactBundleInputOverrides) -> ArtifactBundleInput {
    ArtifactBundleInput {
        operating_system: overrides
            .operating_system
            .unwrap_or(TargetOperatingSystem::Linux),
        architecture: overrides
            .architecture
            .unwrap_or(TargetCpuArchitecture::X86_64),
        artifact_verifier: overrides
            .artifact_verifier
            .unwrap_or(ArtifactSignatureScheme::Sigstore),
        artifact_root: overrides
            .artifact_root
            .unwrap_or_else(|| build_merkle_root(Default::default())),
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or_else(|| build_handshake_key_commitment(Default::default())),
        release_sequence: overrides.release_sequence.unwrap_or(MIN_RELEASE_SEQUENCE),
        artifact_byte_length: overrides
            .artifact_byte_length
            .unwrap_or(DEFAULT_ARTIFACT_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_store_root_layout_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StoreRootLayoutInputOverrides {
    /// Optional replacement validated six-store-root layout descriptor.
    pub layout: Option<StoreRootLayoutFormDescriptor>,
    /// Optional replacement pairwise non-coinciding target assignments.
    pub root_target_assignments: Option<BTreeMap<InstallStoreRootKind, InstallStoreRootKind>>,
    /// Optional replacement IPC isolation flag.
    pub ipc_isolated_from_store_roots: Option<bool>,
    /// Optional replacement set of repointed store roots.
    pub repointed_roots: Option<BTreeSet<InstallStoreRootKind>>,
    /// Optional replacement populated-store preservation flag.
    pub preserve_existing_populated_stores: Option<bool>,
}

/// Builds a valid [`StoreRootLayoutInput`] with six distinct store-root assignments and isolated IPC.
#[must_use]
pub fn build_store_root_layout_input(
    overrides: StoreRootLayoutInputOverrides,
) -> StoreRootLayoutInput {
    StoreRootLayoutInput {
        layout: overrides
            .layout
            .unwrap_or_else(|| build_store_root_layout_form_descriptor(Default::default())),
        root_target_assignments: overrides.root_target_assignments.unwrap_or_else(|| {
            InstallStoreRootKind::ALL
                .into_iter()
                .map(|root| (root, root))
                .collect()
        }),
        ipc_isolated_from_store_roots: overrides.ipc_isolated_from_store_roots.unwrap_or(true),
        repointed_roots: overrides.repointed_roots.unwrap_or_default(),
        preserve_existing_populated_stores: overrides
            .preserve_existing_populated_stores
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_consent_record_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsentRecordInputOverrides {
    /// Optional replacement consent form descriptor.
    pub form: Option<InstallConsentFormDescriptor>,
    /// Optional replacement Unix millisecond recording timestamp.
    pub recorded_at_unix_millis: Option<u64>,
    /// Optional replacement chronological consent interaction trace.
    pub interaction_trace: Option<Vec<InstallConsentItem>>,
}

/// Builds a valid [`ConsentRecordInput`] aligned with default `FullNetworked` onboarding consent.
#[must_use]
pub fn build_consent_record_input(overrides: ConsentRecordInputOverrides) -> ConsentRecordInput {
    ConsentRecordInput {
        form: overrides
            .form
            .unwrap_or_else(|| build_install_consent_form_descriptor(Default::default())),
        recorded_at_unix_millis: overrides
            .recorded_at_unix_millis
            .unwrap_or(DEFAULT_CONSENT_RECORDED_AT_UNIX_MILLIS),
        interaction_trace: overrides.interaction_trace.unwrap_or_else(|| {
            vec![
                InstallConsentItem::OsPermissionOrFirewall,
                InstallConsentItem::AutomaticGrantRequests,
                InstallConsentItem::CiphertextPrefetch,
            ]
        }),
    }
}

/// Optional field overrides for [`build_redirect_config_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RedirectConfigInputOverrides {
    /// Optional replacement redirect form descriptor.
    pub form: Option<RedirectFormDescriptor>,
    /// Optional replacement rollback backup-restoration flag.
    pub restore_prior_backup_on_rollback: Option<bool>,
    /// Optional replacement pre-existing custom registry presence flag.
    pub prior_custom_registry_present: Option<bool>,
}

/// Builds a valid [`RedirectConfigInput`] accepting reversible user-scoped `Npm` redirect with backup.
#[must_use]
pub fn build_redirect_config_input(overrides: RedirectConfigInputOverrides) -> RedirectConfigInput {
    RedirectConfigInput {
        form: overrides
            .form
            .unwrap_or(RedirectFormDescriptor::AcceptedWithBackup {
                package_manager: SupportedPackageManager::Npm,
                scope: RedirectScopeKind::User,
            }),
        restore_prior_backup_on_rollback: overrides
            .restore_prior_backup_on_rollback
            .unwrap_or(true),
        prior_custom_registry_present: overrides.prior_custom_registry_present.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_composition_plan_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompositionPlanInputOverrides {
    /// Optional replacement composition form descriptor.
    pub form: Option<InstallCompositionFormDescriptor>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement configured default endpoint roles.
    pub default_endpoints_configured: Option<BTreeSet<ConfigurableEndpointRole>>,
    /// Optional replacement endpoint replaceability flag.
    pub allow_endpoint_replacement: Option<bool>,
}

/// Builds a valid pure post-quantum [`CompositionPlanInput`] configuring all four replaceable default endpoints.
#[must_use]
pub fn build_composition_plan_input(
    overrides: CompositionPlanInputOverrides,
) -> CompositionPlanInput {
    CompositionPlanInput {
        form: overrides
            .form
            .unwrap_or_else(|| build_install_composition_form_descriptor(Default::default())),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(|| build_compatibility_statement_product(Default::default())),
        release_compatibility_set: overrides.release_compatibility_set.unwrap_or_else(|| {
            build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    view: None,
                },
            )
        }),
        default_endpoints_configured: overrides
            .default_endpoints_configured
            .unwrap_or_else(|| ConfigurableEndpointRole::ALL.into_iter().collect()),
        allow_endpoint_replacement: overrides.allow_endpoint_replacement.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_onboarding_secret_input`].
#[derive(Default)]
pub struct OnboardingSecretInputOverrides {
    /// Optional replacement onboarding secret form descriptor.
    pub form: Option<OnboardingSecretFormDescriptor>,
    /// Optional replacement move-only single-use secret wrapper.
    pub secret_material: Option<SingleUseWrapper>,
    /// Optional replacement post-quantum identity anchor (`Some(None)` clears, `Some(Some(anchor))` sets).
    pub identity_anchor_commitment: Option<Option<PqKeyCommitment>>,
    /// Optional replacement DID document anchor (`Some(None)` clears, `Some(Some(anchor))` sets).
    pub did_document_anchor: Option<Option<DidDocumentAnchor>>,
}

/// Builds a valid move-only [`OnboardingSecretInput`] holding a custody-protected single-use `IdentitySigningKey`.
#[must_use]
pub fn build_onboarding_secret_input(
    overrides: OnboardingSecretInputOverrides,
) -> OnboardingSecretInput {
    OnboardingSecretInput {
        form: overrides
            .form
            .unwrap_or_else(|| build_onboarding_secret_form_descriptor(Default::default())),
        secret_material: overrides
            .secret_material
            .unwrap_or_else(default_onboarding_single_use_wrapper),
        identity_anchor_commitment: overrides
            .identity_anchor_commitment
            .unwrap_or_else(|| Some(build_pq_key_commitment(Default::default()))),
        did_document_anchor: overrides
            .did_document_anchor
            .unwrap_or_else(|| Some(build_did_document_anchor(Default::default()))),
    }
}

/// Optional field overrides for [`build_update_manifest_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdateManifestInputOverrides {
    /// Optional replacement update form descriptor.
    pub form: Option<UpdateFormDescriptor>,
    /// Optional replacement target release sequence number.
    pub target_release_sequence: Option<u64>,
    /// Optional replacement previous release sequence number.
    pub previous_release_sequence: Option<u64>,
    /// Optional replacement previous release artifact Merkle root.
    pub previous_artifact_root: Option<MerkleRoot>,
    /// Optional replacement active durable-job presence flag.
    pub active_durable_jobs_present: Option<bool>,
}

/// Builds a valid [`UpdateManifestInput`] advancing release sequence `1 -> 2` with forward additive migration.
#[must_use]
pub fn build_update_manifest_input(overrides: UpdateManifestInputOverrides) -> UpdateManifestInput {
    UpdateManifestInput {
        form: overrides
            .form
            .unwrap_or_else(|| build_update_form_descriptor(Default::default())),
        target_release_sequence: overrides
            .target_release_sequence
            .unwrap_or(DEFAULT_UPDATE_TARGET_RELEASE_SEQUENCE),
        previous_release_sequence: overrides
            .previous_release_sequence
            .unwrap_or(MIN_RELEASE_SEQUENCE),
        previous_artifact_root: overrides
            .previous_artifact_root
            .unwrap_or_else(|| build_merkle_root(Default::default())),
        active_durable_jobs_present: overrides.active_durable_jobs_present.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_repair_request_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RepairRequestInputOverrides {
    /// Optional replacement repair form descriptor.
    pub form: Option<RepairFormDescriptor>,
    /// Optional replacement user-state preservation flag.
    pub preserve_user_state: Option<bool>,
    /// Optional replacement post-repair active-health verification flag.
    pub verify_active_health_after_repair: Option<bool>,
}

/// Builds a valid state-preserving [`RepairRequestInput`] verifying active readiness after repair.
#[must_use]
pub fn build_repair_request_input(overrides: RepairRequestInputOverrides) -> RepairRequestInput {
    RepairRequestInput {
        form: overrides
            .form
            .unwrap_or_else(|| build_repair_form_descriptor(Default::default())),
        preserve_user_state: overrides.preserve_user_state.unwrap_or(true),
        verify_active_health_after_repair: overrides
            .verify_active_health_after_repair
            .unwrap_or(true),
    }
}

/// Optional field overrides for [`build_uninstall_request_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UninstallRequestInputOverrides {
    /// Optional replacement user-state preservation policy.
    pub preservation_policy: Option<UninstallPreservationPolicy>,
    /// Optional replacement explicit removal confirmation flag.
    pub explicit_removal_confirmed: Option<bool>,
    /// Optional replacement package-manager restoration flag.
    pub restore_package_manager_config: Option<bool>,
    /// Optional replacement owned-service removal flag.
    pub remove_owned_services: Option<bool>,
}

/// Builds a valid default state-preserving [`UninstallRequestInput`].
#[must_use]
pub fn build_uninstall_request_input(
    overrides: UninstallRequestInputOverrides,
) -> UninstallRequestInput {
    UninstallRequestInput {
        preservation_policy: overrides
            .preservation_policy
            .unwrap_or(UninstallPreservationPolicy::PreserveUserStateDefault),
        explicit_removal_confirmed: overrides.explicit_removal_confirmed.unwrap_or(false),
        restore_package_manager_config: overrides.restore_package_manager_config.unwrap_or(true),
        remove_owned_services: overrides.remove_owned_services.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_install_stage_input`].
#[derive(Default)]
pub struct InstallStageInputOverrides {
    /// Optional replacement mandatory platform context slot.
    pub platform_context: Option<PlatformContextInput>,
    /// Optional replacement artifact bundle slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub artifact_bundle: Option<Option<ArtifactBundleInput>>,
    /// Optional replacement store-root layout slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub store_root_layout: Option<Option<StoreRootLayoutInput>>,
    /// Optional replacement consent record slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub consent_record: Option<Option<ConsentRecordInput>>,
    /// Optional replacement redirect config slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub redirect_config: Option<Option<RedirectConfigInput>>,
    /// Optional replacement composition plan slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub composition_plan: Option<Option<CompositionPlanInput>>,
    /// Optional replacement onboarding secret slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub onboarding_secret: Option<Option<OnboardingSecretInput>>,
    /// Optional replacement update manifest slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub update_manifest: Option<Option<UpdateManifestInput>>,
    /// Optional replacement repair request slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub repair_request: Option<Option<RepairRequestInput>>,
    /// Optional replacement uninstall request slot (`Some(None)` clears, `Some(Some(v))` sets).
    pub uninstall_request: Option<Option<UninstallRequestInput>>,
}

/// Builds a valid move-only [`InstallStageInput`] populated for a clean `FullNetworked` install.
#[must_use]
pub fn build_install_stage_input(overrides: InstallStageInputOverrides) -> InstallStageInput {
    InstallStageInput {
        platform_context: overrides
            .platform_context
            .unwrap_or_else(|| build_platform_context_input(Default::default())),
        artifact_bundle: overrides
            .artifact_bundle
            .unwrap_or_else(|| Some(build_artifact_bundle_input(Default::default()))),
        store_root_layout: overrides
            .store_root_layout
            .unwrap_or_else(|| Some(build_store_root_layout_input(Default::default()))),
        consent_record: overrides
            .consent_record
            .unwrap_or_else(|| Some(build_consent_record_input(Default::default()))),
        redirect_config: overrides
            .redirect_config
            .unwrap_or_else(|| Some(build_redirect_config_input(Default::default()))),
        composition_plan: overrides
            .composition_plan
            .unwrap_or_else(|| Some(build_composition_plan_input(Default::default()))),
        onboarding_secret: overrides
            .onboarding_secret
            .unwrap_or_else(|| Some(build_onboarding_secret_input(Default::default()))),
        update_manifest: overrides.update_manifest.unwrap_or(None),
        repair_request: overrides.repair_request.unwrap_or(None),
        uninstall_request: overrides.uninstall_request.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_install_stage_port_payload`].
#[derive(Default)]
pub struct InstallStagePortPayloadOverrides {
    /// Optional replacement narrowed non-`SagaRun` execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement reclaimed fencing token (`Some(None)` clears, `Some(Some(token))` sets).
    pub reclaimed_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement move-only invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: Option<InstallStageInvocationEnvelope>,
}

/// Builds a valid move-only [`InstallStagePortPayload`] with a `Fresh` clean-install invocation envelope.
#[must_use]
pub fn build_install_stage_port_payload(
    overrides: InstallStagePortPayloadOverrides,
) -> InstallStagePortPayload {
    InstallStagePortPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        reclaimed_fencing_token: overrides.reclaimed_fencing_token.unwrap_or(None),
        envelope: overrides.envelope.unwrap_or_else(|| {
            InstallStageInvocationEnvelope::Fresh(Box::new(build_install_stage_input(
                Default::default(),
            )))
        }),
    }
}
