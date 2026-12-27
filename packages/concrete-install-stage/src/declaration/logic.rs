//! Static coordinator declaration, per-operation finality projection, settings-backed plan-parameter derivation, and pre-run form-descriptor admission for [`super`].

use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallCheckpointKind, InstallOperatingMode, InstallOperationKind,
    InstallStageCrashRepetitionBehavior, InstallStageFinalityMode, InstallStageInnerFamilyKind,
    InstallStageInputSlot, InstallStageMemberDeclaration,
    InstallStageMemberDeclarationConstructorParams, InstallStageOutputSlot, InstallStagePlanParams,
    InstallStagePlanParamsConstructorParams, InstallStageSlotRelation, InstallStoreRootKind,
    StorePermissionScope,
};

use crate::settings::{ServiceElevationPolicy, Settings};

use super::interface::{
    COORDINATOR_ENCODING_VERSION, COORDINATOR_MEMBER_ID, COORDINATOR_OUTPUT_INHERITANCE,
    CoordinatorAdmissionCheckReturn, CoordinatorAdmissionContext, CoordinatorDeclarationError,
    CoordinatorDeclarationReturn, CoordinatorPlanParamsReturn, CoordinatorPlanRequest,
};

/// Constructs the validated static [`InstallStageMemberDeclaration`] for [`COORDINATOR_MEMBER_ID`] (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-02, SI-15, IC-01, IC-04, IC-07, BRANCH-COORDINATOR-DECLARATION-STATIC
/// // Contract: coordinator_member_declaration returns the validated static Coordinator declaration covering all 10 input slots, 6 output slots, 12 output-inheritance links, 9 slot relations, 32 inner families, 7 operations, 9 checkpoints, and Compensable lease-fenced finality.
/// // Arrange: static coordinator cardinality constants.
/// // Act: call coordinator_member_declaration().
/// // Assert: returns Ok with matching member_id, slot/family/operation/checkpoint counts, and Compensable post-effect refusal flags.
/// use concrete_install_stage::declaration::{
///     COORDINATOR_CHECKPOINT_COUNT, COORDINATOR_INNER_FAMILY_COUNT, COORDINATOR_INPUT_SLOT_COUNT,
///     COORDINATOR_MEMBER_ID, COORDINATOR_OPERATION_COUNT, COORDINATOR_OUTPUT_INHERITANCE,
///     COORDINATOR_OUTPUT_SLOT_COUNT, COORDINATOR_SLOT_RELATION_COUNT,
///     CoordinatorDeclarationError, coordinator_member_declaration,
/// };
/// use install_stage_port::declaration::{
///     InstallStageCrashRepetitionBehavior, InstallStageFinalityMode,
/// };
///
/// // Arrange
/// let expected_inheritance_len = COORDINATOR_OUTPUT_INHERITANCE.len();
///
/// // Act
/// let declaration = coordinator_member_declaration()?;
///
/// // Assert
/// assert_eq!(declaration.member_id(), COORDINATOR_MEMBER_ID);
/// assert_eq!(declaration.accepted_input_slots().len(), COORDINATOR_INPUT_SLOT_COUNT);
/// assert_eq!(declaration.emitted_output_slots().len(), COORDINATOR_OUTPUT_SLOT_COUNT);
/// assert_eq!(declaration.output_inheritance().len(), expected_inheritance_len);
/// assert_eq!(declaration.cross_slot_relations().len(), COORDINATOR_SLOT_RELATION_COUNT);
/// assert_eq!(declaration.inner_families().len(), COORDINATOR_INNER_FAMILY_COUNT);
/// assert_eq!(declaration.admitted_operations().len(), COORDINATOR_OPERATION_COUNT);
/// assert_eq!(declaration.admitted_checkpoints().len(), COORDINATOR_CHECKPOINT_COUNT);
/// assert_eq!(declaration.finality_mode(), InstallStageFinalityMode::Compensable);
/// assert_eq!(
///     declaration.crash_repetition(),
///     InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay
/// );
/// assert!(declaration.performs_irreversible_effect());
/// assert!(declaration.declares_idempotent_compensation());
/// assert!(declaration.declares_idempotent_finalizer());
/// assert!(declaration.can_refuse_after_admission());
/// assert!(declaration.refusal_can_follow_own_effect());
/// # Ok::<(), CoordinatorDeclarationError>(())
/// ```
pub fn coordinator_member_declaration() -> CoordinatorDeclarationReturn {
    InstallStageMemberDeclaration::try_new(InstallStageMemberDeclarationConstructorParams {
        member_id: COORDINATOR_MEMBER_ID,
        encoding_version: COORDINATOR_ENCODING_VERSION,
        accepted_input_slots: InstallStageInputSlot::ALL.into_iter().collect(),
        emitted_output_slots: InstallStageOutputSlot::ALL.into_iter().collect(),
        output_inheritance: COORDINATOR_OUTPUT_INHERITANCE.into_iter().collect(),
        cross_slot_relations: InstallStageSlotRelation::ALL.into_iter().collect(),
        inner_families: InstallStageInnerFamilyKind::ALL.into_iter().collect(),
        admitted_operations: InstallOperationKind::ALL.into_iter().collect(),
        admitted_checkpoints: InstallCheckpointKind::ALL.into_iter().collect(),
        performs_irreversible_effect: true,
        finality_mode: InstallStageFinalityMode::Compensable,
        declares_idempotent_compensation: true,
        declares_idempotent_finalizer: true,
        crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
        can_refuse_after_admission: true,
        refusal_can_follow_own_effect: true,
    })
    .map_err(CoordinatorDeclarationError::Declaration)
}

/// Projects each [`InstallOperationKind`] onto its default [`InstallStageFinalityMode`] (`SI-08`, `SI-14` to `SI-18`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: SI-08, SI-14, SI-15, SI-16, SI-17, SI-18, IC-07, BRANCH-FINALITY-FOR-OPERATION-COMPENSABLE, BRANCH-FINALITY-FOR-OPERATION-RESUMABLE
/// // Contract: coordinator_default_finality_for_operation returns Compensable for operations requiring pre-change backup/rollback and Resumable for checkpoint-resumable operations.
/// // Arrange: CleanInstall (compensable-required) and Repair (checkpoint-resumable).
/// // Act: evaluate coordinator_default_finality_for_operation on both operations.
/// // Assert: CleanInstall projects to Compensable and Repair projects to Resumable.
/// use concrete_install_stage::declaration::coordinator_default_finality_for_operation;
/// use install_stage_port::declaration::{InstallOperationKind, InstallStageFinalityMode};
///
/// // Arrange
/// let clean = InstallOperationKind::CleanInstall;
/// let repair = InstallOperationKind::Repair;
///
/// // Act
/// let clean_finality = coordinator_default_finality_for_operation(clean);
/// let repair_finality = coordinator_default_finality_for_operation(repair);
///
/// // Assert
/// assert_eq!(clean_finality, InstallStageFinalityMode::Compensable);
/// assert_eq!(repair_finality, InstallStageFinalityMode::Resumable);
/// ```
#[must_use]
pub const fn coordinator_default_finality_for_operation(
    operation: InstallOperationKind,
) -> InstallStageFinalityMode {
    if operation.requires_compensable_finality() {
        InstallStageFinalityMode::Compensable
    } else {
        InstallStageFinalityMode::Resumable
    }
}

/// Derives validated [`InstallStagePlanParams`] from [`Settings`] and [`CoordinatorPlanRequest`] (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-01, SI-02, SI-08, SI-11, SI-15, SI-19, SI-20, IC-01, IC-07, BRANCH-PLAN-PARAMS-VALID, BRANCH-PLAN-PARAMS-FINALITY-REFUSED
/// // Contract: coordinator_plan_params_for_settings derives coherent CacheOnly plan parameters preserving settings bounds while refusing Resumable finality on compensable-required operations.
/// // Arrange: baseline Settings::defaults(), a valid CacheOnly Repair request, and an invalid Resumable CleanInstall request.
/// // Act: invoke coordinator_plan_params_for_settings on both requests.
/// // Assert: the CacheOnly Repair request succeeds with DisabledCacheOnly and Resumable finality, while Resumable CleanInstall fails closed with OperationRequiresCompensableFinality.
/// use concrete_install_stage::declaration::{
///     CoordinatorDeclarationError, CoordinatorPlanRequest, coordinator_plan_params_for_settings,
/// };
/// use concrete_install_stage::settings::Settings;
/// use install_stage_port::declaration::{
///     IdentityOnboardingMode, InstallControlSurface, InstallOperatingMode, InstallOperationKind,
///     InstallStageDeclarationError, InstallStageFinalityMode, OnboardingEntrySurface,
/// };
///
/// // Arrange
/// let settings = Settings::defaults();
/// let valid_req = CoordinatorPlanRequest {
///     entry_surface: OnboardingEntrySurface::NpmBootstrap,
///     control_surface: InstallControlSurface::Cli,
///     operation: InstallOperationKind::Repair,
///     finality_override: None,
///     operating_mode_override: Some(InstallOperatingMode::CacheOnly),
///     swarm_provisioning_override: None,
///     identity_onboarding_override: None,
/// };
/// let refused_req = CoordinatorPlanRequest {
///     operation: InstallOperationKind::CleanInstall,
///     finality_override: Some(InstallStageFinalityMode::Resumable),
///     operating_mode_override: None,
///     ..valid_req
/// };
///
/// // Act
/// let admitted = coordinator_plan_params_for_settings(&settings, valid_req)?;
/// let refused = coordinator_plan_params_for_settings(&settings, refused_req);
///
/// // Assert
/// assert_eq!(admitted.operating_mode(), InstallOperatingMode::CacheOnly);
/// assert_eq!(admitted.identity_onboarding(), IdentityOnboardingMode::DisabledCacheOnly);
/// assert_eq!(admitted.finality_mode(), InstallStageFinalityMode::Resumable);
/// assert_eq!(
///     admitted.active_probe_timeout_millis(),
///     settings.active_probe_timeout_millis()
/// );
/// assert_eq!(
///     admitted.checkpoint_lease_ttl_millis(),
///     settings.checkpoint_lease_ttl_millis()
/// );
/// assert_eq!(
///     refused,
///     Err(CoordinatorDeclarationError::Declaration(
///         InstallStageDeclarationError::OperationRequiresCompensableFinality {
///             operation: InstallOperationKind::CleanInstall,
///             finality_mode: InstallStageFinalityMode::Resumable,
///         }
///     ))
/// );
/// # Ok::<(), CoordinatorDeclarationError>(())
/// ```
pub fn coordinator_plan_params_for_settings(
    settings: &Settings,
    request: CoordinatorPlanRequest,
) -> CoordinatorPlanParamsReturn {
    let operating_mode = request
        .operating_mode_override
        .unwrap_or_else(|| settings.default_operating_mode());
    let swarm_provisioning = request
        .swarm_provisioning_override
        .unwrap_or_else(|| settings.default_swarm_provisioning());
    let identity_onboarding = match request.identity_onboarding_override {
        Some(explicit) => explicit,
        None => match operating_mode {
            InstallOperatingMode::CacheOnly => IdentityOnboardingMode::DisabledCacheOnly,
            InstallOperatingMode::FullNetworked => match settings.default_identity_onboarding() {
                IdentityOnboardingMode::DisabledCacheOnly
                | IdentityOnboardingMode::CreateNewIdentity => {
                    IdentityOnboardingMode::CreateNewIdentity
                }
                IdentityOnboardingMode::ImportExistingIdentity => {
                    IdentityOnboardingMode::ImportExistingIdentity
                }
            },
        },
    };
    let finality_mode = request
        .finality_override
        .unwrap_or_else(|| coordinator_default_finality_for_operation(request.operation));
    InstallStagePlanParams::try_new(InstallStagePlanParamsConstructorParams {
        entry_surface: request.entry_surface,
        control_surface: request.control_surface,
        operation: request.operation,
        operating_mode,
        swarm_provisioning,
        identity_onboarding,
        finality_mode,
        outcome_record_version: settings.outcome_record_version(),
        idempotency_scope: settings.default_idempotency_scope(),
        active_probe_timeout_millis: settings.active_probe_timeout_millis(),
        checkpoint_lease_ttl_millis: settings.checkpoint_lease_ttl_millis(),
    })
    .map_err(CoordinatorDeclarationError::Declaration)
}

/// Validates pre-run cross-slot and settings-to-form coherence ahead of stage execution without reading runtime payload values (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, SI-06, SI-10, SI-13, SI-19, SI-20, IC-03, IC-05, IC-08, BRANCH-ADMIT-VALID, BRANCH-ADMIT-HEALTH-REPORT-SURFACE-MISMATCH
/// // Contract: validate_coordinator_admission admits a coherent CleanInstall form context and refuses a health-report control-surface mismatch.
/// // Arrange: baseline Settings::defaults(), derived CleanInstall plan parameters, a coherent CoordinatorAdmissionContext, and a copy with mismatched health_report.control_surface.
/// // Act: invoke validate_coordinator_admission on both contexts.
/// // Assert: the coherent context returns Ok(()) and the mismatched context returns HealthReportControlSurfaceMismatch.
/// use std::collections::{BTreeMap, BTreeSet};
/// use concrete_install_stage::declaration::{
///     CoordinatorAdmissionContext, CoordinatorDeclarationError, CoordinatorPlanRequest,
///     coordinator_plan_params_for_settings, validate_coordinator_admission,
/// };
/// use concrete_install_stage::settings::Settings;
/// use install_stage_port::declaration::{
///     ArtifactSignatureScheme, ConfigurableEndpointRole, FirstRunClosureDisclosure,
///     HealthProbeBasis, HealthReportFormDescriptor, InstallComposedFamilyRole,
///     InstallCompositionFormDescriptor, InstallCompositionFormDescriptorConstructorParams,
///     InstallConsentFormDescriptor, InstallConsentFormDescriptorConstructorParams,
///     InstallConsentItem, InstallControlSurface, InstallHealthState, InstallOperatingMode,
///     InstallOperationKind, InstallStoreRootKind, OnboardingEntrySurface,
///     PlatformTargetFormDescriptor, PlatformTargetFormDescriptorConstructorParams,
///     RedirectConsentDecision, RedirectFormDescriptor, ServiceFacilityKind, StorePermissionScope,
///     StoreRootLayoutFormDescriptor, StoreRootLayoutFormDescriptorConstructorParams,
///     TargetCpuArchitecture, TargetOperatingSystem,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
/// };
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
///     EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
///     PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
///     EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{CandidatePeerForm, SwarmCodecKind, SwarmLocatorForm};
///
/// // Arrange
/// let settings = Settings::defaults();
/// let plan = coordinator_plan_params_for_settings(
///     &settings,
///     CoordinatorPlanRequest {
///         entry_surface: OnboardingEntrySurface::NpmBootstrap,
///         control_surface: InstallControlSurface::Cli,
///         operation: InstallOperationKind::CleanInstall,
///         finality_override: None,
///         operating_mode_override: None,
///         swarm_provisioning_override: None,
///         identity_onboarding_override: None,
///     },
/// )?;
/// let platform = PlatformTargetFormDescriptor::try_new(
///     PlatformTargetFormDescriptorConstructorParams {
///         operating_system: TargetOperatingSystem::Linux,
///         architecture: TargetCpuArchitecture::X86_64,
///         service_facility: ServiceFacilityKind::SystemdUser,
///         artifact_verifier: ArtifactSignatureScheme::Sigstore,
///     },
/// )?;
/// let store_root_layout = StoreRootLayoutFormDescriptor::try_new(
///     StoreRootLayoutFormDescriptorConstructorParams {
///         root_scopes: InstallStoreRootKind::ALL
///             .into_iter()
///             .map(|r| (r, StorePermissionScope::CurrentPrincipalOnly))
///             .collect(),
///         ipc_endpoint_scope: StorePermissionScope::CurrentPrincipalOnly,
///     },
/// )?;
/// let mut consent_items = BTreeMap::new();
/// consent_items.insert(InstallConsentItem::AutomaticGrantRequests, RedirectConsentDecision::Accepted);
/// consent_items.insert(InstallConsentItem::CiphertextPrefetch, RedirectConsentDecision::Declined);
/// let consent = InstallConsentFormDescriptor::try_new(
///     InstallConsentFormDescriptorConstructorParams {
///         operating_mode: InstallOperatingMode::FullNetworked,
///         item_decisions: consent_items,
///         closure_disclosure: FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling,
///     },
/// )?;
/// let composition = InstallCompositionFormDescriptor::try_new(
///     InstallCompositionFormDescriptorConstructorParams {
///         compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         release_set_form: ReleaseCompatibilitySetFormDescriptor::DualStage,
///         deployment_hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         compatibility_suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///         parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///         entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
///         interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
///         payment_asset_id_form: PaymentAssetIdFormDescriptor::Caip19Native,
///         content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///         settlement_tier: SettlementTierIdentifier::Hard,
///         piece_geometry_form: PieceGeometryForm::EvmAbi {
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             extent_width: ExtentWireWidth::SixtyFour,
///         },
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         merkle_root_form: MerkleRootForm::PlaintextPublic { codec_kind: MerkleCodecKind::EvmAbi },
///         handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         pq_key_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         did_document_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
///         tls_profile_descriptor_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         swarm_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::EvmAbi,
///         },
///         candidate_peer_form: CandidatePeerForm::GlobalUnicastAdmitted {
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::EvmAbi,
///         },
///         credential_form: CredentialForm::C12MpCat5Asset,
///         parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
///         issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
///         envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
///         envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///         envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
///         pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///         envelope_product_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
///         verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///         delivery_statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///         delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         claim_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
///         required_families: InstallComposedFamilyRole::ALL.into_iter().collect(),
///         required_subset_collaborators: BTreeSet::new(),
///         required_endpoints: ConfigurableEndpointRole::ALL.into_iter().collect(),
///     },
/// )?;
/// let context = CoordinatorAdmissionContext {
///     platform,
///     store_root_layout,
///     consent,
///     redirect: RedirectFormDescriptor::DeclinedNoMutation,
///     composition,
///     onboarding_secret: None,
///     update: None,
///     repair: None,
///     uninstall_policy: None,
///     health_report: HealthReportFormDescriptor {
///         health_state: InstallHealthState::Ready,
///         probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
///         control_surface: InstallControlSurface::Cli,
///     },
/// };
/// let mut mismatched = context.clone();
/// mismatched.health_report.control_surface = InstallControlSurface::DaemonIpc;
///
/// // Act
/// let ok = validate_coordinator_admission(&settings, &plan, &context);
/// let err = validate_coordinator_admission(&settings, &plan, &mismatched);
///
/// // Assert
/// assert_eq!(ok, Ok(()));
/// assert_eq!(
///     err,
///     Err(CoordinatorDeclarationError::HealthReportControlSurfaceMismatch {
///         plan_surface: InstallControlSurface::Cli,
///         report_surface: InstallControlSurface::DaemonIpc,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn validate_coordinator_admission(
    settings: &Settings,
    plan_params: &InstallStagePlanParams,
    context: &CoordinatorAdmissionContext,
) -> CoordinatorAdmissionCheckReturn {
    let facility = context.platform.service_facility();
    if !settings.admits_service_facility(facility) {
        return Err(
            CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                facility,
                policy: settings.service_elevation_policy(),
            },
        );
    }
    if settings.service_elevation_policy() == ServiceElevationPolicy::RequireUserServiceOnly {
        for root in InstallStoreRootKind::ALL {
            if context.store_root_layout.root_scopes().get(&root)
                == Some(&StorePermissionScope::ServicePrincipalScoped)
            {
                return Err(
                    CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                        target: root.name(),
                    },
                );
            }
        }
        if context.store_root_layout.ipc_endpoint_scope()
            == StorePermissionScope::ServicePrincipalScoped
        {
            return Err(
                CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                    target: "ipc_endpoint_scope",
                },
            );
        }
    }
    let expected_release_set = settings.default_release_compatibility_set_form();
    let actual_release_set = context.composition.release_set_form();
    if actual_release_set != expected_release_set {
        return Err(
            CoordinatorDeclarationError::ReleaseCompatibilitySetMismatch {
                expected_release_set,
                actual_release_set,
            },
        );
    }
    let plan_mode = plan_params.operating_mode();
    let consent_mode = context.consent.operating_mode();
    if consent_mode != plan_mode {
        return Err(CoordinatorDeclarationError::OperatingModeConsentMismatch {
            plan_mode,
            consent_mode,
        });
    }
    if plan_mode == InstallOperatingMode::CacheOnly && context.onboarding_secret.is_some() {
        return Err(CoordinatorDeclarationError::CacheOnlyForbidsOnboardingSecret);
    }
    validate_operation_slots(plan_params, context)?;
    if let Some(update) = context.update {
        let platform_verifier = context.platform.artifact_verifier();
        let update_verifier = update.artifact_verifier();
        if update_verifier != platform_verifier {
            return Err(
                CoordinatorDeclarationError::UpdateArtifactVerifierMismatch {
                    platform_verifier,
                    update_verifier,
                },
            );
        }
    }
    if let Some(repair) = &context.repair {
        let plan_surface = plan_params.control_surface();
        let repair_surface = repair.invoking_surface();
        if repair_surface != plan_surface {
            return Err(CoordinatorDeclarationError::RepairControlSurfaceMismatch {
                plan_surface,
                repair_surface,
            });
        }
    }
    let plan_surface = plan_params.control_surface();
    let report_surface = context.health_report.control_surface;
    if report_surface != plan_surface {
        return Err(
            CoordinatorDeclarationError::HealthReportControlSurfaceMismatch {
                plan_surface,
                report_surface,
            },
        );
    }
    Ok(())
}

fn validate_operation_slots(
    plan_params: &InstallStagePlanParams,
    context: &CoordinatorAdmissionContext,
) -> CoordinatorAdmissionCheckReturn {
    let operation = plan_params.operation();
    match operation {
        InstallOperationKind::SignedAtomicUpdate => {
            if context.update.is_none() {
                return Err(CoordinatorDeclarationError::OperationMissingRequiredForm {
                    operation,
                    missing_slot: InstallStageInputSlot::UpdateManifest,
                });
            }
        }
        InstallOperationKind::Repair => {
            if context.repair.is_none() {
                return Err(CoordinatorDeclarationError::OperationMissingRequiredForm {
                    operation,
                    missing_slot: InstallStageInputSlot::RepairRequest,
                });
            }
        }
        InstallOperationKind::StatePreservingUninstall => {
            if context.uninstall_policy.is_none() {
                return Err(CoordinatorDeclarationError::OperationMissingRequiredForm {
                    operation,
                    missing_slot: InstallStageInputSlot::UninstallRequest,
                });
            }
        }
        InstallOperationKind::CleanInstall
        | InstallOperationKind::IdempotentReinstall
        | InstallOperationKind::ResumeInterrupted
        | InstallOperationKind::StoreRootMigration => {}
    }
    if operation != InstallOperationKind::SignedAtomicUpdate && context.update.is_some() {
        return Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
            operation,
            unexpected_slot: InstallStageInputSlot::UpdateManifest,
        });
    }
    if operation != InstallOperationKind::Repair && context.repair.is_some() {
        return Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
            operation,
            unexpected_slot: InstallStageInputSlot::RepairRequest,
        });
    }
    if operation != InstallOperationKind::StatePreservingUninstall
        && context.uninstall_policy.is_some()
    {
        return Err(CoordinatorDeclarationError::OperationForbidsUnrelatedForm {
            operation,
            unexpected_slot: InstallStageInputSlot::UninstallRequest,
        });
    }
    Ok(())
}
