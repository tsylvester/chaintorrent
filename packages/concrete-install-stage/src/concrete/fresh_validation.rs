//! `Fresh` pre-decode wrapper-form verification, family acceptance, settings-to-form admission, `SI-02` script policy, runtime bounds, and compatibility-suite receipt decoding.

use std::collections::{BTreeMap, BTreeSet};

use install_stage_port::acceptance::{
    ArtifactBundleFormDescriptor, InstallStageAcceptancePlanParams, InstallStageCompositionRefusal,
    InstallStageFinalityOrderingContext, InstallStageInputForms, InstallStageInputSlotForm,
    InstallStageOutputForms, StoreRootIsolationFormDescriptor, UninstallRequestFormDescriptor,
    admit_install_stage_composition,
};
use install_stage_port::declaration::{
    ConfigurableEndpointRole, FirstRunClosureDisclosure, HealthProbeBasis,
    HealthReportFormDescriptor, InstallCheckpointKind, InstallComposedFamilyRole,
    InstallCompositionFormDescriptor, InstallCompositionFormDescriptorConstructorParams,
    InstallConsentFormDescriptor, InstallConsentFormDescriptorConstructorParams,
    InstallConsentItem, InstallHealthState, InstallOperatingMode, InstallStageFinalityMode,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageMemberDeclaration,
    InstallStagePlanParams, RedirectConsentDecision, RedirectFormDescriptor,
    UpdateSchemaTransitionKind,
};
use install_stage_port::error::{InstallStageError, InstallStageReceiptFormRefusalParams};
use install_stage_port::port::{
    InstallStageInput, InstallStageInvocationEnvelope, InstallStagePortPayload,
    MAX_CONSENT_INTERACTION_TRACE_LEN, MIN_RELEASE_SEQUENCE,
};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilityStatementReceiptParams,
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{CoordinatorAdmissionContext, validate_coordinator_admission};
use crate::error::{
    InstallCoordinatorError, InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};
use crate::settings::Settings;

use super::interface::InstallCoordinatorRuntimeConfig;

pub(super) fn project_input_forms(input: &InstallStageInput) -> InstallStageInputForms {
    let mut slots = BTreeMap::new();
    let _ = slots.insert(
        InstallStageInputSlot::PlatformContext,
        InstallStageInputSlotForm::PlatformContext(input.platform_context.form),
    );
    if let Some(ref artifact) = input.artifact_bundle {
        let _ = slots.insert(
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlotForm::ArtifactBundle(ArtifactBundleFormDescriptor {
                operating_system: artifact.operating_system,
                architecture: artifact.architecture,
                artifact_verifier: artifact.artifact_verifier,
            }),
        );
    }
    if let Some(ref store) = input.store_root_layout {
        let _ = slots.insert(
            InstallStageInputSlot::StoreRootLayout,
            InstallStageInputSlotForm::StoreRootLayout(StoreRootIsolationFormDescriptor {
                layout: store.layout.clone(),
                root_target_assignments: store.root_target_assignments.clone(),
                ipc_isolated_from_store_roots: store.ipc_isolated_from_store_roots,
            }),
        );
    }
    if let Some(ref consent) = input.consent_record {
        let _ = slots.insert(
            InstallStageInputSlot::ConsentRecord,
            InstallStageInputSlotForm::ConsentRecord(consent.form.clone()),
        );
    }
    if let Some(redirect) = input.redirect_config {
        let _ = slots.insert(
            InstallStageInputSlot::RedirectConfig,
            InstallStageInputSlotForm::RedirectConfig(redirect.form),
        );
    }
    if let Some(ref composition) = input.composition_plan {
        let _ = slots.insert(
            InstallStageInputSlot::CompositionPlan,
            InstallStageInputSlotForm::CompositionPlan(composition.form.clone()),
        );
    }
    if let Some(ref secret) = input.onboarding_secret {
        let _ = slots.insert(
            InstallStageInputSlot::OnboardingSecret,
            InstallStageInputSlotForm::OnboardingSecret(secret.form),
        );
    }
    if let Some(update) = input.update_manifest {
        let _ = slots.insert(
            InstallStageInputSlot::UpdateManifest,
            InstallStageInputSlotForm::UpdateManifest(update.form),
        );
    }
    if let Some(ref repair) = input.repair_request {
        let _ = slots.insert(
            InstallStageInputSlot::RepairRequest,
            InstallStageInputSlotForm::RepairRequest(repair.form.clone()),
        );
    }
    if let Some(uninstall) = input.uninstall_request {
        let _ = slots.insert(
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(UninstallRequestFormDescriptor {
                preservation_policy: uninstall.preservation_policy,
                explicit_removal_confirmed: uninstall.explicit_removal_confirmed,
            }),
        );
    }
    InstallStageInputForms { slots }
}

fn default_consent_form_for_mode(
    operating_mode: InstallOperatingMode,
) -> Option<InstallConsentFormDescriptor> {
    let mut item_decisions = BTreeMap::new();
    let _ = item_decisions.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    let _ = item_decisions.insert(
        InstallConsentItem::PackageManagerRedirect,
        RedirectConsentDecision::Declined,
    );
    let closure_disclosure = match operating_mode {
        InstallOperatingMode::FullNetworked => {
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
            FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling
        }
        InstallOperatingMode::CacheOnly => FirstRunClosureDisclosure::NotApplicableCacheOnly,
    };
    InstallConsentFormDescriptor::try_new(InstallConsentFormDescriptorConstructorParams {
        operating_mode,
        item_decisions,
        closure_disclosure,
    })
    .ok()
}

fn default_composition_form_for_settings(
    settings: &Settings,
) -> Option<InstallCompositionFormDescriptor> {
    InstallCompositionFormDescriptor::try_new(InstallCompositionFormDescriptorConstructorParams {
        compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        release_set_form: settings.default_release_compatibility_set_form(),
        deployment_hash_card_form:
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        compatibility_suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        interval_index_form: IntervalIndexFormDescriptor::GenesisZero,
        payment_asset_id_form: PaymentAssetIdFormDescriptor::Caip19Native,
        content_terms_form: ContentTermsFormDescriptor::RightsHolder,
        settlement_tier: SettlementTierIdentifier::Hard,
        piece_geometry_form: PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        },
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_root_form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        handshake_key_commitment_form:
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        pq_key_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        did_document_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
        tls_profile_descriptor_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        swarm_locator_form: SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        candidate_peer_form: CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        credential_form: CredentialForm::C12MpCat5Asset,
        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
        envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
        envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
        pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        envelope_product_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        delivery_statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        claim_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
        required_families: BTreeSet::from(InstallComposedFamilyRole::ALL),
        required_subset_collaborators: BTreeSet::new(),
        required_endpoints: BTreeSet::from(ConfigurableEndpointRole::ALL),
    })
    .ok()
}

fn build_admission_context(
    settings: &Settings,
    plan_params: &InstallStagePlanParams,
    input: &InstallStageInput,
) -> Option<CoordinatorAdmissionContext> {
    let store_root_layout = input
        .store_root_layout
        .as_ref()
        .map(|s| s.layout.clone())
        .unwrap_or_else(|| settings.default_store_root_layout().clone());
    let consent = match &input.consent_record {
        Some(record) => record.form.clone(),
        None => default_consent_form_for_mode(plan_params.operating_mode())?,
    };
    let redirect = input
        .redirect_config
        .map(|r| r.form)
        .unwrap_or(RedirectFormDescriptor::DeclinedNoMutation);
    let composition = match &input.composition_plan {
        Some(plan) => plan.form.clone(),
        None => default_composition_form_for_settings(settings)?,
    };
    Some(CoordinatorAdmissionContext {
        platform: input.platform_context.form,
        store_root_layout,
        consent,
        redirect,
        composition,
        onboarding_secret: input.onboarding_secret.as_ref().map(|s| s.form),
        update: input.update_manifest.map(|u| u.form),
        repair: input.repair_request.as_ref().map(|r| r.form.clone()),
        uninstall_policy: input.uninstall_request.map(|u| u.preservation_policy),
        health_report: HealthReportFormDescriptor {
            health_state: InstallHealthState::Ready,
            probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
            control_surface: plan_params.control_surface(),
        },
    })
}

fn validate_runtime_bounds_and_products(
    settings: &Settings,
    plan_params: &InstallStagePlanParams,
    input: &InstallStageInput,
) -> Result<(), InstallCoordinatorError> {
    let operation = plan_params.operation();
    if let Some(ref consent) = input.consent_record
        && consent.interaction_trace.len() > MAX_CONSENT_INTERACTION_TRACE_LEN
    {
        return Err(InstallCoordinatorError::from_refusal(
            InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::Composition(Box::new(
                    InstallStageCompositionRefusal::MissingRequiredInputSlot {
                        operation,
                        slot: InstallStageInputSlot::ConsentRecord,
                    },
                )),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::PlatformDetected),
            },
        ));
    }

    if let Some(ref artifact) = input.artifact_bundle {
        if !settings.admits_artifact_byte_length(artifact.artifact_byte_length) {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::ArtifactCeilingExceeded {
                        actual_bytes: artifact.artifact_byte_length,
                        max_bytes: settings.max_install_artifact_bytes(),
                    },
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }
        if artifact.release_sequence < MIN_RELEASE_SEQUENCE {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::MissingRequiredInputSlot {
                            operation,
                            slot: InstallStageInputSlot::ArtifactBundle,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }
    }

    if let Some(update) = input.update_manifest {
        let direction_invalid = match update.form.schema_transition() {
            UpdateSchemaTransitionKind::ForwardAdditiveMigration => {
                update.target_release_sequence <= update.previous_release_sequence
            }
            UpdateSchemaTransitionKind::RollbackPreviousVersion => {
                update.target_release_sequence >= update.previous_release_sequence
            }
            UpdateSchemaTransitionKind::NoSchemaChange => {
                update.target_release_sequence < update.previous_release_sequence
            }
        };
        if update.previous_release_sequence < MIN_RELEASE_SEQUENCE
            || update.target_release_sequence < MIN_RELEASE_SEQUENCE
            || direction_invalid
        {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::MissingRequiredInputSlot {
                            operation,
                            slot: InstallStageInputSlot::UpdateManifest,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }
    }

    if let Some(ref plan) = input.composition_plan {
        for role in ConfigurableEndpointRole::ALL {
            if !plan.default_endpoints_configured.contains(&role) {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::Composition(Box::new(
                            InstallStageCompositionRefusal::MissingRequiredInputSlot {
                                operation,
                                slot: InstallStageInputSlot::CompositionPlan,
                            },
                        )),
                        disposition_override: None,
                        operation: Some(operation),
                        checkpoint: Some(InstallCheckpointKind::CompositionAdmitted),
                    },
                ));
            }
        }
        if plan
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: plan.compatibility_statement.form_descriptor(),
            })
            .is_err()
            || plan
                .release_compatibility_set
                .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                    accepted_form: plan.form.release_set_form(),
                })
                .is_err()
        {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::MissingRequiredInputSlot {
                            operation,
                            slot: InstallStageInputSlot::CompositionPlan,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: Some(InstallCheckpointKind::CompositionAdmitted),
                },
            ));
        }
    }

    Ok(())
}

pub(super) struct ValidatedFreshInvocation {
    pub(super) idempotency_key:
        boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
    pub(super) input: Box<InstallStageInput>,
    pub(super) expected_output_forms: InstallStageOutputForms,
}

pub(super) fn validate_fresh_pre_custody(
    settings: &Settings,
    declaration: &InstallStageMemberDeclaration,
    runtime_config: &InstallCoordinatorRuntimeConfig,
    plan_params: &InstallStagePlanParams,
    payload: InstallStagePortPayload,
) -> Result<ValidatedFreshInvocation, InstallStageError> {
    let operation = plan_params.operation();
    let input_ref = match &payload.envelope {
        InstallStageInvocationEnvelope::Fresh(input) => input.as_ref(),
        InstallStageInvocationEnvelope::ResumeByKey => {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
                        expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                        observed_checkpoint: None,
                    },
                    disposition_override: None,
                    operation: Some(operation),
                    checkpoint: None,
                },
            )
            .into_install_stage_error(payload.into_unconsumed_inputs()));
        }
    };

    if let Some(ref secret) = input_ref.onboarding_secret
        && secret.secret_form_descriptor() != secret.form.single_use_form()
    {
        return Err(InstallStageError::receipt_form_refusal(
            InstallStageReceiptFormRefusalParams {
                expected_slot: InstallStageInputSlot::OnboardingSecret,
                operation: Some(operation),
                checkpoint: None,
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            },
        ));
    }

    let is_compensable = plan_params.finality_mode() == InstallStageFinalityMode::Compensable;
    let acceptance_plan_params = InstallStageAcceptancePlanParams {
        stage_params: *plan_params,
        wired_inner_families: BTreeSet::from(InstallStageInnerFamilyKind::ALL),
        finality_ordering: InstallStageFinalityOrderingContext {
            has_downstream_or_concurrent_refusal_capable_stage: false,
            has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
            finalizer_wired_in_plan: is_compensable,
            compensation_wired_in_plan: is_compensable,
        },
    };
    let projected_forms = project_input_forms(input_ref);
    let expected_output_forms =
        match admit_install_stage_composition(declaration, acceptance_plan_params, projected_forms)
        {
            Ok(forms) => forms,
            Err(refusal) => {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::Composition(Box::new(refusal)),
                        disposition_override: None,
                        operation: Some(operation),
                        checkpoint: None,
                    },
                )
                .into_install_stage_error(payload.into_unconsumed_inputs()));
            }
        };

    if let Some(admission_ctx) = build_admission_context(settings, plan_params, input_ref)
        && let Err(decl_err) = validate_coordinator_admission(settings, plan_params, &admission_ctx)
    {
        return Err(
            InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::Declaration(Box::new(decl_err)),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: None,
            })
            .into_install_stage_error(payload.into_unconsumed_inputs()),
        );
    }

    if plan_params.entry_surface().forbids_install_time_scripts()
        && runtime_config.allow_install_time_scripts
    {
        return Err(
            InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::InstallTimeScriptForbidden {
                    entry_surface: plan_params.entry_surface(),
                },
                disposition_override: None,
                operation: Some(operation),
                checkpoint: None,
            })
            .into_install_stage_error(payload.into_unconsumed_inputs()),
        );
    }

    if let Err(bound_err) = validate_runtime_bounds_and_products(settings, plan_params, input_ref) {
        return Err(bound_err.into_install_stage_error(payload.into_unconsumed_inputs()));
    }

    let InstallStagePortPayload {
        idempotency_key,
        reclaimed_fencing_token: _,
        envelope,
    } = payload;
    let InstallStageInvocationEnvelope::Fresh(input) = envelope else {
        return Err(
            InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
                    expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                    observed_checkpoint: None,
                },
                disposition_override: None,
                operation: Some(operation),
                checkpoint: None,
            })
            .into_install_stage_error(
                install_stage_port::error::UnconsumedInstallStageInputs::empty(),
            ),
        );
    };

    Ok(ValidatedFreshInvocation {
        idempotency_key,
        input,
        expected_output_forms,
    })
}
