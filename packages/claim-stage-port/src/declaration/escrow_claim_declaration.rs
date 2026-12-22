//! Canonical static [`super::ClaimStageIdentifier::EscrowClaim`] declaration assembly per `(operation, caip2_namespace, finality_mode)` triple.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseScope};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface_forms::{
    ClaimStageInputFormDescriptor, ClaimStageMemberDeclaration,
    ClaimStageMemberDeclarationConstructorParams, ClaimStageMemberDeclarationReturn,
    ClaimStageOutputFormDescriptor, ClaimStageOutputInheritance,
    EscrowClaimOperationDeclarationParams,
};
use super::interface_identifiers::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageIdentifier,
    ClaimStageInheritedProperty, ClaimStageInnerCapability, ClaimStageInputSlot,
    ClaimStageOperation, ClaimStageOutputSlot, IssuanceHandoverPolicy, ParameterSetLifecycleAction,
    SidecarMutationPolicy, VerifierKeyStatusPolicy,
};

#[derive(Clone, Copy)]
struct NamespaceProfile {
    voucher_form: ClaimVoucherFormDescriptor,
    intent_form: SignedIntentFormDescriptor,
    principal_form: PrincipalIdFormDescriptor,
    entitlement_form: EntitlementIdFormDescriptor,
    chain_forms: SuiteChainFormsIdentifier,
}

const fn namespace_profile(caip2_namespace: Caip2ChainNamespace) -> NamespaceProfile {
    match caip2_namespace {
        Caip2ChainNamespace::Eip155 => NamespaceProfile {
            voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            intent_form: SignedIntentFormDescriptor::EvmEip712,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            chain_forms: SuiteChainFormsIdentifier::Evm,
        },
        Caip2ChainNamespace::ChainPq => NamespaceProfile {
            voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
        },
    }
}

const fn canonical_geometry_form() -> PieceGeometryForm {
    PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    }
}

const fn canonical_sidecar_locator_form() -> SwarmLocatorForm {
    SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    }
}

const fn canonical_ciphertext_locator_form() -> SwarmLocatorForm {
    SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    }
}

impl ClaimStageMemberDeclaration {
    /// Assembles and validates the canonical static [`ClaimStageIdentifier::EscrowClaim`] declaration for `(operation, caip2_namespace, finality_mode)`.
    pub fn escrow_claim_for_operation(
        params: EscrowClaimOperationDeclarationParams,
    ) -> ClaimStageMemberDeclarationReturn {
        let profile = namespace_profile(params.caip2_namespace);
        let geometry_form = canonical_geometry_form();
        let sidecar_locator_form = canonical_sidecar_locator_form();
        let ciphertext_locator_form = canonical_ciphertext_locator_form();

        let mut accepted_input_forms: BTreeMap<
            ClaimStageInputSlot,
            BTreeSet<ClaimStageInputFormDescriptor>,
        > = BTreeMap::new();
        let mut emitted_output_forms: BTreeMap<
            ClaimStageOutputSlot,
            BTreeSet<ClaimStageOutputFormDescriptor>,
        > = BTreeMap::new();
        let mut output_inheritances = BTreeSet::new();
        let mut required_relations =
            BTreeSet::from([ClaimStageCrossSlotRelation::ExplicitNonceAntiReplay]);
        let mut inner_capabilities = BTreeSet::from([
            ClaimStageInnerCapability::ChainLedger,
            ClaimStageInnerCapability::IntentSubmission,
            ClaimStageInnerCapability::IdempotencyStore,
        ]);

        accepted_input_forms.insert(
            ClaimStageInputSlot::Intent,
            BTreeSet::from([ClaimStageInputFormDescriptor::Intent {
                intent_form: profile.intent_form,
                caip2_namespace: params.caip2_namespace,
                action_kind: params.operation.primary_intent_action(),
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            }]),
        );
        accepted_input_forms.insert(
            ClaimStageInputSlot::EscrowHashCard,
            BTreeSet::from([ClaimStageInputFormDescriptor::EscrowHashCard {
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                chain_forms: profile.chain_forms,
                authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
                geometry_form,
                plaintext_disclosure: PlaintextRootDisclosureMode::Public,
            }]),
        );

        match params.operation {
            ClaimStageOperation::ClaimEscrow => {
                accepted_input_forms.insert(
                    ClaimStageInputSlot::Voucher,
                    BTreeSet::from([
                        ClaimStageInputFormDescriptor::Voucher {
                            voucher_form: profile.voucher_form,
                            proof_class: ClaimProofClassIdentifier::Provenance,
                            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                            claim_set_root_form: MerkleRootForm::ClaimSet {
                                codec_kind: MerkleCodecKind::EvmAbi,
                            },
                            single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        },
                        ClaimStageInputFormDescriptor::Voucher {
                            voucher_form: profile.voucher_form,
                            proof_class: ClaimProofClassIdentifier::MaintainerOauth,
                            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                            claim_set_root_form: MerkleRootForm::ClaimSet {
                                codec_kind: MerkleCodecKind::EvmAbi,
                            },
                            single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
                        },
                    ]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::ClaimantParameterSet,
                    BTreeSet::from([ClaimStageInputFormDescriptor::ClaimantParameterSet {
                        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                        digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
                    }]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::ClaimantPqAnchor,
                    BTreeSet::from([ClaimStageInputFormDescriptor::ClaimantPqAnchor {
                        pq_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        signer_scheme: SignatureSchemeId::MlDsa87,
                    }]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::VerifierKey,
                    BTreeSet::from([ClaimStageInputFormDescriptor::VerifierKey {
                        handshake_form:
                            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                        verifier_scheme: SignatureSchemeId::MlDsa87,
                        key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
                    }]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::HandoverSecret,
                    BTreeSet::from([ClaimStageInputFormDescriptor::HandoverSecret {
                        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                        secret_material_kind: SecretMaterialKind::IssuanceSecret,
                        secret_custody_class: SecretCustodyClass::CustodyProtected,
                        single_use_scope: SingleUseScope::AssetScope,
                        handover_envelope_form:
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                    }]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::HandoverProof,
                    BTreeSet::from([ClaimStageInputFormDescriptor::HandoverProof {
                        statement_form:
                            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                        verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                    }]),
                );

                emitted_output_forms.insert(
                    ClaimStageOutputSlot::AuthorityReceipt,
                    BTreeSet::from([ClaimStageOutputFormDescriptor::AuthorityReceipt {
                        voucher_form: profile.voucher_form,
                        principal_form: profile.principal_form,
                        claimant_parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    }]),
                );
                emitted_output_forms.insert(
                    ClaimStageOutputSlot::HandoverAcceptance,
                    BTreeSet::from([ClaimStageOutputFormDescriptor::HandoverAcceptance {
                        issuance_secret_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                        handover_policy: IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
                        envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                        custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                    }]),
                );

                output_inheritances.extend([
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::AuthorityReceipt,
                        source_input_slot: ClaimStageInputSlot::Voucher,
                        preserved_property: ClaimStageInheritedProperty::ChainAndPrincipalForm,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::AuthorityReceipt,
                        source_input_slot: ClaimStageInputSlot::ClaimantParameterSet,
                        preserved_property: ClaimStageInheritedProperty::ClaimantParameterSetDigest,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::AuthorityReceipt,
                        source_input_slot: ClaimStageInputSlot::EscrowHashCard,
                        preserved_property: ClaimStageInheritedProperty::EscrowCredentialContinuity,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::HandoverAcceptance,
                        source_input_slot: ClaimStageInputSlot::HandoverSecret,
                        preserved_property: ClaimStageInheritedProperty::EscrowCredentialContinuity,
                    },
                ]);
                required_relations.extend([
                    ClaimStageCrossSlotRelation::FirstFinderIndependentExecution,
                    ClaimStageCrossSlotRelation::VoucherMatchesClaimantParameterSet,
                    ClaimStageCrossSlotRelation::VoucherChainMatchesIntent,
                    ClaimStageCrossSlotRelation::VerifierKeyActiveAndBound,
                    ClaimStageCrossSlotRelation::ClaimSetRootIsCtMerkle512,
                    ClaimStageCrossSlotRelation::HandoverPairedWithProof,
                ]);
                inner_capabilities.insert(ClaimStageInnerCapability::ClaimVerifier);
                inner_capabilities.insert(ClaimStageInnerCapability::DeliveryProver);
            }
            ClaimStageOperation::AddSidecar => {
                accepted_input_forms.insert(
                    ClaimStageInputSlot::SidecarBundle,
                    BTreeSet::from([ClaimStageInputFormDescriptor::SidecarBundle {
                        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                        sidecar_root_form: MerkleRootForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        sidecar_locator_form,
                        mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                    }]),
                );
                emitted_output_forms.insert(
                    ClaimStageOutputSlot::AddedSidecar,
                    BTreeSet::from([ClaimStageOutputFormDescriptor::AddedSidecar {
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        sidecar_root_form: MerkleRootForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        sidecar_locator_form,
                        mutation_policy: SidecarMutationPolicy::AppendForNewlyLiveSet,
                    }]),
                );
                output_inheritances.extend([
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::AddedSidecar,
                        source_input_slot: ClaimStageInputSlot::Intent,
                        preserved_property: ClaimStageInheritedProperty::ChainAndPrincipalForm,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::AddedSidecar,
                        source_input_slot: ClaimStageInputSlot::EscrowHashCard,
                        preserved_property: ClaimStageInheritedProperty::UnchangedCiphertextRoot,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::AddedSidecar,
                        source_input_slot: ClaimStageInputSlot::SidecarBundle,
                        preserved_property: ClaimStageInheritedProperty::LiveParameterSetCoverage,
                    },
                ]);
                required_relations
                    .insert(ClaimStageCrossSlotRelation::SidecarAdditionZeroReencryption);
                inner_capabilities.insert(ClaimStageInnerCapability::SidecarGate);
            }
            ClaimStageOperation::PublishSuccessor => {
                let deployment_id_form = DeploymentIdFormDescriptor::CanonicalBytes64;
                accepted_input_forms.insert(
                    ClaimStageInputSlot::SidecarBundle,
                    BTreeSet::from([ClaimStageInputFormDescriptor::SidecarBundle {
                        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        capsule_form: CapsuleFormDescriptor::C12MpCat5Asset,
                        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                        sidecar_root_form: MerkleRootForm::Sidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        sidecar_locator_form,
                        mutation_policy: SidecarMutationPolicy::FullLiveSetCoverage,
                    }]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::SuccessorDeployment,
                    BTreeSet::from([ClaimStageInputFormDescriptor::SuccessorDeployment {
                        deployment_id_form,
                        deployment_id_single_use: deployment_id_form.single_use_form_descriptor(),
                        piece_geometry_form: geometry_form,
                        piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
                        content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                        ciphertext_locator_form,
                        settlement_tier: SettlementTierIdentifier::Hard,
                    }]),
                );
                emitted_output_forms.insert(
                    ClaimStageOutputSlot::SuccessorHashCard,
                    BTreeSet::from([ClaimStageOutputFormDescriptor::SuccessorHashCard {
                        hash_card_form:
                            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                        deployment_id_form,
                        piece_geometry_form: geometry_form,
                        plaintext_root_form: MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        ciphertext_root_form: MerkleRootForm::Ciphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                        sidecar_entry_form: SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
                        ciphertext_locator_form,
                        sidecar_locator_form,
                    }]),
                );
                output_inheritances.extend([
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::SuccessorHashCard,
                        source_input_slot: ClaimStageInputSlot::Intent,
                        preserved_property: ClaimStageInheritedProperty::ChainAndPrincipalForm,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::SuccessorHashCard,
                        source_input_slot: ClaimStageInputSlot::EscrowHashCard,
                        preserved_property: ClaimStageInheritedProperty::PlaintextRootAndGeometry,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::SuccessorHashCard,
                        source_input_slot: ClaimStageInputSlot::SidecarBundle,
                        preserved_property: ClaimStageInheritedProperty::LiveParameterSetCoverage,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::SuccessorHashCard,
                        source_input_slot: ClaimStageInputSlot::SuccessorDeployment,
                        preserved_property: ClaimStageInheritedProperty::UnchangedCiphertextRoot,
                    },
                ]);
                required_relations.insert(ClaimStageCrossSlotRelation::SuccessorCoversAllLiveSets);
                inner_capabilities.insert(ClaimStageInnerCapability::SidecarGate);
            }
            ClaimStageOperation::ReplaceCredential => {
                accepted_input_forms.insert(
                    ClaimStageInputSlot::ClaimantParameterSet,
                    BTreeSet::from([ClaimStageInputFormDescriptor::ClaimantParameterSet {
                        parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                        digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
                    }]),
                );
                accepted_input_forms.insert(
                    ClaimStageInputSlot::ReplacementDelivery,
                    BTreeSet::from([ClaimStageInputFormDescriptor::ReplacementDelivery {
                        statement_form:
                            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                        envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                        wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
                        witness_form: ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
                        credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
                        entitlement_form: profile.entitlement_form,
                        interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                        purpose: DeliveryPurpose::Replacement,
                    }]),
                );
                emitted_output_forms.insert(
                    ClaimStageOutputSlot::MigratedCredential,
                    BTreeSet::from([ClaimStageOutputFormDescriptor::MigratedCredential {
                        statement_form:
                            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                        proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                        envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                        entitlement_form: profile.entitlement_form,
                        interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
                        purpose: DeliveryPurpose::Replacement,
                    }]),
                );
                output_inheritances.extend([
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::MigratedCredential,
                        source_input_slot: ClaimStageInputSlot::Intent,
                        preserved_property: ClaimStageInheritedProperty::ChainAndPrincipalForm,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::MigratedCredential,
                        source_input_slot: ClaimStageInputSlot::ClaimantParameterSet,
                        preserved_property: ClaimStageInheritedProperty::ClaimantParameterSetDigest,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::MigratedCredential,
                        source_input_slot: ClaimStageInputSlot::ReplacementDelivery,
                        preserved_property:
                            ClaimStageInheritedProperty::EntitlementAndPostGenesisInterval,
                    },
                ]);
                required_relations
                    .insert(ClaimStageCrossSlotRelation::ReplacementTargetsClaimantSet);
                inner_capabilities.insert(ClaimStageInnerCapability::DeliveryProver);
            }
            ClaimStageOperation::RetireParameterSet => {
                emitted_output_forms.insert(
                    ClaimStageOutputSlot::RetiredParameterSet,
                    BTreeSet::from([ClaimStageOutputFormDescriptor::RetiredParameterSet {
                        parameter_set_digest_form:
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        lifecycle_action:
                            ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                        execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    }]),
                );
                output_inheritances.extend([
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::RetiredParameterSet,
                        source_input_slot: ClaimStageInputSlot::Intent,
                        preserved_property: ClaimStageInheritedProperty::ChainAndPrincipalForm,
                    },
                    ClaimStageOutputInheritance {
                        output_slot: ClaimStageOutputSlot::RetiredParameterSet,
                        source_input_slot: ClaimStageInputSlot::EscrowHashCard,
                        preserved_property: ClaimStageInheritedProperty::EscrowCredentialContinuity,
                    },
                ]);
                required_relations
                    .insert(ClaimStageCrossSlotRelation::RetirementRequiresZeroEntitlements);
            }
        }

        let mut admitted_crash_repetition_policies =
            BTreeSet::from([ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay]);
        if params.finality_mode.requires_finalizer_and_compensation() {
            admitted_crash_repetition_policies
                .insert(ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry);
        }

        Self::try_new(ClaimStageMemberDeclarationConstructorParams {
            member_id: ClaimStageIdentifier::EscrowClaim,
            operation: params.operation,
            accepted_input_forms,
            emitted_output_forms,
            output_inheritances,
            required_relations,
            inner_capabilities,
            admitted_finality_modes: BTreeSet::from([params.finality_mode]),
            admitted_crash_repetition_policies,
            performs_irreversible_effect: true,
            can_raise_post_admission_refusal: true,
            refusal_can_follow_own_effect: params.finality_mode.permits_post_effect_refusal(),
        })
    }
}
