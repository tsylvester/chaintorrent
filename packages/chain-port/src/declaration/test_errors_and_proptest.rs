//! Unit tests for [`ChainDeclarationError`] `Display`, `Error::source`, and `From<ChainLedgerViewError>`, plus deterministic multi-sample `proptest` suites across all owned identifiers, subsets, scopes, capabilities, member declarations, stage plans, and thirteen-operation slot form bundles.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor,
};
use proptest::prelude::ProptestConfig;
use proptest::test_runner::TestRunner;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::ledger_views::{
    BFreezeContinuityPosture, ChainIdentifier, ChainLedgerViewError, MAX_CT_PROOF_PACKET_BYTES,
    PqPairingPrecompileMode,
};

use super::{
    CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, ChainCrashRepetitionPolicy, ChainCrossSlotRelation,
    ChainDeclarationDomain, ChainDeclarationError, ChainEffectPosture, ChainFinalityMode,
    ChainInputForms, ChainInputSlot, ChainOperation, ChainOutputForms, ChainOutputSlot,
    ChainPqBFreezeContinuitySummary, MIN_POA_VALIDATOR_OPERATOR_COUNT, MIN_QUORUM_ENDPOINT_COUNT,
    PricedSettlementTier, ResourceEstimationInputForm, arb_base_recipient_archive_envelope_form,
    arb_base_service_capabilities, arb_base_unpriced_hash_card_form, arb_chain_access_scope,
    arb_chain_crash_repetition_policy, arb_chain_cross_slot_relation, arb_chain_declaration_domain,
    arb_chain_effect_posture, arb_chain_finality_mode, arb_chain_input_forms, arb_chain_input_slot,
    arb_chain_member_declaration, arb_chain_operation, arb_chain_output_forms,
    arb_chain_output_slot, arb_chain_pq_admitted_verifier_form,
    arb_chain_pq_b_freeze_continuity_summary, arb_chain_pq_priced_hash_card_form,
    arb_chain_pq_recipient_archive_envelope_form, arb_chain_pq_service_capabilities,
    arb_chain_service_capabilities, arb_chain_stage_plan_params,
    arb_imported_hard_b_freeze_snapshot, arb_non_archive_chain_operation,
    arb_priced_settlement_tier, arb_pure_lattice_pq_verifier_form,
    arb_resource_estimation_input_form, arb_validated_base_pricing_policy_set,
};

/// Covers: LC-01, LC-03, LC-04, LC-05, LC-06, LC04, LC09, BS29, R13, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE-LOCAL
/// Contract: every domain-local ChainDeclarationError variant formats a non-empty secret-free Display diagnostic using canonical closed-set name() spellings and returns None from Error::source().
/// Arrange: all 33 domain-local ChainDeclarationError variants carrying representative owned and upstream closed identifiers and scalar bounds.
/// Act: format each variant via Display::to_string() and query std::error::Error::source().
/// Assert: every Display string contains the expected canonical snake-case identifier spelling or scalar bound without Debug variant identifiers, and source() returns None on all 33 variants.
#[test]
fn local_declaration_errors_render_secret_free_identifier_spellings_and_none_error_source() {
    // Arrange
    let cases: [(ChainDeclarationError, &str); 33] = [
        (
            ChainDeclarationError::UnknownIdentifierName {
                domain: ChainDeclarationDomain::Operation,
                unrecognized_name: "bad_op".to_owned(),
            },
            "operation",
        ),
        (
            ChainDeclarationError::UnknownWireCode {
                domain: ChainDeclarationDomain::InputSlot,
                wire_code: 0,
            },
            "input_slot",
        ),
        (
            ChainDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: 32_769,
                max_bytes: 32_768,
            },
            "32769",
        ),
        (
            ChainDeclarationError::DigestTranscriptLengthOverflow,
            "overflow",
        ),
        (
            ChainDeclarationError::ScopeCaip2NamespaceMismatch {
                chain: ChainIdentifier::Base,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
            "chainpq",
        ),
        (
            ChainDeclarationError::EmptyAllowedOperations,
            "allowed_operations",
        ),
        (
            ChainDeclarationError::ArchiveRecoveryDisallowedByScope,
            "recover_archive_envelope",
        ),
        (
            ChainDeclarationError::ContractAllowlistCountOutOfBounds {
                actual_count: 33,
                max_count: 32,
            },
            "33",
        ),
        (
            ChainDeclarationError::NamespaceAllowlistRequiresAssetReadOperation,
            "read_asset_supply_and_parameter_sets",
        ),
        (
            ChainDeclarationError::NamespaceAllowlistCountOutOfBounds {
                actual_count: 65,
                max_count: 64,
            },
            "65",
        ),
        (
            ChainDeclarationError::InvalidAliasNamespaceSpelling { byte_length: 129 },
            "129",
        ),
        (
            ChainDeclarationError::ServiceCaip2NamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
            "eip155",
        ),
        (
            ChainDeclarationError::DuplicateRegistryAndAdapterContracts,
            "distinct",
        ),
        (
            ChainDeclarationError::BaseConfidentialOrUnrestrictedPricingDisallowed,
            "public_plaintext_zero_price",
        ),
        (ChainDeclarationError::EmptyAdmittedFormSet, "non-empty"),
        (
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
            "guard",
        ),
        (
            ChainDeclarationError::QuorumEndpointCountBelowMinimum {
                actual_count: 2,
                min_count: MIN_QUORUM_ENDPOINT_COUNT,
            },
            "3",
        ),
        (
            ChainDeclarationError::StandaloneClassicalVerifierOnChainPq {
                verifier_form: VerifierForm::SchnorrG2Direct,
            },
            "schnorr_g2_direct",
        ),
        (
            ChainDeclarationError::ConjunctivePairingVerifierDisallowedByMode {
                verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
                pairing_mode: PqPairingPrecompileMode::DisabledStandaloneClassical,
            },
            "disabled_standalone_classical",
        ),
        (
            ChainDeclarationError::ProofCeilingOutOfBounds {
                actual_bytes: 4_096,
                max_bytes: MAX_CT_PROOF_PACKET_BYTES,
            },
            "4096",
        ),
        (
            ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: 32_768,
                min_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
            },
            "65536",
        ),
        (
            ChainDeclarationError::ValidatorSetBelowBftFloor {
                operator_count: 20,
                min_operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                single_operator_power_below_one_third: false,
            },
            "21",
        ),
        (
            ChainDeclarationError::InvalidBFreezeContinuitySnapshot,
            "B_freeze",
        ),
        (
            ChainDeclarationError::MemberChainMismatch {
                declared_chain: ChainIdentifier::Base,
                actual_chain: ChainIdentifier::ChainPq,
            },
            "chain_pq",
        ),
        (ChainDeclarationError::MemberCaip2ChainIdMismatch, "CAIP-2"),
        (
            ChainDeclarationError::ChainFormsMismatch {
                expected_forms: ChainFormsIdentifier::Evm,
                actual_forms: ChainFormsIdentifier::Pq,
            },
            "evm",
        ),
        (
            ChainDeclarationError::DisallowedArchiveEnvelopeForm {
                envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            },
            "envelope_ml_kem_1024_pairwise_secret_sync",
        ),
        (
            ChainDeclarationError::InvalidOperationDeclarationTable,
            "operation_declarations",
        ),
        (
            ChainDeclarationError::NonReadOnlyChainEffectDeclared {
                effect_posture: ChainEffectPosture::IrreversibleMutation,
                crash_repetition: ChainCrashRepetitionPolicy::NonIdempotentWrite,
                can_raise_post_admission_refusal: false,
            },
            "irreversible_mutation",
        ),
        (
            ChainDeclarationError::StageOperationOutsideAccessScope {
                operation: ChainOperation::RecoverArchiveEnvelope,
            },
            "recover_archive_envelope",
        ),
        (
            ChainDeclarationError::PostQuantumOnlyReleaseSetOnBase,
            "base",
        ),
        (
            ChainDeclarationError::DisallowedStageHashCardPolicy {
                chain: ChainIdentifier::Base,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                is_priced: true,
            },
            "deployment_hash_card_first_finder_escrow_public",
        ),
        (
            ChainDeclarationError::DisallowedStageVerifierForm {
                chain: ChainIdentifier::ChainPq,
                verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            },
            "schnorr_bn254_g2_first_message",
        ),
    ];

    let forbidden_debug_tokens = [
        "UnknownIdentifierName",
        "UnknownWireCode",
        "ScopeCaip2NamespaceMismatch",
        "ChainPq",
        "SchnorrG2Direct",
        "SchnorrBn254G2FirstMessage",
        "AlternativeDConjunctiveRegimeB",
        "DisabledStandaloneClassical",
        "FirstFinderEscrowPublic",
        "MlKem1024PairwiseSecretSync",
        "IrreversibleMutation",
        "NonIdempotentWrite",
        "RecoverArchiveEnvelope",
        "PublicPlaintextZeroPrice",
    ];

    // Act
    for (err, expected_token) in &cases {
        let rendered = err.to_string();
        let source = err.source();

        // Assert
        assert!(
            rendered.contains(expected_token),
            "expected '{expected_token}' in '{rendered}'"
        );
        for debug_token in forbidden_debug_tokens {
            assert!(
                !rendered.contains(debug_token),
                "unexpected Debug identifier '{debug_token}' in '{rendered}'"
            );
        }
        assert!(source.is_none());
    }
} // local_declaration_errors_render_secret_free_identifier_spellings_and_none_error_source

/// Covers: LC-04, LC04, BRANCH-DECLARATION-ERROR-SOURCE-UPSTREAM
/// Contract: ChainDeclarationError::from(ChainLedgerViewError) wraps LedgerViews unchanged, and all 4 upstream-wrapping variants format secret-free Display text and return Some(inner) recoverable by Error::downcast_ref equality.
/// Arrange: concrete ChainLedgerViewError, IdempotencyPrimitiveError, SecretWrapperError, and DeploymentIdentityError values.
/// Act: convert ChainLedgerViewError via ChainDeclarationError::from, wrap all 4 upstream errors, format Display, and downcast Error::source().
/// Assert: From::from equals ChainDeclarationError::LedgerViews(inner), Display is non-empty, and each source() downcasts to equal the exact upstream error.
#[test]
fn upstream_declaration_errors_convert_from_ledger_views_and_preserve_downcastable_opaque_sources()
{
    // Arrange
    let lv_inner = ChainLedgerViewError::ZeroTimestamp;
    let idem_inner = IdempotencyPrimitiveError::ZeroInputFingerprintDigest;
    let sec_inner = SecretWrapperError::EmptyDigestKey;
    let dep_inner = DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
        attempted_tier: SettlementTierIdentifier::Included,
    };

    // Act
    let lv_err = ChainDeclarationError::from(lv_inner.clone());
    let idem_err = ChainDeclarationError::IdempotencyPrimitives(idem_inner);
    let sec_err = ChainDeclarationError::SecretWrapper(sec_inner);
    let dep_err = ChainDeclarationError::DeploymentIdentity(dep_inner.clone());

    // Assert
    assert_eq!(lv_err, ChainDeclarationError::LedgerViews(lv_inner.clone()));
    assert!(!lv_err.to_string().is_empty());
    assert!(!idem_err.to_string().is_empty());
    assert!(!sec_err.to_string().is_empty());
    assert!(!dep_err.to_string().is_empty());
    assert_eq!(
        lv_err
            .source()
            .and_then(|s| s.downcast_ref::<ChainLedgerViewError>()),
        Some(&lv_inner)
    );
    assert_eq!(
        idem_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&idem_inner)
    );
    assert_eq!(
        sec_err
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&sec_inner)
    );
    assert_eq!(
        dep_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&dep_inner)
    );
} // upstream_declaration_errors_convert_from_ledger_views_and_preserve_downcastable_opaque_sources

fn assert_estimation_form_projection(form: ResourceEstimationInputForm) {
    let expected_forms = match form {
        ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        )
        | ResourceEstimationInputForm::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr
                | ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
                | ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
            )
            | ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr
                | ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
                | ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
            ),
        ) => ChainFormsIdentifier::Evm,
        ResourceEstimationInputForm::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        )
        | ResourceEstimationInputForm::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22
                | ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
            )
            | ChainStatementTranscriptFormDescriptor::RecipientPop(
                ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey
                | ChainPopTranscriptFormDescriptor::PqAlternativeDDual,
            ),
        ) => ChainFormsIdentifier::Pq,
        ResourceEstimationInputForm::BorrowedSignedIntent(f) => match f.caip2_namespace() {
            Caip2ChainNamespace::Eip155 => ChainFormsIdentifier::Evm,
            Caip2ChainNamespace::ChainPq => ChainFormsIdentifier::Pq,
        },
        ResourceEstimationInputForm::BorrowedClaimVoucher(f) => match f.principal_form() {
            PrincipalIdFormDescriptor::EvmBytes20 => ChainFormsIdentifier::Evm,
            PrincipalIdFormDescriptor::ProtocolBytes64 => ChainFormsIdentifier::Pq,
        },
    };
    let expected_borrows = match form {
        ResourceEstimationInputForm::UnsignedIntentTranscript(_)
        | ResourceEstimationInputForm::StatementTranscript(_) => false,
        ResourceEstimationInputForm::BorrowedSignedIntent(_)
        | ResourceEstimationInputForm::BorrowedClaimVoucher(_) => true,
    };
    assert_eq!(form.chain_forms_identifier(), expected_forms);
    assert_eq!(form.borrows_single_use_product(), expected_borrows);
}

macro_rules! assert_slot_forms_projection {
    ($ty:ident, $forms:expr) => {{
        let (expected_op, expected_chain) = match $forms {
            $ty::ReadServiceDeclaration(f) => {
                (ChainOperation::ReadServiceDeclaration, f.chain_identifier)
            }
            $ty::CurrentSettlementReference(f) => (
                ChainOperation::CurrentSettlementReference,
                f.chain_identifier,
            ),
            $ty::InspectReferenceTier(f) => {
                (ChainOperation::InspectReferenceTier, f.chain_identifier)
            }
            $ty::EvaluateAuthorization(f) => {
                (ChainOperation::EvaluateAuthorization, f.chain_identifier)
            }
            $ty::EvaluateAuthorizationBatch(f) => (
                ChainOperation::EvaluateAuthorizationBatch,
                f.chain_identifier,
            ),
            $ty::ReadDeploymentAndLocators(f) => (
                ChainOperation::ReadDeploymentAndLocators,
                f.chain_identifier,
            ),
            $ty::ReadAssetSupplyAndParameterSets(f) => (
                ChainOperation::ReadAssetSupplyAndParameterSets,
                f.chain_identifier,
            ),
            $ty::ReadEntitlementTransitionsAndLocks(f) => (
                ChainOperation::ReadEntitlementTransitionsAndLocks,
                f.chain_identifier,
            ),
            $ty::ReadGrantRequestsBatch(f) => {
                (ChainOperation::ReadGrantRequestsBatch, f.chain_identifier)
            }
            $ty::ReadAccountAndEnvelopeKeys(f) => (
                ChainOperation::ReadAccountAndEnvelopeKeys,
                f.chain_identifier,
            ),
            $ty::VerifyStateAndEventProofs(f) => (
                ChainOperation::VerifyStateAndEventProofs,
                f.chain_identifier,
            ),
            $ty::RecoverArchiveEnvelope(f) => {
                (ChainOperation::RecoverArchiveEnvelope, f.chain_identifier)
            }
            $ty::EstimateFeeAndResources(f) => {
                (ChainOperation::EstimateFeeAndResources, f.chain_identifier)
            }
        };
        assert_eq!($forms.operation(), expected_op);
        assert_eq!($forms.chain_identifier(), expected_chain);
    }};
}

/// Covers: LC-01, LC-03, LC-04, LC-05, LC-06, LC-07, LC-08, LC-10, LC-11, FF-04, LI-01, R10, R11, R13, LC04, LC09, BS29, S23, S43, X33, BRANCH-SCOPE-TRY-NEW-INFALLIBLE-AND-NARROWING-VALID, BRANCH-BASE-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID, BRANCH-BFREEZE-SUMMARY-POSTURE-AND-VALID-SNAPSHOT, BRANCH-PQ-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID, BRANCH-MEMBER-DECLARATION-TRY-NEW-INFALLIBLE-VALID-AND-ACCESSORS, BRANCH-STAGE-PLAN-PARAMS-VALID-INFALLIBLE-AND-SLOT-FORMS
/// Contract: deterministic seeded proptest strategies emit valid instances across all 9 wire-coded identifiers, all 7 narrowed subsets, ValidatedBasePricingPolicySet, ChainAccessScope, BaseServiceCapabilities, ImportedHardBFreezeSnapshot, ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilities, ChainServiceCapabilities, ChainMemberDeclaration, ResourceEstimationInputForm, ChainStagePlanParams, ChainInputForms, and ChainOutputForms that satisfy boundary round-trip and domain invariants.
/// Arrange: deterministic TestRunner (32 cases) over all 28 exported test-support proptest strategies.
/// Act: sample and verify invariants across every generated identifier, subset, scope, capability, snapshot, member declaration, stage plan, and thirteen-operation slot form bundle.
/// Assert: every wire-coded identifier round-trips name() and wire_code(); every estimation form projects its exact ChainFormsIdentifier and single-use borrow flag; every scope contains itself and round-trips into_chain_narrowing; every capability, snapshot, member declaration, and stage plan satisfies its protocol invariants; and every slot form bundle projects its variant's exact ChainOperation and inner ChainIdentifier.
#[test]
fn proptest_closed_identifiers_subsets_scopes_capabilities_members_plans_and_slot_forms_preserve_invariants()
 {
    // Arrange
    let mut runner = TestRunner::new(ProptestConfig::with_cases(32));

    // Act
    let id_outcome = runner.run(
        &(
            arb_chain_declaration_domain(),
            arb_chain_operation(),
            arb_chain_input_slot(),
            arb_chain_output_slot(),
            arb_chain_cross_slot_relation(),
            arb_chain_effect_posture(),
            arb_chain_finality_mode(),
            arb_chain_crash_repetition_policy(),
            arb_priced_settlement_tier(),
        ),
        |(d, op, ins, outs, rel, eff, fin, crash, tier)| {
            assert_eq!(ChainDeclarationDomain::try_from_name(d.name()), Ok(d));
            assert_eq!(ChainOperation::try_from_wire_code(op.wire_code()), Ok(op));
            assert_eq!(ChainInputSlot::try_from_name(ins.name()), Ok(ins));
            assert_eq!(
                ChainOutputSlot::try_from_wire_code(outs.wire_code()),
                Ok(outs)
            );
            assert_eq!(ChainCrossSlotRelation::try_from_name(rel.name()), Ok(rel));
            assert_eq!(ChainEffectPosture::try_from_name(eff.name()), Ok(eff));
            assert_eq!(
                ChainFinalityMode::try_from_wire_code(fin.wire_code()),
                Ok(fin)
            );
            assert_eq!(
                ChainCrashRepetitionPolicy::try_from_name(crash.name()),
                Ok(crash)
            );
            assert_eq!(PricedSettlementTier::try_from_name(tier.name()), Ok(tier));
            assert_ne!(
                tier.into_settlement_tier(),
                SettlementTierIdentifier::Included
            );
            Ok(())
        },
    );

    // Assert
    id_outcome.expect("wire-coded identifier proptest must pass");

    runner
        .run(
            &(
                arb_non_archive_chain_operation(),
                arb_base_unpriced_hash_card_form(),
                arb_chain_pq_priced_hash_card_form(),
                arb_pure_lattice_pq_verifier_form(),
                arb_chain_pq_admitted_verifier_form(),
                arb_base_recipient_archive_envelope_form(),
                arb_chain_pq_recipient_archive_envelope_form(),
                arb_validated_base_pricing_policy_set(),
                arb_resource_estimation_input_form(),
            ),
            |(non_arch, base_hc, pq_hc, pure_v, pq_v, base_env, pq_env, pol, est)| {
                assert_ne!(
                    non_arch.into_chain_operation(),
                    ChainOperation::RecoverArchiveEnvelope
                );
                assert_ne!(
                    base_hc.into_hash_card_form(),
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
                );
                assert_ne!(
                    pq_hc.into_hash_card_form(),
                    DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
                );
                assert!(pure_v.into_verifier_form().uses_lattice_verifier());
                assert!(pq_v.into_verifier_form().uses_lattice_verifier());
                assert!(
                    base_env
                        .into_envelope_form()
                        .envelope_algebra()
                        .is_recipient_delivery_algebra()
                );
                assert!(
                    pq_env
                        .into_envelope_form()
                        .envelope_algebra()
                        .is_recipient_delivery_algebra()
                );
                assert!(!pol.into_pricing_policy_set().is_empty());
                assert_estimation_form_projection(est);
                Ok(())
            },
        )
        .expect("narrowed subset proptest must pass");

    runner
        .run(
            &(
                arb_chain_access_scope(),
                arb_base_service_capabilities(),
                arb_imported_hard_b_freeze_snapshot(),
                arb_chain_pq_b_freeze_continuity_summary(),
                arb_chain_pq_service_capabilities(),
                arb_chain_service_capabilities(),
                arb_chain_member_declaration(),
                arb_chain_stage_plan_params(),
                arb_chain_input_forms(),
                arb_chain_output_forms(),
            ),
            |(scope, base_c, snap, bfreeze, pq_c, svc_c, decl, plan, in_f, out_f)| {
                assert!(scope.contains_subscope(&scope));
                assert_eq!(
                    scope.clone().into_chain_narrowing().into_access_scope(),
                    scope
                );
                assert!(base_c.confidential_paid_catalogs_disabled());
                assert!(snap.base_freeze_block_height() >= 1);
                let expected_posture = match bfreeze {
                    ChainPqBFreezeContinuitySummary::PreCutoverBaseLive => {
                        BFreezeContinuityPosture::PreCutoverBaseLive
                    }
                    ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(_) => {
                        BFreezeContinuityPosture::ImportedHardBFreezeSnapshot
                    }
                };
                assert_eq!(bfreeze.posture(), expected_posture);
                assert!(pq_c.ct_jmt_512_proof_ceiling_bytes() <= MAX_CT_PROOF_PACKET_BYTES);
                assert!(svc_c.quorum_endpoint_count() >= MIN_QUORUM_ENDPOINT_COUNT);
                assert!(!decl.performs_irreversible_effect());
                assert!(
                    plan.required_access_scope()
                        .admits_operation(plan.operation())
                );
                if plan.is_priced_deployment() {
                    assert!(
                        plan.minimum_settlement_tier()
                            .satisfies_minimum(SettlementTierIdentifier::Soft)
                    );
                }
                assert_slot_forms_projection!(ChainInputForms, &in_f);
                assert_slot_forms_projection!(ChainOutputForms, &out_f);
                Ok(())
            },
        )
        .expect("composite declaration proptest must pass");
} // proptest_closed_identifiers_subsets_scopes_capabilities_members_plans_and_slot_forms_preserve_invariants
