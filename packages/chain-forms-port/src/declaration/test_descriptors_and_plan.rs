//! Unit tests for closed bounded form descriptors, resolution rules, stage plan parameters, and static declarations (`CR-09`, `LC04`, `BS32`, `BS33`, `S32`, `X33`).

use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementVersion,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EntitlementIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
    SignatureSchemeId,
};

use super::interface::InternalAdmissionReturn;
use super::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclaration, ChainFormsDeclarationError,
    ChainFormsDeclarationOverrides, ChainFormsDeclarationValidatedSuccessReturn, ChainFormsDomain,
    ChainFormsIdentifier, ChainFormsPlanConstructorParamsOverrides, ChainFormsPlanParams,
    ChainFormsPlanParamsOverrides, ChainFormsPlanParamsValidatedSuccessReturn,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor, ChainWordLayout,
    EVM_CHAIN_FORMS_DECLARATION, EVM_TRANSCRIPT_DIGEST_BYTES, PQ_CHAIN_FORMS_DECLARATION,
    PQ_TRANSCRIPT_DIGEST_BYTES, StatementTranscriptKind, build_chain_forms_declaration,
    build_chain_forms_plan_constructor_params, build_chain_forms_plan_params,
};

fn assert_descriptor_round_trip<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    code_fn: fn(T) -> u8,
    admit_name: fn(&str) -> InternalAdmissionReturn<T>,
    admit_code: fn(u8) -> InternalAdmissionReturn<T>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + for<'a> TryFrom<&'a str, Error = ChainFormsDeclarationError>
        + TryFrom<u8, Error = ChainFormsDeclarationError>,
{
    for (idx, item) in all.iter().copied().enumerate() {
        assert_eq!(Some(usize::from(code_fn(item))), idx.checked_add(1));
        assert_eq!(admit_name(name_fn(item)), Ok(item));
        assert_eq!(T::try_from(name_fn(item)), Ok(item));
        assert_eq!(admit_code(code_fn(item)), Ok(item));
        assert_eq!(T::try_from(code_fn(item)), Ok(item));
    }
}

fn assert_descriptor_boundary_refusals<T: Eq + std::fmt::Debug>(
    domain: ChainFormsDomain,
    bad_name: &str,
    out_of_range_code: u8,
    admit_name: fn(&str) -> InternalAdmissionReturn<T>,
    admit_code: fn(u8) -> InternalAdmissionReturn<T>,
) {
    assert_eq!(
        admit_name(bad_name),
        Err(ChainFormsDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: bad_name.to_owned(),
        })
    );
    assert_eq!(
        admit_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        admit_code(out_of_range_code),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain,
            wire_code: out_of_range_code,
        })
    );
}

/// Covers: BS33, BRANCH-FORM-DESCRIPTOR-SPELLING-WIRE-CODE-AND-ADMISSION
/// Contract: every closed form-descriptor enum projects distinct lowercase snake-case spellings and nonzero u8 wire codes, admits known spellings and wire codes, and refuses unknown spellings and 0_u8/out-of-range wire codes.
/// Arrange: ALL slices of ChainIdentityFormDescriptor (2), ChainDeliveryTranscriptFormDescriptor (5), ChainPopTranscriptFormDescriptor (5), ChainStatementTranscriptFormDescriptor (10), and ChainIntentTranscriptFormDescriptor (2).
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on known and unrecognized inputs.
/// Assert: known inputs round-trip to Ok(descriptor) while unknown spellings and 0_u8/out-of-range codes return UnknownIdentifierName or UnknownWireCode with the exact ChainFormsDomain.
#[test]
fn form_descriptors_round_trip_spellings_and_wire_codes_and_refuse_unknown_boundaries() {
    // Arrange
    let identity_all = ChainIdentityFormDescriptor::ALL;
    let delivery_all = ChainDeliveryTranscriptFormDescriptor::ALL;
    let pop_all = ChainPopTranscriptFormDescriptor::ALL;
    let statement_all = ChainStatementTranscriptFormDescriptor::ALL;
    let intent_all = ChainIntentTranscriptFormDescriptor::ALL;

    // Act
    let statement_codes = statement_all.map(ChainStatementTranscriptFormDescriptor::wire_code);

    // Assert
    assert_eq!(statement_all.len(), 10);
    assert_eq!(statement_codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_descriptor_round_trip(
        &identity_all,
        ChainIdentityFormDescriptor::name,
        ChainIdentityFormDescriptor::wire_code,
        ChainIdentityFormDescriptor::try_from_name,
        ChainIdentityFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_round_trip(
        &delivery_all,
        ChainDeliveryTranscriptFormDescriptor::name,
        ChainDeliveryTranscriptFormDescriptor::wire_code,
        ChainDeliveryTranscriptFormDescriptor::try_from_name,
        ChainDeliveryTranscriptFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_round_trip(
        &pop_all,
        ChainPopTranscriptFormDescriptor::name,
        ChainPopTranscriptFormDescriptor::wire_code,
        ChainPopTranscriptFormDescriptor::try_from_name,
        ChainPopTranscriptFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_round_trip(
        &statement_all,
        ChainStatementTranscriptFormDescriptor::name,
        ChainStatementTranscriptFormDescriptor::wire_code,
        ChainStatementTranscriptFormDescriptor::try_from_name,
        ChainStatementTranscriptFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_round_trip(
        &intent_all,
        ChainIntentTranscriptFormDescriptor::name,
        ChainIntentTranscriptFormDescriptor::wire_code,
        ChainIntentTranscriptFormDescriptor::try_from_name,
        ChainIntentTranscriptFormDescriptor::try_from_wire_code,
    );

    assert_descriptor_boundary_refusals(
        ChainFormsDomain::IdentityForm,
        "chain_identity_unknown",
        3_u8,
        ChainIdentityFormDescriptor::try_from_name,
        ChainIdentityFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_boundary_refusals(
        ChainFormsDomain::DeliveryTranscriptForm,
        "delivery_transcript_pq_schnorr",
        6_u8,
        ChainDeliveryTranscriptFormDescriptor::try_from_name,
        ChainDeliveryTranscriptFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_boundary_refusals(
        ChainFormsDomain::PopTranscriptForm,
        "pop_transcript_pq_schnorr",
        6_u8,
        ChainPopTranscriptFormDescriptor::try_from_name,
        ChainPopTranscriptFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_boundary_refusals(
        ChainFormsDomain::StatementTranscriptForm,
        "statement_transcript_unknown",
        11_u8,
        ChainStatementTranscriptFormDescriptor::try_from_name,
        ChainStatementTranscriptFormDescriptor::try_from_wire_code,
    );
    assert_descriptor_boundary_refusals(
        ChainFormsDomain::IntentTranscriptForm,
        " unknown ",
        3_u8,
        ChainIntentTranscriptFormDescriptor::try_from_name,
        ChainIntentTranscriptFormDescriptor::try_from_wire_code,
    );
} // form_descriptors_round_trip_spellings_and_wire_codes_and_refuse_unknown_boundaries

/// Covers: LC04, BS32, BS33, S32, X33, BRANCH-FORM-DESCRIPTOR-LAYOUT-AND-SLOT-PROJECTIONS
/// Contract: closed form descriptors project chain member, word layout, principal/entitlement widths, statement version, shared_t3_context_digest flag, CAIP-2 namespace, and compatibility predicates strictly from the descriptor variant alone.
/// Arrange: representative variants across ChainIdentityFormDescriptor, ChainDeliveryTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor, and ChainIntentTranscriptFormDescriptor.
/// Act: evaluate all deterministic layout and slot projection methods on each descriptor.
/// Assert: every projection matches the declared Base evm (20B/32B, 32B words, eip155) versus Chain_PQ pq (64B/64B, 64B words, chainpq) and S32/X33 invariants.
#[test]
fn form_descriptors_project_deterministic_layout_width_and_slot_properties() {
    // Arrange
    let evm_id = ChainIdentityFormDescriptor::EvmBytes20;
    let pq_id = ChainIdentityFormDescriptor::PqBytes64Native;
    let evm_alt_d = ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive;
    let pq_lnp = ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22;
    let pq_pop = ChainPopTranscriptFormDescriptor::PqAlternativeDDual;
    let wrapped_del = ChainStatementTranscriptFormDescriptor::Delivery(evm_alt_d);
    let wrapped_pop = ChainStatementTranscriptFormDescriptor::RecipientPop(pq_pop);
    let evm_intent =
        ChainIntentTranscriptFormDescriptor::for_chain_forms(ChainFormsIdentifier::Evm);
    let pq_intent = ChainIntentTranscriptFormDescriptor::for_chain_forms(ChainFormsIdentifier::Pq);

    // Act
    let evm_principal_width = evm_id.principal_byte_width();
    let pq_principal_width = pq_id.principal_byte_width();

    // Assert
    assert_eq!(evm_id.chain_forms_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(evm_id.word_layout(), ChainWordLayout::EvmWords256);
    assert_eq!(
        evm_id.output_principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        evm_id.output_entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(evm_principal_width, EVM_PRINCIPAL_ID_BYTES);
    assert!(evm_id.requires_handshake_key_commitment_slot());
    assert_eq!(
        evm_id.required_pq_anchor_form(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert!(evm_id.admits_did_anchor_form(DidDocumentAnchorFormDescriptor::OnChainJcsDigest));
    assert!(
        !evm_id.admits_did_anchor_form(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile)
    );

    assert_eq!(pq_id.chain_forms_identifier(), ChainFormsIdentifier::Pq);
    assert_eq!(pq_id.word_layout(), ChainWordLayout::PqWords512);
    assert_eq!(
        pq_id.output_principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        pq_id.output_entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(pq_principal_width, BYTES64_IDENTIFIER_BYTES);
    assert!(!pq_id.requires_handshake_key_commitment_slot());

    assert_eq!(
        evm_alt_d.statement_version(),
        DeliveryStatementVersion::AlternativeDConjunctive
    );
    assert!(evm_alt_d.carries_shared_t3_context_digest());
    assert!(evm_alt_d.admits_statement_form(
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
    ));
    assert!(!pq_lnp.carries_shared_t3_context_digest());
    assert!(
        !pq_lnp.admits_statement_form(
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
        )
    );

    assert!(pq_pop.admits_pop_form(PopStatementFormDescriptor::AlternativeDDualPop));
    assert!(!pq_pop.admits_pop_form(PopStatementFormDescriptor::SchnorrBls12_381Pop));
    assert!(!pq_pop.admits_pop_form(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding));

    assert_eq!(
        wrapped_del.kind(),
        StatementTranscriptKind::DeliverySettlement
    );
    assert_eq!(wrapped_del.delivery_form(), Some(evm_alt_d));
    assert_eq!(wrapped_del.pop_form(), None);
    assert_eq!(
        wrapped_pop.kind(),
        StatementTranscriptKind::RecipientPopRegistration
    );
    assert_eq!(wrapped_pop.delivery_form(), None);
    assert_eq!(wrapped_pop.pop_form(), Some(pq_pop));

    assert_eq!(evm_intent.caip2_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        evm_intent.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        evm_intent.signing_digest_bytes(),
        EVM_TRANSCRIPT_DIGEST_BYTES
    );
    assert_eq!(evm_intent.txid_bytes(), EVM_TRANSCRIPT_DIGEST_BYTES);
    assert!(evm_intent.admits_signer_scheme(SignatureSchemeId::Secp256k1, IntentActionKind::Lock));
    assert!(!evm_intent.admits_signer_scheme(
        SignatureSchemeId::Secp256k1,
        IntentActionKind::RotatePqKeyCommitment
    ));

    assert_eq!(pq_intent.caip2_namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(
        pq_intent.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(pq_intent.signing_digest_bytes(), PQ_TRANSCRIPT_DIGEST_BYTES);
    assert_eq!(pq_intent.txid_bytes(), PQ_TRANSCRIPT_DIGEST_BYTES);
    assert!(pq_intent.admits_signer_scheme(SignatureSchemeId::MlDsa87, IntentActionKind::Lock));
    assert!(!pq_intent.admits_signer_scheme(SignatureSchemeId::Ed25519, IntentActionKind::Lock));
} // form_descriptors_project_deterministic_layout_width_and_slot_properties

/// Covers: CR-09, S32, BRANCH-DELIVERY-TRANSCRIPT-FORM-RESOLVE-CLASSICAL-ON-PQ-REFUSED, BRANCH-DELIVERY-TRANSCRIPT-FORM-RESOLVE-ADMITTED
/// Contract: ChainDeliveryTranscriptFormDescriptor::resolve selects the unique transcript form across all admitted (chain_forms, statement_form) pairs and refuses standalone classical ChainedSchnorr* forms on Chain_PQ.
/// Arrange: all 16 DeliveryStatementFormDescriptor variants paired with ChainFormsIdentifier::Evm and ChainFormsIdentifier::Pq.
/// Act: invoke ChainDeliveryTranscriptFormDescriptor::resolve on all 32 (chain_forms, statement_form) pairs.
/// Assert: all 16 resolve on Evm, the 8 lattice and Alternative D forms resolve on Pq, and all 8 ChainedSchnorr* forms on Pq fail with UnsupportedStatementFormForChain.
#[test]
fn delivery_transcript_form_resolve_admits_supported_pairs_and_refuses_classical_on_pq() {
    // Arrange
    let all_statements = DeliveryStatementFormDescriptor::ALL;

    let evm = ChainFormsIdentifier::Evm;

    // Act
    let first_evm = ChainDeliveryTranscriptFormDescriptor::resolve(evm, all_statements[0]);

    // Assert
    assert_eq!(
        first_evm,
        Ok(ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr)
    );
    for stmt in all_statements {
        let evm_expected = match stmt.statement_version() {
            DeliveryStatementVersion::ChainedSchnorr => {
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr
            }
            DeliveryStatementVersion::UnchainedLnp22 => {
                ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
            }
            DeliveryStatementVersion::AlternativeDConjunctive => {
                ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive
            }
        };
        assert_eq!(
            ChainDeliveryTranscriptFormDescriptor::resolve(evm, stmt),
            Ok(evm_expected)
        );

        let pq_actual =
            ChainDeliveryTranscriptFormDescriptor::resolve(ChainFormsIdentifier::Pq, stmt);
        match stmt.statement_version() {
            DeliveryStatementVersion::ChainedSchnorr => {
                assert_eq!(
                    pq_actual,
                    Err(
                        ChainFormsDeclarationError::UnsupportedStatementFormForChain {
                            chain_forms: ChainFormsIdentifier::Pq,
                            statement_form: stmt,
                        }
                    )
                );
            }
            DeliveryStatementVersion::UnchainedLnp22 => {
                assert_eq!(
                    pq_actual,
                    Ok(ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22)
                );
            }
            DeliveryStatementVersion::AlternativeDConjunctive => {
                assert_eq!(
                    pq_actual,
                    Ok(ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive)
                );
            }
        }
    }
} // delivery_transcript_form_resolve_admits_supported_pairs_and_refuses_classical_on_pq

/// Covers: CR-09, BRANCH-POP-TRANSCRIPT-FORM-RESOLVE-PAIRWISE-REFUSED, BRANCH-POP-TRANSCRIPT-FORM-RESOLVE-CLASSICAL-ON-PQ-REFUSED, BRANCH-POP-TRANSCRIPT-FORM-RESOLVE-ADMITTED
/// Contract: ChainPopTranscriptFormDescriptor::resolve refuses Q17g pairwise device-binding PoPs on both chains, refuses standalone classical Schnorr PoPs on Chain_PQ, and resolves admitted recipient PoPs.
/// Arrange: all 7 PopStatementFormDescriptor variants paired with ChainFormsIdentifier::Evm and ChainFormsIdentifier::Pq.
/// Act: invoke ChainPopTranscriptFormDescriptor::resolve across all 14 (chain_forms, pop_form) pairs.
/// Assert: Q17g pairwise forms fail with PairwisePopDisallowedOnChain, Schnorr* on Pq fail with UnsupportedPopFormForChain, and recipient forms resolve to their exact transcript descriptor.
#[test]
fn pop_transcript_form_resolve_enforces_recipient_only_and_post_quantum_rules() {
    // Arrange
    let evm = ChainFormsIdentifier::Evm;
    let pq = ChainFormsIdentifier::Pq;

    let alt_d_pop = PopStatementFormDescriptor::AlternativeDDualPop;

    // Act
    let evm_alt_d = ChainPopTranscriptFormDescriptor::resolve(evm, alt_d_pop);
    let pq_alt_d = ChainPopTranscriptFormDescriptor::resolve(pq, alt_d_pop);

    // Assert
    for pairwise in [
        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
    ] {
        assert_eq!(
            ChainPopTranscriptFormDescriptor::resolve(evm, pairwise),
            Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form: pairwise })
        );
        assert_eq!(
            ChainPopTranscriptFormDescriptor::resolve(pq, pairwise),
            Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form: pairwise })
        );
    }
    for classical in [
        PopStatementFormDescriptor::SchnorrBls12_381Pop,
        PopStatementFormDescriptor::SchnorrBn254Pop,
    ] {
        assert_eq!(
            ChainPopTranscriptFormDescriptor::resolve(evm, classical),
            Ok(ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr)
        );
        assert_eq!(
            ChainPopTranscriptFormDescriptor::resolve(pq, classical),
            Err(ChainFormsDeclarationError::UnsupportedPopFormForChain {
                chain_forms: pq,
                pop_form: classical,
            })
        );
    }
    for mlwe in [
        PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
        PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
    ] {
        assert_eq!(
            ChainPopTranscriptFormDescriptor::resolve(evm, mlwe),
            Ok(ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey)
        );
        assert_eq!(
            ChainPopTranscriptFormDescriptor::resolve(pq, mlwe),
            Ok(ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey)
        );
    }
    assert_eq!(
        evm_alt_d,
        Ok(ChainPopTranscriptFormDescriptor::EvmAlternativeDDual)
    );
    assert_eq!(
        pq_alt_d,
        Ok(ChainPopTranscriptFormDescriptor::PqAlternativeDDual)
    );
} // pop_transcript_form_resolve_enforces_recipient_only_and_post_quantum_rules

/// Covers: LC04, BS32, BS33, X33, BRANCH-PLAN-PARAMS-CONSTRUCT-FOR-IDENTIFIER, BRANCH-PLAN-PARAMS-VALIDATE-INCONSISTENT, BRANCH-PLAN-PARAMS-VALIDATE-VALID, BRANCH-MEMBER-DECLARATION-FOR-IDENTIFIER, BRANCH-MEMBER-DECLARATION-VALIDATE-INCONSISTENT, BRANCH-MEMBER-DECLARATION-VALIDATE-VALID
/// Contract: ChainFormsPlanParams::for_identifier and ChainFormsDeclaration::for_identifier derive internally consistent stage parameters and static declarations that pass validate() and refuse any tampered cross-chain field.
/// Arrange: valid Evm and Pq plan params and static declarations plus tampered copies altering word_layout, namespace, principal_form, entitlement_form, voucher_form, or post-admission refusal flags.
/// Act: invoke ChainFormsPlanParams::validate and ChainFormsDeclaration::validate on valid and tampered instances.
/// Assert: canonical Evm and Pq instances return Ok(*ValidatedSuccessReturn) while every tampered copy fails closed with InconsistentPlanParams or InconsistentDeclaration.
#[test]
fn plan_params_and_member_declarations_validate_canonical_projections_and_refuse_tampering() {
    // Arrange
    let evm_plan = ChainFormsPlanParams::for_identifier(build_chain_forms_plan_constructor_params(
        ChainFormsPlanConstructorParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Evm),
            ..ChainFormsPlanConstructorParamsOverrides::default()
        },
    ));
    let pq_plan = ChainFormsPlanParams::for_identifier(build_chain_forms_plan_constructor_params(
        ChainFormsPlanConstructorParamsOverrides {
            identifier: Some(ChainFormsIdentifier::Pq),
            release_compatibility_form: Some(
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ),
            ..ChainFormsPlanConstructorParamsOverrides::default()
        },
    ));
    let bad_plan_layout = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        expected_word_layout: Some(ChainWordLayout::PqWords512),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let bad_plan_namespace = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        expected_caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let bad_plan_principal = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        expected_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let bad_plan_entitlement = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Pq),
        expected_entitlement_form: Some(EntitlementIdFormDescriptor::EvmUint256),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let bad_plan_voucher = build_chain_forms_plan_params(ChainFormsPlanParamsOverrides {
        expected_chain_forms: Some(ChainFormsIdentifier::Evm),
        expected_claim_voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        ..ChainFormsPlanParamsOverrides::default()
    });
    let evm_decl = ChainFormsDeclaration::for_identifier(ChainFormsIdentifier::Evm);
    let pq_decl = ChainFormsDeclaration::for_identifier(ChainFormsIdentifier::Pq);
    let tampered_decl = build_chain_forms_declaration(ChainFormsDeclarationOverrides {
        identifier: Some(ChainFormsIdentifier::Pq),
        can_raise_post_admission_refusal: Some(false),
        ..ChainFormsDeclarationOverrides::default()
    });

    // Act
    let evm_plan_result = evm_plan.validate();
    let pq_plan_result = pq_plan.validate();
    let evm_decl_result = evm_decl.validate();
    let pq_decl_result = pq_decl.validate();

    // Assert
    assert_eq!(
        evm_plan_result,
        Ok(ChainFormsPlanParamsValidatedSuccessReturn {
            identifier: ChainFormsIdentifier::Evm,
        })
    );
    assert_eq!(
        pq_plan_result,
        Ok(ChainFormsPlanParamsValidatedSuccessReturn {
            identifier: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_plan_layout.validate(),
        Err(ChainFormsDeclarationError::InconsistentPlanParams {
            identifier: ChainFormsIdentifier::Evm,
        })
    );
    assert_eq!(
        bad_plan_namespace.validate(),
        Err(ChainFormsDeclarationError::InconsistentPlanParams {
            identifier: ChainFormsIdentifier::Evm,
        })
    );
    assert_eq!(
        bad_plan_principal.validate(),
        Err(ChainFormsDeclarationError::InconsistentPlanParams {
            identifier: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_plan_entitlement.validate(),
        Err(ChainFormsDeclarationError::InconsistentPlanParams {
            identifier: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        bad_plan_voucher.validate(),
        Err(ChainFormsDeclarationError::InconsistentPlanParams {
            identifier: ChainFormsIdentifier::Evm,
        })
    );
    assert_eq!(evm_decl, EVM_CHAIN_FORMS_DECLARATION);
    assert_eq!(pq_decl, PQ_CHAIN_FORMS_DECLARATION);
    assert!(!evm_decl.effect_posture.performs_irreversible_effect());
    assert_eq!(
        evm_decl.required_replay_mode,
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(
        pq_decl.rotation_authority_schemes,
        &[SignatureSchemeId::MlDsa87]
    );
    assert_eq!(
        evm_decl_result,
        Ok(ChainFormsDeclarationValidatedSuccessReturn {
            identifier: ChainFormsIdentifier::Evm,
        })
    );
    assert_eq!(
        pq_decl_result,
        Ok(ChainFormsDeclarationValidatedSuccessReturn {
            identifier: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        tampered_decl.validate(),
        Err(ChainFormsDeclarationError::InconsistentDeclaration {
            identifier: ChainFormsIdentifier::Pq,
        })
    );
} // plan_params_and_member_declarations_validate_canonical_projections_and_refuse_tampering
