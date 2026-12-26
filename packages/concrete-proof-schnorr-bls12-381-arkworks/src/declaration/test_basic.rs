//! Unit tests proving declaration assembly, static projections, closed-set ordering, and entropy-scope narrowing in [`super`].

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUsePayloadKind, SingleUseScope,
};
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainWordLayout,
};
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
    EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_draw_bounds,
};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use hashing_port::declaration::{HashingIdentifier, HashingSecurityTier};
use kem_port::declaration::{KemIdentifier, KemSupportedScopes};
use proof_port::declaration::{
    DeliveryProofChainingMode, DeliveryProofFinalityPosture, DeliveryProofIdentifier,
    DeliveryProofSoundnessMode,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, PAIRING_SCALAR_BYTES,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    SCHNORR_MINT_SCALAR_COUNT, SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
};

use super::{
    AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides,
    AssembleSchnorrBls12_381ArkworksDeclarationFn,
    AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides,
    AssembleSchnorrBls12_381ArkworksDeclarationPayloadOverrides, MAX_PROVER_MASKING_ENTROPY_BYTES,
    MIN_PROVER_MASKING_ENTROPY_BYTES, SchnorrBls12_381ArkworksDeclaration,
    SchnorrBls12_381ArkworksDeclarationError, SchnorrBls12_381ArkworksDeclarationOverrides,
    SchnorrBls12_381ArkworksDeclarationParamsOverrides,
    SchnorrBls12_381ArkworksInnerSelectionsOverrides,
    assemble_schnorr_bls12_381_arkworks_declaration,
    build_assemble_schnorr_bls12_381_arkworks_declaration_deps,
    build_assemble_schnorr_bls12_381_arkworks_declaration_params,
    build_assemble_schnorr_bls12_381_arkworks_declaration_payload,
    build_schnorr_bls12_381_arkworks_declaration,
    build_schnorr_bls12_381_arkworks_declaration_params,
    build_schnorr_bls12_381_arkworks_inner_selections,
    mock_assemble_schnorr_bls12_381_arkworks_declaration,
};

/// Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-DECLARATION-ASSEMBLE-STATIC-VALID
/// Contract: assemble_schnorr_bls12_381_arkworks_declaration and SchnorrBls12_381ArkworksDeclaration::try_new construct identical validated declarations bound to admitted settings, [32, 384] masking entropy bounds, both single-use scopes, and the five fixed inner family selections.
/// Arrange: valid deps, params, and payload built with admitted SchnorrBls12_381ArkworksSettings.
/// Act: invoke assemble_schnorr_bls12_381_arkworks_declaration via AssembleSchnorrBls12_381ArkworksDeclarationFn and SchnorrBls12_381ArkworksDeclaration::try_new.
/// Assert: both return equal Ok declarations with masking bounds [32, 384] strictly inside [MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH], member_declaration identifier SchnorrBls12_381Arkworks, admitted single-use scopes {AssetScope, EntitlementScope}, and all five inner selections matching the concrete specification.
#[test]
fn assemble_and_try_new_construct_identical_static_declaration() {
    // Arrange
    let assemble: AssembleSchnorrBls12_381ArkworksDeclarationFn =
        assemble_schnorr_bls12_381_arkworks_declaration;
    let deps = build_assemble_schnorr_bls12_381_arkworks_declaration_deps(
        AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides::default(),
    );
    let params = build_assemble_schnorr_bls12_381_arkworks_declaration_params(
        AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides::default(),
    );
    let payload = build_assemble_schnorr_bls12_381_arkworks_declaration_payload(
        AssembleSchnorrBls12_381ArkworksDeclarationPayloadOverrides::default(),
    );
    let direct_params = build_schnorr_bls12_381_arkworks_declaration_params(
        SchnorrBls12_381ArkworksDeclarationParamsOverrides {
            admitted_settings: Some(payload.admitted_settings),
        },
    );

    // Act
    let assembled =
        assemble(&deps, params, payload).expect("static declaration assembly must succeed");
    let direct = SchnorrBls12_381ArkworksDeclaration::try_new(direct_params)
        .expect("direct try_new must succeed");
    let mocked = mock_assemble_schnorr_bls12_381_arkworks_declaration(&deps, params, payload)
        .expect("mock assembly must succeed");

    // Assert
    assert_eq!(MIN_PROVER_MASKING_ENTROPY_BYTES, PAIRING_SCALAR_BYTES);
    assert_eq!(MIN_PROVER_MASKING_ENTROPY_BYTES, 32);
    assert_eq!(
        MAX_PROVER_MASKING_ENTROPY_BYTES,
        SCHNORR_TRANSFER_SCALAR_COUNT * BYTES64_IDENTIFIER_BYTES
    );
    assert_eq!(MAX_PROVER_MASKING_ENTROPY_BYTES, 384);
    const {
        assert!(MIN_PROVER_MASKING_ENTROPY_BYTES >= MIN_ENTROPY_DRAW_BYTE_LENGTH);
        assert!(MAX_PROVER_MASKING_ENTROPY_BYTES <= MAX_ENTROPY_DRAW_BYTE_LENGTH);
        assert!(
            SCHNORR_MINT_SCALAR_COUNT * BYTES64_IDENTIFIER_BYTES
                <= MAX_PROVER_MASKING_ENTROPY_BYTES
        );
    }
    assert_eq!(assembled, direct);
    assert_eq!(assembled, mocked);
    assert_eq!(assembled.admitted_settings(), payload.admitted_settings);
    assert_eq!(
        assembled.member_declaration().identifier(),
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert_eq!(
        assembled.admitted_single_use_scopes(),
        &BTreeSet::from([SingleUseScope::AssetScope, SingleUseScope::EntitlementScope,])
    );
    let expected_inner = build_schnorr_bls12_381_arkworks_inner_selections(
        SchnorrBls12_381ArkworksInnerSelectionsOverrides::default(),
    );
    assert_eq!(assembled.inner_selections(), expected_inner);
} // assemble_and_try_new_construct_identical_static_declaration

/// Covers: CD-01, CD-02, CD-03, CD-08, CR-09, BRANCH-DECLARATION-STATIC-PROJECTIONS
/// Contract: every getter on SchnorrBls12_381ArkworksDeclaration and SchnorrBls12_381ArkworksInnerSelections projects the exact classical BLS12-381 arkworks Schnorr identifiers, forms, custody rules, non-irreversible posture flags, and five fixed inner collaborator selections.
/// Arrange: a validated SchnorrBls12_381ArkworksDeclaration constructed via build_schnorr_bls12_381_arkworks_declaration.
/// Act: query every identity, capability, suite-construction, chaining, soundness, pairing-collaborator, form, admitted-set, secret/single-use custody, execution-posture, and inner-selection getter.
/// Assert: every returned identifier, form descriptor, BTreeSet, scope, and bool matches the exact classical BLS12-381 arkworks Schnorr contract.
#[test]
fn static_projections_match_classical_bls12_381_arkworks_contract() {
    // Arrange
    let declaration = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );

    // Act
    let inner = declaration.inner_selections();
    let expected_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(MIN_PROVER_MASKING_ENTROPY_BYTES),
        max_draw_byte_length: Some(MAX_PROVER_MASKING_ENTROPY_BYTES),
    });

    // Assert
    assert_eq!(
        declaration.identifier(),
        DeliveryProofIdentifier::SchnorrBls12_381Arkworks
    );
    assert_eq!(
        declaration.capability_choice(),
        AlgebraicCapabilityChoice::Bls12_381
    );
    assert_eq!(
        declaration.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
    );
    assert_eq!(
        declaration.statement_version(),
        DeliveryStatementVersion::ChainedSchnorr
    );
    assert_eq!(
        declaration.kem_construction(),
        SuiteKemConstructionIdentifier::Bb1DepthOne
    );
    assert_eq!(
        declaration.envelope_construction(),
        SuiteEnvelopeConstructionIdentifier::PairingElGamal
    );
    assert_eq!(
        declaration.proof_construction(),
        SuiteProofConstructionIdentifier::SchnorrFs
    );
    assert_eq!(
        declaration.compatibility_statement_form(),
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_eq!(
        declaration.chaining_mode(),
        DeliveryProofChainingMode::PreviousEnvelopeEoChainedTransfer
    );
    assert_eq!(
        declaration.soundness_mode(),
        DeliveryProofSoundnessMode::ClassicalRomPairingSchnorr
    );
    assert_eq!(declaration.lnp22_soundness_profile(), None);
    assert_eq!(
        declaration.hash_to_scalar(),
        SuiteHashToScalarIdentifier::Keccak256
    );
    assert_eq!(
        declaration.target_group_encoding(),
        SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537
    );
    assert_eq!(declaration.verifier_form(), VerifierForm::SchnorrG2Direct);
    assert_eq!(declaration.chain_forms(), SuiteChainFormsIdentifier::Evm);
    assert_eq!(
        declaration.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        declaration.entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        declaration.author_secret_key_form_on_transfer(),
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
    );
    assert_eq!(
        declaration.admitted_credential_forms(),
        &BTreeSet::from([
            CredentialForm::BonehBoyenBls12_381Asset,
            CredentialForm::BonehBoyenBls12_381Entitlement,
        ])
    );
    assert_eq!(
        declaration.admitted_statement_forms(),
        &BTreeSet::from([
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
        ])
    );
    assert_eq!(
        declaration.admitted_proof_forms(),
        &BTreeSet::from([
            DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        ])
    );
    assert_eq!(
        declaration.author_secret_material_kind(),
        SecretMaterialKind::RecipientEnvelopeSecret
    );
    assert_eq!(
        declaration.author_secret_custody_class(),
        SecretCustodyClass::CustodyProtected
    );
    assert_eq!(
        declaration.single_use_witness_material_kind(),
        SecretMaterialKind::ProtocolWitness
    );
    assert_eq!(
        declaration.single_use_witness_custody_class(),
        SecretCustodyClass::MemoryOnly
    );
    assert_eq!(
        declaration.single_use_payload_kind(),
        SingleUsePayloadKind::Secret
    );
    assert_eq!(
        declaration.single_use_commit_mode(),
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        declaration.finality_posture(),
        DeliveryProofFinalityPosture::NoIrreversibleEffect
    );
    assert!(!declaration.performs_irreversible_effect());
    assert!(declaration.can_raise_post_admission_refusal());
    assert!(!declaration.refusal_can_follow_own_effect());
    assert!(!declaration.uses_lattice_capability());
    assert!(declaration.uses_pairing_capability());
    assert_eq!(inner.entropy_identifier(), EntropyIdentifier::Os);
    assert_eq!(
        inner.entropy_handle_scope().allowed_draw_bounds(),
        expected_bounds
    );
    assert_eq!(inner.hashing_identifier(), HashingIdentifier::CtMerkle);
    assert_eq!(
        inner.hashing_security_tier(),
        HashingSecurityTier::PostQuantumCategory5
    );
    assert_eq!(inner.chain_forms_identifier(), ChainFormsIdentifier::Evm);
    assert_eq!(inner.chain_word_layout(), ChainWordLayout::EvmWords256);
    assert_eq!(
        inner.delivery_transcript_form(),
        ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr
    );
    assert_eq!(inner.kem_identifier(), KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(
        inner.kem_supported_scopes(),
        KemSupportedScopes::AssetAndEntitlement
    );
    assert_eq!(
        inner.envelope_identifier(),
        EnvelopeIdentifier::ElgamalBls12_381Arkworks
    );
    assert_eq!(
        inner.envelope_channel_role(),
        EnvelopeChannelRole::RecipientDelivery
    );
} // static_projections_match_classical_bls12_381_arkworks_contract

/// Covers: CR-09, BRANCH-DECLARATION-CLOSED-SET-ORDER
/// Contract: derived total Ord on declaration structs and narrowed declarations orders values deterministically by field order and reproduces canonical BTreeSet order without hash iteration.
/// Arrange: deps, params, payload, declaration params, and three declarations narrowed to distinct entropy sub-intervals [32, 64], [32, 192], and [64, 384].
/// Act: compare all values via Ord and insert the three declarations and their inner_selections into BTreeSets in reverse order.
/// Assert: reflexive comparisons yield Ordering::Equal, strictly ascending entropy sub-intervals order [32, 64] < [32, 192] < [64, 384], and BTreeSet iteration reproduces ascending order.
#[test]
fn closed_set_and_declaration_ordering_is_deterministic() {
    // Arrange
    let deps = build_assemble_schnorr_bls12_381_arkworks_declaration_deps(
        AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides::default(),
    );
    let params = build_assemble_schnorr_bls12_381_arkworks_declaration_params(
        AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides::default(),
    );
    let payload = build_assemble_schnorr_bls12_381_arkworks_declaration_payload(
        AssembleSchnorrBls12_381ArkworksDeclarationPayloadOverrides::default(),
    );
    let ctor_params = build_schnorr_bls12_381_arkworks_declaration_params(
        SchnorrBls12_381ArkworksDeclarationParamsOverrides::default(),
    );
    let base = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let low = base
        .try_narrow_entropy_scope(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(64),
            },
        ))
        .expect("[32, 64] must narrow within [32, 384]");
    let mid = base
        .try_narrow_entropy_scope(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(32),
                max_draw_byte_length: Some(192),
            },
        ))
        .expect("[32, 192] must narrow within [32, 384]");
    let high = base
        .try_narrow_entropy_scope(build_entropy_draw_bounds(
            EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(64),
                max_draw_byte_length: Some(384),
            },
        ))
        .expect("[64, 384] must narrow within [32, 384]");

    // Act
    let decl_ordered: Vec<SchnorrBls12_381ArkworksDeclaration> =
        BTreeSet::from([high.clone(), low.clone(), mid.clone()])
            .into_iter()
            .collect();
    let inner_ordered: Vec<_> = BTreeSet::from([
        high.inner_selections(),
        low.inner_selections(),
        mid.inner_selections(),
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(deps.cmp(&deps), Ordering::Equal);
    assert_eq!(params.cmp(&params), Ordering::Equal);
    assert_eq!(payload.cmp(&payload), Ordering::Equal);
    assert_eq!(ctor_params.cmp(&ctor_params), Ordering::Equal);
    assert!(low < mid);
    assert!(mid < high);
    assert_eq!(decl_ordered, vec![low.clone(), mid.clone(), high.clone()]);
    assert_eq!(
        inner_ordered,
        vec![
            low.inner_selections(),
            mid.inner_selections(),
            high.inner_selections(),
        ]
    );
} // closed_set_and_declaration_ordering_is_deterministic

/// Covers: CD-01, CD-02, CR-09, BRANCH-ENTROPY-SCOPE-NARROW-VALID
/// Contract: try_narrow_entropy_scope narrows the declaration's least-authority EntropyHandleScope across nested sub-intervals within [32, 384] while preserving all other declaration fields unchanged.
/// Arrange: a validated declaration over [32, 384], a first narrowed interval [32, 192], and a second nested interval [64, 160].
/// Act: invoke try_narrow_entropy_scope sequentially on [32, 192] and then [64, 160].
/// Assert: both calls return Ok with exact narrowed allowed_draw_bounds while preserving admitted_settings, member_declaration, admitted_single_use_scopes, and all non-entropy inner selections.
#[test]
fn try_narrow_entropy_scope_accepts_nested_sub_intervals() {
    // Arrange
    let base = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let first_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(192),
    });
    let second_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(64),
        max_draw_byte_length: Some(160),
    });

    // Act
    let narrowed_once = base
        .try_narrow_entropy_scope(first_bounds)
        .expect("sub-interval [32, 192] must be admitted");
    let narrowed_twice = narrowed_once
        .try_narrow_entropy_scope(second_bounds)
        .expect("nested sub-interval [64, 160] must be admitted");

    // Assert
    assert_eq!(
        narrowed_once
            .inner_selections()
            .entropy_handle_scope()
            .allowed_draw_bounds(),
        first_bounds
    );
    assert_eq!(
        narrowed_twice
            .inner_selections()
            .entropy_handle_scope()
            .allowed_draw_bounds(),
        second_bounds
    );
    assert_eq!(narrowed_twice.admitted_settings(), base.admitted_settings());
    assert_eq!(
        narrowed_twice.member_declaration(),
        base.member_declaration()
    );
    assert_eq!(
        narrowed_twice.admitted_single_use_scopes(),
        base.admitted_single_use_scopes()
    );
    assert_eq!(
        narrowed_twice.inner_selections().hashing_identifier(),
        base.inner_selections().hashing_identifier()
    );
    assert_eq!(
        narrowed_twice.inner_selections().kem_identifier(),
        base.inner_selections().kem_identifier()
    );
    assert_eq!(
        narrowed_twice.inner_selections().envelope_identifier(),
        base.inner_selections().envelope_identifier()
    );
} // try_narrow_entropy_scope_accepts_nested_sub_intervals

/// Covers: CR-09, BRANCH-ENTROPY-SCOPE-NARROW-WIDENING-REFUSED
/// Contract: try_narrow_entropy_scope fails closed with EntropyScope(HandleScopeExceedsBounds) whenever the requested bounds widen below the current minimum or above the current maximum, including after an earlier narrowing.
/// Arrange: a base declaration over [32, 384], a narrowed declaration over [64, 160], a below-min candidate [16, 384], an above-max candidate [32, 512], and a post-narrowing widening candidate [32, 192].
/// Act: invoke try_narrow_entropy_scope on each widening candidate.
/// Assert: every call returns Err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds, requested_bounds })) with exact bounds.
#[test]
fn try_narrow_entropy_scope_refuses_widening_below_min_or_above_max() {
    // Arrange
    let base = build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides::default(),
    );
    let base_bounds = base
        .inner_selections()
        .entropy_handle_scope()
        .allowed_draw_bounds();
    let narrowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(64),
        max_draw_byte_length: Some(160),
    });
    let narrowed = base
        .try_narrow_entropy_scope(narrowed_bounds)
        .expect("narrowing to [64, 160] must succeed");
    let below_min = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: 16,
        max_draw_byte_length: 384,
    })
    .expect("[16, 384] is valid within family bounds");
    let above_max = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: 32,
        max_draw_byte_length: 512,
    })
    .expect("[32, 512] is valid within family bounds");
    let widen_after_narrow =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(32),
            max_draw_byte_length: Some(192),
        });

    // Act
    let below_err = base.try_narrow_entropy_scope(below_min);
    let above_err = base.try_narrow_entropy_scope(above_max);
    let post_narrow_err = narrowed.try_narrow_entropy_scope(widen_after_narrow);

    // Assert
    assert_eq!(
        below_err,
        Err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: base_bounds,
                requested_bounds: below_min,
            }
        ))
    );
    assert_eq!(
        above_err,
        Err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: base_bounds,
                requested_bounds: above_max,
            }
        ))
    );
    assert_eq!(
        post_narrow_err,
        Err(SchnorrBls12_381ArkworksDeclarationError::EntropyScope(
            EntropyDeclarationError::HandleScopeExceedsBounds {
                allowed_bounds: narrowed_bounds,
                requested_bounds: widen_after_narrow,
            }
        ))
    );
} // try_narrow_entropy_scope_refuses_widening_below_min_or_above_max
