//! Unit tests for closed classification identifiers, `Ord`, `Display`, disposition mapping, thread-safety, and size bounds in [`super`].

use std::collections::BTreeSet;
use std::mem::size_of;

use chain_forms_port::declaration::{ChainFormsDeclarationError, ChainFormsDomain};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsErrorCause, ChainFormsErrorParamsOverrides,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsRefusalDetail,
    build_chain_forms_error,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use envelope_port::declaration::{EnvelopeDeclarationDomain, EnvelopeDeclarationError};
use envelope_port::error::{
    EnvelopeDisposition, EnvelopeErrorConstructorParamsOverrides, build_envelope_error,
};
use hashing_port::declaration::{HashingDeclarationError, HashingIdentifier};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingPostCustodyDisposition,
    HashingRecoverableDisposition, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemSupportedScopes};
use kem_port::error::{KemDisposition, KemErrorOverrides, build_kem_error};
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError,
    DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use proof_port::error::{
    DeliveryProofDisposition, DeliveryProofErrorContextOverrides,
    DeliveryProofPreEffectDisposition, build_delivery_proof_error_context,
};
use protocol_products::credential_forms::IdentityScope;

use crate::declaration::{
    MAX_PROVER_MASKING_ENTROPY_BYTES, MIN_PROVER_MASKING_ENTROPY_BYTES,
    SchnorrBls12_381ArkworksDeclarationError,
};

use super::{
    LiftSchnorrBls12_381ArkworksErrorDeps, LiftSchnorrBls12_381ArkworksErrorDepsOverrides,
    LiftSchnorrBls12_381ArkworksErrorFn, LiftSchnorrBls12_381ArkworksErrorParams,
    LiftSchnorrBls12_381ArkworksErrorParamsOverrides, LiftSchnorrBls12_381ArkworksErrorPayload,
    SchnorrBls12_381ArkworksArithmeticStage, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksFailure, SchnorrBls12_381ArkworksFailureParams,
    SchnorrBls12_381ArkworksFailureParts, SchnorrBls12_381ArkworksSlotRefusalKind,
    SchnorrBls12_381ArkworksVerificationStage, build_lift_schnorr_bls12_381_arkworks_error_deps,
    build_lift_schnorr_bls12_381_arkworks_error_params, lift_schnorr_bls12_381_arkworks_error,
};

/// Covers: CR-09, BRANCH-CLOSED-SET-ORDER, BRANCH-CLASSIFICATION-SPELLING-AND-DISPLAY
/// Contract: all three closed classification enums expose strictly ascending ALL slices matching BTreeSet order and distinct canonical snake-case name()/Display spellings, and deps/params structs order deterministically via Ord.
/// Arrange: ALL slices for SlotRefusalKind, ArithmeticStage, and VerificationStage, plus LiftSchnorrBls12_381ArkworksErrorDeps and two ordered LiftSchnorrBls12_381ArkworksErrorParams built via owning builders.
/// Act: collect reversed ALL slices into BTreeSet, map name() and Display across every variant, and compare deps and params via Ord::cmp.
/// Assert: every ALL slice is strictly ascending matching BTreeSet order, every name() and Display spelling matches canonical literals, deps compare Equal, and ProveMint params order before Verify params.
#[test]
fn closed_classification_sets_and_lift_params_order_and_spellings_match_contract() {
    // Arrange
    let slot_all = SchnorrBls12_381ArkworksSlotRefusalKind::ALL;
    let arith_all = SchnorrBls12_381ArkworksArithmeticStage::ALL;
    let verify_all = SchnorrBls12_381ArkworksVerificationStage::ALL;
    let deps_a = build_lift_schnorr_bls12_381_arkworks_error_deps(
        LiftSchnorrBls12_381ArkworksErrorDepsOverrides::default(),
    );
    let deps_b = build_lift_schnorr_bls12_381_arkworks_error_deps(
        LiftSchnorrBls12_381ArkworksErrorDepsOverrides::default(),
    );
    let params_mint = build_lift_schnorr_bls12_381_arkworks_error_params(
        LiftSchnorrBls12_381ArkworksErrorParamsOverrides {
            context: Some(build_delivery_proof_error_context(
                DeliveryProofErrorContextOverrides {
                    operation: Some(Some(DeliveryProofOperationKind::ProveMint)),
                    ..DeliveryProofErrorContextOverrides::default()
                },
            )),
        },
    );
    let params_verify = build_lift_schnorr_bls12_381_arkworks_error_params(
        LiftSchnorrBls12_381ArkworksErrorParamsOverrides {
            context: Some(build_delivery_proof_error_context(
                DeliveryProofErrorContextOverrides {
                    operation: Some(Some(DeliveryProofOperationKind::Verify)),
                    ..DeliveryProofErrorContextOverrides::default()
                },
            )),
        },
    );

    // Act
    let slot_ordered: Vec<SchnorrBls12_381ArkworksSlotRefusalKind> = slot_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let arith_ordered: Vec<SchnorrBls12_381ArkworksArithmeticStage> = arith_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let verify_ordered: Vec<SchnorrBls12_381ArkworksVerificationStage> = verify_all
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let slot_names = slot_all.map(SchnorrBls12_381ArkworksSlotRefusalKind::name);
    let arith_names = arith_all.map(SchnorrBls12_381ArkworksArithmeticStage::name);
    let verify_names = verify_all.map(SchnorrBls12_381ArkworksVerificationStage::name);
    let slot_display: Vec<String> = slot_all.iter().map(ToString::to_string).collect();
    let arith_display: Vec<String> = arith_all.iter().map(ToString::to_string).collect();
    let verify_display: Vec<String> = verify_all.iter().map(ToString::to_string).collect();

    // Assert
    assert!(slot_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(arith_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(verify_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(slot_ordered, slot_all);
    assert_eq!(arith_ordered, arith_all);
    assert_eq!(verify_ordered, verify_all);
    assert_eq!(
        slot_names,
        [
            "malformed_encoding",
            "unexpected_byte_width",
            "non_canonical_group_element",
            "subgroup_check_failed",
            "scalar_out_of_range",
            "unexpected_form_descriptor",
        ]
    );
    assert_eq!(
        arith_names,
        [
            "transcript_challenge_hash",
            "masking_scalar_sampling",
            "group_commitment_evaluation",
            "response_scalar_derivation",
            "canonical_proof_serialization",
        ]
    );
    assert_eq!(
        verify_names,
        [
            "proof_point_decode",
            "challenge_recomputation",
            "g2_direct_msm_equation",
            "previous_envelope_chain_check",
        ]
    );
    assert_eq!(slot_display, slot_names);
    assert_eq!(arith_display, arith_names);
    assert_eq!(verify_display, verify_names);
    assert_eq!(deps_a.cmp(&deps_b), std::cmp::Ordering::Equal);
    assert_eq!(params_mint.cmp(&params_verify), std::cmp::Ordering::Less);
} // closed_classification_sets_and_lift_params_order_and_spellings_match_contract

/// Covers: CD-01, CD-02, CR-09, BRANCH-DISPOSITION-VALUE-REFUSAL-MEMBER-AND-DECLARATION
/// Contract: all seven upstream declaration variants and all six concrete-originated refusal variants classify as DeliveryProofPreEffectDisposition::ValueRefusal and DeliveryProofDisposition::ValueRefusal.
/// Arrange: one instance of each of the seven upstream declaration error variants and six concrete-originated refusal variants.
/// Act: evaluate pre_effect_disposition() and disposition() across all thirteen variants.
/// Assert: every variant returns DeliveryProofPreEffectDisposition::ValueRefusal and DeliveryProofDisposition::ValueRefusal.
#[test]
fn declaration_and_member_originated_variants_classify_as_value_refusal() {
    // Arrange
    let cases = [
        SchnorrBls12_381ArkworksError::Declaration(Box::new(
            SchnorrBls12_381ArkworksDeclarationError::EntropyScope(
                EntropyDeclarationError::ZeroDrawByteLength,
            ),
        )),
        SchnorrBls12_381ArkworksError::ProofDeclaration(Box::new(
            DeliveryProofDeclarationError::OuterParallelRepetitionForbidden {
                attempted_repetitions: 2,
            },
        )),
        SchnorrBls12_381ArkworksError::EntropyDeclaration(Box::new(
            EntropyDeclarationError::ZeroDrawByteLength,
        )),
        SchnorrBls12_381ArkworksError::HashingDeclaration(Box::new(
            HashingDeclarationError::FormDescriptorMismatch,
        )),
        SchnorrBls12_381ArkworksError::ChainFormsDeclaration(Box::new(
            ChainFormsDeclarationError::UnknownWireCode {
                domain: ChainFormsDomain::Domain,
                wire_code: 0,
            },
        )),
        SchnorrBls12_381ArkworksError::KemDeclaration(Box::new(
            KemDeclarationError::UnsupportedIdentityScopeForMember {
                identifier: KemIdentifier::Bb1Bls12_381Arkworks,
                attempted_scope: IdentityScope::Entitlement,
                supported_scopes: KemSupportedScopes::AssetOnly,
            },
        )),
        SchnorrBls12_381ArkworksError::EnvelopeDeclaration(Box::new(
            EnvelopeDeclarationError::UnknownWireCode {
                domain: EnvelopeDeclarationDomain::Domain,
                wire_code: 0,
            },
        )),
        SchnorrBls12_381ArkworksError::SlotEncoding {
            operation: DeliveryProofOperationKind::ProveMint,
            slot: DeliveryProofInputSlot::ParameterSet,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedByteWidth,
        },
        SchnorrBls12_381ArkworksError::CrossSlotInvariant {
            operation: DeliveryProofOperationKind::ProveTransfer,
            relation: DeliveryProofCrossSlotRelation::ParameterSetDigestEquality,
        },
        SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
            operation: DeliveryProofOperationKind::ProveMint,
            expected_byte_length: MIN_PROVER_MASKING_ENTROPY_BYTES,
            actual_byte_length: MAX_PROVER_MASKING_ENTROPY_BYTES.saturating_add(1),
        },
        SchnorrBls12_381ArkworksError::ProvingArithmetic {
            operation: DeliveryProofOperationKind::ProveTransfer,
            stage: SchnorrBls12_381ArkworksArithmeticStage::ResponseScalarDerivation,
        },
        SchnorrBls12_381ArkworksError::VerificationFailed {
            stage: SchnorrBls12_381ArkworksVerificationStage::PreviousEnvelopeChainCheck,
        },
        SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
            operation: DeliveryProofOperationKind::ProveMint,
            role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
        },
    ];

    // Act
    let dispositions: Vec<(DeliveryProofPreEffectDisposition, DeliveryProofDisposition)> = cases
        .iter()
        .map(|err| (err.pre_effect_disposition(), err.disposition()))
        .collect();

    // Assert
    for (pre_effect, disposition) in dispositions {
        assert_eq!(pre_effect, DeliveryProofPreEffectDisposition::ValueRefusal);
        assert_eq!(disposition, DeliveryProofDisposition::ValueRefusal);
    }
} // declaration_and_member_originated_variants_classify_as_value_refusal

/// Covers: CD-01, CD-02, CR-09, BRANCH-DISPOSITION-INNER-COLLABORATOR-VALUE-REFUSAL
/// Contract: all five inner collaborator variants (Entropy, Hashing, ChainForms, Kem, Envelope) carrying ValueRefusal inner errors preserve ValueRefusal disposition unchanged.
/// Arrange: five SchnorrBls12_381ArkworksError values wrapping ValueRefusal inner errors constructed via each family's owning builder.
/// Act: evaluate pre_effect_disposition() and disposition() across all five inner collaborator errors.
/// Assert: all five return DeliveryProofPreEffectDisposition::ValueRefusal and DeliveryProofDisposition::ValueRefusal.
#[test]
fn inner_collaborator_value_refusals_preserve_value_refusal_disposition() {
    // Arrange
    let cases = [
        SchnorrBls12_381ArkworksError::Entropy(Box::new(build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
                ..EntropyErrorConstructorParamsOverrides::default()
            },
        ))),
        SchnorrBls12_381ArkworksError::Hashing(Box::new(build_hashing_error(
            HashingErrorConstructorParamsOverrides {
                origin: Some(HashingErrorOrigin::PreEffectMember {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    member_identifier: HashingIdentifier::CtMerkle,
                    source: Box::new(build_hashing_synthetic_member_error(
                        HashingSyntheticMemberErrorOverrides::default(),
                    )),
                    unconsumed_single_use_inputs: Vec::new(),
                }),
            },
        ))),
        SchnorrBls12_381ArkworksError::ChainForms(Box::new(build_chain_forms_error(
            ChainFormsErrorParamsOverrides {
                classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: ChainFormsDisposition::ValueRefusal,
                    cause: ChainFormsErrorCause::RefusalDetail(
                        ChainFormsRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ChainFormsInputSlot::DeliveryStatement,
                        },
                    ),
                }),
                ..ChainFormsErrorParamsOverrides::default()
            },
        ))),
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            ..KemErrorOverrides::default()
        }))),
        SchnorrBls12_381ArkworksError::Envelope(Box::new(build_envelope_error(
            EnvelopeErrorConstructorParamsOverrides {
                disposition: Some(EnvelopeDisposition::ValueRefusal),
                ..EnvelopeErrorConstructorParamsOverrides::default()
            },
        ))),
    ];

    // Act
    let dispositions: Vec<(DeliveryProofPreEffectDisposition, DeliveryProofDisposition)> = cases
        .iter()
        .map(|err| (err.pre_effect_disposition(), err.disposition()))
        .collect();

    // Assert
    for (pre_effect, disposition) in dispositions {
        assert_eq!(pre_effect, DeliveryProofPreEffectDisposition::ValueRefusal);
        assert_eq!(disposition, DeliveryProofDisposition::ValueRefusal);
    }
} // inner_collaborator_value_refusals_preserve_value_refusal_disposition

/// Covers: CD-01, CD-02, CR-09, BRANCH-DISPOSITION-INNER-COLLABORATOR-PRE-EFFECT-FAILURE
/// Contract: all five inner collaborator variants carrying PreEffectFailure, SettledPostEffectFailure, or AmbiguousInFlightFailure map onto DeliveryProofPreEffectDisposition::PreEffectFailure while preserving the inner error unchanged.
/// Arrange: fifteen SchnorrBls12_381ArkworksError values covering PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure across Entropy, Hashing, ChainForms, Kem, and Envelope built via owning builders.
/// Act: evaluate pre_effect_disposition() and disposition() across all fifteen cases.
/// Assert: every case returns DeliveryProofPreEffectDisposition::PreEffectFailure and DeliveryProofDisposition::PreEffectFailure while retaining its original inner disposition unchanged.
#[test]
fn inner_collaborator_non_value_dispositions_map_to_pre_effect_failure() {
    // Arrange
    let entropy_cases = [
        EntropyDisposition::PreEffectFailure,
        EntropyDisposition::SettledPostEffectFailure,
        EntropyDisposition::AmbiguousInFlightFailure,
    ]
    .map(|inner_disp| {
        SchnorrBls12_381ArkworksError::Entropy(Box::new(build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(inner_disp),
                ..EntropyErrorConstructorParamsOverrides::default()
            },
        )))
    });
    let hashing_cases = [
        HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides::default(),
            )),
            unconsumed_single_use_inputs: Vec::new(),
        },
        HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::SettledPostEffect,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides::default(),
            )),
        },
        HashingErrorOrigin::PostCustodyMember {
            disposition: HashingPostCustodyDisposition::AmbiguousInFlight,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides::default(),
            )),
        },
    ]
    .map(|origin| {
        SchnorrBls12_381ArkworksError::Hashing(Box::new(build_hashing_error(
            HashingErrorConstructorParamsOverrides {
                origin: Some(origin),
            },
        )))
    });
    let chain_forms_cases = [
        ChainFormsDisposition::PreEffectFailure,
        ChainFormsDisposition::SettledPostEffectFailure,
        ChainFormsDisposition::AmbiguousInFlightFailure,
    ]
    .map(|inner_disp| {
        SchnorrBls12_381ArkworksError::ChainForms(Box::new(build_chain_forms_error(
            ChainFormsErrorParamsOverrides {
                classification: Some(ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: inner_disp,
                    cause: ChainFormsErrorCause::RefusalDetail(
                        ChainFormsRefusalDetail::LiveLeaseConflict,
                    ),
                }),
                ..ChainFormsErrorParamsOverrides::default()
            },
        )))
    });
    let kem_cases = [
        KemDisposition::PreEffectFailure,
        KemDisposition::SettledPostEffectFailure,
        KemDisposition::AmbiguousInFlightFailure,
    ]
    .map(|inner_disp| {
        SchnorrBls12_381ArkworksError::Kem(Box::new(build_kem_error(KemErrorOverrides {
            disposition: Some(inner_disp),
            ..KemErrorOverrides::default()
        })))
    });
    let envelope_cases = [
        EnvelopeDisposition::PreEffectFailure,
        EnvelopeDisposition::SettledPostEffectFailure,
        EnvelopeDisposition::AmbiguousInFlightFailure,
    ]
    .map(|inner_disp| {
        SchnorrBls12_381ArkworksError::Envelope(Box::new(build_envelope_error(
            EnvelopeErrorConstructorParamsOverrides {
                disposition: Some(inner_disp),
                ..EnvelopeErrorConstructorParamsOverrides::default()
            },
        )))
    });

    // Act
    let all_cases = entropy_cases
        .into_iter()
        .chain(hashing_cases)
        .chain(chain_forms_cases)
        .chain(kem_cases)
        .chain(envelope_cases)
        .collect::<Vec<_>>();
    let results: Vec<(DeliveryProofPreEffectDisposition, DeliveryProofDisposition)> = all_cases
        .iter()
        .map(|err| (err.pre_effect_disposition(), err.disposition()))
        .collect();

    // Assert
    assert_eq!(results.len(), 15);
    for (pre_effect, disposition) in results {
        assert_eq!(
            pre_effect,
            DeliveryProofPreEffectDisposition::PreEffectFailure
        );
        assert_eq!(disposition, DeliveryProofDisposition::PreEffectFailure);
    }
    assert_eq!(
        all_cases[2]
            .entropy_error()
            .map(entropy_port::error::EntropyError::disposition),
        Some(EntropyDisposition::AmbiguousInFlightFailure)
    );
} // inner_collaborator_non_value_dispositions_map_to_pre_effect_failure

/// Covers: CR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: every owned error, failure, params, parts, and payload type is Send + Sync + 'static, SchnorrBls12_381ArkworksError stays compact (< 128 bytes), and lift_schnorr_bls12_381_arkworks_error conforms to LiftSchnorrBls12_381ArkworksErrorFn.
/// Arrange: compile-time Send + Sync + 'static bound helper and the LiftSchnorrBls12_381ArkworksErrorFn function pointer coercion.
/// Act: evaluate size_of::<SchnorrBls12_381ArkworksError>() and coerce lift_schnorr_bls12_381_arkworks_error to LiftSchnorrBls12_381ArkworksErrorFn.
/// Assert: all owned types satisfy Send + Sync + 'static, size_of::<SchnorrBls12_381ArkworksError>() is strictly less than 128 bytes, and the function pointer matches the four-slot alias.
#[test]
fn owned_error_types_are_thread_safe_compact_and_match_four_slot_fn_alias() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    let fn_ptr: LiftSchnorrBls12_381ArkworksErrorFn = lift_schnorr_bls12_381_arkworks_error;
    let expected_ptr: LiftSchnorrBls12_381ArkworksErrorFn = lift_schnorr_bls12_381_arkworks_error;

    // Act
    assert_send_sync_static::<SchnorrBls12_381ArkworksError>();
    assert_send_sync_static::<SchnorrBls12_381ArkworksFailure>();
    assert_send_sync_static::<SchnorrBls12_381ArkworksFailureParams>();
    assert_send_sync_static::<SchnorrBls12_381ArkworksFailureParts>();
    assert_send_sync_static::<LiftSchnorrBls12_381ArkworksErrorDeps>();
    assert_send_sync_static::<LiftSchnorrBls12_381ArkworksErrorParams>();
    assert_send_sync_static::<LiftSchnorrBls12_381ArkworksErrorPayload>();
    let error_size = size_of::<SchnorrBls12_381ArkworksError>();

    // Assert
    assert!(error_size < 128);
    assert!(std::ptr::fn_addr_eq(fn_ptr, expected_ptr));
} // owned_error_types_are_thread_safe_compact_and_match_four_slot_fn_alias
