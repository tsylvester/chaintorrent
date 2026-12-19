//! Unit tests for closed failure-classification identifiers, algebraic refusal reasons, secret-free refusal details, closed-set ordering, and thread-safety bounds in [`super`].

use std::collections::BTreeSet;

use entropy_port::declaration::EntropyIdentifier;
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kem_port::declaration::{KemCrossSlotRelation, KemInputSlot, KemOperation, KemOutputSlot};
use kem_port::error::{KemDisposition, KemSingleUseProductKind};

use crate::declaration::C12MpCat5InnerFamily;

use super::{
    C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5ErrorConstructorParams, C12MpCat5ErrorKind,
    C12MpCat5ErrorOrigin, C12MpCat5RefusalDetail, C12MpCat5RefusalKind,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, BRANCH-CLASSIFICATION-IDENTIFIER-SPELLING-AND-DISPLAY
/// Contract: every closed variant of C12MpCat5ErrorKind, C12MpCat5RefusalKind, and C12MpCat5AlgebraicReason maps via name(self) and Display to its distinct canonical lowercase snake-case &'static str spelling without invoking Debug, and every public error type is Send + Sync + 'static.
/// Arrange: all variants across C12MpCat5ErrorKind::ALL, C12MpCat5RefusalKind::ALL, and C12MpCat5AlgebraicReason::ALL paired with their expected canonical spellings.
/// Act: evaluate name() and to_string() on every variant across all three closed identifiers.
/// Assert: every name() and Display output equals its exact expected spelling, all spellings within each identifier set are distinct, and every public error type satisfies Send + Sync + 'static.
#[test]
fn classification_identifiers_format_canonical_snake_case_spellings_and_display() {
    // Arrange
    let error_kind_cases: [(C12MpCat5ErrorKind, &str); 9] = [
        (C12MpCat5ErrorKind::Entropy, "entropy"),
        (C12MpCat5ErrorKind::Hashing, "hashing"),
        (C12MpCat5ErrorKind::Kdf, "kdf"),
        (C12MpCat5ErrorKind::Declaration, "declaration"),
        (C12MpCat5ErrorKind::KemDeclaration, "kem_declaration"),
        (
            C12MpCat5ErrorKind::EntropyDeclaration,
            "entropy_declaration",
        ),
        (
            C12MpCat5ErrorKind::HashingDeclaration,
            "hashing_declaration",
        ),
        (C12MpCat5ErrorKind::KdfDeclaration, "kdf_declaration"),
        (C12MpCat5ErrorKind::Refusal, "refusal"),
    ];
    let refusal_kind_cases: [(C12MpCat5RefusalKind, &str); 8] = [
        (
            C12MpCat5RefusalKind::InputProductReceipt,
            "input_product_receipt",
        ),
        (C12MpCat5RefusalKind::CrossSlotBinding, "cross_slot_binding"),
        (C12MpCat5RefusalKind::SingleUseCustody, "single_use_custody"),
        (
            C12MpCat5RefusalKind::OutputProductEncoding,
            "output_product_encoding",
        ),
        (
            C12MpCat5RefusalKind::EntropyOutputWidth,
            "entropy_output_width",
        ),
        (
            C12MpCat5RefusalKind::HashingOutputForm,
            "hashing_output_form",
        ),
        (C12MpCat5RefusalKind::KdfOutputForm, "kdf_output_form"),
        (
            C12MpCat5RefusalKind::AlgebraicInvariant,
            "algebraic_invariant",
        ),
    ];
    let algebraic_cases: [(C12MpCat5AlgebraicReason, &str); 9] = [
        (
            C12MpCat5AlgebraicReason::TrapdoorGeneration,
            "trapdoor_generation",
        ),
        (
            C12MpCat5AlgebraicReason::ParameterSetGeometry,
            "parameter_set_geometry",
        ),
        (
            C12MpCat5AlgebraicReason::IssuanceTrapdoorGeometry,
            "issuance_trapdoor_geometry",
        ),
        (
            C12MpCat5AlgebraicReason::PreimageGaussianSampling,
            "preimage_gaussian_sampling",
        ),
        (
            C12MpCat5AlgebraicReason::CredentialHeadReconstruction,
            "credential_head_reconstruction",
        ),
        (
            C12MpCat5AlgebraicReason::CosetReissueSampling,
            "coset_reissue_sampling",
        ),
        (
            C12MpCat5AlgebraicReason::CosetInvariantMismatch,
            "coset_invariant_mismatch",
        ),
        (
            C12MpCat5AlgebraicReason::FoDerandomizedNoiseBounds,
            "fo_derandomized_noise_bounds",
        ),
        (
            C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
            "fo_capsule_reencryption_mismatch",
        ),
    ];

    // Act
    let error_names: Vec<&str> = C12MpCat5ErrorKind::ALL
        .iter()
        .map(|kind| kind.name())
        .collect();
    let error_displays: Vec<String> = C12MpCat5ErrorKind::ALL
        .iter()
        .map(ToString::to_string)
        .collect();
    let refusal_names: Vec<&str> = C12MpCat5RefusalKind::ALL
        .iter()
        .map(|kind| kind.name())
        .collect();
    let refusal_displays: Vec<String> = C12MpCat5RefusalKind::ALL
        .iter()
        .map(ToString::to_string)
        .collect();
    let algebraic_names: Vec<&str> = C12MpCat5AlgebraicReason::ALL
        .iter()
        .map(|reason| reason.name())
        .collect();
    let algebraic_displays: Vec<String> = C12MpCat5AlgebraicReason::ALL
        .iter()
        .map(ToString::to_string)
        .collect();

    // Assert
    assert_eq!(
        error_names,
        error_kind_cases
            .iter()
            .map(|(_, expected)| *expected)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        error_displays,
        error_kind_cases
            .iter()
            .map(|(_, expected)| (*expected).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        error_names.iter().copied().collect::<BTreeSet<_>>().len(),
        C12MpCat5ErrorKind::ALL.len()
    );
    assert_eq!(
        refusal_names,
        refusal_kind_cases
            .iter()
            .map(|(_, expected)| *expected)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        refusal_displays,
        refusal_kind_cases
            .iter()
            .map(|(_, expected)| (*expected).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        refusal_names.iter().copied().collect::<BTreeSet<_>>().len(),
        C12MpCat5RefusalKind::ALL.len()
    );
    assert_eq!(
        algebraic_names,
        algebraic_cases
            .iter()
            .map(|(_, expected)| *expected)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        algebraic_displays,
        algebraic_cases
            .iter()
            .map(|(_, expected)| (*expected).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        algebraic_names
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        C12MpCat5AlgebraicReason::ALL.len()
    );
    assert_send_sync_static::<C12MpCat5ErrorKind>();
    assert_send_sync_static::<C12MpCat5RefusalKind>();
    assert_send_sync_static::<C12MpCat5AlgebraicReason>();
    assert_send_sync_static::<C12MpCat5RefusalDetail>();
    assert_send_sync_static::<C12MpCat5ErrorOrigin>();
    assert_send_sync_static::<C12MpCat5ErrorConstructorParams>();
    assert_send_sync_static::<C12MpCat5Error>();
} // classification_identifiers_format_canonical_snake_case_spellings_and_display

/// Covers: CR-08, BRANCH-CLASSIFICATION-INNER-FAMILY-MATCH, BRANCH-CLASSIFICATION-INNER-FAMILY-NONE
/// Contract: C12MpCat5ErrorKind::inner_family and C12MpCat5RefusalKind::inner_family project Entropy, Hashing, and Kdf inner collaborator kinds onto C12MpCat5InnerFamily and return None for KEM-local and declaration kinds.
/// Arrange: all nine C12MpCat5ErrorKind variants and all eight C12MpCat5RefusalKind variants paired with their expected Option<C12MpCat5InnerFamily>.
/// Act: evaluate inner_family() across both complete closed variant tables.
/// Assert: every entropy/hashing/kdf kind returns Some(Entropy | Hashing | Kdf) and every local/declaration kind returns None.
#[test]
fn classification_identifiers_project_inner_family_or_none() {
    // Arrange
    let error_kind_expectations = [
        (
            C12MpCat5ErrorKind::Entropy,
            Some(C12MpCat5InnerFamily::Entropy),
        ),
        (
            C12MpCat5ErrorKind::Hashing,
            Some(C12MpCat5InnerFamily::Hashing),
        ),
        (C12MpCat5ErrorKind::Kdf, Some(C12MpCat5InnerFamily::Kdf)),
        (C12MpCat5ErrorKind::Declaration, None),
        (C12MpCat5ErrorKind::KemDeclaration, None),
        (
            C12MpCat5ErrorKind::EntropyDeclaration,
            Some(C12MpCat5InnerFamily::Entropy),
        ),
        (
            C12MpCat5ErrorKind::HashingDeclaration,
            Some(C12MpCat5InnerFamily::Hashing),
        ),
        (
            C12MpCat5ErrorKind::KdfDeclaration,
            Some(C12MpCat5InnerFamily::Kdf),
        ),
        (C12MpCat5ErrorKind::Refusal, None),
    ];
    let refusal_kind_expectations = [
        (C12MpCat5RefusalKind::InputProductReceipt, None),
        (C12MpCat5RefusalKind::CrossSlotBinding, None),
        (C12MpCat5RefusalKind::SingleUseCustody, None),
        (C12MpCat5RefusalKind::OutputProductEncoding, None),
        (
            C12MpCat5RefusalKind::EntropyOutputWidth,
            Some(C12MpCat5InnerFamily::Entropy),
        ),
        (
            C12MpCat5RefusalKind::HashingOutputForm,
            Some(C12MpCat5InnerFamily::Hashing),
        ),
        (
            C12MpCat5RefusalKind::KdfOutputForm,
            Some(C12MpCat5InnerFamily::Kdf),
        ),
        (C12MpCat5RefusalKind::AlgebraicInvariant, None),
    ];

    // Act
    let actual_error_families: Vec<(C12MpCat5ErrorKind, Option<C12MpCat5InnerFamily>)> =
        C12MpCat5ErrorKind::ALL
            .into_iter()
            .map(|kind| (kind, kind.inner_family()))
            .collect();
    let actual_refusal_families: Vec<(C12MpCat5RefusalKind, Option<C12MpCat5InnerFamily>)> =
        C12MpCat5RefusalKind::ALL
            .into_iter()
            .map(|kind| (kind, kind.inner_family()))
            .collect();

    // Assert
    assert_eq!(actual_error_families, error_kind_expectations);
    assert_eq!(actual_refusal_families, refusal_kind_expectations);
} // classification_identifiers_project_inner_family_or_none

/// Covers: CR-08, BRANCH-ALGEBRAIC-REASON-VALUE-REFUSAL, BRANCH-ALGEBRAIC-REASON-PRE-EFFECT-FAILURE
/// Contract: C12MpCat5AlgebraicReason::kem_disposition maps trapdoor/preimage/coset sampling failures to PreEffectFailure and maps geometry, head reconstruction, coset invariant, and Fujisaki-Okamoto verification failures to ValueRefusal.
/// Arrange: all nine closed C12MpCat5AlgebraicReason variants with their expected KemDisposition.
/// Act: evaluate kem_disposition() across C12MpCat5AlgebraicReason::ALL.
/// Assert: TrapdoorGeneration, PreimageGaussianSampling, and CosetReissueSampling return PreEffectFailure; the six payload-verification reasons return ValueRefusal.
#[test]
fn algebraic_reason_maps_sampling_to_pre_effect_and_verification_to_value_refusal() {
    // Arrange
    let expected = [
        (
            C12MpCat5AlgebraicReason::TrapdoorGeneration,
            KemDisposition::PreEffectFailure,
        ),
        (
            C12MpCat5AlgebraicReason::ParameterSetGeometry,
            KemDisposition::ValueRefusal,
        ),
        (
            C12MpCat5AlgebraicReason::IssuanceTrapdoorGeometry,
            KemDisposition::ValueRefusal,
        ),
        (
            C12MpCat5AlgebraicReason::PreimageGaussianSampling,
            KemDisposition::PreEffectFailure,
        ),
        (
            C12MpCat5AlgebraicReason::CredentialHeadReconstruction,
            KemDisposition::ValueRefusal,
        ),
        (
            C12MpCat5AlgebraicReason::CosetReissueSampling,
            KemDisposition::PreEffectFailure,
        ),
        (
            C12MpCat5AlgebraicReason::CosetInvariantMismatch,
            KemDisposition::ValueRefusal,
        ),
        (
            C12MpCat5AlgebraicReason::FoDerandomizedNoiseBounds,
            KemDisposition::ValueRefusal,
        ),
        (
            C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
            KemDisposition::ValueRefusal,
        ),
    ];

    // Act
    let actual: Vec<(C12MpCat5AlgebraicReason, KemDisposition)> = C12MpCat5AlgebraicReason::ALL
        .into_iter()
        .map(|reason| (reason, reason.kem_disposition()))
        .collect();

    // Assert
    assert_eq!(actual, expected);
} // algebraic_reason_maps_sampling_to_pre_effect_and_verification_to_value_refusal

/// Covers: CR-08, BRANCH-REFUSAL-DETAIL-KIND-AND-INNER-FAMILY, BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-OPERATION-NONE, BRANCH-REFUSAL-DETAIL-DISPOSITION-VALUE-REFUSAL, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT, BRANCH-REFUSAL-DETAIL-SECRET-FREE-DISPLAY
/// Contract: every C12MpCat5RefusalDetail variant projects its exact C12MpCat5RefusalKind, Option<C12MpCat5InnerFamily>, Option<KemOperation>, KemDisposition, and secret-free Display text built strictly from canonical identifier names and usize byte widths.
/// Arrange: nine concrete C12MpCat5RefusalDetail cases covering all eight variants plus both ValueRefusal and PreEffectFailure AlgebraicInvariant reasons.
/// Act: evaluate kind(), inner_family(), operation(), kem_disposition(), and Display formatting across every case.
/// Assert: every projection matches its specification and every Display string contains its canonical kind, identifier names, and byte counts without Debug braces.
#[test]
fn refusal_detail_projects_kind_family_operation_disposition_and_secret_free_display() {
    // Arrange
    let cases = [
        (
            "input_product_receipt [BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-DISPOSITION-VALUE-REFUSAL]",
            C12MpCat5RefusalDetail::InputProductReceipt {
                operation: KemOperation::Issue,
                slot: KemInputSlot::IssuanceSecret,
            },
            C12MpCat5RefusalKind::InputProductReceipt,
            None,
            Some(KemOperation::Issue),
            KemDisposition::ValueRefusal,
            "input_product_receipt: operation=issue slot=issuance_secret",
        ),
        (
            "cross_slot_binding [BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-DISPOSITION-VALUE-REFUSAL]",
            C12MpCat5RefusalDetail::CrossSlotBinding {
                operation: KemOperation::Decapsulate,
                relation: KemCrossSlotRelation::MatchingParameterSetDigestAndIdentityScope,
                slot: KemInputSlot::Capsule,
            },
            C12MpCat5RefusalKind::CrossSlotBinding,
            None,
            Some(KemOperation::Decapsulate),
            KemDisposition::ValueRefusal,
            "cross_slot_binding: operation=decapsulate relation=matching_parameter_set_digest_and_identity_scope slot=capsule",
        ),
        (
            "single_use_custody [BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT]",
            C12MpCat5RefusalDetail::SingleUseCustody {
                operation: KemOperation::Reissue,
                product_kind: KemSingleUseProductKind::Credential,
            },
            C12MpCat5RefusalKind::SingleUseCustody,
            None,
            Some(KemOperation::Reissue),
            KemDisposition::PreEffectFailure,
            "single_use_custody: operation=reissue product_kind=single_use_credential",
        ),
        (
            "output_product_encoding [BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT]",
            C12MpCat5RefusalDetail::OutputProductEncoding {
                operation: KemOperation::Encapsulate,
                slot: KemOutputSlot::Capsule,
            },
            C12MpCat5RefusalKind::OutputProductEncoding,
            None,
            Some(KemOperation::Encapsulate),
            KemDisposition::PreEffectFailure,
            "output_product_encoding: operation=encapsulate slot=capsule",
        ),
        (
            "entropy_output_width [BRANCH-REFUSAL-DETAIL-OPERATION-NONE, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT]",
            C12MpCat5RefusalDetail::EntropyOutputWidth {
                member: EntropyIdentifier::Os,
                expected_bytes: 64,
                actual_bytes: 32,
            },
            C12MpCat5RefusalKind::EntropyOutputWidth,
            Some(C12MpCat5InnerFamily::Entropy),
            None,
            KemDisposition::PreEffectFailure,
            "entropy_output_width: member=os expected_bytes=64 actual_bytes=32",
        ),
        (
            "hashing_output_form [BRANCH-REFUSAL-DETAIL-OPERATION-NONE, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT]",
            C12MpCat5RefusalDetail::HashingOutputForm {
                member: HashingIdentifier::CtMerkle,
                expected_operation: HashingOperationKind::ExpandXof,
                expected_bytes: 128,
                actual_bytes: 64,
            },
            C12MpCat5RefusalKind::HashingOutputForm,
            Some(C12MpCat5InnerFamily::Hashing),
            None,
            KemDisposition::PreEffectFailure,
            "hashing_output_form: member=ct_merkle expected_operation=expand_xof expected_bytes=128 actual_bytes=64",
        ),
        (
            "kdf_output_form [BRANCH-REFUSAL-DETAIL-OPERATION-NONE, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT]",
            C12MpCat5RefusalDetail::KdfOutputForm {
                member: KdfIdentifier::Kmac256,
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                expected_bytes: 64,
                actual_bytes: 32,
            },
            C12MpCat5RefusalKind::KdfOutputForm,
            Some(C12MpCat5InnerFamily::Kdf),
            None,
            KemDisposition::PreEffectFailure,
            "kdf_output_form: member=kmac256 operation_mode=domain_separated_derivation domain_profile=kem_encapsulated_key expected_bytes=64 actual_bytes=32",
        ),
        (
            "algebraic_pre_effect [BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-DISPOSITION-PRE-EFFECT]",
            C12MpCat5RefusalDetail::AlgebraicInvariant {
                operation: KemOperation::Setup,
                reason: C12MpCat5AlgebraicReason::TrapdoorGeneration,
            },
            C12MpCat5RefusalKind::AlgebraicInvariant,
            None,
            Some(KemOperation::Setup),
            KemDisposition::PreEffectFailure,
            "algebraic_invariant: operation=setup reason=trapdoor_generation",
        ),
        (
            "algebraic_value_refusal [BRANCH-REFUSAL-DETAIL-OPERATION-PRESENT, BRANCH-REFUSAL-DETAIL-DISPOSITION-VALUE-REFUSAL]",
            C12MpCat5RefusalDetail::AlgebraicInvariant {
                operation: KemOperation::Decapsulate,
                reason: C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
            },
            C12MpCat5RefusalKind::AlgebraicInvariant,
            None,
            Some(KemOperation::Decapsulate),
            KemDisposition::ValueRefusal,
            "algebraic_invariant: operation=decapsulate reason=fo_capsule_reencryption_mismatch",
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(case_name, detail, ..)| {
            (
                *case_name,
                detail.kind(),
                detail.inner_family(),
                detail.operation(),
                detail.kem_disposition(),
                detail.to_string(),
            )
        })
        .collect();

    // Assert
    for (
        (case_name, _, expected_kind, expected_family, expected_op, expected_disp, expected_text),
        (_, kind, family, op, disp, rendered),
    ) in cases.iter().zip(actual)
    {
        assert_eq!(kind, *expected_kind, "{case_name}");
        assert_eq!(family, *expected_family, "{case_name}");
        assert_eq!(op, *expected_op, "{case_name}");
        assert_eq!(disp, *expected_disp, "{case_name}");
        assert_eq!(rendered, *expected_text, "{case_name}");
        assert!(!rendered.contains('{'), "{case_name}");
    }
} // refusal_detail_projects_kind_family_operation_disposition_and_secret_free_display

/// Covers: CR-08, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders C12MpCat5ErrorKind::ALL, C12MpCat5RefusalKind::ALL, and C12MpCat5AlgebraicReason::ALL strictly ascending matching BTreeSet iteration, and orders C12MpCat5RefusalDetail strictly ascending across declared variants and differing carried fields.
/// Arrange: ALL slices of the three closed identifiers and an ordered table of C12MpCat5RefusalDetail spanning all variants plus same-variant field-order steps.
/// Act: compare adjacent pairs via Ord and collect each table into a BTreeSet.
/// Assert: every adjacent pair satisfies left < right and BTreeSet iteration matches declared ascending order identically.
#[test]
fn closed_sets_and_refusal_details_follow_strict_declared_ord_order() {
    // Arrange
    let ordered_details = [
        C12MpCat5RefusalDetail::InputProductReceipt {
            operation: KemOperation::Setup,
            slot: KemInputSlot::ParameterSet,
        },
        C12MpCat5RefusalDetail::InputProductReceipt {
            operation: KemOperation::Issue,
            slot: KemInputSlot::ParameterSet,
        },
        C12MpCat5RefusalDetail::InputProductReceipt {
            operation: KemOperation::Issue,
            slot: KemInputSlot::IssuanceSecret,
        },
        C12MpCat5RefusalDetail::CrossSlotBinding {
            operation: KemOperation::Encapsulate,
            relation: KemCrossSlotRelation::CredentialFormAndDeploymentBinding,
            slot: KemInputSlot::DeploymentId,
        },
        C12MpCat5RefusalDetail::SingleUseCustody {
            operation: KemOperation::Issue,
            product_kind: KemSingleUseProductKind::IssuanceSecret,
        },
        C12MpCat5RefusalDetail::OutputProductEncoding {
            operation: KemOperation::Setup,
            slot: KemOutputSlot::ParameterSet,
        },
        C12MpCat5RefusalDetail::EntropyOutputWidth {
            member: EntropyIdentifier::Os,
            expected_bytes: 32,
            actual_bytes: 16,
        },
        C12MpCat5RefusalDetail::EntropyOutputWidth {
            member: EntropyIdentifier::Os,
            expected_bytes: 32,
            actual_bytes: 64,
        },
        C12MpCat5RefusalDetail::HashingOutputForm {
            member: HashingIdentifier::CtMerkle,
            expected_operation: HashingOperationKind::DigestBytes64,
            expected_bytes: 64,
            actual_bytes: 32,
        },
        C12MpCat5RefusalDetail::KdfOutputForm {
            member: KdfIdentifier::Kmac256,
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            domain_profile: KdfDomainProfile::KemEncapsulatedKey,
            expected_bytes: 64,
            actual_bytes: 32,
        },
        C12MpCat5RefusalDetail::AlgebraicInvariant {
            operation: KemOperation::Setup,
            reason: C12MpCat5AlgebraicReason::TrapdoorGeneration,
        },
        C12MpCat5RefusalDetail::AlgebraicInvariant {
            operation: KemOperation::Decapsulate,
            reason: C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
        },
    ];

    // Act
    let error_kind_set: Vec<C12MpCat5ErrorKind> = C12MpCat5ErrorKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let refusal_kind_set: Vec<C12MpCat5RefusalKind> = C12MpCat5RefusalKind::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let algebraic_set: Vec<C12MpCat5AlgebraicReason> = C12MpCat5AlgebraicReason::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let detail_set: Vec<C12MpCat5RefusalDetail> = ordered_details
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(
        C12MpCat5ErrorKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        C12MpCat5RefusalKind::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        C12MpCat5AlgebraicReason::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(ordered_details.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(error_kind_set, C12MpCat5ErrorKind::ALL);
    assert_eq!(refusal_kind_set, C12MpCat5RefusalKind::ALL);
    assert_eq!(algebraic_set, C12MpCat5AlgebraicReason::ALL);
    assert_eq!(detail_set, ordered_details);
} // closed_sets_and_refusal_details_follow_strict_declared_ord_order
