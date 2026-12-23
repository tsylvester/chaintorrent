//! Unit tests for deterministic `RFC 6979` `ECDSA P-256` error identifiers, closed-set ordering,
//! reason kind/operation projections, infallible construction, metadata projections, and
//! single-use signing-material recovery (`CR-03`, `LC08`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    ECDSA_P256_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureDeclarationError,
    SignatureIdentifier, SignatureInputSlot, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureOperationKind, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    SigningKeyViewOverrides, SingleUseSigningMaterial, build_signing_key_view,
    build_single_use_signing_material,
};
use signature_port::error::SignaturePreEffectDisposition;

use crate::declaration::P256_MEMBER_IDENTIFIER;
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorKind, P256ErrorParams, P256ErrorParamsOverrides,
    P256ErrorReason, P256IntoSignatureErrorParams, P256IntoSignatureErrorParamsOverrides,
    P256SignDeclarationStage, P256SignErrorReason, P256VerifyDeclarationStage,
    P256VerifyErrorReason, build_p256_error, build_p256_error_params,
    build_p256_into_signature_error_params,
};

pub(super) const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

pub(super) fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

pub(super) fn build_p256_single_use_material(
    secret_bytes: [u8; ECDSA_P256_SIGNING_KEY_BYTES],
    commitment_fill: u8,
) -> SingleUseSigningMaterial {
    let form = SigningKeyFormDescriptor::EcdsaP256IdentityScalar;
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form.raw_key_secret_form_descriptor()),
        secret_bytes: Some(secret_bytes.to_vec()),
    });
    let view = build_signing_key_view(SigningKeyViewOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP256),
        usage_isolation: Some(SignatureKeyUsageIsolation::SingleSchemeIsolated),
        public_key_commitment: Some([commitment_fill; BYTES64_IDENTIFIER_BYTES]),
        composite_component_commitments: Some(None),
        signing_key_material: Some(secret),
    });
    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

/// Covers: CR-03, LC08, BRANCH-ERROR-IDENTIFIER-SPELLING
/// Contract: name(self) on P256SignDeclarationStage, P256VerifyDeclarationStage, and P256ErrorKind maps every closed variant to its distinct static lowercase snake-case spelling.
/// Arrange: ALL arrays for P256SignDeclarationStage (4 variants), P256VerifyDeclarationStage (4 variants), and P256ErrorKind (13 variants).
/// Act: map name() across each ALL array and collect into BTreeSet<&'static str> to check uniqueness.
/// Assert: each spelling array matches the exact documented snake-case strings, every spelling is non-empty ASCII lowercase/underscore, and every set has zero duplicates.
#[test]
fn closed_error_identifiers_project_distinct_canonical_snake_case_spellings() {
    // Arrange
    let sign_stages = P256SignDeclarationStage::ALL;
    let verify_stages = P256VerifyDeclarationStage::ALL;
    let error_kinds = P256ErrorKind::ALL;

    // Act
    let sign_names = sign_stages.map(P256SignDeclarationStage::name);
    let verify_names = verify_stages.map(P256VerifyDeclarationStage::name);
    let kind_names = error_kinds.map(P256ErrorKind::name);

    // Assert
    assert_eq!(
        sign_names,
        [
            "signing_key_receipt_decode",
            "message_receipt_decode",
            "digital_signature_output_encode",
            "single_use_material_commit",
        ],
    );
    assert_eq!(
        verify_names,
        [
            "verifying_key_receipt_decode",
            "message_receipt_decode",
            "digital_signature_receipt_decode",
            "verification_output_encode",
        ],
    );
    assert_eq!(
        kind_names,
        [
            "signature_acceptance",
            "signature_declaration",
            "domain_context_outside_stage_bounds",
            "excluded_key_commitment",
            "invalid_signing_key_scalar",
            "signing_key_commitment_mismatch",
            "signing_failed",
            "invalid_verifying_key_encoding",
            "verifying_key_commitment_mismatch",
            "signer_key_commitment_mismatch",
            "signature_layer_or_context_mismatch",
            "invalid_signature_encoding",
            "verification_failed",
        ],
    );
    assert_eq!(BTreeSet::from(sign_names).len(), sign_names.len());
    assert_eq!(BTreeSet::from(verify_names).len(), verify_names.len());
    assert_eq!(BTreeSet::from(kind_names).len(), kind_names.len());
    for spelling in sign_names.into_iter().chain(verify_names).chain(kind_names) {
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "spelling must be lowercase snake_case: {spelling}",
        );
    }
} // closed_error_identifiers_project_distinct_canonical_snake_case_spellings

/// Covers: CR-03, LC08, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders ALL on P256SignDeclarationStage, P256VerifyDeclarationStage, and P256ErrorKind in strictly ascending declaration order matching BTreeSet iteration, and orders P256IntoSignatureErrorParams deterministically by stage_idempotency_key.
/// Arrange: ALL arrays for the three closed enums plus three P256IntoSignatureErrorParams values (None, earlier timestamp key, later timestamp key).
/// Act: compare adjacent ALL pairs, collect reversed ALL arrays into BTreeSet, check Ord/PartialOrd/Hash on P256IntoSignatureErrorParams, and assert Send + Sync + 'static.
/// Assert: every ALL array is strictly ascending and equals its BTreeSet iteration; P256IntoSignatureErrorParams orders none < earlier < later consistently across cmp, partial_cmp, BTreeSet, and Hash.
#[test]
fn closed_set_all_arrays_and_into_signature_error_params_have_canonical_order() {
    // Arrange
    assert_send_sync_static::<P256SignDeclarationStage>();
    assert_send_sync_static::<P256VerifyDeclarationStage>();
    assert_send_sync_static::<P256ErrorKind>();
    assert_send_sync_static::<P256IntoSignatureErrorParams>();
    let none_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides {
            stage_idempotency_key: Some(None),
        });
    let earlier_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_001),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let later_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_002),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let earlier_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides {
            stage_idempotency_key: Some(Some(earlier_key)),
        });
    let later_params =
        build_p256_into_signature_error_params(P256IntoSignatureErrorParamsOverrides {
            stage_idempotency_key: Some(Some(later_key)),
        });

    // Act
    let sign_ordered: Vec<P256SignDeclarationStage> =
        BTreeSet::from_iter(P256SignDeclarationStage::ALL.into_iter().rev())
            .into_iter()
            .collect();
    let verify_ordered: Vec<P256VerifyDeclarationStage> =
        BTreeSet::from_iter(P256VerifyDeclarationStage::ALL.into_iter().rev())
            .into_iter()
            .collect();
    let kind_ordered: Vec<P256ErrorKind> =
        BTreeSet::from_iter(P256ErrorKind::ALL.into_iter().rev())
            .into_iter()
            .collect();
    let params_ordered: Vec<P256IntoSignatureErrorParams> =
        BTreeSet::from([later_params, none_params, earlier_params, earlier_params])
            .into_iter()
            .collect();

    // Assert
    assert!(
        P256SignDeclarationStage::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        P256VerifyDeclarationStage::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(P256ErrorKind::ALL.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(sign_ordered.as_slice(), &P256SignDeclarationStage::ALL);
    assert_eq!(verify_ordered.as_slice(), &P256VerifyDeclarationStage::ALL);
    assert_eq!(kind_ordered.as_slice(), &P256ErrorKind::ALL);
    assert_eq!(none_params.cmp(&earlier_params), Ordering::Less);
    assert_eq!(
        earlier_params.partial_cmp(&later_params),
        Some(Ordering::Less)
    );
    assert_eq!(
        params_ordered,
        vec![none_params, earlier_params, later_params]
    );
    assert_eq!(hash_of(&earlier_params), hash_of(&earlier_params));
    assert_ne!(earlier_params, later_params);
} // closed_set_all_arrays_and_into_signature_error_params_have_canonical_order

/// Covers: CR-03, LC08, BRANCH-REASON-KIND-AND-OPERATION
/// Contract: kind() maps every P256SignErrorReason, P256VerifyErrorReason, and P256ErrorReason variant to its exact P256ErrorKind, and P256ErrorReason::operation() maps Sign(_) to Sign and Verify(_) to Verify.
/// Arrange: all seven P256SignErrorReason variants and all ten P256VerifyErrorReason variants paired with their expected P256ErrorKind.
/// Act: query kind() directly and through P256ErrorReason along with operation(), and collect all observed P256ErrorKind values.
/// Assert: every Sign and Verify variant matches its exact P256ErrorKind and SignatureOperationKind, and the union of observed kinds covers all thirteen variants of P256ErrorKind::ALL.
#[test]
fn reason_variants_project_exact_error_kind_and_operation() {
    // Arrange
    let sign_cases = [
        (
            P256SignErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::ZeroProvenanceCommitment,
            ),
            P256ErrorKind::SignatureAcceptance,
        ),
        (
            P256SignErrorReason::SignatureDeclaration {
                stage: P256SignDeclarationStage::SigningKeyReceiptDecode,
                source: SignatureDeclarationError::EmptyProductEncoding,
            },
            P256ErrorKind::SignatureDeclaration,
        ),
        (
            P256SignErrorReason::DomainContextOutsideStageBounds {
                min_bytes: 1,
                max_bytes: 255,
                actual_bytes: 0,
            },
            P256ErrorKind::DomainContextOutsideStageBounds,
        ),
        (
            P256SignErrorReason::ExcludedKeyCommitment,
            P256ErrorKind::ExcludedKeyCommitment,
        ),
        (
            P256SignErrorReason::InvalidSigningKeyScalar,
            P256ErrorKind::InvalidSigningKeyScalar,
        ),
        (
            P256SignErrorReason::SigningKeyCommitmentMismatch,
            P256ErrorKind::SigningKeyCommitmentMismatch,
        ),
        (
            P256SignErrorReason::SigningFailed,
            P256ErrorKind::SigningFailed,
        ),
    ];
    let verify_cases = [
        (
            P256VerifyErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::ZeroProvenanceCommitment,
            ),
            P256ErrorKind::SignatureAcceptance,
        ),
        (
            P256VerifyErrorReason::SignatureDeclaration {
                stage: P256VerifyDeclarationStage::VerifyingKeyReceiptDecode,
                source: SignatureDeclarationError::EmptyProductEncoding,
            },
            P256ErrorKind::SignatureDeclaration,
        ),
        (
            P256VerifyErrorReason::DomainContextOutsideStageBounds {
                min_bytes: 1,
                max_bytes: 255,
                actual_bytes: 256,
            },
            P256ErrorKind::DomainContextOutsideStageBounds,
        ),
        (
            P256VerifyErrorReason::ExcludedKeyCommitment,
            P256ErrorKind::ExcludedKeyCommitment,
        ),
        (
            P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
            P256ErrorKind::InvalidVerifyingKeyEncoding,
        ),
        (
            P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
            P256ErrorKind::VerifyingKeyCommitmentMismatch,
        ),
        (
            P256VerifyErrorReason::SignerKeyCommitmentMismatch,
            P256ErrorKind::SignerKeyCommitmentMismatch,
        ),
        (
            P256VerifyErrorReason::SignatureLayerOrContextMismatch {
                expected_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                actual_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
                expected_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                actual_context_policy: SignatureContextPolicy::EmptyExternalStandard,
            },
            P256ErrorKind::SignatureLayerOrContextMismatch,
        ),
        (
            P256VerifyErrorReason::InvalidSignatureEncoding,
            P256ErrorKind::InvalidSignatureEncoding,
        ),
        (
            P256VerifyErrorReason::VerificationFailed,
            P256ErrorKind::VerificationFailed,
        ),
    ];

    // Act
    let mut covered_kinds = BTreeSet::new();
    for (sign_reason, expected_kind) in sign_cases {
        let wrapped = P256ErrorReason::Sign(sign_reason.clone());
        covered_kinds.insert(wrapped.kind());

        // Assert
        assert_eq!(sign_reason.kind(), expected_kind);
        assert_eq!(wrapped.kind(), expected_kind);
        assert_eq!(wrapped.operation(), SignatureOperationKind::Sign);
    }
    for (verify_reason, expected_kind) in verify_cases {
        let wrapped = P256ErrorReason::Verify(verify_reason.clone());
        covered_kinds.insert(wrapped.kind());

        // Assert
        assert_eq!(verify_reason.kind(), expected_kind);
        assert_eq!(wrapped.kind(), expected_kind);
        assert_eq!(wrapped.operation(), SignatureOperationKind::Verify);
    }
    assert_eq!(covered_kinds, BTreeSet::from(P256ErrorKind::ALL));
} // reason_variants_project_exact_error_kind_and_operation

/// Covers: CR-03, LC08, BRANCH-NEW-SIGN-ERROR, BRANCH-NEW-VERIFY-ERROR, BRANCH-ERROR-METADATA-PROJECTIONS
/// Contract: P256Error::new infallibly constructs Sign and Verify errors from P256ErrorParams and projects P256_MEMBER_IDENTIFIER, operation, ValueRefusal disposition, reason, reason_kind, and receipt_refusal_slot.
/// Arrange: Sign error with acceptance refusal and SingleUseSigningMaterial, Verify error with VerificationFailed, and default builder output from build_p256_error.
/// Act: construct errors via P256Error::new and build_p256_error, check Send + Sync + 'static bounds, and call all metadata projections.
/// Assert: P256ErrorClassification, P256ErrorParams, and P256Error are Send + Sync + 'static; Sign error preserves material and projects Sign + ValueRefusal + SigningKey slot; Verify error has no material and projects Verify + ValueRefusal + None slot; builder matches direct P256Error::new.
#[test]
fn new_seals_sign_and_verify_errors_and_projects_metadata() {
    // Arrange
    assert_send_sync_static::<P256ErrorClassification>();
    assert_send_sync_static::<P256ErrorParams>();
    assert_send_sync_static::<P256Error>();
    let material = build_p256_single_use_material([0x11_u8; ECDSA_P256_SIGNING_KEY_BYTES], 0x22);
    let sign_reason = P256SignErrorReason::SignatureAcceptance(
        SignatureCompositionRefusal::UnacceptedSigningKeyForm {
            member_identifier: SignatureIdentifier::P256,
            form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
        },
    );
    let sign_params = build_p256_error_params(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: sign_reason.clone(),
            unconsumed_signing_material: Some(material),
        }),
    });
    let verify_params = build_p256_error_params(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::VerificationFailed,
        }),
    });

    // Act
    let sign_err = P256Error::new(sign_params);
    let verify_err = P256Error::new(verify_params);
    let default_built = build_p256_error(P256ErrorParamsOverrides::default());
    let direct_default = P256Error::new(P256ErrorParams {
        classification: P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningFailed,
            unconsumed_signing_material: None,
        },
    });

    // Assert
    assert_eq!(sign_err.member_identifier(), P256_MEMBER_IDENTIFIER);
    assert_eq!(sign_err.member_identifier(), SignatureIdentifier::P256);
    assert_eq!(sign_err.operation(), SignatureOperationKind::Sign);
    assert_eq!(
        sign_err.disposition(),
        SignaturePreEffectDisposition::ValueRefusal,
    );
    assert_eq!(sign_err.reason(), &P256ErrorReason::Sign(sign_reason));
    assert_eq!(sign_err.reason_kind(), P256ErrorKind::SignatureAcceptance);
    assert_eq!(
        sign_err.receipt_refusal_slot(),
        Some(SignatureInputSlot::SigningKey),
    );
    assert!(sign_err.has_unconsumed_signing_material());

    assert_eq!(verify_err.member_identifier(), P256_MEMBER_IDENTIFIER);
    assert_eq!(verify_err.operation(), SignatureOperationKind::Verify);
    assert_eq!(
        verify_err.disposition(),
        SignaturePreEffectDisposition::ValueRefusal,
    );
    assert_eq!(
        verify_err.reason(),
        &P256ErrorReason::Verify(P256VerifyErrorReason::VerificationFailed),
    );
    assert_eq!(verify_err.reason_kind(), P256ErrorKind::VerificationFailed);
    assert_eq!(verify_err.receipt_refusal_slot(), None);
    assert!(!verify_err.has_unconsumed_signing_material());
    assert_eq!(default_built, direct_default);
} // new_seals_sign_and_verify_errors_and_projects_metadata

/// Covers: CR-03, LC08, BRANCH-SINGLE-USE-RECOVERY-PRESENT, BRANCH-SINGLE-USE-RECOVERY-ABSENT
/// Contract: single-use inspection and move recovery report presence and form descriptor when present, extract SingleUseSigningMaterial once via take_unconsumed_signing_material or into_unconsumed_signing_material, and report absence thereafter and on persistent Sign or Verify errors.
/// Arrange: two Sign errors carrying SingleUseSigningMaterial (one for take, one for into), one persistent Sign error without material, and one Verify error.
/// Act: inspect has_unconsumed_signing_material and unconsumed_signing_key_form, take once and twice on the first Sign error, consume the second Sign error via into_unconsumed_signing_material, and inspect/extract on the absent Sign and Verify errors.
/// Assert: present errors report true and Some(EcdsaP256IdentityScalar), first extraction yields the exact SingleUseSigningMaterial, subsequent take and absent/Verify errors report false and None while preserving reason intact.
#[test]
fn single_use_signing_material_inspects_and_recovers_once_by_move() {
    // Arrange
    let expected_material =
        build_p256_single_use_material([0x33_u8; ECDSA_P256_SIGNING_KEY_BYTES], 0x44);
    let mut take_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::InvalidSigningKeyScalar,
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x33_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x44,
            )),
        }),
    });
    let into_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::ExcludedKeyCommitment,
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x33_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x44,
            )),
        }),
    });
    let mut persistent_sign_err = build_p256_error(P256ErrorParamsOverrides::default());
    let verify_err = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::InvalidSignatureEncoding,
        }),
    });

    // Act
    let present_before_take = take_err.has_unconsumed_signing_material();
    let form_before_take = take_err.unconsumed_signing_key_form();
    let first_take = take_err.take_unconsumed_signing_material();
    let present_after_take = take_err.has_unconsumed_signing_material();
    let form_after_take = take_err.unconsumed_signing_key_form();
    let second_take = take_err.take_unconsumed_signing_material();
    let into_present = into_err.has_unconsumed_signing_material();
    let into_recovered = into_err.into_unconsumed_signing_material();
    let persistent_present = persistent_sign_err.has_unconsumed_signing_material();
    let persistent_form = persistent_sign_err.unconsumed_signing_key_form();
    let persistent_take = persistent_sign_err.take_unconsumed_signing_material();
    let verify_present = verify_err.has_unconsumed_signing_material();
    let verify_form = verify_err.unconsumed_signing_key_form();
    let verify_into = verify_err.into_unconsumed_signing_material();

    // Assert
    assert!(present_before_take);
    assert_eq!(
        form_before_take,
        Some(SigningKeyFormDescriptor::EcdsaP256IdentityScalar),
    );
    assert_eq!(first_take, Some(expected_material));
    assert!(!present_after_take);
    assert_eq!(form_after_take, None);
    assert_eq!(second_take, None);
    assert_eq!(
        take_err.reason(),
        &P256ErrorReason::Sign(P256SignErrorReason::InvalidSigningKeyScalar),
    );
    assert!(into_present);
    assert_eq!(
        into_recovered,
        Some(build_p256_single_use_material(
            [0x33_u8; ECDSA_P256_SIGNING_KEY_BYTES],
            0x44,
        )),
    );
    assert!(!persistent_present);
    assert_eq!(persistent_form, None);
    assert_eq!(persistent_take, None);
    assert!(!verify_present);
    assert_eq!(verify_form, None);
    assert_eq!(verify_into, None);
} // single_use_signing_material_inspects_and_recovers_once_by_move
