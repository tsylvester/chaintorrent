//! Unit tests proving closed-set ordering, canonical names and wire codes, `std::io::ErrorKind`
//! confinement, `Blake3BaoErrorKind` spellings, `std::error::Error::source` chaining, and
//! `test-support` builders for [`super`].

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;
use std::io::ErrorKind;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitErrorOverrides, SingleUseWrapperError, build_single_use_commit_error,
    build_single_use_wrapper,
};
use hashing_port::declaration::{
    HashingBoundedField, HashingDeclarationError, HashingOperationKind, HashingSecurityTier,
    HashingSingleUseEncodeErrorOverrides, build_hashing_single_use_encode_error,
};
use hashing_port::error::HashingRecoverableDisposition;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use super::{
    Blake3BaoCustodyMismatchField, Blake3BaoEngineFailureCategory, Blake3BaoEngineStage,
    Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorConstructorParamsOverrides,
    Blake3BaoErrorKind, Blake3BaoErrorParts, Blake3BaoErrorPartsOverrides,
    Blake3BaoExclusionReason, Blake3BaoSingleUseCommitErrorParams,
    Blake3BaoSingleUseCommitErrorParamsOverrides, Blake3BaoSingleUseEncodeErrorParams,
    Blake3BaoSingleUseEncodeErrorParamsOverrides, build_blake3_bao_error,
    build_blake3_bao_error_constructor_params, build_blake3_bao_error_parts,
    build_blake3_bao_single_use_commit_error_params,
    build_blake3_bao_single_use_encode_error_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_std_error<T: Error + Send + Sync + 'static>() {}

const _: () = {
    assert_send_sync_static::<Blake3BaoExclusionReason>();
    assert_send_sync_static::<Blake3BaoCustodyMismatchField>();
    assert_send_sync_static::<Blake3BaoEngineStage>();
    assert_send_sync_static::<Blake3BaoEngineFailureCategory>();
    assert_send_sync_static::<Blake3BaoErrorKind>();
    assert_send_sync_static::<Blake3BaoErrorConstructorParams>();
    assert_send_sync_static::<Blake3BaoSingleUseCommitErrorParams>();
    assert_send_sync_static::<Blake3BaoSingleUseEncodeErrorParams>();
    assert_send_sync_static::<Blake3BaoErrorParts>();
    assert_std_error::<Blake3BaoError>();
};

fn assert_closed_enum_order_and_wire_codes<T>(
    all: &[T],
    expected_pairs: &[(&'static str, u8)],
    name_of: fn(T) -> &'static str,
    wire_code_of: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert_eq!(all.len(), expected_pairs.len());
    let mut names = BTreeSet::new();
    let mut codes = BTreeSet::new();

    for (index, &variant) in all.iter().enumerate() {
        let actual_name = name_of(variant);
        let actual_code = wire_code_of(variant);
        assert_ne!(actual_code, 0_u8, "wire code must reserve 0_u8");
        assert_eq!((actual_name, actual_code), expected_pairs[index]);
        assert!(names.insert(actual_name), "duplicate name {actual_name}");
        assert!(
            codes.insert(actual_code),
            "duplicate wire code {actual_code}"
        );
    }

    for pair in all.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert!(wire_code_of(pair[0]) < wire_code_of(pair[1]));
    }

    let ordered_set: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(ordered_set.as_slice(), all);
}

/// Covers: CR-02@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-SET-SPELLING-AND-WIRE-CODE
/// Contract: Blake3BaoExclusionReason, Blake3BaoCustodyMismatchField, Blake3BaoEngineStage, and Blake3BaoEngineFailureCategory expose strictly ascending ALL slices, BTreeSet parity, canonical snake-case names, and nonzero ascending wire codes reserving 0_u8.
/// Arrange: the four closed classification enums' ALL slices and expected (name, wire_code) tables.
/// Act: compare adjacent Ord pairs, insert into BTreeSet, and project name() and wire_code() for every variant.
/// Assert: every ALL slice is strictly ascending in Ord and wire_code, matches BTreeSet iteration order, reserves 0_u8, and produces exact distinct canonical spellings.
#[test]
fn closed_classification_enums_enforce_strict_order_canonical_names_and_nonzero_wire_codes() {
    // Arrange
    let expected_exclusions = [
        ("public_plaintext_root", 1_u8),
        ("claim_set_object_role", 2_u8),
        ("claim_set_transcript_input", 3_u8),
    ];
    let expected_custody_fields = [
        ("nonce", 1_u8),
        ("target_root", 2_u8),
        ("total_byte_length", 3_u8),
        ("challenged_leaf_index", 4_u8),
        ("leaf_byte_length", 5_u8),
        ("leaf_proof", 6_u8),
    ];
    let expected_engine_stages = [
        ("outboard_encode", 1_u8),
        ("slice_extract", 2_u8),
        ("slice_decode", 3_u8),
        ("custody_verify", 4_u8),
    ];
    let expected_engine_categories = [
        ("invalid_proof_data", 1_u8),
        ("unexpected_end_of_stream", 2_u8),
        ("invalid_input_range", 3_u8),
        ("internal_stream_io", 4_u8),
    ];

    // Act
    let exclusions = Blake3BaoExclusionReason::ALL;
    let custody_fields = Blake3BaoCustodyMismatchField::ALL;
    let engine_stages = Blake3BaoEngineStage::ALL;
    let engine_categories = Blake3BaoEngineFailureCategory::ALL;

    // Assert
    assert_closed_enum_order_and_wire_codes(
        &exclusions,
        &expected_exclusions,
        Blake3BaoExclusionReason::name,
        Blake3BaoExclusionReason::wire_code,
    );
    assert_closed_enum_order_and_wire_codes(
        &custody_fields,
        &expected_custody_fields,
        Blake3BaoCustodyMismatchField::name,
        Blake3BaoCustodyMismatchField::wire_code,
    );
    assert_closed_enum_order_and_wire_codes(
        &engine_stages,
        &expected_engine_stages,
        Blake3BaoEngineStage::name,
        Blake3BaoEngineStage::wire_code,
    );
    assert_closed_enum_order_and_wire_codes(
        &engine_categories,
        &expected_engine_categories,
        Blake3BaoEngineFailureCategory::name,
        Blake3BaoEngineFailureCategory::wire_code,
    );
} // closed_classification_enums_enforce_strict_order_canonical_names_and_nonzero_wire_codes

/// Covers: CR-02@v2, BRANCH-IO-KIND-INVALID-DATA, BRANCH-IO-KIND-UNEXPECTED-EOF, BRANCH-IO-KIND-INVALID-INPUT, BRANCH-IO-KIND-OTHER-INTERNAL-STREAM
/// Contract: Blake3BaoEngineFailureCategory::from_io_error_kind classifies InvalidData, UnexpectedEof, InvalidInput, and all other std::io::ErrorKind values into owned secret-free categories without retaining std::io::Error.
/// Arrange: InvalidData, UnexpectedEof, InvalidInput, and five distinct fallback std::io::ErrorKind variants.
/// Act: invoke Blake3BaoEngineFailureCategory::from_io_error_kind on every ErrorKind.
/// Assert: InvalidData yields InvalidProofData, UnexpectedEof yields UnexpectedEndOfStream, InvalidInput yields InvalidInputRange, and every remaining ErrorKind yields InternalStreamIo.
#[test]
fn engine_failure_category_from_io_error_kind_confines_all_io_error_kinds() {
    // Arrange
    let specific_cases = [
        (
            ErrorKind::InvalidData,
            Blake3BaoEngineFailureCategory::InvalidProofData,
        ),
        (
            ErrorKind::UnexpectedEof,
            Blake3BaoEngineFailureCategory::UnexpectedEndOfStream,
        ),
        (
            ErrorKind::InvalidInput,
            Blake3BaoEngineFailureCategory::InvalidInputRange,
        ),
    ];
    let fallback_kinds = [
        ErrorKind::PermissionDenied,
        ErrorKind::BrokenPipe,
        ErrorKind::WriteZero,
        ErrorKind::Interrupted,
        ErrorKind::Other,
    ];

    // Act
    let mapped_specific: Vec<Blake3BaoEngineFailureCategory> = specific_cases
        .iter()
        .map(|(kind, _)| Blake3BaoEngineFailureCategory::from_io_error_kind(*kind))
        .collect();
    let mapped_fallback: Vec<Blake3BaoEngineFailureCategory> = fallback_kinds
        .iter()
        .map(|kind| Blake3BaoEngineFailureCategory::from_io_error_kind(*kind))
        .collect();

    // Assert
    for (actual, (_, expected)) in mapped_specific.into_iter().zip(specific_cases) {
        assert_eq!(actual, expected);
    }
    for actual in mapped_fallback {
        assert_eq!(actual, Blake3BaoEngineFailureCategory::InternalStreamIo);
    }
} // engine_failure_category_from_io_error_kind_confines_all_io_error_kinds

/// Returns all 17 `Blake3BaoErrorKind` variants paired with their expected canonical `kind_name`.
pub(super) fn all_error_kind_samples() -> [(Blake3BaoErrorKind, &'static str); 17] {
    [
        (
            Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::MerkleCommitment(
                MerkleCommitmentError::EmptyCanonicalEncoding,
            )),
            "hashing_declaration",
        ),
        (
            Blake3BaoErrorKind::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength),
            "secret_wrapper",
        ),
        (
            Blake3BaoErrorKind::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength),
            "single_use_wrapper",
        ),
        (
            Blake3BaoErrorKind::UnsupportedSecurityTier {
                requested_tier: HashingSecurityTier::PostQuantumCategory5,
            },
            "unsupported_security_tier",
        ),
        (
            Blake3BaoErrorKind::OptionC1Exclusion {
                reason: Blake3BaoExclusionReason::ClaimSetObjectRole,
            },
            "option_c1_exclusion",
        ),
        (
            Blake3BaoErrorKind::ConfidentialSourcePublicOutput,
            "confidential_source_public_output",
        ),
        (
            Blake3BaoErrorKind::VerificationSecretPresenceMismatch {
                expected_present: true,
                actual_present: false,
            },
            "verification_secret_presence_mismatch",
        ),
        (
            Blake3BaoErrorKind::KeyedVerificationSecretWidthMismatch {
                expected_bytes: 32,
                actual_bytes: 16,
            },
            "keyed_verification_secret_width_mismatch",
        ),
        (
            Blake3BaoErrorKind::InputCeilingExceeded {
                field: HashingBoundedField::MaxPublicInputBytes,
                ceiling_bytes: 16_777_216,
                actual_bytes: 16_777_217,
            },
            "input_ceiling_exceeded",
        ),
        (
            Blake3BaoErrorKind::OutputByteLengthOutOfRange {
                min_bytes: 1,
                max_bytes: 262_144,
                actual_bytes: 0,
            },
            "output_byte_length_out_of_range",
        ),
        (
            Blake3BaoErrorKind::NonCanonicalRootPadding {
                expected_zero_tail_bytes: 32,
            },
            "non_canonical_root_padding",
        ),
        (
            Blake3BaoErrorKind::OutboardLengthMismatch {
                object_byte_length: 4_096,
                expected_outboard_bytes: 192,
                actual_outboard_bytes: 128,
            },
            "outboard_length_mismatch",
        ),
        (
            Blake3BaoErrorKind::SliceRangeOutOfBounds {
                object_byte_length: 2_048,
                slice_start: 2_000,
                slice_byte_length: 128,
            },
            "slice_range_out_of_bounds",
        ),
        (
            Blake3BaoErrorKind::VerifiedSliceRootMismatch,
            "verified_slice_root_mismatch",
        ),
        (
            Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
                expected_bytes: 1_024,
                actual_bytes: 512,
            },
            "verified_slice_length_mismatch",
        ),
        (
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafProof,
            },
            "custody_challenge_mismatch",
        ),
        (
            Blake3BaoErrorKind::BaoEngine {
                stage: Blake3BaoEngineStage::CustodyVerify,
                category: Blake3BaoEngineFailureCategory::UnexpectedEndOfStream,
            },
            "bao_engine",
        ),
    ]
}

/// Covers: CR-02@v2, BRANCH-ERROR-KIND-SPELLING
/// Contract: Blake3BaoErrorKind::kind_name maps every one of the 17 closed variants to its distinct canonical snake-case diagnostic identifier.
/// Arrange: all 17 Blake3BaoErrorKind variants paired with their expected canonical names.
/// Act: evaluate kind_name() across all 17 variants and insert them into a BTreeSet.
/// Assert: every variant returns its exact expected snake-case identifier and all 17 names are pairwise distinct.
#[test]
fn error_kind_spelling_maps_all_seventeen_variants_to_distinct_canonical_names() {
    // Arrange
    let samples = all_error_kind_samples();

    // Act
    let mut distinct = BTreeSet::new();
    let projected: Vec<(&'static str, &'static str)> = samples
        .iter()
        .map(|(kind, expected)| {
            let actual = kind.kind_name();
            distinct.insert(actual);
            (actual, *expected)
        })
        .collect();

    // Assert
    assert_eq!(distinct.len(), 17);
    for (actual, expected) in projected {
        assert_eq!(actual, expected);
    }
} // error_kind_spelling_maps_all_seventeen_variants_to_distinct_canonical_names

/// Covers: CR-02@v2, BRANCH-ERROR-SOURCE-DEPENDENCY
/// Contract: std::error::Error::source on Blake3BaoError surfaces HashingDeclarationError (preserving nested MerkleCommitmentError), SecretWrapperError, and SingleUseWrapperError unchanged.
/// Arrange: three Blake3BaoError instances carrying HashingDeclaration(MerkleCommitment), SecretWrapper, and SingleUseWrapper error kinds.
/// Act: invoke std::error::Error::source() and downcast_ref on each returned source (and nested source for HashingDeclaration).
/// Assert: each returns Some matching the exact inner typed error, and HashingDeclaration preserves its nested MerkleCommitmentError source chain.
#[test]
fn error_source_surfaces_all_three_upstream_dependency_errors_unchanged() {
    // Arrange
    let expected_merkle = MerkleCommitmentError::EmptyCanonicalEncoding;
    let expected_hashing_decl = HashingDeclarationError::MerkleCommitment(expected_merkle.clone());
    let expected_secret = SecretWrapperError::EmptyDigestKey;
    let expected_single_use = SingleUseWrapperError::ZeroDeclaredByteLength;

    let hashing_decl_err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        kind: Some(Blake3BaoErrorKind::HashingDeclaration(
            expected_hashing_decl.clone(),
        )),
        ..Default::default()
    });
    let secret_err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        kind: Some(Blake3BaoErrorKind::SecretWrapper(expected_secret)),
        ..Default::default()
    });
    let single_use_err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        kind: Some(Blake3BaoErrorKind::SingleUseWrapper(expected_single_use)),
        ..Default::default()
    });

    // Act
    let decl_source = hashing_decl_err.source();
    let nested_merkle = decl_source.and_then(Error::source);
    let secret_source = secret_err.source();
    let single_use_source = single_use_err.source();

    // Assert
    assert_eq!(
        decl_source.and_then(|err| err.downcast_ref::<HashingDeclarationError>()),
        Some(&expected_hashing_decl)
    );
    assert_eq!(
        nested_merkle.and_then(|err| err.downcast_ref::<MerkleCommitmentError>()),
        Some(&expected_merkle)
    );
    assert_eq!(
        secret_source.and_then(|err| err.downcast_ref::<SecretWrapperError>()),
        Some(&expected_secret)
    );
    assert_eq!(
        single_use_source.and_then(|err| err.downcast_ref::<SingleUseWrapperError>()),
        Some(&expected_single_use)
    );
} // error_source_surfaces_all_three_upstream_dependency_errors_unchanged

/// Covers: CR-02@v2, BRANCH-ERROR-SOURCE-MEMBER-ORIGINATED-NONE
/// Contract: std::error::Error::source on Blake3BaoError returns None for all 14 member-originated refusal variants.
/// Arrange: all 14 member-originated Blake3BaoErrorKind variants wrapped in Blake3BaoError.
/// Act: inspect std::error::Error::source() on each error.
/// Assert: exactly 14 member-originated variants are checked and every one returns None.
#[test]
fn error_source_returns_none_for_all_fourteen_member_originated_variants() {
    // Arrange
    let member_originated_kinds: Vec<Blake3BaoErrorKind> = all_error_kind_samples()
        .into_iter()
        .skip(3)
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(member_originated_kinds.len(), 14);

    // Act
    let sources_are_none: Vec<bool> = member_originated_kinds
        .into_iter()
        .map(|kind| {
            let err = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
                kind: Some(kind),
                ..Default::default()
            });
            err.source().is_none()
        })
        .collect();

    // Assert
    assert_eq!(sources_are_none.len(), 14);
    assert!(sources_are_none.into_iter().all(|is_none| is_none));
} // error_source_returns_none_for_all_fourteen_member_originated_variants

/// Covers: CR-02@v2, BRANCH-NEW-MEMBER-ERROR
/// Contract: test-support builders construct valid default and overridden params, errors, and parts without leaking panics or violating invariants.
/// Arrange: default and overridden inputs for all five builder entrypoints in mock.rs.
/// Act: invoke every builder with Default::default() and with explicit overrides.
/// Assert: every builder's defaults match its documented independent defaults and every explicit override replaces its target field intact.
#[test]
fn test_support_builders_construct_valid_defaults_and_honor_overrides() {
    // Arrange
    let custom_wrapper = build_single_use_wrapper(Default::default());
    let expected_error_wrapper = build_single_use_wrapper(Default::default());
    let custom_parts_wrapper = build_single_use_wrapper(Default::default());
    let expected_parts_wrapper = build_single_use_wrapper(Default::default());
    let expected_default_commit = build_single_use_commit_error(Default::default());
    let expected_default_encode = build_hashing_single_use_encode_error(Default::default());
    let custom_commit = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::ZeroDeclaredByteLength),
        ..Default::default()
    });
    let custom_encode =
        build_hashing_single_use_encode_error(HashingSingleUseEncodeErrorOverrides {
            reason: Some(HashingDeclarationError::EmptyCanonicalEncoding),
            ..Default::default()
        });

    // Act
    let default_params = build_blake3_bao_error_constructor_params(Default::default());
    let default_error = build_blake3_bao_error(Default::default());
    let overridden_error = build_blake3_bao_error(Blake3BaoErrorConstructorParamsOverrides {
        operation: Some(HashingOperationKind::CommitMerkle),
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        kind: Some(Blake3BaoErrorKind::ConfidentialSourcePublicOutput),
        unconsumed_single_use_inputs: Some(vec![custom_wrapper]),
    });
    let default_commit_params = build_blake3_bao_single_use_commit_error_params(Default::default());
    let overridden_commit_params = build_blake3_bao_single_use_commit_error_params(
        Blake3BaoSingleUseCommitErrorParamsOverrides {
            operation: Some(HashingOperationKind::AuditCustodyResponse),
            disposition: Some(HashingRecoverableDisposition::ValueRefusal),
            commit_error: Some(custom_commit),
        },
    );
    let default_encode_params = build_blake3_bao_single_use_encode_error_params(Default::default());
    let overridden_encode_params = build_blake3_bao_single_use_encode_error_params(
        Blake3BaoSingleUseEncodeErrorParamsOverrides {
            operation: Some(HashingOperationKind::ExtractVerifiedSlice),
            disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
            encode_error: Some(custom_encode),
        },
    );
    let default_parts = build_blake3_bao_error_parts(Default::default());
    let overridden_parts = build_blake3_bao_error_parts(Blake3BaoErrorPartsOverrides {
        operation: Some(HashingOperationKind::AnswerCustodyChallenge),
        disposition: Some(HashingRecoverableDisposition::PreEffectFailure),
        kind: Some(Blake3BaoErrorKind::NonCanonicalRootPadding {
            expected_zero_tail_bytes: 32,
        }),
        unconsumed_single_use_inputs: Some(vec![custom_parts_wrapper]),
    });

    // Assert
    let expected_default_parts = Blake3BaoErrorParts {
        operation: HashingOperationKind::VerifySliceProof,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: Blake3BaoErrorKind::VerifiedSliceRootMismatch,
        unconsumed_single_use_inputs: Vec::new(),
    };
    assert_eq!(
        default_params.operation,
        HashingOperationKind::VerifySliceProof
    );
    assert_eq!(
        default_params.disposition,
        HashingRecoverableDisposition::ValueRefusal
    );
    assert_eq!(
        default_params.kind,
        Blake3BaoErrorKind::VerifiedSliceRootMismatch
    );
    assert!(default_params.unconsumed_single_use_inputs.is_empty());
    assert_eq!(default_error.into_parts(), expected_default_parts);
    assert_eq!(default_parts, expected_default_parts);

    assert_eq!(
        overridden_error.operation(),
        HashingOperationKind::CommitMerkle
    );
    assert_eq!(
        overridden_error.disposition(),
        HashingRecoverableDisposition::PreEffectFailure
    );
    assert_eq!(
        overridden_error.kind(),
        &Blake3BaoErrorKind::ConfidentialSourcePublicOutput
    );
    assert_eq!(
        overridden_error.unconsumed_single_use_inputs(),
        &[expected_error_wrapper]
    );

    assert_eq!(
        default_commit_params.operation,
        HashingOperationKind::DigestBytes64
    );
    assert_eq!(
        default_commit_params.disposition,
        HashingRecoverableDisposition::PreEffectFailure
    );
    assert_eq!(default_commit_params.commit_error, expected_default_commit);
    assert_eq!(
        overridden_commit_params.operation,
        HashingOperationKind::AuditCustodyResponse
    );
    assert_eq!(
        overridden_commit_params.disposition,
        HashingRecoverableDisposition::ValueRefusal
    );
    assert_eq!(
        overridden_commit_params.commit_error.reason,
        SingleUseWrapperError::ZeroDeclaredByteLength
    );

    assert_eq!(
        default_encode_params.operation,
        HashingOperationKind::ExpandXof
    );
    assert_eq!(
        default_encode_params.disposition,
        HashingRecoverableDisposition::ValueRefusal
    );
    assert_eq!(default_encode_params.encode_error, expected_default_encode);
    assert_eq!(
        overridden_encode_params.operation,
        HashingOperationKind::ExtractVerifiedSlice
    );
    assert_eq!(
        overridden_encode_params.disposition,
        HashingRecoverableDisposition::PreEffectFailure
    );
    assert_eq!(
        overridden_encode_params.encode_error.reason(),
        &HashingDeclarationError::EmptyCanonicalEncoding
    );

    assert_eq!(
        overridden_parts.operation,
        HashingOperationKind::AnswerCustodyChallenge
    );
    assert_eq!(
        overridden_parts.disposition,
        HashingRecoverableDisposition::PreEffectFailure
    );
    assert_eq!(
        overridden_parts.kind,
        Blake3BaoErrorKind::NonCanonicalRootPadding {
            expected_zero_tail_bytes: 32,
        }
    );
    assert_eq!(
        overridden_parts.unconsumed_single_use_inputs,
        vec![expected_parts_wrapper]
    );
} // test_support_builders_construct_valid_defaults_and_honor_overrides
