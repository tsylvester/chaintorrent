//! Unit tests for exhaustive `ClaimVerifierDeclarationError` `Display`/`Error::source` formatting, fuzz-persisted regression replay, and seeded `proptest` valid-form and malformed-input strategies.

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierDeclarationSetSlot,
    ClaimVerifierDomain, ClaimVerifierFinalityMode, ClaimVerifierIdentifier,
    ClaimVerifierOperationKind, ClaimVerifierSlotRelation, ClaimVerifierTransientFailureKind,
    ClaimVerifierVoucherVersion, VerifierKeyFormDescriptor, VerifierKeyStatus,
    VoucherReplayKeyingPolicy,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::interface_records::{
    ClaimVerifierUpstreamTargetConstructorParams, ClaimVerifierUpstreamTargetDescriptor,
    VerifierKeyValidityWindow, VerifierKeyValidityWindowConstructorParams,
};
use super::mock_envelopes_output::{
    ClaimVerifierDeclarationRegressionCaseOverrides,
    build_claim_verifier_declaration_regression_case,
};
use super::mock_proptest::{
    arb_claim_verifier_member_declaration, arb_claim_verifier_plan_params,
    arb_malformed_claim_verifier_declaration_input, arb_verifier_key_record, arb_verifier_key_set,
    arb_voucher_deduplication_identity,
};

fn replay_raw_declaration_input(raw_input: &[u8]) {
    for &byte in raw_input.iter().take(16) {
        if let Ok(v) = ClaimVerifierDomain::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierIdentifier::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierOperationKind::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierVoucherVersion::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = VerifierKeyStatus::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = VerifierKeyFormDescriptor::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = VoucherReplayKeyingPolicy::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimSetEstablishmentPolicy::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierSlotRelation::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierFinalityMode::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierCrashRepetitionMode::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierTransientFailureKind::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
        if let Ok(v) = ClaimVerifierDeclarationSetSlot::try_from_wire_code(byte) {
            assert_eq!(v.wire_code(), byte);
        }
    }

    if let Ok(text) = std::str::from_utf8(raw_input) {
        let _ = ClaimVerifierIdentifier::try_from_name(text);
        let _ = ClaimVerifierVoucherVersion::try_from_name(text);
        let _ = VoucherReplayKeyingPolicy::try_from_name(text);
        let _ = ClaimSetEstablishmentPolicy::try_from_name(text);
        let _ = ClaimVerifierUpstreamTargetDescriptor::try_new(
            ClaimVerifierUpstreamTargetConstructorParams {
                package_identifier: text.to_owned(),
                version_specifier_digest: [0_u8; 64],
                requested_max_covered_records: 0,
            },
        );
    }

    let start = u64::from(raw_input.first().copied().unwrap_or(0));
    let end = u64::from(raw_input.get(1).copied().unwrap_or(0));
    let _ = VerifierKeyValidityWindow::try_new(VerifierKeyValidityWindowConstructorParams {
        valid_from_unix_seconds: start,
        valid_until_unix_seconds: end,
    });
}

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// Contract: every ClaimVerifierDeclarationError variant formats secret-free non-empty Display output and delegates Error::source solely on KeyCommitment.
/// Arrange: all 59 distinct ClaimVerifierDeclarationError variants.
/// Act: format each variant via Display and inspect std::error::Error::source().
/// Assert: every Display message is non-empty; KeyCommitment returns Some(source) downcasting to KeyCommitmentError::EmptyProductEncoding while all 58 leaf variants return None.
#[test]
fn declaration_error_display_and_source_cover_all_variants() {
    // Arrange
    let proof_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 32,
        },
    };
    let all_variants = [
        (
            true,
            ClaimVerifierDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding),
        ),
        (
            false,
            ClaimVerifierDeclarationError::UnknownIdentifierName {
                domain: ClaimVerifierDomain::MemberIdentifier,
                unrecognized_name: String::from("bad"),
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::UnknownU8WireCode {
                domain: ClaimVerifierDomain::Domain,
                wire_code: 0,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ZeroValidityWindowStart,
        ),
        (
            false,
            ClaimVerifierDeclarationError::InvalidValidityWindowRange {
                valid_from_unix_seconds: 10,
                valid_until_unix_seconds: 5,
            },
        ),
        (false, ClaimVerifierDeclarationError::ZeroVerifierKeyId),
        (
            false,
            ClaimVerifierDeclarationError::ZeroVerifierKeyCommitment,
        ),
        (
            false,
            ClaimVerifierDeclarationError::SchemeDisallowedForKeyForm {
                key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
                scheme_id: SignatureSchemeId::Ed25519,
            },
        ),
        (false, ClaimVerifierDeclarationError::EmptyVerifierKeySet),
        (
            false,
            ClaimVerifierDeclarationError::VerifierKeySetExceedsMaximum {
                actual_count: 257,
                max_count: 256,
            },
        ),
        (false, ClaimVerifierDeclarationError::DuplicateVerifierKeyId),
        (
            false,
            ClaimVerifierDeclarationError::NamespacePrincipalFormMismatch {
                namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::EmptyUpstreamPackageIdentifier,
        ),
        (
            false,
            ClaimVerifierDeclarationError::UpstreamPackageIdentifierExceedsMaximum {
                actual_bytes: 257,
                max_bytes: 256,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::InvalidUpstreamPackageIdentifierCharacter {
                byte_offset: 2,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ZeroVersionSpecifierDigest,
        ),
        (
            false,
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: 0,
                min_count: 1,
                max_count: 4_096,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ZeroCalldataPublicKeyBytes {
                scheme_id: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: 1,
                min_millis: 100,
                max_millis: 300_000,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::RetryAttemptsExceedMaximum {
                actual_attempts: 6,
                max_attempts: 5,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::VerifierKeyQueryLimitOutOfBounds {
                actual_limit: 0,
                min_limit: 1,
                max_limit: 256,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ProofMaterialByteLimitOutOfBounds {
                actual_bytes: 0,
                min_bytes: 1,
                max_bytes: 65_536,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::UpstreamTargetByteLimitOutOfBounds {
                actual_bytes: 0,
                min_bytes: 1,
                max_bytes: 256,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::VoucherTtlOutOfBounds {
                actual_seconds: 1,
                min_seconds: 60,
                max_seconds: 86_400,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::EmptyDeclarationSet {
                slot: ClaimVerifierDeclarationSetSlot::Operation,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::MissingMandatoryMlDsa87KeyForm,
        ),
        (
            false,
            ClaimVerifierDeclarationError::MissingClassicalDualKeyForm,
        ),
        (
            false,
            ClaimVerifierDeclarationError::VoucherFormNamespaceMismatch {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::VoucherFormPrincipalMismatch {
                voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::InvalidProofMaterialForm {
                form_descriptor: proof_form,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::MissingMandatoryMlDsa87Scheme,
        ),
        (
            false,
            ClaimVerifierDeclarationError::MissingClassicalDualScheme,
        ),
        (
            false,
            ClaimVerifierDeclarationError::IrreversibleSideEffectDisallowed,
        ),
        (
            false,
            ClaimVerifierDeclarationError::RefusalAfterEffectDisallowed,
        ),
        (false, ClaimVerifierDeclarationError::ZeroCallTimestamp),
        (
            false,
            ClaimVerifierDeclarationError::Caip2NamespaceMismatch {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ClaimantMatchesRegistryContract,
        ),
        (
            false,
            ClaimVerifierDeclarationError::ZeroClaimantPqCommitment,
        ),
        (
            false,
            ClaimVerifierDeclarationError::ProofClassMismatch {
                expected_class: ClaimProofClassIdentifier::Provenance,
                actual_class: ClaimProofClassIdentifier::MaintainerOauth,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::TlsProfileFormMismatch {
                expected_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ProofMaterialFormMismatch {
                expected_form: proof_form,
                actual_form: proof_form,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::VoucherFormMismatch {
                expected_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                actual_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
                actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::ZeroFilterVerifierKeyId,
        ),
        (
            false,
            ClaimVerifierDeclarationError::UnexpectedClassicalDualKeyForm {
                actual_form: VerifierKeyFormDescriptor::BaseDualClassical,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::MissingClassicalCalldataPublicKey,
        ),
        (
            false,
            ClaimVerifierDeclarationError::UnexpectedClassicalCalldataPublicKey,
        ),
        (
            false,
            ClaimVerifierDeclarationError::NonMlDsa87PqCalldataKey {
                actual_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::NonClassicalDualCalldataKey {
                actual_scheme: SignatureSchemeId::MlDsa87,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::DuplicateDualCalldataKeyId,
        ),
        (
            false,
            ClaimVerifierDeclarationError::DeduplicationVerifierKeyIdMismatch,
        ),
        (
            false,
            ClaimVerifierDeclarationError::RawProofExposureDisallowed,
        ),
        (
            false,
            ClaimVerifierDeclarationError::InvalidProofMaterialCommitMode {
                actual_mode: SingleUseCommitMode::DurableStoreCustody,
            },
        ),
        (
            false,
            ClaimVerifierDeclarationError::SigningKeyNotActive {
                status: VerifierKeyStatus::Revoked,
            },
        ),
        (false, ClaimVerifierDeclarationError::VerifiedKeyRevoked),
        (
            false,
            ClaimVerifierDeclarationError::MissingDualVerifierKeyRecord,
        ),
        (
            false,
            ClaimVerifierDeclarationError::UnexpectedDualVerifierKeyRecord,
        ),
        (
            false,
            ClaimVerifierDeclarationError::QueriedKeyCountExceedsFormLimit {
                actual_count: 5,
                max_count: 2,
            },
        ),
    ];

    // Act
    let results: Vec<_> = all_variants
        .iter()
        .map(|(expects_source, err)| {
            let rendered = err.to_string();
            let downcast_kc = err
                .source()
                .and_then(|src| src.downcast_ref::<KeyCommitmentError>())
                .cloned();
            (
                *expects_source,
                err,
                rendered,
                err.source().is_some(),
                downcast_kc,
            )
        })
        .collect();

    // Assert
    assert_eq!(results.len(), 59);
    for (expects_source, err, rendered, has_source, downcast_kc) in results {
        assert!(!rendered.is_empty(), "empty Display on {err:?}");
        assert_eq!(
            has_source, expects_source,
            "source presence mismatch on {err:?}"
        );
        if expects_source {
            assert_eq!(
                downcast_kc,
                Some(KeyCommitmentError::EmptyProductEncoding),
                "KeyCommitment source downcast mismatch"
            );
        }
    }
} // declaration_error_display_and_source_cover_all_variants

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-KEY-RECORD-VALID, BRANCH-KEY-SET-VALID-AND-LOOKUP, BRANCH-DEDUP-IDENTITY-VALID, BRANCH-PLAN-PARAMS-VALID, BRANCH-MEMBER-DECL-VALID
/// Contract: persisted ClaimVerifierDeclarationRegressionCase fixtures replay ahead of deterministic seeded proptest strategies covering all five valid-form builders and the malformed boundary generator.
/// Arrange: persisted regression fixtures plus a deterministic ChaCha-seeded TestRunner.
/// Act: replay persisted regression cases first, then draw 16 deterministic samples from each of the six proptest strategies.
/// Assert: every generated valid record/set/dedup/plan/declaration upholds its invariants and malformed byte inputs never panic.
#[test]
fn persisted_regressions_replay_ahead_of_seeded_proptest_strategies() {
    // Arrange
    let persisted_regressions = [
        build_claim_verifier_declaration_regression_case(
            ClaimVerifierDeclarationRegressionCaseOverrides {
                raw_input: Some(Vec::new()),
            },
        ),
        build_claim_verifier_declaration_regression_case(
            ClaimVerifierDeclarationRegressionCaseOverrides {
                raw_input: Some(vec![0_u8; 64]),
            },
        ),
        build_claim_verifier_declaration_regression_case(
            ClaimVerifierDeclarationRegressionCaseOverrides::default(),
        ),
    ];
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 16,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x43_u8; 32]),
    );

    // Act
    for case in &persisted_regressions {
        replay_raw_declaration_input(&case.raw_input);
    }

    let mut records_checked = 0_usize;
    for _ in 0..16 {
        let record = arb_verifier_key_record()
            .new_tree(&mut runner)
            .expect("key record sample")
            .current();
        assert!(record.key_form().admits_scheme(record.scheme_id()));

        let key_set = arb_verifier_key_set()
            .new_tree(&mut runner)
            .expect("key set sample")
            .current();
        assert!(!key_set.is_empty());

        let dedup = arb_voucher_deduplication_identity()
            .new_tree(&mut runner)
            .expect("dedup sample")
            .current();
        assert_ne!(dedup.verifier_key_id(), &[0_u8; 64]);

        let plan = arb_claim_verifier_plan_params()
            .new_tree(&mut runner)
            .expect("plan params sample")
            .current();
        assert!(
            plan.admitted_verifier_key_forms()
                .contains(&VerifierKeyFormDescriptor::MlDsa87Primary)
        );

        let decl = arb_claim_verifier_member_declaration()
            .new_tree(&mut runner)
            .expect("member declaration sample")
            .current();
        assert!(!decl.performs_irreversible_side_effect());
        assert!(!decl.refusal_can_follow_own_effect());

        let malformed = arb_malformed_claim_verifier_declaration_input()
            .new_tree(&mut runner)
            .expect("malformed sample")
            .current();
        replay_raw_declaration_input(&malformed);

        records_checked = records_checked.saturating_add(1);
    }

    // Assert
    assert_eq!(records_checked, 16);
} // persisted_regressions_replay_ahead_of_seeded_proptest_strategies
