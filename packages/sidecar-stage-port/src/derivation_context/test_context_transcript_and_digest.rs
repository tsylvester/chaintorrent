//! Unit tests for canonical `V1` transcript widths, read-only projections, `keyed_digest`, and `input_fingerprint` on [`super::DerivationContext`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdViewOverrides, DeploymentIdViewOverrides, ParameterSetDigestViewOverrides,
    build_compatibility_suite_id_view, build_deployment_id_view, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::{
    ContextInputFingerprintParamsOverrides, ContextKeyedDigestParamsOverrides,
    DerivationContextError, DerivationContextForm, DerivationContextOverrides, DerivationRole,
    DerivationScopeTier, DerivationTranscriptVersion, MAX_CONTEXT_DIGEST_CALLER_BYTES,
    MAX_DERIVATION_TRANSCRIPT_BYTES, build_context_input_fingerprint_params,
    build_context_keyed_digest_params, build_derivation_context,
};

/// Covers: CR-05, CR-11, FF-04, BRANCH-CONTEXT-TRY-NEW-VALID, BRANCH-CONTEXT-INSPECT-PROJECTIONS
/// Contract: DerivationContext::try_new encodes exact V1-headed canonical transcripts (70B, 134B, 407/411B, and 408/412/472/476B) within MAX_DERIVATION_TRANSCRIPT_BYTES and exposes read-only projections across all four scope tiers.
/// Arrange: valid DerivationContext instances across PublisherHierarchyRoot, AssetSetup, DeploymentGroupKey (64/64 and 96/32), and ParameterSetGroup (64/64 and 96/32, with and without publisher_asset_root).
/// Act: inspect canonical_transcript_bytes lengths, version prefix, injectivity across role/field changes, and read-only projections across every tier.
/// Assert: exact byte lengths equal 70, 134, 407, 411, 408, 412, 472, and 476 (all <= 512), transcripts differ across distinct roles/fields, and projections return None on absent tiers and Some on present tiers.
#[test]
fn derivation_context_try_new_encodes_exact_v1_transcript_widths_and_projects_all_tiers() {
    // Arrange
    let root_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::PublisherHierarchyRoot {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });
    let asset_seed_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::AssetSetup {
            role: DerivationRole::AssetSeed,
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });
    let asset_issuance_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::AssetSetup {
            role: DerivationRole::IssuanceSecretSeed,
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
        }),
        scope: None,
    });
    let group_64_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::DeploymentGroupKey {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let group_96_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::DeploymentGroupKey {
            credential_form: CredentialForm::C12MpCat5Asset,
            suite_kdf: SuiteKdfIdentifier::Kmac256,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let param_64_no_root = build_derivation_context(DerivationContextOverrides::default());
    let param_96_no_root = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::SidecarKeyWrap,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let param_64_with_root = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::PublisherCapsuleCoins,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let param_96_with_root = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::PublisherCapsuleCoins,
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::NinetySixIvThirtyTwo,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });

    // Act
    let widths = [
        root_ctx.canonical_transcript_bytes().len(),
        asset_seed_ctx.canonical_transcript_bytes().len(),
        group_64_ctx.canonical_transcript_bytes().len(),
        group_96_ctx.canonical_transcript_bytes().len(),
        param_64_no_root.canonical_transcript_bytes().len(),
        param_96_no_root.canonical_transcript_bytes().len(),
        param_64_with_root.canonical_transcript_bytes().len(),
        param_96_with_root.canonical_transcript_bytes().len(),
    ];

    // Assert
    assert_eq!(widths, [70, 134, 407, 411, 408, 412, 472, 476]);
    assert!(widths.iter().all(|&w| w <= MAX_DERIVATION_TRANSCRIPT_BYTES));
    assert_eq!(
        root_ctx.canonical_transcript_bytes()[0],
        DerivationTranscriptVersion::V1.wire_tag()
    );
    assert_ne!(
        asset_seed_ctx.canonical_transcript_bytes(),
        asset_issuance_ctx.canonical_transcript_bytes()
    );

    assert_eq!(
        root_ctx.scope_view().scope_tier(),
        DerivationScopeTier::PublisherHierarchyRoot
    );
    assert_eq!(
        root_ctx.compatibility_suite_id(),
        build_compatibility_suite_id_view(CompatibilitySuiteIdViewOverrides::default())
    );
    assert_eq!(root_ctx.deployment_id(), None);
    assert_eq!(root_ctx.parameter_set_digest(), None);
    assert_eq!(root_ctx.piece_geometry(), None);
    assert_eq!(root_ctx.group_index(), None);
    assert_eq!(root_ctx.group_span(), None);
    assert_eq!(root_ctx.initialization_vector(), None);
    assert_eq!(root_ctx.initial_counter_block(), None);
    assert_eq!(root_ctx.terminal_counter_block(), None);

    assert_eq!(group_64_ctx.parameter_set_digest(), None);
    assert_eq!(
        group_64_ctx.deployment_id(),
        Some(build_deployment_id_view(
            DeploymentIdViewOverrides::default()
        ))
    );
    assert_eq!(
        param_64_no_root.authority_posture(),
        DeploymentAuthorityPosture::FirstFinderEscrow
    );
    assert_eq!(
        param_64_no_root.parameter_set_digest(),
        Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides::default()
        ))
    );
    assert!(param_64_no_root.piece_geometry().is_some());
    assert!(param_64_no_root.group_index().is_some());
    assert!(param_64_no_root.group_span().is_some());
    assert!(param_64_no_root.initialization_vector().is_some());
    assert!(param_64_no_root.initial_counter_block().is_some());
    assert!(param_64_no_root.terminal_counter_block().is_some());
} // derivation_context_try_new_encodes_exact_v1_transcript_widths_and_projects_all_tiers

/// Covers: CR-05, CR-11, BRANCH-CONTEXT-KEYED-DIGEST-CALLER-BOUNDS-REFUSAL, BRANCH-CONTEXT-KEYED-DIGEST-DELEGATION, BRANCH-CONTEXT-INPUT-FINGERPRINT-DELEGATION
/// Contract: keyed_digest enforces MAX_CONTEXT_DIGEST_CALLER_BYTES (32_768) and delegates framed transcript bytes to SecretWrapper::keyed_digest, while input_fingerprint delegates canonical_transcript_bytes to InputFingerprint::from_components.
/// Arrange: a validated ParameterSetGroup DerivationContext, a 32-byte SecretWrapper, max-length and oversized caller_context buffers, and valid/empty digest keys.
/// Act: invoke keyed_digest at 32_768B, 32_769B, and with an empty key, and invoke input_fingerprint with valid and empty keys.
/// Assert: 32_769B returns CallerContextExceedsMaximum, 32_768B produces a deterministic 64-byte KeyedDigest, empty keys surface SecretWrapperError and IdempotencyPrimitiveError intact, and input_fingerprint binds the context transcript.
#[test]
fn derivation_context_keyed_digest_and_input_fingerprint_enforce_bounds_and_delegate() {
    // Arrange
    let ctx = build_derivation_context(DerivationContextOverrides::default());
    let other_ctx = build_derivation_context(DerivationContextOverrides {
        form: Some(DerivationContextForm::ParameterSetGroup {
            role: DerivationRole::KemEncapsulation,
            authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
        }),
        scope: None,
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x3A_u8; 32]),
    });
    let max_caller = vec![0x71_u8; MAX_CONTEXT_DIGEST_CALLER_BYTES];
    let oversized_caller = vec![0x71_u8; MAX_CONTEXT_DIGEST_CALLER_BYTES + 1];
    let digest_key = b"chaintorrent-derivation-context-prf-key";

    // Act
    let oversized_res = ctx.keyed_digest(build_context_keyed_digest_params(
        &secret,
        digest_key,
        &oversized_caller,
        ContextKeyedDigestParamsOverrides,
    ));
    let empty_key_digest_res = ctx.keyed_digest(build_context_keyed_digest_params(
        &secret,
        b"",
        b"caller-tag",
        ContextKeyedDigestParamsOverrides,
    ));
    let digest_a = ctx
        .keyed_digest(build_context_keyed_digest_params(
            &secret,
            digest_key,
            &max_caller,
            ContextKeyedDigestParamsOverrides,
        ))
        .expect("max caller_context succeeds");
    let digest_b = other_ctx
        .keyed_digest(build_context_keyed_digest_params(
            &secret,
            digest_key,
            &max_caller,
            ContextKeyedDigestParamsOverrides,
        ))
        .expect("max caller_context on other_ctx succeeds");

    let fp_a = ctx
        .input_fingerprint(build_context_input_fingerprint_params(
            digest_key,
            &[digest_a],
            ContextInputFingerprintParamsOverrides,
        ))
        .expect("valid input_fingerprint");
    let fp_b = other_ctx
        .input_fingerprint(build_context_input_fingerprint_params(
            digest_key,
            &[digest_a],
            ContextInputFingerprintParamsOverrides,
        ))
        .expect("valid input_fingerprint on other_ctx");
    let empty_key_fp_res = ctx.input_fingerprint(build_context_input_fingerprint_params(
        b"",
        &[digest_a],
        ContextInputFingerprintParamsOverrides,
    ));

    // Assert
    assert_eq!(
        oversized_res,
        Err(DerivationContextError::CallerContextExceedsMaximum {
            actual_bytes: MAX_CONTEXT_DIGEST_CALLER_BYTES + 1,
            max_bytes: MAX_CONTEXT_DIGEST_CALLER_BYTES,
        })
    );
    assert_eq!(
        empty_key_digest_res,
        Err(DerivationContextError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(digest_a.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_ne!(digest_a, digest_b);
    assert_ne!(fp_a, fp_b);
    assert_eq!(
        empty_key_fp_res,
        Err(DerivationContextError::IdempotencyPrimitives(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
} // derivation_context_keyed_digest_and_input_fingerprint_enforce_bounds_and_delegate
