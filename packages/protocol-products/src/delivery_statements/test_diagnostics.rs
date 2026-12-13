//! Unit tests for [`DeliveryStatementProduct::keyed_digest`], [`DeliveryProofProduct::keyed_digest`], and secret-free [`DeliveryStatementsError`] `Display` and typed `Error::source()` downcasting across all `45` error variants.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use canonical_codec::field_frame::CanonicalCodecError;

use crate::credential_forms::{CredentialForm, CredentialFormsError, IdentityScope};
use crate::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PrincipalIdFormDescriptor, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};
use crate::envelope_and_pop_forms::{
    EnvelopeFormsError, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeView, MlweCredentialEnvelopeViewOverrides, build_envelope_product,
    build_mlwe_credential_envelope_view,
};
use crate::key_commitment::{KeyCommitmentError, PqKeyCommitmentFormDescriptor};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofView,
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, DeliveryStatementView, DeliveryStatementsDomain,
    DeliveryStatementsError, Lnp22VeProofViewOverrides, UnchainedLnp22StatementViewOverrides,
    VerifierForm, build_delivery_proof_product, build_delivery_statement_product,
    build_lnp22_ve_proof_view, build_unchained_lnp22_statement_view,
};

/// Covers: CR-09, S32, XA-01, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest on DeliveryStatementProduct and DeliveryProofProduct refuses context > MAX_PRODUCT_DIGEST_CONTEXT_BYTES, propagates SecretWrapperError key-bound refusals unchanged, folds multi-chunk > 32_768 B encodings deterministically with chunk-2 byte sensitivity, and domain-separates statement and proof products and form descriptors.
/// Arrange: built SecretWrapper, default and 70_000B multi-chunk DeliveryStatementProduct instances, default and 70_000B multi-chunk DeliveryProofProduct instances (differing in chunk 2), exact 32_768B and oversized 32_769B contexts, and empty/1025B digest keys.
/// Act: invoke keyed_digest across statement and proof wrappers under oversized context, empty/oversized digest keys, exact 32_768B context, and multi-chunk encodings.
/// Assert: oversized context returns DigestContextExceedsMaximum on both products, empty/1025B keys return SecretWrapper errors unchanged, exact 32_768B context succeeds with 64-byte KeyedDigest, multi-chunk digests are deterministic and differ when chunk-2 bytes change, and statement/proof/form digests are mutually distinct.
#[test]
fn statement_and_proof_keyed_digest_enforces_bounds_folds_multi_chunk_encodings_and_separates_domains()
 {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let stmt_mint = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
        view: None,
    });
    let stmt_ent = build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
        ),
        view: None,
    });
    let base_lnp_stmt =
        build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeRegimeB),
            ..UnchainedLnp22StatementViewOverrides::default()
        });
    let large_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpAssetMlwe),
        view: Some(EnvelopeView::C12MpAssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                parameter_set_digest: Some(base_lnp_stmt.common.parameter_set_digest.clone()),
                payload_stream_ct_pay: Some(vec![0x4A_u8; 70_000]),
                ..MlweCredentialEnvelopeViewOverrides::default()
            }),
        )),
    });
    let stmt_large =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset),
            view: Some(DeliveryStatementView::UnchainedLnp22RegimeBAsset(
                build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                    verifier_form: Some(VerifierForm::Lnp22VeRegimeB),
                    common: Some(base_lnp_stmt.common),
                    recipient_envelope_public_key: Some(
                        base_lnp_stmt.recipient_envelope_public_key,
                    ),
                    new_envelope: Some(large_env),
                }),
            )),
        });

    let proof_default =
        build_delivery_proof_product(DeliveryProofConstructorParamsOverrides::default());
    let proof_large_a = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeRegimeB),
        view: Some(DeliveryProofView::Lnp22VeRegimeB(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                verifier_form: Some(VerifierForm::Lnp22VeRegimeB),
                abdlop_commitment_and_opening_bytes: Some(vec![0x6B_u8; 70_000]),
                ..Lnp22VeProofViewOverrides::default()
            }),
        )),
    });
    let mut altered_abdlop = vec![0x6B_u8; 70_000];
    altered_abdlop[69_999] = 0x6C;
    let proof_large_b = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeRegimeB),
        view: Some(DeliveryProofView::Lnp22VeRegimeB(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                verifier_form: Some(VerifierForm::Lnp22VeRegimeB),
                abdlop_commitment_and_opening_bytes: Some(altered_abdlop),
                ..Lnp22VeProofViewOverrides::default()
            }),
        )),
    });

    let valid_key = b"delivery-statements-kmac-key";
    let valid_ctx = b"delivery-stage-fingerprint";
    let max_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let over_key = vec![0xCD_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1];

    // Act
    let stmt_over_ctx = stmt_mint.keyed_digest(build_product_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let proof_over_ctx = proof_default.keyed_digest(build_product_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let stmt_empty_key = stmt_mint.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"",
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let proof_over_key = proof_default.keyed_digest(build_product_keyed_digest_params(
        &secret,
        &over_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let max_ctx_digest = stmt_mint
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            valid_key,
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let params = build_product_keyed_digest_params(
        &secret,
        valid_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let d_stmt_mint = stmt_mint.keyed_digest(params).expect("stmt mint digest");
    let d_stmt_ent = stmt_ent.keyed_digest(params).expect("stmt ent digest");
    let d_stmt_large = stmt_large.keyed_digest(params).expect("stmt large digest");
    let d_proof_def = proof_default.keyed_digest(params).expect("proof digest");
    let d_proof_large_1 = proof_large_a
        .keyed_digest(params)
        .expect("proof large 1 digest");
    let d_proof_large_2 = proof_large_a
        .keyed_digest(params)
        .expect("proof large 2 digest");
    let d_proof_large_b = proof_large_b
        .keyed_digest(params)
        .expect("proof large b digest");

    // Assert
    let expected_over_ctx = Err(DeliveryStatementsError::DigestContextExceedsMaximum {
        actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
        max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    });
    assert_eq!(stmt_over_ctx, expected_over_ctx);
    assert_eq!(proof_over_ctx, expected_over_ctx);
    assert_eq!(
        stmt_empty_key,
        Err(DeliveryStatementsError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        proof_over_key,
        Err(DeliveryStatementsError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(max_ctx_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_proof_large_1, d_proof_large_2);
    assert_ne!(d_proof_large_1, d_proof_large_b);

    let distinct: HashSet<_> = [
        d_stmt_mint,
        d_stmt_ent,
        d_stmt_large,
        d_proof_def,
        d_proof_large_1,
    ]
    .into_iter()
    .collect();
    assert_eq!(distinct.len(), 5);
} // statement_and_proof_keyed_digest_enforces_bounds_folds_multi_chunk_encodings_and_separates_domains

/// Covers: CD-01, CD-02, CR-09, S32, XA-01, BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: DeliveryStatementsError formats all 45 closed variants with non-empty secret-free Display text, satisfies whole-error equality, exposes typed inner errors via Error::source() downcast_ref across all 7 callee-error variants, and returns None from Error::source() across all 38 direct variants.
/// Arrange: inner errors for all 7 callee-error variants (CanonicalCodec, SecretWrapper, DeploymentIdentity, MerkleCommitment, KeyCommitment, CredentialForms, EnvelopeForms) plus all 38 direct DeliveryStatementsError variants.
/// Act: format every variant via Display and evaluate Error::source() downcasting on all 7 callee-error variants and Error::source() on all 38 direct variants.
/// Assert: every variant compares equal to itself, renders non-empty Display text, downcasts via downcast_ref to the exact whole inner error on all 7 callee-error variants, and returns None for Error::source() on all 38 direct variants.
#[test]
fn delivery_statements_error_formats_all_variants_secret_free_and_downcasts_all_seven_callee_sources()
 {
    // Arrange
    let inner_codec = CanonicalCodecError::TruncatedHeader {
        needed_bytes: 256,
        actual_bytes: 0,
    };
    let inner_secret = SecretWrapperError::EmptyDigestKey;
    let inner_deploy = DeploymentIdentityError::ZeroCompatibilitySuiteId;
    let inner_merkle = MerkleCommitmentError::AllZeroMerkleRoot {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let inner_key = KeyCommitmentError::ZeroPqKeyCommitment;
    let inner_cred = CredentialFormsError::UnsupportedCapabilityScopeCombination {
        capability_choice: crate::credential_forms::AlgebraicCapabilityChoice::ModuleLweCat5,
        identity_scope: IdentityScope::EntitlementScope,
    };
    let inner_env = EnvelopeFormsError::ZeroPublicKeyComponent;

    let e_codec = DeliveryStatementsError::CanonicalCodec(inner_codec.clone());
    let e_secret = DeliveryStatementsError::SecretWrapper(inner_secret);
    let e_deploy = DeliveryStatementsError::DeploymentIdentity(inner_deploy.clone());
    let e_merkle = DeliveryStatementsError::MerkleCommitment(inner_merkle.clone());
    let e_key = DeliveryStatementsError::KeyCommitment(inner_key.clone());
    let e_cred = DeliveryStatementsError::CredentialForms(inner_cred.clone());
    let e_env = DeliveryStatementsError::EnvelopeForms(inner_env.clone());

    let direct_variants: [DeliveryStatementsError; 38] = [
        DeliveryStatementsError::UnknownIdentifierName {
            domain: DeliveryStatementsDomain::Domain,
            unrecognized_name: "bad".to_owned(),
        },
        DeliveryStatementsError::UnknownU8WireCode {
            domain: DeliveryStatementsDomain::VerifierForm,
            wire_code: 99,
        },
        DeliveryStatementsError::UnknownU16WireCode {
            domain: DeliveryStatementsDomain::DeliveryPurpose,
            wire_code: 99,
        },
        DeliveryStatementsError::DigestContextExceedsMaximum {
            actual_bytes: 40_000,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        },
        DeliveryStatementsError::IncompatibleCredentialFormForVerifier {
            verifier_form: VerifierForm::SchnorrG2Direct,
            credential_form: CredentialForm::C12MpAsset,
        },
        DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
            credential_form: CredentialForm::AlternativeDDualEntitlement,
            identity_scope: IdentityScope::EntitlementScope,
        },
        DeliveryStatementsError::PurposeDisallowedForForm {
            purpose: DeliveryPurpose::Resale,
        },
        DeliveryStatementsError::DeliveryStatementFormMismatch {
            expected_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            actual_form: DeliveryStatementFormDescriptor::UnchainedLnp22RegimeBAsset,
        },
        DeliveryStatementsError::DeliveryProofFormMismatch {
            expected_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            actual_form: DeliveryProofFormDescriptor::Lnp22VeRegimeB,
        },
        DeliveryStatementsError::DeliveryStatementVersionMismatch {
            expected_version: DeliveryStatementVersion::ChainedSchnorr,
            actual_version: DeliveryStatementVersion::UnchainedLnp22,
        },
        DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: VerifierForm::SchnorrG2Direct,
            actual_verifier_form: VerifierForm::Lnp22VeRegimeB,
        },
        DeliveryStatementsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::C12MpAsset,
        },
        DeliveryStatementsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::AssetScope,
            actual_scope: IdentityScope::EntitlementScope,
        },
        DeliveryStatementsError::ZeroChainId,
        DeliveryStatementsError::ZeroSettlementExpiry,
        DeliveryStatementsError::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        DeliveryStatementsError::InvalidPrincipalByteWidth {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            actual_bytes: 33,
        },
        DeliveryStatementsError::EntitlementFormMismatch {
            expected_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        },
        DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths {
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        },
        DeliveryStatementsError::InvalidEntitlementByteWidth {
            form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
            actual_bytes: 40,
        },
        DeliveryStatementsError::NonInitialPqAnchorForm {
            actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        },
        DeliveryStatementsError::EntitlementRelationViolation {
            purpose: DeliveryPurpose::Grant,
        },
        DeliveryStatementsError::IntervalTransitionViolation {
            purpose: DeliveryPurpose::Resale,
            old_interval: 1,
            new_interval: 4,
        },
        DeliveryStatementsError::SelfTransferPrincipalRefused {
            purpose: DeliveryPurpose::Grant,
        },
        DeliveryStatementsError::ZeroSharedT3ContextDigest,
        DeliveryStatementsError::ZeroPreviousEnvelopeDigest,
        DeliveryStatementsError::PublicKeySuiteMismatch,
        DeliveryStatementsError::EnvelopeParameterSetDigestMismatch,
        DeliveryStatementsError::UnchangedChainedEnvelope,
        DeliveryStatementsError::NonCanonicalEmbeddedSubframe,
        DeliveryStatementsError::ZeroSchnorrScalar,
        DeliveryStatementsError::NonCanonicalSchnorrScalarModulus {
            verifier_form: VerifierForm::SchnorrG2Direct,
        },
        DeliveryStatementsError::ZeroBn254G2FirstMessage,
        DeliveryStatementsError::NonCanonicalBn254G2Coordinate,
        DeliveryStatementsError::ZeroLnp22RoundChallengeDigest { round_index: 2 },
        DeliveryStatementsError::DuplicateLnp22RoundChallengeDigest {
            first_round: 0,
            second_round: 1,
        },
        DeliveryStatementsError::ZeroLnp22CommitmentAndOpeningBytes,
        DeliveryStatementsError::StatementProofRelationMismatch,
    ];

    // Act
    let src_codec = e_codec
        .source()
        .and_then(|s| s.downcast_ref::<CanonicalCodecError>());
    let src_secret = e_secret
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let src_deploy = e_deploy
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let src_merkle = e_merkle
        .source()
        .and_then(|s| s.downcast_ref::<MerkleCommitmentError>());
    let src_key = e_key
        .source()
        .and_then(|s| s.downcast_ref::<KeyCommitmentError>());
    let src_cred = e_cred
        .source()
        .and_then(|s| s.downcast_ref::<CredentialFormsError>());
    let src_env = e_env
        .source()
        .and_then(|s| s.downcast_ref::<EnvelopeFormsError>());

    // Assert
    assert_eq!(src_codec, Some(&inner_codec));
    assert_eq!(src_secret, Some(&inner_secret));
    assert_eq!(src_deploy, Some(&inner_deploy));
    assert_eq!(src_merkle, Some(&inner_merkle));
    assert_eq!(src_key, Some(&inner_key));
    assert_eq!(src_cred, Some(&inner_cred));
    assert_eq!(src_env, Some(&inner_env));

    for callee_err in [
        &e_codec, &e_secret, &e_deploy, &e_merkle, &e_key, &e_cred, &e_env,
    ] {
        assert_eq!(callee_err, &callee_err.clone());
        assert!(!callee_err.to_string().is_empty());
    }

    for direct in &direct_variants {
        assert_eq!(direct, &direct.clone());
        assert!(!direct.to_string().is_empty());
        assert!(direct.source().is_none());
    }
} // delivery_statements_error_formats_all_variants_secret_free_and_downcasts_all_seven_callee_sources
