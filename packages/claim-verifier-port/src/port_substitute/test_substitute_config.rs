//! Unit tests covering [`ClaimVerifierPortSubstitute::try_new`], [`ClaimVerifierPortSubstitute::compute_proof_digest`], and key-registry transitions (`register_verifier_key`, `rotate_verifier_key`, `revoke_verifier_key`) in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, ClaimProofClassIdentifier};
use protocol_products::key_commitment::{ED25519_PUBLIC_KEY_BYTES, SignatureSchemeId};

use crate::declaration::{
    CalldataVerifierPublicKeyConstructorParamsOverrides,
    ClaimVerifierUpstreamTargetConstructorParamsOverrides, MAX_COVERED_ESCROW_RECORDS,
    MIN_COVERED_ESCROW_RECORDS, build_calldata_verifier_public_key,
    build_claim_verifier_upstream_target_descriptor,
};

use super::interface::{
    ClaimVerifierPortSubstitute, ClaimVerifierSubstituteConfigError,
    SUBSTITUTE_SIGNING_SECRET_BYTES,
};
use super::mock::{
    ClaimVerifierPortSubstituteConstructorParamsOverrides, DEFAULT_PQ_KEY_ID,
    SubstituteProofDigestParamsOverrides, SubstituteRegisteredKeyOverrides,
    SubstituteUpstreamCatalogKeyOverrides, SubstituteUpstreamClaimSetOverrides,
    build_claim_verifier_port_substitute_constructor_params, build_substitute_proof_digest_params,
    build_substitute_registered_key, build_substitute_upstream_catalog_key,
    build_substitute_upstream_claim_set,
};
use super::test_harness::{build_proof_material, chain_pq_registry};

/// Covers: PC-07@v2, BRANCH-SUBSTITUTE-NEW-SCHEME-MISMATCH
/// Contract: ClaimVerifierPortSubstitute::try_new refuses mismatched bound_signature_schemes with exact missing_schemes and unexpected_schemes sets.
/// Arrange: constructor params replacing Ed25519 with MlDsa65 against the default declaration requiring {MlDsa87, Ed25519}.
/// Act: call ClaimVerifierPortSubstitute::try_new.
/// Assert: returns Err(SignatureSchemeMismatch { missing_schemes: {Ed25519}, unexpected_schemes: {MlDsa65} }).
#[test]
fn try_new_refuses_signature_scheme_mismatch() {
    // Arrange
    let params = build_claim_verifier_port_substitute_constructor_params(
        ClaimVerifierPortSubstituteConstructorParamsOverrides {
            bound_signature_schemes: Some(BTreeSet::from([
                SignatureSchemeId::MlDsa87,
                SignatureSchemeId::MlDsa65,
            ])),
            ..Default::default()
        },
    );

    // Act
    let result = ClaimVerifierPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        result.unwrap_err(),
        ClaimVerifierSubstituteConfigError::SignatureSchemeMismatch {
            missing_schemes: BTreeSet::from([SignatureSchemeId::Ed25519]),
            unexpected_schemes: BTreeSet::from([SignatureSchemeId::MlDsa65]),
        }
    );
} // try_new_refuses_signature_scheme_mismatch

/// Covers: PC-03, X33@v2, BRANCH-SUBSTITUTE-NEW-ZERO-NONCE
/// Contract: ClaimVerifierPortSubstitute::try_new refuses initial_next_voucher_nonce == 0.
/// Arrange: constructor params with initial_next_voucher_nonce set to 0.
/// Act: call ClaimVerifierPortSubstitute::try_new.
/// Assert: returns Err(ZeroInitialVoucherNonce).
#[test]
fn try_new_refuses_zero_initial_voucher_nonce() {
    // Arrange
    let params = build_claim_verifier_port_substitute_constructor_params(
        ClaimVerifierPortSubstituteConstructorParamsOverrides {
            initial_next_voucher_nonce: Some(0),
            ..Default::default()
        },
    );

    // Act
    let result = ClaimVerifierPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        result.unwrap_err(),
        ClaimVerifierSubstituteConfigError::ZeroInitialVoucherNonce
    );
} // try_new_refuses_zero_initial_voucher_nonce

/// Covers: PC-07@v2, BRANCH-SUBSTITUTE-NEW-INVALID-KEY
/// Contract: ClaimVerifierPortSubstitute::try_new refuses namespace-principal mismatch, duplicate keys, calldata ID/scheme mismatches, and invalid signing_secret forms.
/// Arrange: five constructor-parameter variations isolating each registered-key invariant violation.
/// Act: invoke ClaimVerifierPortSubstitute::try_new on each variation.
/// Assert: each returns the exact expected ClaimVerifierSubstituteConfigError variant.
#[test]
fn try_new_refuses_invalid_registered_keys() {
    // Arrange
    let bad_ns_key = build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        registry_contract: Some(chain_pq_registry()),
        ..Default::default()
    });
    let dup_key = build_substitute_registered_key(SubstituteRegisteredKeyOverrides::default());
    let bad_calldata_id_key = build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        calldata_public_key: Some(build_calldata_verifier_public_key(
            CalldataVerifierPublicKeyConstructorParamsOverrides {
                verifier_key_id: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let bad_calldata_scheme_key =
        build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
            calldata_public_key: Some(build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides {
                    verifier_key_id: Some(DEFAULT_PQ_KEY_ID),
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    public_key_bytes: Some(vec![0x6B_u8; ED25519_PUBLIC_KEY_BYTES]),
                },
            )),
            ..Default::default()
        });
    let wrong_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: SUBSTITUTE_SIGNING_SECRET_BYTES,
    };
    let bad_secret_key = build_substitute_registered_key(SubstituteRegisteredKeyOverrides {
        signing_secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(wrong_secret_form),
                secret_bytes: Some(vec![0xAB_u8; SUBSTITUTE_SIGNING_SECRET_BYTES]),
            },
        )),
        ..Default::default()
    });

    // Act
    let r_ns = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                registered_keys: Some(vec![bad_ns_key]),
                ..Default::default()
            },
        ),
    );
    let r_dup = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                registered_keys: Some(vec![dup_key.clone(), dup_key]),
                ..Default::default()
            },
        ),
    );
    let r_id = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                registered_keys: Some(vec![bad_calldata_id_key]),
                ..Default::default()
            },
        ),
    );
    let r_scheme = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                registered_keys: Some(vec![bad_calldata_scheme_key]),
                ..Default::default()
            },
        ),
    );
    let r_secret = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                registered_keys: Some(vec![bad_secret_key]),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        r_ns.unwrap_err(),
        ClaimVerifierSubstituteConfigError::NamespacePrincipalMismatch {
            namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    );
    assert_eq!(
        r_dup.unwrap_err(),
        ClaimVerifierSubstituteConfigError::DuplicateRegisteredKey {
            verifier_key_id: DEFAULT_PQ_KEY_ID,
        }
    );
    assert_eq!(
        r_id.unwrap_err(),
        ClaimVerifierSubstituteConfigError::CalldataKeyIdMismatch
    );
    assert_eq!(
        r_scheme.unwrap_err(),
        ClaimVerifierSubstituteConfigError::CalldataKeySchemeMismatch {
            record_scheme: SignatureSchemeId::MlDsa87,
            calldata_scheme: SignatureSchemeId::Ed25519,
        }
    );
    assert_eq!(
        r_secret.unwrap_err(),
        ClaimVerifierSubstituteConfigError::InvalidSigningSecretForm {
            form_descriptor: wrong_secret_form,
        }
    );
} // try_new_refuses_invalid_registered_keys

/// Covers: PC-04@v2, PC-06@v3, BRANCH-SUBSTITUTE-NEW-INVALID-CATALOG
/// Contract: ClaimVerifierPortSubstitute::try_new refuses catalog entries with covered_record_count outside MIN..=MAX or empty admitted_proof_classes.
/// Arrange: catalog entries with covered_record_count == 0, MAX + 1, and empty admitted_proof_classes.
/// Act: call ClaimVerifierPortSubstitute::try_new for each catalog variation.
/// Assert: returns CoveredRecordCountOutOfBounds for 0 and MAX + 1, and EmptyAdmittedProofClasses for empty proof classes.
#[test]
fn try_new_refuses_invalid_upstream_catalog_entries() {
    // Arrange
    let catalog_key =
        build_substitute_upstream_catalog_key(SubstituteUpstreamCatalogKeyOverrides::default());
    let zero_count = build_substitute_upstream_claim_set(SubstituteUpstreamClaimSetOverrides {
        covered_record_count: Some(0),
        ..Default::default()
    });
    let over_max = build_substitute_upstream_claim_set(SubstituteUpstreamClaimSetOverrides {
        covered_record_count: Some(MAX_COVERED_ESCROW_RECORDS.saturating_add(1)),
        ..Default::default()
    });
    let empty_classes = build_substitute_upstream_claim_set(SubstituteUpstreamClaimSetOverrides {
        admitted_proof_classes: Some(BTreeSet::new()),
        ..Default::default()
    });

    // Act
    let r_zero = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                upstream_catalog: Some(BTreeMap::from([(catalog_key.clone(), zero_count)])),
                ..Default::default()
            },
        ),
    );
    let r_over = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                upstream_catalog: Some(BTreeMap::from([(catalog_key.clone(), over_max)])),
                ..Default::default()
            },
        ),
    );
    let r_empty = ClaimVerifierPortSubstitute::try_new(
        build_claim_verifier_port_substitute_constructor_params(
            ClaimVerifierPortSubstituteConstructorParamsOverrides {
                upstream_catalog: Some(BTreeMap::from([(catalog_key, empty_classes)])),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        r_zero.unwrap_err(),
        ClaimVerifierSubstituteConfigError::CoveredRecordCountOutOfBounds {
            actual_count: 0,
            min_count: MIN_COVERED_ESCROW_RECORDS,
            max_count: MAX_COVERED_ESCROW_RECORDS,
        }
    );
    assert_eq!(
        r_over.unwrap_err(),
        ClaimVerifierSubstituteConfigError::CoveredRecordCountOutOfBounds {
            actual_count: MAX_COVERED_ESCROW_RECORDS.saturating_add(1),
            min_count: MIN_COVERED_ESCROW_RECORDS,
            max_count: MAX_COVERED_ESCROW_RECORDS,
        }
    );
    assert_eq!(
        r_empty.unwrap_err(),
        ClaimVerifierSubstituteConfigError::EmptyAdmittedProofClasses
    );
} // try_new_refuses_invalid_upstream_catalog_entries

/// Covers: PC-06@v3, BRANCH-SUBSTITUTE-COMPUTE-PROOF-DIGEST
/// Contract: compute_proof_digest computes deterministic domain-separated KMAC256 KeyedDigests that vary with proof bytes, proof class, and upstream target without consuming or copying raw proof bytes.
/// Arrange: two distinct SingleUseWrapper proof payloads and an upstream target descriptor.
/// Act: compute proof digests twice for identical inputs, once for a different proof class, and once for different proof bytes.
/// Assert: identical inputs yield identical digests, changing proof_class or proof bytes yields distinct digests, and raw proof wrappers remain unconsumed.
#[test]
fn compute_proof_digest_is_deterministic_and_domain_separated() -> Result<(), Box<dyn Error>> {
    // Arrange
    let proof_a = build_proof_material(vec![0x5A_u8; 32]);
    let proof_b = build_proof_material(vec![0x5B_u8; 32]);
    let target = build_claim_verifier_upstream_target_descriptor(
        ClaimVerifierUpstreamTargetConstructorParamsOverrides::default(),
    );

    // Act
    let d1 =
        ClaimVerifierPortSubstitute::compute_proof_digest(build_substitute_proof_digest_params(
            &proof_a,
            &target,
            SubstituteProofDigestParamsOverrides {
                proof_class: Some(ClaimProofClassIdentifier::Provenance),
            },
        ))?;
    let d2 =
        ClaimVerifierPortSubstitute::compute_proof_digest(build_substitute_proof_digest_params(
            &proof_a,
            &target,
            SubstituteProofDigestParamsOverrides {
                proof_class: Some(ClaimProofClassIdentifier::Provenance),
            },
        ))?;
    let d_other_class =
        ClaimVerifierPortSubstitute::compute_proof_digest(build_substitute_proof_digest_params(
            &proof_a,
            &target,
            SubstituteProofDigestParamsOverrides {
                proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            },
        ))?;
    let d_other_bytes =
        ClaimVerifierPortSubstitute::compute_proof_digest(build_substitute_proof_digest_params(
            &proof_b,
            &target,
            SubstituteProofDigestParamsOverrides {
                proof_class: Some(ClaimProofClassIdentifier::Provenance),
            },
        ))?;

    // Assert
    assert_eq!(d1, d2);
    assert_ne!(d1, d_other_class);
    assert_ne!(d1, d_other_bytes);
    assert_eq!(proof_a.form_descriptor().declared_byte_length(), 32);
    Ok(())
} // compute_proof_digest_is_deterministic_and_domain_separated
