//! Unit tests for [`super::derive_context_material`] public and confidential output receipt decoding and malformed output frame refusals.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use hashing_port::call::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, build_hashing_call_deps,
    build_hashing_call_member,
};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, HashingDeclarationError, HashingIdentifier, HashingSecurityTier,
};

use super::test_derive_harness::{TestHashingMode, TestHashingPort};
use super::{
    DerivationHashingSource, DerivationRole, DerivationTranscriptRequest,
    DeriveContextMaterialDepsOverrides, DeriveContextMaterialErrorOverrides,
    DeriveContextMaterialFailureReason, DeriveContextMaterialParamsOverrides,
    DeriveContextMaterialPayloadOverrides, DeriveContextMaterialSuccessReturn,
    build_derive_context_material_deps, build_derive_context_material_error,
    build_derive_context_material_params, build_derive_context_material_payload,
    derive_context_material,
};

/// Covers: CR-05, CR-11, FF-04, BRANCH-DERIVE-OUTPUT-DECODE-AND-SUCCESS
/// Contract: derive_context_material receipt-decodes PublicDigest, PublicStream, and MemoryOnly ConfidentialMaterial across TranscriptOnly, ConfidentialSeed, and SingleUseInput sources and refuses malformed output frames fail-closed via HashingDeclaration.
/// Arrange: Normal and MalformedDigestFrame PostQuantumCategory5 TestHashingPort dependencies and requests covering PublicDigest64, PublicXofStream(48), SecretDigest64(64B), and SecretXofMaterial(32B).
/// Act: evaluate derive_context_material across all four request modes and against MalformedDigestFrame.
/// Assert: PublicDigest returns 64 bytes, PublicStream returns 48 role-separated bytes, ConfidentialMaterial returns MemoryOnly SecretWrappers matching declared forms, and MalformedDigestFrame fails with whole outer error HashingDeclaration(EmptyCanonicalEncoding).
#[test]
fn derive_context_material_decodes_public_and_secret_outputs_and_refuses_mismatched_arms() {
    // Arrange
    let deps = build_derive_context_material_deps(DeriveContextMaterialDepsOverrides {
        hashing: Some(build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(
                    Arc::new(TestHashingPort {
                        security_tier: HashingSecurityTier::PostQuantumCategory5,
                        mode: TestHashingMode::Normal,
                    }),
                    HashingCallMemberOverrides::default(),
                ),
            )])),
        })),
    });
    let bad_output_deps = build_derive_context_material_deps(DeriveContextMaterialDepsOverrides {
        hashing: Some(build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(
                    Arc::new(TestHashingPort {
                        security_tier: HashingSecurityTier::PostQuantumCategory5,
                        mode: TestHashingMode::MalformedDigestFrame,
                    }),
                    HashingCallMemberOverrides::default(),
                ),
            )])),
        })),
    });
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x55_u8; 32]),
    });
    let su_input = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let secret_digest_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let piece_key_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };

    // Act
    let public_digest = derive_context_material(
        &deps,
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
            request: Some(DerivationTranscriptRequest::PublicDigest64),
            ..DeriveContextMaterialParamsOverrides::default()
        }),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides::default()),
    )
    .expect("PublicDigest64 succeeds");

    let public_stream = derive_context_material(
        &deps,
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
            request: Some(DerivationTranscriptRequest::PublicXofStream {
                output_byte_length: 48,
            }),
            ..DeriveContextMaterialParamsOverrides::default()
        }),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides::default()),
    )
    .expect("PublicXofStream succeeds");

    let secret_digest = derive_context_material(
        &deps,
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
            request: Some(DerivationTranscriptRequest::SecretDigest64 {
                output_secret_form: secret_digest_form,
            }),
            ..DeriveContextMaterialParamsOverrides::default()
        }),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
            source: Some(DerivationHashingSource::ConfidentialSeed(seed)),
            ..DeriveContextMaterialPayloadOverrides::default()
        }),
    )
    .expect("SecretDigest64 over ConfidentialSeed succeeds");

    let secret_xof = derive_context_material(
        &deps,
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
            request: Some(DerivationTranscriptRequest::SecretXofMaterial {
                output_secret_form: piece_key_form,
            }),
            ..DeriveContextMaterialParamsOverrides::default()
        }),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides {
            source: Some(DerivationHashingSource::SingleUseInput(su_input)),
            ..DeriveContextMaterialPayloadOverrides::default()
        }),
    )
    .expect("SecretXofMaterial over SingleUseInput succeeds");

    let malformed_frame = derive_context_material(
        &bad_output_deps,
        build_derive_context_material_params(DeriveContextMaterialParamsOverrides {
            request: Some(DerivationTranscriptRequest::PublicDigest64),
            ..DeriveContextMaterialParamsOverrides::default()
        }),
        build_derive_context_material_payload(DeriveContextMaterialPayloadOverrides::default()),
    )
    .expect_err("malformed digest frame refused by receipt decoder");

    // Assert
    match public_digest {
        DeriveContextMaterialSuccessReturn::PublicDigest(bytes) => {
            assert_eq!(bytes.len(), BYTES64_DIGEST_BYTE_LENGTH);
            assert_eq!(bytes[0], 1_u8);
        }
        DeriveContextMaterialSuccessReturn::PublicStream(_)
        | DeriveContextMaterialSuccessReturn::ConfidentialMaterial(_) => {
            panic!("expected PublicDigest")
        }
    }
    assert_eq!(
        public_stream,
        DeriveContextMaterialSuccessReturn::PublicStream(vec![
            DerivationRole::SidecarKeyWrap
                .wire_code();
            48
        ])
    );
    match secret_digest {
        DeriveContextMaterialSuccessReturn::ConfidentialMaterial(secret) => {
            assert_eq!(secret.form_descriptor(), secret_digest_form);
            assert_eq!(secret.expose_secret_bytes().len(), 64);
        }
        DeriveContextMaterialSuccessReturn::PublicDigest(_)
        | DeriveContextMaterialSuccessReturn::PublicStream(_) => {
            panic!("expected ConfidentialMaterial")
        }
    }
    match secret_xof {
        DeriveContextMaterialSuccessReturn::ConfidentialMaterial(secret) => {
            assert_eq!(secret.form_descriptor(), piece_key_form);
            assert_eq!(secret.expose_secret_bytes().len(), 32);
        }
        DeriveContextMaterialSuccessReturn::PublicDigest(_)
        | DeriveContextMaterialSuccessReturn::PublicStream(_) => {
            panic!("expected ConfidentialMaterial")
        }
    }
    assert_eq!(
        malformed_frame,
        build_derive_context_material_error(DeriveContextMaterialErrorOverrides {
            reason: Some(DeriveContextMaterialFailureReason::HashingDeclaration(
                HashingDeclarationError::EmptyCanonicalEncoding,
            )),
            unconsumed_single_use_inputs: Some(Vec::new()),
        })
    );
} // derive_context_material_decodes_public_and_secret_outputs_and_refuses_mismatched_arms
