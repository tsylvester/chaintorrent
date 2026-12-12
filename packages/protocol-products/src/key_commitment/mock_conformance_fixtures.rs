//! Conformance `Overrides`/`build_*` builders, function mock [`mock_run_key_commitment_form_conformance`], and in-package persisted regression and boundary fixtures for [`super::mock_conformance::run_key_commitment_form_conformance`].

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::FieldValue;

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    HandshakeKeyCommitmentFormDescriptor, InternalBytesReturn, MAX_DID_DOCUMENT_JCS_BYTES,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, MULTICODEC_MLDSA65_PUB_CODE,
    MULTICODEC_MLDSA87_PUB_CODE, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
    TlsProfileDescriptorFormDescriptor,
};
use super::interface_error::{
    KeyCommitmentConformanceCheck, KeyCommitmentConformanceDeps, KeyCommitmentConformanceParams,
    KeyCommitmentConformancePayload, KeyCommitmentConformanceReturn,
    KeyCommitmentConformanceSuccessReturn, KeyCommitmentProductSample, KeyCommitmentRegressionCase,
};
use super::interface_products::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParams, DidDocumentAnchorReceiptParams,
    DidDocumentAnchorView, HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentReceiptParams, PqKeyCommitmentView, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorReceiptParams,
    TlsProfileDescriptorView,
};
use super::mock::{
    DEFAULT_DID_ANCHOR_DIGEST_BYTE, DEFAULT_MLDSA87_PUBLIC_KEY_BYTE,
    DEFAULT_MLDSA87_SIGNATURE_BYTE, DEFAULT_PINNED_TLS_COMMITMENT_BYTE,
    DEFAULT_PQ_NEW_COMMITMENT_BYTE, DEFAULT_PQ_PREVIOUS_COMMITMENT_BYTE,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, RotationGuardedPqKeyCommitmentViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view, build_pq_key_commitment,
    build_rotation_guarded_pq_key_commitment_view,
};
use super::mock_did_and_tls::{
    AkpDidDocumentAnchorViewOverrides, DidDocumentAnchorConstructorParamsOverrides,
    MultikeyDidDocumentAnchorViewOverrides, PinnedTlsProfileViewOverrides,
    TlsProfileDescriptorConstructorParamsOverrides, build_akp_did_document_anchor_view,
    build_did_document_anchor, build_multikey_did_document_anchor_view,
    build_pinned_tls_profile_view, build_tls_profile_descriptor, canonical_akp_did_jcs,
};
use super::mock_malformed::encode_raw_evm_frame;

const DEFAULT_KEY_COMMITMENT_CONFORMANCE_SEED: [u8; 32] = [
    0x43, 0x54, 0x4B, 0x65, 0x79, 0x43, 0x6F, 0x6D, 0x6D, 0x69, 0x74, 0x6D, 0x65, 0x6E, 0x74, 0x53,
    0x65, 0x65, 0x64, 0x56, 0x31, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
];

/// Optional field overrides for [`build_key_commitment_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyCommitmentRegressionCaseOverrides {
    /// Optional replacement [`KeyCommitmentConformanceCheck`].
    pub check: Option<KeyCommitmentConformanceCheck>,
    /// Optional replacement [`KeyCommitmentProductSample`].
    pub sample: Option<KeyCommitmentProductSample>,
}

/// Builds a [`KeyCommitmentRegressionCase`] (`HandshakeKeyCommitmentValidRoundTrip` by default).
pub fn build_key_commitment_regression_case(
    overrides: KeyCommitmentRegressionCaseOverrides,
) -> KeyCommitmentRegressionCase {
    KeyCommitmentRegressionCase {
        check: overrides
            .check
            .unwrap_or(KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            KeyCommitmentProductSample::HandshakeKeyCommitment(build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Unit overrides struct for [`build_key_commitment_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyCommitmentConformanceDepsOverrides;

/// Builds [`KeyCommitmentConformanceDeps`].
pub fn build_key_commitment_conformance_deps(
    _overrides: KeyCommitmentConformanceDepsOverrides,
) -> KeyCommitmentConformanceDeps {
    KeyCommitmentConformanceDeps
}

/// Optional field overrides for [`build_key_commitment_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyCommitmentConformanceParamsOverrides {
    /// Optional replacement `proptest` case count per form (`16` by default).
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`KeyCommitmentConformanceParams`].
pub fn build_key_commitment_conformance_params(
    overrides: KeyCommitmentConformanceParamsOverrides,
) -> KeyCommitmentConformanceParams {
    KeyCommitmentConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides
            .seed
            .unwrap_or(DEFAULT_KEY_COMMITMENT_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_key_commitment_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyCommitmentConformancePayloadOverrides {
    /// Optional replacement persisted regression-case vector.
    pub regression_cases: Option<Vec<KeyCommitmentRegressionCase>>,
}

/// Builds [`KeyCommitmentConformancePayload`] populated with in-package persisted valid and malformed regression fixtures across every closed form descriptor.
pub fn build_key_commitment_conformance_payload(
    overrides: KeyCommitmentConformancePayloadOverrides,
) -> KeyCommitmentConformancePayload {
    KeyCommitmentConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(in_folder_persisted_regression_cases),
    }
}

/// Optional field overrides for [`build_key_commitment_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyCommitmentConformanceSuccessReturnOverrides {
    /// Optional replacement verified case count (`350` by default).
    pub cases_verified: Option<usize>,
}

/// Builds [`KeyCommitmentConformanceSuccessReturn`].
pub fn build_key_commitment_conformance_success_return(
    overrides: KeyCommitmentConformanceSuccessReturnOverrides,
) -> KeyCommitmentConformanceSuccessReturn {
    KeyCommitmentConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(350),
    }
}

/// Production-typed four-slot function mock for [`super::KeyCommitmentConformanceFn`].
pub fn mock_run_key_commitment_form_conformance(
    _deps: &KeyCommitmentConformanceDeps,
    _params: KeyCommitmentConformanceParams,
    _payload: KeyCommitmentConformancePayload,
) -> KeyCommitmentConformanceReturn {
    Ok(build_key_commitment_conformance_success_return(
        KeyCommitmentConformanceSuccessReturnOverrides::default(),
    ))
}

pub(super) fn in_folder_boundary_cases() -> Vec<KeyCommitmentRegressionCase> {
    let base_akp_len = canonical_akp_did_jcs(SignatureSchemeId::MlDsa87, "").len();
    let max_akp_jcs = canonical_akp_did_jcs(
        SignatureSchemeId::MlDsa87,
        &"B".repeat(MAX_DID_DOCUMENT_JCS_BYTES.saturating_sub(base_akp_len)),
    );
    assert_eq!(max_akp_jcs.len(), MAX_DID_DOCUMENT_JCS_BYTES);
    vec![
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip,
            sample: KeyCommitmentProductSample::HandshakeKeyCommitment(
                build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    view: None,
                }),
            ),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip,
            sample: KeyCommitmentProductSample::HandshakeKeyCommitment(
                build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    view: Some(build_handshake_key_commitment_view(
                        HandshakeKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::Ed25519),
                            commitment: None,
                        },
                    )),
                }),
            ),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip,
            sample: KeyCommitmentProductSample::HandshakeKeyCommitment(
                build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
                    view: Some(build_handshake_key_commitment_view(
                        HandshakeKeyCommitmentViewOverrides {
                            scheme_id: Some(SignatureSchemeId::Secp256k1),
                            commitment: None,
                        },
                    )),
                }),
            ),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::PqKeyCommitmentValidRoundTrip,
            sample: KeyCommitmentProductSample::PqKeyCommitment(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                    view: None,
                },
            )),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::PqKeyCommitmentValidRoundTrip,
            sample: KeyCommitmentProductSample::PqKeyCommitment(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                    view: Some(PqKeyCommitmentView::RotationGuarded(
                        build_rotation_guarded_pq_key_commitment_view(
                            RotationGuardedPqKeyCommitmentViewOverrides {
                                explicit_rotation_nonce: Some(u64::MAX),
                                ..RotationGuardedPqKeyCommitmentViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::DidDocumentAnchorValidRoundTrip,
            sample: KeyCommitmentProductSample::DidDocumentAnchor(build_did_document_anchor(
                DidDocumentAnchorConstructorParamsOverrides {
                    form_descriptor: Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
                    view: None,
                },
            )),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::DidDocumentAnchorValidRoundTrip,
            sample: KeyCommitmentProductSample::DidDocumentAnchor(build_did_document_anchor(
                DidDocumentAnchorConstructorParamsOverrides {
                    form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
                    view: Some(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                        build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides {
                            jcs_canonical_utf8_json: Some(max_akp_jcs),
                            ..AkpDidDocumentAnchorViewOverrides::default()
                        }),
                    )),
                },
            )),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::DidDocumentAnchorValidRoundTrip,
            sample: KeyCommitmentProductSample::DidDocumentAnchor(build_did_document_anchor(
                DidDocumentAnchorConstructorParamsOverrides {
                    form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument),
                    view: Some(DidDocumentAnchorView::W3cCidMultikeyDocument(
                        build_multikey_did_document_anchor_view(
                            MultikeyDidDocumentAnchorViewOverrides {
                                authentication_scheme: Some(SignatureSchemeId::MlDsa65),
                                multicodec_prefix: Some(MULTICODEC_MLDSA65_PUB_CODE),
                                ..MultikeyDidDocumentAnchorViewOverrides::default()
                            },
                        ),
                    )),
                },
            )),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::TlsProfileDescriptorValidRoundTrip,
            sample: KeyCommitmentProductSample::TlsProfileDescriptor(build_tls_profile_descriptor(
                TlsProfileDescriptorConstructorParamsOverrides {
                    form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                    view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                        build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                            fallback_floor_group: Some(
                                TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
                            ),
                            ..PinnedTlsProfileViewOverrides::default()
                        }),
                    )),
                },
            )),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::TlsProfileDescriptorValidRoundTrip,
            sample: KeyCommitmentProductSample::TlsProfileDescriptor(build_tls_profile_descriptor(
                TlsProfileDescriptorConstructorParamsOverrides {
                    form_descriptor: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    view: None,
                },
            )),
        },
    ]
}

pub(super) fn in_folder_persisted_regression_cases() -> Vec<KeyCommitmentRegressionCase> {
    let mut cases = in_folder_boundary_cases();
    let zero64 = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let hs_schema = HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        .schema()
        .expect("handshake schema");
    let pq_init_schema = PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        .schema()
        .expect("pq initial schema");
    let pq_rot_schema = PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
        .schema()
        .expect("pq rotated schema");
    let did_digest_schema = DidDocumentAnchorFormDescriptor::OnChainJcsDigest
        .schema()
        .expect("did digest schema");
    let did_akp_schema = DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
        .schema()
        .expect("did akp schema");
    let did_multi_schema = DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
        .schema()
        .expect("did multikey schema");
    let tls_pinned_schema = TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
        .schema()
        .expect("tls pinned schema");
    let tls_webpki_schema = TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
        .schema()
        .expect("tls webpki schema");

    cases.extend([
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal,
            sample: KeyCommitmentProductSample::HandshakeKeyCommitment(HandshakeKeyCommitment {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                encoding: encode_raw_evm_frame(
                    &hs_schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code()),
                        FieldValue::Bytes64([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal,
            sample: KeyCommitmentProductSample::HandshakeKeyCommitment(HandshakeKeyCommitment {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                encoding: encode_raw_evm_frame(
                    &hs_schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
                        FieldValue::Bytes64([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal,
            sample: KeyCommitmentProductSample::HandshakeKeyCommitment(HandshakeKeyCommitment {
                form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                encoding: encode_raw_evm_frame(
                    &hs_schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                        FieldValue::Bytes64(zero64),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::PqKeyCommitmentMalformedRefusal,
            sample: KeyCommitmentProductSample::PqKeyCommitment(PqKeyCommitment {
                form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                encoding: encode_raw_evm_frame(
                    &pq_init_schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
                        FieldValue::Bytes64(
                            [DEFAULT_PQ_NEW_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
                        ),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::PqKeyCommitmentMalformedRefusal,
            sample: KeyCommitmentProductSample::PqKeyCommitment(PqKeyCommitment {
                form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                encoding: encode_raw_evm_frame(
                    &pq_rot_schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                        FieldValue::Bytes64(
                            [DEFAULT_PQ_PREVIOUS_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
                        ),
                        FieldValue::Bytes64(
                            [DEFAULT_PQ_NEW_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
                        ),
                        FieldValue::Uint64(0),
                        FieldValue::Bytes(vec![
                            DEFAULT_MLDSA87_PUBLIC_KEY_BYTE;
                            ML_DSA_87_PUBLIC_KEY_BYTES
                        ]),
                        FieldValue::Bytes(vec![
                            DEFAULT_MLDSA87_SIGNATURE_BYTE;
                            ML_DSA_87_SIGNATURE_BYTES
                        ]),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::DidDocumentAnchorMalformedRefusal,
            sample: KeyCommitmentProductSample::DidDocumentAnchor(DidDocumentAnchor {
                form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                encoding: encode_raw_evm_frame(
                    &did_digest_schema,
                    vec![FieldValue::Bytes64(zero64)],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::DidDocumentAnchorMalformedRefusal,
            sample: KeyCommitmentProductSample::DidDocumentAnchor(DidDocumentAnchor {
                form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                encoding: encode_raw_evm_frame(
                    &did_akp_schema,
                    vec![
                        FieldValue::Bytes64(
                            [DEFAULT_DID_ANCHOR_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
                        ),
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                        FieldValue::Uint8(DidVerificationMethodEncoding::JsonWebKeyAkp.wire_code()),
                        FieldValue::Bytes64([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Uint8(
                            DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026
                                .wire_code(),
                        ),
                        FieldValue::Bytes(b"{\"priv\":\"leaked\"}".to_vec()),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::DidDocumentAnchorMalformedRefusal,
            sample: KeyCommitmentProductSample::DidDocumentAnchor(DidDocumentAnchor {
                form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                encoding: encode_raw_evm_frame(
                    &did_multi_schema,
                    vec![
                        FieldValue::Bytes64(
                            [DEFAULT_DID_ANCHOR_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES],
                        ),
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                        FieldValue::Uint8(DidVerificationMethodEncoding::Multikey.wire_code()),
                        FieldValue::Uint16(MULTICODEC_MLDSA87_PUB_CODE),
                        FieldValue::Uint8(
                            DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024.wire_code(),
                        ),
                        FieldValue::Bytes(b"{}".to_vec()),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::TlsProfileDescriptorMalformedRefusal,
            sample: KeyCommitmentProductSample::TlsProfileDescriptor(TlsProfileDescriptor {
                form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                encoding: encode_raw_evm_frame(
                    &tls_pinned_schema,
                    vec![
                        FieldValue::Uint16(
                            TlsKeyExchangeGroupIdentifier::X25519MlKem768.wire_code(),
                        ),
                        FieldValue::Uint16(
                            TlsKeyExchangeGroupIdentifier::X25519MlKem768.wire_code(),
                        ),
                        FieldValue::Uint16(
                            TlsCipherSuiteIdentifier::TlsAes256GcmSha384.wire_code(),
                        ),
                        FieldValue::Uint8(TlsPeerAuthenticationMode::PinnedPureMlDsa87.wire_code()),
                        FieldValue::Bool(false),
                        FieldValue::Bool(false),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                        FieldValue::Bytes64(
                            [DEFAULT_PINNED_TLS_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
                        ),
                    ],
                ),
            }),
        },
        KeyCommitmentRegressionCase {
            check: KeyCommitmentConformanceCheck::TlsProfileDescriptorMalformedRefusal,
            sample: KeyCommitmentProductSample::TlsProfileDescriptor(TlsProfileDescriptor {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                encoding: encode_raw_evm_frame(
                    &tls_webpki_schema,
                    vec![
                        FieldValue::Uint16(
                            TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024.wire_code(),
                        ),
                        FieldValue::Uint16(
                            TlsKeyExchangeGroupIdentifier::X25519MlKem768.wire_code(),
                        ),
                        FieldValue::Uint16(
                            TlsCipherSuiteIdentifier::TlsAes256GcmSha384.wire_code(),
                        ),
                        FieldValue::Uint8(TlsPeerAuthenticationMode::WebPkiHybridChain.wire_code()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(false),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                ),
            }),
        },
    ]);
    cases
}

pub(super) fn round_trip_handshake_commitment(
    product: &HandshakeKeyCommitment,
) -> InternalBytesReturn {
    let view = product.decode_receipt(HandshakeKeyCommitmentReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

pub(super) fn round_trip_pq_commitment(product: &PqKeyCommitment) -> InternalBytesReturn {
    let view = product.decode_receipt(PqKeyCommitmentReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: product.form_descriptor(),
        view,
    })?
    .encoding)
}

pub(super) fn round_trip_did_document_anchor(product: &DidDocumentAnchor) -> InternalBytesReturn {
    let view = product.decode_receipt(DidDocumentAnchorReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

pub(super) fn round_trip_tls_profile(product: &TlsProfileDescriptor) -> InternalBytesReturn {
    let view = product.decode_receipt(TlsProfileDescriptorReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}
