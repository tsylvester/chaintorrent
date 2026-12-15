//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_did_document_anchor` and `arb_malformed_tls_profile_descriptor`) for [`super`].

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::{FieldFrameSchema, FieldValue};
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    MULTICODEC_MLDSA65_PUB_CODE, MULTICODEC_MLDSA87_PUB_CODE, MULTICODEC_MLKEM1024_PUB_CODE,
    RFC9964_AKP_THUMBPRINT_BYTES, RawEncodingStrategy, SignatureSchemeId, TlsCipherSuiteIdentifier,
    TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};
use super::interface_error::{DidDocumentAnchorStrategy, TlsProfileDescriptorStrategy};
use super::interface_products::{DidDocumentAnchor, TlsProfileDescriptor};
use super::mock::{
    DEFAULT_AKP_THUMBPRINT_BYTE, DEFAULT_DID_ANCHOR_DIGEST_BYTE, DEFAULT_PINNED_TLS_COMMITMENT_BYTE,
};
use super::mock_did_and_tls::{
    DidDocumentAnchorConstructorParamsOverrides, TlsProfileDescriptorConstructorParamsOverrides,
    build_did_document_anchor, build_tls_profile_descriptor, canonical_akp_did_jcs,
    canonical_multikey_did_jcs,
};
use super::mock_malformed::{encode_versioned_raw_evm_frame, evm_wire_corruption_strategy};

#[derive(Clone)]
struct AkpRawFrameSpec {
    digest: [u8; BYTES64_IDENTIFIER_BYTES],
    scheme: u16,
    encoding: u8,
    thumbprint: [u8; RFC9964_AKP_THUMBPRINT_BYTES],
    suite: u8,
    jcs: Vec<u8>,
}

fn encode_akp_spec(schema: &FieldFrameSchema, spec: AkpRawFrameSpec) -> Vec<u8> {
    encode_versioned_raw_evm_frame(
        schema,
        vec![
            FieldValue::Bytes64(spec.digest),
            FieldValue::Uint16(spec.scheme),
            FieldValue::Uint8(spec.encoding),
            FieldValue::Bytes64(spec.thumbprint),
            FieldValue::Uint8(spec.suite),
            FieldValue::Bytes(spec.jcs),
        ],
    )
}

#[derive(Clone)]
struct MultikeyRawFrameSpec {
    digest: [u8; BYTES64_IDENTIFIER_BYTES],
    scheme: u16,
    encoding: u8,
    prefix: u16,
    suite: u8,
    jcs: Vec<u8>,
}

fn encode_multikey_spec(schema: &FieldFrameSchema, spec: MultikeyRawFrameSpec) -> Vec<u8> {
    encode_versioned_raw_evm_frame(
        schema,
        vec![
            FieldValue::Bytes64(spec.digest),
            FieldValue::Uint16(spec.scheme),
            FieldValue::Uint8(spec.encoding),
            FieldValue::Uint16(spec.prefix),
            FieldValue::Uint8(spec.suite),
            FieldValue::Bytes(spec.jcs),
        ],
    )
}

#[derive(Clone, Copy)]
pub(super) struct PinnedTlsRawFrameSpec {
    pub(super) primary: u16,
    pub(super) fallback: u16,
    pub(super) cipher: u16,
    pub(super) auth: u8,
    pub(super) classical_ecdhe: bool,
    pub(super) kyber_draft: bool,
    pub(super) fips203_ek: bool,
    pub(super) hedged_rng: bool,
    pub(super) zero_rtt: bool,
    pub(super) peer_scheme: u16,
    pub(super) peer_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
}

pub(super) fn encode_pinned_tls_spec(
    schema: &FieldFrameSchema,
    spec: PinnedTlsRawFrameSpec,
) -> Vec<u8> {
    encode_versioned_raw_evm_frame(
        schema,
        vec![
            FieldValue::Uint16(spec.primary),
            FieldValue::Uint16(spec.fallback),
            FieldValue::Uint16(spec.cipher),
            FieldValue::Uint8(spec.auth),
            FieldValue::Bool(spec.classical_ecdhe),
            FieldValue::Bool(spec.kyber_draft),
            FieldValue::Bool(spec.fips203_ek),
            FieldValue::Bool(spec.hedged_rng),
            FieldValue::Bool(spec.zero_rtt),
            FieldValue::Uint16(spec.peer_scheme),
            FieldValue::Bytes64(spec.peer_commitment),
        ],
    )
}

#[derive(Clone, Copy)]
pub(super) struct WebPkiTlsRawFrameSpec {
    pub(super) primary: u16,
    pub(super) fallback: u16,
    pub(super) cipher: u16,
    pub(super) auth: u8,
    pub(super) classical_ecdhe: bool,
    pub(super) kyber_draft: bool,
    pub(super) fips203_ek: bool,
    pub(super) hedged_rng: bool,
    pub(super) zero_rtt: bool,
}

pub(super) fn encode_webpki_tls_spec(
    schema: &FieldFrameSchema,
    spec: WebPkiTlsRawFrameSpec,
) -> Vec<u8> {
    encode_versioned_raw_evm_frame(
        schema,
        vec![
            FieldValue::Uint16(spec.primary),
            FieldValue::Uint16(spec.fallback),
            FieldValue::Uint16(spec.cipher),
            FieldValue::Uint8(spec.auth),
            FieldValue::Bool(spec.classical_ecdhe),
            FieldValue::Bool(spec.kyber_draft),
            FieldValue::Bool(spec.fips203_ek),
            FieldValue::Bool(spec.hedged_rng),
            FieldValue::Bool(spec.zero_rtt),
        ],
    )
}

/// Shrinking malformed-encoding `proptest` generator for [`DidDocumentAnchor`] under `form_descriptor`.
pub fn arb_malformed_did_document_anchor(
    form_descriptor: DidDocumentAnchorFormDescriptor,
) -> DidDocumentAnchorStrategy {
    let schema = form_descriptor
        .schema()
        .expect("DidDocumentAnchorFormDescriptor::schema succeeds");
    let seed_product = build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let mut arms: Vec<RawEncodingStrategy> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];
    let zero64 = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let digest = [DEFAULT_DID_ANCHOR_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES];
    let thumbprint = [DEFAULT_AKP_THUMBPRINT_BYTE; RFC9964_AKP_THUMBPRINT_BYTES];
    let suite_ok = DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026.wire_code();
    let suite_bad = DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024.wire_code();
    let mldsa87 = SignatureSchemeId::MlDsa87.wire_code();
    let priv_jcs = b"{\"@context\":\"https://www.w3.org/ns/cid/v1\",\"authentication\":[\"did:ct:anchor#auth-1\"],\"id\":\"did:ct:anchor\",\"keyAgreement\":[\"did:ct:anchor#ka-1\"],\"verificationMethod\":[{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#auth-1\",\"publicKeyJwk\":{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"priv\":\"LEAKED\",\"pub\":\"PUB\"},\"type\":\"JsonWebKey\"},{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#ka-1\",\"publicKeyMultibase\":\"zMlkem\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}]}".to_vec();
    let mixed_jcs = b"{\"@context\":\"https://www.w3.org/ns/cid/v1\",\"authentication\":[\"did:ct:anchor#auth-1\"],\"id\":\"did:ct:anchor\",\"keyAgreement\":[\"did:ct:anchor#ka-1\"],\"verificationMethod\":[{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#auth-1\",\"publicKeyJwk\":{\"alg\":\"ML-DSA-87\",\"kty\":\"AKP\",\"pub\":\"PUB\"},\"publicKeyMultibase\":\"zMixed\",\"type\":\"JsonWebKey\"},{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#ka-1\",\"publicKeyMultibase\":\"zMlkem\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}]}".to_vec();

    match form_descriptor {
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest => {
            arms.push(
                Just(encode_versioned_raw_evm_frame(
                    &schema,
                    vec![FieldValue::Bytes64(zero64)],
                ))
                .boxed(),
            );
        }
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
            let base = AkpRawFrameSpec {
                digest,
                scheme: mldsa87,
                encoding: DidVerificationMethodEncoding::JsonWebKeyAkp.wire_code(),
                thumbprint,
                suite: suite_ok,
                jcs: canonical_akp_did_jcs(SignatureSchemeId::MlDsa87, "Pub").into_bytes(),
            };
            let corruptions = [
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        digest: zero64,
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        scheme: 0,
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        scheme: SignatureSchemeId::Ed25519.wire_code(),
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        encoding: DidVerificationMethodEncoding::Multikey.wire_code(),
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        thumbprint: zero64,
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        suite: suite_bad,
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        jcs: vec![0xFF_u8; 8],
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        jcs: b"{ }".to_vec(),
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        jcs: priv_jcs,
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        jcs: mixed_jcs,
                        ..base.clone()
                    },
                ),
                encode_akp_spec(
                    &schema,
                    AkpRawFrameSpec {
                        jcs: b"{}".to_vec(),
                        ..base
                    },
                ),
            ];
            let count = corruptions.len();
            arms.push(
                (0_usize..count)
                    .prop_map(move |idx| corruptions[idx].clone())
                    .boxed(),
            );
        }
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
            let base = MultikeyRawFrameSpec {
                digest,
                scheme: mldsa87,
                encoding: DidVerificationMethodEncoding::Multikey.wire_code(),
                prefix: MULTICODEC_MLDSA87_PUB_CODE,
                suite: suite_ok,
                jcs: canonical_multikey_did_jcs("zKey").into_bytes(),
            };
            let corruptions = [
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        digest: zero64,
                        ..base.clone()
                    },
                ),
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        encoding: 0,
                        ..base.clone()
                    },
                ),
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        encoding: DidVerificationMethodEncoding::JsonWebKeyAkp.wire_code(),
                        ..base.clone()
                    },
                ),
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        prefix: MULTICODEC_MLDSA65_PUB_CODE,
                        ..base.clone()
                    },
                ),
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        prefix: MULTICODEC_MLKEM1024_PUB_CODE,
                        ..base.clone()
                    },
                ),
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        suite: suite_bad,
                        ..base.clone()
                    },
                ),
                encode_multikey_spec(
                    &schema,
                    MultikeyRawFrameSpec {
                        jcs: b"{}".to_vec(),
                        ..base
                    },
                ),
            ];
            let count = corruptions.len();
            arms.push(
                (0_usize..count)
                    .prop_map(move |idx| corruptions[idx].clone())
                    .boxed(),
            );
        }
    }

    Union::new(arms)
        .prop_map(move |encoding| DidDocumentAnchor {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`TlsProfileDescriptor`] under `form_descriptor`.
pub fn arb_malformed_tls_profile_descriptor(
    form_descriptor: TlsProfileDescriptorFormDescriptor,
) -> TlsProfileDescriptorStrategy {
    let schema = form_descriptor
        .schema()
        .expect("TlsProfileDescriptorFormDescriptor::schema succeeds");
    let seed_product =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let mut arms: Vec<RawEncodingStrategy> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];
    let g_cat5 = TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024.wire_code();
    let g_floor = TlsKeyExchangeGroupIdentifier::X25519MlKem768.wire_code();
    let cs = TlsCipherSuiteIdentifier::TlsAes256GcmSha384.wire_code();
    let auth_ok = form_descriptor.peer_authentication_mode().wire_code();
    let auth_mismatch = match form_descriptor {
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            TlsPeerAuthenticationMode::WebPkiHybridChain.wire_code()
        }
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            TlsPeerAuthenticationMode::PinnedPureMlDsa87.wire_code()
        }
    };
    let pinned_commit = [DEFAULT_PINNED_TLS_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES];
    let mldsa87 = SignatureSchemeId::MlDsa87.wire_code();

    match form_descriptor {
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            let base = PinnedTlsRawFrameSpec {
                primary: g_cat5,
                fallback: g_floor,
                cipher: cs,
                auth: auth_ok,
                classical_ecdhe: false,
                kyber_draft: false,
                fips203_ek: true,
                hedged_rng: true,
                zero_rtt: false,
                peer_scheme: mldsa87,
                peer_commitment: pinned_commit,
            };
            let corruptions = [
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        primary: 0x001D,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        fallback: 0x6399,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        cipher: 0x1301,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        auth: auth_mismatch,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        primary: g_floor,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        classical_ecdhe: true,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        kyber_draft: true,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        fips203_ek: false,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        hedged_rng: false,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        zero_rtt: true,
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        peer_scheme: SignatureSchemeId::MlDsa65.wire_code(),
                        ..base
                    },
                ),
                encode_pinned_tls_spec(
                    &schema,
                    PinnedTlsRawFrameSpec {
                        peer_commitment: [0_u8; BYTES64_IDENTIFIER_BYTES],
                        ..base
                    },
                ),
            ];
            let count = corruptions.len();
            arms.push(
                (0_usize..count)
                    .prop_map(move |idx| corruptions[idx].clone())
                    .boxed(),
            );
        }
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            let base = WebPkiTlsRawFrameSpec {
                primary: g_cat5,
                fallback: g_floor,
                cipher: cs,
                auth: auth_ok,
                classical_ecdhe: false,
                kyber_draft: false,
                fips203_ek: true,
                hedged_rng: true,
                zero_rtt: false,
            };
            let corruptions = [
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        primary: 0x0017,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        auth: auth_mismatch,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        primary: g_floor,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        classical_ecdhe: true,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        kyber_draft: true,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        fips203_ek: false,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        hedged_rng: false,
                        ..base
                    },
                ),
                encode_webpki_tls_spec(
                    &schema,
                    WebPkiTlsRawFrameSpec {
                        zero_rtt: true,
                        ..base
                    },
                ),
            ];
            let count = corruptions.len();
            arms.push(
                (0_usize..count)
                    .prop_map(move |idx| corruptions[idx].clone())
                    .boxed(),
            );
        }
    }

    Union::new(arms)
        .prop_map(move |encoding| TlsProfileDescriptor {
            form_descriptor,
            encoding,
        })
        .boxed()
}
