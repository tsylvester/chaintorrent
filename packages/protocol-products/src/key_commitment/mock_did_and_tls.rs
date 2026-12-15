//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`DidDocumentAnchor`] and [`TlsProfileDescriptor`].

#![allow(clippy::expect_used)]

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    MULTICODEC_MLDSA65_PUB_CODE, MULTICODEC_MLDSA87_PUB_CODE, RFC9964_AKP_THUMBPRINT_BYTES,
    SignatureSchemeId, TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier,
    TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
};
use super::interface_products::{
    AkpDidDocumentAnchorView, DidDocumentAnchor, DidDocumentAnchorConstructorParams,
    DidDocumentAnchorReceiptParams, DidDocumentAnchorView, MultikeyDidDocumentAnchorView,
    OnChainDidDocumentAnchorView, PinnedTlsProfileView, TlsProfileDescriptor,
    TlsProfileDescriptorConstructorParams, TlsProfileDescriptorReceiptParams,
    TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use super::mock::{
    DEFAULT_AKP_THUMBPRINT_BYTE, DEFAULT_DID_ANCHOR_DIGEST_BYTE, DEFAULT_PINNED_TLS_COMMITMENT_BYTE,
};

pub(super) fn canonical_akp_did_jcs(scheme: SignatureSchemeId, pub_token: &str) -> String {
    let alg = match scheme {
        SignatureSchemeId::MlDsa65 => "ML-DSA-65",
        SignatureSchemeId::MlDsa87
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::EcdsaP384 => "ML-DSA-87",
    };
    format!(
        "{{\"@context\":\"https://www.w3.org/ns/cid/v1\",\"authentication\":[\"did:ct:anchor#auth-1\"],\"id\":\"did:ct:anchor\",\"keyAgreement\":[\"did:ct:anchor#ka-1\"],\"verificationMethod\":[{{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#auth-1\",\"publicKeyJwk\":{{\"alg\":\"{alg}\",\"kty\":\"AKP\",\"pub\":\"{pub_token}\"}},\"type\":\"JsonWebKey\"}},{{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#ka-1\",\"publicKeyMultibase\":\"zMlkem1024EnvelopeKey\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}}]}}"
    )
}

pub(super) fn canonical_multikey_did_jcs(multibase_token: &str) -> String {
    format!(
        "{{\"@context\":\"https://www.w3.org/ns/cid/v1\",\"authentication\":[\"did:ct:anchor#auth-1\"],\"id\":\"did:ct:anchor\",\"keyAgreement\":[\"did:ct:anchor#ka-1\"],\"verificationMethod\":[{{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#auth-1\",\"publicKeyMultibase\":\"{multibase_token}\",\"type\":\"Multikey\"}},{{\"controller\":\"did:ct:anchor\",\"id\":\"did:ct:anchor#ka-1\",\"publicKeyMultibase\":\"zMlkem1024EnvelopeKey\",\"type\":\"ChainTorrentModuleLweEnvelopeKey2026\"}}]}}"
    )
}

/// Optional field overrides for [`build_on_chain_did_document_anchor_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OnChainDidDocumentAnchorViewOverrides {
    /// Optional replacement `64`-byte JCS DID-document anchor digest.
    pub jcs_anchor_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`OnChainDidDocumentAnchorView`] with non-zero default bytes.
pub fn build_on_chain_did_document_anchor_view(
    overrides: OnChainDidDocumentAnchorViewOverrides,
) -> OnChainDidDocumentAnchorView {
    OnChainDidDocumentAnchorView {
        jcs_anchor_digest: overrides
            .jcs_anchor_digest
            .unwrap_or([DEFAULT_DID_ANCHOR_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_akp_did_document_anchor_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AkpDidDocumentAnchorViewOverrides {
    /// Optional replacement `64`-byte JCS DID-document anchor digest.
    pub jcs_anchor_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `ML-DSA` authentication scheme (`MlDsa87` by default).
    pub authentication_scheme: Option<SignatureSchemeId>,
    /// Optional replacement verification-method encoding (`JsonWebKeyAkp` by default).
    pub verification_method_encoding: Option<DidVerificationMethodEncoding>,
    /// Optional replacement `64`-byte `RFC 9964` `SHA-512` `AKP` JWK thumbprint.
    pub akp_sha512_thumbprint: Option<[u8; RFC9964_AKP_THUMBPRINT_BYTES]>,
    /// Optional replacement DID key-agreement suite (`ChainTorrentModuleLweEnvelopeKey2026` by default).
    pub key_agreement_suite: Option<DidKeyAgreementSuiteIdentifier>,
    /// Optional replacement canonical RFC 8785 JCS UTF-8 JSON DID document.
    pub jcs_canonical_utf8_json: Option<String>,
}

/// Builds a valid [`AkpDidDocumentAnchorView`].
pub fn build_akp_did_document_anchor_view(
    overrides: AkpDidDocumentAnchorViewOverrides,
) -> AkpDidDocumentAnchorView {
    let authentication_scheme = overrides
        .authentication_scheme
        .unwrap_or(SignatureSchemeId::MlDsa87);
    AkpDidDocumentAnchorView {
        jcs_anchor_digest: overrides
            .jcs_anchor_digest
            .unwrap_or([DEFAULT_DID_ANCHOR_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        authentication_scheme,
        verification_method_encoding: overrides
            .verification_method_encoding
            .unwrap_or(DidVerificationMethodEncoding::JsonWebKeyAkp),
        akp_sha512_thumbprint: overrides
            .akp_sha512_thumbprint
            .unwrap_or([DEFAULT_AKP_THUMBPRINT_BYTE; RFC9964_AKP_THUMBPRINT_BYTES]),
        key_agreement_suite: overrides
            .key_agreement_suite
            .unwrap_or(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026),
        jcs_canonical_utf8_json: overrides.jcs_canonical_utf8_json.unwrap_or_else(|| {
            canonical_akp_did_jcs(authentication_scheme, "MldsaAkpPublicKeyB64Url")
        }),
    }
}

/// Optional field overrides for [`build_multikey_did_document_anchor_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MultikeyDidDocumentAnchorViewOverrides {
    /// Optional replacement `64`-byte JCS DID-document anchor digest.
    pub jcs_anchor_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `ML-DSA` authentication scheme (`MlDsa87` by default).
    pub authentication_scheme: Option<SignatureSchemeId>,
    /// Optional replacement verification-method encoding (`Multikey` by default).
    pub verification_method_encoding: Option<DidVerificationMethodEncoding>,
    /// Optional replacement `Multikey` multicodec public-key prefix (`0x1212` or `0x1211` matching scheme by default).
    pub multicodec_prefix: Option<u16>,
    /// Optional replacement DID key-agreement suite (`ChainTorrentModuleLweEnvelopeKey2026` by default).
    pub key_agreement_suite: Option<DidKeyAgreementSuiteIdentifier>,
    /// Optional replacement canonical RFC 8785 JCS UTF-8 JSON DID document.
    pub jcs_canonical_utf8_json: Option<String>,
}

/// Builds a valid [`MultikeyDidDocumentAnchorView`].
pub fn build_multikey_did_document_anchor_view(
    overrides: MultikeyDidDocumentAnchorViewOverrides,
) -> MultikeyDidDocumentAnchorView {
    let authentication_scheme = overrides
        .authentication_scheme
        .unwrap_or(SignatureSchemeId::MlDsa87);
    let default_prefix = match authentication_scheme {
        SignatureSchemeId::MlDsa65 => MULTICODEC_MLDSA65_PUB_CODE,
        SignatureSchemeId::MlDsa87
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::EcdsaP384 => MULTICODEC_MLDSA87_PUB_CODE,
    };
    MultikeyDidDocumentAnchorView {
        jcs_anchor_digest: overrides
            .jcs_anchor_digest
            .unwrap_or([DEFAULT_DID_ANCHOR_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        authentication_scheme,
        verification_method_encoding: overrides
            .verification_method_encoding
            .unwrap_or(DidVerificationMethodEncoding::Multikey),
        multicodec_prefix: overrides.multicodec_prefix.unwrap_or(default_prefix),
        key_agreement_suite: overrides
            .key_agreement_suite
            .unwrap_or(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026),
        jcs_canonical_utf8_json: overrides
            .jcs_canonical_utf8_json
            .unwrap_or_else(|| canonical_multikey_did_jcs("z6MldsaMultikeyPublicKey")),
    }
}

/// Optional field overrides for [`build_did_document_anchor_constructor_params`] and [`build_did_document_anchor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidDocumentAnchorConstructorParamsOverrides {
    /// Optional replacement [`DidDocumentAnchorFormDescriptor`].
    pub form_descriptor: Option<DidDocumentAnchorFormDescriptor>,
    /// Optional replacement [`DidDocumentAnchorView`].
    pub view: Option<DidDocumentAnchorView>,
}

/// Builds valid [`DidDocumentAnchorConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_did_document_anchor_constructor_params(
    overrides: DidDocumentAnchorConstructorParamsOverrides,
) -> DidDocumentAnchorConstructorParams {
    match overrides.view {
        Some(explicit_view) => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor());
            DidDocumentAnchorConstructorParams {
                form_descriptor,
                view: explicit_view,
            }
        }
        None => match overrides.form_descriptor {
            Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile) => {
                DidDocumentAnchorConstructorParams {
                    form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                    view: DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                        build_akp_did_document_anchor_view(
                            AkpDidDocumentAnchorViewOverrides::default(),
                        ),
                    ),
                }
            }
            Some(DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument) => {
                DidDocumentAnchorConstructorParams {
                    form_descriptor: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                    view: DidDocumentAnchorView::W3cCidMultikeyDocument(
                        build_multikey_did_document_anchor_view(
                            MultikeyDidDocumentAnchorViewOverrides::default(),
                        ),
                    ),
                }
            }
            Some(DidDocumentAnchorFormDescriptor::OnChainJcsDigest) | None => {
                DidDocumentAnchorConstructorParams {
                    form_descriptor: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    view: DidDocumentAnchorView::OnChainJcsDigest(
                        build_on_chain_did_document_anchor_view(
                            OnChainDidDocumentAnchorViewOverrides::default(),
                        ),
                    ),
                }
            }
        },
    }
}

/// Builds a real [`DidDocumentAnchor`] via [`DidDocumentAnchor::try_new`].
pub fn build_did_document_anchor(
    overrides: DidDocumentAnchorConstructorParamsOverrides,
) -> DidDocumentAnchor {
    DidDocumentAnchor::try_new(build_did_document_anchor_constructor_params(overrides))
        .expect("built DidDocumentAnchorConstructorParams satisfy DidDocumentAnchor invariants")
}

/// Optional field overrides for [`build_did_document_anchor_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidDocumentAnchorReceiptParamsOverrides {
    /// Optional replacement accepted [`DidDocumentAnchorFormDescriptor`].
    pub accepted_form: Option<DidDocumentAnchorFormDescriptor>,
}

/// Builds [`DidDocumentAnchorReceiptParams`].
pub fn build_did_document_anchor_receipt_params(
    overrides: DidDocumentAnchorReceiptParamsOverrides,
) -> DidDocumentAnchorReceiptParams {
    DidDocumentAnchorReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
    }
}

/// Optional field overrides for [`build_pinned_tls_profile_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PinnedTlsProfileViewOverrides {
    /// Optional replacement primary group (`SecP384r1MlKem1024` by default).
    pub primary_group: Option<TlsKeyExchangeGroupIdentifier>,
    /// Optional replacement fallback floor group (`X25519MlKem768` by default).
    pub fallback_floor_group: Option<TlsKeyExchangeGroupIdentifier>,
    /// Optional replacement cipher suite (`TlsAes256GcmSha384` by default).
    pub cipher_suite: Option<TlsCipherSuiteIdentifier>,
    /// Optional replacement peer-authentication mode (`PinnedPureMlDsa87` by default).
    pub peer_authentication_mode: Option<TlsPeerAuthenticationMode>,
    /// Optional replacement `classical_only_ecdhe_enabled` flag (`false` by default).
    pub classical_only_ecdhe_enabled: Option<bool>,
    /// Optional replacement `kyber_draft_enabled` flag (`false` by default).
    pub kyber_draft_enabled: Option<bool>,
    /// Optional replacement `fips203_ek_validation_required` flag (`true` by default).
    pub fips203_ek_validation_required: Option<bool>,
    /// Optional replacement `hedged_encapsulation_rng_required` flag (`true` by default).
    pub hedged_encapsulation_rng_required: Option<bool>,
    /// Optional replacement `zero_rtt_early_data_enabled` flag (`false` by default).
    pub zero_rtt_early_data_enabled: Option<bool>,
    /// Optional replacement pinned peer signature scheme (`MlDsa87` by default).
    pub pinned_peer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte pinned `ML-DSA-87` peer key commitment.
    pub pinned_mldsa87_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`PinnedTlsProfileView`].
pub fn build_pinned_tls_profile_view(
    overrides: PinnedTlsProfileViewOverrides,
) -> PinnedTlsProfileView {
    PinnedTlsProfileView {
        primary_group: overrides
            .primary_group
            .unwrap_or(TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024),
        fallback_floor_group: overrides
            .fallback_floor_group
            .unwrap_or(TlsKeyExchangeGroupIdentifier::X25519MlKem768),
        cipher_suite: overrides
            .cipher_suite
            .unwrap_or(TlsCipherSuiteIdentifier::TlsAes256GcmSha384),
        peer_authentication_mode: overrides
            .peer_authentication_mode
            .unwrap_or(TlsPeerAuthenticationMode::PinnedPureMlDsa87),
        classical_only_ecdhe_enabled: overrides.classical_only_ecdhe_enabled.unwrap_or(false),
        kyber_draft_enabled: overrides.kyber_draft_enabled.unwrap_or(false),
        fips203_ek_validation_required: overrides.fips203_ek_validation_required.unwrap_or(true),
        hedged_encapsulation_rng_required: overrides
            .hedged_encapsulation_rng_required
            .unwrap_or(true),
        zero_rtt_early_data_enabled: overrides.zero_rtt_early_data_enabled.unwrap_or(false),
        pinned_peer_scheme: overrides
            .pinned_peer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        pinned_mldsa87_key_commitment: overrides
            .pinned_mldsa87_key_commitment
            .unwrap_or([DEFAULT_PINNED_TLS_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_webpki_tls_profile_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WebPkiTlsProfileViewOverrides {
    /// Optional replacement primary group (`SecP384r1MlKem1024` by default).
    pub primary_group: Option<TlsKeyExchangeGroupIdentifier>,
    /// Optional replacement fallback floor group (`X25519MlKem768` by default).
    pub fallback_floor_group: Option<TlsKeyExchangeGroupIdentifier>,
    /// Optional replacement cipher suite (`TlsAes256GcmSha384` by default).
    pub cipher_suite: Option<TlsCipherSuiteIdentifier>,
    /// Optional replacement peer-authentication mode (`WebPkiHybridChain` by default).
    pub peer_authentication_mode: Option<TlsPeerAuthenticationMode>,
    /// Optional replacement `classical_only_ecdhe_enabled` flag (`false` by default).
    pub classical_only_ecdhe_enabled: Option<bool>,
    /// Optional replacement `kyber_draft_enabled` flag (`false` by default).
    pub kyber_draft_enabled: Option<bool>,
    /// Optional replacement `fips203_ek_validation_required` flag (`true` by default).
    pub fips203_ek_validation_required: Option<bool>,
    /// Optional replacement `hedged_encapsulation_rng_required` flag (`true` by default).
    pub hedged_encapsulation_rng_required: Option<bool>,
    /// Optional replacement `zero_rtt_early_data_enabled` flag (`false` by default).
    pub zero_rtt_early_data_enabled: Option<bool>,
}

/// Builds a valid [`WebPkiTlsProfileView`].
pub fn build_webpki_tls_profile_view(
    overrides: WebPkiTlsProfileViewOverrides,
) -> WebPkiTlsProfileView {
    WebPkiTlsProfileView {
        primary_group: overrides
            .primary_group
            .unwrap_or(TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024),
        fallback_floor_group: overrides
            .fallback_floor_group
            .unwrap_or(TlsKeyExchangeGroupIdentifier::X25519MlKem768),
        cipher_suite: overrides
            .cipher_suite
            .unwrap_or(TlsCipherSuiteIdentifier::TlsAes256GcmSha384),
        peer_authentication_mode: overrides
            .peer_authentication_mode
            .unwrap_or(TlsPeerAuthenticationMode::WebPkiHybridChain),
        classical_only_ecdhe_enabled: overrides.classical_only_ecdhe_enabled.unwrap_or(false),
        kyber_draft_enabled: overrides.kyber_draft_enabled.unwrap_or(false),
        fips203_ek_validation_required: overrides.fips203_ek_validation_required.unwrap_or(true),
        hedged_encapsulation_rng_required: overrides
            .hedged_encapsulation_rng_required
            .unwrap_or(true),
        zero_rtt_early_data_enabled: overrides.zero_rtt_early_data_enabled.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_tls_profile_descriptor_constructor_params`] and [`build_tls_profile_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TlsProfileDescriptorConstructorParamsOverrides {
    /// Optional replacement [`TlsProfileDescriptorFormDescriptor`].
    pub form_descriptor: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement [`TlsProfileDescriptorView`].
    pub view: Option<TlsProfileDescriptorView>,
}

/// Builds valid [`TlsProfileDescriptorConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_tls_profile_descriptor_constructor_params(
    overrides: TlsProfileDescriptorConstructorParamsOverrides,
) -> TlsProfileDescriptorConstructorParams {
    match overrides.view {
        Some(explicit_view) => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor());
            TlsProfileDescriptorConstructorParams {
                form_descriptor,
                view: explicit_view,
            }
        }
        None => match overrides.form_descriptor {
            Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint) => {
                TlsProfileDescriptorConstructorParams {
                    form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                        build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides::default()),
                    ),
                }
            }
            Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel) | None => {
                TlsProfileDescriptorConstructorParams {
                    form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                    view: TlsProfileDescriptorView::PinnedMlDsa87Channel(
                        build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides::default()),
                    ),
                }
            }
        },
    }
}

/// Builds a real [`TlsProfileDescriptor`] via [`TlsProfileDescriptor::try_new`].
pub fn build_tls_profile_descriptor(
    overrides: TlsProfileDescriptorConstructorParamsOverrides,
) -> TlsProfileDescriptor {
    TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(overrides))
        .expect(
            "built TlsProfileDescriptorConstructorParams satisfy TlsProfileDescriptor invariants",
        )
}

/// Optional field overrides for [`build_tls_profile_descriptor_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TlsProfileDescriptorReceiptParamsOverrides {
    /// Optional replacement accepted [`TlsProfileDescriptorFormDescriptor`].
    pub accepted_form: Option<TlsProfileDescriptorFormDescriptor>,
}

/// Builds [`TlsProfileDescriptorReceiptParams`].
pub fn build_tls_profile_descriptor_receipt_params(
    overrides: TlsProfileDescriptorReceiptParamsOverrides,
) -> TlsProfileDescriptorReceiptParams {
    TlsProfileDescriptorReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
    }
}
