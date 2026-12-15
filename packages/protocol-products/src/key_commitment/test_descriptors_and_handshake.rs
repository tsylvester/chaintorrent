//! Unit tests for closed bounded `*FormDescriptor` sets and `*View::form_descriptor` projections.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor};

use super::{
    AkpDidDocumentAnchorViewOverrides, DidDocumentAnchorFormDescriptor, DidDocumentAnchorView,
    DidVerificationMethodEncoding, HANDSHAKE_KEY_COMMITMENT_ABI_BYTES,
    HandshakeKeyCommitmentFormDescriptor, InitialPqKeyCommitmentViewOverrides, KeyCommitmentDomain,
    KeyCommitmentError, MAX_AKP_DID_DOCUMENT_ANCHOR_ABI_BYTES, MAX_DID_DOCUMENT_JCS_BYTES,
    MAX_MULTIKEY_DID_DOCUMENT_ANCHOR_ABI_BYTES, MIN_DID_DOCUMENT_JCS_BYTES,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, MultikeyDidDocumentAnchorViewOverrides,
    ON_CHAIN_DID_DOCUMENT_ANCHOR_ABI_BYTES, OnChainDidDocumentAnchorViewOverrides,
    PINNED_TLS_PROFILE_ABI_BYTES, PQ_KEY_COMMITMENT_INITIAL_ABI_BYTES,
    PQ_KEY_COMMITMENT_ROTATED_ABI_BYTES, PinnedTlsProfileViewOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    RotationGuardedPqKeyCommitmentViewOverrides, SignatureSchemeId, TlsPeerAuthenticationMode,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, WEBPKI_TLS_PROFILE_ABI_BYTES,
    WebPkiTlsProfileViewOverrides, build_akp_did_document_anchor_view,
    build_initial_pq_key_commitment_view, build_multikey_did_document_anchor_view,
    build_on_chain_did_document_anchor_view, build_pinned_tls_profile_view,
    build_rotation_guarded_pq_key_commitment_view, build_webpki_tls_profile_view,
};

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTION, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN, BRANCH-FORM-DESCRIPTOR-SCHEMA@v2
/// Contract: all four *FormDescriptor types expose distinct spellings, nonzero u8 wire codes, projections (admits_scheme, verification_method_encoding, peer_authentication_mode, *View::form_descriptor), boundary admissions, typed domain refusals, and exact validated FieldFrameSchema layouts matching *_ABI_BYTES ceilings.
/// Arrange: ALL slices of HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, DidDocumentAnchorFormDescriptor, and TlsProfileDescriptorFormDescriptor plus built multi-variant views and invalid names/codes.
/// Act: query name, wire_code, try_from_name, try_from_wire_code, projections, and schema() across all ten closed form variants.
/// Assert: every spelling, wire code, projection, boundary admission, refusal error, and FieldFrameSchema descriptor sequence + max_encoded_bytes matches the module contract.
#[test]
fn form_descriptors_expose_spellings_wire_codes_projections_admissions_refusals_and_schemas() {
    // Arrange
    let pq_initial_view = PqKeyCommitmentView::InitialAnchor(build_initial_pq_key_commitment_view(
        InitialPqKeyCommitmentViewOverrides::default(),
    ));
    let pq_rotated_view =
        PqKeyCommitmentView::RotationGuarded(build_rotation_guarded_pq_key_commitment_view(
            RotationGuardedPqKeyCommitmentViewOverrides::default(),
        ));
    let did_digest_view = DidDocumentAnchorView::OnChainJcsDigest(
        build_on_chain_did_document_anchor_view(OnChainDidDocumentAnchorViewOverrides::default()),
    );
    let did_akp_view = DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
        build_akp_did_document_anchor_view(AkpDidDocumentAnchorViewOverrides::default()),
    );
    let did_multikey_view = DidDocumentAnchorView::W3cCidMultikeyDocument(
        build_multikey_did_document_anchor_view(MultikeyDidDocumentAnchorViewOverrides::default()),
    );
    let tls_pinned_view = TlsProfileDescriptorView::PinnedMlDsa87Channel(
        build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides::default()),
    );
    let tls_webpki_view = TlsProfileDescriptorView::WebPkiBrowserEndpoint(
        build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides::default()),
    );

    // Act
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

    // Assert
    for form in HandshakeKeyCommitmentFormDescriptor::ALL {
        assert_eq!(
            HandshakeKeyCommitmentFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            HandshakeKeyCommitmentFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            HandshakeKeyCommitmentFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    for form in PqKeyCommitmentFormDescriptor::ALL {
        assert_eq!(
            PqKeyCommitmentFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            PqKeyCommitmentFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            PqKeyCommitmentFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            PqKeyCommitmentFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    for form in DidDocumentAnchorFormDescriptor::ALL {
        assert_eq!(
            DidDocumentAnchorFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            DidDocumentAnchorFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            DidDocumentAnchorFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            DidDocumentAnchorFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    for form in TlsProfileDescriptorFormDescriptor::ALL {
        assert_eq!(
            TlsProfileDescriptorFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            TlsProfileDescriptorFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            TlsProfileDescriptorFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            TlsProfileDescriptorFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }

    assert_eq!(
        HandshakeKeyCommitmentFormDescriptor::ALL.map(HandshakeKeyCommitmentFormDescriptor::name),
        [
            "handshake_key_commitment_pq_or_hybrid",
            "handshake_key_commitment_launch_stage",
            "handshake_key_commitment_any_scheme_signer",
        ]
    );
    assert_eq!(
        HandshakeKeyCommitmentFormDescriptor::ALL
            .map(HandshakeKeyCommitmentFormDescriptor::wire_code),
        [1_u8, 2_u8, 3_u8]
    );
    assert!(
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            .admits_scheme(SignatureSchemeId::MlDsa87)
    );
    assert!(
        !HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            .admits_scheme(SignatureSchemeId::Ed25519)
    );
    assert!(
        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            .admits_scheme(SignatureSchemeId::Ed25519)
    );
    assert!(
        !HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake
            .admits_scheme(SignatureSchemeId::Secp256k1)
    );
    assert!(
        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
            .admits_scheme(SignatureSchemeId::Secp256k1)
    );
    assert!(
        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
            .admits_scheme(SignatureSchemeId::EcdsaP384)
    );

    assert_eq!(
        PqKeyCommitmentFormDescriptor::ALL.map(PqKeyCommitmentFormDescriptor::name),
        [
            "pq_key_commitment_initial_ml_dsa_87",
            "pq_key_commitment_rotation_guarded_ml_dsa_87",
        ]
    );
    assert_eq!(
        PqKeyCommitmentFormDescriptor::ALL.map(PqKeyCommitmentFormDescriptor::wire_code),
        [1_u8, 2_u8]
    );
    assert_eq!(
        pq_initial_view.form_descriptor(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert_eq!(
        pq_rotated_view.form_descriptor(),
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
    );

    assert_eq!(
        DidDocumentAnchorFormDescriptor::ALL.map(DidDocumentAnchorFormDescriptor::name),
        [
            "did_document_anchor_on_chain_jcs_digest",
            "did_document_anchor_w3c_cid_rfc9964_akp_profile",
            "did_document_anchor_w3c_cid_multikey_document",
        ]
    );
    assert_eq!(
        DidDocumentAnchorFormDescriptor::ALL
            .map(DidDocumentAnchorFormDescriptor::verification_method_encoding),
        [
            None,
            Some(DidVerificationMethodEncoding::JsonWebKeyAkp),
            Some(DidVerificationMethodEncoding::Multikey),
        ]
    );
    assert_eq!(
        did_digest_view.form_descriptor(),
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest
    );
    assert_eq!(
        did_akp_view.form_descriptor(),
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile
    );
    assert_eq!(
        did_multikey_view.form_descriptor(),
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument
    );

    assert_eq!(
        TlsProfileDescriptorFormDescriptor::ALL.map(TlsProfileDescriptorFormDescriptor::name),
        [
            "tls_profile_pinned_ml_dsa_87_channel",
            "tls_profile_webpki_browser_endpoint",
        ]
    );
    assert_eq!(
        TlsProfileDescriptorFormDescriptor::ALL
            .map(TlsProfileDescriptorFormDescriptor::peer_authentication_mode),
        [
            TlsPeerAuthenticationMode::PinnedPureMlDsa87,
            TlsPeerAuthenticationMode::WebPkiHybridChain,
        ]
    );
    assert_eq!(
        tls_pinned_view.form_descriptor(),
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(
        tls_webpki_view.form_descriptor(),
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
    );

    assert_eq!(
        HandshakeKeyCommitmentFormDescriptor::try_from_name("bad_hs"),
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::HandshakeKeyCommitmentForm,
            unrecognized_name: "bad_hs".to_owned(),
        })
    );
    assert_eq!(
        HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(0),
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::HandshakeKeyCommitmentForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        PqKeyCommitmentFormDescriptor::try_from_name("bad_pq"),
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::PqKeyCommitmentForm,
            unrecognized_name: "bad_pq".to_owned(),
        })
    );
    assert_eq!(
        PqKeyCommitmentFormDescriptor::try_from_wire_code(3),
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::PqKeyCommitmentForm,
            wire_code: 3,
        })
    );
    assert_eq!(
        DidDocumentAnchorFormDescriptor::try_from_name("bad_did"),
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::DidDocumentAnchorForm,
            unrecognized_name: "bad_did".to_owned(),
        })
    );
    assert_eq!(
        DidDocumentAnchorFormDescriptor::try_from_wire_code(4),
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::DidDocumentAnchorForm,
            wire_code: 4,
        })
    );
    assert_eq!(
        TlsProfileDescriptorFormDescriptor::try_from_name("bad_tls"),
        Err(KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::TlsProfileDescriptorForm,
            unrecognized_name: "bad_tls".to_owned(),
        })
    );
    assert_eq!(
        TlsProfileDescriptorFormDescriptor::try_from_wire_code(9),
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::TlsProfileDescriptorForm,
            wire_code: 9,
        })
    );

    assert_eq!(
        hs_schema.descriptors(),
        &[FieldDescriptor::Uint16, FieldDescriptor::Bytes64]
    );
    assert_eq!(
        hs_schema.max_encoded_bytes(),
        HANDSHAKE_KEY_COMMITMENT_ABI_BYTES
    );
    assert_eq!(
        pq_init_schema.descriptors(),
        &[FieldDescriptor::Uint16, FieldDescriptor::Bytes64]
    );
    assert_eq!(
        pq_init_schema.max_encoded_bytes(),
        PQ_KEY_COMMITMENT_INITIAL_ABI_BYTES
    );
    assert_eq!(
        pq_rot_schema.descriptors(),
        &[
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: ML_DSA_87_SIGNATURE_BYTES,
                max_bytes: ML_DSA_87_SIGNATURE_BYTES,
            }),
        ]
    );
    assert_eq!(
        pq_rot_schema.max_encoded_bytes(),
        PQ_KEY_COMMITMENT_ROTATED_ABI_BYTES
    );
    assert_eq!(did_digest_schema.descriptors(), &[FieldDescriptor::Bytes64]);
    assert_eq!(
        did_digest_schema.max_encoded_bytes(),
        ON_CHAIN_DID_DOCUMENT_ANCHOR_ABI_BYTES
    );
    assert_eq!(
        did_akp_schema.descriptors(),
        &[
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_DID_DOCUMENT_JCS_BYTES,
                max_bytes: MAX_DID_DOCUMENT_JCS_BYTES,
            }),
        ]
    );
    assert_eq!(
        did_akp_schema.max_encoded_bytes(),
        MAX_AKP_DID_DOCUMENT_ANCHOR_ABI_BYTES
    );
    assert_eq!(
        did_multi_schema.descriptors(),
        &[
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_DID_DOCUMENT_JCS_BYTES,
                max_bytes: MAX_DID_DOCUMENT_JCS_BYTES,
            }),
        ]
    );
    assert_eq!(
        did_multi_schema.max_encoded_bytes(),
        MAX_MULTIKEY_DID_DOCUMENT_ANCHOR_ABI_BYTES
    );
    assert_eq!(
        tls_pinned_schema.descriptors(),
        &[
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes64,
        ]
    );
    assert_eq!(
        tls_pinned_schema.max_encoded_bytes(),
        PINNED_TLS_PROFILE_ABI_BYTES
    );
    assert_eq!(
        tls_webpki_schema.descriptors(),
        &[
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
            FieldDescriptor::Bool,
        ]
    );
    assert_eq!(
        tls_webpki_schema.max_encoded_bytes(),
        WEBPKI_TLS_PROFILE_ABI_BYTES
    );
} // form_descriptors_expose_spellings_wire_codes_projections_admissions_refusals_and_schemas

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in key_commitment derives total Ord matching its ALL slice and strictly ascending u8/u16 wire_code order.
/// Arrange: ALL slices of all nine identifiers, all four form descriptors, and KeyCommitmentConformanceCheck.
/// Act: verify strict ascending Ord and wire_code windows across each ALL slice and collect reversed ALL slices into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and wire_code(w[0]) < wire_code(w[1]) (including 0x11EC < 0x11ED on TlsKeyExchangeGroupIdentifier) and every BTreeSet matches ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    use std::collections::BTreeSet;

    use super::{
        DidKeyAgreementSuiteIdentifier, KeyCommitmentConformanceCheck,
        KeyCommitmentEncodingVersion, ReplayKeyingModeIdentifier, TlsCipherSuiteIdentifier,
        TlsKeyExchangeGroupIdentifier,
    };

    fn assert_u8_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u8) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }
    fn assert_u16_ord<T: Copy + Ord + std::fmt::Debug>(all: &[T], code: fn(T) -> u16) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
    }

    // Arrange / Act / Assert
    assert_u8_ord(&KeyCommitmentDomain::ALL, KeyCommitmentDomain::wire_code);
    assert_u8_ord(
        &KeyCommitmentEncodingVersion::ALL,
        KeyCommitmentEncodingVersion::wire_code,
    );
    assert_u16_ord(&SignatureSchemeId::ALL, SignatureSchemeId::wire_code);
    assert_u8_ord(
        &ReplayKeyingModeIdentifier::ALL,
        ReplayKeyingModeIdentifier::wire_code,
    );
    assert_u8_ord(
        &DidVerificationMethodEncoding::ALL,
        DidVerificationMethodEncoding::wire_code,
    );
    assert_u8_ord(
        &DidKeyAgreementSuiteIdentifier::ALL,
        DidKeyAgreementSuiteIdentifier::wire_code,
    );
    assert_u16_ord(
        &TlsKeyExchangeGroupIdentifier::ALL,
        TlsKeyExchangeGroupIdentifier::wire_code,
    );
    assert_u16_ord(
        &TlsCipherSuiteIdentifier::ALL,
        TlsCipherSuiteIdentifier::wire_code,
    );
    assert_u8_ord(
        &TlsPeerAuthenticationMode::ALL,
        TlsPeerAuthenticationMode::wire_code,
    );
    assert_u8_ord(
        &HandshakeKeyCommitmentFormDescriptor::ALL,
        HandshakeKeyCommitmentFormDescriptor::wire_code,
    );
    assert_u8_ord(
        &PqKeyCommitmentFormDescriptor::ALL,
        PqKeyCommitmentFormDescriptor::wire_code,
    );
    assert_u8_ord(
        &DidDocumentAnchorFormDescriptor::ALL,
        DidDocumentAnchorFormDescriptor::wire_code,
    );
    assert_u8_ord(
        &TlsProfileDescriptorFormDescriptor::ALL,
        TlsProfileDescriptorFormDescriptor::wire_code,
    );
    assert!(
        KeyCommitmentConformanceCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    let checks: BTreeSet<KeyCommitmentConformanceCheck> = KeyCommitmentConformanceCheck::ALL
        .iter()
        .rev()
        .copied()
        .collect();
    assert_eq!(
        checks.into_iter().collect::<Vec<_>>(),
        KeyCommitmentConformanceCheck::ALL
    );
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
