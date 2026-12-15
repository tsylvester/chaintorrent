//! Unit tests for `TlsProfileDescriptor` (`PinnedMlDsa87Channel` and `WebPkiBrowserEndpoint`) form encoders, descriptor readers, and receipt decoders.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldKind};

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_malformed_did_and_tls::{
    PinnedTlsRawFrameSpec, WebPkiTlsRawFrameSpec, encode_pinned_tls_spec, encode_webpki_tls_spec,
};
use super::{
    KeyCommitmentDomain, KeyCommitmentEncodingVersion, KeyCommitmentError,
    PINNED_TLS_PROFILE_ENCODED_BYTES, PinnedTlsProfileViewOverrides, SignatureSchemeId,
    TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParamsOverrides,
    TlsProfileDescriptorView, WEBPKI_TLS_PROFILE_ENCODED_BYTES, WebPkiTlsProfileViewOverrides,
    build_pinned_tls_profile_view, build_tls_profile_descriptor_constructor_params,
    build_tls_profile_descriptor_receipt_params, build_webpki_tls_profile_view,
};

/// Covers: XA-11@v2, X33@v2, XA-01@v2, BRANCH-TLS-PROFILE-ENCODE-FORM-MISMATCH, BRANCH-TLS-PROFILE-ENCODE-AUTH-MODE-MISMATCH, BRANCH-TLS-PROFILE-ENCODE-PRIMARY-GROUP-OR-HYGIENE-REFUSAL@v2, BRANCH-TLS-PROFILE-ENCODE-PINNED-PEER-REFUSAL, BRANCH-TLS-PROFILE-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: TlsProfileDescriptor::try_new enforces form-view agreement, peer_authentication_mode agreement, SecP384r1MlKem1024 (0x11ED) primary group, disabled classical-only ECDHE and KyberDraft, mandatory FIPS 203 ek validation and hedged RNG, disabled TLS 1.3 0-RTT early data, and non-zero pinned pure ML-DSA-87 peer commitments before emitting V1-prefixed 385B and 289B frames.
/// Arrange: form-mismatched params, auth-mode-mismatched views, X25519MlKem768 primary group, enabled classical ECDHE / KyberDraft / 0-RTT early data, disabled FIPS 203 ek / hedged RNG, MlDsa65 and zeroed pinned peer commitments, and valid PinnedMlDsa87Channel and WebPkiBrowserEndpoint views.
/// Act: invoke TlsProfileDescriptor::try_new and form_descriptor across all cases.
/// Assert: every invalid case returns its exact KeyCommitmentError variant via assert_eq!, and valid pinned and WebPKI profiles encode to 385 bytes and 289 bytes with V1 leading tag and matching form_descriptor.
#[test]
fn tls_profile_descriptor_try_new_enforces_xa11_group_hygiene_and_pinned_mldsa87_rules() {
    // Arrange
    let pinned_valid = TlsProfileDescriptorView::PinnedMlDsa87Channel(
        build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides::default()),
    );
    let webpki_valid = TlsProfileDescriptorView::WebPkiBrowserEndpoint(
        build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides::default()),
    );
    let form_mismatch = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: Some(pinned_valid),
        },
    );
    let auth_mismatch = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                    peer_authentication_mode: Some(TlsPeerAuthenticationMode::WebPkiHybridChain),
                    ..PinnedTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let non_cat5_primary = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: Some(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides {
                    primary_group: Some(TlsKeyExchangeGroupIdentifier::X25519MlKem768),
                    ..WebPkiTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let classical_enabled = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: Some(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides {
                    classical_only_ecdhe_enabled: Some(true),
                    ..WebPkiTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let kyber_draft_enabled = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: Some(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides {
                    kyber_draft_enabled: Some(true),
                    ..WebPkiTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let ek_disabled = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                    fips203_ek_validation_required: Some(false),
                    ..PinnedTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let hedged_disabled = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                    hedged_encapsulation_rng_required: Some(false),
                    ..PinnedTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let zero_rtt_enabled = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            view: Some(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
                build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides {
                    zero_rtt_early_data_enabled: Some(true),
                    ..WebPkiTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let non_mldsa87_peer = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                    pinned_peer_scheme: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
                    ..PinnedTlsProfileViewOverrides::default()
                }),
            )),
        },
    );
    let zero_peer_commit = build_tls_profile_descriptor_constructor_params(
        TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(
                build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                    pinned_mldsa87_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..PinnedTlsProfileViewOverrides::default()
                }),
            )),
        },
    );

    // Act
    let pinned_product =
        TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(
            TlsProfileDescriptorConstructorParamsOverrides {
                form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                view: Some(pinned_valid),
            },
        ))
        .expect("valid pinned tls profile");
    let webpki_product =
        TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(
            TlsProfileDescriptorConstructorParamsOverrides {
                form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
                view: Some(webpki_valid),
            },
        ))
        .expect("valid webpki tls profile");

    // Assert
    assert_eq!(
        TlsProfileDescriptor::try_new(form_mismatch),
        Err(KeyCommitmentError::TlsProfileDescriptorFormMismatch {
            expected_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(auth_mismatch),
        Err(KeyCommitmentError::TlsPeerAuthenticationModeMismatch {
            expected_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
            actual_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
        })
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(non_cat5_primary),
        Err(KeyCommitmentError::NonCategory5PrimaryTlsGroup {
            actual_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
        })
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(classical_enabled),
        Err(KeyCommitmentError::ClassicalOnlyEcdheEnabled)
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(kyber_draft_enabled),
        Err(KeyCommitmentError::KyberDraftEnabled)
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(ek_disabled),
        Err(KeyCommitmentError::Fips203EkValidationDisabled)
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(hedged_disabled),
        Err(KeyCommitmentError::HedgedEncapsulationRngDisabled)
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(zero_rtt_enabled),
        Err(KeyCommitmentError::ZeroRttEarlyDataEnabled)
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(non_mldsa87_peer),
        Err(KeyCommitmentError::NonMlDsa87PinnedTlsPeerScheme {
            actual_scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
        })
    );
    assert_eq!(
        TlsProfileDescriptor::try_new(zero_peer_commit),
        Err(KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment)
    );
    assert_eq!(
        pinned_product.form_descriptor(),
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
    );
    assert_eq!(
        pinned_product.encoding.len(),
        PINNED_TLS_PROFILE_ENCODED_BYTES
    );
    assert_eq!(
        pinned_product.encoding[0],
        KeyCommitmentEncodingVersion::V1.wire_code()
    );
    assert_eq!(
        webpki_product.form_descriptor(),
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
    );
    assert_eq!(
        webpki_product.encoding.len(),
        WEBPKI_TLS_PROFILE_ENCODED_BYTES
    );
    assert_eq!(
        webpki_product.encoding[0],
        KeyCommitmentEncodingVersion::V1.wire_code()
    );
} // tls_profile_descriptor_try_new_enforces_xa11_group_hygiene_and_pinned_mldsa87_rules

/// Covers: XA-11@v2, X33@v2, XA-01@v2, BRANCH-TLS-PROFILE-DECODE-FORM-MISMATCH, BRANCH-TLS-PROFILE-DECODE-EMPTY-ENCODING, BRANCH-TLS-PROFILE-DECODE-UNSUPPORTED-VERSION, BRANCH-TLS-PROFILE-DECODE-CODEC-REFUSAL@v2, BRANCH-TLS-PROFILE-DECODE-UNKNOWN-WIRE-CODE@v2, BRANCH-TLS-PROFILE-DECODE-AUTH-OR-PRIMARY-GROUP-REFUSAL@v2, BRANCH-TLS-PROFILE-DECODE-HYGIENE-FLAG-REFUSAL@v2, BRANCH-TLS-PROFILE-DECODE-PINNED-PEER-REFUSAL@v2, BRANCH-TLS-PROFILE-DECODE-VALID@v2
/// Contract: TlsProfileDescriptor::decode_receipt refuses form mismatches, empty encodings, unsupported encoding-version tags, non-canonical EVM ABI words, unapproved group/cipher/auth/scheme wire codes (including X25519 0x001D and Kyber768Draft00 0x6399), mismatched auth modes, non-0x11ED primary groups, weakened hygiene or 0-RTT early-data flags, and non-ML-DSA-87 or zero pinned peer commitments, and round-trips both valid forms.
/// Arrange: valid pinned and WebPKI TlsProfileDescriptor instances, empty and unsupported-version wire encodings, V1-prefixed non-canonical Bool wire word, and V1-prefixed raw ABI frames exercising every decode refusal branch.
/// Act: invoke TlsProfileDescriptor::decode_receipt across all branches.
/// Assert: every refusal matches its exact KeyCommitmentError variant via assert_eq! and both valid forms decode to their arranged views.
#[test]
fn tls_profile_descriptor_decode_receipt_enforces_wire_codes_hygiene_and_pinned_peer_rules() {
    // Arrange
    let pinned_view = TlsProfileDescriptorView::PinnedMlDsa87Channel(
        build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides::default()),
    );
    let webpki_view = TlsProfileDescriptorView::WebPkiBrowserEndpoint(
        build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides::default()),
    );
    let pinned_product =
        TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(
            TlsProfileDescriptorConstructorParamsOverrides {
                form_descriptor: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                view: Some(pinned_view),
            },
        ))
        .expect("valid pinned");
    let webpki_product =
        TlsProfileDescriptor::try_new(build_tls_profile_descriptor_constructor_params(
            TlsProfileDescriptorConstructorParamsOverrides {
                form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
                view: Some(webpki_view),
            },
        ))
        .expect("valid webpki");

    let pinned_schema = TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
        .schema()
        .expect("pinned schema");
    let webpki_schema = TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint
        .schema()
        .expect("webpki schema");
    let g_cat5 = TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024.wire_code();
    let g_floor = TlsKeyExchangeGroupIdentifier::X25519MlKem768.wire_code();
    let cs = TlsCipherSuiteIdentifier::TlsAes256GcmSha384.wire_code();
    let auth_pinned = TlsPeerAuthenticationMode::PinnedPureMlDsa87.wire_code();
    let auth_webpki = TlsPeerAuthenticationMode::WebPkiHybridChain.wire_code();
    let mldsa87 = SignatureSchemeId::MlDsa87.wire_code();
    let commit = [0xA9_u8; BYTES64_IDENTIFIER_BYTES];

    let pinned_base = PinnedTlsRawFrameSpec {
        primary: g_cat5,
        fallback: g_floor,
        cipher: cs,
        auth: auth_pinned,
        classical_ecdhe: false,
        kyber_draft: false,
        fips203_ek: true,
        hedged_rng: true,
        zero_rtt: false,
        peer_scheme: mldsa87,
        peer_commitment: commit,
    };
    let webpki_base = WebPkiTlsRawFrameSpec {
        primary: g_cat5,
        fallback: g_floor,
        cipher: cs,
        auth: auth_webpki,
        classical_ecdhe: false,
        kyber_draft: false,
        fips203_ek: true,
        hedged_rng: true,
        zero_rtt: false,
    };

    let raw_empty = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: Vec::new(),
    };
    let raw_bad_version = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: vec![9_u8; WEBPKI_TLS_PROFILE_ENCODED_BYTES],
    };
    let mut bad_bool_wire = webpki_product.encoding.clone();
    bad_bool_wire[160] = 2_u8;
    let raw_bad_bool = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: bad_bool_wire,
    };
    let raw_classical_group = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                primary: 0x001D,
                ..webpki_base
            },
        ),
    };
    let raw_bad_auth_code = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                auth: 0,
                ..webpki_base
            },
        ),
    };
    let raw_auth_mismatch = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                auth: auth_pinned,
                ..webpki_base
            },
        ),
    };
    let raw_non_cat5 = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                primary: g_floor,
                ..webpki_base
            },
        ),
    };
    let raw_classical_flag = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                classical_ecdhe: true,
                ..webpki_base
            },
        ),
    };
    let raw_kyber_flag = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                kyber_draft: true,
                ..webpki_base
            },
        ),
    };
    let raw_ek_flag = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                fips203_ek: false,
                ..webpki_base
            },
        ),
    };
    let raw_hedged_flag = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                hedged_rng: false,
                ..webpki_base
            },
        ),
    };
    let raw_zero_rtt_flag = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        encoding: encode_webpki_tls_spec(
            &webpki_schema,
            WebPkiTlsRawFrameSpec {
                zero_rtt: true,
                ..webpki_base
            },
        ),
    };
    let raw_bad_peer_scheme = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        encoding: encode_pinned_tls_spec(
            &pinned_schema,
            PinnedTlsRawFrameSpec {
                peer_scheme: SignatureSchemeId::Ed25519.wire_code(),
                ..pinned_base
            },
        ),
    };
    let raw_zero_peer_commit = TlsProfileDescriptor {
        form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        encoding: encode_pinned_tls_spec(
            &pinned_schema,
            PinnedTlsRawFrameSpec {
                peer_commitment: [0_u8; BYTES64_IDENTIFIER_BYTES],
                ..pinned_base
            },
        ),
    };

    let pinned_receipt =
        build_tls_profile_descriptor_receipt_params(TlsProfileDescriptorReceiptParamsOverrides {
            accepted_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        });
    let webpki_receipt =
        build_tls_profile_descriptor_receipt_params(TlsProfileDescriptorReceiptParamsOverrides {
            accepted_form: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        });

    // Act
    let mismatch_err = pinned_product.decode_receipt(webpki_receipt);
    let empty_err = raw_empty.decode_receipt(webpki_receipt);
    let bad_ver_err = raw_bad_version.decode_receipt(webpki_receipt);
    let codec_err = raw_bad_bool.decode_receipt(webpki_receipt);
    let group_code_err = raw_classical_group.decode_receipt(webpki_receipt);
    let auth_code_err = raw_bad_auth_code.decode_receipt(webpki_receipt);
    let auth_mismatch_err = raw_auth_mismatch.decode_receipt(webpki_receipt);
    let non_cat5_err = raw_non_cat5.decode_receipt(webpki_receipt);
    let classical_err = raw_classical_flag.decode_receipt(webpki_receipt);
    let kyber_err = raw_kyber_flag.decode_receipt(webpki_receipt);
    let ek_err = raw_ek_flag.decode_receipt(webpki_receipt);
    let hedged_err = raw_hedged_flag.decode_receipt(webpki_receipt);
    let zero_rtt_err = raw_zero_rtt_flag.decode_receipt(webpki_receipt);
    let peer_scheme_err = raw_bad_peer_scheme.decode_receipt(pinned_receipt);
    let zero_peer_err = raw_zero_peer_commit.decode_receipt(pinned_receipt);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(KeyCommitmentError::TlsProfileDescriptorFormMismatch {
            expected_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(empty_err, Err(KeyCommitmentError::EmptyProductEncoding));
    assert_eq!(
        bad_ver_err,
        Err(KeyCommitmentError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        codec_err,
        Err(KeyCommitmentError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 4,
                kind: FieldKind::Bool,
            }
        ))
    );
    assert_eq!(
        group_code_err,
        Err(KeyCommitmentError::UnknownU16WireCode {
            domain: KeyCommitmentDomain::TlsKeyExchangeGroup,
            wire_code: 0x001D,
        })
    );
    assert_eq!(
        auth_code_err,
        Err(KeyCommitmentError::UnknownU8WireCode {
            domain: KeyCommitmentDomain::TlsPeerAuthenticationMode,
            wire_code: 0,
        })
    );
    assert_eq!(
        auth_mismatch_err,
        Err(KeyCommitmentError::TlsPeerAuthenticationModeMismatch {
            expected_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
            actual_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
        })
    );
    assert_eq!(
        non_cat5_err,
        Err(KeyCommitmentError::NonCategory5PrimaryTlsGroup {
            actual_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
        })
    );
    assert_eq!(
        classical_err,
        Err(KeyCommitmentError::ClassicalOnlyEcdheEnabled)
    );
    assert_eq!(kyber_err, Err(KeyCommitmentError::KyberDraftEnabled));
    assert_eq!(ek_err, Err(KeyCommitmentError::Fips203EkValidationDisabled));
    assert_eq!(
        hedged_err,
        Err(KeyCommitmentError::HedgedEncapsulationRngDisabled)
    );
    assert_eq!(
        zero_rtt_err,
        Err(KeyCommitmentError::ZeroRttEarlyDataEnabled)
    );
    assert_eq!(
        peer_scheme_err,
        Err(KeyCommitmentError::NonMlDsa87PinnedTlsPeerScheme {
            actual_scheme: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        zero_peer_err,
        Err(KeyCommitmentError::ZeroPinnedTlsPeerKeyCommitment)
    );
    assert_eq!(
        pinned_product.decode_receipt(pinned_receipt),
        Ok(pinned_view)
    );
    assert_eq!(
        webpki_product.decode_receipt(webpki_receipt),
        Ok(webpki_view)
    );
} // tls_profile_descriptor_decode_receipt_enforces_wire_codes_hygiene_and_pinned_peer_rules
