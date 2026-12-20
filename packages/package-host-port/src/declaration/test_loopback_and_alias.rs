//! Unit tests covering [`LoopbackRegistryProduct`] for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    LoopbackHttpMethod, LoopbackInboundRequestView, LoopbackOutboundResponseView,
    LoopbackRegistryFormDescriptor, LoopbackRegistryProduct, LoopbackRegistryRoute,
    LoopbackRegistryView, MAX_LOOPBACK_REGISTRY_ENCODED_BYTES, MAX_TARBALL_RESPONSE_BYTES,
    PackageHostAuthorityScope, PackageHostDeclarationError, PackageHostDomain,
    PackageHostEncodingVersion, PackageNamespaceIdentifier,
};
use super::mock::{
    DecodeLoopbackRegistryParamsOverrides, LoopbackInboundRequestViewOverrides,
    LoopbackRegistryProductConstructorParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PortablePackumentProductConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, RawLoopbackRequestParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_decode_loopback_registry_params,
    build_loopback_inbound_request_view, build_loopback_registry_product_constructor_params,
    build_package_alias_key, build_package_integrity_digest, build_package_name,
    build_portable_packument_product, build_pre_parse_request_ceiling,
    build_raw_loopback_request_params,
};

/// Covers: XA-01, XA-02, PR-01, BRANCH-LOOPBACK-PRODUCT-RAW-REQUEST-PRE-PARSE-OR-LINE-REFUSAL, BRANCH-LOOPBACK-PRODUCT-ENCODE-VALIDATION-REFUSAL, BRANCH-LOOPBACK-PRODUCT-ENCODE-VALID, BRANCH-LOOPBACK-PRODUCT-DECODE-VERSION-OR-FRAME-REFUSAL, BRANCH-LOOPBACK-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL, BRANCH-LOOPBACK-PRODUCT-DECODE-VALID
/// Contract: LoopbackRegistryProduct enforces pre-parse ceilings ahead of HTTP/UTF-8 parsing, refuses non-read-only verbs and malformed frames, and round-trips all valid inbound/outbound arms.
/// Arrange: invalid raw requests (wrong form, empty, oversized, bad UTF-8, lowercase method, PUT verb, bad route), invalid views, valid views, and corrupted wire frames.
/// Act: invoke try_from_raw_request, try_new, form_descriptor, and decode_receipt.
/// Assert: exact error variants on every refusal and exact view equality on valid inbound and outbound arms.
#[test]
fn loopback_registry_product_enforces_raw_request_and_receipt_invariants() {
    // Arrange
    let outbound_form = LoopbackRegistryFormDescriptor::OutboundResponse {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
    };
    let min_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(256),
        });
    let inbound_form = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: min_ceiling,
    };
    let oversized_non_utf8 = [0xFF_u8; 257];
    let packument = build_portable_packument_product(
        PortablePackumentProductConstructorParamsOverrides::default(),
    );
    let raw_head = b"HEAD /@chaintorrent%2fexample-pkg HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let expected_pack_view =
        LoopbackRegistryView::OutboundResponse(LoopbackOutboundResponseView::PackumentServed {
            package_name: build_package_name(PackageNameConstructorParamsOverrides::default()),
            packument: packument.clone(),
        });
    let expected_tarball_view =
        LoopbackRegistryView::OutboundResponse(LoopbackOutboundResponseView::TarballServed {
            alias_key: build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default()),
            asset_root: build_ct_merkle_512_root(
                CtMerkle512RootConstructorParamsOverrides::default(),
            ),
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            integrity: build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            ),
            tarball_bytes: b"tgz-payload".to_vec(),
        });

    // Act
    let inbound_product =
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            raw_head,
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        ))
        .expect("valid HEAD packument request");
    let pack_resp =
        LoopbackRegistryProduct::try_new(build_loopback_registry_product_constructor_params(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(outbound_form),
                view: Some(expected_pack_view.clone()),
            },
        ))
        .expect("valid PackumentServed");
    let tarball_resp =
        LoopbackRegistryProduct::try_new(build_loopback_registry_product_constructor_params(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(outbound_form),
                view: Some(expected_tarball_view.clone()),
            },
        ))
        .expect("valid TarballServed");

    // Assert
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            b"GET /-/ping HTTP/1.1\r\n\r\n",
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(outbound_form),
            },
        )),
        Err(PackageHostDeclarationError::ViewDoesNotMatchForm)
    );
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            &[],
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::EmptyRawRequest)
    );
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            &oversized_non_utf8,
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        )),
        Err(
            PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                actual_bytes: 257,
                ceiling_bytes: 256,
            }
        )
    );
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            &[0xFF_u8, 0xFE_u8],
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::MalformedHttpRequestLine)
    );
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            b"get /-/ping HTTP/1.1\r\n\r\n",
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::MalformedHttpRequestLine)
    );
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            b"PUT /lodash HTTP/1.1\r\n\r\n",
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::UnknownIdentifierName {
            domain: PackageHostDomain::HttpMethod,
            unrecognized_name: "put".to_owned(),
        })
    );
    assert_eq!(
        LoopbackRegistryProduct::try_from_raw_request(build_raw_loopback_request_params(
            b"GET /../escape HTTP/1.1\r\n\r\n",
            RawLoopbackRequestParamsOverrides {
                form_descriptor: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute { byte_length: 10 })
    );

    assert_eq!(
        LoopbackRegistryProduct::try_new(build_loopback_registry_product_constructor_params(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(inbound_form),
                view: Some(LoopbackRegistryView::InboundRequest(
                    build_loopback_inbound_request_view(LoopbackInboundRequestViewOverrides {
                        raw_byte_length: Some(257),
                        ..LoopbackInboundRequestViewOverrides::default()
                    }),
                )),
            },
        )),
        Err(
            PackageHostDeclarationError::RawRequestExceedsPreParseCeiling {
                actual_bytes: 257,
                ceiling_bytes: 256,
            }
        )
    );
    assert_eq!(
        LoopbackRegistryProduct::try_new(build_loopback_registry_product_constructor_params(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(outbound_form),
                view: Some(LoopbackRegistryView::OutboundResponse(
                    LoopbackOutboundResponseView::PackumentServed {
                        package_name: build_package_name(PackageNameConstructorParamsOverrides {
                            name: Some("different-pkg".to_owned()),
                        }),
                        packument,
                    },
                )),
            },
        )),
        Err(PackageHostDeclarationError::ViewDoesNotMatchForm)
    );
    assert_eq!(
        LoopbackRegistryProduct::try_new(build_loopback_registry_product_constructor_params(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(outbound_form),
                view: Some(LoopbackRegistryView::OutboundResponse(
                    LoopbackOutboundResponseView::TarballServed {
                        alias_key: build_package_alias_key(
                            ValidatedPackageAliasKeyParamsOverrides::default(),
                        ),
                        asset_root: build_ct_merkle_512_root(
                            CtMerkle512RootConstructorParamsOverrides::default(),
                        ),
                        deployment_id: build_deployment_id(
                            DeploymentIdConstructorParamsOverrides::default(),
                        ),
                        integrity: build_package_integrity_digest(
                            PackageIntegrityDigestConstructorParamsOverrides::default(),
                        ),
                        tarball_bytes: Vec::new(),
                    },
                )),
            },
        )),
        Err(PackageHostDeclarationError::InvalidTarballPayloadLength {
            actual_bytes: 0,
            max_bytes: MAX_TARBALL_RESPONSE_BYTES,
        })
    );

    assert_eq!(inbound_product.form_descriptor(), inbound_form);
    assert_eq!(
        inbound_product.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(inbound_form),
            },
        )),
        Ok(LoopbackRegistryView::InboundRequest(
            LoopbackInboundRequestView {
                method: LoopbackHttpMethod::Head,
                route: LoopbackRegistryRoute::Packument {
                    package_name: build_package_name(
                        PackageNameConstructorParamsOverrides::default(),
                    ),
                },
                raw_byte_length: u32::try_from(raw_head.len()).expect("fits u32"),
            }
        ))
    );
    assert_eq!(
        pack_resp.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(outbound_form),
            },
        )),
        Ok(expected_pack_view)
    );
    assert_eq!(
        tarball_resp.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(outbound_form),
            },
        )),
        Ok(expected_tarball_view)
    );

    assert_eq!(
        inbound_product.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(outbound_form),
            },
        )),
        Err(PackageHostDeclarationError::FormDescriptorMismatch)
    );
    let empty_prod = LoopbackRegistryProduct {
        form_descriptor: inbound_form,
        canonical_bytes: Vec::new(),
    };
    assert_eq!(
        empty_prod.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::EmptyProductEncoding)
    );
    let bad_ver_prod = LoopbackRegistryProduct {
        form_descriptor: inbound_form,
        canonical_bytes: vec![2_u8, 1_u8],
    };
    assert_eq!(
        bad_ver_prod.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    let over_prod = LoopbackRegistryProduct {
        form_descriptor: inbound_form,
        canonical_bytes: vec![
            PackageHostEncodingVersion::V1.wire_code();
            MAX_LOOPBACK_REGISTRY_ENCODED_BYTES + 1
        ],
    };
    assert_eq!(
        over_prod.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: MAX_LOOPBACK_REGISTRY_ENCODED_BYTES + 1,
            max_bytes: MAX_LOOPBACK_REGISTRY_ENCODED_BYTES,
        })
    );
    let mut trailing = inbound_product.canonical_bytes.clone();
    trailing.push(0xAA_u8);
    let trailing_prod = LoopbackRegistryProduct {
        form_descriptor: inbound_form,
        canonical_bytes: trailing,
    };
    assert_eq!(
        trailing_prod.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::MalformedCanonicalFrame)
    );
    let zero_len_frame = LoopbackRegistryProduct {
        form_descriptor: inbound_form,
        canonical_bytes: vec![
            PackageHostEncodingVersion::V1.wire_code(),
            1_u8,
            1_u8,
            1_u8,
            0_u8,
            0_u8,
            0_u8,
            0_u8,
        ],
    };
    assert_eq!(
        zero_len_frame.decode_receipt(build_decode_loopback_registry_params(
            DecodeLoopbackRegistryParamsOverrides {
                accepted_form: Some(inbound_form),
            },
        )),
        Err(PackageHostDeclarationError::EmptyRawRequest)
    );
} // loopback_registry_product_enforces_raw_request_and_receipt_invariants
