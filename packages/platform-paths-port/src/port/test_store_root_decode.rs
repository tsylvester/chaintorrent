//! Unit tests covering `StoreRootDirectoryProduct::decode_receipt` refusal branches and seeded `proptest` valid/malformed conformance in [`super`].

use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdentityDomain, DeploymentIdentityError, PrincipalIdFormDescriptor,
};

use crate::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsDeclarationDomain, PlatformPathsDeclarationError, PrincipalPermissionScope,
    StoreRootFormDescriptor, StoreRootFormDescriptorParamsOverrides, StoreRootKind,
    StoreRootSlotSpecConstructorParamsOverrides, build_store_root_form_descriptor_params,
    build_store_root_slot_spec,
};

use super::mock_malformed::{
    RawStoreRootFrameParams, encode_raw_store_root_frame, raw_store_root_product,
};
use super::{
    MAX_STORE_ROOT_V1_ENCODED_BYTES, PlatformPathsPortProductError,
    PlatformPathsProductEncodingVersion, STORE_ROOT_V1_HEADER_BYTES, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParamsOverrides, StoreRootReceiptParamsOverrides,
    arb_malformed_store_root_directory_product, arb_store_root_directory_product,
    build_store_root_directory_product, build_store_root_directory_product_constructor_params,
    build_store_root_receipt_params,
};

const STORE_ROOT_SEED: [u8; 32] = [0x5A_u8; 32];

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-DECODE-FORM-MISMATCH, BRANCH-STORE-ROOT-DECODE-EMPTY-OR-OVERSIZED-ENCODING, BRANCH-STORE-ROOT-DECODE-UNSUPPORTED-VERSION-OR-TRUNCATED-HEADER, BRANCH-STORE-ROOT-DECODE-HEADER-FIELD-REFUSAL, BRANCH-STORE-ROOT-DECODE-PAYLOAD-LENGTH-OR-UTF8-REFUSAL, BRANCH-STORE-ROOT-DECODE-INHERITED-FORM-MISMATCH, BRANCH-STORE-ROOT-DECODE-PATH-VALIDATION-REFUSAL
/// Contract: StoreRootDirectoryProduct::decode_receipt fails closed across outer form mismatch, empty/oversized buffer, unsupported version, truncated header, bad header wire codes/bounds, payload length/UTF-8 mismatch, inherited principal/descriptor mismatch, and corrupt path payloads.
/// Arrange: crafted StoreRootDirectoryProduct fixtures covering every single decode_receipt refusal branch.
/// Act: invoke decode_receipt on each crafted product.
/// Assert: every fixture returns the exact expected PlatformPathsPortProductError variant and fields.
#[test]
fn store_root_decode_receipt_refuses_every_malformed_and_inheritance_violation() {
    // Arrange
    let accepted = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::Config),
            spec: Some(build_store_root_slot_spec(
                StoreRootSlotSpecConstructorParamsOverrides {
                    path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
                    max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
                },
            )),
        },
    ));
    let other_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::Temporary),
            spec: Some(accepted.slot_spec()),
        },
    ));
    let receipt = build_store_root_receipt_params(StoreRootReceiptParamsOverrides {
        accepted_form: Some(accepted),
        expected_holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
    });
    let v1 = PlatformPathsProductEncodingVersion::V1.wire_code();
    let root = StoreRootKind::Config.wire_code();
    let principal = PrincipalIdFormDescriptor::EvmBytes20.wire_code();
    let syntax = PathSyntaxKind::PosixAbsolute.wire_code();
    let scope = PrincipalPermissionScope::HolderUserExclusive.wire_code();

    let cases: [(_, PlatformPathsPortProductError); 15] = [
        (
            build_store_root_directory_product(
                StoreRootDirectoryProductConstructorParamsOverrides {
                    form_descriptor: Some(other_form),
                    view: None,
                },
            ),
            PlatformPathsPortProductError::StoreRootFormMismatch {
                expected_form: accepted,
                actual_form: other_form,
            },
        ),
        (
            raw_store_root_product(accepted, Vec::new()),
            PlatformPathsPortProductError::EmptyProductEncoding,
        ),
        (
            raw_store_root_product(
                accepted,
                vec![v1; MAX_STORE_ROOT_V1_ENCODED_BYTES.saturating_add(1)],
            ),
            PlatformPathsPortProductError::ProductEncodingExceedsMaximum {
                actual_bytes: MAX_STORE_ROOT_V1_ENCODED_BYTES.saturating_add(1),
                max_bytes: MAX_STORE_ROOT_V1_ENCODED_BYTES,
            },
        ),
        (
            raw_store_root_product(accepted, vec![7_u8, root]),
            PlatformPathsPortProductError::UnsupportedProductEncodingVersion { wire_code: 7_u8 },
        ),
        (
            raw_store_root_product(accepted, vec![v1, root, principal, syntax]),
            PlatformPathsPortProductError::TruncatedStoreRootHeader {
                actual_bytes: 4,
                min_header_bytes: STORE_ROOT_V1_HEADER_BYTES,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: 99_u8,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 2,
                    payload: b"/a",
                }),
            ),
            PlatformPathsPortProductError::Declaration(
                PlatformPathsDeclarationError::UnknownWireCode {
                    domain: PlatformPathsDeclarationDomain::StoreRootKind,
                    wire_code: 99_u8,
                },
            ),
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: 0_u8,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 2,
                    payload: b"/a",
                }),
            ),
            PlatformPathsPortProductError::DeploymentIdentity(
                DeploymentIdentityError::UnknownWireCode {
                    domain: DeploymentIdentityDomain::PrincipalIdForm,
                    wire_code: 0_u8,
                },
            ),
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: 4_u16,
                    declared_path_bytes: 2,
                    payload: b"/a",
                }),
            ),
            PlatformPathsPortProductError::Declaration(
                PlatformPathsDeclarationError::PathBytesOutOfBounds {
                    max_path_bytes: 4,
                    min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                    max_allowed: MAX_STORE_ROOT_PATH_BYTES,
                },
            ),
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 5,
                    payload: b"/a",
                }),
            ),
            PlatformPathsPortProductError::StoreRootPayloadLengthMismatch {
                declared_path_bytes: 5,
                actual_payload_bytes: 2,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 2,
                    payload: &[0xFF_u8, 0xFE_u8],
                }),
            ),
            PlatformPathsPortProductError::InvalidStoreRootUtf8 {
                store_root_kind: StoreRootKind::Config,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: PrincipalIdFormDescriptor::ProtocolBytes64.wire_code(),
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 2,
                    payload: b"/a",
                }),
            ),
            PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
                store_root_kind: StoreRootKind::Config,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                decoded_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: StoreRootKind::Temporary.wire_code(),
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 2,
                    payload: b"/a",
                }),
            ),
            PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
                expected_form: accepted,
                decoded_form: other_form,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 0,
                    payload: b"",
                }),
            ),
            PlatformPathsPortProductError::EmptyStoreRootPath {
                store_root_kind: StoreRootKind::Config,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 17,
                    payload: b"/abcdefghijklmnop",
                }),
            ),
            PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
                store_root_kind: StoreRootKind::Config,
                actual_bytes: 17,
                max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
            },
        ),
        (
            raw_store_root_product(
                accepted,
                encode_raw_store_root_frame(RawStoreRootFrameParams {
                    version_wire: v1,
                    root_wire: root,
                    principal_wire: principal,
                    syntax_wire: syntax,
                    scope_wire: scope,
                    max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
                    declared_path_bytes: 6,
                    payload: b"/ct/..",
                }),
            ),
            PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
                store_root_kind: StoreRootKind::Config,
                expected_syntax: PathSyntaxKind::PosixAbsolute,
            },
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(product, _)| product.decode_receipt(receipt))
        .collect();

    // Assert
    for (outcome, (_, expected)) in actual.into_iter().zip(cases) {
        assert_eq!(outcome, Err(expected));
    }
} // store_root_decode_receipt_refuses_every_malformed_and_inheritance_violation

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-ENCODE-VALID, BRANCH-STORE-ROOT-DECODE-VALID, BRANCH-STORE-ROOT-DECODE-EMPTY-OR-OVERSIZED-ENCODING, BRANCH-STORE-ROOT-DECODE-UNSUPPORTED-VERSION-OR-TRUNCATED-HEADER, BRANCH-STORE-ROOT-DECODE-HEADER-FIELD-REFUSAL, BRANCH-STORE-ROOT-DECODE-PAYLOAD-LENGTH-OR-UTF8-REFUSAL, BRANCH-STORE-ROOT-DECODE-INHERITED-FORM-MISMATCH, BRANCH-STORE-ROOT-DECODE-PATH-VALIDATION-REFUSAL
/// Contract: every arb_store_root_directory_product sample decodes and re-encodes identically under its matching principal form, and every arb_malformed_store_root_directory_product sample is refused by decode_receipt.
/// Arrange: deterministic seeded TestRunner over arb_store_root_directory_product and arb_malformed_store_root_directory_product for both POSIX and Windows forms.
/// Act: run bounded proptest generation across valid and malformed store-root generators.
/// Assert: every valid sample round-trips identically and every malformed sample returns Err.
#[test]
fn seeded_store_root_proptest_valid_and_malformed_generators_conform()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let config = Config {
        cases: 24,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &STORE_ROOT_SEED),
    );
    let posix_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::PlaintextCas),
            spec: Some(build_store_root_slot_spec(
                StoreRootSlotSpecConstructorParamsOverrides {
                    path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
                    max_path_bytes: Some(256),
                },
            )),
        },
    ));
    let windows_form = StoreRootFormDescriptor::for_kind(build_store_root_form_descriptor_params(
        StoreRootFormDescriptorParamsOverrides {
            store_root_kind: Some(StoreRootKind::CiphertextStore),
            spec: Some(build_store_root_slot_spec(
                StoreRootSlotSpecConstructorParamsOverrides {
                    path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                    permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                    max_path_bytes: Some(256),
                },
            )),
        },
    ));

    // Act
    let valid_run = runner.run(&arb_store_root_directory_product(), |product| {
        let form = product.form_descriptor();
        let decoded = product
            .decode_receipt(build_store_root_receipt_params(
                StoreRootReceiptParamsOverrides {
                    accepted_form: Some(form),
                    expected_holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                },
            ))
            .or_else(|_| {
                product.decode_receipt(build_store_root_receipt_params(
                    StoreRootReceiptParamsOverrides {
                        accepted_form: Some(form),
                        expected_holder_principal_form: Some(
                            PrincipalIdFormDescriptor::ProtocolBytes64,
                        ),
                    },
                ))
            })
            .map_err(|err| proptest::test_runner::TestCaseError::fail(err.to_string()))?;
        let reencoded = StoreRootDirectoryProduct::try_new(
            build_store_root_directory_product_constructor_params(
                StoreRootDirectoryProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(decoded),
                },
            ),
        )
        .map_err(|err| proptest::test_runner::TestCaseError::fail(err.to_string()))?;
        assert_eq!(reencoded, product);
        Ok(())
    });
    let mut malformed_runs = Vec::new();
    for (form, principal) in [
        (posix_form, PrincipalIdFormDescriptor::EvmBytes20),
        (windows_form, PrincipalIdFormDescriptor::ProtocolBytes64),
    ] {
        malformed_runs.push(runner.run(
            &arb_malformed_store_root_directory_product(form, principal),
            |malformed| {
                let decoded = malformed.decode_receipt(build_store_root_receipt_params(
                    StoreRootReceiptParamsOverrides {
                        accepted_form: Some(form),
                        expected_holder_principal_form: Some(principal),
                    },
                ));
                assert!(decoded.is_err());
                Ok(())
            },
        ));
    }

    // Assert
    valid_run.map_err(|err| format!("valid store root proptest failed: {err}"))?;
    for run in malformed_runs {
        run.map_err(|err| format!("malformed store root proptest failed: {err}"))?;
    }
    Ok(())
} // seeded_store_root_proptest_valid_and_malformed_generators_conform
