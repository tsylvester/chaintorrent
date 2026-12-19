//! Unit tests for `SwarmObjectTarget` construction, receipt validation, and metadata projections.

#![allow(clippy::expect_used)]

use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParamsOverrides, DeploymentIdentityError,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParamsOverrides,
    arb_malformed_deployment_id, arb_malformed_parameter_set_digest, build_deployment_id,
    build_deployment_id_receipt_params, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_receipt_params, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleRootParamsOverrides, MerkleCodecKind, MerkleCommitmentError,
    arb_malformed_merkle_root_product, build_decode_merkle_root_params,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout,
    DecodePieceGeometryReceiptParamsOverrides, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
    MalformedPieceGeometryStrategyParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryError, PieceGeometryForm, PieceGeometryProductOverrides,
    PieceGeometryViewOverrides, PieceGroupSizeConstructorParamsOverrides,
    PieceSizeConstructorParamsOverrides, arb_malformed_piece_geometry_product,
    build_addressable_extent, build_decode_piece_geometry_receipt_params,
    build_malformed_piece_geometry_strategy_params, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_group_size,
    build_piece_size,
};

use super::{
    MAX_TRANSPORT_PIECE_PAYLOAD_BYTES, SwarmObjectIdentity, SwarmObjectTarget,
    SwarmObjectTargetConstructorParamsOverrides, SwarmObjectTargetOverrides,
    TransportDeclarationError, TransportObjectKind, TransportObjectTargetFormOverrides,
    ValidateSwarmObjectTargetParamsOverrides, build_swarm_object_target,
    build_swarm_object_target_constructor_params, build_transport_object_target_form,
    build_validate_swarm_object_target_params,
};

fn deterministic_runner(seed_byte: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    )
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-TARGET-FORM-MISMATCH, BRANCH-TARGET-IDENTITY-KIND-MISMATCH
/// Contract: SwarmObjectTarget refuses mismatched validate_receipt accepted_form and refuses mismatched (form.object_kind, identity) pairs on try_new.
/// Arrange: a valid DeploymentCiphertext target paired with a HeaderSidecar accepted_form, and constructor params pairing HeaderSidecar form with RootScopedCiphertext identity.
/// Act: invoke SwarmObjectTarget::validate_receipt and SwarmObjectTarget::try_new.
/// Assert: validate_receipt returns Err(TargetFormMismatch) and try_new returns Err(ObjectIdentityKindMismatch).
#[test]
fn swarm_object_target_refuses_mismatched_receipt_form_and_identity_kind() {
    // Arrange
    let target = build_swarm_object_target(Default::default());
    let wrong_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let mismatched_identity_params =
        build_swarm_object_target_constructor_params(SwarmObjectTargetConstructorParamsOverrides {
            form: Some(wrong_form),
            identity: Some(SwarmObjectIdentity::RootScopedCiphertext),
            ..Default::default()
        });

    // Act
    let form_mismatch = target.validate_receipt(build_validate_swarm_object_target_params(
        ValidateSwarmObjectTargetParamsOverrides {
            accepted_form: Some(wrong_form),
        },
    ));
    let identity_mismatch = SwarmObjectTarget::try_new(mismatched_identity_params);

    // Assert
    assert_eq!(
        form_mismatch,
        Err(TransportDeclarationError::TargetFormMismatch {
            expected_form: wrong_form,
            actual_form: target.form(),
        })
    );
    assert_eq!(
        identity_mismatch,
        Err(TransportDeclarationError::ObjectIdentityKindMismatch {
            expected_kind: TransportObjectKind::HeaderSidecar,
            actual_kind: TransportObjectKind::RootScopedCiphertext,
        })
    );
} // swarm_object_target_refuses_mismatched_receipt_form_and_identity_kind

/// Covers: SW-01@v3, EC-02@v3, BRANCH-TARGET-IDENTITY-PRODUCT-REFUSAL, BRANCH-TARGET-MERKLE-ROOT-REFUSAL, BRANCH-TARGET-GEOMETRY-DECODE-REFUSAL
/// Contract: SwarmObjectTarget::try_new delegates DeploymentId, ParameterSetDigest, MerkleRootProduct, and PieceGeometryProduct conformance to protocol_products and propagates refusals intact with downcastable Error::source.
/// Arrange: malformed DeploymentId, ParameterSetDigest, MerkleRootProduct, and PieceGeometryProduct instances generated from protocol_products malformed-encoding generators.
/// Act: invoke SwarmObjectTarget::try_new with each malformed product wrapper.
/// Assert: each call returns the matching upstream error arm and Error::source downcasts to the underlying protocol_products error.
#[test]
fn swarm_object_target_propagates_malformed_identity_merkle_root_and_geometry_product_refusals() {
    // Arrange
    let mut runner = deterministic_runner(0x19);
    let sidecar_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        ..Default::default()
    });
    let bad_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
        .expect("malformed deployment_id strategy builds value tree")
        .current();
    let expected_dep_err = bad_dep
        .decode_receipt(build_deployment_id_receipt_params(
            DeploymentIdReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed deployment_id fails receipt decode");
    let bad_param =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
            .expect("malformed parameter_set_digest strategy builds value tree")
            .current();
    let expected_param_err = bad_param
        .decode_receipt(build_parameter_set_digest_receipt_params(
            ParameterSetDigestReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed parameter_set_digest fails receipt decode");
    let bad_root = arb_malformed_merkle_root_product(sidecar_form.merkle_root_form())
        .new_tree(&mut runner)
        .expect("malformed merkle_root strategy builds value tree")
        .current();
    let expected_root_err = bad_root
        .decode_receipt(build_decode_merkle_root_params(
            DecodeMerkleRootParamsOverrides {
                accepted_form: Some(sidecar_form.merkle_root_form()),
            },
        ))
        .expect_err("malformed merkle_root fails receipt decode");
    let bad_geom =
        arb_malformed_piece_geometry_product(build_malformed_piece_geometry_strategy_params(
            MalformedPieceGeometryStrategyParamsOverrides {
                form: Some(sidecar_form.geometry_form),
            },
        ))
        .new_tree(&mut runner)
        .expect("malformed piece_geometry strategy builds value tree")
        .current();
    let expected_geom_err = bad_geom
        .decode_receipt(build_decode_piece_geometry_receipt_params(
            DecodePieceGeometryReceiptParamsOverrides {
                accepted_form: Some(sidecar_form.geometry_form),
            },
        ))
        .expect_err("malformed piece_geometry fails receipt decode");

    // Act
    let dep_err = SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: Some(sidecar_form),
            identity: Some(SwarmObjectIdentity::HeaderSidecar {
                deployment_id: bad_dep,
                parameter_set_digest: build_parameter_set_digest(Default::default()),
            }),
            ..Default::default()
        },
    ))
    .expect_err("malformed deployment_id refuses target construction");
    let param_err = SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: Some(sidecar_form),
            identity: Some(SwarmObjectIdentity::HeaderSidecar {
                deployment_id: build_deployment_id(Default::default()),
                parameter_set_digest: bad_param,
            }),
            ..Default::default()
        },
    ))
    .expect_err("malformed parameter_set_digest refuses target construction");
    let root_err = SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: Some(sidecar_form),
            object_root: Some(bad_root),
            ..Default::default()
        },
    ))
    .expect_err("malformed merkle_root refuses target construction");
    let geom_err = SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: Some(sidecar_form),
            piece_geometry: Some(bad_geom),
            ..Default::default()
        },
    ))
    .expect_err("malformed piece_geometry refuses target construction");

    // Assert
    assert_eq!(
        dep_err,
        TransportDeclarationError::DeploymentIdentity(expected_dep_err.clone())
    );
    assert_eq!(
        dep_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&expected_dep_err)
    );
    assert_eq!(
        param_err,
        TransportDeclarationError::DeploymentIdentity(expected_param_err.clone())
    );
    assert_eq!(
        param_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&expected_param_err)
    );
    assert_eq!(
        root_err,
        TransportDeclarationError::MerkleCommitment(expected_root_err.clone())
    );
    assert_eq!(
        root_err
            .source()
            .and_then(|s| s.downcast_ref::<MerkleCommitmentError>()),
        Some(&expected_root_err)
    );
    assert_eq!(
        geom_err,
        TransportDeclarationError::PieceGeometry(expected_geom_err.clone())
    );
    assert_eq!(
        geom_err
            .source()
            .and_then(|s| s.downcast_ref::<PieceGeometryError>()),
        Some(&expected_geom_err)
    );
} // swarm_object_target_propagates_malformed_identity_merkle_root_and_geometry_product_refusals

/// Covers: SW-01@v3, SW-06@v2, BRANCH-TARGET-EXTENT-EXCEEDS-U64, BRANCH-TARGET-PIECE-SIZE-EXCEEDS-CEILING
/// Contract: SwarmObjectTarget::try_new refuses TwoFiftySix extents above u64::MAX and refuses piece widths exceeding MAX_TRANSPORT_PIECE_PAYLOAD_BYTES (16 MiB).
/// Arrange: a TwoFiftySix PieceGeometryProduct with total_bytes = u128::from(u64::MAX) + 1, and a PieceGeometryProduct with 32 MiB piece_size.
/// Act: invoke SwarmObjectTarget::try_new on both oversized geometry products.
/// Assert: returns Err(ExtentExceedsStreamingU64Ceiling) and Err(PieceSizeExceedsTransportCeiling).
#[test]
fn swarm_object_target_refuses_extents_above_u64_ceiling_and_oversized_piece_widths() {
    // Arrange
    let wide_geom_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let wide_target_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        geometry_form: Some(wide_geom_form),
        ..Default::default()
    });
    let over_u64_bytes = u128::from(u64::MAX)
        .checked_add(1_u128)
        .expect("u64::MAX plus one fits u128");
    let over_u64_geom = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(wide_geom_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                        bytes: Some(1_048_576),
                    })),
                    piece_group_size: Some(build_piece_group_size(
                        PieceGroupSizeConstructorParamsOverrides {
                            bytes: Some(1_048_576),
                        },
                    )),
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                            total_bytes: Some(over_u64_bytes),
                        },
                    )),
                },
            )),
        })),
    });
    let thirty_two_mib: u32 = 33_554_432;
    let oversized_piece_geom = build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(wide_geom_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
                        bytes: Some(thirty_two_mib),
                    })),
                    piece_group_size: Some(build_piece_group_size(
                        PieceGroupSizeConstructorParamsOverrides {
                            bytes: Some(thirty_two_mib),
                        },
                    )),
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                            total_bytes: Some(u128::from(thirty_two_mib)),
                        },
                    )),
                },
            )),
        })),
    });

    // Act
    let extent_res = SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: Some(wide_target_form),
            piece_geometry: Some(over_u64_geom),
            ..Default::default()
        },
    ));
    let piece_size_res = SwarmObjectTarget::try_new(build_swarm_object_target_constructor_params(
        SwarmObjectTargetConstructorParamsOverrides {
            form: Some(wide_target_form),
            piece_geometry: Some(oversized_piece_geom),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(
        extent_res,
        Err(
            TransportDeclarationError::ExtentExceedsStreamingU64Ceiling {
                total_bytes: over_u64_bytes,
            }
        )
    );
    assert_eq!(
        piece_size_res,
        Err(
            TransportDeclarationError::PieceSizeExceedsTransportCeiling {
                piece_size_bytes: thirty_two_mib,
                max_piece_payload_bytes: MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
            }
        )
    );
} // swarm_object_target_refuses_extents_above_u64_ceiling_and_oversized_piece_widths

/// Covers: SW-01@v3, EC-02@v3, BRANCH-TARGET-VALID
/// Contract: SwarmObjectTarget::try_new and validate_receipt admit DeploymentCiphertext, HeaderSidecar, and RootScopedCiphertext targets across CtMerkle512_4kV1 and Blake3Bao1k and expose exact accessors and views.
/// Arrange: valid DeploymentCiphertext, HeaderSidecar (Blake3Bao1k + EvmAbi), and RootScopedCiphertext targets from build_swarm_object_target.
/// Act: validate receipts on all three targets and inspect accessors.
/// Assert: deployment_id and parameter_set_digest views match each object_kind and metadata accessors match decoded geometry and root.
#[test]
fn swarm_object_target_admits_ciphertext_sidecar_and_root_scoped_targets_and_projects_views() {
    // Arrange
    let dep_target = build_swarm_object_target(Default::default());
    let sidecar_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::HeaderSidecar),
        commitment_scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
        ..Default::default()
    });
    let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(sidecar_form),
        ..Default::default()
    });
    let root_form = build_transport_object_target_form(TransportObjectTargetFormOverrides {
        object_kind: Some(TransportObjectKind::RootScopedCiphertext),
        ..Default::default()
    });
    let root_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(root_form),
        ..Default::default()
    });

    // Act
    let dep_view = dep_target
        .validate_receipt(build_validate_swarm_object_target_params(
            ValidateSwarmObjectTargetParamsOverrides {
                accepted_form: Some(dep_target.form()),
            },
        ))
        .expect("valid deployment ciphertext target validates cleanly");
    let sidecar_view = sidecar_target
        .validate_receipt(build_validate_swarm_object_target_params(
            ValidateSwarmObjectTargetParamsOverrides {
                accepted_form: Some(sidecar_form),
            },
        ))
        .expect("valid header sidecar target validates cleanly");
    let root_view = root_target
        .validate_receipt(build_validate_swarm_object_target_params(
            ValidateSwarmObjectTargetParamsOverrides {
                accepted_form: Some(root_form),
            },
        ))
        .expect("valid root-scoped ciphertext target validates cleanly");

    // Assert
    assert_eq!(
        dep_view.deployment_id,
        Some(build_deployment_id_view(Default::default()))
    );
    assert_eq!(dep_view.parameter_set_digest, None);
    assert_eq!(
        sidecar_view.deployment_id,
        Some(build_deployment_id_view(Default::default()))
    );
    assert_eq!(
        sidecar_view.parameter_set_digest,
        Some(build_parameter_set_digest_view(Default::default()))
    );
    assert_eq!(root_view.deployment_id, None);
    assert_eq!(root_view.parameter_set_digest, None);
    assert_eq!(sidecar_target.total_byte_length(), 32_768);
    assert_eq!(sidecar_target.piece_size_bytes(), MIN_PIECE_SIZE_BYTES);
    assert_eq!(sidecar_target.piece_count(), 2);
    assert_eq!(
        sidecar_target.object_root_product().form(),
        sidecar_form.merkle_root_form()
    );
} // swarm_object_target_admits_ciphertext_sidecar_and_root_scoped_targets_and_projects_views
