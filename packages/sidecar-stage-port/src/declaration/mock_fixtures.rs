//! Internal `test-support` fixture synthesis helpers shared across [`super::mock_products`], [`super::mock_proptest`], and [`super::mock_malformed`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, AlternativeDCapsuleMaterialViewOverrides,
    BonehBoyenBls12_381CapsuleMaterialViewOverrides, BonehBoyenBn254CapsuleMaterialViewOverrides,
    C12MpCapsuleMaterialViewOverrides, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParamsOverrides, CapsuleView, SidecarEntryFormDescriptor,
    SidecarEntryProduct, SidecarEntryProductConstructorParamsOverrides, SidecarEntryViewOverrides,
    build_alternative_d_capsule_material_view, build_boneh_boyen_bls12_381_capsule_material_view,
    build_boneh_boyen_bn254_capsule_material_view, build_c12_mp_capsule_material_view,
    build_capsule_product, build_sidecar_entry_product, build_sidecar_entry_view,
};
use protocol_products::credential_forms::{
    AlternativeDParameterSetMaterialViewOverrides,
    BonehBoyenBls12_381ParameterSetMaterialViewOverrides,
    BonehBoyenBn254ParameterSetMaterialViewOverrides, C12MpParameterSetMaterialViewOverrides,
    CredentialForm, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductConstructorParamsOverrides, ParameterSetView,
    build_alternative_d_parameter_set_material_view,
    build_boneh_boyen_bls12_381_parameter_set_material_view,
    build_boneh_boyen_bn254_parameter_set_material_view, build_c12_mp_parameter_set_material_view,
    build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdViewOverrides, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_deployment_id, build_deployment_id_view,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRoot,
    MerkleRootConstructorParamsOverrides, MerkleRootProductConstructorParamsOverrides,
    MerkleRootView, VERIFICATION_SECRET_BYTE_LENGTH, build_merkle_outboard_product,
    build_merkle_outboard_view, build_merkle_root, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout,
    GroupIndexConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_group_index, build_piece_geometry,
    build_piece_geometry_product, build_piece_geometry_view, build_piece_group_size,
    build_piece_size,
};

use super::interface::{
    HeaderSidecarBundleForm, HeaderSidecarBundleView, KeyedVerificationSidecarEntry,
    KeyedVerificationSidecarEntryConstructorParams, KeyedVerificationSidecarEntryView,
};

pub(super) const DEFAULT_WRAPPED_MASK_FILL: u8 = 0x9C;
pub(super) const DEFAULT_SIDECAR_ROOT_FILL: u8 = 0x6E;

pub(super) fn canonical_merkle_root_for_scheme(
    scheme_id: CommitmentSchemeId,
    fill: u8,
) -> MerkleRoot {
    let nz_fill = fill.max(1);
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [nz_fill; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            buf[..32].fill(nz_fill);
            buf
        }
    };
    build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: Some(bytes),
    })
}

pub(super) fn build_capsule_view_for_credential_form(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    fill_seed: u8,
) -> CapsuleView {
    let nz = fill_seed.max(1);
    match credential_form {
        CredentialForm::C12MpCat5Asset => CapsuleView::C12MpCat5Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                c_a_bytes: Some(vec![nz; 4_096]),
                c_u_bytes: Some(vec![(nz ^ 0x11).max(1); 128]),
            }),
        ),
        CredentialForm::C12MpCat3Asset => CapsuleView::C12MpCat3Asset(
            build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                c_a_bytes: Some(vec![nz; 4_096]),
                c_u_bytes: Some(vec![(nz ^ 0x11).max(1); 128]),
            }),
        ),
        CredentialForm::BonehBoyenBls12_381Asset => CapsuleView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_bls12_381_capsule_material_view(
                BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
                },
            ),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CapsuleView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_capsule_material_view(
                    BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                        parameter_set_digest: Some(parameter_set_digest),
                        ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
                    },
                ),
            )
        }
        CredentialForm::BonehBoyenBn254Asset => {
            CapsuleView::BonehBoyenBn254Asset(build_boneh_boyen_bn254_capsule_material_view(
                BonehBoyenBn254CapsuleMaterialViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..BonehBoyenBn254CapsuleMaterialViewOverrides::default()
                },
            ))
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            CapsuleView::BonehBoyenBn254Entitlement(build_boneh_boyen_bn254_capsule_material_view(
                BonehBoyenBn254CapsuleMaterialViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..BonehBoyenBn254CapsuleMaterialViewOverrides::default()
                },
            ))
        }
        CredentialForm::AlternativeDDualEntitlement => CapsuleView::AlternativeDDualEntitlement(
            build_alternative_d_capsule_material_view(AlternativeDCapsuleMaterialViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                c_a_bytes: Some(vec![nz; 4_096]),
                c_u_bytes: Some(vec![(nz ^ 0x11).max(1); 128]),
                ..AlternativeDCapsuleMaterialViewOverrides::default()
            }),
        ),
    }
}

pub(super) fn build_capsule_for_credential_form(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    fill_seed: u8,
) -> CapsuleProduct {
    let capsule_form = CapsuleFormDescriptor::from_credential_form(credential_form);
    let view =
        build_capsule_view_for_credential_form(credential_form, parameter_set_digest, fill_seed);
    build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(capsule_form),
        view: Some(view),
    })
}

pub(super) fn build_parameter_set_for_credential_form(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
) -> ParameterSetProduct {
    let form = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let view = match credential_form {
        CredentialForm::C12MpCat5Asset => ParameterSetView::C12MpCat5Asset(
            build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                ..C12MpParameterSetMaterialViewOverrides::default()
            }),
        ),
        CredentialForm::C12MpCat3Asset => ParameterSetView::C12MpCat3Asset(
            build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                ..C12MpParameterSetMaterialViewOverrides::default()
            }),
        ),
        CredentialForm::BonehBoyenBls12_381Asset => ParameterSetView::BonehBoyenBls12_381Asset(
            build_boneh_boyen_bls12_381_parameter_set_material_view(
                BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default()
                },
            ),
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ParameterSetView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_parameter_set_material_view(
                    BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                        parameter_set_digest: Some(parameter_set_digest),
                        ..BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default()
                    },
                ),
            )
        }
        CredentialForm::BonehBoyenBn254Asset => ParameterSetView::BonehBoyenBn254Asset(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..BonehBoyenBn254ParameterSetMaterialViewOverrides::default()
                },
            ),
        ),
        CredentialForm::BonehBoyenBn254Entitlement => ParameterSetView::BonehBoyenBn254Entitlement(
            build_boneh_boyen_bn254_parameter_set_material_view(
                BonehBoyenBn254ParameterSetMaterialViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..BonehBoyenBn254ParameterSetMaterialViewOverrides::default()
                },
            ),
        ),
        CredentialForm::AlternativeDDualEntitlement => {
            ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        parameter_set_digest: Some(parameter_set_digest),
                        ..AlternativeDParameterSetMaterialViewOverrides::default()
                    },
                ),
            )
        }
    };
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_contiguous_sidecar_entries(
    entry_form: SidecarEntryFormDescriptor,
    counter_layout: CounterLayout,
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    group_count: u64,
    fill_seed: u8,
) -> Vec<SidecarEntryProduct> {
    let mut entries = Vec::with_capacity(usize::try_from(group_count).unwrap_or(0));
    for idx in 0..group_count {
        let idx_byte = u8::try_from(idx & 0x7F).unwrap_or(1);
        let mask_byte = (fill_seed.wrapping_add(idx_byte)).max(1);
        let group_index =
            build_group_index(GroupIndexConstructorParamsOverrides { index: Some(idx) });
        let capsule_view = build_capsule_view_for_credential_form(
            entry_form.credential_form(),
            parameter_set_digest.clone(),
            mask_byte,
        );
        let entry_view = build_sidecar_entry_view(SidecarEntryViewOverrides {
            wrap_suite: Some(entry_form.wrap_suite()),
            counter_layout: Some(counter_layout),
            deployment_id: Some(deployment_id.clone()),
            group_index: Some(group_index),
            capsule: Some(capsule_view),
            wrapped_key_bytes: Some([mask_byte; AES_256_PIECE_GROUP_KEY_BYTES]),
        });
        entries.push(build_sidecar_entry_product(
            SidecarEntryProductConstructorParamsOverrides {
                form_descriptor: Some(entry_form),
                view: Some(entry_view),
            },
        ));
    }
    entries
}

pub(super) fn build_geometry_product_for_groups(
    geometry_form: PieceGeometryForm,
    group_bytes: u32,
    group_count: u64,
) -> PieceGeometryProduct {
    let total_bytes = u128::from(group_bytes) * u128::from(group_count);
    let geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(MIN_PIECE_SIZE_BYTES),
        })),
        piece_group_size: Some(build_piece_group_size(
            PieceGroupSizeConstructorParamsOverrides {
                bytes: Some(group_bytes),
            },
        )),
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: Some(geometry_form.counter_layout()),
                total_bytes: Some(total_bytes),
            },
        )),
    });
    build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(geometry_form),
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(geom),
        })),
    })
}

pub(super) fn build_sidecar_outboard_for_merkle_len(
    form: HeaderSidecarBundleForm,
    root: MerkleRoot,
    total_byte_length: u64,
    fill_byte: u8,
) -> MerkleOutboardProduct {
    let expected_outboard_len = form
        .deployment_commitment_scheme
        .expected_outboard_byte_length(total_byte_length)
        .unwrap_or(8);
    let mut outboard_bytes = vec![fill_byte.max(1); expected_outboard_len];
    outboard_bytes[..8].copy_from_slice(&total_byte_length.to_le_bytes());
    build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
        form: Some(form.sidecar_outboard_form()),
        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
            scheme_id: Some(form.deployment_commitment_scheme),
            disclosure_mode: Some(None),
            root: Some(root),
            total_byte_length: Some(total_byte_length),
            outboard_bytes: Some(outboard_bytes),
        })),
    })
}

pub(super) fn build_aligned_bundle_view_for_form(
    form: HeaderSidecarBundleForm,
    group_bytes: u32,
    group_count: u64,
    seed_byte: u8,
) -> HeaderSidecarBundleView {
    let nz = seed_byte.clamp(0x12, 0xDF);
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([nz; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([nz ^ 0x19; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let piece_geometry =
        build_geometry_product_for_groups(form.piece_geometry_form, group_bytes, group_count);
    let entries = build_contiguous_sidecar_entries(
        form.entry_form,
        form.counter_layout(),
        &deployment_id,
        &parameter_set_digest,
        group_count,
        nz,
    );
    let keyed_verification_entry = if form.requires_keyed_verification_entry() {
        Some(
            KeyedVerificationSidecarEntry::try_new(
                KeyedVerificationSidecarEntryConstructorParams {
                    form: form.entry_form,
                    view: KeyedVerificationSidecarEntryView {
                        deployment_id: deployment_id.clone(),
                        parameter_set_digest: parameter_set_digest.clone(),
                        wrap_suite: form.wrap_suite(),
                        capsule: build_capsule_for_credential_form(
                            form.credential_form(),
                            parameter_set_digest.clone(),
                            nz ^ 0x05,
                        ),
                        wrapped_verification_secret_bytes: [nz; VERIFICATION_SECRET_BYTE_LENGTH],
                    },
                },
            )
            .expect("aligned KeyedVerificationSidecarEntry builds validly"),
        )
    } else {
        None
    };
    let root_val = canonical_merkle_root_for_scheme(form.deployment_commitment_scheme, nz ^ 0x3A);
    let sidecar_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form.sidecar_root_form()),
        view: Some(MerkleRootView::Sidecar {
            scheme_id: form.deployment_commitment_scheme,
            root: root_val,
        }),
    });
    let dummy_outboard = build_sidecar_outboard_for_merkle_len(form, root_val, 149, nz);
    let mut draft_view = HeaderSidecarBundleView {
        deployment_id,
        parameter_set_digest,
        piece_geometry,
        entries,
        keyed_verification_entry,
        sidecar_root,
        sidecar_outboard: dummy_outboard,
    };
    let canonical_bytes = draft_view
        .encode_canonical_merkle_bytes(form)
        .expect("aligned HeaderSidecarBundleView encodes canonical Merkle bytes");
    let merkle_len_u64 =
        u64::try_from(canonical_bytes.len()).expect("canonical Merkle byte length fits u64");
    draft_view.sidecar_outboard =
        build_sidecar_outboard_for_merkle_len(form, root_val, merkle_len_u64, nz);
    draft_view
}

pub(super) use super::mock_gate_fixtures::build_aligned_gate_fixture_context;
