//! Internal `test-support` primitive product fixture helpers shared across [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, AlternativeDCapsuleMaterialViewOverrides,
    BonehBoyenBls12_381CapsuleMaterialViewOverrides, BonehBoyenBn254CapsuleMaterialViewOverrides,
    C12MpCapsuleMaterialViewOverrides, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParamsOverrides, CapsuleView, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyProductConstructorParamsOverrides, EncapsulatedKeyViewOverrides,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProductConstructorParamsOverrides,
    PieceGroupKeyViewOverrides, SidecarEntryFormDescriptor, SidecarEntryProduct,
    SidecarEntryProductConstructorParamsOverrides, SidecarEntryViewOverrides,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_alternative_d_capsule_material_view, build_boneh_boyen_bls12_381_capsule_material_view,
    build_boneh_boyen_bn254_capsule_material_view, build_c12_mp_capsule_material_view,
    build_capsule_product, build_encapsulated_key_product, build_encapsulated_key_view,
    build_piece_group_key_product, build_piece_group_key_view, build_sidecar_entry_product,
    build_sidecar_entry_view, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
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
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndex};

use crate::declaration::{
    KeyCustodyLifecycleMode, SidecarCapsuleCoinInput, SidecarEncapsulatedKeyInput,
    SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput,
};

pub(super) fn default_execution_idempotency_key() -> StageIdempotencyKey {
    build_execution_stage_idempotency_key(Default::default()).into_stage_idempotency_key()
}

pub(super) fn canonical_root_for_scheme(scheme_id: CommitmentSchemeId, fill: u8) -> MerkleRoot {
    let nz = fill.max(1);
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [nz; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            buf[..32].fill(nz);
            buf
        }
    };
    build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: Some(bytes),
    })
}

pub(super) fn build_dep_id(fill: u8) -> DeploymentId {
    let nz = fill.clamp(0x11, 0xDF);
    build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([nz; BYTES64_IDENTIFIER_BYTES]),
        })),
    })
}

pub(super) fn build_param_digest(fill: u8) -> ParameterSetDigest {
    let nz = fill.clamp(0x11, 0xDF);
    build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([nz; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    })
}

pub(super) fn build_capsule_view_for_form(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    fill: u8,
) -> CapsuleView {
    let nz = fill.max(1);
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

pub(super) fn build_capsule_for_form(
    credential_form: CredentialForm,
    parameter_set_digest: ParameterSetDigest,
    fill: u8,
) -> CapsuleProduct {
    build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::from_credential_form(credential_form)),
        view: Some(build_capsule_view_for_form(
            credential_form,
            parameter_set_digest,
            fill,
        )),
    })
}

pub(super) fn build_parameter_set_for_form(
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

pub(super) fn build_encapsulated_key_carrier(
    credential_form: CredentialForm,
    custody_mode: KeyCustodyLifecycleMode,
    parameter_set_digest: ParameterSetDigest,
    fill: u8,
) -> SidecarEncapsulatedKeyInput {
    let form = EncapsulatedKeyFormDescriptor::from_credential_form(credential_form);
    let key_len = form.key_byte_length();
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: key_len,
        }),
        secret_bytes: Some(vec![fill.max(1); key_len]),
    });
    let view = build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
        form_descriptor: Some(form),
        parameter_set_digest: Some(parameter_set_digest),
        key_material: Some(secret),
    });
    match custody_mode {
        KeyCustodyLifecycleMode::MultiUseInMemory => SidecarEncapsulatedKeyInput::MultiUseInMemory(
            build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            }),
        ),
        KeyCustodyLifecycleMode::SingleUseMoveOnly => {
            SidecarEncapsulatedKeyInput::SingleUseMoveOnly(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: Some(view),
                    },
                ),
            )
        }
    }
}

pub(super) fn build_piece_group_key_carrier(
    counter_layout: CounterLayout,
    custody_mode: KeyCustodyLifecycleMode,
    deployment_id: DeploymentId,
    group_index: GroupIndex,
    fill: u8,
) -> SidecarPieceGroupKeyInput {
    let form = PieceGroupKeyFormDescriptor::from_counter_layout(counter_layout);
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
        }),
        secret_bytes: Some(vec![fill.max(1); AES_256_PIECE_GROUP_KEY_BYTES]),
    });
    let view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        deployment_id: Some(deployment_id),
        group_index: Some(group_index),
        counter_layout: Some(counter_layout),
        key_material: Some(secret),
    });
    match custody_mode {
        KeyCustodyLifecycleMode::MultiUseInMemory => SidecarPieceGroupKeyInput::MultiUseInMemory(
            build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            }),
        ),
        KeyCustodyLifecycleMode::SingleUseMoveOnly => {
            SidecarPieceGroupKeyInput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            ))
        }
    }
}

pub(super) fn build_piece_group_key_output_carrier(
    counter_layout: CounterLayout,
    custody_mode: KeyCustodyLifecycleMode,
    deployment_id: DeploymentId,
    group_index: GroupIndex,
    fill: u8,
) -> SidecarPieceGroupKeyOutput {
    let form = PieceGroupKeyFormDescriptor::from_counter_layout(counter_layout);
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
        }),
        secret_bytes: Some(vec![fill.max(1); AES_256_PIECE_GROUP_KEY_BYTES]),
    });
    let view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        deployment_id: Some(deployment_id),
        group_index: Some(group_index),
        counter_layout: Some(counter_layout),
        key_material: Some(secret),
    });
    match custody_mode {
        KeyCustodyLifecycleMode::MultiUseInMemory => SidecarPieceGroupKeyOutput::MultiUseInMemory(
            build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            }),
        ),
        KeyCustodyLifecycleMode::SingleUseMoveOnly => {
            SidecarPieceGroupKeyOutput::SingleUseMoveOnly(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            ))
        }
    }
}

pub(super) fn build_single_use_capsule_coins(fill: u8) -> SidecarCapsuleCoinInput {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![fill.max(1); 16]),
    });
    SidecarCapsuleCoinInput::SingleUseEntropy(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(secret)),
        },
    ))
}

pub(super) fn build_sidecar_entry_for_params(
    entry_form: SidecarEntryFormDescriptor,
    counter_layout: CounterLayout,
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    group_index: GroupIndex,
    fill: u8,
) -> SidecarEntryProduct {
    let nz = fill.max(1);
    let capsule_view = build_capsule_view_for_form(
        entry_form.credential_form(),
        parameter_set_digest.clone(),
        nz,
    );
    let view = build_sidecar_entry_view(SidecarEntryViewOverrides {
        wrap_suite: Some(entry_form.wrap_suite()),
        counter_layout: Some(counter_layout),
        deployment_id: Some(deployment_id.clone()),
        group_index: Some(group_index),
        capsule: Some(capsule_view),
        wrapped_key_bytes: Some([nz; AES_256_PIECE_GROUP_KEY_BYTES]),
    });
    build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(entry_form),
        view: Some(view),
    })
}
