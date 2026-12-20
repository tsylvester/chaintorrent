//! Internal `test-support` operation-level aligned input/output builders and single-use descriptor projections for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, SidecarEntryFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyViewOverrides,
    build_wrapped_piece_group_key_product, build_wrapped_piece_group_key_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParamsOverrides,
    MerkleVerificationSecretViewOverrides, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH, build_merkle_root_product,
    build_merkle_verification_secret_product, build_merkle_verification_secret_view,
};
use protocol_products::piece_geometry::{
    GroupIndexConstructorParamsOverrides, GroupIndexForm, GroupIndexProduct,
    GroupIndexProductOverrides, GroupIndexViewOverrides, MIN_PIECE_SIZE_BYTES, build_group_index,
    build_group_index_product, build_group_index_view,
};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    SidecarBuildPlanParams, SidecarBuildSourceMode, SidecarCapsuleDerivationMode,
    SidecarDeploymentIdentityInput, SidecarPieceGroupKeySlotForm, SidecarStagePlanParams,
    SidecarUnwrapPlanParams, SidecarUnwrapSourceKind, SidecarWrapPlanParams,
};
use crate::derivation_context::{
    DerivationContext, DerivationContextForm, DerivationContextOverrides, DerivationRole,
    build_derivation_context,
};
use crate::port::{
    BuildHeaderSidecarInput, SidecarBuildSourceInput, SidecarEncapsulateGroupBuildInput,
    SidecarKeyedVerificationBuildInput, SidecarStageInput, SidecarUnwrapSourceInput,
    UnwrapPieceGroupKeyInput, WrapPieceGroupKeyInput,
};

use super::interface::{
    SidecarStageCallParams, SidecarStageCallPayload, SidecarStageInvocationEnvelope,
};
use super::interface_contract::SidecarStageCallCase;
use super::mock_fixtures::{
    build_capsule_for_form, build_dep_id, build_encapsulated_key_carrier, build_param_digest,
    build_parameter_set_for_form, build_piece_group_key_carrier, build_sidecar_entry_for_params,
    build_single_use_capsule_coins, canonical_root_for_scheme, default_execution_idempotency_key,
};
use super::mock_fixtures_bundle::{
    build_geometry_product, build_iv_for_layout, build_keyed_verification_entry,
    build_statement_for_params, group_index_form_from_wire, piece_geometry_form_from_parts,
};
use super::mock_fixtures_validate::build_aligned_validate_input;

pub(super) fn build_aligned_wrap_input(
    plan: SidecarWrapPlanParams,
    group_index_raw: u64,
    seed: u8,
) -> WrapPieceGroupKeyInput {
    let dep = build_dep_id(seed);
    let digest = build_param_digest(seed ^ 0x13);
    let g_idx = build_group_index(GroupIndexConstructorParamsOverrides {
        index: Some(group_index_raw),
    });
    let wrap_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: plan.authority_posture,
        credential_form: plan.credential_form,
        wrap_suite: plan.wrap_suite,
        counter_layout: plan.counter_layout,
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
    };
    WrapPieceGroupKeyInput {
        wrap_context: build_derivation_context(DerivationContextOverrides {
            form: Some(wrap_form),
            scope: None,
        }),
        encapsulated_key: build_encapsulated_key_carrier(
            plan.credential_form,
            plan.encapsulated_key_custody,
            digest.clone(),
            seed ^ 0x21,
        ),
        piece_group_key: build_piece_group_key_carrier(
            plan.counter_layout,
            plan.piece_group_key_custody,
            dep.clone(),
            g_idx,
            seed ^ 0x31,
        ),
        deployment_id: dep,
        parameter_set_digest: digest.clone(),
        group_index: build_group_index_product(GroupIndexProductOverrides {
            form: Some(GroupIndexForm::EvmAbi),
            view: Some(build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(g_idx),
            })),
        }),
        capsule: build_capsule_for_form(plan.credential_form, digest, seed ^ 0x41),
    }
}

pub(super) fn build_aligned_unwrap_input(
    plan: SidecarUnwrapPlanParams,
    group_index_raw: u64,
    seed: u8,
) -> UnwrapPieceGroupKeyInput {
    let dep = build_dep_id(seed);
    let digest = build_param_digest(seed ^ 0x17);
    let g_idx = build_group_index(GroupIndexConstructorParamsOverrides {
        index: Some(group_index_raw),
    });
    let wrap_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: plan.authority_posture,
        credential_form: plan.credential_form,
        wrap_suite: plan.wrap_suite,
        counter_layout: plan.counter_layout,
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
    };
    let entry_form = SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
        .expect("valid SidecarUnwrapPlanParams resolves SidecarEntryFormDescriptor");
    let unwrap_source = match plan.unwrap_source_kind {
        SidecarUnwrapSourceKind::SidecarEntry => {
            SidecarUnwrapSourceInput::SidecarEntry(build_sidecar_entry_for_params(
                entry_form,
                plan.counter_layout,
                &dep,
                &digest,
                g_idx,
                seed ^ 0x51,
            ))
        }
        SidecarUnwrapSourceKind::StandaloneWrappedKey => {
            let wf =
                WrappedPieceGroupKeyFormDescriptor::resolve(plan.wrap_suite, plan.counter_layout);
            let wrapped_key = build_wrapped_piece_group_key_product(
                WrappedPieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(wf),
                    view: Some(build_wrapped_piece_group_key_view(
                        WrappedPieceGroupKeyViewOverrides {
                            wrap_suite: Some(plan.wrap_suite),
                            counter_layout: Some(plan.counter_layout),
                            deployment_id: Some(dep.clone()),
                            parameter_set_digest: Some(digest.clone()),
                            group_index: Some(g_idx),
                            wrapped_key_bytes: Some(
                                [(seed ^ 0x51).max(1); AES_256_PIECE_GROUP_KEY_BYTES],
                            ),
                        },
                    )),
                },
            );
            SidecarUnwrapSourceInput::StandaloneWrappedKey {
                wrapped_key,
                credential_form: plan.credential_form,
            }
        }
    };
    UnwrapPieceGroupKeyInput {
        wrap_context: build_derivation_context(DerivationContextOverrides {
            form: Some(wrap_form),
            scope: None,
        }),
        encapsulated_key: build_encapsulated_key_carrier(
            plan.credential_form,
            plan.encapsulated_key_custody,
            digest.clone(),
            seed ^ 0x25,
        ),
        unwrap_source,
        deployment_id: dep,
        parameter_set_digest: digest,
        group_index: build_group_index_product(GroupIndexProductOverrides {
            form: Some(GroupIndexForm::EvmAbi),
            view: Some(build_group_index_view(GroupIndexViewOverrides {
                group_index: Some(g_idx),
            })),
        }),
    }
}

pub(super) struct BuildInputFixtureOptions {
    pub(super) piece_bytes: u32,
    pub(super) group_bytes: u32,
    pub(super) group_count: u64,
    pub(super) single_use_deployment_id: bool,
    pub(super) attach_single_use_coins: bool,
    pub(super) seed: u8,
}

pub(super) fn build_aligned_build_input(
    plan: SidecarBuildPlanParams,
    options: BuildInputFixtureOptions,
) -> BuildHeaderSidecarInput {
    let dep = build_dep_id(options.seed);
    let digest = build_param_digest(options.seed ^ 0x1B);
    let (_, statement) = build_statement_for_params(
        plan.credential_form,
        plan.wrap_suite,
        plan.deployment_commitment_scheme,
        options.seed ^ 0x09,
    );
    let geometry_form = piece_geometry_form_from_parts(
        plan.geometry_wire_encoding,
        plan.counter_layout,
        plan.extent_wire_width,
    );
    let group_index_form = group_index_form_from_wire(plan.geometry_wire_encoding);
    let piece_geometry = build_geometry_product(
        geometry_form,
        options.piece_bytes,
        options.group_bytes,
        options.group_count,
    );
    let ciphertext_root_val =
        canonical_root_for_scheme(plan.deployment_commitment_scheme, options.seed ^ 0x45);
    let ciphertext_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: plan.deployment_commitment_scheme,
            codec_kind: plan.merkle_codec_kind,
        }),
        view: Some(MerkleRootView::Ciphertext {
            scheme_id: plan.deployment_commitment_scheme,
            root: ciphertext_root_val,
        }),
    });
    let (pt_form, pt_view) = match plan.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => (
            MerkleRootForm::PlaintextPublic {
                codec_kind: plan.merkle_codec_kind,
            },
            MerkleRootView::PlaintextPublic {
                root: canonical_root_for_scheme(
                    CommitmentSchemeId::CtMerkle512_4kV1,
                    options.seed ^ 0x4B,
                ),
            },
        ),
        PlaintextRootDisclosureMode::Keyed => (
            MerkleRootForm::PlaintextKeyed {
                scheme_id: plan.deployment_commitment_scheme,
                codec_kind: plan.merkle_codec_kind,
            },
            MerkleRootView::PlaintextKeyed {
                scheme_id: plan.deployment_commitment_scheme,
                root: canonical_root_for_scheme(
                    plan.deployment_commitment_scheme,
                    options.seed ^ 0x4D,
                ),
            },
        ),
        PlaintextRootDisclosureMode::Absent => (
            MerkleRootForm::PlaintextAbsent {
                codec_kind: plan.merkle_codec_kind,
            },
            MerkleRootView::PlaintextAbsent,
        ),
    };
    let plaintext_commitment: MerkleRootProduct =
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(pt_form),
            view: Some(pt_view),
        });
    let wrap_context_form = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture: plan.authority_posture,
        credential_form: plan.credential_form,
        wrap_suite: plan.wrap_suite,
        counter_layout: plan.counter_layout,
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
    };
    let kem_role = match plan.capsule_derivation_mode {
        SidecarCapsuleDerivationMode::PublisherCapsuleCoins => {
            DerivationRole::PublisherCapsuleCoins
        }
        SidecarCapsuleDerivationMode::KemEncapsulation => DerivationRole::KemEncapsulation,
    };
    let kem_context_form = DerivationContextForm::ParameterSetGroup {
        role: kem_role,
        authority_posture: plan.authority_posture,
        credential_form: plan.credential_form,
        wrap_suite: plan.wrap_suite,
        counter_layout: plan.counter_layout,
        deployment_commitment_scheme: plan.deployment_commitment_scheme,
        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
    };
    let entry_form = SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite)
        .expect("valid SidecarBuildPlanParams resolves SidecarEntryFormDescriptor");
    let make_verif_secret = || -> MerkleVerificationSecretProduct {
        build_merkle_verification_secret_product(
            MerkleVerificationSecretProductConstructorParamsOverrides {
                form: Some(MerkleVerificationSecretForm {
                    scheme_id: plan.deployment_commitment_scheme,
                    codec_kind: plan.merkle_codec_kind,
                }),
                view: Some(build_merkle_verification_secret_view(
                    MerkleVerificationSecretViewOverrides {
                        scheme_id: Some(plan.deployment_commitment_scheme),
                        verification_secret: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                                }),
                                secret_bytes: Some(vec![
                                    (options.seed ^ 0x55).max(1);
                                    VERIFICATION_SECRET_BYTE_LENGTH
                                ]),
                            },
                        )),
                    },
                )),
            },
        )
    };
    let build_source = match plan.build_source_mode {
        SidecarBuildSourceMode::EncapsulateAndWrap => {
            let mut groups = Vec::new();
            for idx in 0..options.group_count {
                let g_idx =
                    build_group_index(GroupIndexConstructorParamsOverrides { index: Some(idx) });
                let fill = options
                    .seed
                    .wrapping_add(u8::try_from(idx & 0x3F).unwrap_or(1))
                    .max(1);
                let wrap_ctx: DerivationContext =
                    build_derivation_context(DerivationContextOverrides {
                        form: Some(wrap_context_form),
                        scope: None,
                    });
                let kem_ctx: DerivationContext =
                    build_derivation_context(DerivationContextOverrides {
                        form: Some(kem_context_form),
                        scope: None,
                    });
                let g_prod: GroupIndexProduct =
                    build_group_index_product(GroupIndexProductOverrides {
                        form: Some(group_index_form),
                        view: Some(build_group_index_view(GroupIndexViewOverrides {
                            group_index: Some(g_idx),
                        })),
                    });
                groups.push(SidecarEncapsulateGroupBuildInput {
                    group_index: g_prod,
                    wrap_context: wrap_ctx,
                    kem_encapsulation_context: kem_ctx,
                    piece_group_key: build_piece_group_key_carrier(
                        plan.counter_layout,
                        plan.piece_group_key_custody,
                        dep.clone(),
                        g_idx,
                        fill,
                    ),
                    capsule_coins: if options.attach_single_use_coins {
                        Some(build_single_use_capsule_coins(fill ^ 0x22))
                    } else {
                        None
                    },
                });
            }
            let keyed_verification =
                if plan.plaintext_disclosure_mode == PlaintextRootDisclosureMode::Keyed {
                    Some(SidecarKeyedVerificationBuildInput {
                        verification_secret: make_verif_secret(),
                        capsule_coins: if options.attach_single_use_coins {
                            Some(build_single_use_capsule_coins(options.seed ^ 0x67))
                        } else {
                            None
                        },
                    })
                } else {
                    None
                };
            SidecarBuildSourceInput::EncapsulateAndWrap {
                wrap_context_form,
                kem_encapsulation_context_form: kem_context_form,
                group_index_form,
                piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                    counter_layout: plan.counter_layout,
                    custody_mode: plan.piece_group_key_custody,
                },
                groups,
                keyed_verification,
            }
        }
        SidecarBuildSourceMode::PreWrappedEntries => {
            let mut entries = Vec::new();
            for idx in 0..options.group_count {
                let g_idx =
                    build_group_index(GroupIndexConstructorParamsOverrides { index: Some(idx) });
                let fill = options
                    .seed
                    .wrapping_add(u8::try_from(idx & 0x3F).unwrap_or(1))
                    .max(1);
                entries.push(build_sidecar_entry_for_params(
                    entry_form,
                    plan.counter_layout,
                    &dep,
                    &digest,
                    g_idx,
                    fill,
                ));
            }
            let (keyed_verification_entry, keyed_verification_secret) =
                if plan.plaintext_disclosure_mode == PlaintextRootDisclosureMode::Keyed {
                    (
                        Some(build_keyed_verification_entry(
                            entry_form,
                            &dep,
                            &digest,
                            options.seed ^ 0x61,
                        )),
                        Some(make_verif_secret()),
                    )
                } else {
                    (None, None)
                };
            SidecarBuildSourceInput::PreWrappedEntries {
                wrap_context_form,
                kem_encapsulation_context_form: None,
                group_index_form,
                entry_form,
                entries,
                keyed_verification_entry,
                keyed_verification_secret,
            }
        }
    };
    let deployment_id = if options.single_use_deployment_id {
        SidecarDeploymentIdentityInput::SingleUseMoveOnly(build_single_use_deployment_id(
            SingleUseDeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([options.seed.clamp(0x11, 0xDF); BYTES64_IDENTIFIER_BYTES]),
                })),
            },
        ))
    } else {
        SidecarDeploymentIdentityInput::MultiUseInMemory(dep)
    };
    BuildHeaderSidecarInput {
        compatibility_statement: statement,
        deployment_id,
        parameter_set: build_parameter_set_for_form(plan.credential_form, digest),
        piece_geometry,
        initialization_vector: build_iv_for_layout(plan.counter_layout, options.seed ^ 0x29),
        ciphertext_root,
        plaintext_commitment,
        build_source,
    }
}

pub(super) fn build_aligned_call_case_for_params(
    params: SidecarStageCallParams,
    group_bytes: u32,
    group_count: u64,
    seed: u8,
) -> SidecarStageCallCase {
    let input = match params.plan_params {
        SidecarStagePlanParams::WrapPieceGroupKey(plan) => {
            SidecarStageInput::WrapPieceGroupKey(build_aligned_wrap_input(plan, 0, seed))
        }
        SidecarStagePlanParams::UnwrapPieceGroupKey(plan) => {
            SidecarStageInput::UnwrapPieceGroupKey(build_aligned_unwrap_input(plan, 0, seed))
        }
        SidecarStagePlanParams::BuildHeaderSidecar(plan) => {
            SidecarStageInput::BuildHeaderSidecar(build_aligned_build_input(
                plan,
                BuildInputFixtureOptions {
                    piece_bytes: MIN_PIECE_SIZE_BYTES,
                    group_bytes,
                    group_count,
                    single_use_deployment_id: false,
                    attach_single_use_coins: false,
                    seed,
                },
            ))
        }
        SidecarStagePlanParams::ValidateManifestAndSidecar(plan) => {
            SidecarStageInput::ValidateManifestAndSidecar(build_aligned_validate_input(
                plan,
                MIN_PIECE_SIZE_BYTES,
                group_bytes,
                group_count,
                0,
                seed,
            ))
        }
    };
    let input_form = input.received_input_form();
    let expected_output_form = params
        .plan_params
        .resolve_output_form(input_form)
        .expect("aligned fixture satisfies SidecarStagePlanParams::resolve_output_form");
    SidecarStageCallCase {
        params,
        payload: SidecarStageCallPayload {
            idempotency_key: default_execution_idempotency_key(),
            envelope: SidecarStageInvocationEnvelope::Fresh(Box::new(input)),
        },
        expected_output_form,
    }
}
