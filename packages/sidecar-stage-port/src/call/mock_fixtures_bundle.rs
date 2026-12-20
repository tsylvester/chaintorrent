//! Internal `test-support` compatibility-statement, geometry, IV, keyed-verification, and header-sidecar bundle fixture builders for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, SidecarEntryFormDescriptor, SidecarEntryProduct,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementCommonContextOverrides,
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, CompatibilityStatementView,
    PairingCollaboratorBindingViewOverrides, PairingCompatibilityStatementViewOverrides,
    PayloadCipherIv, PayloadCipherIvOverrides, PurePostQuantumCompatibilityStatementViewOverrides,
    SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
    SuiteTargetGroupEncodingIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_pairing_collaborator_binding_view,
    build_pairing_compatibility_statement_view, build_payload_cipher_iv,
    build_pure_post_quantum_compatibility_statement_view,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, ParameterSetFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentId, DeploymentIdFormDescriptor,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRoot,
    MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    MerkleVerificationSecretForm, MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH, build_merkle_outboard_product, build_merkle_outboard_view,
    build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth, GroupIndexForm,
    PieceGeometryConstructorParamsOverrides, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides, PieceGeometryWireEncoding,
    PieceGroupSizeConstructorParamsOverrides, PieceSizeConstructorParamsOverrides,
    build_addressable_extent, build_piece_geometry, build_piece_geometry_product,
    build_piece_geometry_view, build_piece_group_size, build_piece_size,
};

use crate::declaration::{
    HeaderSidecarBundle, HeaderSidecarBundleConstructorParams, HeaderSidecarBundleForm,
    HeaderSidecarBundleView, KeyCustodyLifecycleMode, KeyedVerificationSidecarEntry,
    KeyedVerificationSidecarEntryConstructorParams, KeyedVerificationSidecarEntryView,
    SidecarBuildInputForm, SidecarBuildSourceMode, SidecarBuildSourceSlotForm,
    SidecarCapsuleDerivationMode, SidecarKeySlotForm, SidecarPieceGroupKeySlotForm,
    SidecarReleaseAdmissionPolicy, SidecarStageInputForm, SidecarStagePlanParams,
    SidecarUnwrapInputForm, SidecarUnwrapSourceKind, SidecarUnwrapSourceSlotForm,
    SidecarValidateInputForm, SidecarValidationTargetScope, SidecarVerificationCarrierForm,
    SidecarWrapInputForm,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::mock_fixtures::build_capsule_for_form;

pub(super) const fn piece_geometry_form_from_parts(
    wire_encoding: PieceGeometryWireEncoding,
    counter_layout: CounterLayout,
    extent_width: ExtentWireWidth,
) -> PieceGeometryForm {
    match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => PieceGeometryForm::FieldFrame {
            counter_layout,
            extent_width,
        },
        PieceGeometryWireEncoding::EvmAbi => PieceGeometryForm::EvmAbi {
            counter_layout,
            extent_width,
        },
    }
}

pub(super) const fn group_index_form_from_wire(
    wire_encoding: PieceGeometryWireEncoding,
) -> GroupIndexForm {
    match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => GroupIndexForm::FieldFrame,
        PieceGeometryWireEncoding::EvmAbi => GroupIndexForm::EvmAbi,
    }
}

pub(super) fn build_statement_for_params(
    credential_form: CredentialForm,
    wrap_suite: SidecarWrapSuiteIdentifier,
    commitment_scheme: CommitmentSchemeId,
    suite_fill: u8,
) -> (CompatibilitySuiteId, CompatibilityStatementProduct) {
    let capability = credential_form.capability_choice();
    let stmt_form = CompatibilityStatementFormDescriptor::from_capability_choice(capability);
    let suite_id = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([suite_fill.clamp(0x20, 0xDF); BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    });
    let suite_kdf = match wrap_suite {
        SidecarWrapSuiteIdentifier::Kmac256OptionH1 => SuiteKdfIdentifier::Kmac256,
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical => SuiteKdfIdentifier::Blake3Keyed,
    };
    let chain_forms = if capability.uses_lattice_algebra() {
        SuiteChainFormsIdentifier::ChainPq
    } else {
        SuiteChainFormsIdentifier::Evm
    };
    let common = build_compatibility_statement_common_context(
        CompatibilityStatementCommonContextOverrides {
            suite_id: Some(suite_id.clone()),
            credential_form: Some(credential_form),
            kdf: Some(suite_kdf),
            commitment_scheme: Some(commitment_scheme),
            chain_forms: Some(chain_forms),
            ..CompatibilityStatementCommonContextOverrides::default()
        },
    );
    let stmt_view = match stmt_form {
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice => {
            CompatibilityStatementView::PurePostQuantumLattice(
                build_pure_post_quantum_compatibility_statement_view(
                    PurePostQuantumCompatibilityStatementViewOverrides {
                        common: Some(common),
                    },
                ),
            )
        }
        CompatibilityStatementFormDescriptor::HybridDualCombiner => {
            CompatibilityStatementView::HybridDualCombiner(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(common),
                        pairing_collaborators: Some(build_pairing_collaborator_binding_view(
                            PairingCollaboratorBindingViewOverrides {
                                hash_to_scalar: Some(SuiteHashToScalarIdentifier::CShake256Wide),
                                target_group_encoding: Some(
                                    SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                                ),
                            },
                        )),
                    },
                ),
            )
        }
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => {
            let tg = if capability == AlgebraicCapabilityChoice::Bn254 {
                SuiteTargetGroupEncodingIdentifier::Bn254Eip197
            } else {
                SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537
            };
            CompatibilityStatementView::ClassicalPairingLaunch(
                build_pairing_compatibility_statement_view(
                    PairingCompatibilityStatementViewOverrides {
                        common: Some(common),
                        pairing_collaborators: Some(build_pairing_collaborator_binding_view(
                            PairingCollaboratorBindingViewOverrides {
                                hash_to_scalar: Some(SuiteHashToScalarIdentifier::Keccak256),
                                target_group_encoding: Some(tg),
                            },
                        )),
                    },
                ),
            )
        }
    };
    let statement =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(stmt_form),
            view: Some(stmt_view),
        });
    (suite_id, statement)
}

pub(super) fn build_geometry_product(
    geometry_form: PieceGeometryForm,
    piece_bytes: u32,
    group_bytes: u32,
    group_count: u64,
) -> PieceGeometryProduct {
    let total_bytes = u128::from(group_bytes)
        .checked_mul(u128::from(group_count))
        .expect("test fixture total_bytes does not overflow u128");
    let geom = build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: Some(build_piece_size(PieceSizeConstructorParamsOverrides {
            bytes: Some(piece_bytes),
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

pub(super) fn build_iv_for_layout(counter_layout: CounterLayout, fill: u8) -> PayloadCipherIv {
    let width = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    build_payload_cipher_iv(PayloadCipherIvOverrides {
        counter_layout: Some(counter_layout),
        bytes: Some(vec![fill.max(1); width]),
    })
}

pub(super) fn build_keyed_verification_entry(
    entry_form: SidecarEntryFormDescriptor,
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    fill: u8,
) -> KeyedVerificationSidecarEntry {
    let nz = fill.max(1);
    KeyedVerificationSidecarEntry::try_new(KeyedVerificationSidecarEntryConstructorParams {
        form: entry_form,
        view: KeyedVerificationSidecarEntryView {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            wrap_suite: entry_form.wrap_suite(),
            capsule: build_capsule_for_form(
                entry_form.credential_form(),
                parameter_set_digest.clone(),
                nz,
            ),
            wrapped_verification_secret_bytes: [nz; VERIFICATION_SECRET_BYTE_LENGTH],
        },
    })
    .expect("aligned KeyedVerificationSidecarEntry builds validly")
}

pub(super) struct AlignedBundleFixtureParams<'a> {
    pub(super) form: HeaderSidecarBundleForm,
    pub(super) deployment_id: &'a DeploymentId,
    pub(super) parameter_set_digest: &'a ParameterSetDigest,
    pub(super) piece_geometry: PieceGeometryProduct,
    pub(super) entries: Vec<SidecarEntryProduct>,
    pub(super) keyed_verification_entry: Option<KeyedVerificationSidecarEntry>,
    pub(super) sidecar_root_val: MerkleRoot,
    pub(super) fill: u8,
}

pub(super) fn build_aligned_bundle_product(
    params: AlignedBundleFixtureParams<'_>,
) -> HeaderSidecarBundle {
    let AlignedBundleFixtureParams {
        form,
        deployment_id,
        parameter_set_digest,
        piece_geometry,
        entries,
        keyed_verification_entry,
        sidecar_root_val,
        fill,
    } = params;
    let sidecar_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form.sidecar_root_form()),
        view: Some(MerkleRootView::Sidecar {
            scheme_id: form.deployment_commitment_scheme,
            root: sidecar_root_val,
        }),
    });
    let make_outboard = |total_len: u64| -> MerkleOutboardProduct {
        let expected_len = form
            .deployment_commitment_scheme
            .expected_outboard_byte_length(total_len)
            .unwrap_or(8);
        let mut bytes = vec![fill.max(1); expected_len];
        bytes[..8].copy_from_slice(&total_len.to_le_bytes());
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(MerkleOutboardForm::Sidecar {
                scheme_id: form.deployment_commitment_scheme,
                codec_kind: form.merkle_codec_kind,
            }),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                scheme_id: Some(form.deployment_commitment_scheme),
                disclosure_mode: Some(None),
                root: Some(sidecar_root_val),
                total_byte_length: Some(total_len),
                outboard_bytes: Some(bytes),
            })),
        })
    };
    let mut view = HeaderSidecarBundleView {
        deployment_id: deployment_id.clone(),
        parameter_set_digest: parameter_set_digest.clone(),
        piece_geometry,
        entries,
        keyed_verification_entry,
        sidecar_root,
        sidecar_outboard: make_outboard(149),
    };
    let canonical = view
        .encode_canonical_merkle_bytes(form)
        .expect("aligned HeaderSidecarBundleView encodes canonical Merkle bytes");
    let merkle_len = u64::try_from(canonical.len()).expect("canonical Merkle length fits u64");
    view.sidecar_outboard = make_outboard(merkle_len);
    HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams { form, view })
        .expect("aligned HeaderSidecarBundle builds validly")
}

pub(super) fn synthesized_input_form_for_plan(
    plan_params: SidecarStagePlanParams,
) -> Option<SidecarStageInputForm> {
    match plan_params {
        SidecarStagePlanParams::WrapPieceGroupKey(plan) => Some(
            SidecarStageInputForm::WrapPieceGroupKey(SidecarWrapInputForm {
                wrap_context_form: DerivationContextForm::ParameterSetGroup {
                    role: DerivationRole::SidecarKeyWrap,
                    authority_posture: plan.authority_posture,
                    credential_form: plan.credential_form,
                    wrap_suite: plan.wrap_suite,
                    counter_layout: plan.counter_layout,
                    deployment_commitment_scheme: plan.deployment_commitment_scheme,
                    plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                },
                encapsulated_key_slot: SidecarKeySlotForm {
                    credential_form: plan.credential_form,
                    custody_mode: plan.encapsulated_key_custody,
                },
                piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                    counter_layout: plan.counter_layout,
                    custody_mode: plan.piece_group_key_custody,
                },
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                group_index_form: GroupIndexForm::EvmAbi,
                capsule_form: CapsuleFormDescriptor::from_credential_form(plan.credential_form),
            }),
        ),
        SidecarStagePlanParams::UnwrapPieceGroupKey(plan) => {
            let entry_form =
                SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite).ok()?;
            let unwrap_source_slot = match plan.unwrap_source_kind {
                SidecarUnwrapSourceKind::SidecarEntry => {
                    SidecarUnwrapSourceSlotForm::SidecarEntry(entry_form)
                }
                SidecarUnwrapSourceKind::StandaloneWrappedKey => {
                    SidecarUnwrapSourceSlotForm::StandaloneWrappedKey {
                        wrapped_key_form: WrappedPieceGroupKeyFormDescriptor::resolve(
                            plan.wrap_suite,
                            plan.counter_layout,
                        ),
                        credential_form: plan.credential_form,
                    }
                }
            };
            Some(SidecarStageInputForm::UnwrapPieceGroupKey(
                SidecarUnwrapInputForm {
                    wrap_context_form: DerivationContextForm::ParameterSetGroup {
                        role: DerivationRole::SidecarKeyWrap,
                        authority_posture: plan.authority_posture,
                        credential_form: plan.credential_form,
                        wrap_suite: plan.wrap_suite,
                        counter_layout: plan.counter_layout,
                        deployment_commitment_scheme: plan.deployment_commitment_scheme,
                        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                    },
                    encapsulated_key_slot: SidecarKeySlotForm {
                        credential_form: plan.credential_form,
                        custody_mode: plan.encapsulated_key_custody,
                    },
                    unwrap_source_slot,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                    group_index_form: GroupIndexForm::EvmAbi,
                },
            ))
        }
        SidecarStagePlanParams::BuildHeaderSidecar(plan) => {
            let entry_form =
                SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite).ok()?;
            let geometry_form = piece_geometry_form_from_parts(
                plan.geometry_wire_encoding,
                plan.counter_layout,
                plan.extent_wire_width,
            );
            let group_index_form = group_index_form_from_wire(plan.geometry_wire_encoding);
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
            let kem_encapsulation_context_form = match plan.build_source_mode {
                SidecarBuildSourceMode::EncapsulateAndWrap => {
                    Some(DerivationContextForm::ParameterSetGroup {
                        role: kem_role,
                        authority_posture: plan.authority_posture,
                        credential_form: plan.credential_form,
                        wrap_suite: plan.wrap_suite,
                        counter_layout: plan.counter_layout,
                        deployment_commitment_scheme: plan.deployment_commitment_scheme,
                        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                    })
                }
                SidecarBuildSourceMode::PreWrappedEntries => None,
            };
            let plaintext_commitment_form = match plan.plaintext_disclosure_mode {
                PlaintextRootDisclosureMode::Public => MerkleRootForm::PlaintextPublic {
                    codec_kind: plan.merkle_codec_kind,
                },
                PlaintextRootDisclosureMode::Keyed => MerkleRootForm::PlaintextKeyed {
                    scheme_id: plan.deployment_commitment_scheme,
                    codec_kind: plan.merkle_codec_kind,
                },
                PlaintextRootDisclosureMode::Absent => MerkleRootForm::PlaintextAbsent {
                    codec_kind: plan.merkle_codec_kind,
                },
            };
            let keyed_verification_secret_form =
                if plan.plaintext_disclosure_mode == PlaintextRootDisclosureMode::Keyed {
                    Some(MerkleVerificationSecretForm {
                        scheme_id: plan.deployment_commitment_scheme,
                        codec_kind: plan.merkle_codec_kind,
                    })
                } else {
                    None
                };
            let build_source_slot = match plan.build_source_mode {
                SidecarBuildSourceMode::EncapsulateAndWrap => {
                    SidecarBuildSourceSlotForm::EncapsulateAndWrap {
                        piece_group_key_slot: SidecarPieceGroupKeySlotForm {
                            counter_layout: plan.counter_layout,
                            custody_mode: plan.piece_group_key_custody,
                        },
                    }
                }
                SidecarBuildSourceMode::PreWrappedEntries => {
                    SidecarBuildSourceSlotForm::PreWrappedEntries { entry_form }
                }
            };
            Some(SidecarStageInputForm::BuildHeaderSidecar(
                SidecarBuildInputForm {
                    compatibility_statement_form:
                        CompatibilityStatementFormDescriptor::from_capability_choice(
                            plan.credential_form.capability_choice(),
                        ),
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    deployment_id_custody: KeyCustodyLifecycleMode::MultiUseInMemory,
                    parameter_set_form: ParameterSetFormDescriptor::from_credential_form(
                        plan.credential_form,
                    ),
                    piece_geometry_form: geometry_form,
                    group_index_form,
                    wrap_context_form,
                    kem_encapsulation_context_form,
                    ciphertext_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: plan.deployment_commitment_scheme,
                        codec_kind: plan.merkle_codec_kind,
                    },
                    plaintext_commitment_form,
                    keyed_verification_secret_form,
                    build_source_slot,
                },
            ))
        }
        SidecarStagePlanParams::ValidateManifestAndSidecar(plan) => {
            let entry_form =
                SidecarEntryFormDescriptor::resolve(plan.credential_form, plan.wrap_suite).ok()?;
            let geometry_form = piece_geometry_form_from_parts(
                plan.geometry_wire_encoding,
                plan.counter_layout,
                plan.extent_wire_width,
            );
            let group_index_form = group_index_form_from_wire(plan.geometry_wire_encoding);
            let release_compatibility_set_form = match plan.release_admission_policy {
                SidecarReleaseAdmissionPolicy::EnforceReleaseSet(rf) => Some(rf),
                SidecarReleaseAdmissionPolicy::StandaloneStatement => None,
            };
            let (opt_group_index_form, verification_carrier_form) = match plan.target_scope {
                SidecarValidationTargetScope::FullSidecarBundle => (
                    None,
                    SidecarVerificationCarrierForm::FullBundle(HeaderSidecarBundleForm {
                        authority_posture: plan.hash_card_form.authority_posture(),
                        entry_form,
                        piece_geometry_form: geometry_form,
                        deployment_commitment_scheme: plan.deployment_commitment_scheme,
                        merkle_codec_kind: plan.merkle_codec_kind,
                        plaintext_disclosure_mode: plan.plaintext_disclosure_mode,
                    }),
                ),
                SidecarValidationTargetScope::SingleGroupVerifiedSlice => (
                    Some(group_index_form),
                    SidecarVerificationCarrierForm::VerifiedGroupSlice {
                        slice_form: MerkleVerifiedSliceForm::Sidecar {
                            scheme_id: plan.deployment_commitment_scheme,
                            codec_kind: plan.merkle_codec_kind,
                        },
                        entry_form,
                    },
                ),
            };
            Some(SidecarStageInputForm::ValidateManifestAndSidecar(
                SidecarValidateInputForm {
                    hash_card_form: plan.hash_card_form,
                    release_compatibility_set_form,
                    compatibility_statement_form:
                        CompatibilityStatementFormDescriptor::from_capability_choice(
                            plan.credential_form.capability_choice(),
                        ),
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    parameter_set_form: ParameterSetFormDescriptor::from_credential_form(
                        plan.credential_form,
                    ),
                    piece_geometry_form: geometry_form,
                    group_index_form: opt_group_index_form,
                    sidecar_root_form: MerkleRootForm::Sidecar {
                        scheme_id: plan.deployment_commitment_scheme,
                        codec_kind: plan.merkle_codec_kind,
                    },
                    locator_set_kind: plan.locator_set_kind,
                    swarm_codec_kind: plan.swarm_codec_kind,
                    verification_carrier_form,
                },
            ))
        }
    }
}
