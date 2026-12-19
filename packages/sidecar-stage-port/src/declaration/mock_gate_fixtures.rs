//! Internal `test-support` gate fixture synthesis helpers (`build_aligned_gate_fixture_context`) for [`super::mock_products`], [`super::mock_proptest`], and [`super::mock_malformed`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContextOverrides, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardProduct, DeploymentHashCardViewOverrides, HashCardSidecarBindingView,
    PairingCollaboratorBindingViewOverrides, PairingCompatibilityStatementViewOverrides,
    PurePostQuantumCompatibilityStatementViewOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetProduct, ReleaseCompatibilitySetViewOverrides,
    SuiteChainFormsIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
    SuiteTargetGroupEncodingIdentifier, build_compatibility_statement_common_context,
    build_compatibility_statement_product, build_deployment_hash_card_product,
    build_deployment_hash_card_view, build_pairing_collaborator_binding_view,
    build_pairing_compatibility_statement_view,
    build_pure_post_quantum_compatibility_statement_view, build_release_compatibility_set_product,
    build_release_compatibility_set_view,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, ParameterSetProduct,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdViewOverrides, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, SettlementTierIdentifier, build_compatibility_suite_id,
    build_compatibility_suite_id_view, build_deployment_id, build_deployment_id_view,
    build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    PlaintextRootCommitmentConstructorParamsOverrides, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH, build_merkle_root_product, build_plaintext_root_commitment,
};
use protocol_products::piece_geometry::{GroupIndexConstructorParamsOverrides, build_group_index};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MerkleStreamLocatorView, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::interface::{
    KeyedVerificationSidecarEntry, KeyedVerificationSidecarEntryConstructorParams,
    KeyedVerificationSidecarEntryView, SidecarLocatorSetKind, SidecarReleaseAdmissionPolicy,
    SidecarValidationTargetScope, ValidatedSidecarGateForm, ValidatedSidecarGateView,
};
use super::interface_error::BuiltGateStatementFixture;
use super::mock_fixtures::{
    build_capsule_for_credential_form, build_contiguous_sidecar_entries,
    build_geometry_product_for_groups, build_parameter_set_for_credential_form,
    canonical_merkle_root_for_scheme,
};

fn build_sidecar_locators_for_set_kind(
    locator_set_kind: SidecarLocatorSetKind,
    scheme_id: CommitmentSchemeId,
    codec_kind: SwarmCodecKind,
    deployment_id: &DeploymentId,
    parameter_set_digest: &ParameterSetDigest,
    sidecar_root: MerkleRoot,
    fill_seed: u8,
) -> Vec<SwarmLocatorProduct> {
    let bt_fill = fill_seed.max(1);
    let make_bt = || {
        let btih = [bt_fill; BTIH_V1_BYTE_LENGTH];
        let hex: String = btih.iter().map(|b| format!("{b:02x}")).collect();
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            view: SwarmLocatorView {
                target: SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: deployment_id.clone(),
                    parameter_set_digest: parameter_set_digest.clone(),
                    object_root: sidecar_root,
                },
                addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: format!("magnet:?xt=urn:btih:{hex}"),
                }),
            },
        })
        .expect("BitTorrentV1DeploymentSidecar SwarmLocatorProduct builds validly")
    };
    let make_merkle = || {
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            view: SwarmLocatorView {
                target: SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id: deployment_id.clone(),
                    parameter_set_digest: parameter_set_digest.clone(),
                    object_root: sidecar_root,
                },
                addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: Some(String::from("iroh://relay.chaintorrent.example")),
                }),
            },
        })
        .expect("MerkleStreamDeploymentSidecar SwarmLocatorProduct builds validly")
    };
    match locator_set_kind {
        SidecarLocatorSetKind::BitTorrentV1Only => vec![make_bt()],
        SidecarLocatorSetKind::MerkleStreamNativeOnly => vec![make_merkle()],
        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream => {
            vec![make_bt(), make_merkle()]
        }
    }
}

pub(super) struct AlignedGateFixtureContext {
    pub(super) hash_card: DeploymentHashCardProduct,
    pub(super) admitted_release_set: Option<ReleaseCompatibilitySetProduct>,
    pub(super) parameter_set: ParameterSetProduct,
    pub(super) gate_view: ValidatedSidecarGateView,
}

fn build_statement_for_gate_form(
    form: ValidatedSidecarGateForm,
    suite_fill: u8,
) -> BuiltGateStatementFixture {
    let credential_form = form.credential_form();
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
    let suite_kdf = match form.wrap_suite() {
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
            commitment_scheme: Some(form.deployment_commitment_scheme),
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
    BuiltGateStatementFixture {
        suite_id,
        statement,
    }
}

fn build_release_set_admitting_statement(
    policy: SidecarReleaseAdmissionPolicy,
    statement: &CompatibilityStatementProduct,
    uses_lattice: bool,
) -> Option<ReleaseCompatibilitySetProduct> {
    match policy {
        SidecarReleaseAdmissionPolicy::StandaloneStatement => None,
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(release_form) => {
            let statements = match release_form {
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly => vec![statement.clone()],
                ReleaseCompatibilitySetFormDescriptor::DualStage => {
                    if uses_lattice {
                        let classical_suite = build_compatibility_suite_id(
                            CompatibilitySuiteIdConstructorParamsOverrides {
                                form_descriptor: None,
                                view: Some(build_compatibility_suite_id_view(
                                    CompatibilitySuiteIdViewOverrides {
                                        bytes: Some([0x05_u8; BYTES64_IDENTIFIER_BYTES]),
                                    },
                                )),
                            },
                        );
                        let classical_common = build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                suite_id: Some(classical_suite),
                                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        );
                        let classical_stmt = build_compatibility_statement_product(
                            CompatibilityStatementConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                                ),
                                view: Some(CompatibilityStatementView::ClassicalPairingLaunch(
                                    build_pairing_compatibility_statement_view(
                                        PairingCompatibilityStatementViewOverrides {
                                            common: Some(classical_common),
                                            pairing_collaborators: None,
                                        },
                                    ),
                                )),
                            },
                        );
                        vec![classical_stmt, statement.clone()]
                    } else {
                        let pq_suite = build_compatibility_suite_id(
                            CompatibilitySuiteIdConstructorParamsOverrides {
                                form_descriptor: None,
                                view: Some(build_compatibility_suite_id_view(
                                    CompatibilitySuiteIdViewOverrides {
                                        bytes: Some([0xFE_u8; BYTES64_IDENTIFIER_BYTES]),
                                    },
                                )),
                            },
                        );
                        let pq_common = build_compatibility_statement_common_context(
                            CompatibilityStatementCommonContextOverrides {
                                suite_id: Some(pq_suite),
                                credential_form: Some(CredentialForm::C12MpCat5Asset),
                                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                                ..CompatibilityStatementCommonContextOverrides::default()
                            },
                        );
                        let pq_stmt = build_compatibility_statement_product(
                            CompatibilityStatementConstructorParamsOverrides {
                                form_descriptor: Some(
                                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                                ),
                                view: Some(CompatibilityStatementView::PurePostQuantumLattice(
                                    build_pure_post_quantum_compatibility_statement_view(
                                        PurePostQuantumCompatibilityStatementViewOverrides {
                                            common: Some(pq_common),
                                        },
                                    ),
                                )),
                            },
                        );
                        vec![statement.clone(), pq_stmt]
                    }
                }
            };
            Some(build_release_compatibility_set_product(
                ReleaseCompatibilitySetConstructorParamsOverrides {
                    form_descriptor: Some(release_form),
                    view: Some(build_release_compatibility_set_view(
                        ReleaseCompatibilitySetViewOverrides {
                            release_form: Some(release_form),
                            release_set_digest: None,
                            admitted_statements: Some(statements),
                        },
                    )),
                },
            ))
        }
    }
}

pub(super) fn build_aligned_gate_fixture_context(
    form: ValidatedSidecarGateForm,
    group_bytes: u32,
    group_count: u64,
    selected_group: u64,
    seed_byte: u8,
) -> AlignedGateFixtureContext {
    let nz_seed = seed_byte.clamp(0x20, 0xDF);
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([nz_seed; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([nz_seed ^ 0x15; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let BuiltGateStatementFixture {
        suite_id,
        statement,
    } = build_statement_for_gate_form(form, nz_seed);
    let admitted_release_set = build_release_set_admitting_statement(
        form.release_admission_policy,
        &statement,
        form.credential_form()
            .capability_choice()
            .uses_lattice_algebra(),
    );
    let parameter_set = build_parameter_set_for_credential_form(
        form.credential_form(),
        parameter_set_digest.clone(),
    );
    let piece_geometry =
        build_geometry_product_for_groups(form.piece_geometry_form, group_bytes, group_count);
    let sidecar_root_val =
        canonical_merkle_root_for_scheme(form.deployment_commitment_scheme, nz_seed ^ 0x33);
    let ciphertext_root_val =
        canonical_merkle_root_for_scheme(form.deployment_commitment_scheme, nz_seed ^ 0x41);
    let sidecar_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form.sidecar_root_form()),
        view: Some(MerkleRootView::Sidecar {
            scheme_id: form.deployment_commitment_scheme,
            root: sidecar_root_val,
        }),
    });
    let authenticated_locators = build_sidecar_locators_for_set_kind(
        form.locator_set_kind,
        form.deployment_commitment_scheme,
        form.swarm_codec_kind,
        &deployment_id,
        &parameter_set_digest,
        sidecar_root_val,
        nz_seed,
    );
    let hc_sidecar_locators = build_sidecar_locators_for_set_kind(
        SidecarLocatorSetKind::MultiHomedBitTorrentAndMerkleStream,
        form.deployment_commitment_scheme,
        SwarmCodecKind::EvmAbi,
        &deployment_id,
        &parameter_set_digest,
        sidecar_root_val,
        nz_seed,
    );
    let plaintext_root_bytes = match form.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => {
            canonical_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, nz_seed ^ 0x22)
                .to_bytes()
        }
        PlaintextRootDisclosureMode::Keyed => {
            canonical_merkle_root_for_scheme(form.deployment_commitment_scheme, nz_seed ^ 0x27)
                .to_bytes()
        }
        PlaintextRootDisclosureMode::Absent => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
    };
    let plaintext_commitment =
        build_plaintext_root_commitment(PlaintextRootCommitmentConstructorParamsOverrides {
            disclosure_mode: Some(form.plaintext_disclosure_mode),
            deployment_scheme_id: Some(form.deployment_commitment_scheme),
            root_bytes: Some(plaintext_root_bytes),
        });
    let force_unpriced = !form
        .credential_form()
        .capability_choice()
        .uses_lattice_algebra()
        && form.hash_card_form
            == protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder;
    let hc_view = build_deployment_hash_card_view(DeploymentHashCardViewOverrides {
        hash_card_form: Some(form.hash_card_form),
        authority_posture: Some(form.authority_posture()),
        deployment_id: Some(deployment_id.clone()),
        compatibility_statement: Some(statement),
        counter_layout: Some(form.counter_layout()),
        piece_geometry: Some(piece_geometry.clone()),
        deployment_commitment_scheme: Some(form.deployment_commitment_scheme),
        ciphertext_root: Some(ciphertext_root_val),
        plaintext_commitment: Some(plaintext_commitment),
        is_priced: if force_unpriced { Some(false) } else { None },
        min_settlement_tier: if force_unpriced {
            Some(SettlementTierIdentifier::Included)
        } else {
            None
        },
        live_sidecars: Some(vec![HashCardSidecarBindingView {
            parameter_set_digest: parameter_set_digest.clone(),
            sidecar_root: sidecar_root_val,
            sidecar_locators: hc_sidecar_locators,
        }]),
        ..DeploymentHashCardViewOverrides::default()
    });
    let hash_card =
        build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
            form_descriptor: Some(form.hash_card_form),
            view: Some(hc_view),
        });
    let all_entries = build_contiguous_sidecar_entries(
        form.entry_form,
        form.counter_layout(),
        &deployment_id,
        &parameter_set_digest,
        group_count,
        nz_seed,
    );
    let (validated_entries, target_group_index) = match form.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => (all_entries, None),
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => {
            let idx = selected_group.min(group_count.saturating_sub(1));
            let single = all_entries
                .into_iter()
                .nth(usize::try_from(idx).unwrap_or(0))
                .into_iter()
                .collect();
            let g_idx =
                build_group_index(GroupIndexConstructorParamsOverrides { index: Some(idx) });
            (single, Some(g_idx))
        }
    };
    let validated_keyed_verification_entry = match form.plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Keyed => Some(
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
                            nz_seed ^ 0x09,
                        ),
                        wrapped_verification_secret_bytes: [nz_seed;
                            VERIFICATION_SECRET_BYTE_LENGTH],
                    },
                },
            )
            .expect("aligned KeyedVerificationSidecarEntry builds validly"),
        ),
        PlaintextRootDisclosureMode::Public | PlaintextRootDisclosureMode::Absent => None,
    };
    let gate_view = ValidatedSidecarGateView {
        deployment_id,
        compatibility_suite_id: suite_id,
        parameter_set_digest,
        piece_geometry,
        sidecar_root,
        authenticated_locators,
        validated_entries,
        validated_keyed_verification_entry,
        target_group_index,
    };
    AlignedGateFixtureContext {
        hash_card,
        admitted_release_set,
        parameter_set,
        gate_view,
    }
}
