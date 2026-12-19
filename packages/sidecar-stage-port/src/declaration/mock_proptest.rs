//! Multi-sample deterministic seeded `proptest` form builders (`arb_*`) for [`SidecarStagePlanParams`], [`KeyedVerificationSidecarEntry`], [`HeaderSidecarBundle`], and [`ValidatedSidecarGateProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH,
};
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometryForm,
};
use protocol_products::swarm_locators::SwarmCodecKind;

use super::interface::{
    HeaderSidecarBundle, HeaderSidecarBundleConstructorParams, HeaderSidecarBundleForm,
    HeaderSidecarBundleFormStrategy, HeaderSidecarBundleStrategy, KeyCustodyLifecycleMode,
    KeyedVerificationSidecarEntry, KeyedVerificationSidecarEntryConstructorParams,
    KeyedVerificationSidecarEntryStrategy, KeyedVerificationSidecarEntryView,
    SidecarBuildPlanParams, SidecarBuildSourceMode, SidecarCapsuleDerivationMode,
    SidecarLocatorSetKind, SidecarReleaseAdmissionPolicy, SidecarStagePlanParams,
    SidecarStagePlanParamsStrategy, SidecarUnwrapPlanParams, SidecarUnwrapSourceKind,
    SidecarValidatePlanParams, SidecarValidationTargetScope, SidecarWrapPlanParams,
    ValidatedSidecarGateConstructorParams, ValidatedSidecarGateForm,
    ValidatedSidecarGateFormStrategy, ValidatedSidecarGateProduct, ValidatedSidecarGateStrategy,
};
use super::mock_fixtures::{
    build_aligned_bundle_view_for_form, build_aligned_gate_fixture_context,
    build_capsule_for_credential_form,
};

pub(super) fn all_valid_bundle_forms() -> Vec<HeaderSidecarBundleForm> {
    let mut valid = Vec::new();
    for authority_posture in DeploymentAuthorityPosture::ALL {
        for entry_form in SidecarEntryFormDescriptor::ALL {
            for piece_geometry_form in PieceGeometryForm::ALL {
                for deployment_commitment_scheme in CommitmentSchemeId::ALL {
                    for merkle_codec_kind in MerkleCodecKind::ALL {
                        for plaintext_disclosure_mode in PlaintextRootDisclosureMode::ALL {
                            let candidate = HeaderSidecarBundleForm {
                                authority_posture,
                                entry_form,
                                piece_geometry_form,
                                deployment_commitment_scheme,
                                merkle_codec_kind,
                                plaintext_disclosure_mode,
                            };
                            if candidate.validate().is_ok() {
                                valid.push(candidate);
                            }
                        }
                    }
                }
            }
        }
    }
    valid
}

pub(super) fn representative_valid_gate_forms() -> Vec<ValidatedSidecarGateForm> {
    let policies = [
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
            ReleaseCompatibilitySetFormDescriptor::DualStage,
        ),
        SidecarReleaseAdmissionPolicy::EnforceReleaseSet(
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
        ),
        SidecarReleaseAdmissionPolicy::StandaloneStatement,
    ];
    let mut valid = Vec::new();
    for hash_card_form in DeploymentHashCardFormDescriptor::ALL {
        for release_admission_policy in policies {
            for entry_form in SidecarEntryFormDescriptor::ALL {
                for piece_geometry_form in [
                    PieceGeometryForm::FieldFrame {
                        counter_layout:
                            protocol_products::piece_geometry::CounterLayout::SixtyFourIvSixtyFour,
                        extent_width: protocol_products::piece_geometry::ExtentWireWidth::SixtyFour,
                    },
                    PieceGeometryForm::EvmAbi {
                        counter_layout:
                            protocol_products::piece_geometry::CounterLayout::NinetySixIvThirtyTwo,
                        extent_width:
                            protocol_products::piece_geometry::ExtentWireWidth::TwoFiftySix,
                    },
                ] {
                    for deployment_commitment_scheme in CommitmentSchemeId::ALL {
                        for plaintext_disclosure_mode in PlaintextRootDisclosureMode::ALL {
                            for locator_set_kind in SidecarLocatorSetKind::ALL {
                                for target_scope in SidecarValidationTargetScope::ALL {
                                    let candidate = ValidatedSidecarGateForm {
                                        hash_card_form,
                                        release_admission_policy,
                                        entry_form,
                                        piece_geometry_form,
                                        deployment_commitment_scheme,
                                        merkle_codec_kind: MerkleCodecKind::EvmAbi,
                                        swarm_codec_kind: SwarmCodecKind::EvmAbi,
                                        plaintext_disclosure_mode,
                                        locator_set_kind,
                                        target_scope,
                                    };
                                    if candidate.validate().is_ok() {
                                        valid.push(candidate);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    valid
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`SidecarStagePlanParams`] across all four operation kinds, all `11` [`SidecarEntryFormDescriptor`] pairs, Option C1 disclosure modes, and single-transport/multi-homed locators.
pub fn arb_sidecar_stage_plan_params() -> SidecarStagePlanParamsStrategy {
    let bundle_forms = all_valid_bundle_forms();
    let gate_forms = representative_valid_gate_forms();

    let wrap_arm = (
        select(bundle_forms.clone()),
        select(KeyCustodyLifecycleMode::ALL.to_vec()),
        select(KeyCustodyLifecycleMode::ALL.to_vec()),
    )
        .prop_map(|(bf, enc_custody, pgk_custody)| {
            SidecarStagePlanParams::WrapPieceGroupKey(SidecarWrapPlanParams {
                authority_posture: bf.authority_posture,
                credential_form: bf.credential_form(),
                wrap_suite: bf.wrap_suite(),
                counter_layout: bf.counter_layout(),
                deployment_commitment_scheme: bf.deployment_commitment_scheme,
                plaintext_disclosure_mode: bf.plaintext_disclosure_mode,
                encapsulated_key_custody: enc_custody,
                piece_group_key_custody: pgk_custody,
            })
        })
        .boxed();

    let unwrap_arm = (
        select(bundle_forms.clone()),
        select(KeyCustodyLifecycleMode::ALL.to_vec()),
        select(SidecarUnwrapSourceKind::ALL.to_vec()),
        select(KeyCustodyLifecycleMode::ALL.to_vec()),
    )
        .prop_map(|(bf, enc_custody, source_kind, out_custody)| {
            SidecarStagePlanParams::UnwrapPieceGroupKey(SidecarUnwrapPlanParams {
                authority_posture: bf.authority_posture,
                credential_form: bf.credential_form(),
                wrap_suite: bf.wrap_suite(),
                counter_layout: bf.counter_layout(),
                deployment_commitment_scheme: bf.deployment_commitment_scheme,
                plaintext_disclosure_mode: bf.plaintext_disclosure_mode,
                encapsulated_key_custody: enc_custody,
                unwrap_source_kind: source_kind,
                emitted_piece_group_key_custody: out_custody,
            })
        })
        .boxed();

    let build_arm = (
        select(bundle_forms),
        select(SidecarBuildSourceMode::ALL.to_vec()),
        select(KeyCustodyLifecycleMode::ALL.to_vec()),
        proptest::bool::ANY,
    )
        .prop_map(|(bf, build_source_mode, pgk_custody, prefer_publisher)| {
            let capsule_derivation_mode = match bf.authority_posture {
                DeploymentAuthorityPosture::FirstFinderEscrow => {
                    SidecarCapsuleDerivationMode::KemEncapsulation
                }
                DeploymentAuthorityPosture::ExplicitPublisher => {
                    if prefer_publisher {
                        SidecarCapsuleDerivationMode::PublisherCapsuleCoins
                    } else {
                        SidecarCapsuleDerivationMode::KemEncapsulation
                    }
                }
            };
            SidecarStagePlanParams::BuildHeaderSidecar(SidecarBuildPlanParams {
                authority_posture: bf.authority_posture,
                credential_form: bf.credential_form(),
                wrap_suite: bf.wrap_suite(),
                counter_layout: bf.counter_layout(),
                geometry_wire_encoding: bf.piece_geometry_form.wire_encoding(),
                extent_wire_width: bf.piece_geometry_form.extent_width(),
                deployment_commitment_scheme: bf.deployment_commitment_scheme,
                merkle_codec_kind: bf.merkle_codec_kind,
                plaintext_disclosure_mode: bf.plaintext_disclosure_mode,
                build_source_mode,
                piece_group_key_custody: pgk_custody,
                capsule_derivation_mode,
            })
        })
        .boxed();

    let validate_arm = (
        select(gate_forms),
        select(MerkleCodecKind::ALL.to_vec()),
        select(SwarmCodecKind::ALL.to_vec()),
    )
        .prop_map(|(gf, merkle_codec_kind, swarm_codec_kind)| {
            SidecarStagePlanParams::ValidateManifestAndSidecar(SidecarValidatePlanParams {
                hash_card_form: gf.hash_card_form,
                release_admission_policy: gf.release_admission_policy,
                credential_form: gf.credential_form(),
                wrap_suite: gf.wrap_suite(),
                counter_layout: gf.counter_layout(),
                geometry_wire_encoding: gf.piece_geometry_form.wire_encoding(),
                extent_wire_width: gf.piece_geometry_form.extent_width(),
                deployment_commitment_scheme: gf.deployment_commitment_scheme,
                merkle_codec_kind,
                swarm_codec_kind,
                plaintext_disclosure_mode: gf.plaintext_disclosure_mode,
                locator_set_kind: gf.locator_set_kind,
                target_scope: gf.target_scope,
            })
        })
        .boxed();

    prop_oneof![wrap_arm, unwrap_arm, build_arm, validate_arm].boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`KeyedVerificationSidecarEntry`] wrappers for `form`.
pub fn arb_keyed_verification_sidecar_entry_for_form(
    form: SidecarEntryFormDescriptor,
) -> KeyedVerificationSidecarEntryStrategy {
    (1_u8..=250_u8, 1_u8..=250_u8, 1_u8..=250_u8)
        .prop_map(move |(dep_fill, digest_fill, mask_fill)| {
            let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some([dep_fill; BYTES64_IDENTIFIER_BYTES]),
                })),
            });
            let parameter_set_digest =
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_parameter_set_digest_view(
                        ParameterSetDigestViewOverrides {
                            bytes: Some([digest_fill; BYTES64_IDENTIFIER_BYTES]),
                        },
                    )),
                });
            let capsule = build_capsule_for_credential_form(
                form.credential_form(),
                parameter_set_digest.clone(),
                mask_fill,
            );
            KeyedVerificationSidecarEntry::try_new(KeyedVerificationSidecarEntryConstructorParams {
                form,
                view: KeyedVerificationSidecarEntryView {
                    deployment_id,
                    parameter_set_digest,
                    wrap_suite: form.wrap_suite(),
                    capsule,
                    wrapped_verification_secret_bytes: [mask_fill; VERIFICATION_SECRET_BYTE_LENGTH],
                },
            })
            .expect("generated KeyedVerificationSidecarEntry satisfies try_new invariants")
        })
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` builder sampling across all `11` [`SidecarEntryFormDescriptor::ALL`] variants.
pub fn arb_keyed_verification_sidecar_entry() -> KeyedVerificationSidecarEntryStrategy {
    Union::new(
        SidecarEntryFormDescriptor::ALL
            .into_iter()
            .map(arb_keyed_verification_sidecar_entry_for_form),
    )
    .boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`HeaderSidecarBundleForm`] descriptors across all `11` [`SidecarEntryFormDescriptor`] pairs, `CounterLayout` variants, and Option C1 disclosure modes.
pub fn arb_header_sidecar_bundle_form() -> HeaderSidecarBundleFormStrategy {
    select(all_valid_bundle_forms()).boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`HeaderSidecarBundle`] wrappers for `form` across `0`-group and multi-group `16 KiB` and `4 MiB` extents.
pub fn arb_header_sidecar_bundle_for_form(
    form: HeaderSidecarBundleForm,
) -> HeaderSidecarBundleStrategy {
    let geometry_sample = prop_oneof![
        Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0_u64)),
        Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0_u64)),
        Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2_u64)),
        Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2_u64)),
        (1_u64..=3_u64, proptest::bool::ANY).prop_map(|(groups, use_pq_group)| {
            let group_bytes = if use_pq_group {
                PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
            } else {
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
            };
            (group_bytes, groups)
        }),
    ];
    (geometry_sample, 0x12_u8..=0xDF_u8)
        .prop_map(move |((group_bytes, group_count), seed_byte)| {
            let view =
                build_aligned_bundle_view_for_form(form, group_bytes, group_count, seed_byte);
            HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams { form, view })
                .expect("generated HeaderSidecarBundle satisfies try_new invariants")
        })
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`HeaderSidecarBundle`] wrappers across all admitted [`HeaderSidecarBundleForm`] variants.
pub fn arb_header_sidecar_bundle() -> HeaderSidecarBundleStrategy {
    arb_header_sidecar_bundle_form()
        .prop_flat_map(arb_header_sidecar_bundle_for_form)
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`ValidatedSidecarGateForm`] descriptors across all `11` [`SidecarEntryFormDescriptor`] pairs, single-transport and multi-homed locators, and `FullSidecarBundle` vs `SingleGroupVerifiedSlice` scopes.
pub fn arb_validated_sidecar_gate_form() -> ValidatedSidecarGateFormStrategy {
    (
        select(representative_valid_gate_forms()),
        select(MerkleCodecKind::ALL.to_vec()),
        select(SwarmCodecKind::ALL.to_vec()),
    )
        .prop_map(|(mut base, merkle_codec_kind, swarm_codec_kind)| {
            base.merkle_codec_kind = merkle_codec_kind;
            base.swarm_codec_kind = swarm_codec_kind;
            base
        })
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`ValidatedSidecarGateProduct`] wrappers for `form` across `0`-group (on `FullSidecarBundle`) and multi-group `16 KiB` and `4 MiB` extents.
pub fn arb_validated_sidecar_gate_for_form(
    form: ValidatedSidecarGateForm,
) -> ValidatedSidecarGateStrategy {
    let geometry_sample = match form.target_scope {
        SidecarValidationTargetScope::FullSidecarBundle => prop_oneof![
            Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0_u64, 0_u64)),
            Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 0_u64, 0_u64)),
            Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2_u64, 0_u64)),
            Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2_u64, 0_u64)),
            (1_u64..=3_u64, proptest::bool::ANY).prop_map(|(groups, use_pq)| {
                let group_bytes = if use_pq {
                    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
                } else {
                    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
                };
                (group_bytes, groups, 0_u64)
            }),
        ]
        .boxed(),
        SidecarValidationTargetScope::SingleGroupVerifiedSlice => prop_oneof![
            Just((CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, 1_u64, 0_u64)),
            Just((PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, 2_u64, 1_u64)),
            (1_u64..=3_u64, 0_u64..3_u64, proptest::bool::ANY).prop_map(
                |(groups, raw_target, use_pq)| {
                    let group_bytes = if use_pq {
                        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
                    } else {
                        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
                    };
                    (group_bytes, groups, raw_target % groups)
                }
            ),
        ]
        .boxed(),
    };
    (geometry_sample, 0x20_u8..=0xDF_u8)
        .prop_map(
            move |((group_bytes, group_count, selected_group), seed_byte)| {
                let ctx = build_aligned_gate_fixture_context(
                    form,
                    group_bytes,
                    group_count,
                    selected_group,
                    seed_byte,
                );
                ValidatedSidecarGateProduct::try_new(ValidatedSidecarGateConstructorParams {
                    hash_card: &ctx.hash_card,
                    admitted_release_set: ctx.admitted_release_set.as_ref(),
                    parameter_set: &ctx.parameter_set,
                    form,
                    view: ctx.gate_view,
                })
                .expect(
                    "generated ValidatedSidecarGateProduct satisfies 4-phase try_new invariants",
                )
            },
        )
        .boxed()
}

/// Multi-sample deterministic seeded `proptest` builder emitting validated [`ValidatedSidecarGateProduct`] wrappers across all admitted [`ValidatedSidecarGateForm`] variants.
pub fn arb_validated_sidecar_gate() -> ValidatedSidecarGateStrategy {
    arb_validated_sidecar_gate_form()
        .prop_flat_map(arb_validated_sidecar_gate_for_form)
        .boxed()
}
