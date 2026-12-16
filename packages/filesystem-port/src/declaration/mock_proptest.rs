//! Multi-sample deterministic seeded `proptest` strategies (`arb_*`) for [`super`] form descriptors, finality declarations, input-slot bundles, stage plan parameters, and member declarations.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind,
    SingleUseFormDescriptor,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use super::interface::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemPathFormDescriptor, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_RELATIVE_PATH_DEPTH,
    MIN_ATOMIC_WRITE_MAX_BYTES, MIN_RELATIVE_PATH_DEPTH, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use super::mock::{aligned_output_custody, build_compensable_wiring_descriptor};

pub(super) fn arb_from_slice<T: Copy + std::fmt::Debug + 'static>(
    items: &'static [T],
) -> BoxedStrategy<T> {
    let strategies: Vec<BoxedStrategy<T>> =
        items.iter().copied().map(|v| Just(v).boxed()).collect();
    Union::new(strategies).boxed()
}

fn arb_relative_depth() -> BoxedStrategy<u8> {
    prop_oneof![
        Just(MIN_RELATIVE_PATH_DEPTH),
        Just(MAX_RELATIVE_PATH_DEPTH),
        MIN_RELATIVE_PATH_DEPTH..=MAX_RELATIVE_PATH_DEPTH,
    ]
    .boxed()
}

fn arb_non_saga_run_scope_kind() -> BoxedStrategy<IdempotencyScopeKind> {
    prop_oneof![
        Just(IdempotencyScopeKind::StageExecution),
        Just(IdempotencyScopeKind::InnerFamilyCall),
        Just(IdempotencyScopeKind::SagaCompensation),
        Just(IdempotencyScopeKind::SagaFinalizer),
    ]
    .boxed()
}

pub(super) fn arb_path_form_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<FilesystemPathFormDescriptor> {
    let root_arm = any::<bool>()
        .prop_map(move |includes_same_volume_staging_dir| {
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope,
                includes_same_volume_staging_dir,
            }
        })
        .boxed();
    let named_arm = arb_relative_depth()
        .prop_map(
            move |max_relative_depth| FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope,
                max_relative_depth,
            },
        )
        .boxed();
    let staging_arm = arb_non_saga_run_scope_kind()
        .prop_map(
            move |scope_kind| FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope,
                scope_kind,
            },
        )
        .boxed();

    let mut arms = vec![root_arm, named_arm, staging_arm];

    if matches!(
        holder_scope,
        FilesystemHolderScope::CustodyKeyringStore
            | FilesystemHolderScope::ConfigurationStore
            | FilesystemHolderScope::JobAndIdempotencyStore
    ) {
        let identity_arm = (
            arb_from_slice(&PrincipalIdFormDescriptor::ALL),
            prop_oneof![
                Just(None),
                arb_from_slice(&DeploymentIdFormDescriptor::ALL).prop_map(Some),
            ],
            arb_relative_depth(),
        )
            .prop_map(
                move |(principal_form, optional_deployment_form, max_relative_depth)| {
                    FilesystemPathFormDescriptor::IdentityPartitioned {
                        holder_scope,
                        principal_form,
                        optional_deployment_form,
                        max_relative_depth,
                    }
                },
            )
            .boxed();
        arms.push(identity_arm);
    }

    if holder_scope == FilesystemHolderScope::PlaintextCasStore {
        arms.push(
            Just(FilesystemPathFormDescriptor::ContentAddressedMerkle {
                holder_scope,
                object_role: MerkleObjectRole::Plaintext,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                sharding_layout: ContentShardingLayout::TwoPrefixLevels,
            })
            .boxed(),
        );
    } else if holder_scope == FilesystemHolderScope::CiphertextStore {
        let cipher_arm = (
            prop_oneof![
                Just(MerkleObjectRole::Ciphertext),
                Just(MerkleObjectRole::Sidecar),
            ],
            arb_from_slice(&CommitmentSchemeId::ALL),
        )
            .prop_map(move |(object_role, commitment_scheme)| {
                FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    holder_scope,
                    object_role,
                    commitment_scheme,
                    sharding_layout: ContentShardingLayout::SinglePrefixTier,
                }
            })
            .boxed();
        arms.push(cipher_arm);
    }

    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` strategy covering every valid [`FilesystemPathFormDescriptor`] variant, holder scope, and depth boundary.
pub fn arb_filesystem_path_form_descriptor() -> BoxedStrategy<FilesystemPathFormDescriptor> {
    let arms: Vec<BoxedStrategy<FilesystemPathFormDescriptor>> = FilesystemHolderScope::ALL
        .into_iter()
        .map(arb_path_form_for_scope)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` strategy emitting every [`PrincipalPermissionFormDescriptor`] admitted on `holder_scope`.
pub fn arb_principal_permission_form_descriptor_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<PrincipalPermissionFormDescriptor> {
    let arms: Vec<BoxedStrategy<PrincipalPermissionFormDescriptor>> =
        PrincipalPermissionFormDescriptor::ALL
            .into_iter()
            .filter(|perm| perm.is_admitted_for_holder_scope(holder_scope))
            .map(|perm| Just(perm).boxed())
            .collect();
    Union::new(arms).boxed()
}

fn arb_file_permission_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<PrincipalPermissionFormDescriptor> {
    let arms: Vec<BoxedStrategy<PrincipalPermissionFormDescriptor>> =
        PrincipalPermissionFormDescriptor::ALL
            .into_iter()
            .filter(|perm| {
                !perm.is_directory_posture() && perm.is_admitted_for_holder_scope(holder_scope)
            })
            .map(|perm| Just(perm).boxed())
            .collect();
    Union::new(arms).boxed()
}

fn arb_custody_protected_secret_form() -> BoxedStrategy<SecretFormDescriptor> {
    let byte_len = prop_oneof![
        Just(MIN_SECRET_BYTE_LENGTH),
        Just(32_usize),
        Just(MAX_SECRET_BYTE_LENGTH),
        MIN_SECRET_BYTE_LENGTH..=4_096_usize,
    ];
    (0_u8..7_u8, byte_len)
        .prop_map(|(selector, declared_byte_length)| match selector {
            0 => SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            },
            1 => SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length,
            },
            2 => SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            },
            3 => SecretFormDescriptor::IssuanceSecret {
                declared_byte_length,
            },
            4 => SecretFormDescriptor::HolderSeed {
                declared_byte_length,
            },
            5 => SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            },
            _ => SecretFormDescriptor::WrappingKey {
                declared_byte_length,
            },
        })
        .boxed()
}

pub(super) fn arb_persistable_single_use_form() -> BoxedStrategy<SingleUseFormDescriptor> {
    let secret_backed =
        (0_u8..3_u8, arb_custody_protected_secret_form()).prop_map(|(scope_idx, secret_form)| {
            match scope_idx {
                0 => SingleUseFormDescriptor::Unscoped { secret_form },
                1 => SingleUseFormDescriptor::AssetScoped { secret_form },
                _ => SingleUseFormDescriptor::EntitlementScoped { secret_form },
            }
        });
    let public_len = prop_oneof![
        Just(MIN_SINGLE_USE_BYTE_LENGTH),
        Just(65_usize),
        Just(MAX_SINGLE_USE_BYTE_LENGTH),
        MIN_SINGLE_USE_BYTE_LENGTH..=4_096_usize,
    ];
    let public_backed = (
        arb_from_slice(&PublicSingleUseMaterialKind::ALL),
        public_len,
    )
        .prop_map(|(material_kind, declared_byte_length)| {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind,
                declared_byte_length,
            }
        });
    prop_oneof![secret_backed, public_backed].boxed()
}

fn arb_merkle_root_form_for_write_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<Option<MerkleRootForm>> {
    match holder_scope {
        FilesystemHolderScope::PlaintextCasStore => arb_from_slice(&MerkleCodecKind::ALL)
            .prop_flat_map(|codec_kind| {
                prop_oneof![
                    Just(Some(MerkleRootForm::PlaintextPublic { codec_kind })),
                    Just(Some(MerkleRootForm::PlaintextKeyed {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind,
                    })),
                ]
            })
            .boxed(),
        FilesystemHolderScope::CiphertextStore => (
            arb_from_slice(&CommitmentSchemeId::ALL),
            arb_from_slice(&MerkleCodecKind::ALL),
            any::<bool>(),
        )
            .prop_map(|(scheme_id, codec_kind, is_sidecar)| {
                if is_sidecar {
                    Some(MerkleRootForm::Sidecar {
                        scheme_id,
                        codec_kind,
                    })
                } else {
                    Some(MerkleRootForm::Ciphertext {
                        scheme_id,
                        codec_kind,
                    })
                }
            })
            .boxed(),
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => Just(None).boxed(),
    }
}

pub(super) fn arb_atomic_write_form_for_scope(
    holder_scope: FilesystemHolderScope,
) -> BoxedStrategy<AtomicWriteFormDescriptor> {
    let persistence_strategy: BoxedStrategy<PayloadPersistenceClass> =
        if holder_scope.allows_custody_protected_secret_envelope() {
            prop_oneof![
                Just(PayloadPersistenceClass::PublicOrAtRestCiphertext),
                arb_custody_protected_secret_form().prop_map(|secret_form| {
                    PayloadPersistenceClass::CustodyProtectedSecret { secret_form }
                }),
            ]
            .boxed()
        } else {
            Just(PayloadPersistenceClass::PublicOrAtRestCiphertext).boxed()
        };
    let single_use_strategy =
        prop_oneof![Just(None), arb_persistable_single_use_form().prop_map(Some),];
    (
        arb_file_permission_for_scope(holder_scope),
        arb_from_slice(&AtomicTargetReplacementPolicy::ALL),
        persistence_strategy,
        single_use_strategy,
        arb_merkle_root_form_for_write_scope(holder_scope),
    )
        .prop_flat_map(
            move |(
                target_permission,
                replacement_policy,
                payload_persistence,
                optional_single_use_input,
                required_merkle_root_form,
            )| {
                let min_bytes = optional_single_use_input
                    .and_then(|su| u64::try_from(su.declared_byte_length()).ok())
                    .map_or(MIN_ATOMIC_WRITE_MAX_BYTES, |len| {
                        len.max(MIN_ATOMIC_WRITE_MAX_BYTES)
                    });
                let max_bytes_strategy = prop_oneof![
                    Just(min_bytes),
                    Just(MAX_ATOMIC_WRITE_PAYLOAD_BYTES),
                    min_bytes..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                ];
                let settled_output_custody =
                    aligned_output_custody(payload_persistence, optional_single_use_input);
                max_bytes_strategy.prop_map(move |max_payload_bytes| {
                    AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
                        holder_scope,
                        target_permission,
                        replacement_policy,
                        payload_persistence,
                        optional_single_use_input,
                        required_merkle_root_form,
                        settled_output_custody,
                        max_payload_bytes,
                    })
                    .expect("generated AtomicWriteFormDescriptorParams satisfy all invariants")
                })
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy covering every valid [`AtomicWriteFormDescriptor`] across scopes, permissions, persistence classes, single-use tokens, Merkle root forms, and byte bounds.
pub fn arb_atomic_write_form_descriptor() -> BoxedStrategy<AtomicWriteFormDescriptor> {
    let arms: Vec<BoxedStrategy<AtomicWriteFormDescriptor>> = FilesystemHolderScope::ALL
        .into_iter()
        .map(arb_atomic_write_form_for_scope)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` strategy covering every valid [`FilesystemFinalityDeclaration`] (`Compensable` and `Resumable`).
pub fn arb_filesystem_finality_declaration() -> BoxedStrategy<FilesystemFinalityDeclaration> {
    let wiring = build_compensable_wiring_descriptor(Default::default());
    let compensable_arm = (
        arb_from_slice(&FilesystemCrashRepetitionPolicy::ALL),
        arb_from_slice(&SettlementOutcomeRecordVersion::ALL),
        prop_oneof![
            Just((false, false)),
            Just((true, false)),
            Just((true, true)),
        ],
    )
        .prop_map(
            move |(
                crash_repetition_policy,
                outcome_record_version,
                (can_refuse_after_admission, refusal_can_follow_effect),
            )| {
                FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
                    finality_mode: FilesystemFinalityMode::Compensable,
                    compensable_wiring: Some(wiring),
                    crash_repetition_policy,
                    outcome_record_version,
                    can_refuse_after_admission,
                    refusal_can_follow_effect,
                })
                .expect("generated Compensable finality declaration is valid")
            },
        );
    let resumable_arm = (
        arb_from_slice(&FilesystemCrashRepetitionPolicy::ALL),
        arb_from_slice(&SettlementOutcomeRecordVersion::ALL),
        any::<bool>(),
    )
        .prop_map(
            |(crash_repetition_policy, outcome_record_version, can_refuse_after_admission)| {
                FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
                    finality_mode: FilesystemFinalityMode::Resumable,
                    compensable_wiring: None,
                    crash_repetition_policy,
                    outcome_record_version,
                    can_refuse_after_admission,
                    refusal_can_follow_effect: false,
                })
                .expect("generated Resumable finality declaration is valid")
            },
        );
    prop_oneof![compensable_arm, resumable_arm].boxed()
}
