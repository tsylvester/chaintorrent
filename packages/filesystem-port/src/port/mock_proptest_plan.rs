//! Deterministic seeded multi-sample `proptest` strategies (`arb_filesystem_fresh_input_for_plan` and `arb_filesystem_resume_input_for_plan`) for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{MerkleRootForm, MerkleRootProduct};

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemHolderScope, FilesystemOperationKind,
    FilesystemStagePlanParams, PayloadPersistenceClass,
};

use super::interface::{
    CompensableRollbackMode, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemMissingEntryPolicy, FilesystemResumeInput,
    FilesystemResumeInputParams, FilesystemResumeOperationDirective, FilesystemSingleUseToken,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
};
use super::mock::build_merkle_root_product_for_form;
use super::mock_proptest::{
    arb_from_slice, arb_staging_key_for_scope, arb_target_path_for_descriptor,
};

fn build_single_use_token_for_form(
    form: SingleUseFormDescriptor,
    prefer_deployment_allocation: bool,
    fill_byte: u8,
) -> FilesystemSingleUseToken {
    let non_zero = if fill_byte == 0_u8 {
        0x5B_u8
    } else {
        fill_byte
    };
    if prefer_deployment_allocation
        && form == DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()
    {
        return FilesystemSingleUseToken::DeploymentAllocation(build_single_use_deployment_id(
            SingleUseDeploymentIdConstructorParamsOverrides {
                form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                view: Some(DeploymentIdView {
                    bytes: [non_zero; BYTES64_IDENTIFIER_BYTES],
                }),
            },
        ));
    }
    let material = match form {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![non_zero; secret_form.declared_byte_length()]),
            });
            SingleUseMaterial::Secret(secret)
        }
        SingleUseFormDescriptor::PublicUnscoped {
            declared_byte_length,
            ..
        } => SingleUseMaterial::Public(vec![non_zero; declared_byte_length]),
    };
    FilesystemSingleUseToken::Wrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(form),
            material: Some(material),
        },
    ))
}

pub(super) fn arb_optional_merkle_product_for_form(
    optional_form: Option<MerkleRootForm>,
) -> BoxedStrategy<Option<MerkleRootProduct>> {
    match optional_form {
        None => Just(None).boxed(),
        Some(form) => (1_u8..=255_u8)
            .prop_map(move |fill| Some(build_merkle_root_product_for_form(form, fill)))
            .boxed(),
    }
}

fn arb_write_payload_for_form(
    write_form: AtomicWriteFormDescriptor,
) -> BoxedStrategy<FilesystemWritePayload> {
    match write_form.payload_persistence() {
        PayloadPersistenceClass::PublicOrAtRestCiphertext => {
            let max_sample =
                usize::try_from(write_form.max_payload_bytes().min(512_u64)).unwrap_or(512_usize);
            let len_strategy = prop_oneof![Just(0_usize), Just(max_sample), 0_usize..=max_sample,];
            len_strategy
                .prop_flat_map(|len| collection::vec(any::<u8>(), len))
                .prop_map(move |bytes| {
                    FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                        write_form,
                        content: FilesystemWriteContent::PublicOrAtRestCiphertext(bytes),
                    })
                    .expect("bounded public write payload satisfies try_new")
                })
                .boxed()
        }
        PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => (1_u8..=255_u8)
            .prop_map(move |fill| {
                let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(vec![fill; secret_form.declared_byte_length()]),
                });
                FilesystemWritePayload::try_new(FilesystemWritePayloadParams {
                    write_form,
                    content: FilesystemWriteContent::CustodyProtectedSecret(secret),
                })
                .expect("custody-protected secret write payload satisfies try_new")
            })
            .boxed(),
    }
}

fn arb_fresh_directive_for_plan(
    plan_params: FilesystemStagePlanParams,
) -> BoxedStrategy<FilesystemFreshOperationDirective> {
    match plan_params.operation_kind() {
        FilesystemOperationKind::EnsureScopedDirectory => {
            Just(FilesystemFreshOperationDirective::EnsureDirectory).boxed()
        }
        FilesystemOperationKind::ReadCommittedEntry => {
            let allows_secret = plan_params
                .holder_scope()
                .allows_custody_protected_secret_envelope()
                && !plan_params
                    .expected_input_forms()
                    .principal_permission_form()
                    .is_directory_posture();
            let secret_form_strategy = if allows_secret {
                prop_oneof![
                    Just(None),
                    (1_usize..=64_usize).prop_map(|declared_byte_length| {
                        Some(SecretFormDescriptor::WrappingKey {
                            declared_byte_length,
                        })
                    }),
                ]
                .boxed()
            } else {
                Just(None).boxed()
            };
            (
                arb_from_slice(&FilesystemMissingEntryPolicy::ALL),
                secret_form_strategy,
            )
                .prop_map(|(missing_entry_policy, optional_expected_secret_form)| {
                    FilesystemFreshOperationDirective::ReadEntry {
                        missing_entry_policy,
                        optional_expected_secret_form,
                    }
                })
                .boxed()
        }
        FilesystemOperationKind::AtomicTempThenRenameWrite => {
            Just(FilesystemFreshOperationDirective::AtomicWrite).boxed()
        }
        FilesystemOperationKind::FinalizeProvisionalWrite => {
            arb_staging_key_for_scope(IdempotencyScopeKind::SagaFinalizer)
                .prop_map(|provisional_staging_key| {
                    FilesystemFreshOperationDirective::FinalizeProvisional {
                        provisional_staging_key,
                    }
                })
                .boxed()
        }
        FilesystemOperationKind::CompensateProvisionalWrite => (
            arb_staging_key_for_scope(IdempotencyScopeKind::SagaCompensation),
            arb_from_slice(&CompensableRollbackMode::ALL),
        )
            .prop_map(|(provisional_staging_key, rollback_mode)| {
                FilesystemFreshOperationDirective::CompensateProvisional {
                    provisional_staging_key,
                    rollback_mode,
                }
            })
            .boxed(),
        FilesystemOperationKind::RemoveScopedEntry => {
            Just(FilesystemFreshOperationDirective::RemoveEntry).boxed()
        }
    }
}

/// Deterministic seeded multi-sample `proptest` strategy emitting valid [`FilesystemFreshInput`] envelopes aligned with `plan_params`.
pub fn arb_filesystem_fresh_input_for_plan(
    plan_params: FilesystemStagePlanParams,
) -> BoxedStrategy<FilesystemFreshInput> {
    let slots = plan_params.expected_input_forms();
    let write_strategy: BoxedStrategy<Option<FilesystemWritePayload>> =
        match slots.atomic_write_form() {
            None => Just(None).boxed(),
            Some(write_form) => arb_write_payload_for_form(write_form)
                .prop_map(Some)
                .boxed(),
        };
    let single_use_form = slots.single_use_input_form();
    let principal_permission = slots.principal_permission_form();

    (
        arb_fresh_directive_for_plan(plan_params),
        arb_target_path_for_descriptor(slots.target_path_form()),
        write_strategy,
        any::<bool>(),
        1_u8..=255_u8,
        arb_optional_merkle_product_for_form(slots.merkle_root_form()),
    )
        .prop_map(
            move |(
                directive,
                target_path,
                optional_write_payload,
                prefer_deployment_allocation,
                token_fill,
                optional_merkle_root,
            )| {
                let optional_single_use_token = single_use_form.map(|form| {
                    build_single_use_token_for_form(form, prefer_deployment_allocation, token_fill)
                });
                FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive,
                    target_path,
                    principal_permission,
                    optional_write_payload,
                    optional_single_use_token,
                    optional_merkle_root,
                })
                .expect("plan-aligned FilesystemFreshInputParams satisfy try_new")
            },
        )
        .boxed()
}

/// Deterministic seeded multi-sample `proptest` strategy emitting valid [`FilesystemResumeInput`] envelopes aligned with `plan_params`.
pub fn arb_filesystem_resume_input_for_plan(
    plan_params: FilesystemStagePlanParams,
) -> BoxedStrategy<FilesystemResumeInput> {
    let slots = plan_params.expected_input_forms();
    let principal_permission = slots.principal_permission_form();
    let holder_scope = plan_params.holder_scope();

    let directive_strategy: BoxedStrategy<FilesystemResumeOperationDirective> =
        match plan_params.operation_kind() {
            FilesystemOperationKind::EnsureScopedDirectory
            | FilesystemOperationKind::ReadCommittedEntry => {
                Just(FilesystemResumeOperationDirective::EnsureDirectory).boxed()
            }
            FilesystemOperationKind::AtomicTempThenRenameWrite => {
                let write_form = slots
                    .atomic_write_form()
                    .expect("AtomicTempThenRenameWrite stage carries atomic_write_form");
                let max_bytes = write_form.max_payload_bytes();
                (
                    arb_staging_key_for_scope(IdempotencyScopeKind::StageExecution),
                    prop_oneof![
                        Just(None),
                        Just(Some(0_u64)),
                        Just(Some(max_bytes)),
                        (0_u64..=max_bytes).prop_map(Some),
                    ],
                )
                    .prop_map(move |(prior_staging_key, optional_expected_byte_length)| {
                        FilesystemResumeOperationDirective::AtomicWrite {
                            prior_staging_key,
                            replacement_policy: write_form.replacement_policy(),
                            settled_output_custody: write_form.settled_output_custody(),
                            optional_expected_byte_length,
                        }
                    })
                    .boxed()
            }
            FilesystemOperationKind::FinalizeProvisionalWrite => {
                arb_staging_key_for_scope(IdempotencyScopeKind::SagaFinalizer)
                    .prop_map(|provisional_staging_key| {
                        FilesystemResumeOperationDirective::FinalizeProvisional {
                            provisional_staging_key,
                        }
                    })
                    .boxed()
            }
            FilesystemOperationKind::CompensateProvisionalWrite => (
                arb_staging_key_for_scope(IdempotencyScopeKind::SagaCompensation),
                arb_from_slice(&CompensableRollbackMode::ALL),
            )
                .prop_map(|(provisional_staging_key, rollback_mode)| {
                    FilesystemResumeOperationDirective::CompensateProvisional {
                        provisional_staging_key,
                        rollback_mode,
                    }
                })
                .boxed(),
            FilesystemOperationKind::RemoveScopedEntry => {
                Just(FilesystemResumeOperationDirective::RemoveEntry).boxed()
            }
        };

    let required_merkle_form = slots.merkle_root_form().or(match holder_scope {
        FilesystemHolderScope::PlaintextCasStore => Some(MerkleRootForm::PlaintextPublic {
            codec_kind: protocol_products::merkle_commitment::MerkleCodecKind::FieldFrame,
        }),
        FilesystemHolderScope::CiphertextStore => Some(MerkleRootForm::Ciphertext {
            scheme_id: protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: protocol_products::merkle_commitment::MerkleCodecKind::FieldFrame,
        }),
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => None,
    });

    (
        directive_strategy,
        arb_target_path_for_descriptor(slots.target_path_form()),
        arb_optional_merkle_product_for_form(required_merkle_form),
    )
        .prop_map(move |(directive, target_path, optional_merkle_root)| {
            FilesystemResumeInput::try_new(FilesystemResumeInputParams {
                directive,
                target_path,
                principal_permission,
                optional_merkle_root,
            })
            .expect("plan-aligned FilesystemResumeInputParams satisfy try_new")
        })
        .boxed()
}
