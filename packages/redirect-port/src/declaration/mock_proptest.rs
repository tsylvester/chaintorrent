//! Deterministic seeded `proptest` form and value strategies for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use super::interface::{
    MAX_PASSTHROUGH_SCOPE_COUNT, MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT,
    RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotForm, RedirectFinalityMode, RedirectIdentifier, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParams, RedirectOperationKind, RedirectOutput,
    RedirectOutputSlotForms, RedirectPassthroughCount, RedirectPassthroughCountConstructorParams,
    RedirectPresentRootForm, RedirectPriorConfigBaseline, RedirectScope, RedirectScopeForm,
    RedirectScopedBindingForm, RedirectSnapshotLifecycleState, RedirectStagePlanParams,
};
use super::mock_runtime::{
    absent_merkle_root_product_for_present_form, merkle_root_product_for_present_form,
    scoped_binding_for_form,
};

fn arb_present_root_form() -> BoxedStrategy<RedirectPresentRootForm> {
    let codec = select(MerkleCodecKind::ALL.to_vec());
    let scheme = select(CommitmentSchemeId::ALL.to_vec());
    prop_oneof![
        codec.clone().prop_map(|codec_kind| {
            RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind }
        }),
        (scheme, codec).prop_map(|(scheme_id, codec_kind)| {
            RedirectPresentRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            }
        }),
    ]
    .boxed()
}

fn arb_scoped_binding_form() -> BoxedStrategy<RedirectScopedBindingForm> {
    let root = arb_present_root_form();
    prop_oneof![
        proptest::strategy::Just(RedirectScopedBindingForm::User),
        root.clone().prop_map(|directory_root_form| {
            RedirectScopedBindingForm::Project {
                directory_root_form,
            }
        }),
        root.clone().prop_map(|directory_root_form| {
            RedirectScopedBindingForm::Workspace {
                directory_root_form,
            }
        }),
        proptest::strategy::Just(RedirectScopedBindingForm::ProxyUser),
        root.clone().prop_map(|directory_root_form| {
            RedirectScopedBindingForm::ProxyDirectory {
                directory_root_form,
            }
        }),
        proptest::strategy::Just(RedirectScopedBindingForm::CustomRegistryUser),
        root.prop_map(|directory_root_form| {
            RedirectScopedBindingForm::CustomRegistryDirectory {
                directory_root_form,
            }
        }),
    ]
    .boxed()
}

fn arb_loopback_port() -> BoxedStrategy<RedirectLoopbackPort> {
    prop_oneof![
        proptest::strategy::Just(MIN_REDIRECT_LOOPBACK_PORT),
        proptest::strategy::Just(MAX_REDIRECT_LOOPBACK_PORT),
        MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT,
    ]
    .prop_map(|port| {
        RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port }).expect(
            "generated port lies within MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT",
        )
    })
    .boxed()
}

fn arb_passthrough_count() -> BoxedStrategy<RedirectPassthroughCount> {
    prop_oneof![
        proptest::strategy::Just(0_u16),
        proptest::strategy::Just(MAX_PASSTHROUGH_SCOPE_COUNT),
        0_u16..=MAX_PASSTHROUGH_SCOPE_COUNT,
    ]
    .prop_map(|count| {
        RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams { count })
            .expect("generated count lies within 0..=MAX_PASSTHROUGH_SCOPE_COUNT")
    })
    .boxed()
}

fn arb_principal_for_form(form: PrincipalIdFormDescriptor) -> BoxedStrategy<PrincipalId> {
    (1_u8..=u8::MAX)
        .prop_map(move |fill| {
            let view = match form {
                PrincipalIdFormDescriptor::EvmBytes20 => {
                    PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                    })
                }
                PrincipalIdFormDescriptor::ProtocolBytes64 => {
                    PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                    })
                }
            };
            PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: form,
                view,
            })
            .expect("non-zero fill byte produces a valid PrincipalId for its form")
        })
        .boxed()
}

fn arb_execution_key() -> BoxedStrategy<ExecutionStageIdempotencyKey> {
    (
        select(ExecutionIdempotencyScopeKind::ALL.to_vec()),
        1_u8..=u8::MAX,
        1_u8..=u8::MAX,
        prop_oneof![
            proptest::strategy::Just(MIN_ISSUED_AT_UNIX_MILLIS),
            proptest::strategy::Just(u64::MAX),
            MIN_ISSUED_AT_UNIX_MILLIS..=1_900_000_000_000_u64,
        ],
    )
        .prop_map(
            |(scope_kind, corr_fill, stage_fill, issued_at_unix_millis)| {
                ExecutionStageIdempotencyKey::try_new(
                    ExecutionStageIdempotencyKeyConstructorParams {
                        scope_kind,
                        correlation_id: [corr_fill; CORRELATION_ID_BYTE_LENGTH],
                        stage_identity_digest: [stage_fill; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                        issued_at_unix_millis,
                    },
                )
                .expect("non-zero fill bytes and timestamp satisfy ExecutionStageIdempotencyKey")
            },
        )
        .boxed()
}

/// Deterministic seeded `proptest` strategy covering every [`RedirectScopeForm`] closed-set combination.
pub fn arb_redirect_scope_form() -> BoxedStrategy<RedirectScopeForm> {
    (
        select(RedirectIdentifier::ALL.to_vec()),
        arb_scoped_binding_form(),
        select(RedirectBackupPolicy::ALL.to_vec()),
        select(PrincipalIdFormDescriptor::ALL.to_vec()),
        arb_present_root_form(),
    )
        .prop_map(
            |(member, scoped_binding, backup_policy, principal_form, applied_config_root_form)| {
                RedirectScopeForm {
                    member,
                    scoped_binding,
                    backup_policy,
                    principal_form,
                    applied_config_root_form,
                }
            },
        )
        .boxed()
}

/// Deterministic seeded `proptest` strategy covering every [`RedirectBackupSnapshotForm`] closed-set combination.
pub fn arb_redirect_backup_snapshot_form() -> BoxedStrategy<RedirectBackupSnapshotForm> {
    (
        select(RedirectIdentifier::ALL.to_vec()),
        arb_scoped_binding_form(),
        select(RedirectBackupPolicy::ALL.to_vec()),
        select(PrincipalIdFormDescriptor::ALL.to_vec()),
        arb_present_root_form(),
        select(RedirectSnapshotLifecycleState::ALL.to_vec()),
    )
        .prop_map(
            |(
                member,
                scoped_binding,
                backup_policy,
                principal_form,
                config_root_form,
                lifecycle_state,
            )| RedirectBackupSnapshotForm {
                member,
                scoped_binding,
                backup_policy,
                principal_form,
                config_root_form,
                lifecycle_state,
            },
        )
        .boxed()
}

/// Deterministic seeded `proptest` strategy covering all [`RedirectStagePlanParams`] closed-set variants and loopback port extremes.
pub fn arb_redirect_stage_plan_params() -> BoxedStrategy<RedirectStagePlanParams> {
    (
        select(RedirectOperationKind::ALL.to_vec()),
        select(RedirectScope::ALL.to_vec()),
        select(RedirectBackupPolicy::ALL.to_vec()),
        select(RedirectFinalityMode::ALL.to_vec()),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        arb_loopback_port(),
    )
        .prop_map(
            |(
                operation,
                scope,
                backup_policy,
                finality_mode,
                compensation_wired,
                finalizer_wired,
                allow_crash_repetition,
                loopback_port,
            )| RedirectStagePlanParams {
                operation,
                scope,
                backup_policy,
                finality_mode,
                compensation_wired,
                finalizer_wired,
                allow_crash_repetition,
                loopback_port,
            },
        )
        .boxed()
}

/// Deterministic seeded `proptest` strategy generating validated [`RedirectBackupSnapshot`] values conforming to `form`.
pub fn arb_redirect_backup_snapshot_for_form(
    form: RedirectBackupSnapshotForm,
) -> BoxedStrategy<RedirectBackupSnapshot> {
    let prior_baseline = prop_oneof![
        proptest::strategy::Just(RedirectPriorConfigBaseline::PriorAbsent {
            absent_root: absent_merkle_root_product_for_present_form(form.config_root_form),
        }),
        (1_u8..=u8::MAX, arb_passthrough_count()).prop_map(
            move |(prior_fill, preserved_passthrough_count)| {
                RedirectPriorConfigBaseline::PriorPresent {
                    prior_root: merkle_root_product_for_present_form(
                        form.config_root_form,
                        prior_fill,
                    ),
                    preserved_passthrough_count,
                }
            },
        ),
    ];
    (
        arb_execution_key(),
        arb_principal_for_form(form.principal_form),
        1_u8..=u8::MAX,
        arb_loopback_port(),
        prior_baseline,
        1_u8..=u8::MAX,
    )
        .prop_map(
            move |(
                originating_key,
                authorizing_principal,
                dir_fill,
                loopback_port,
                prior_baseline,
                applied_fill,
            )| {
                RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
                    form,
                    originating_key,
                    authorizing_principal,
                    scoped_binding: scoped_binding_for_form(form.scoped_binding, dir_fill),
                    loopback_port,
                    prior_baseline,
                    applied_config_root: merkle_root_product_for_present_form(
                        form.config_root_form,
                        applied_fill,
                    ),
                })
                .expect("generated RedirectBackupSnapshot conforms to its declared form")
            },
        )
        .boxed()
}

/// Deterministic seeded `proptest` strategy generating validated [`RedirectOutput`] values conforming to `forms`.
pub fn arb_redirect_output_for_forms(
    forms: RedirectOutputSlotForms,
) -> BoxedStrategy<RedirectOutput> {
    let operation = forms.operation;
    let active_scope_form = forms.active_scope_form;
    arb_redirect_backup_snapshot_for_form(forms.backup_snapshot_form)
        .prop_map(move |backup_snapshot| RedirectOutput {
            operation,
            active_scope_form,
            backup_snapshot,
        })
        .boxed()
}
