//! Internal `proptest` component strategies for [`super::mock_proptest`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, INITIAL_FENCING_TOKEN_VALUE, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams, ObservedSettlementFactKind,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use proptest::collection;
use proptest::option;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, arb_compatibility_suite_id,
    arb_deployment_id, arb_entitlement_id_for_form, arb_interval_index_for_form,
    arb_parameter_set_digest, arb_payment_asset_id_for_form, arb_principal_id_for_form,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
    IntentActionKind, IntentNonce, IntentNonceConstructorParams, VoucherNonce,
    VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, build_handshake_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    CORRELATION_ID_BYTE_LENGTH, DegradedDependencyKind, EscalatedCapabilityKind,
    EscalatedDurableJobState, EscalationCompatibilityStatus, EscalationProtocolProfile,
    MAX_COMPENSATION_TRAIL_STEPS, MAX_ESCALATION_ATTEMPT_COUNT, MAX_SECRET_BYTE_LENGTH,
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_COMPENSATION_TRAIL_STEPS, MIN_ESCALATION_ATTEMPT_COUNT,
    MIN_ISSUED_AT_UNIX_MILLIS, MIN_SECRET_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
    OperatorEscalationIncidentKind, OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use super::interface_forms_and_products::{
    CompensationStepSummary, ContentCommitmentAnchor, CustodiedMaterialSummary,
    EscalationDiagnosticContext, EscalationReplayWitness, ProtocolEscalationAnchor,
};

pub(super) fn arb_non_zero_fixed_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut low = [0_u8; N];
    if let Some(last) = low.last_mut() {
        *last = 1_u8;
    }
    let max = [u8::MAX; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        move |(idx, nz, raw)| {
            let mut out = [0_u8; N];
            out.copy_from_slice(&raw);
            out[idx] = nz;
            out
        },
    );
    prop_oneof![Just(low), Just(max), interior].boxed()
}

pub(super) fn arb_admitted_scope(
    incident_kind: OperatorEscalationIncidentKind,
) -> BoxedStrategy<IdempotencyScopeKind> {
    match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => select(vec![
            IdempotencyScopeKind::SagaRun,
            IdempotencyScopeKind::StageExecution,
            IdempotencyScopeKind::InnerFamilyCall,
            IdempotencyScopeKind::SagaFinalizer,
        ])
        .boxed(),
        OperatorEscalationIncidentKind::CompensationFailure => select(vec![
            IdempotencyScopeKind::SagaCompensation,
            IdempotencyScopeKind::SagaRun,
        ])
        .boxed(),
    }
}

pub(super) fn arb_admitted_job_state(
    incident_kind: OperatorEscalationIncidentKind,
) -> BoxedStrategy<EscalatedDurableJobState> {
    match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => select(vec![
            EscalatedDurableJobState::LapsedInFlightUnresolvable,
            EscalatedDurableJobState::SupersededTokenObserved,
            EscalatedDurableJobState::CustodyFingerprintDiverged,
            EscalatedDurableJobState::FinalizerBlocked,
        ])
        .boxed(),
        OperatorEscalationIncidentKind::CompensationFailure => {
            Just(EscalatedDurableJobState::CompensationHalted).boxed()
        }
    }
}

pub(super) fn arb_stage_key(
    incident_kind: OperatorEscalationIncidentKind,
) -> BoxedStrategy<StageIdempotencyKey> {
    (
        arb_admitted_scope(incident_kind),
        arb_non_zero_fixed_bytes::<CORRELATION_ID_BYTE_LENGTH>(),
        arb_non_zero_fixed_bytes::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(),
        prop_oneof![
            Just(MIN_ISSUED_AT_UNIX_MILLIS),
            1_700_000_000_000_u64..1_900_000_000_000_u64,
            Just(u64::MAX - 10_000),
        ],
    )
        .prop_map(
            |(scope_kind, correlation_id, stage_identity_digest, issued_at_unix_millis)| {
                StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                    scope_kind,
                    correlation_id,
                    stage_identity_digest,
                    issued_at_unix_millis,
                })
                .expect("non-zero identity arrays and positive timestamp construct valid StageIdempotencyKey")
            },
        )
        .boxed()
}

pub(super) fn arb_fencing_token() -> BoxedStrategy<FencingToken> {
    prop_oneof![
        Just(INITIAL_FENCING_TOKEN_VALUE),
        2_u64..1_000_000_u64,
        Just(u64::MAX),
    ]
    .prop_map(|sequence| {
        FencingToken::try_new(FencingTokenConstructorParams { sequence })
            .expect("positive sequence constructs valid FencingToken")
    })
    .boxed()
}

pub(super) fn arb_input_fingerprint() -> BoxedStrategy<InputFingerprint> {
    arb_non_zero_fixed_bytes::<64>()
        .prop_map(|bytes| {
            InputFingerprint::try_new(InputFingerprintConstructorParams {
                digest: KeyedDigest { bytes },
            })
            .expect("non-zero 64-byte digest constructs valid InputFingerprint")
        })
        .boxed()
}

fn arb_custodied_secret_form() -> BoxedStrategy<SecretFormDescriptor> {
    let len_strat = prop_oneof![
        Just(MIN_SECRET_BYTE_LENGTH),
        2_usize..4_096_usize,
        Just(MAX_SECRET_BYTE_LENGTH),
    ];
    (0_u8..7_u8, len_strat)
        .prop_map(|(variant, declared_byte_length)| match variant {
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

fn arb_custodied_single_use_form() -> BoxedStrategy<SingleUseFormDescriptor> {
    let pub_len = prop_oneof![
        Just(MIN_SINGLE_USE_BYTE_LENGTH),
        2_usize..4_096_usize,
        Just(MAX_SINGLE_USE_BYTE_LENGTH),
    ];
    let secret_backed =
        (0_u8..3_u8, arb_custodied_secret_form()).prop_map(|(scope_idx, secret_form)| {
            match scope_idx {
                0 => SingleUseFormDescriptor::Unscoped { secret_form },
                1 => SingleUseFormDescriptor::AssetScoped { secret_form },
                _ => SingleUseFormDescriptor::EntitlementScoped { secret_form },
            }
        });
    let public_backed = (select(PublicSingleUseMaterialKind::ALL.to_vec()), pub_len).prop_map(
        |(material_kind, declared_byte_length)| SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length,
        },
    );
    prop_oneof![secret_backed, public_backed].boxed()
}

fn arb_content_commitment_anchor() -> BoxedStrategy<ContentCommitmentAnchor> {
    (
        select(MerkleObjectRole::ALL.to_vec()),
        select(CommitmentSchemeId::ALL.to_vec()),
    )
        .prop_map(|(object_role, scheme_id)| ContentCommitmentAnchor {
            object_role,
            merkle_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: None,
            }),
        })
        .boxed()
}

fn arb_custodied_material_summary() -> BoxedStrategy<CustodiedMaterialSummary> {
    (
        option::of(arb_custodied_secret_form()),
        option::of(arb_custodied_single_use_form()),
        option::of(arb_content_commitment_anchor()),
    )
        .prop_map(
            |(custodied_secret_form, custodied_single_use_form, content_commitment)| {
                CustodiedMaterialSummary {
                    custodied_secret_form,
                    custodied_single_use_form,
                    content_commitment,
                }
            },
        )
        .boxed()
}

fn arb_replay_witness() -> BoxedStrategy<EscalationReplayWitness> {
    let intent_arm = (
        select(IntentActionKind::ALL.to_vec()),
        prop_oneof![Just(0_u64), 1_u64..100_000_u64, Just(u64::MAX)],
    )
        .prop_map(
            |(action_kind, counter)| EscalationReplayWitness::AccountIntent {
                action_kind,
                intent_nonce: IntentNonce::try_new(IntentNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    counter,
                })
                .expect("IntentCounter constructs valid IntentNonce"),
            },
        );
    let voucher_arm = (
        select(ClaimProofClassIdentifier::ALL.to_vec()),
        prop_oneof![Just(1_u64), 2_u64..100_000_u64, Just(u64::MAX)],
    )
        .prop_map(
            |(proof_class, nonce)| EscalationReplayWitness::EscrowClaimVoucher {
                proof_class,
                voucher_nonce: VoucherNonce::try_new(VoucherNonceConstructorParams {
                    replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                    nonce,
                })
                .expect("positive nonce constructs valid VoucherNonce"),
            },
        );
    let rotation_arm =
        prop_oneof![Just(1_u64), 2_u64..10_000_u64, Just(u64::MAX)].prop_map(|rotation_counter| {
            EscalationReplayWitness::AnchorKeyRotation {
                rotation_counter,
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
            }
        });
    prop_oneof![intent_arm, voucher_arm, rotation_arm].boxed()
}

pub(super) fn arb_protocol_escalation_anchor(
    profile: EscalationProtocolProfile,
) -> BoxedStrategy<ProtocolEscalationAnchor> {
    let (namespace, principal_form, entitlement_form) = match profile {
        EscalationProtocolProfile::HostOnly | EscalationProtocolProfile::BaseEvm => (
            Caip2ChainNamespace::Eip155,
            PrincipalIdFormDescriptor::EvmBytes20,
            EntitlementIdFormDescriptor::EvmUint256,
        ),
        EscalationProtocolProfile::ChainPq => (
            Caip2ChainNamespace::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
        ),
    };
    let chain_strat = prop_oneof![Just(1_u64), 8_453_u64..999_999_u64, Just(u64::MAX)].prop_map(
        move |chain_id| {
            Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                namespace,
                chain_id,
            })
            .expect("positive chain_id constructs valid Caip2ChainId")
        },
    );
    let interval_strat = Union::new(
        IntervalIndexFormDescriptor::ALL
            .iter()
            .copied()
            .map(arb_interval_index_for_form),
    )
    .boxed();
    let asset_strat = Union::new(
        PaymentAssetIdFormDescriptor::ALL
            .iter()
            .copied()
            .map(arb_payment_asset_id_for_form),
    )
    .boxed();
    let hk_strat = select(HandshakeKeyCommitmentFormDescriptor::ALL.to_vec()).prop_map(|form| {
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        })
    });
    (
        (
            chain_strat,
            option::of(arb_deployment_id()),
            option::of(arb_compatibility_suite_id()),
            option::of(arb_parameter_set_digest()),
            option::of(arb_principal_id_for_form(principal_form)),
            option::of(arb_entitlement_id_for_form(entitlement_form)),
        ),
        (
            option::of(interval_strat),
            option::of(select(SettlementTierIdentifier::ALL.to_vec())),
            option::of(asset_strat),
            option::of(hk_strat),
            option::of(select(CredentialForm::ALL.to_vec())),
            option::of(arb_replay_witness()),
        ),
    )
        .prop_map(
            |(
                (
                    caip2_chain_id,
                    deployment_id,
                    compatibility_suite_id,
                    parameter_set_digest,
                    principal_id,
                    entitlement_id,
                ),
                (
                    interval_index,
                    settlement_tier,
                    payment_asset_id,
                    handshake_key_commitment,
                    credential_form,
                    replay_witness,
                ),
            )| ProtocolEscalationAnchor {
                caip2_chain_id,
                deployment_id,
                compatibility_suite_id,
                parameter_set_digest,
                principal_id,
                entitlement_id,
                interval_index,
                settlement_tier,
                payment_asset_id,
                handshake_key_commitment,
                credential_form,
                replay_witness,
            },
        )
        .boxed()
}

pub(super) fn arb_diagnostic_context(
    incident_kind: OperatorEscalationIncidentKind,
) -> BoxedStrategy<EscalationDiagnosticContext> {
    (
        (
            arb_stage_key(incident_kind),
            arb_fencing_token(),
            arb_input_fingerprint(),
            prop_oneof![Just(0_u64), 1_u64..10_000_u64],
            prop_oneof![
                Just(MIN_ESCALATION_ATTEMPT_COUNT),
                2_u32..256_u32,
                Just(MAX_ESCALATION_ATTEMPT_COUNT),
            ],
            option::of(select(ObservedSettlementFactKind::ALL.to_vec())),
        ),
        (
            select(EscalatedCapabilityKind::ALL.to_vec()),
            select(DegradedDependencyKind::ALL.to_vec()),
            select(EscalationCompatibilityStatus::ALL.to_vec()),
            arb_admitted_job_state(incident_kind),
            select(OperatorRecoveryAction::ALL.to_vec()),
            arb_custodied_material_summary(),
        ),
    )
        .prop_map(
            |(
                (
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    ts_delta,
                    attempt_count,
                    observed_settlement_fact,
                ),
                (
                    failed_capability,
                    degraded_dependency,
                    compatibility_status,
                    durable_job_state,
                    recovery_action,
                    custodied_material,
                ),
            )| EscalationDiagnosticContext {
                idempotency_key,
                fencing_token,
                input_fingerprint,
                escalated_at_unix_millis: idempotency_key
                    .issued_at_unix_millis()
                    .saturating_add(ts_delta),
                attempt_count,
                observed_settlement_fact,
                failed_capability,
                degraded_dependency,
                compatibility_status,
                durable_job_state,
                recovery_action,
                custodied_material,
            },
        )
        .boxed()
}

pub(super) fn arb_compensation_steps(
    correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    issued_at_unix_millis: u64,
) -> BoxedStrategy<Vec<CompensationStepSummary>> {
    let step = (
        arb_non_zero_fixed_bytes::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(),
        arb_fencing_token(),
        select(EscalatedCapabilityKind::ALL.to_vec()),
        option::of(select(ObservedSettlementFactKind::ALL.to_vec())),
    )
        .prop_map(
            move |(
                stage_identity_digest,
                fencing_token,
                failed_capability,
                observed_settlement_fact,
            )| {
                let step_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                    scope_kind: IdempotencyScopeKind::SagaCompensation,
                    correlation_id,
                    stage_identity_digest,
                    issued_at_unix_millis,
                })
                .expect("SagaCompensation step key constructs validly");
                CompensationStepSummary {
                    step_key,
                    fencing_token,
                    failed_capability,
                    observed_settlement_fact,
                }
            },
        );
    prop_oneof![
        collection::vec(step.clone(), MIN_COMPENSATION_TRAIL_STEPS..=4),
        collection::vec(
            step,
            MAX_COMPENSATION_TRAIL_STEPS..=MAX_COMPENSATION_TRAIL_STEPS
        ),
    ]
    .boxed()
}
