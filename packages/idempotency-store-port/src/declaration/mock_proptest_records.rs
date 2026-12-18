//! Multi-sample seeded `proptest` strategies (`arb_*`) for deduplication identities and outcome forms/records in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingTokenConstructorParams, INITIAL_FENCING_TOKEN_VALUE,
    IdempotencyScopeKind, InputFingerprintConstructorParams, MAX_SETTLED_OUTPUT_SLOTS,
    MIN_ISSUED_AT_UNIX_MILLIS, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use proptest::collection;
use proptest::option;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    arb_deployment_id, arb_entitlement_id, arb_interval_index, arb_principal_id_for_form,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParams, VoucherNonce, VoucherNonceConstructorParams,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use super::interface::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    MAX_LOCAL_DEDUPLICATION_LABEL_BYTES, MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES,
    MIN_LOCAL_DEDUPLICATION_LABEL_BYTES, ObservedSettlementOutcomeRecord,
    ObservedSettlementOutcomeRecordConstructorParams, OutcomeOutputSlotDeclaration,
    OutcomeOutputSlotDeclarationConstructorParams, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams,
};
use super::mock::default_custody_slot_form;
use super::mock_proptest::{
    arb_idempotency_namespace, arb_non_zero_keyed_digest, arb_single_use_custody_slot_form,
};

const HOST_LABEL_EDGE_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-:/";

fn arb_non_zero_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut low = [0_u8; N];
    low[N - 1] = 1_u8;
    let max = [u8::MAX; N];
    let interior =
        (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(|(idx, nz, raw)| {
            let mut out = [0_u8; N];
            out.copy_from_slice(&raw);
            out[idx] = nz;
            out
        });
    prop_oneof![Just(low), Just(max), interior].boxed()
}

pub(super) fn arb_stage_key_for_scope(
    scope_kind: IdempotencyScopeKind,
) -> BoxedStrategy<StageIdempotencyKey> {
    (
        arb_non_zero_bytes::<CORRELATION_ID_BYTE_LENGTH>(),
        arb_non_zero_bytes::<STAGE_IDENTITY_DIGEST_BYTE_LENGTH>(),
        prop_oneof![
            Just(MIN_ISSUED_AT_UNIX_MILLIS),
            1_700_000_000_000_u64..=1_900_000_000_000_u64,
        ],
    )
        .prop_map(
            move |(correlation_id, stage_identity_digest, issued_at_unix_millis)| {
                StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                    scope_kind,
                    correlation_id,
                    stage_identity_digest,
                    issued_at_unix_millis,
                })
                .expect(
                    "non-zero identity bytes and nonzero timestamp construct StageIdempotencyKey",
                )
            },
        )
        .boxed()
}

fn arb_merkle_root_any_scheme() -> BoxedStrategy<MerkleRoot> {
    (
        sample::select(CommitmentSchemeId::ALL.to_vec()),
        arb_non_zero_bytes::<32>(),
        any::<[u8; 32]>(),
    )
        .prop_map(|(scheme_id, first_half, second_half)| {
            let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            bytes[..32].copy_from_slice(&first_half);
            if scheme_id == CommitmentSchemeId::CtMerkle512_4kV1 {
                bytes[32..].copy_from_slice(&second_half);
            }
            MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
                .expect("canonical scheme-padded non-zero bytes construct MerkleRoot")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`ServiceDeduplicationIdentity`].
pub fn arb_service_deduplication_identity() -> BoxedStrategy<ServiceDeduplicationIdentity> {
    let chain_id_num = prop_oneof![Just(1_u64), Just(8_453_u64), 2_u64..=1_000_000_u64];
    let chain_intent_arm =
        (
            sample::select(Caip2ChainNamespace::ALL.to_vec()),
            chain_id_num.clone(),
            sample::select(IntentActionKind::ALL.to_vec()),
            prop_oneof![Just(0_u64), Just(u64::MAX), 1_u64..=1_000_000_u64],
        )
            .prop_flat_map(|(namespace, chain_num, action_kind, counter)| {
                let principal_form = match namespace {
                    Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
                    Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
                };
                (
                    Just((namespace, chain_num, action_kind, counter)),
                    arb_principal_id_for_form(principal_form),
                )
            })
            .prop_map(
                |((namespace, chain_num, action_kind, counter), acting_principal)| {
                    let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                        namespace,
                        chain_id: chain_num,
                    })
                    .expect("non-zero numeric chain_id constructs Caip2ChainId");
                    let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                        counter,
                    })
                    .expect("IntentCounter constructs IntentNonce");
                    ServiceDeduplicationIdentity::try_new(
                ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                    chain_id,
                    acting_principal,
                    action_kind,
                    intent_nonce,
                },
            )
            .expect("aligned CAIP-2 namespace and PrincipalId construct ChainIntent deduplication")
                },
            );
    let voucher_arm = (
        sample::select(Caip2ChainNamespace::ALL.to_vec()),
        chain_id_num,
        arb_non_zero_bytes::<BYTES64_IDENTIFIER_BYTES>(),
        prop_oneof![Just(1_u64), Just(u64::MAX), 2_u64..=1_000_000_u64],
    )
        .prop_map(|(namespace, chain_num, verifier_key_id, nonce)| {
            let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                namespace,
                chain_id: chain_num,
            })
            .expect("non-zero numeric chain_id constructs Caip2ChainId");
            let voucher_nonce = VoucherNonce::try_new(VoucherNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                nonce,
            })
            .expect("non-zero voucher nonce constructs VoucherNonce");
            ServiceDeduplicationIdentity::try_new(
                ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                    chain_id,
                    verifier_key_id,
                    voucher_nonce,
                },
            )
            .expect("non-zero verifier_key_id constructs ClaimVoucher deduplication")
        });
    let rotation_arm = (
        sample::select(PrincipalIdFormDescriptor::ALL.to_vec())
            .prop_flat_map(arb_principal_id_for_form),
        sample::select(PqKeyCommitmentFormDescriptor::ALL.to_vec()),
        prop_oneof![Just(1_u64), Just(u64::MAX), 2_u64..=1_000_000_u64],
    )
        .prop_map(|(acting_principal, pq_commitment_form, rotation_counter)| {
            ServiceDeduplicationIdentity::try_new(
                ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                    acting_principal,
                    pq_commitment_form,
                    signer_scheme: SignatureSchemeId::MlDsa87,
                    replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                    rotation_counter,
                },
            )
            .expect("MlDsa87 RotationCounter constructs KeyRotation deduplication")
        });
    let registry_arm = (
        arb_deployment_id(),
        option::of(arb_entitlement_id()),
        option::of(arb_interval_index()),
        sample::select(SettlementTierIdentifier::ALL.to_vec()),
    )
        .prop_map(
            |(deployment_id, entitlement_id, interval_index, minimum_tier)| {
                ServiceDeduplicationIdentity::try_new(
                    ServiceDeduplicationIdentityConstructorParams::RegistryDeployment {
                        deployment_id,
                        entitlement_id,
                        interval_index,
                        minimum_tier,
                    },
                )
                .expect("valid deployment products construct RegistryDeployment deduplication")
            },
        );
    let merkle_arm = arb_merkle_root_any_scheme().prop_map(|artifact_root| {
        ServiceDeduplicationIdentity::try_new(
            ServiceDeduplicationIdentityConstructorParams::MerkleArtifact { artifact_root },
        )
        .expect("valid MerkleRoot constructs MerkleArtifact deduplication")
    });
    let host_len = prop_oneof![
        Just(MIN_LOCAL_DEDUPLICATION_LABEL_BYTES),
        Just(MAX_LOCAL_DEDUPLICATION_LABEL_BYTES),
        2_usize..=64_usize,
    ];
    let host_arm = host_len
        .prop_flat_map(|len| collection::vec(0_usize..HOST_LABEL_EDGE_ALPHABET.len(), len))
        .prop_map(|indices| {
            let bytes: Vec<u8> = indices
                .into_iter()
                .map(|idx| HOST_LABEL_EDGE_ALPHABET[idx])
                .collect();
            let resource_label =
                String::from_utf8(bytes).expect("printable ASCII label forms valid UTF-8");
            ServiceDeduplicationIdentity::try_new(
                ServiceDeduplicationIdentityConstructorParams::HostResource { resource_label },
            )
            .expect("printable non-whitespace ASCII label constructs HostResource deduplication")
        });
    prop_oneof![
        chain_intent_arm,
        voucher_arm,
        rotation_arm,
        registry_arm,
        merkle_arm,
        host_arm,
    ]
    .boxed()
}

fn arb_outcome_output_slot_declaration_for_index(
    slot_index: u16,
) -> BoxedStrategy<OutcomeOutputSlotDeclaration> {
    (
        sample::select(OutputSlotCustodyMode::ALL.to_vec()),
        arb_single_use_custody_slot_form(),
    )
        .prop_map(move |(custody_mode, candidate_form)| {
            let single_use_custody_form = if custody_mode.is_single_use() {
                if candidate_form.requires_at_rest_encryption() == custody_mode.is_encrypted_at_rest()
                {
                    Some(candidate_form)
                } else {
                    Some(default_custody_slot_form(custody_mode.is_encrypted_at_rest()))
                }
            } else {
                None
            };
            OutcomeOutputSlotDeclaration::try_new(OutcomeOutputSlotDeclarationConstructorParams {
                slot_index,
                custody_mode,
                single_use_custody_form,
            })
            .expect("aligned custody mode and single-use custody form construct output slot declaration")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`OutcomeOutputSlotDeclaration`].
pub fn arb_outcome_output_slot_declaration() -> BoxedStrategy<OutcomeOutputSlotDeclaration> {
    (0_u16..=64_u16)
        .prop_flat_map(arb_outcome_output_slot_declaration_for_index)
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`ObservedSettlementOutcomeRecord`].
pub fn arb_observed_settlement_outcome_record() -> BoxedStrategy<ObservedSettlementOutcomeRecord> {
    let stage_scopes = vec![
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    (
        arb_idempotency_namespace(),
        sample::select(stage_scopes).prop_flat_map(arb_stage_key_for_scope),
        arb_non_zero_keyed_digest(),
        option::of(arb_service_deduplication_identity()),
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        1_u64..=1_000_u64,
        sample::select(ObservedSettlementFactKind::ALL.to_vec()),
        0_u64..=30_000_u64,
        0_u64..=30_000_u64,
        0_usize..=32_usize,
        1_u8..=u8::MAX,
    )
        .prop_map(
            |(
                namespace,
                stage_key,
                fp_digest,
                deduplication_identity,
                record_version,
                fencing_seq,
                fact_kind,
                obs_delta,
                settle_extra_delta,
                fact_len,
                fill_byte,
            )| {
                let input_fingerprint =
                    boundary_wrappers::idempotency_primitives::InputFingerprint::try_new(
                        InputFingerprintConstructorParams { digest: fp_digest },
                    )
                    .expect("non-zero digest constructs InputFingerprint");
                let fencing_token =
                    boundary_wrappers::idempotency_primitives::FencingToken::try_new(
                        FencingTokenConstructorParams {
                            sequence: fencing_seq.max(INITIAL_FENCING_TOKEN_VALUE),
                        },
                    )
                    .expect("nonzero sequence constructs FencingToken");
                let observed_at_unix_millis =
                    stage_key.issued_at_unix_millis().saturating_add(obs_delta);
                let settled_at_unix_millis =
                    observed_at_unix_millis.saturating_add(settle_extra_delta);
                let observed_settlement = ObservedServiceSettlement::try_new(
                    ObservedServiceSettlementConstructorParams {
                        fact_kind,
                        observed_at_unix_millis,
                        observed_fact_bytes: vec![fill_byte; fact_len],
                    },
                )
                .expect("valid timestamp and bounded bytes construct ObservedServiceSettlement");
                ObservedSettlementOutcomeRecord::try_new(
                    ObservedSettlementOutcomeRecordConstructorParams {
                        namespace,
                        stage_key,
                        input_fingerprint,
                        deduplication_identity,
                        record_version,
                        fencing_token,
                        settled_at_unix_millis,
                        observed_settlement,
                    },
                )
                .expect("causal observed settlement constructs ObservedSettlementOutcomeRecord")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for [`IdempotencyOutcomeRecordForm`].
pub fn arb_idempotency_outcome_record_form() -> BoxedStrategy<IdempotencyOutcomeRecordForm> {
    let count_strat = prop_oneof![
        Just(1_usize),
        Just(MAX_SETTLED_OUTPUT_SLOTS),
        2_usize..=4_usize,
    ];
    let products_arm = count_strat
        .prop_flat_map(|count| {
            collection::vec(
                (
                    arb_outcome_output_slot_declaration_for_index(0),
                    1_u16..=4_u16,
                ),
                count,
            )
        })
        .prop_map(|raw| {
            let mut next_idx = 0_u16;
            let mut output_slots = Vec::with_capacity(raw.len());
            for (pos, (base_decl, step)) in raw.into_iter().enumerate() {
                if pos > 0 {
                    next_idx = next_idx.saturating_add(step);
                }
                output_slots.push(
                    OutcomeOutputSlotDeclaration::try_new(
                        OutcomeOutputSlotDeclarationConstructorParams {
                            slot_index: next_idx,
                            custody_mode: base_decl.custody_mode(),
                            single_use_custody_form: base_decl.single_use_custody_form(),
                        },
                    )
                    .expect("re-indexed output slot declaration remains valid"),
                );
            }
            IdempotencyOutcomeArmForm::OutputProducts { output_slots }
        });
    let observed_arm = option::of(sample::select(ObservedSettlementFactKind::ALL.to_vec()))
        .prop_map(
            |allowed_fact_kind| IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind },
        );
    (
        sample::select(SettlementOutcomeRecordVersion::ALL.to_vec()),
        prop_oneof![products_arm, observed_arm],
    )
        .prop_map(|(minimum_record_version, arm_form)| {
            IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
                minimum_record_version,
                arm_form,
            })
            .expect("ascending non-empty output slots or observed arm construct outcome form")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` strategy for data-only [`IdempotencyOutcomeRecord`].
pub fn arb_idempotency_outcome_record() -> BoxedStrategy<IdempotencyOutcomeRecord> {
    let stage_scopes = vec![
        IdempotencyScopeKind::StageExecution,
        IdempotencyScopeKind::InnerFamilyCall,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    (
        arb_idempotency_namespace(),
        sample::select(stage_scopes).prop_flat_map(arb_stage_key_for_scope),
        arb_non_zero_keyed_digest(),
        option::of(arb_service_deduplication_identity()),
        arb_idempotency_outcome_record_form(),
        0_u64..=60_000_u64,
        1_u64..=1_000_u64,
        1_u8..=u8::MAX,
    )
        .prop_map(
            |(
                namespace,
                stage_key,
                fp_digest,
                deduplication_identity,
                outcome_form,
                settle_delta,
                fencing_seq,
                fill_byte,
            )| {
                let input_fingerprint =
                    boundary_wrappers::idempotency_primitives::InputFingerprint::try_new(
                        InputFingerprintConstructorParams { digest: fp_digest },
                    )
                    .expect("non-zero digest constructs InputFingerprint");
                let fencing_token =
                    boundary_wrappers::idempotency_primitives::FencingToken::try_new(
                        FencingTokenConstructorParams {
                            sequence: fencing_seq.max(INITIAL_FENCING_TOKEN_VALUE),
                        },
                    )
                    .expect("nonzero sequence constructs FencingToken");
                let settled_at_unix_millis = stage_key
                    .issued_at_unix_millis()
                    .saturating_add(settle_delta);
                let (payload, output_slot_declarations) = match outcome_form.arm_form() {
                    IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
                        let settled_slots: Vec<SettledOutputSlot> = output_slots
                            .iter()
                            .map(|decl| {
                                let payload_len = if decl.custody_mode().is_encrypted_at_rest() {
                                    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES
                                } else {
                                    8_usize
                                };
                                SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                                    slot_index: decl.slot_index(),
                                    custody_mode: decl.custody_mode(),
                                    encoded_bytes: vec![fill_byte; payload_len],
                                })
                                .expect("bounded non-empty bytes construct SettledOutputSlot")
                            })
                            .collect();
                        (
                            SettlementOutcomePayload::OutputProducts {
                                slots: settled_slots,
                            },
                            output_slots.clone(),
                        )
                    }
                    IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
                        let fact_kind = allowed_fact_kind
                            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved);
                        let observed = ObservedServiceSettlement::try_new(
                            ObservedServiceSettlementConstructorParams {
                                fact_kind,
                                observed_at_unix_millis: stage_key.issued_at_unix_millis(),
                                observed_fact_bytes: vec![fill_byte; 16],
                            },
                        )
                        .expect(
                            "valid timestamp and bounded bytes construct ObservedServiceSettlement",
                        );
                        (
                            SettlementOutcomePayload::ObservedSettlement(observed),
                            Vec::new(),
                        )
                    }
                };
                let envelope = SettlementOutcomeEnvelope::try_new(
                    SettlementOutcomeEnvelopeConstructorParams {
                        record_version: outcome_form.minimum_record_version(),
                        fencing_token,
                        settled_at_unix_millis,
                        payload,
                    },
                )
                .expect("causal timestamp and aligned slots construct SettlementOutcomeEnvelope");
                IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                    namespace,
                    stage_key,
                    input_fingerprint,
                    deduplication_identity,
                    envelope,
                    output_slot_declarations,
                })
                .expect(
                    "stage scope, causal timestamp, and slot declarations construct outcome record",
                )
            },
        )
        .boxed()
}
