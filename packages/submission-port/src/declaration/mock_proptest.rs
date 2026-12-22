//! Multi-sample seeded valid-form `proptest` builders covering every closed form descriptor, boundary extreme, and interior range for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, build_fencing_token, build_observed_service_settlement,
    build_observed_settlement_outcome,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, SettlementTierIdentifier, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonce, IntentNonceConstructorParamsOverrides, build_caip2_chain_id, build_intent_nonce,
    signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    AllowedActionsQuotaView, MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_ALLOWED_ACTIONS,
    MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS, MIN_QUOTA_ALLOWANCE_UNITS,
    MIN_QUOTA_PERIOD_DURATION_SECONDS, MIN_SPONSOR_UNITS, PeriodicAllowedActionsQuotaView,
    PeriodicWindowQuotaView, QuotaAllowance, QuotaAllowanceConstructorParams,
    QuotaAllowanceFormDescriptor, QuotaAllowanceStrategy, QuotaAllowanceView, QuotaPeriodicWindow,
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeStrategy, SponsorshipEnvelopeView, SubmissionDeduplicationKey,
    SubmissionDeduplicationKeyConstructorParams, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionOutcomePayload, SubmissionOutcomeRecord, SubmissionOutcomeRecordConstructorParams,
    SubmissionOutcomeRecordStrategy, SubmissionReceipt, SubmissionReceiptConstructorParams,
    SubmissionReceiptFormDescriptor, SubmissionReceiptStrategy, SubmissionReceiptView,
    SubmissionSettlementStatus,
};

fn arb_nonzero_u64() -> BoxedStrategy<u64> {
    prop_oneof![
        1 => Just(1_u64),
        1 => Just(u64::MAX),
        4 => 1_u64..=u64::MAX,
    ]
    .boxed()
}

fn arb_nonzero_bytes64() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    (1_u8..=u8::MAX, any::<u8>())
        .prop_map(|(first, rest)| {
            let mut out = [rest; BYTES64_IDENTIFIER_BYTES];
            out[0] = first;
            out
        })
        .boxed()
}

fn arb_distinct_principals(
    namespace: Caip2ChainNamespace,
) -> BoxedStrategy<(PrincipalId, PrincipalId)> {
    (1_u8..=u8::MAX, 1_u8..=u8::MAX)
        .prop_map(move |(a_head, b_raw)| {
            let b_head = if b_raw == a_head {
                if a_head == u8::MAX { 1_u8 } else { a_head + 1 }
            } else {
                b_raw
            };
            match namespace {
                Caip2ChainNamespace::Eip155 => {
                    let mut a = [0x11_u8; EVM_PRINCIPAL_ID_BYTES];
                    let mut b = [0x22_u8; EVM_PRINCIPAL_ID_BYTES];
                    a[0] = a_head;
                    b[0] = b_head;
                    (
                        build_principal_id(PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                                bytes: a,
                            })),
                        }),
                        build_principal_id(PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                                bytes: b,
                            })),
                        }),
                    )
                }
                Caip2ChainNamespace::ChainPq => {
                    let mut a = [0x33_u8; BYTES64_IDENTIFIER_BYTES];
                    let mut b = [0x44_u8; BYTES64_IDENTIFIER_BYTES];
                    a[0] = a_head;
                    b[0] = b_head;
                    (
                        build_principal_id(PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            view: Some(PrincipalIdView::ProtocolBytes64(
                                ProtocolBytes64PrincipalView { bytes: a },
                            )),
                        }),
                        build_principal_id(PrincipalIdConstructorParamsOverrides {
                            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            view: Some(PrincipalIdView::ProtocolBytes64(
                                ProtocolBytes64PrincipalView { bytes: b },
                            )),
                        }),
                    )
                }
            }
        })
        .boxed()
}

fn arb_caip2_chain_id_for_namespace(namespace: Caip2ChainNamespace) -> BoxedStrategy<Caip2ChainId> {
    arb_nonzero_u64()
        .prop_map(move |chain_id| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(namespace),
                chain_id: Some(chain_id),
            })
        })
        .boxed()
}

fn arb_intent_nonce() -> BoxedStrategy<IntentNonce> {
    prop_oneof![
        1 => Just(0_u64),
        1 => Just(u64::MAX),
        4 => any::<u64>(),
    ]
    .prop_map(|counter| {
        build_intent_nonce(IntentNonceConstructorParamsOverrides {
            counter: Some(counter),
            ..Default::default()
        })
    })
    .boxed()
}

fn arb_sponsorable_actions() -> BoxedStrategy<BTreeSet<IntentActionKind>> {
    let sponsorable: Vec<IntentActionKind> = IntentActionKind::ALL
        .into_iter()
        .filter(|a| *a != IntentActionKind::Lock)
        .collect();
    let max_len = sponsorable.len().min(MAX_QUOTA_ALLOWED_ACTIONS);
    prop_oneof![
        1 => Just(BTreeSet::from([IntentActionKind::Grant])),
        1 => Just(sponsorable.iter().copied().collect::<BTreeSet<_>>()),
        4 => proptest::sample::subsequence(sponsorable, 1..=max_len)
            .prop_map(|items| items.into_iter().collect::<BTreeSet<_>>()),
    ]
    .boxed()
}

fn arb_dedup_key_for_namespace(
    namespace: Caip2ChainNamespace,
) -> BoxedStrategy<SubmissionDeduplicationKey> {
    (
        arb_caip2_chain_id_for_namespace(namespace),
        arb_distinct_principals(namespace),
        proptest::sample::select(IntentActionKind::ALL.to_vec()),
        arb_intent_nonce(),
        arb_nonzero_u64(),
        arb_nonzero_bytes64(),
    )
        .prop_map(
            |(
                chain_id,
                (acting_identity, target_contract),
                action_kind,
                intent_nonce,
                expires_at_unix_seconds,
                unsigned_intent_commitment,
            )| {
                SubmissionDeduplicationKey::try_new(SubmissionDeduplicationKeyConstructorParams {
                    chain_id,
                    acting_identity,
                    target_contract,
                    action_kind,
                    intent_nonce,
                    expires_at_unix_seconds,
                    unsigned_intent_commitment,
                })
                .expect("generated SubmissionDeduplicationKey satisfies all invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder producing valid [`SponsorshipEnvelope`] values for `form_descriptor`.
pub fn arb_sponsorship_envelope_for_form(
    form_descriptor: SponsorshipEnvelopeFormDescriptor,
) -> SponsorshipEnvelopeStrategy {
    let namespace = form_descriptor.caip2_namespace();
    let scheme_strat = match form_descriptor {
        SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster => {
            proptest::sample::select(SignatureSchemeId::ALL.to_vec()).boxed()
        }
        SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87 => {
            Just(SignatureSchemeId::MlDsa87).boxed()
        }
    };
    let units_strat = prop_oneof![
        1 => Just(MIN_SPONSOR_UNITS),
        1 => Just(MAX_SPONSOR_UNITS),
        4 => MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS,
    ];
    (
        arb_caip2_chain_id_for_namespace(namespace),
        arb_distinct_principals(namespace),
        arb_intent_nonce(),
        arb_nonzero_bytes64(),
        units_strat,
        arb_nonzero_u64(),
        scheme_strat,
        arb_nonzero_bytes64(),
        1_u8..=u8::MAX,
        any::<bool>(),
    )
        .prop_map(
            move |(
                chain_id,
                (sponsor_principal, beneficiary_principal),
                intent_nonce,
                unsigned_intent_digest,
                max_sponsor_units,
                valid_until_unix_seconds,
                sponsor_scheme,
                sponsor_key_commitment,
                sig_fill,
                use_max_sig,
            )| {
                let bounds = signature_byte_bounds_for_scheme(sponsor_scheme);
                let sig_len = if use_max_sig {
                    bounds.max_bytes
                } else {
                    bounds.min_bytes
                };
                let mut sponsor_signature = vec![sig_fill; sig_len];
                if sponsor_scheme == SignatureSchemeId::MlDsa87 {
                    sponsor_signature.resize(ML_DSA_87_SIGNATURE_BYTES, sig_fill);
                }
                SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
                    form_descriptor,
                    view: SponsorshipEnvelopeView {
                        chain_id,
                        sponsor_principal,
                        beneficiary_principal,
                        intent_nonce,
                        unsigned_intent_digest,
                        max_sponsor_units,
                        valid_until_unix_seconds,
                        sponsor_scheme,
                        sponsor_key_commitment,
                        sponsor_signature,
                    },
                })
                .expect("generated SponsorshipEnvelope satisfies all invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder spanning every [`SponsorshipEnvelopeFormDescriptor`] variant.
pub fn arb_sponsorship_envelope() -> SponsorshipEnvelopeStrategy {
    prop_oneof![
        arb_sponsorship_envelope_for_form(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
        arb_sponsorship_envelope_for_form(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder producing valid [`QuotaAllowance`] values for `form_descriptor`.
pub fn arb_quota_allowance_for_form(
    form_descriptor: QuotaAllowanceFormDescriptor,
) -> QuotaAllowanceStrategy {
    let ns_strat = prop_oneof![
        Just(Caip2ChainNamespace::Eip155),
        Just(Caip2ChainNamespace::ChainPq),
    ];
    let total_strat = prop_oneof![
        1 => Just(MIN_QUOTA_ALLOWANCE_UNITS),
        1 => Just(MAX_QUOTA_ALLOWANCE_UNITS),
        4 => MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS,
    ];
    let dur_strat = prop_oneof![
        1 => Just(MIN_QUOTA_PERIOD_DURATION_SECONDS),
        1 => Just(MAX_QUOTA_PERIOD_DURATION_SECONDS),
        4 => MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS,
    ];
    (
        ns_strat.prop_flat_map(|ns| {
            (
                arb_caip2_chain_id_for_namespace(ns),
                arb_distinct_principals(ns),
            )
        }),
        total_strat.prop_flat_map(|total| {
            (
                Just(total),
                0_u64..=total,
                MIN_QUOTA_ALLOWANCE_UNITS..=total,
            )
        }),
        dur_strat,
        arb_nonzero_u64(),
        arb_nonzero_u64(),
        arb_sponsorable_actions(),
    )
        .prop_map(
            move |(
                (chain_id, (granter_principal, grantee_principal)),
                (total_spend_limit_units, remaining_units, period_spend_limit_units),
                period_duration_seconds,
                expires_at_unix_seconds,
                period_reset_at_unix_seconds,
                allowed_actions,
            )| {
                let period_remaining_units = remaining_units.min(period_spend_limit_units);
                let periodic_window = QuotaPeriodicWindow {
                    period_duration_seconds,
                    period_spend_limit_units,
                    period_remaining_units,
                    period_reset_at_unix_seconds,
                };
                let view = match form_descriptor {
                    QuotaAllowanceFormDescriptor::PeriodicWindow => {
                        QuotaAllowanceView::PeriodicWindow(PeriodicWindowQuotaView {
                            chain_id,
                            granter_principal,
                            grantee_principal,
                            total_spend_limit_units,
                            remaining_units,
                            expires_at_unix_seconds,
                            periodic_window,
                        })
                    }
                    QuotaAllowanceFormDescriptor::AllowedActions => {
                        QuotaAllowanceView::AllowedActions(AllowedActionsQuotaView {
                            chain_id,
                            granter_principal,
                            grantee_principal,
                            total_spend_limit_units,
                            remaining_units,
                            expires_at_unix_seconds,
                            allowed_actions,
                        })
                    }
                    QuotaAllowanceFormDescriptor::PeriodicAllowedActions => {
                        QuotaAllowanceView::PeriodicAllowedActions(
                            PeriodicAllowedActionsQuotaView {
                                chain_id,
                                granter_principal,
                                grantee_principal,
                                total_spend_limit_units,
                                remaining_units,
                                expires_at_unix_seconds,
                                periodic_window,
                                allowed_actions,
                            },
                        )
                    }
                };
                QuotaAllowance::try_new(QuotaAllowanceConstructorParams {
                    form_descriptor,
                    view,
                })
                .expect("generated QuotaAllowance satisfies all invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder spanning every [`QuotaAllowanceFormDescriptor`] variant.
pub fn arb_quota_allowance() -> QuotaAllowanceStrategy {
    prop_oneof![
        arb_quota_allowance_for_form(QuotaAllowanceFormDescriptor::PeriodicWindow),
        arb_quota_allowance_for_form(QuotaAllowanceFormDescriptor::AllowedActions),
        arb_quota_allowance_for_form(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder producing valid [`SubmissionReceipt`] values for `form_descriptor`.
pub fn arb_submission_receipt_for_form(
    form_descriptor: SubmissionReceiptFormDescriptor,
) -> SubmissionReceiptStrategy {
    let finality_mode = form_descriptor.finality_mode();
    let status_strat = match form_descriptor {
        SubmissionReceiptFormDescriptor::ProvisionalReservation => prop_oneof![
            Just(SubmissionSettlementStatus::ProvisionalReserved),
            Just(SubmissionSettlementStatus::Compensated),
            Just(SubmissionSettlementStatus::Finalized),
        ]
        .boxed(),
        SubmissionReceiptFormDescriptor::OnChainCommit => prop_oneof![
            Just(SubmissionSettlementStatus::BroadcastCommitted),
            Just(SubmissionSettlementStatus::ConfirmedAtTier),
        ]
        .boxed(),
        SubmissionReceiptFormDescriptor::ConfirmedSettlement => {
            Just(SubmissionSettlementStatus::ConfirmedAtTier).boxed()
        }
    };
    let dedup_strat = prop_oneof![
        arb_dedup_key_for_namespace(Caip2ChainNamespace::Eip155),
        arb_dedup_key_for_namespace(Caip2ChainNamespace::ChainPq),
    ];
    let funding_and_units = prop_oneof![
        Just((SubmissionFundingMode::SelfFunded, 0_u64)),
        (0_u64..=MAX_SPONSOR_UNITS).prop_map(|u| (SubmissionFundingMode::Sponsored, u)),
    ];
    (
        proptest::sample::select(SubmissionIdentifier::ALL.to_vec()),
        funding_and_units,
        status_strat,
        proptest::sample::select(SettlementTierIdentifier::ALL.to_vec()),
        dedup_strat,
        arb_nonzero_bytes64(),
        arb_nonzero_u64(),
    )
        .prop_map(
            move |(
                identifier,
                (funding_mode, sponsorship_units_consumed),
                settlement_status,
                settlement_tier,
                deduplication_key,
                tx_or_operation_id,
                settled_at_unix_millis,
            )| {
                SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
                    form_descriptor,
                    view: SubmissionReceiptView {
                        identifier,
                        funding_mode,
                        finality_mode,
                        settlement_status,
                        settlement_tier,
                        deduplication_key,
                        tx_or_operation_id,
                        settled_at_unix_millis,
                        sponsorship_units_consumed,
                    },
                })
                .expect("generated SubmissionReceipt satisfies all invariants")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` builder spanning every [`SubmissionReceiptFormDescriptor`] variant.
pub fn arb_submission_receipt() -> SubmissionReceiptStrategy {
    prop_oneof![
        arb_submission_receipt_for_form(SubmissionReceiptFormDescriptor::ProvisionalReservation),
        arb_submission_receipt_for_form(SubmissionReceiptFormDescriptor::OnChainCommit),
        arb_submission_receipt_for_form(SubmissionReceiptFormDescriptor::ConfirmedSettlement),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` builder spanning both `SettledReceipt` and `ObservedSettlement` [`SubmissionOutcomeRecord`] arms.
pub fn arb_submission_outcome_record() -> SubmissionOutcomeRecordStrategy {
    let settled_arm = arb_submission_receipt().prop_map(|receipt| {
        let form = receipt.form_descriptor();
        let view = receipt
            .decode_receipt(super::interface::SubmissionReceiptReceiptParams {
                accepted_form: form,
            })
            .expect("generated valid SubmissionReceipt decodes cleanly");
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            identifier: view.identifier,
            deduplication_key: view.deduplication_key,
            payload: SubmissionOutcomePayload::SettledReceipt(receipt),
        })
        .expect("generated SettledReceipt outcome record satisfies all invariants")
    });

    let dedup_strat = prop_oneof![
        arb_dedup_key_for_namespace(Caip2ChainNamespace::Eip155),
        arb_dedup_key_for_namespace(Caip2ChainNamespace::ChainPq),
    ];
    let observed_arm = (
        proptest::sample::select(SubmissionIdentifier::ALL.to_vec()),
        dedup_strat,
        proptest::sample::select(ObservedSettlementFactKind::ALL.to_vec()),
        1_u64..=1_000_000_000_u64,
        0_u64..=10_000_u64,
        proptest::collection::vec(any::<u8>(), 0..=64),
        arb_nonzero_u64(),
    )
        .prop_map(
            |(
                identifier,
                deduplication_key,
                fact_kind,
                observed_at,
                delta,
                observed_fact_bytes,
                seq,
            )| {
                let fencing_token: FencingToken =
                    build_fencing_token(FencingTokenConstructorParamsOverrides {
                        sequence: Some(seq),
                    });
                let observation: ObservedServiceSettlement = build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(fact_kind),
                        observed_at_unix_millis: Some(observed_at),
                        observed_fact_bytes: Some(observed_fact_bytes),
                    },
                );
                let observed: ObservedSettlementOutcome = build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides {
                        record_version: Some(SettlementOutcomeRecordVersion::V1),
                        fencing_token: Some(fencing_token),
                        settled_at_unix_millis: Some(observed_at.saturating_add(delta)),
                        observation: Some(observation),
                    },
                );
                SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    identifier,
                    deduplication_key,
                    payload: SubmissionOutcomePayload::ObservedSettlement(observed),
                })
                .expect("generated ObservedSettlement outcome record satisfies all invariants")
            },
        );

    prop_oneof![settled_arm, observed_arm].boxed()
}
