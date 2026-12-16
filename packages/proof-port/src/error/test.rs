//! Unit tests for closed-set ordering, failure dispositions, slot form descriptors, stage error context, and refusal detail display in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_fencing_token, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind,
};

use super::{
    DeliveryProofDisposition, DeliveryProofErrorContext, DeliveryProofErrorContextOverrides,
    DeliveryProofPreEffectDisposition, DeliveryProofRefusalDetail, DeliveryProofSlotFormDescriptor,
    DeliveryProofUnconsumedInputDescriptorsOverrides, build_delivery_proof_error_context,
    build_delivery_proof_unconsumed_input_descriptors,
};

/// Covers: CR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: parameterless closed disposition sets rank strictly ascending across ALL and BTreeSet iteration.
/// Arrange: DeliveryProofDisposition::ALL and DeliveryProofPreEffectDisposition::ALL inserted into BTreeSets in reverse order.
/// Act: compare adjacent ALL pairs under Ord and collect BTreeSet elements.
/// Assert: every adjacent pair in both ALL arrays is strictly ascending and BTreeSet iteration matches ALL identically.
#[test]
fn closed_dispositions_order_strictly_across_all_and_btreeset() {
    // Arrange
    let mut disposition_set = BTreeSet::new();
    for variant in DeliveryProofDisposition::ALL.into_iter().rev() {
        disposition_set.insert(variant);
    }
    let mut pre_effect_set = BTreeSet::new();
    for variant in DeliveryProofPreEffectDisposition::ALL.into_iter().rev() {
        pre_effect_set.insert(variant);
    }

    // Act
    let dispositions_sorted: Vec<DeliveryProofDisposition> = disposition_set.into_iter().collect();
    let pre_effect_sorted: Vec<DeliveryProofPreEffectDisposition> =
        pre_effect_set.into_iter().collect();

    // Assert
    for pair in DeliveryProofDisposition::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in DeliveryProofPreEffectDisposition::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(dispositions_sorted, DeliveryProofDisposition::ALL.to_vec());
    assert_eq!(
        pre_effect_sorted,
        DeliveryProofPreEffectDisposition::ALL.to_vec()
    );
} // closed_dispositions_order_strictly_across_all_and_btreeset

/// Covers: CR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: DeliveryProofSlotFormDescriptor, DeliveryProofErrorContext, and DeliveryProofUnconsumedInputDescriptors order deterministically by variant and declared field order.
/// Arrange: one sample of each DeliveryProofSlotFormDescriptor variant, intra-variant pairs, and differing DeliveryProofErrorContext and DeliveryProofUnconsumedInputDescriptors records.
/// Act: insert slot descriptors in reverse into a BTreeSet and evaluate Ord comparisons across variants and carried fields.
/// Assert: BTreeSet iteration matches declared variant order, intra-variant descriptors follow inner Ord, and context and descriptor records rank by declared field order.
#[test]
fn parameterized_slot_forms_and_optional_records_order_deterministically() {
    // Arrange
    let variant_samples = [
        DeliveryProofSlotFormDescriptor::ParameterSet(ParameterSetFormDescriptor::C12MpCat5Asset),
        DeliveryProofSlotFormDescriptor::DeliveryStatement(
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        ),
        DeliveryProofSlotFormDescriptor::ReissueWitness(
            ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
        ),
        DeliveryProofSlotFormDescriptor::SingleUseCredential(
            CredentialProductFormDescriptor::C12MpCat5Asset,
        ),
        DeliveryProofSlotFormDescriptor::WrapCoins(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey(
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
        ),
        DeliveryProofSlotFormDescriptor::DeliveryProof(
            DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        ),
        DeliveryProofSlotFormDescriptor::SecretEnvelope(
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 32,
            },
        ),
        DeliveryProofSlotFormDescriptor::SingleUseCustody(SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            },
        }),
    ];
    let lower_param_slot =
        DeliveryProofSlotFormDescriptor::ParameterSet(ParameterSetFormDescriptor::C12MpCat5Asset);
    let upper_param_slot = DeliveryProofSlotFormDescriptor::ParameterSet(
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let context_absent_member =
        build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
            member_identifier: Some(None),
            ..DeliveryProofErrorContextOverrides::default()
        });
    let context_cat5_mint =
        build_delivery_proof_error_context(DeliveryProofErrorContextOverrides::default());
    let context_cat5_verify =
        build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
            operation: Some(Some(DeliveryProofOperationKind::Verify)),
            ..DeliveryProofErrorContextOverrides::default()
        });
    let descriptors_lower = build_delivery_proof_unconsumed_input_descriptors(
        DeliveryProofUnconsumedInputDescriptorsOverrides::default(),
    );
    let descriptors_upper = build_delivery_proof_unconsumed_input_descriptors(
        DeliveryProofUnconsumedInputDescriptorsOverrides {
            wrap_coins_form: Some(Some(
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
            )),
            ..DeliveryProofUnconsumedInputDescriptorsOverrides::default()
        },
    );

    // Act
    let mut slot_set = BTreeSet::new();
    for sample in variant_samples.into_iter().rev() {
        slot_set.insert(sample);
    }
    let ordered_slots: Vec<DeliveryProofSlotFormDescriptor> = slot_set.into_iter().collect();

    // Assert
    assert_eq!(ordered_slots, variant_samples.to_vec());
    assert!(lower_param_slot < upper_param_slot);
    assert!(context_absent_member < context_cat5_mint);
    assert!(context_cat5_mint < context_cat5_verify);
    assert!(descriptors_lower < descriptors_upper);
} // parameterized_slot_forms_and_optional_records_order_deterministically

/// Covers: CR-09, BRANCH-DISPOSITION-SPELLING
/// Contract: DeliveryProofDisposition::name and DeliveryProofPreEffectDisposition::name map every closed variant to its distinct snake-case spelling.
/// Arrange: DeliveryProofDisposition::ALL and DeliveryProofPreEffectDisposition::ALL.
/// Act: project name() across both closed disposition arrays.
/// Assert: returned arrays equal the exact canonical snake-case spellings with zero duplicates.
#[test]
fn dispositions_project_distinct_canonical_snake_case_spellings() {
    // Arrange
    let all_dispositions = DeliveryProofDisposition::ALL;
    let pre_effect_dispositions = DeliveryProofPreEffectDisposition::ALL;

    // Act
    let disposition_names = all_dispositions.map(DeliveryProofDisposition::name);
    let pre_effect_names = pre_effect_dispositions.map(DeliveryProofPreEffectDisposition::name);

    // Assert
    assert_eq!(
        disposition_names,
        [
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ]
    );
    assert_eq!(pre_effect_names, ["value_refusal", "pre_effect_failure"]);
} // dispositions_project_distinct_canonical_snake_case_spellings

/// Covers: CR-09, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERY-POSTURE
/// Contract: ValueRefusal and PreEffectFailure preserve unconsumed single-use inputs, report zero post-custody effect, and match DeliveryProofPreEffectDisposition::to_disposition.
/// Arrange: ValueRefusal and PreEffectFailure on both DeliveryProofDisposition and DeliveryProofPreEffectDisposition.
/// Act: evaluate preserves_unconsumed_single_use_inputs, is_post_custody_or_effect, and to_disposition.
/// Assert: both pre-effect dispositions preserve single-use inputs, report false for post-custody effect, and match to_disposition().
#[test]
fn pre_effect_dispositions_preserve_single_use_inputs_and_report_zero_effect() {
    // Arrange
    let cases = [
        (
            DeliveryProofPreEffectDisposition::ValueRefusal,
            DeliveryProofDisposition::ValueRefusal,
        ),
        (
            DeliveryProofPreEffectDisposition::PreEffectFailure,
            DeliveryProofDisposition::PreEffectFailure,
        ),
    ];

    // Act
    for (pre_effect, expected_disposition) in cases {
        let converted = pre_effect.to_disposition();

        // Assert
        assert_eq!(converted, expected_disposition, "{}", pre_effect.name());
        assert!(
            converted.preserves_unconsumed_single_use_inputs(),
            "{}",
            pre_effect.name()
        );
        assert!(
            !converted.is_post_custody_or_effect(),
            "{}",
            pre_effect.name()
        );
    }
} // pre_effect_dispositions_preserve_single_use_inputs_and_report_zero_effect

/// Covers: CR-09, BRANCH-DISPOSITION-POST-CUSTODY-OR-SETTLED-POSTURE
/// Contract: SettledPostEffectFailure and AmbiguousInFlightFailure report zero single-use input preservation and true post-custody/effect status.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure variants.
/// Act: evaluate preserves_unconsumed_single_use_inputs and is_post_custody_or_effect on both variants.
/// Assert: preserves_unconsumed_single_use_inputs returns false and is_post_custody_or_effect returns true for both variants.
#[test]
fn post_custody_dispositions_report_zero_single_use_inputs_and_active_or_settled_effect() {
    // Arrange
    let post_custody_cases = [
        DeliveryProofDisposition::SettledPostEffectFailure,
        DeliveryProofDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    for disposition in post_custody_cases {
        let preserves = disposition.preserves_unconsumed_single_use_inputs();
        let post_custody = disposition.is_post_custody_or_effect();

        // Assert
        assert!(!preserves, "{}", disposition.name());
        assert!(post_custody, "{}", disposition.name());
    }
} // post_custody_dispositions_report_zero_single_use_inputs_and_active_or_settled_effect

/// Covers: CR-09, BRANCH-SLOT-FORM-DESCRIPTOR-KIND-AND-DISPLAY
/// Contract: every DeliveryProofSlotFormDescriptor variant projects its distinct snake-case kind_name and formats <kind_name>:<inner_descriptor> via Display.
/// Arrange: table of all nine DeliveryProofSlotFormDescriptor variants with independent expected kind_name and Display strings.
/// Act: evaluate kind_name() and to_string() for each table row.
/// Assert: every row matches its exact kind_name and <kind_name>:<inner_descriptor> Display string.
#[test]
fn slot_form_descriptors_project_kind_names_and_secret_free_display_summaries() {
    // Arrange
    let cases = [
        (
            DeliveryProofSlotFormDescriptor::ParameterSet(
                ParameterSetFormDescriptor::C12MpCat5Asset,
            ),
            "parameter_set",
            "parameter_set:parameter_set_c12_mp_cat5_asset",
        ),
        (
            DeliveryProofSlotFormDescriptor::DeliveryStatement(
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
            ),
            "delivery_statement",
            "delivery_statement:delivery_statement_unchained_lnp22_cat5_regime_b_asset",
        ),
        (
            DeliveryProofSlotFormDescriptor::ReissueWitness(
                ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
            ),
            "reissue_witness",
            "reissue_witness:reissue_witness_c12_mp_cat5_asset_mint",
        ),
        (
            DeliveryProofSlotFormDescriptor::SingleUseCredential(
                CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            "single_use_credential",
            "single_use_credential:credential_boneh_boyen_bls12_381_asset",
        ),
        (
            DeliveryProofSlotFormDescriptor::WrapCoins(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
            "wrap_coins",
            "wrap_coins:wrap_coins_c12_mp_cat5_asset_mlwe",
        ),
        (
            DeliveryProofSlotFormDescriptor::AuthorEnvelopeSecretKey(
                EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            ),
            "author_envelope_secret_key",
            "author_envelope_secret_key:envelope_secret_key_elgamal_bls12_381_recipient",
        ),
        (
            DeliveryProofSlotFormDescriptor::DeliveryProof(
                DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            ),
            "delivery_proof",
            "delivery_proof:delivery_proof_lnp22_ve_cat5_regime_b",
        ),
        (
            DeliveryProofSlotFormDescriptor::SecretEnvelope(
                SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 64,
                },
            ),
            "secret_envelope",
            "secret_envelope:protocol_witness:memory_only:64B",
        ),
        (
            DeliveryProofSlotFormDescriptor::SingleUseCustody(
                SingleUseFormDescriptor::AssetScoped {
                    secret_form: SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 48,
                    },
                },
            ),
            "single_use_custody",
            "single_use_custody:asset_scope:decrypted_credential:memory_only:48B",
        ),
    ];

    // Act
    for (descriptor, expected_kind, expected_display) in cases {
        let actual_kind = descriptor.kind_name();
        let actual_display = descriptor.to_string();

        // Assert
        assert_eq!(actual_kind, expected_kind, "{expected_kind}");
        assert_eq!(actual_display, expected_display, "{expected_kind}");
    }
} // slot_form_descriptors_project_kind_names_and_secret_free_display_summaries

/// Covers: CR-09, BRANCH-ERROR-CONTEXT-NONE
/// Contract: DeliveryProofErrorContext::none constructs an explicit stage context with all four optional identifier fields set to None.
/// Arrange: a populated context from build_delivery_proof_error_context for contrast.
/// Act: invoke DeliveryProofErrorContext::none().
/// Assert: every field on the returned context is None and the empty context differs from the populated context.
#[test]
fn error_context_none_sets_every_optional_stage_field_to_none() {
    // Arrange
    let populated =
        build_delivery_proof_error_context(DeliveryProofErrorContextOverrides::default());

    // Act
    let absent = DeliveryProofErrorContext::none();

    // Assert
    assert_eq!(absent.member_identifier, None);
    assert_eq!(absent.operation, None);
    assert_eq!(absent.purpose, None);
    assert_eq!(absent.verifier_form, None);
    assert_ne!(absent, populated);
} // error_context_none_sets_every_optional_stage_field_to_none

/// Covers: CR-09, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// Contract: Display on DeliveryProofRefusalDetail renders all six refusal causes strictly from closed identifier spellings and data-only SettlementOutcomeEnvelope metadata.
/// Arrange: all six DeliveryProofRefusalDetail variants including ReplayedFailure carrying fencing sequence 9 and settlement timestamp 1_700_000_099_000.
/// Act: format every variant via std::fmt::Display.
/// Assert: each formatted string contains its closed identifier or settlement metadata spellings without raw slot payload bytes.
#[test]
fn refusal_detail_display_renders_secret_free_closed_identifiers_and_outcome_metadata() {
    // Arrange
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(9_u64),
                },
            )),
            settled_at_unix_millis: Some(1_700_000_099_000_u64),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let receipt_refusal = DeliveryProofRefusalDetail::ReceiptFormRefusal {
        expected_slot: DeliveryProofInputSlot::SingleUseWitness,
        violated_relation: Some(
            DeliveryProofCrossSlotRelation::WitnessCredentialAndOriginAgreement,
        ),
        expected_form: Some(DeliveryProofSlotFormDescriptor::ReissueWitness(
            ReissueWitnessFormDescriptor::C12MpCat5AssetMint,
        )),
        actual_form: Some(DeliveryProofSlotFormDescriptor::ReissueWitness(
            ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
        )),
    };
    let unselected = DeliveryProofRefusalDetail::UnselectedIdentifier {
        identifier: DeliveryProofIdentifier::DualLnp22SchnorrBls12_381,
    };
    let replayed = DeliveryProofRefusalDetail::ReplayedFailure { outcome };
    let lease_conflict = DeliveryProofRefusalDetail::LiveLeaseConflict;
    let payload_mismatch = DeliveryProofRefusalDetail::KeyPayloadMismatch;
    let claimed_output = DeliveryProofRefusalDetail::AlreadyClaimedSingleUseOutput;

    // Act
    let receipt_text = receipt_refusal.to_string();
    let unselected_text = unselected.to_string();
    let replayed_text = replayed.to_string();
    let lease_text = lease_conflict.to_string();
    let mismatch_text = payload_mismatch.to_string();
    let claimed_text = claimed_output.to_string();

    // Assert
    assert!(receipt_text.contains("single_use_witness"));
    assert!(receipt_text.contains("witness_credential_and_origin_agreement"));
    assert!(receipt_text.contains("reissue_witness:reissue_witness_c12_mp_cat5_asset_mint"));
    assert!(receipt_text.contains("reissue_witness:reissue_witness_c12_mp_cat5_asset_transfer"));
    assert!(unselected_text.contains("dual_lnp22_schnorr_bls12_381"));
    assert!(replayed_text.contains("v1"));
    assert!(replayed_text.contains('9'));
    assert!(replayed_text.contains("1700000099000"));
    assert!(replayed_text.contains("output_products"));
    assert!(!replayed_text.contains("default-canonical-output-product"));
    assert!(lease_text.contains("lease"));
    assert!(mismatch_text.contains("payload"));
    assert!(claimed_text.contains("single-use"));
} // refusal_detail_display_renders_secret_free_closed_identifiers_and_outcome_metadata
