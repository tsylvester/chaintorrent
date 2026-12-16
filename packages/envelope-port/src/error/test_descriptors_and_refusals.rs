//! Unit tests for [`EnvelopeSlotFormDescriptor`], [`EnvelopeReceiptRefusalReason`], and [`EnvelopeRefusalDetail`] projections, slot-domain admission predicates, and secret-free `Display` formatting.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, build_fencing_token,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseScope,
};
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    EnvelopeChannelRole, EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputSlot,
    EnvelopeOperation, PairwiseHpkeKemId,
};

use super::{
    EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail, EnvelopeRefusalKind,
    EnvelopeSlotFormDescriptor, EnvelopeSlotFormKind,
};

/// Returns one representative [`EnvelopeSlotFormDescriptor`] per [`EnvelopeSlotFormKind`] variant alongside its expected `<kind>=<descriptor>` summary.
fn sample_slot_form_descriptors() -> [(
    EnvelopeSlotFormDescriptor,
    EnvelopeSlotFormKind,
    &'static str,
); 14] {
    let secret = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 32,
    };
    [
        (
            EnvelopeSlotFormDescriptor::Secret(secret),
            EnvelopeSlotFormKind::Secret,
            "secret=derived_key_material:memory_only:32B",
        ),
        (
            EnvelopeSlotFormDescriptor::SingleUse(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 64,
                },
            }),
            EnvelopeSlotFormKind::SingleUse,
            "single_use=asset_scope:protocol_witness:memory_only:64B",
        ),
        (
            EnvelopeSlotFormDescriptor::CommitMode(
                SingleUseCommitMode::HolderAssistedGrantEmission,
            ),
            EnvelopeSlotFormKind::CommitMode,
            "commit_mode=holder_assisted_grant_emission",
        ),
        (
            EnvelopeSlotFormDescriptor::CompatibilitySuiteId(
                CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            ),
            EnvelopeSlotFormKind::CompatibilitySuiteId,
            "compatibility_suite_id=compatibility_suite_id_bytes64",
        ),
        (
            EnvelopeSlotFormDescriptor::PrincipalId(PrincipalIdFormDescriptor::EvmBytes20),
            EnvelopeSlotFormKind::PrincipalId,
            "principal_id=principal_id_evm_bytes20",
        ),
        (
            EnvelopeSlotFormDescriptor::ParameterSetDigest(
                ParameterSetDigestFormDescriptor::CanonicalBytes64,
            ),
            EnvelopeSlotFormKind::ParameterSetDigest,
            "parameter_set_digest=parameter_set_digest_bytes64",
        ),
        (
            EnvelopeSlotFormDescriptor::HandshakeKeyCommitment(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            EnvelopeSlotFormKind::HandshakeKeyCommitment,
            "handshake_key_commitment=handshake_key_commitment_pq_or_hybrid",
        ),
        (
            EnvelopeSlotFormDescriptor::PqKeyCommitment(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
            EnvelopeSlotFormKind::PqKeyCommitment,
            "pq_key_commitment=pq_key_commitment_initial_ml_dsa_87",
        ),
        (
            EnvelopeSlotFormDescriptor::CredentialProduct(
                CredentialProductFormDescriptor::C12MpCat5Asset,
            ),
            EnvelopeSlotFormKind::CredentialProduct,
            "credential_product=credential_c12_mp_cat5_asset",
        ),
        (
            EnvelopeSlotFormDescriptor::EnvelopePublicKey(
                EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            ),
            EnvelopeSlotFormKind::EnvelopePublicKey,
            "envelope_public_key=envelope_public_key_module_lwe_cat5_recipient",
        ),
        (
            EnvelopeSlotFormDescriptor::EnvelopeSecretKey(
                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            ),
            EnvelopeSlotFormKind::EnvelopeSecretKey,
            "envelope_secret_key=envelope_secret_key_ml_kem_1024_pairwise_ephemeral",
        ),
        (
            EnvelopeSlotFormDescriptor::PopStatement(
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            ),
            EnvelopeSlotFormKind::PopStatement,
            "pop_statement=pop_statement_mlwe_cat5_t1_short_key_pop",
        ),
        (
            EnvelopeSlotFormDescriptor::EnvelopeProduct(
                EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            ),
            EnvelopeSlotFormKind::EnvelopeProduct,
            "envelope_product=envelope_ml_kem_1024_pairwise_secret_sync",
        ),
        (
            EnvelopeSlotFormDescriptor::WrapCoins(
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            ),
            EnvelopeSlotFormKind::WrapCoins,
            "wrap_coins=wrap_coins_ml_kem_1024_pairwise_secret_sync",
        ),
    ]
}

/// Covers: CR-04, IW-05, BRANCH-SLOT-FORM-KIND-AND-DISPLAY
/// Contract: every closed EnvelopeSlotFormDescriptor variant projects its matching EnvelopeSlotFormKind and formats <kind.name()>=<descriptor> via Display.
/// Arrange: 14 representative EnvelopeSlotFormDescriptor values spanning Secret through WrapCoins paired with independent expected kinds and Display strings.
/// Act: evaluate kind() and to_string() on each of the 14 descriptor variants.
/// Assert: each variant's kind() and Display output equal the expected EnvelopeSlotFormKind and canonical summary string.
#[test]
fn slot_form_descriptors_project_matching_kinds_and_format_secret_free_summaries() {
    // Arrange
    let cases = sample_slot_form_descriptors();

    // Act
    // Assert
    for (descriptor, expected_kind, expected_display) in cases {
        assert_eq!(descriptor.kind(), expected_kind);
        assert_eq!(descriptor.to_string(), expected_display);
    }
} // slot_form_descriptors_project_matching_kinds_and_format_secret_free_summaries

/// Covers: CR-04, IW-05, BRANCH-SLOT-FORM-ADMITS-INPUT-SLOT, BRANCH-SLOT-FORM-REFUSES-MISMATCHED-INPUT-SLOT
/// Contract: admits_input_slot returns true strictly when (slot, self.kind()) matches the input slot's declared wrapper domain and returns false on every cross-domain pair.
/// Arrange: all 14 EnvelopeSlotFormDescriptor domains and all 14 EnvelopeInputSlot variants with explicit admitted EnvelopeSlotFormKind lists per slot.
/// Act: evaluate descriptor.admits_input_slot(slot) over the full 14x14 Cartesian product of input slots and descriptor domains.
/// Assert: every declared domain pair returns true and every cross-domain pair returns false.
#[test]
fn slot_form_descriptors_admit_matching_input_slot_domains_and_refuse_cross_domain_pairs() {
    // Arrange
    let descriptors = sample_slot_form_descriptors();
    let expected_domains_by_slot: &[(EnvelopeInputSlot, &[EnvelopeSlotFormKind])] = &[
        (
            EnvelopeInputSlot::KeyGenerationSeed,
            &[EnvelopeSlotFormKind::Secret],
        ),
        (
            EnvelopeInputSlot::CompatibilitySuite,
            &[EnvelopeSlotFormKind::CompatibilitySuiteId],
        ),
        (
            EnvelopeInputSlot::RecipientPrincipal,
            &[EnvelopeSlotFormKind::PrincipalId],
        ),
        (
            EnvelopeInputSlot::SignerKeyCommitment,
            &[EnvelopeSlotFormKind::HandshakeKeyCommitment],
        ),
        (
            EnvelopeInputSlot::RootPqAnchor,
            &[EnvelopeSlotFormKind::PqKeyCommitment],
        ),
        (
            EnvelopeInputSlot::ReaderPqAnchor,
            &[EnvelopeSlotFormKind::PqKeyCommitment],
        ),
        (
            EnvelopeInputSlot::RecipientPublicKey,
            &[EnvelopeSlotFormKind::EnvelopePublicKey],
        ),
        (
            EnvelopeInputSlot::RecipientSecretKey,
            &[EnvelopeSlotFormKind::EnvelopeSecretKey],
        ),
        (
            EnvelopeInputSlot::PopStatement,
            &[EnvelopeSlotFormKind::PopStatement],
        ),
        (
            EnvelopeInputSlot::ParameterSetDigest,
            &[EnvelopeSlotFormKind::ParameterSetDigest],
        ),
        (
            EnvelopeInputSlot::CredentialPayload,
            &[EnvelopeSlotFormKind::CredentialProduct],
        ),
        (
            EnvelopeInputSlot::PairwiseSecretsPayload,
            &[EnvelopeSlotFormKind::Secret],
        ),
        (
            EnvelopeInputSlot::WrapCoins,
            &[
                EnvelopeSlotFormKind::WrapCoins,
                EnvelopeSlotFormKind::SingleUse,
                EnvelopeSlotFormKind::CommitMode,
            ],
        ),
        (
            EnvelopeInputSlot::WrappedEnvelope,
            &[EnvelopeSlotFormKind::EnvelopeProduct],
        ),
    ];

    // Act
    // Assert
    assert_eq!(expected_domains_by_slot.len(), EnvelopeInputSlot::ALL.len());
    for &(slot, admitted_kinds) in expected_domains_by_slot {
        for &(descriptor, kind, _) in &descriptors {
            let expected = admitted_kinds.contains(&kind);
            assert_eq!(
                descriptor.admits_input_slot(slot),
                expected,
                "slot={slot:?}, kind={kind:?}"
            );
        }
    }
} // slot_form_descriptors_admit_matching_input_slot_domains_and_refuse_cross_domain_pairs

/// Covers: CR-04, IW-05, BRANCH-RECEIPT-REASON-SLOT-MISMATCH
/// Contract: EnvelopeReceiptRefusalReason::SlotFormMismatch projects Some(expected_slot), Some(received_form), and violated_relation, and formats Display via slot, descriptor, and optional relation canonical names.
/// Arrange: two SlotFormMismatch instances (one with Some(PublicKeyMatchesMemberAlgebra) and one with None).
/// Act: evaluate expected_slot(), received_form(), violated_relation(), and to_string() on both instances.
/// Assert: projections match Some(RecipientPublicKey), Some(received_form), and the arranged Option<EnvelopeCrossSlotRelation>, and Display renders canonical spellings with and without the relation clause.
#[test]
fn receipt_refusal_reason_slot_mismatch_projects_slot_fields_and_formats_identifiers() {
    // Arrange
    let received_form = EnvelopeSlotFormDescriptor::EnvelopePublicKey(
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
    );
    let with_relation = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        expected_slot: EnvelopeInputSlot::RecipientPublicKey,
        received_form,
        violated_relation: Some(EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra),
    };
    let without_relation = EnvelopeReceiptRefusalReason::SlotFormMismatch {
        expected_slot: EnvelopeInputSlot::RecipientPublicKey,
        received_form,
        violated_relation: None,
    };

    // Act
    let with_relation_text = with_relation.to_string();
    let without_relation_text = without_relation.to_string();

    // Assert
    assert_eq!(
        with_relation.expected_slot(),
        Some(EnvelopeInputSlot::RecipientPublicKey)
    );
    assert_eq!(with_relation.received_form(), Some(received_form));
    assert_eq!(
        with_relation.violated_relation(),
        Some(EnvelopeCrossSlotRelation::PublicKeyMatchesMemberAlgebra)
    );
    assert_eq!(
        with_relation_text,
        "slot `recipient_public_key` rejected received form `envelope_public_key=envelope_public_key_elgamal_bn254_recipient` (violated relation `public_key_matches_member_algebra`)"
    );
    assert_eq!(
        without_relation.expected_slot(),
        Some(EnvelopeInputSlot::RecipientPublicKey)
    );
    assert_eq!(without_relation.received_form(), Some(received_form));
    assert_eq!(without_relation.violated_relation(), None);
    assert_eq!(
        without_relation_text,
        "slot `recipient_public_key` rejected received form `envelope_public_key=envelope_public_key_elgamal_bn254_recipient`"
    );
} // receipt_refusal_reason_slot_mismatch_projects_slot_fields_and_formats_identifiers

/// Covers: CR-04, IW-05, BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION
/// Contract: non-slot EnvelopeReceiptRefusalReason variants project None for expected_slot, received_form, and violated_relation, and format Display exclusively through closed identifier spellings.
/// Arrange: table of all six plan/channel EnvelopeReceiptRefusalReason variants paired with their expected canonical Display strings.
/// Act: evaluate expected_slot(), received_form(), violated_relation(), and to_string() on each variant.
/// Assert: all three slot projections return None on every row and to_string() matches the expected canonical identifier summary.
#[test]
fn receipt_refusal_reason_plan_and_channel_violations_project_none_and_format_identifiers() {
    // Arrange
    let cases = [
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION:ChannelRoleMismatch",
            EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                member: EnvelopeIdentifier::MlKem1024,
                expected_role: EnvelopeChannelRole::PairwiseDevicePairing,
                received_role: EnvelopeChannelRole::RecipientDelivery,
            },
            "envelope member `ml_kem_1024` expects channel role `pairwise_device_pairing`, received `recipient_delivery`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION:OperationMismatch",
            EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation: EnvelopeOperation::Wrap,
                received_operation: EnvelopeOperation::Unwrap,
            },
            "expected envelope operation `wrap`, received `unwrap`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION:DisallowedCredentialForm",
            EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
                member: EnvelopeIdentifier::MlweCat5,
                credential_form: CredentialForm::C12MpCat3Asset,
            },
            "envelope member `mlwe_cat5` refuses credential form `c12_mp_cat3_asset`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION:DisallowedPairwiseKemId",
            EnvelopeReceiptRefusalReason::DisallowedPairwiseKemId {
                member: EnvelopeIdentifier::MlKem1024,
                hpke_kem_id: PairwiseHpkeKemId::HybridMlKem1024P384,
            },
            "envelope member `ml_kem_1024` refuses pairwise HPKE KEM `ml_kem_1024_p384`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION:DisallowedWrapCommitMode",
            EnvelopeReceiptRefusalReason::DisallowedWrapCommitMode {
                member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
                wrap_coins_scope: SingleUseScope::EntitlementScope,
            },
            "envelope member `dual_mlwe_elgamal_bls12_381` refuses wrap commit mode `holder_assisted_grant_emission` for scope `entitlement_scope`",
        ),
        (
            "BRANCH-RECEIPT-REASON-PLAN-OR-CHANNEL-VIOLATION:UnsupportedKeyOnlyResume",
            EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                operation: EnvelopeOperation::Wrap,
            },
            "stateless envelope operation `wrap` refuses key-only idempotency resume",
        ),
    ];

    // Act
    // Assert
    for (case_name, reason, expected_display) in cases {
        assert_eq!(reason.expected_slot(), None, "{case_name}: expected_slot");
        assert_eq!(reason.received_form(), None, "{case_name}: received_form");
        assert_eq!(
            reason.violated_relation(),
            None,
            "{case_name}: violated_relation"
        );
        assert_eq!(reason.to_string(), expected_display, "{case_name}: Display");
    }
} // receipt_refusal_reason_plan_and_channel_violations_project_none_and_format_identifiers

/// Covers: CR-04, IW-05, BRANCH-REFUSAL-DETAIL-KIND-AND-DISPLAY
/// Contract: every closed EnvelopeRefusalDetail variant maps to its matching EnvelopeRefusalKind and formats Display using closed identifiers and SettlementOutcomeEnvelope metadata without emitting raw payload bytes.
/// Arrange: all six EnvelopeRefusalDetail variants, including a ReplayedFailure outcome carrying ASCII marker "RAW_OBSERVED_SERVICE_FACT_PAYLOAD".
/// Act: evaluate kind() and to_string() across all six refusal-detail variants.
/// Assert: every variant projects its exact EnvelopeRefusalKind, matches its expected Display summary, and omits the raw observed-fact payload marker.
#[test]
fn refusal_details_project_refusal_kinds_and_format_metadata_only_summaries() {
    // Arrange
    let observed_settlement =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(1_700_000_008_000),
            observed_fact_bytes: Some(b"RAW_OBSERVED_SERVICE_FACT_PAYLOAD".to_vec()),
        });
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(7) },
            )),
            settled_at_unix_millis: Some(1_700_000_009_000),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                observed_settlement,
            )),
        });
    let cases = [
        (
            EnvelopeRefusalDetail::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::Wrap,
                },
            },
            EnvelopeRefusalKind::ReceiptFormRefusal,
            "receipt_form_refusal: stateless envelope operation `wrap` refuses key-only idempotency resume",
        ),
        (
            EnvelopeRefusalDetail::UnselectedIdentifier {
                identifier: EnvelopeIdentifier::MlKem1024P384,
            },
            EnvelopeRefusalKind::UnselectedIdentifier,
            "unselected_identifier: `ml_kem_1024_p384`",
        ),
        (
            EnvelopeRefusalDetail::ReplayedFailure { outcome },
            EnvelopeRefusalKind::ReplayedFailure,
            "replayed_failure: version=v1 kind=observed_service_settlement fencing_sequence=7 settled_at_unix_millis=1700000009000",
        ),
        (
            EnvelopeRefusalDetail::LiveLeaseConflict,
            EnvelopeRefusalKind::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            EnvelopeRefusalDetail::KeyPayloadMismatch,
            EnvelopeRefusalKind::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput,
            EnvelopeRefusalKind::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];

    // Act
    // Assert
    for (detail, expected_kind, expected_display) in cases {
        let rendered = detail.to_string();
        assert_eq!(detail.kind(), expected_kind);
        assert_eq!(rendered, expected_display);
        assert!(!rendered.contains("RAW_OBSERVED_SERVICE_FACT_PAYLOAD"));
    }
} // refusal_details_project_refusal_kinds_and_format_metadata_only_summaries
