//! Unit tests for [`EnvelopeSlotFormDescriptor`] and [`EnvelopeSlotFormMismatch`] projections, slot-domain admission predicates, and secret-free `Display` formatting.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::credential_forms::CredentialProductFormDescriptor;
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

use crate::declaration::EnvelopeInputSlot;

use super::{
    EnvelopeSlotFormDescriptor, EnvelopeSlotFormKind, EnvelopeSlotFormMismatch,
    EnvelopeWrapCoinsSlotForm,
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

/// Covers: CR-04@v2, IW-05@v2, BRANCH-SLOT-FORM-KIND-AND-DISPLAY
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

/// Covers: CR-04@v2, IW-05@v2, BRANCH-SLOT-FORM-ADMITS-INPUT-SLOT, BRANCH-SLOT-FORM-REFUSES-MISMATCHED-INPUT-SLOT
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

/// Covers: CR-04@v2, IW-05@v2, BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS
/// Contract: every EnvelopeSlotFormMismatch arm (including all three EnvelopeWrapCoinsSlotForm arms) maps expected_slot() to its matching EnvelopeInputSlot and received_form() to its matching EnvelopeSlotFormDescriptor such that received_form().admits_input_slot(expected_slot()) is true.
/// Arrange: 16 table rows covering all 14 EnvelopeSlotFormMismatch arms and all 3 EnvelopeWrapCoinsSlotForm sub-arms paired with their independent expected EnvelopeInputSlot and EnvelopeSlotFormDescriptor values.
/// Act: evaluate expected_slot(), received_form(), and received_form().admits_input_slot(expected_slot()) on each row.
/// Assert: every row equals its expected EnvelopeInputSlot and EnvelopeSlotFormDescriptor and satisfies admits_input_slot, and distinct slots cover all 14 variants in EnvelopeInputSlot::ALL.
#[test]
fn slot_form_mismatches_project_expected_slots_and_domain_admitted_received_forms() {
    // Arrange
    let seed_secret = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let pairwise_secret = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 64,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 64,
        },
    };
    let cases = [
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:KeyGenerationSeed",
            EnvelopeSlotFormMismatch::KeyGenerationSeed(seed_secret),
            EnvelopeInputSlot::KeyGenerationSeed,
            EnvelopeSlotFormDescriptor::Secret(seed_secret),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:CompatibilitySuite",
            EnvelopeSlotFormMismatch::CompatibilitySuite(
                CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            ),
            EnvelopeInputSlot::CompatibilitySuite,
            EnvelopeSlotFormDescriptor::CompatibilitySuiteId(
                CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:RecipientPrincipal",
            EnvelopeSlotFormMismatch::RecipientPrincipal(PrincipalIdFormDescriptor::EvmBytes20),
            EnvelopeInputSlot::RecipientPrincipal,
            EnvelopeSlotFormDescriptor::PrincipalId(PrincipalIdFormDescriptor::EvmBytes20),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:SignerKeyCommitment",
            EnvelopeSlotFormMismatch::SignerKeyCommitment(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
            EnvelopeInputSlot::SignerKeyCommitment,
            EnvelopeSlotFormDescriptor::HandshakeKeyCommitment(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:RootPqAnchor",
            EnvelopeSlotFormMismatch::RootPqAnchor(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
            EnvelopeInputSlot::RootPqAnchor,
            EnvelopeSlotFormDescriptor::PqKeyCommitment(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:ReaderPqAnchor",
            EnvelopeSlotFormMismatch::ReaderPqAnchor(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
            EnvelopeInputSlot::ReaderPqAnchor,
            EnvelopeSlotFormDescriptor::PqKeyCommitment(
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:RecipientPublicKey",
            EnvelopeSlotFormMismatch::RecipientPublicKey(
                EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            ),
            EnvelopeInputSlot::RecipientPublicKey,
            EnvelopeSlotFormDescriptor::EnvelopePublicKey(
                EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:RecipientSecretKey",
            EnvelopeSlotFormMismatch::RecipientSecretKey(
                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            ),
            EnvelopeInputSlot::RecipientSecretKey,
            EnvelopeSlotFormDescriptor::EnvelopeSecretKey(
                EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:PopStatement",
            EnvelopeSlotFormMismatch::PopStatement(
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            ),
            EnvelopeInputSlot::PopStatement,
            EnvelopeSlotFormDescriptor::PopStatement(
                PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:ParameterSetDigest",
            EnvelopeSlotFormMismatch::ParameterSetDigest(
                ParameterSetDigestFormDescriptor::CanonicalBytes64,
            ),
            EnvelopeInputSlot::ParameterSetDigest,
            EnvelopeSlotFormDescriptor::ParameterSetDigest(
                ParameterSetDigestFormDescriptor::CanonicalBytes64,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:CredentialPayload",
            EnvelopeSlotFormMismatch::CredentialPayload(
                CredentialProductFormDescriptor::C12MpCat3Asset,
            ),
            EnvelopeInputSlot::CredentialPayload,
            EnvelopeSlotFormDescriptor::CredentialProduct(
                CredentialProductFormDescriptor::C12MpCat3Asset,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:PairwiseSecretsPayload",
            EnvelopeSlotFormMismatch::PairwiseSecretsPayload(pairwise_secret),
            EnvelopeInputSlot::PairwiseSecretsPayload,
            EnvelopeSlotFormDescriptor::Secret(pairwise_secret),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:WrapCoins::WrapCoins",
            EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::WrapCoins(
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            )),
            EnvelopeInputSlot::WrapCoins,
            EnvelopeSlotFormDescriptor::WrapCoins(
                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            ),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:WrapCoins::SingleUse",
            EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::SingleUse(
                single_use_form,
            )),
            EnvelopeInputSlot::WrapCoins,
            EnvelopeSlotFormDescriptor::SingleUse(single_use_form),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:WrapCoins::CommitMode",
            EnvelopeSlotFormMismatch::WrapCoins(EnvelopeWrapCoinsSlotForm::CommitMode(
                SingleUseCommitMode::DurableStoreCustody,
            )),
            EnvelopeInputSlot::WrapCoins,
            EnvelopeSlotFormDescriptor::CommitMode(SingleUseCommitMode::DurableStoreCustody),
        ),
        (
            "BRANCH-SLOT-FORM-MISMATCH-PROJECTIONS:WrappedEnvelope",
            EnvelopeSlotFormMismatch::WrappedEnvelope(
                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            ),
            EnvelopeInputSlot::WrappedEnvelope,
            EnvelopeSlotFormDescriptor::EnvelopeProduct(
                EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            ),
        ),
    ];

    // Act
    // Assert
    let mut distinct_slots = BTreeSet::new();
    for (case_name, mismatch, expected_slot, expected_form) in cases {
        let actual_slot = mismatch.expected_slot();
        let actual_form = mismatch.received_form();
        distinct_slots.insert(actual_slot);
        assert_eq!(actual_slot, expected_slot, "{case_name}: expected_slot");
        assert_eq!(actual_form, expected_form, "{case_name}: received_form");
        assert!(
            actual_form.admits_input_slot(actual_slot),
            "{case_name}: admits_input_slot"
        );
    }
    assert_eq!(distinct_slots, BTreeSet::from(EnvelopeInputSlot::ALL));
} // slot_form_mismatches_project_expected_slots_and_domain_admitted_received_forms
