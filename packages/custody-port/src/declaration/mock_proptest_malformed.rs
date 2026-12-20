//! Multi-sample `CustodyMemberDeclaration` strategy and shrinking malformed custody blob header generator for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use proptest::collection::btree_set;
use proptest::prelude::{Strategy, any, prop_oneof};
use proptest::sample::select;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobHeaderBytesStrategy, CustodyBlobVersion,
    CustodyCrashRepetitionBehavior, CustodyDerivationBranch, CustodyIdentifier, CustodyKdfProfile,
    CustodyMemberDeclaration, CustodyMemberDeclarationInfallibleParams,
    CustodyMemberDeclarationStrategy, CustodyOperationKind, CustodyRecordKind, CustodyRecoveryMode,
    CustodyRoleTopologySpec, CustodyUserPresenceMode, DeviceAdmissionCapability, DeviceRole,
    MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES, RecipientEnvelopeAlgebra, SharedCompensableOperation,
    SharedResumableOperation, WrappingKeyProtectionKind,
};
use super::mock_proptest::{arb_custody_blob_header, arb_custody_blob_header_for_role};

/// Multi-sample seeded `proptest` builder emitting valid [`CustodyMemberDeclaration`] values across all three topologies.
pub fn arb_custody_member_declaration() -> CustodyMemberDeclarationStrategy {
    let topology = prop_oneof![
        (
            select(&DeviceAdmissionCapability::ALL),
            select(&IssuanceSecretFormDescriptor::ALL),
            select(&PqKeyCommitmentFormDescriptor::ALL),
            select(&CustodyRecoveryMode::ALL),
            any::<bool>(),
            select(&CustodyOperationKind::ALL),
            btree_set(select(&CustodyOperationKind::ALL), 0..=9),
        )
            .prop_map(
                |(
                    device_admission,
                    primary_issuance_form,
                    primary_pq_anchor_form,
                    primary_recovery_mode,
                    supports_root_publisher_seed,
                    primary_operation,
                    additional_operations,
                )| {
                    CustodyRoleTopologySpec::RootSingleDevice {
                        device_admission,
                        primary_issuance_form,
                        additional_issuance_forms: BTreeSet::new(),
                        primary_pq_anchor_form,
                        additional_pq_anchor_forms: BTreeSet::new(),
                        primary_recovery_mode,
                        additional_recovery_modes: BTreeSet::new(),
                        supports_root_publisher_seed,
                        primary_operation,
                        additional_operations,
                    }
                },
            ),
        (
            select(&IssuanceSecretFormDescriptor::ALL),
            select(&PqKeyCommitmentFormDescriptor::ALL),
            select(&CustodyRecoveryMode::ALL),
            any::<bool>(),
            select(&CustodyOperationKind::ALL),
            btree_set(select(&CustodyOperationKind::ALL), 0..=9),
        )
            .prop_map(
                |(
                    primary_issuance_form,
                    primary_pq_anchor_form,
                    primary_recovery_mode,
                    supports_root_publisher_seed,
                    primary_operation,
                    additional_operations,
                )| {
                    CustodyRoleTopologySpec::RootAndPairedReaders {
                        primary_issuance_form,
                        additional_issuance_forms: BTreeSet::new(),
                        primary_pq_anchor_form,
                        additional_pq_anchor_forms: BTreeSet::new(),
                        primary_recovery_mode,
                        additional_recovery_modes: BTreeSet::new(),
                        supports_root_publisher_seed,
                        primary_operation,
                        additional_operations,
                    }
                },
            ),
        (
            select(&SharedCompensableOperation::ALL),
            btree_set(select(&SharedCompensableOperation::ALL), 0..=3),
            btree_set(select(&SharedResumableOperation::ALL), 0..=2),
            any::<bool>(),
        )
            .prop_map(
                |(
                    primary_shared_compensable,
                    additional_shared_compensable,
                    shared_resumable_operations,
                    supports_read_operation,
                )| {
                    CustodyRoleTopologySpec::ReaderOnly {
                        primary_shared_compensable,
                        additional_shared_compensable,
                        shared_resumable_operations,
                        supports_read_operation,
                    }
                },
            ),
    ];
    (
        topology,
        select(&WrappingKeyProtectionKind::ALL),
        select(&CustodyKdfProfile::ALL),
        select(&CustodyUserPresenceMode::ALL),
        select(&SignatureSchemeId::ALL),
        select(&PrincipalIdFormDescriptor::ALL),
        select(&HandshakeKeyCommitmentFormDescriptor::ALL),
        select(&RecipientEnvelopeAlgebra::ALL),
        select(&CredentialForm::ALL),
        btree_set(select(&CredentialForm::ALL), 0..=7),
        select(&CustodyCrashRepetitionBehavior::ALL),
    )
        .prop_map(
            |(
                role_topology,
                primary_wrapping_protection,
                primary_kdf_profile,
                primary_user_presence_mode,
                primary_signing_scheme,
                primary_principal_id_form,
                primary_handshake_commitment_form,
                primary_recipient_envelope_algebra,
                primary_upgrade_verification_suite,
                additional_upgrade_verification_suites,
                crash_repetition_behavior,
            )| {
                CustodyMemberDeclaration::new(CustodyMemberDeclarationInfallibleParams {
                    identifier: CustodyIdentifier::Keyring,
                    emitted_blob_version: CustodyBlobVersion::V1,
                    additional_readable_blob_versions: BTreeSet::new(),
                    primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
                    additional_outcome_record_versions: BTreeSet::new(),
                    role_topology,
                    primary_wrapping_protection,
                    additional_wrapping_protections: BTreeSet::new(),
                    primary_kdf_profile,
                    additional_kdf_profiles: BTreeSet::new(),
                    primary_user_presence_mode,
                    additional_user_presence_modes: BTreeSet::new(),
                    primary_signing_scheme,
                    additional_signing_schemes: BTreeSet::new(),
                    primary_principal_id_form,
                    additional_principal_id_forms: BTreeSet::new(),
                    primary_handshake_commitment_form,
                    additional_handshake_commitment_forms: BTreeSet::new(),
                    primary_recipient_envelope_algebra,
                    additional_recipient_envelope_algebras: BTreeSet::new(),
                    primary_upgrade_verification_suite,
                    additional_upgrade_verification_suites,
                    crash_repetition_behavior,
                })
            },
        )
        .boxed()
}

/// Shrinking malformed custody blob header byte generator covering every refusal class of [`super::CustodyBlobHeader::decode_wire`].
pub fn arb_malformed_custody_blob_header_bytes() -> CustodyBlobHeaderBytesStrategy {
    let empty = proptest::strategy::Just(Vec::new());
    let oversized = proptest::collection::vec(
        any::<u8>(),
        (MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES + 1)..=(MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES + 32),
    );
    let unsupported_version = (
        prop_oneof![proptest::strategy::Just(0_u8), 2_u8..=u8::MAX],
        arb_custody_blob_header(),
    )
        .prop_map(|(bad_version, header)| {
            let mut bytes = header.encode_wire().to_vec();
            bytes[0] = bad_version;
            bytes
        });
    let truncated_v1 = (
        1_usize..CUSTODY_BLOB_HEADER_WIRE_BYTES,
        arb_custody_blob_header(),
    )
        .prop_map(|(len, header)| {
            let mut bytes = header.encode_wire().to_vec();
            bytes.truncate(len);
            bytes
        });
    let invalid_wire_tag = (
        arb_custody_blob_header(),
        1_usize..=7_usize,
        prop_oneof![proptest::strategy::Just(0_u8), 20_u8..=u8::MAX],
    )
        .prop_map(|(header, tag_idx, bad_code)| {
            let mut bytes = header.encode_wire().to_vec();
            bytes[tag_idx] = bad_code;
            bytes
        });
    let zero_generation =
        (arb_custody_blob_header(), any::<bool>()).prop_map(|(header, zero_wrapping)| {
            let mut bytes = header.encode_wire().to_vec();
            if zero_wrapping {
                bytes[8..16].fill(0_u8);
            } else {
                bytes[16..24].fill(0_u8);
            }
            bytes
        });
    let zero_digest =
        (arb_custody_blob_header(), any::<bool>()).prop_map(|(header, zero_reference)| {
            let mut bytes = header.encode_wire().to_vec();
            if zero_reference {
                bytes[24..88].fill(0_u8);
            } else {
                bytes[88..152].fill(0_u8);
            }
            bytes
        });
    let reader_root_violation = (
        arb_custody_blob_header_for_role(DeviceRole::Reader),
        any::<bool>(),
        select(&[
            CustodyRecordKind::HolderSeed,
            CustodyRecordKind::RootIdentitySigningKey,
            CustodyRecordKind::RootPqAnchorKey,
            CustodyRecordKind::PublisherDerivationSeed,
            CustodyRecordKind::ErasedRzIssuanceSecret,
        ]),
        select(&[
            CustodyDerivationBranch::ControlAuthority,
            CustodyDerivationBranch::PublisherIssuance,
        ]),
    )
        .prop_map(|(header, corrupt_record, root_record, root_branch)| {
            let mut bytes = header.encode_wire().to_vec();
            if corrupt_record {
                bytes[3] = root_record.wire_code();
            } else {
                bytes[6] = root_branch.wire_code();
            }
            bytes
        });
    prop_oneof![
        empty,
        oversized,
        unsupported_version,
        truncated_v1,
        invalid_wire_tag,
        zero_generation,
        zero_digest,
        reader_root_violation,
    ]
    .boxed()
}
