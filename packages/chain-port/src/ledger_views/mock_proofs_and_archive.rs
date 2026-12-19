//! Reusable `test-support` builders for `< 4 KiB` `Chain_PQ` state/event proof packets, proof bundles, archive `E_n` lookup keys, and recovered archive envelopes.

#![allow(clippy::expect_used)]

use envelope_port::declaration::EnvelopeIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId, build_interval_index,
    build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDEnvelopeViewOverrides, ElGamalBls12_381EnvelopeViewOverrides,
    ElGamalBn254EnvelopeViewOverrides, EnvelopeProduct, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, EnvelopeView, MlweCredentialEnvelopeViewOverrides,
    build_alternative_d_envelope_view, build_elgamal_bls12_381_envelope_view,
    build_elgamal_bn254_envelope_view, build_envelope_product, build_mlwe_credential_envelope_view,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{ArchiveEnvelopeSourceKind, ChainIdentifier};
use super::interface_proofs_and_resources::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyConstructorParams,
    ChainReceiptEventProofPacket, ChainReceiptEventProofPacketConstructorParams,
    CtJmtStateProofPacket, CtJmtStateProofPacketConstructorParams, RecoveredArchiveEnvelope,
    RecoveredArchiveEnvelopeConstructorParams, ValidatedArchiveEntitlementTarget,
    ValidatedArchiveEnvelopeLookupKeyParams, VerifiedChainProofBundle,
    VerifiedChainProofBundleConstructorParams,
};
use super::interface_references_and_auth::SettlementReference;
use super::mock::{
    AttemptContextOverrides, SettlementReferenceOverrides, build_attempt_context,
    build_entitlement_for_chain, build_principal_for_chain, build_settlement_reference,
    declare_view_builder_from_params,
};

pub(super) fn build_envelope_for_member_and_digest(
    member: EnvelopeIdentifier,
    parameter_set_digest: ParameterSetDigest,
) -> EnvelopeProduct {
    let form = member
        .accepted_envelope_forms()
        .first()
        .copied()
        .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe);
    let view = match form {
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe => EnvelopeView::C12MpCat5AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                ..MlweCredentialEnvelopeViewOverrides::default()
            }),
        ),
        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => EnvelopeView::C12MpCat3AssetMlwe(
            build_mlwe_credential_envelope_view(MlweCredentialEnvelopeViewOverrides {
                parameter_set_digest: Some(parameter_set_digest),
                ..MlweCredentialEnvelopeViewOverrides::default()
            }),
        ),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(build_elgamal_bls12_381_envelope_view(
                ElGamalBls12_381EnvelopeViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(
                build_elgamal_bls12_381_envelope_view(ElGamalBls12_381EnvelopeViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..ElGamalBls12_381EnvelopeViewOverrides::default()
                }),
            )
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
            EnvelopeView::BonehBoyenBn254AssetElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..ElGamalBn254EnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            EnvelopeView::BonehBoyenBn254EntitlementElGamal(build_elgamal_bn254_envelope_view(
                ElGamalBn254EnvelopeViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..ElGamalBn254EnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement => {
            EnvelopeView::AlternativeDDualEntitlement(build_alternative_d_envelope_view(
                AlternativeDEnvelopeViewOverrides {
                    parameter_set_digest: Some(parameter_set_digest),
                    ..AlternativeDEnvelopeViewOverrides::default()
                },
            ))
        }
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            return build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            });
        }
    };
    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

/// Optional field overrides for [`build_ct_jmt_state_proof_packet_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CtJmtStateProofPacketConstructorParamsOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `target_principal_64b`.
    pub target_principal_64b: Option<PrincipalId>,
    /// Optional replacement `slot_key_64b`.
    pub slot_key_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `is_inclusion`.
    pub is_inclusion: Option<bool>,
    /// Optional replacement `proved_leaf_value_64b`.
    pub proved_leaf_value_64b: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement `ancestry_mmr_peak_bytes`.
    pub ancestry_mmr_peak_bytes: Option<Vec<u8>>,
    /// Optional replacement `jmt_proof_bytes`.
    pub jmt_proof_bytes: Option<Vec<u8>>,
}

/// Builds valid [`CtJmtStateProofPacketConstructorParams`] on `ChainIdentifier::ChainPq`.
#[must_use]
pub fn build_ct_jmt_state_proof_packet_constructor_params(
    overrides: CtJmtStateProofPacketConstructorParamsOverrides,
) -> CtJmtStateProofPacketConstructorParams {
    let settlement_reference = overrides.settlement_reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..SettlementReferenceOverrides::default()
        })
    });
    let is_inclusion = overrides.is_inclusion.unwrap_or(true);
    let default_leaf = if is_inclusion {
        Some([0x77_u8; BYTES64_IDENTIFIER_BYTES])
    } else {
        None
    };
    CtJmtStateProofPacketConstructorParams {
        settlement_reference,
        target_principal_64b: overrides
            .target_principal_64b
            .unwrap_or_else(|| build_principal_for_chain(ChainIdentifier::ChainPq, 0x75)),
        slot_key_64b: overrides
            .slot_key_64b
            .unwrap_or([0x76_u8; BYTES64_IDENTIFIER_BYTES]),
        is_inclusion,
        proved_leaf_value_64b: overrides.proved_leaf_value_64b.unwrap_or(default_leaf),
        ancestry_mmr_peak_bytes: overrides
            .ancestry_mmr_peak_bytes
            .unwrap_or_else(|| vec![0xA1_u8; 128]),
        jmt_proof_bytes: overrides
            .jmt_proof_bytes
            .unwrap_or_else(|| vec![0xB2_u8; 512]),
    }
}

declare_view_builder_from_params!(
    CtJmtStateProofPacket,
    CtJmtStateProofPacketOverrides,
    build_ct_jmt_state_proof_packet,
    CtJmtStateProofPacketConstructorParamsOverrides,
    build_ct_jmt_state_proof_packet_constructor_params,
    "built CtJmtStateProofPacketConstructorParams satisfy < 4 KiB Chain_PQ state-proof bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `target_principal_64b`.
        target_principal_64b: PrincipalId,
        /// Optional replacement `slot_key_64b`.
        slot_key_64b: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Optional replacement `is_inclusion`.
        is_inclusion: bool,
        /// Optional replacement `proved_leaf_value_64b`.
        proved_leaf_value_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
        /// Optional replacement `ancestry_mmr_peak_bytes`.
        ancestry_mmr_peak_bytes: Vec<u8>,
        /// Optional replacement `jmt_proof_bytes`.
        jmt_proof_bytes: Vec<u8>,
    }
);

/// Optional field overrides for [`build_chain_receipt_event_proof_packet_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainReceiptEventProofPacketConstructorParamsOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `unsigned_txid_64b`.
    pub unsigned_txid_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `tx_index`.
    pub tx_index: Option<u32>,
    /// Optional replacement `log_index`.
    pub log_index: Option<u32>,
    /// Optional replacement `emitting_contract_64b`.
    pub emitting_contract_64b: Option<PrincipalId>,
    /// Optional replacement `topics_64b`.
    pub topics_64b: Option<Vec<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement `event_data`.
    pub event_data: Option<Vec<u8>>,
    /// Optional replacement `receipt_merkle_proof_bytes`.
    pub receipt_merkle_proof_bytes: Option<Vec<u8>>,
}

/// Builds valid [`ChainReceiptEventProofPacketConstructorParams`].
#[must_use]
pub fn build_chain_receipt_event_proof_packet_constructor_params(
    overrides: ChainReceiptEventProofPacketConstructorParamsOverrides,
) -> ChainReceiptEventProofPacketConstructorParams {
    let settlement_reference = overrides.settlement_reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..SettlementReferenceOverrides::default()
        })
    });
    ChainReceiptEventProofPacketConstructorParams {
        settlement_reference,
        unsigned_txid_64b: overrides
            .unsigned_txid_64b
            .unwrap_or([0x81_u8; BYTES64_IDENTIFIER_BYTES]),
        tx_index: overrides.tx_index.unwrap_or(0),
        log_index: overrides.log_index.unwrap_or(0),
        emitting_contract_64b: overrides
            .emitting_contract_64b
            .unwrap_or_else(|| build_principal_for_chain(ChainIdentifier::ChainPq, 0x82)),
        topics_64b: overrides
            .topics_64b
            .unwrap_or_else(|| vec![[0x83_u8; BYTES64_IDENTIFIER_BYTES]]),
        event_data: overrides
            .event_data
            .unwrap_or_else(|| b"settled-delivery-event".to_vec()),
        receipt_merkle_proof_bytes: overrides
            .receipt_merkle_proof_bytes
            .unwrap_or_else(|| vec![0x84_u8; 384]),
    }
}

declare_view_builder_from_params!(
    ChainReceiptEventProofPacket,
    ChainReceiptEventProofPacketOverrides,
    build_chain_receipt_event_proof_packet,
    ChainReceiptEventProofPacketConstructorParamsOverrides,
    build_chain_receipt_event_proof_packet_constructor_params,
    "built ChainReceiptEventProofPacketConstructorParams satisfy < 4 KiB event-proof bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `unsigned_txid_64b`.
        unsigned_txid_64b: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Optional replacement `tx_index`.
        tx_index: u32,
        /// Optional replacement `log_index`.
        log_index: u32,
        /// Optional replacement `emitting_contract_64b`.
        emitting_contract_64b: PrincipalId,
        /// Optional replacement `topics_64b`.
        topics_64b: Vec<[u8; BYTES64_IDENTIFIER_BYTES]>,
        /// Optional replacement `event_data`.
        event_data: Vec<u8>,
        /// Optional replacement `receipt_merkle_proof_bytes`.
        receipt_merkle_proof_bytes: Vec<u8>,
    }
);

/// Optional field overrides for [`build_verified_chain_proof_bundle_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedChainProofBundleConstructorParamsOverrides {
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `state_proofs`.
    pub state_proofs: Option<Vec<CtJmtStateProofPacket>>,
    /// Optional replacement `event_proofs`.
    pub event_proofs: Option<Vec<ChainReceiptEventProofPacket>>,
}

/// Builds valid [`VerifiedChainProofBundleConstructorParams`].
#[must_use]
pub fn build_verified_chain_proof_bundle_constructor_params(
    overrides: VerifiedChainProofBundleConstructorParamsOverrides,
) -> VerifiedChainProofBundleConstructorParams {
    let settlement_reference = match (
        overrides.settlement_reference,
        overrides.state_proofs.as_ref().and_then(|v| v.first()),
        overrides.event_proofs.as_ref().and_then(|v| v.first()),
    ) {
        (Some(explicit_ref), _, _) => explicit_ref,
        (None, Some(sp), _) => *sp.settlement_reference(),
        (None, None, Some(ep)) => *ep.settlement_reference(),
        (None, None, None) => build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..SettlementReferenceOverrides::default()
        }),
    };
    let state_proofs = overrides.state_proofs.unwrap_or_else(|| {
        vec![build_ct_jmt_state_proof_packet(
            CtJmtStateProofPacketOverrides {
                settlement_reference: Some(settlement_reference),
                ..CtJmtStateProofPacketOverrides::default()
            },
        )]
    });
    let event_proofs = overrides.event_proofs.unwrap_or_else(|| {
        vec![build_chain_receipt_event_proof_packet(
            ChainReceiptEventProofPacketOverrides {
                settlement_reference: Some(settlement_reference),
                ..ChainReceiptEventProofPacketOverrides::default()
            },
        )]
    });
    VerifiedChainProofBundleConstructorParams {
        settlement_reference,
        state_proofs,
        event_proofs,
    }
}

declare_view_builder_from_params!(
    VerifiedChainProofBundle,
    VerifiedChainProofBundleOverrides,
    build_verified_chain_proof_bundle,
    VerifiedChainProofBundleConstructorParamsOverrides,
    build_verified_chain_proof_bundle_constructor_params,
    "built VerifiedChainProofBundleConstructorParams satisfy Chain_PQ proof-bundle bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `state_proofs`.
        state_proofs: Vec<CtJmtStateProofPacket>,
        /// Optional replacement `event_proofs`.
        event_proofs: Vec<ChainReceiptEventProofPacket>,
    }
);

/// Optional field overrides for [`build_archive_envelope_lookup_key_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArchiveEnvelopeLookupKeyConstructorParamsOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<IntervalIndex>,
}

/// Builds valid [`ArchiveEnvelopeLookupKeyConstructorParams`].
#[must_use]
pub fn build_archive_envelope_lookup_key_constructor_params(
    overrides: ArchiveEnvelopeLookupKeyConstructorParamsOverrides,
) -> ArchiveEnvelopeLookupKeyConstructorParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    ArchiveEnvelopeLookupKeyConstructorParams {
        chain_identifier,
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_principal_for_chain(chain_identifier, 0x85)),
        entitlement_id: overrides
            .entitlement_id
            .unwrap_or_else(|| build_entitlement_for_chain(chain_identifier, 0x86)),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
    }
}

declare_view_builder_from_params!(
    ArchiveEnvelopeLookupKey,
    ArchiveEnvelopeLookupKeyOverrides,
    build_archive_envelope_lookup_key,
    ArchiveEnvelopeLookupKeyConstructorParamsOverrides,
    build_archive_envelope_lookup_key_constructor_params,
    "built ArchiveEnvelopeLookupKeyConstructorParams satisfy chain width parity",
    {
        /// Optional replacement `chain_identifier`.
        chain_identifier: ChainIdentifier,
        /// Optional replacement `entitlement_contract`.
        entitlement_contract: PrincipalId,
        /// Optional replacement `entitlement_id`.
        entitlement_id: EntitlementId,
        /// Optional replacement `interval_index`.
        interval_index: IntervalIndex,
    }
);

/// Optional field overrides for [`build_validated_archive_envelope_lookup_key_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedArchiveEnvelopeLookupKeyParamsOverrides {
    /// Optional replacement `target`.
    pub target: Option<ValidatedArchiveEntitlementTarget>,
    /// Optional replacement `interval_index`.
    pub interval_index: Option<IntervalIndex>,
}

/// Builds valid [`ValidatedArchiveEnvelopeLookupKeyParams`].
#[must_use]
pub fn build_validated_archive_envelope_lookup_key_params(
    overrides: ValidatedArchiveEnvelopeLookupKeyParamsOverrides,
) -> ValidatedArchiveEnvelopeLookupKeyParams {
    ValidatedArchiveEnvelopeLookupKeyParams {
        target: overrides.target.unwrap_or_else(|| {
            ValidatedArchiveEntitlementTarget::AttemptContext(build_attempt_context(
                AttemptContextOverrides::default(),
            ))
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_recovered_archive_envelope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecoveredArchiveEnvelopeConstructorParamsOverrides {
    /// Optional replacement `lookup_key`.
    pub lookup_key: Option<ArchiveEnvelopeLookupKey>,
    /// Optional replacement `settlement_reference`.
    pub settlement_reference: Option<SettlementReference>,
    /// Optional replacement `source_kind`.
    pub source_kind: Option<ArchiveEnvelopeSourceKind>,
    /// Optional replacement `bound_asset_root`.
    pub bound_asset_root: Option<MerkleRoot>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `envelope_member`.
    pub envelope_member: Option<EnvelopeIdentifier>,
    /// Optional replacement `recovered_envelope`.
    pub recovered_envelope: Option<EnvelopeProduct>,
    /// Optional replacement `recorded_envelope_digest`.
    pub recorded_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `tx_envelope_inclusion_proof_bytes`.
    pub tx_envelope_inclusion_proof_bytes: Option<Option<Vec<u8>>>,
}

/// Builds valid [`RecoveredArchiveEnvelopeConstructorParams`].
#[must_use]
pub fn build_recovered_archive_envelope_constructor_params(
    overrides: RecoveredArchiveEnvelopeConstructorParamsOverrides,
) -> RecoveredArchiveEnvelopeConstructorParams {
    let chain = match (
        overrides.lookup_key.as_ref(),
        overrides.settlement_reference.as_ref(),
    ) {
        (Some(key), _) => key.chain_identifier(),
        (None, Some(reference)) => reference.chain_identifier(),
        (None, None) => ChainIdentifier::Base,
    };
    let lookup_key = overrides.lookup_key.unwrap_or_else(|| {
        build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
            chain_identifier: Some(chain),
            ..ArchiveEnvelopeLookupKeyOverrides::default()
        })
    });
    let settlement_reference = overrides.settlement_reference.unwrap_or_else(|| {
        build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(chain),
            ..SettlementReferenceOverrides::default()
        })
    });
    let default_source = match chain {
        ChainIdentifier::Base => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        ChainIdentifier::ChainPq => ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
    };
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
    });
    let envelope_member = overrides
        .envelope_member
        .unwrap_or(EnvelopeIdentifier::MlweCat5);
    let recovered_envelope = overrides.recovered_envelope.unwrap_or_else(|| {
        build_envelope_for_member_and_digest(envelope_member, parameter_set_digest.clone())
    });
    let default_proof = match chain {
        ChainIdentifier::Base => None,
        ChainIdentifier::ChainPq => Some(vec![0xC3_u8; 256]),
    };
    RecoveredArchiveEnvelopeConstructorParams {
        lookup_key,
        settlement_reference,
        source_kind: overrides.source_kind.unwrap_or(default_source),
        bound_asset_root: overrides
            .bound_asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        parameter_set_digest,
        envelope_member,
        recovered_envelope,
        recorded_envelope_digest: overrides
            .recorded_envelope_digest
            .unwrap_or([0x95_u8; BYTES64_IDENTIFIER_BYTES]),
        tx_envelope_inclusion_proof_bytes: overrides
            .tx_envelope_inclusion_proof_bytes
            .unwrap_or(default_proof),
    }
}

declare_view_builder_from_params!(
    RecoveredArchiveEnvelope,
    RecoveredArchiveEnvelopeOverrides,
    build_recovered_archive_envelope,
    RecoveredArchiveEnvelopeConstructorParamsOverrides,
    build_recovered_archive_envelope_constructor_params,
    "built RecoveredArchiveEnvelopeConstructorParams satisfy LC-05/LC-06/LC-11 archive bounds",
    {
        /// Optional replacement `lookup_key`.
        lookup_key: ArchiveEnvelopeLookupKey,
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `source_kind`.
        source_kind: ArchiveEnvelopeSourceKind,
        /// Optional replacement `bound_asset_root`.
        bound_asset_root: MerkleRoot,
        /// Optional replacement `parameter_set_digest`.
        parameter_set_digest: ParameterSetDigest,
        /// Optional replacement `envelope_member`.
        envelope_member: EnvelopeIdentifier,
        /// Optional replacement `recovered_envelope`.
        recovered_envelope: EnvelopeProduct,
        /// Optional replacement `recorded_envelope_digest`.
        recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Optional replacement `tx_envelope_inclusion_proof_bytes`.
        tx_envelope_inclusion_proof_bytes: Option<Vec<u8>>,
    }
);
