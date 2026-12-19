//! Reusable `test-support` builders for settlement header roots, settlement references, narrowed references, reference-tier inspection views, and per-attempt authorization contexts.

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use chain_forms_port::declaration::{EVM_TRANSCRIPT_DIGEST_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64EntitlementViewOverrides,
    ProtocolBytes64PrincipalViewOverrides, SettlementTierIdentifier, build_deployment_id,
    build_entitlement_id, build_evm_bytes20_principal_view, build_evm_uint256_entitlement_view,
    build_interval_index, build_principal_id, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentViewOverrides, SignatureSchemeId,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::ChainIdentifier;
use super::interface_references_and_auth::{
    AttemptContext, AttemptContextConstructorParams, BaseSettlementReference,
    ChainPqMultiRootHeaderParams, ChainPqSettlementReference, ReferenceTierInspectionView,
    ReferenceTierInspectionViewConstructorParams, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference, SettlementReferenceChainNarrowing,
    SettlementReferenceConstructorParams, ValidatedSettlementReferenceParams,
};

pub(super) const DEFAULT_BASE_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_PQ_CHAIN_ID: u64 = 9_001;
pub(super) const DEFAULT_BLOCK_HEIGHT: u64 = 1_024;
pub(super) const DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS: u64 = 1_700_000_000;
pub(super) const DEFAULT_TAU_SOFT_SECONDS: u32 = 300;
pub(super) const DEFAULT_TAU_WALLET_SECONDS: u32 = 600;

pub(super) use super::mock_macros::{
    declare_copy_view_builder_from_params, declare_view_builder_from_params,
};

/// Optional field overrides for [`build_chain_pq_multi_root_header_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainPqMultiRootHeaderParamsOverrides {
    /// Optional replacement `64`-byte `block_hash`.
    pub block_hash: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    /// Optional replacement `64`-byte `state_root_64b`.
    pub state_root_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `ancestry_mmr_root_64b`.
    pub ancestry_mmr_root_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `receipts_root_64b`.
    pub receipts_root_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `tx_envelope_root_64b`.
    pub tx_envelope_root_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `witness_root_64b`.
    pub witness_root_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `validators_hash_64b`.
    pub validators_hash_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `next_validators_hash_64b`.
    pub next_validators_hash_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds valid non-zero [`ChainPqMultiRootHeaderParams`].
#[must_use]
pub fn build_chain_pq_multi_root_header_params(
    overrides: ChainPqMultiRootHeaderParamsOverrides,
) -> ChainPqMultiRootHeaderParams {
    ChainPqMultiRootHeaderParams {
        block_hash: overrides
            .block_hash
            .unwrap_or([0x11_u8; PQ_TRANSCRIPT_DIGEST_BYTES]),
        state_root_64b: overrides
            .state_root_64b
            .unwrap_or([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        ancestry_mmr_root_64b: overrides
            .ancestry_mmr_root_64b
            .unwrap_or([0x33_u8; BYTES64_IDENTIFIER_BYTES]),
        receipts_root_64b: overrides
            .receipts_root_64b
            .unwrap_or([0x44_u8; BYTES64_IDENTIFIER_BYTES]),
        tx_envelope_root_64b: overrides
            .tx_envelope_root_64b
            .unwrap_or([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
        witness_root_64b: overrides
            .witness_root_64b
            .unwrap_or([0x66_u8; BYTES64_IDENTIFIER_BYTES]),
        validators_hash_64b: overrides
            .validators_hash_64b
            .unwrap_or([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
        next_validators_hash_64b: overrides
            .next_validators_hash_64b
            .unwrap_or([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
    }
}

pub(super) fn default_header_roots_params_for_chain(
    chain: ChainIdentifier,
) -> SettlementHeaderRootsConstructorParams {
    match chain {
        ChainIdentifier::Base => SettlementHeaderRootsConstructorParams::BaseEvm {
            block_hash: [0x11_u8; EVM_TRANSCRIPT_DIGEST_BYTES],
            state_root: [0x22_u8; EVM_TRANSCRIPT_DIGEST_BYTES],
        },
        ChainIdentifier::ChainPq => SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(
            Box::new(build_chain_pq_multi_root_header_params(
                ChainPqMultiRootHeaderParamsOverrides::default(),
            )),
        ),
    }
}

pub(super) fn build_principal_for_chain(chain: ChainIdentifier, fill: u8) -> PrincipalId {
    let byte = if fill == 0 { 0x41_u8 } else { fill };
    let form = chain.principal_form();
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([byte; EVM_PRINCIPAL_ID_BYTES]),
            }),
        ),
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([byte; BYTES64_IDENTIFIER_BYTES]),
            }),
        ),
    };
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_entitlement_for_chain(chain: ChainIdentifier, fill: u8) -> EntitlementId {
    let byte = if fill == 0 { 0x61_u8 } else { fill };
    let form = chain.entitlement_form();
    let view = match form {
        EntitlementIdFormDescriptor::EvmUint256 => EntitlementIdView::EvmUint256(
            build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                bytes: Some([byte; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
            }),
        ),
        EntitlementIdFormDescriptor::ProtocolBytes64 => EntitlementIdView::ProtocolBytes64(
            build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                bytes: Some([byte; BYTES64_IDENTIFIER_BYTES]),
            }),
        ),
    };
    build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_pq_handshake_key(fill: u8) -> HandshakeKeyCommitment {
    let byte = if fill == 0 { 0x29_u8 } else { fill };
    build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                commitment: Some([byte; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
    })
}

/// Optional field overrides for [`build_settlement_header_roots`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SettlementHeaderRootsOverrides {
    /// Optional replacement [`SettlementHeaderRootsConstructorParams`] (`BaseEvm` by default).
    pub params: Option<SettlementHeaderRootsConstructorParams>,
}

/// Builds a valid [`SettlementHeaderRoots`] instance via [`SettlementHeaderRoots::try_new`].
#[must_use]
pub fn build_settlement_header_roots(
    overrides: SettlementHeaderRootsOverrides,
) -> SettlementHeaderRoots {
    let params = overrides
        .params
        .unwrap_or_else(|| default_header_roots_params_for_chain(ChainIdentifier::Base));
    SettlementHeaderRoots::try_new(params)
        .expect("built SettlementHeaderRootsConstructorParams carry non-zero header digests")
}

/// Builds valid [`SettlementReferenceConstructorParams`], aligning `chain_identifier` and `header_roots` when only one is supplied.
#[must_use]
pub fn build_settlement_reference_constructor_params(
    overrides: SettlementReferenceConstructorParamsOverrides,
) -> SettlementReferenceConstructorParams {
    let (chain_identifier, header_roots) =
        match (overrides.chain_identifier, overrides.header_roots) {
            (Some(chain), Some(roots)) => (chain, roots),
            (Some(chain), None) => (
                chain,
                build_settlement_header_roots(SettlementHeaderRootsOverrides {
                    params: Some(default_header_roots_params_for_chain(chain)),
                }),
            ),
            (None, Some(roots)) => (roots.chain_identifier(), roots),
            (None, None) => (
                ChainIdentifier::Base,
                build_settlement_header_roots(SettlementHeaderRootsOverrides::default()),
            ),
        };
    let default_chain_id = match chain_identifier {
        ChainIdentifier::Base => DEFAULT_BASE_CHAIN_ID,
        ChainIdentifier::ChainPq => DEFAULT_PQ_CHAIN_ID,
    };
    SettlementReferenceConstructorParams {
        chain_identifier,
        chain_id_number: overrides.chain_id_number.unwrap_or(default_chain_id),
        block_height: overrides.block_height.unwrap_or(DEFAULT_BLOCK_HEIGHT),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: overrides
            .block_timestamp_unix_seconds
            .unwrap_or(DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS),
        header_roots,
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    SettlementReference,
    SettlementReferenceOverrides,
    build_settlement_reference,
    SettlementReferenceConstructorParamsOverrides,
    build_settlement_reference_constructor_params,
    "built SettlementReferenceConstructorParams satisfy SettlementReference invariants",
    {
        /// Optional replacement [`ChainIdentifier`].
        chain_identifier: ChainIdentifier,
        /// Optional replacement numeric chain ID.
        chain_id_number: u64,
        /// Optional replacement block height.
        block_height: u64,
        /// Optional replacement [`SettlementTierIdentifier`].
        settlement_tier: SettlementTierIdentifier,
        /// Optional replacement block Unix timestamp in seconds.
        block_timestamp_unix_seconds: u64,
        /// Optional replacement [`SettlementHeaderRoots`].
        header_roots: SettlementHeaderRoots,
    }
);

/// Optional field overrides for [`build_validated_settlement_reference_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedSettlementReferenceParamsOverrides {
    /// Optional replacement non-zero numeric chain ID.
    pub chain_id_number: Option<NonZeroU64>,
    /// Optional replacement block height.
    pub block_height: Option<u64>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement non-zero block Unix timestamp in seconds.
    pub block_timestamp_unix_seconds: Option<NonZeroU64>,
    /// Optional replacement [`SettlementHeaderRoots`].
    pub header_roots: Option<SettlementHeaderRoots>,
}

/// Builds valid [`ValidatedSettlementReferenceParams`].
#[must_use]
pub fn build_validated_settlement_reference_params(
    overrides: ValidatedSettlementReferenceParamsOverrides,
) -> ValidatedSettlementReferenceParams {
    let header_roots = overrides.header_roots.unwrap_or_else(|| {
        build_settlement_header_roots(SettlementHeaderRootsOverrides::default())
    });
    let default_chain_id = match header_roots.chain_identifier() {
        ChainIdentifier::Base => DEFAULT_BASE_CHAIN_ID,
        ChainIdentifier::ChainPq => DEFAULT_PQ_CHAIN_ID,
    };
    ValidatedSettlementReferenceParams {
        chain_id_number: overrides.chain_id_number.unwrap_or_else(|| {
            NonZeroU64::new(default_chain_id).expect("default chain ID nonzero")
        }),
        block_height: overrides.block_height.unwrap_or(DEFAULT_BLOCK_HEIGHT),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: overrides.block_timestamp_unix_seconds.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS)
                .expect("default block timestamp nonzero")
        }),
        header_roots,
    }
}

/// Optional field overrides for [`build_base_settlement_reference`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BaseSettlementReferenceOverrides {
    /// Optional replacement numeric chain ID.
    pub chain_id_number: Option<u64>,
    /// Optional replacement block height.
    pub block_height: Option<u64>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement block Unix timestamp in seconds.
    pub block_timestamp_unix_seconds: Option<u64>,
    /// Optional replacement `32`-byte block hash.
    pub block_hash: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
    /// Optional replacement `32`-byte state root.
    pub state_root: Option<[u8; EVM_TRANSCRIPT_DIGEST_BYTES]>,
}

/// Builds a narrowed [`BaseSettlementReference`].
#[must_use]
pub fn build_base_settlement_reference(
    overrides: BaseSettlementReferenceOverrides,
) -> BaseSettlementReference {
    let roots = build_settlement_header_roots(SettlementHeaderRootsOverrides {
        params: Some(SettlementHeaderRootsConstructorParams::BaseEvm {
            block_hash: overrides
                .block_hash
                .unwrap_or([0x11_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
            state_root: overrides
                .state_root
                .unwrap_or([0x22_u8; EVM_TRANSCRIPT_DIGEST_BYTES]),
        }),
    });
    let reference = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: overrides.chain_id_number,
        block_height: overrides.block_height,
        settlement_tier: overrides.settlement_tier,
        block_timestamp_unix_seconds: overrides.block_timestamp_unix_seconds,
        header_roots: Some(roots),
    });
    let narrowed = match reference.into_chain_narrowing() {
        SettlementReferenceChainNarrowing::Base(narrowed) => Some(narrowed),
        SettlementReferenceChainNarrowing::ChainPq(_) => None,
    };
    narrowed.expect("Base reference narrows to SettlementReferenceChainNarrowing::Base")
}

/// Optional field overrides for [`build_chain_pq_settlement_reference`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainPqSettlementReferenceOverrides {
    /// Optional replacement numeric chain ID.
    pub chain_id_number: Option<u64>,
    /// Optional replacement block height.
    pub block_height: Option<u64>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement block Unix timestamp in seconds.
    pub block_timestamp_unix_seconds: Option<u64>,
    /// Optional replacement `64`-byte block hash.
    pub block_hash: Option<[u8; PQ_TRANSCRIPT_DIGEST_BYTES]>,
    /// Optional replacement `64`-byte `CT-JMT-512` state root.
    pub state_root_64b: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a narrowed [`ChainPqSettlementReference`].
#[must_use]
pub fn build_chain_pq_settlement_reference(
    overrides: ChainPqSettlementReferenceOverrides,
) -> ChainPqSettlementReference {
    let roots = build_settlement_header_roots(SettlementHeaderRootsOverrides {
        params: Some(SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(
            Box::new(build_chain_pq_multi_root_header_params(
                ChainPqMultiRootHeaderParamsOverrides {
                    block_hash: overrides.block_hash,
                    state_root_64b: overrides.state_root_64b,
                    ..ChainPqMultiRootHeaderParamsOverrides::default()
                },
            )),
        )),
    });
    let reference = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        chain_id_number: overrides.chain_id_number,
        block_height: overrides.block_height,
        settlement_tier: overrides.settlement_tier,
        block_timestamp_unix_seconds: overrides.block_timestamp_unix_seconds,
        header_roots: Some(roots),
    });
    let narrowed = match reference.into_chain_narrowing() {
        SettlementReferenceChainNarrowing::ChainPq(narrowed) => Some(narrowed),
        SettlementReferenceChainNarrowing::Base(_) => None,
    };
    narrowed.expect("ChainPq reference narrows to SettlementReferenceChainNarrowing::ChainPq")
}

/// Builds valid [`ReferenceTierInspectionViewConstructorParams`].
#[must_use]
pub fn build_reference_tier_inspection_view_constructor_params(
    overrides: ReferenceTierInspectionViewConstructorParamsOverrides,
) -> ReferenceTierInspectionViewConstructorParams {
    let is_priced = overrides.is_priced.unwrap_or(true);
    let declared_minimum_tier = overrides
        .declared_minimum_tier
        .unwrap_or(SettlementTierIdentifier::Soft);
    let stricter_local_tier_floor = overrides.stricter_local_tier_floor.unwrap_or(None);
    let effective = stricter_local_tier_floor.unwrap_or(declared_minimum_tier);
    let read_reference = overrides.read_reference.unwrap_or_else(|| {
        let tier = if effective.satisfies_minimum(SettlementTierIdentifier::Soft) {
            effective
        } else {
            SettlementTierIdentifier::Soft
        };
        build_settlement_reference(SettlementReferenceOverrides {
            settlement_tier: Some(tier),
            ..SettlementReferenceOverrides::default()
        })
    });
    let default_obs = read_reference
        .block_timestamp_unix_seconds()
        .saturating_add(30);
    ReferenceTierInspectionViewConstructorParams {
        is_priced,
        declared_minimum_tier,
        stricter_local_tier_floor,
        read_reference,
        hard_destruction_reference: overrides.hard_destruction_reference.unwrap_or(None),
        tau_soft_seconds: overrides
            .tau_soft_seconds
            .unwrap_or(DEFAULT_TAU_SOFT_SECONDS),
        observed_at_unix_seconds: overrides.observed_at_unix_seconds.unwrap_or(default_obs),
    }
}

declare_copy_view_builder_from_params!(
    with_params_overrides
    ReferenceTierInspectionView,
    ReferenceTierInspectionViewOverrides,
    build_reference_tier_inspection_view,
    ReferenceTierInspectionViewConstructorParamsOverrides,
    build_reference_tier_inspection_view_constructor_params,
    "built ReferenceTierInspectionViewConstructorParams satisfy tier invariants",
    {
        /// Optional replacement `is_priced` flag.
        is_priced: bool,
        /// Optional replacement `declared_minimum_tier`.
        declared_minimum_tier: SettlementTierIdentifier,
        /// Optional replacement `stricter_local_tier_floor`.
        stricter_local_tier_floor: Option<SettlementTierIdentifier>,
        /// Optional replacement `read_reference`.
        read_reference: SettlementReference,
        /// Optional replacement `hard_destruction_reference`.
        hard_destruction_reference: Option<SettlementReference>,
        /// Optional replacement `tau_soft_seconds`.
        tau_soft_seconds: u32,
        /// Optional replacement `observed_at_unix_seconds`.
        observed_at_unix_seconds: u64,
    }
);

/// Builds valid [`AttemptContextConstructorParams`] aligned with `settlement_reference`'s chain widths.
#[must_use]
pub fn build_attempt_context_constructor_params(
    overrides: AttemptContextConstructorParamsOverrides,
) -> AttemptContextConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let chain = settlement_reference.chain_identifier();
    AttemptContextConstructorParams {
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x31)),
        entitlement_id: overrides
            .entitlement_id
            .unwrap_or_else(|| build_entitlement_for_chain(chain, 0x32)),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x33)),
        bound_handshake_key: overrides
            .bound_handshake_key
            .unwrap_or_else(|| build_pq_handshake_key(0x34)),
        credential_interval: overrides.credential_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        settlement_reference,
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    AttemptContext,
    AttemptContextOverrides,
    build_attempt_context,
    AttemptContextConstructorParamsOverrides,
    build_attempt_context_constructor_params,
    "built AttemptContextConstructorParams satisfy AttemptContext invariants",
    {
        /// Optional replacement `asset_root`.
        asset_root: MerkleRoot,
        /// Optional replacement `deployment_id`.
        deployment_id: DeploymentId,
        /// Optional replacement `entitlement_contract`.
        entitlement_contract: PrincipalId,
        /// Optional replacement `entitlement_id`.
        entitlement_id: EntitlementId,
        /// Optional replacement `holder_principal`.
        holder_principal: PrincipalId,
        /// Optional replacement `bound_handshake_key`.
        bound_handshake_key: HandshakeKeyCommitment,
        /// Optional replacement `credential_interval`.
        credential_interval: IntervalIndex,
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
    }
);
