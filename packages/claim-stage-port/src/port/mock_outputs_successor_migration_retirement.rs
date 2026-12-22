//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for [`SuccessorHashCardOutput`], [`MigratedCredentialOutput`], and [`RetiredParameterSetOutput`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, OutputSlotCustodyMode,
    SettlementOutcomeRecordVersion, build_fencing_token,
};
use protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, build_deployment_hash_card_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryPurpose, DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, IntervalIndex, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_deployment_id, build_entitlement_id,
    build_interval_index, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    build_envelope_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::ParameterSetLifecycleAction;

use super::interface::{
    MigratedCredentialOutput, MigratedCredentialOutputConstructorParams, RetiredParameterSetOutput,
    RetiredParameterSetOutputConstructorParams, SuccessorHashCardOutput,
    SuccessorHashCardOutputConstructorParams,
};

const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_900_000_000_000;

/// Optional field overrides for [`build_successor_hash_card_output_constructor_params`] and [`build_successor_hash_card_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuccessorHashCardOutputConstructorParamsOverrides {
    /// Optional replacement [`DeploymentHashCardProduct`].
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement `Plaintext` [`MerkleRootProduct`].
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement `Ciphertext` [`MerkleRootProduct`].
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement [`SidecarEntryFormDescriptor`].
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement `DeploymentCiphertext` [`SwarmLocatorProduct`] list.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement `DeploymentSidecar` [`SwarmLocatorProduct`] list.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement covered [`ParameterSetDigest`] list.
    pub covered_parameter_set_digests: Option<Vec<ParameterSetDigest>>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
}

/// Builds valid [`SuccessorHashCardOutputConstructorParams`] covering `2` distinct live parameter sets.
#[must_use]
pub fn build_successor_hash_card_output_constructor_params(
    overrides: SuccessorHashCardOutputConstructorParamsOverrides,
) -> SuccessorHashCardOutputConstructorParams {
    let first_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x51_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let second_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x52_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    SuccessorHashCardOutputConstructorParams {
        hash_card: overrides
            .hash_card
            .unwrap_or_else(|| build_deployment_hash_card_product(Default::default())),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_deployment_id(Default::default())),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides {
                form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::TwoFiftySix,
                }),
                view: None,
            })
        }),
        plaintext_root: overrides.plaintext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        ciphertext_root: overrides.ciphertext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        ciphertext_locators: overrides.ciphertext_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]
        }),
        sidecar_locators: overrides.sidecar_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]
        }),
        covered_parameter_set_digests: overrides
            .covered_parameter_set_digests
            .unwrap_or_else(|| vec![first_digest, second_digest]),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
    }
}

/// Builds a real validated [`SuccessorHashCardOutput`] via [`SuccessorHashCardOutput::try_new`].
#[must_use]
pub fn build_successor_hash_card_output(
    overrides: SuccessorHashCardOutputConstructorParamsOverrides,
) -> SuccessorHashCardOutput {
    SuccessorHashCardOutput::try_new(build_successor_hash_card_output_constructor_params(
        overrides,
    ))
    .expect(
        "built SuccessorHashCardOutputConstructorParams satisfy SuccessorHashCardOutput::try_new",
    )
}

/// Optional field overrides for [`build_migrated_credential_output_constructor_params`] and [`build_migrated_credential_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigratedCredentialOutputConstructorParamsOverrides {
    /// Optional replacement [`DeliveryStatementProduct`].
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofProduct`].
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement [`EnvelopeProduct`].
    pub wrapped_credential_envelope: Option<EnvelopeProduct>,
    /// Optional replacement [`EntitlementId`].
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement [`IntervalIndex`].
    pub new_interval: Option<IntervalIndex>,
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement claimant [`ParameterSetDigest`].
    pub claimant_parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
}

/// Builds valid [`MigratedCredentialOutputConstructorParams`].
#[must_use]
pub fn build_migrated_credential_output_constructor_params(
    overrides: MigratedCredentialOutputConstructorParamsOverrides,
) -> MigratedCredentialOutputConstructorParams {
    MigratedCredentialOutputConstructorParams {
        delivery_statement: overrides.delivery_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                ),
                view: None,
            })
        }),
        delivery_proof: overrides.delivery_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
        wrapped_credential_envelope: overrides.wrapped_credential_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: None,
            })
        }),
        new_interval: overrides.new_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: None,
            })
        }),
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Replacement),
        claimant_parameter_set_digest: overrides
            .claimant_parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
    }
}

/// Builds a real validated [`MigratedCredentialOutput`] via [`MigratedCredentialOutput::try_new`].
#[must_use]
pub fn build_migrated_credential_output(
    overrides: MigratedCredentialOutputConstructorParamsOverrides,
) -> MigratedCredentialOutput {
    MigratedCredentialOutput::try_new(build_migrated_credential_output_constructor_params(
        overrides,
    ))
    .expect(
        "built MigratedCredentialOutputConstructorParams satisfy MigratedCredentialOutput::try_new",
    )
}

/// Optional field overrides for [`build_retired_parameter_set_output_constructor_params`] and [`build_retired_parameter_set_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetiredParameterSetOutputConstructorParamsOverrides {
    /// Optional replacement retired [`ParameterSetDigest`].
    pub retired_parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement [`ParameterSetLifecycleAction`].
    pub lifecycle_action: Option<ParameterSetLifecycleAction>,
    /// Optional replacement `remaining_live_entitlement_count`.
    pub remaining_live_entitlement_count: Option<u64>,
    /// Optional replacement [`ExecutionIdempotencyScopeKind`].
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
}

/// Builds valid [`RetiredParameterSetOutputConstructorParams`] with zero remaining live entitlements.
#[must_use]
pub fn build_retired_parameter_set_output_constructor_params(
    overrides: RetiredParameterSetOutputConstructorParamsOverrides,
) -> RetiredParameterSetOutputConstructorParams {
    RetiredParameterSetOutputConstructorParams {
        retired_parameter_set_digest: overrides
            .retired_parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
        lifecycle_action: overrides
            .lifecycle_action
            .unwrap_or(ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements),
        remaining_live_entitlement_count: overrides.remaining_live_entitlement_count.unwrap_or(0),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
    }
}

/// Builds a real validated [`RetiredParameterSetOutput`] via [`RetiredParameterSetOutput::try_new`].
#[must_use]
pub fn build_retired_parameter_set_output(
    overrides: RetiredParameterSetOutputConstructorParamsOverrides,
) -> RetiredParameterSetOutput {
    RetiredParameterSetOutput::try_new(build_retired_parameter_set_output_constructor_params(
        overrides,
    ))
    .expect("built RetiredParameterSetOutputConstructorParams satisfy RetiredParameterSetOutput::try_new")
}
