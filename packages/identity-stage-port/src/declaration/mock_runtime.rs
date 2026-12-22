//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for move-only fresh inputs and [`IdentityStagePayload`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementProduct,
    build_compatibility_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    DeploymentId, DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_compatibility_suite_id, build_deployment_id,
    build_evm_bytes20_principal_view, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_envelope_secret_key_product,
    build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentProduct, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_did_document_anchor, build_handshake_key_commitment, build_pq_key_commitment,
};

use super::interface::{
    BindIdentityFreshInput, CoordinateQ17gPairingFreshInput,
    CoordinateQ17gPairingFreshInputConstructorParams, DeviceMutationFreshInput,
    IdentityStageFreshInput, IdentityStageInvocationEnvelope, IdentityStagePayload,
    MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDeviceFreshInput,
    PurgeRevokedDeviceFreshInputConstructorParams, RecoverIdentityFreshInput,
    RegisterEnvelopeKeysFreshInput, RotateAuthorityFreshInput,
    RotateAuthorityFreshInputConstructorParams, RotatePqKeyCommitmentFreshInput,
    UpgradeCustodyInPlaceFreshInput, UpgradeCustodyInPlaceFreshInputConstructorParams,
};

const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;
const DEFAULT_REVOCATION_VIEW_AGE_SECONDS: u32 = 30;
const DEFAULT_WRAPPING_KEY_ID_BYTE: u8 = 0x41;
const DEFAULT_DERIVATION_DIGEST_BYTE: u8 = 0x42;
const DEFAULT_SUCCESSOR_PRINCIPAL_BYTE: u8 = 0x77;

/// Optional field overrides for [`build_bind_identity_fresh_input`].
#[derive(Debug, Default)]
pub struct BindIdentityFreshInputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement single-use [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Builds a valid move-only [`BindIdentityFreshInput`].
pub fn build_bind_identity_fresh_input(
    overrides: BindIdentityFreshInputOverrides,
) -> BindIdentityFreshInput {
    BindIdentityFreshInput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_register_envelope_keys_fresh_input`].
#[derive(Debug, Default)]
pub struct RegisterEnvelopeKeysFreshInputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement single-use [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub pop_statement: Option<PopStatementProduct>,
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
}

/// Builds a valid move-only [`RegisterEnvelopeKeysFreshInput`].
pub fn build_register_envelope_keys_fresh_input(
    overrides: RegisterEnvelopeKeysFreshInputOverrides,
) -> RegisterEnvelopeKeysFreshInput {
    RegisterEnvelopeKeysFreshInput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides::default(),
            )
        }),
        pop_statement: overrides.pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides::default())
        }),
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_rotate_pq_key_commitment_fresh_input`].
#[derive(Debug, Default)]
pub struct RotatePqKeyCommitmentFreshInputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement single-use [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement existing [`PqKeyCommitment`].
    pub current_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement rotation-guarded [`PqKeyCommitment`].
    pub next_pq_key_commitment: Option<PqKeyCommitment>,
}

/// Builds a valid move-only [`RotatePqKeyCommitmentFreshInput`].
pub fn build_rotate_pq_key_commitment_fresh_input(
    overrides: RotatePqKeyCommitmentFreshInputOverrides,
) -> RotatePqKeyCommitmentFreshInput {
    RotatePqKeyCommitmentFreshInput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
        current_pq_key_commitment: overrides.current_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        next_pq_key_commitment: overrides.next_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_coordinate_q17g_pairing_fresh_input_constructor_params`] and [`build_coordinate_q17g_pairing_fresh_input`].
#[derive(Debug, Default)]
pub struct CoordinateQ17gPairingFreshInputConstructorParamsOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement pairwise [`EnvelopePublicKeyProduct`].
    pub pairwise_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement pairwise [`PopStatementProduct`].
    pub pairwise_pop: Option<PopStatementProduct>,
    /// Optional replacement recipient [`EnvelopeSecretKeyProduct`].
    pub recipient_envelope_secret: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement pairwise [`WrapCoinsProduct`].
    pub pairwise_wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement `PresenceConfirmationNonce` [`SingleUseWrapper`].
    pub presence_confirmation: Option<SingleUseWrapper>,
}

/// Builds valid move-only [`CoordinateQ17gPairingFreshInputConstructorParams`].
pub fn build_coordinate_q17g_pairing_fresh_input_constructor_params(
    overrides: CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
) -> CoordinateQ17gPairingFreshInputConstructorParams {
    CoordinateQ17gPairingFreshInputConstructorParams {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pairwise_public_key: overrides.pairwise_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        pairwise_pop: overrides.pairwise_pop.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
                view: None,
            })
        }),
        recipient_envelope_secret: overrides.recipient_envelope_secret.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        pairwise_wrap_coins: overrides.pairwise_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            })
        }),
        presence_confirmation: overrides.presence_confirmation.unwrap_or_else(|| {
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTES,
                }),
                material: None,
            })
        }),
    }
}

/// Builds a valid real move-only [`CoordinateQ17gPairingFreshInput`] via [`CoordinateQ17gPairingFreshInput::try_new`].
pub fn build_coordinate_q17g_pairing_fresh_input(
    overrides: CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
) -> CoordinateQ17gPairingFreshInput {
    CoordinateQ17gPairingFreshInput::try_new(
        build_coordinate_q17g_pairing_fresh_input_constructor_params(overrides),
    )
    .expect("built CoordinateQ17gPairingFreshInputConstructorParams satisfy Q17g invariants")
}

/// Optional field overrides for [`build_device_mutation_fresh_input`].
#[derive(Debug, Default)]
pub struct DeviceMutationFreshInputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement single-use [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement device [`HandshakeKeyCommitment`].
    pub device_key_commitment: Option<HandshakeKeyCommitment>,
}

/// Builds a valid move-only [`DeviceMutationFreshInput`].
pub fn build_device_mutation_fresh_input(
    overrides: DeviceMutationFreshInputOverrides,
) -> DeviceMutationFreshInput {
    DeviceMutationFreshInput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
        device_key_commitment: overrides.device_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_purge_revoked_device_fresh_input_constructor_params`] and [`build_purge_revoked_device_fresh_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement revoked device [`HandshakeKeyCommitment`].
    pub device_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub revocation_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement state-view age in seconds.
    pub revocation_view_age_seconds: Option<u32>,
}

/// Builds valid [`PurgeRevokedDeviceFreshInputConstructorParams`].
pub fn build_purge_revoked_device_fresh_input_constructor_params(
    overrides: PurgeRevokedDeviceFreshInputConstructorParamsOverrides,
) -> PurgeRevokedDeviceFreshInputConstructorParams {
    PurgeRevokedDeviceFreshInputConstructorParams {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        device_key_commitment: overrides.device_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        revocation_tier: overrides
            .revocation_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        revocation_view_age_seconds: overrides
            .revocation_view_age_seconds
            .unwrap_or(DEFAULT_REVOCATION_VIEW_AGE_SECONDS),
    }
}

/// Builds a valid real [`PurgeRevokedDeviceFreshInput`] via [`PurgeRevokedDeviceFreshInput::try_new`].
pub fn build_purge_revoked_device_fresh_input(
    overrides: PurgeRevokedDeviceFreshInputConstructorParamsOverrides,
) -> PurgeRevokedDeviceFreshInput {
    PurgeRevokedDeviceFreshInput::try_new(
        build_purge_revoked_device_fresh_input_constructor_params(overrides),
    )
    .expect("built PurgeRevokedDeviceFreshInputConstructorParams satisfy age bounds")
}

/// Optional field overrides for [`build_upgrade_custody_in_place_fresh_input_constructor_params`] and [`build_upgrade_custody_in_place_fresh_input`].
#[derive(Debug, Default)]
pub struct UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement previous custody adapter version.
    pub previous_adapter_version: Option<u32>,
    /// Optional replacement `64`-byte wrapping key identifier.
    pub wrapping_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte derivation parameter digest.
    pub derivation_params_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `CustodyProtected` [`SecretWrapper`].
    pub custody_secret: Option<SecretWrapper>,
}

/// Builds valid move-only [`UpgradeCustodyInPlaceFreshInputConstructorParams`].
pub fn build_upgrade_custody_in_place_fresh_input_constructor_params(
    overrides: UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
) -> UpgradeCustodyInPlaceFreshInputConstructorParams {
    UpgradeCustodyInPlaceFreshInputConstructorParams {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        previous_adapter_version: overrides
            .previous_adapter_version
            .unwrap_or(MIN_CUSTODY_ADAPTER_VERSION),
        wrapping_key_id: overrides
            .wrapping_key_id
            .unwrap_or([DEFAULT_WRAPPING_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        derivation_params_digest: overrides
            .derivation_params_digest
            .unwrap_or([DEFAULT_DERIVATION_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        custody_secret: overrides.custody_secret.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: None,
            })
        }),
    }
}

/// Builds a valid real move-only [`UpgradeCustodyInPlaceFreshInput`] via [`UpgradeCustodyInPlaceFreshInput::try_new`].
pub fn build_upgrade_custody_in_place_fresh_input(
    overrides: UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
) -> UpgradeCustodyInPlaceFreshInput {
    UpgradeCustodyInPlaceFreshInput::try_new(
        build_upgrade_custody_in_place_fresh_input_constructor_params(overrides),
    )
    .expect("built UpgradeCustodyInPlaceFreshInputConstructorParams satisfy custody invariants")
}

/// Optional field overrides for [`build_recover_identity_fresh_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverIdentityFreshInputOverrides {
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
}

/// Builds a valid [`RecoverIdentityFreshInput`].
pub fn build_recover_identity_fresh_input(
    overrides: RecoverIdentityFreshInputOverrides,
) -> RecoverIdentityFreshInput {
    RecoverIdentityFreshInput {
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        recipient_envelope_public_key: overrides.recipient_envelope_public_key.unwrap_or_else(
            || {
                build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides::default(),
                )
            },
        ),
    }
}

pub(super) fn default_distinct_successor_principal() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([DEFAULT_SUCCESSOR_PRINCIPAL_BYTE; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    })
}

/// Optional field overrides for [`build_rotate_authority_fresh_input_constructor_params`] and [`build_rotate_authority_fresh_input`].
#[derive(Debug, Default)]
pub struct RotateAuthorityFreshInputConstructorParamsOverrides {
    /// Optional replacement current authority [`PrincipalId`].
    pub current_authority: Option<PrincipalId>,
    /// Optional replacement successor authority [`PrincipalId`].
    pub successor_authority: Option<PrincipalId>,
    /// Optional replacement single-use [`SignedIntentProduct`].
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement successor [`PqKeyCommitment`].
    pub successor_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement preserved [`ParameterSetDigest`].
    pub preserved_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement preserved [`CompatibilitySuiteId`].
    pub preserved_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement preserved [`DeploymentId`].
    pub preserved_deployment: Option<DeploymentId>,
}

/// Builds valid move-only [`RotateAuthorityFreshInputConstructorParams`] with distinct current and successor principals.
pub fn build_rotate_authority_fresh_input_constructor_params(
    overrides: RotateAuthorityFreshInputConstructorParamsOverrides,
) -> RotateAuthorityFreshInputConstructorParams {
    RotateAuthorityFreshInputConstructorParams {
        current_authority: overrides.current_authority.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        successor_authority: overrides
            .successor_authority
            .unwrap_or_else(default_distinct_successor_principal),
        signed_intent: overrides.signed_intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        }),
        successor_pq_key_commitment: overrides.successor_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                view: None,
            })
        }),
        preserved_parameter_set: overrides.preserved_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        preserved_suite: overrides.preserved_suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        preserved_deployment: overrides.preserved_deployment.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid real move-only [`RotateAuthorityFreshInput`] via [`RotateAuthorityFreshInput::try_new`].
pub fn build_rotate_authority_fresh_input(
    overrides: RotateAuthorityFreshInputConstructorParamsOverrides,
) -> RotateAuthorityFreshInput {
    RotateAuthorityFreshInput::try_new(build_rotate_authority_fresh_input_constructor_params(
        overrides,
    ))
    .expect("built RotateAuthorityFreshInputConstructorParams carry distinct authority principals")
}

/// Optional field overrides for [`build_identity_stage_payload`].
#[derive(Debug, Default)]
pub struct IdentityStagePayloadOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`IdentityStageInvocationEnvelope`].
    pub envelope: Option<IdentityStageInvocationEnvelope>,
}

/// Builds a valid move-only [`IdentityStagePayload`].
pub fn build_identity_stage_payload(
    overrides: IdentityStagePayloadOverrides,
) -> IdentityStagePayload {
    IdentityStagePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            IdentityStageInvocationEnvelope::Fresh(Box::new(IdentityStageFreshInput::BindIdentity(
                build_bind_identity_fresh_input(BindIdentityFreshInputOverrides::default()),
            )))
        }),
    }
}
