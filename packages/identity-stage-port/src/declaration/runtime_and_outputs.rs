//! Invariant-guarded fresh-input constructors, form projections, and single-use input recovery for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct, WrapCoinsProduct,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use super::interface::{
    BindIdentityInputForms, CoordinateQ17gPairingFreshInput,
    CoordinateQ17gPairingFreshInputConstructorParams, CoordinateQ17gPairingFreshInputTryNewReturn,
    CoordinateQ17gPairingInputForms, DeviceMutationInputForms, IdentityStageDeclarationError,
    IdentityStageFreshInput, IdentityStageInputFormBundle, IdentityStageOperationKind,
    IdentityStageUnconsumedInputs, MAX_REVOCATION_VIEW_AGE_SECONDS, MIN_CUSTODY_ADAPTER_VERSION,
    PurgeRevokedDeviceFreshInput, PurgeRevokedDeviceFreshInputConstructorParams,
    PurgeRevokedDeviceFreshInputTryNewReturn, PurgeRevokedDeviceInputForms,
    RecoverIdentityInputForms, RegisterEnvelopeKeysInputForms, RotateAuthorityFreshInput,
    RotateAuthorityFreshInputConstructorParams, RotateAuthorityFreshInputTryNewReturn,
    RotateAuthorityInputForms, RotatePqKeyCommitmentInputForms, UpgradeCustodyInPlaceFreshInput,
    UpgradeCustodyInPlaceFreshInputConstructorParams, UpgradeCustodyInPlaceFreshInputTryNewReturn,
    UpgradeCustodyInPlaceInputForms,
};

impl CoordinateQ17gPairingFreshInput {
    /// Validates recipient envelope secret algebra, pairwise wrap-coins algebra, and `PresenceConfirmationNonce` form (`IW-05`, `X33`).
    pub fn try_new(
        params: CoordinateQ17gPairingFreshInputConstructorParams,
    ) -> CoordinateQ17gPairingFreshInputTryNewReturn {
        let secret_algebra = params
            .recipient_envelope_secret
            .form_descriptor()
            .envelope_algebra();
        if !secret_algebra.is_recipient_delivery_algebra() {
            return Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
                envelope_algebra: secret_algebra,
            });
        }
        let coins_form = params.pairwise_wrap_coins.form_descriptor();
        if !coins_form
            .envelope_algebra()
            .is_pairwise_device_pairing_algebra()
        {
            return Err(
                IdentityStageDeclarationError::InvalidPairwiseWrapCoinsForm {
                    actual_form: coins_form,
                },
            );
        }
        let presence_form = params.presence_confirmation.form_descriptor();
        let is_presence_nonce = match presence_form {
            SingleUseFormDescriptor::PublicUnscoped { material_kind, .. } => {
                material_kind == PublicSingleUseMaterialKind::PresenceConfirmationNonce
            }
            SingleUseFormDescriptor::Unscoped { .. }
            | SingleUseFormDescriptor::AssetScoped { .. }
            | SingleUseFormDescriptor::EntitlementScoped { .. } => false,
        };
        if !is_presence_nonce {
            return Err(
                IdentityStageDeclarationError::InvalidPresenceConfirmationForm {
                    actual_form: presence_form,
                },
            );
        }
        Ok(Self {
            principal: params.principal,
            pairwise_public_key: params.pairwise_public_key,
            pairwise_pop: params.pairwise_pop,
            recipient_envelope_secret: params.recipient_envelope_secret,
            pairwise_wrap_coins: params.pairwise_wrap_coins,
            presence_confirmation: params.presence_confirmation,
        })
    }

    /// Borrows the account [`PrincipalId`].
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Borrows the reader's pairwise ephemeral [`EnvelopePublicKeyProduct`].
    #[must_use]
    pub fn pairwise_public_key(&self) -> &EnvelopePublicKeyProduct {
        &self.pairwise_public_key
    }

    /// Borrows the pairwise [`PopStatementProduct`].
    #[must_use]
    pub fn pairwise_pop(&self) -> &PopStatementProduct {
        &self.pairwise_pop
    }

    /// Borrows the recipient-delivery [`EnvelopeSecretKeyProduct`].
    #[must_use]
    pub fn recipient_envelope_secret(&self) -> &EnvelopeSecretKeyProduct {
        &self.recipient_envelope_secret
    }

    /// Borrows the single-use pairwise [`WrapCoinsProduct`].
    #[must_use]
    pub fn pairwise_wrap_coins(&self) -> &WrapCoinsProduct {
        &self.pairwise_wrap_coins
    }

    /// Borrows the single-use `PresenceConfirmationNonce` [`SingleUseWrapper`].
    #[must_use]
    pub fn presence_confirmation(&self) -> &SingleUseWrapper {
        &self.presence_confirmation
    }
}

impl PurgeRevokedDeviceFreshInput {
    /// Validates bounded `EC-04` revocation state-view age (`<= MAX_REVOCATION_VIEW_AGE_SECONDS`).
    pub fn try_new(
        params: PurgeRevokedDeviceFreshInputConstructorParams,
    ) -> PurgeRevokedDeviceFreshInputTryNewReturn {
        if params.revocation_view_age_seconds > MAX_REVOCATION_VIEW_AGE_SECONDS {
            return Err(
                IdentityStageDeclarationError::InvalidRevocationViewAgeBound {
                    actual_seconds: params.revocation_view_age_seconds,
                    max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
                },
            );
        }
        Ok(Self {
            principal: params.principal,
            device_key_commitment: params.device_key_commitment,
            revocation_tier: params.revocation_tier,
            revocation_view_age_seconds: params.revocation_view_age_seconds,
        })
    }

    /// Borrows the account [`PrincipalId`].
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Borrows the revoked device [`HandshakeKeyCommitment`].
    #[must_use]
    pub fn device_key_commitment(&self) -> &HandshakeKeyCommitment {
        &self.device_key_commitment
    }

    /// Returns the verified revocation [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn revocation_tier(&self) -> SettlementTierIdentifier {
        self.revocation_tier
    }

    /// Returns the verified revocation state-view age in seconds.
    #[must_use]
    pub const fn revocation_view_age_seconds(&self) -> u32 {
        self.revocation_view_age_seconds
    }
}

impl UpgradeCustodyInPlaceFreshInput {
    /// Validates `IW-02` adapter version, non-zero wrapping-key ID and derivation digest, and `IW-04` `CustodyProtected` secret custody class.
    pub fn try_new(
        params: UpgradeCustodyInPlaceFreshInputConstructorParams,
    ) -> UpgradeCustodyInPlaceFreshInputTryNewReturn {
        if params.previous_adapter_version < MIN_CUSTODY_ADAPTER_VERSION {
            return Err(IdentityStageDeclarationError::ZeroCustodyAdapterVersion);
        }
        if params.wrapping_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(IdentityStageDeclarationError::ZeroCustodyWrappingKeyId);
        }
        if params.derivation_params_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(IdentityStageDeclarationError::ZeroCustodyDerivationParamsDigest);
        }
        let secret_form = params.custody_secret.form_descriptor();
        if secret_form.custody_class() == SecretCustodyClass::MemoryOnly {
            return Err(
                IdentityStageDeclarationError::MemoryOnlySecretKindForbiddenInCustody {
                    material_kind: secret_form.material_kind(),
                },
            );
        }
        Ok(Self {
            principal: params.principal,
            previous_adapter_version: params.previous_adapter_version,
            wrapping_key_id: params.wrapping_key_id,
            derivation_params_digest: params.derivation_params_digest,
            custody_secret: params.custody_secret,
        })
    }

    /// Borrows the account [`PrincipalId`].
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the previous custody adapter version (`>= MIN_CUSTODY_ADAPTER_VERSION`).
    #[must_use]
    pub const fn previous_adapter_version(&self) -> u32 {
        self.previous_adapter_version
    }

    /// Borrows the non-zero `64`-byte wrapping key identifier.
    #[must_use]
    pub const fn wrapping_key_id(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.wrapping_key_id
    }

    /// Borrows the non-zero `64`-byte derivation parameter digest.
    #[must_use]
    pub const fn derivation_params_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.derivation_params_digest
    }

    /// Borrows the `CustodyProtected` [`SecretWrapper`].
    #[must_use]
    pub fn custody_secret(&self) -> &SecretWrapper {
        &self.custody_secret
    }
}

impl RotateAuthorityFreshInput {
    /// Refuses no-op self-rotation where `current_authority == successor_authority` (`IW-06`).
    pub fn try_new(
        params: RotateAuthorityFreshInputConstructorParams,
    ) -> RotateAuthorityFreshInputTryNewReturn {
        if params.current_authority == params.successor_authority {
            return Err(IdentityStageDeclarationError::UnchangedAuthorityPrincipal);
        }
        Ok(Self {
            current_authority: params.current_authority,
            successor_authority: params.successor_authority,
            signed_intent: params.signed_intent,
            successor_pq_key_commitment: params.successor_pq_key_commitment,
            preserved_parameter_set: params.preserved_parameter_set,
            preserved_suite: params.preserved_suite,
            preserved_deployment: params.preserved_deployment,
        })
    }

    /// Borrows the current authority [`PrincipalId`].
    #[must_use]
    pub fn current_authority(&self) -> &PrincipalId {
        &self.current_authority
    }

    /// Borrows the successor authority [`PrincipalId`].
    #[must_use]
    pub fn successor_authority(&self) -> &PrincipalId {
        &self.successor_authority
    }

    /// Borrows the single-use signed [`SignedIntentProduct`].
    #[must_use]
    pub fn signed_intent(&self) -> &SignedIntentProduct {
        &self.signed_intent
    }

    /// Borrows the successor [`PqKeyCommitment`].
    #[must_use]
    pub fn successor_pq_key_commitment(&self) -> &PqKeyCommitment {
        &self.successor_pq_key_commitment
    }

    /// Borrows the preserved [`ParameterSetDigest`].
    #[must_use]
    pub fn preserved_parameter_set(&self) -> &ParameterSetDigest {
        &self.preserved_parameter_set
    }

    /// Borrows the preserved [`CompatibilitySuiteId`].
    #[must_use]
    pub fn preserved_suite(&self) -> &CompatibilitySuiteId {
        &self.preserved_suite
    }

    /// Borrows the preserved [`DeploymentId`].
    #[must_use]
    pub fn preserved_deployment(&self) -> &DeploymentId {
        &self.preserved_deployment
    }
}

impl IdentityStageFreshInput {
    /// Projects the closed [`IdentityStageOperationKind`] without reading secret bytes.
    #[must_use]
    pub const fn operation_kind(&self) -> IdentityStageOperationKind {
        match self {
            Self::BindIdentity(_) => IdentityStageOperationKind::BindIdentity,
            Self::RegisterEnvelopeKeys(_) => IdentityStageOperationKind::RegisterEnvelopeKeys,
            Self::RotatePqKeyCommitment(_) => IdentityStageOperationKind::RotatePqKeyCommitment,
            Self::CoordinateQ17gPairing(_) => IdentityStageOperationKind::CoordinateQ17gPairing,
            Self::AdmitDevice(_) => IdentityStageOperationKind::AdmitDevice,
            Self::RescopeDevice(_) => IdentityStageOperationKind::RescopeDevice,
            Self::RevokeDevice(_) => IdentityStageOperationKind::RevokeDevice,
            Self::PurgeRevokedDeviceLocalState(_) => {
                IdentityStageOperationKind::PurgeRevokedDeviceLocalState
            }
            Self::UpgradeCustodyInPlace(_) => IdentityStageOperationKind::UpgradeCustodyInPlace,
            Self::RecoverIdentity(_) => IdentityStageOperationKind::RecoverIdentity,
            Self::RotateAuthority(_) => IdentityStageOperationKind::RotateAuthority,
        }
    }

    /// Projects the closed [`IdentityStageInputFormBundle`] directly from contained product/wrapper handles without reading secret bytes.
    #[must_use]
    pub fn input_form_bundle(&self) -> IdentityStageInputFormBundle {
        match self {
            Self::BindIdentity(input) => {
                IdentityStageInputFormBundle::BindIdentity(BindIdentityInputForms {
                    principal_form: input.principal.form_descriptor(),
                    signed_intent_form: input.signed_intent.form_descriptor(),
                    handshake_form: input.handshake_key_commitment.form_descriptor(),
                    pq_key_commitment_form: input.pq_key_commitment.form_descriptor(),
                    did_anchor_form: input.did_document_anchor.form_descriptor(),
                })
            }
            Self::RegisterEnvelopeKeys(input) => {
                IdentityStageInputFormBundle::RegisterEnvelopeKeys(RegisterEnvelopeKeysInputForms {
                    principal_form: input.principal.form_descriptor(),
                    signed_intent_form: input.signed_intent.form_descriptor(),
                    envelope_public_key_form: input.envelope_public_key.form_descriptor(),
                    pop_statement_form: input.pop_statement.form_descriptor(),
                    compatibility_statement_form: input.compatibility_statement.form_descriptor(),
                })
            }
            Self::RotatePqKeyCommitment(input) => {
                IdentityStageInputFormBundle::RotatePqKeyCommitment(
                    RotatePqKeyCommitmentInputForms {
                        principal_form: input.principal.form_descriptor(),
                        signed_intent_form: input.signed_intent.form_descriptor(),
                        current_pq_key_commitment_form: input
                            .current_pq_key_commitment
                            .form_descriptor(),
                        next_pq_key_commitment_form: input.next_pq_key_commitment.form_descriptor(),
                    },
                )
            }
            Self::CoordinateQ17gPairing(input) => {
                IdentityStageInputFormBundle::CoordinateQ17gPairing(
                    CoordinateQ17gPairingInputForms {
                        principal_form: input.principal.form_descriptor(),
                        pairwise_public_key_form: input.pairwise_public_key.form_descriptor(),
                        pairwise_pop_form: input.pairwise_pop.form_descriptor(),
                        recipient_envelope_secret_form: input
                            .recipient_envelope_secret
                            .form_descriptor(),
                        pairwise_wrap_coins_form: input.pairwise_wrap_coins.form_descriptor(),
                        presence_confirmation_form: input.presence_confirmation.form_descriptor(),
                    },
                )
            }
            Self::AdmitDevice(input) => {
                IdentityStageInputFormBundle::AdmitDevice(DeviceMutationInputForms {
                    principal_form: input.principal.form_descriptor(),
                    signed_intent_form: input.signed_intent.form_descriptor(),
                    device_key_commitment_form: input.device_key_commitment.form_descriptor(),
                })
            }
            Self::RescopeDevice(input) => {
                IdentityStageInputFormBundle::RescopeDevice(DeviceMutationInputForms {
                    principal_form: input.principal.form_descriptor(),
                    signed_intent_form: input.signed_intent.form_descriptor(),
                    device_key_commitment_form: input.device_key_commitment.form_descriptor(),
                })
            }
            Self::RevokeDevice(input) => {
                IdentityStageInputFormBundle::RevokeDevice(DeviceMutationInputForms {
                    principal_form: input.principal.form_descriptor(),
                    signed_intent_form: input.signed_intent.form_descriptor(),
                    device_key_commitment_form: input.device_key_commitment.form_descriptor(),
                })
            }
            Self::PurgeRevokedDeviceLocalState(input) => {
                IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(
                    PurgeRevokedDeviceInputForms {
                        principal_form: input.principal.form_descriptor(),
                        device_key_commitment_form: input.device_key_commitment.form_descriptor(),
                        revocation_tier: input.revocation_tier,
                    },
                )
            }
            Self::UpgradeCustodyInPlace(input) => {
                IdentityStageInputFormBundle::UpgradeCustodyInPlace(
                    UpgradeCustodyInPlaceInputForms {
                        principal_form: input.principal.form_descriptor(),
                        custody_secret_form: input.custody_secret.form_descriptor(),
                    },
                )
            }
            Self::RecoverIdentity(input) => {
                IdentityStageInputFormBundle::RecoverIdentity(RecoverIdentityInputForms {
                    principal_form: input.principal.form_descriptor(),
                    pq_key_commitment_form: input.pq_key_commitment.form_descriptor(),
                    recipient_envelope_public_key_form: input
                        .recipient_envelope_public_key
                        .form_descriptor(),
                })
            }
            Self::RotateAuthority(input) => {
                IdentityStageInputFormBundle::RotateAuthority(RotateAuthorityInputForms {
                    current_authority_form: input.current_authority.form_descriptor(),
                    successor_authority_form: input.successor_authority.form_descriptor(),
                    signed_intent_form: input.signed_intent.form_descriptor(),
                    successor_pq_key_commitment_form: input
                        .successor_pq_key_commitment
                        .form_descriptor(),
                    preserved_parameter_set_form: input.preserved_parameter_set.form_descriptor(),
                    preserved_suite_form: input.preserved_suite.form_descriptor(),
                    preserved_deployment_form: input.preserved_deployment.form_descriptor(),
                })
            }
        }
    }

    /// Consumes `self`, moving unconsumed single-use inputs intact into [`IdentityStageUnconsumedInputs`] while dropping and zeroizing all non-single-use secret material.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> IdentityStageUnconsumedInputs {
        match self {
            Self::BindIdentity(input) => {
                IdentityStageUnconsumedInputs::SignedIntent(Box::new(input.signed_intent))
            }
            Self::RegisterEnvelopeKeys(input) => {
                IdentityStageUnconsumedInputs::SignedIntent(Box::new(input.signed_intent))
            }
            Self::RotatePqKeyCommitment(input) => {
                IdentityStageUnconsumedInputs::SignedIntent(Box::new(input.signed_intent))
            }
            Self::AdmitDevice(input) | Self::RescopeDevice(input) | Self::RevokeDevice(input) => {
                IdentityStageUnconsumedInputs::SignedIntent(Box::new(input.signed_intent))
            }
            Self::RotateAuthority(input) => {
                IdentityStageUnconsumedInputs::SignedIntent(Box::new(input.signed_intent))
            }
            Self::CoordinateQ17gPairing(input) => IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(input.pairwise_wrap_coins),
                presence_confirmation: input.presence_confirmation,
            },
            Self::PurgeRevokedDeviceLocalState(_)
            | Self::UpgradeCustodyInPlace(_)
            | Self::RecoverIdentity(_) => IdentityStageUnconsumedInputs::None,
        }
    }
}

impl IdentityStageUnconsumedInputs {
    /// Reports whether zero unconsumed single-use inputs are held.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match self {
            Self::None => true,
            Self::SignedIntent(_) | Self::PairwisePairing { .. } => false,
        }
    }
}
