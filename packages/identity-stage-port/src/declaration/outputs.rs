//! Invariant-guarded output constructors, getters, and [`IdentityStageOutput`] form/bundle projections in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProduct;
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use super::interface::{
    IdentityLocalPurgeTarget, IdentityStageDeclarationError, IdentityStageOutput,
    IdentityStageOutputFormBundle, IdentityStageOutputFormDescriptor, MIN_CUSTODY_ADAPTER_VERSION,
    PairedReaderEnvelopeSyncOutput, PairedReaderEnvelopeSyncOutputConstructorParams,
    PairedReaderEnvelopeSyncOutputTryNewReturn, PurgedRevokedDeviceOutput,
    PurgedRevokedDeviceOutputConstructorParams, PurgedRevokedDeviceOutputTryNewReturn,
    RotatedAuthorityOutput, RotatedAuthorityOutputConstructorParams,
    RotatedAuthorityOutputTryNewReturn, UpgradedCustodyOutput,
    UpgradedCustodyOutputConstructorParams, UpgradedCustodyOutputTryNewReturn,
};

impl PairedReaderEnvelopeSyncOutput {
    /// Refuses non-pairwise envelope products on `Q17g` pairing output (`IW-05`).
    pub fn try_new(
        params: PairedReaderEnvelopeSyncOutputConstructorParams,
    ) -> PairedReaderEnvelopeSyncOutputTryNewReturn {
        let actual_form = params.pairwise_envelope.form_descriptor();
        if !actual_form
            .envelope_algebra()
            .is_pairwise_device_pairing_algebra()
        {
            return Err(IdentityStageDeclarationError::NonPairwiseSyncEnvelopeForm { actual_form });
        }
        Ok(Self {
            principal: params.principal,
            pairwise_envelope: params.pairwise_envelope,
            output_form_bundle: params.output_form_bundle,
        })
    }

    /// Borrows the account [`PrincipalId`].
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Borrows the validated pairwise sync [`EnvelopeProduct`].
    #[must_use]
    pub fn pairwise_envelope(&self) -> &EnvelopeProduct {
        &self.pairwise_envelope
    }

    /// Borrows the validated [`IdentityStageOutputFormBundle`].
    #[must_use]
    pub fn output_form_bundle(&self) -> &IdentityStageOutputFormBundle {
        &self.output_form_bundle
    }
}

impl PurgedRevokedDeviceOutput {
    /// Refuses incomplete purge receipts omitting `PersistedEnvelopes` or `RecipientEnvelopeSecrets` (`EC-04`).
    pub fn try_new(
        params: PurgedRevokedDeviceOutputConstructorParams,
    ) -> PurgedRevokedDeviceOutputTryNewReturn {
        if !params
            .purged_targets
            .contains(&IdentityLocalPurgeTarget::PersistedEnvelopes)
            || !params
                .purged_targets
                .contains(&IdentityLocalPurgeTarget::RecipientEnvelopeSecrets)
        {
            return Err(IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets);
        }
        Ok(Self {
            principal: params.principal,
            device_key_commitment: params.device_key_commitment,
            purged_targets: params.purged_targets,
            output_form_bundle: params.output_form_bundle,
        })
    }

    /// Borrows the account [`PrincipalId`].
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Borrows the purged device [`HandshakeKeyCommitment`].
    #[must_use]
    pub fn device_key_commitment(&self) -> &HandshakeKeyCommitment {
        &self.device_key_commitment
    }

    /// Borrows the confirmed purged [`IdentityLocalPurgeTarget`] set.
    #[must_use]
    pub fn purged_targets(&self) -> &BTreeSet<IdentityLocalPurgeTarget> {
        &self.purged_targets
    }

    /// Borrows the validated [`IdentityStageOutputFormBundle`].
    #[must_use]
    pub fn output_form_bundle(&self) -> &IdentityStageOutputFormBundle {
        &self.output_form_bundle
    }
}

impl UpgradedCustodyOutput {
    /// Refuses zero retired adapter versions or non-advancing custody-upgrade receipts (`IW-02`).
    pub fn try_new(
        params: UpgradedCustodyOutputConstructorParams,
    ) -> UpgradedCustodyOutputTryNewReturn {
        if params.retired_previous_adapter_version < MIN_CUSTODY_ADAPTER_VERSION {
            return Err(IdentityStageDeclarationError::ZeroCustodyAdapterVersion);
        }
        if params.active_adapter_version <= params.retired_previous_adapter_version {
            return Err(
                IdentityStageDeclarationError::CustodyUpgradeVersionDidNotAdvance {
                    previous_version: params.retired_previous_adapter_version,
                    active_version: params.active_adapter_version,
                },
            );
        }
        Ok(Self {
            principal: params.principal,
            retired_previous_adapter_version: params.retired_previous_adapter_version,
            active_adapter_version: params.active_adapter_version,
            output_form_bundle: params.output_form_bundle,
        })
    }

    /// Borrows the account [`PrincipalId`].
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the retired previous custody adapter version.
    #[must_use]
    pub const fn retired_previous_adapter_version(&self) -> u32 {
        self.retired_previous_adapter_version
    }

    /// Returns the newly active custody adapter version.
    #[must_use]
    pub const fn active_adapter_version(&self) -> u32 {
        self.active_adapter_version
    }

    /// Borrows the validated [`IdentityStageOutputFormBundle`].
    #[must_use]
    pub fn output_form_bundle(&self) -> &IdentityStageOutputFormBundle {
        &self.output_form_bundle
    }
}

impl RotatedAuthorityOutput {
    /// Refuses unchanged authority principals on rotation outputs while preserving parameter-set, suite, and deployment bindings (`IW-06`).
    pub fn try_new(
        params: RotatedAuthorityOutputConstructorParams,
    ) -> RotatedAuthorityOutputTryNewReturn {
        if params.previous_authority == params.successor_authority {
            return Err(IdentityStageDeclarationError::UnchangedAuthorityPrincipal);
        }
        Ok(Self {
            previous_authority: params.previous_authority,
            successor_authority: params.successor_authority,
            successor_pq_key_commitment: params.successor_pq_key_commitment,
            preserved_parameter_set: params.preserved_parameter_set,
            preserved_suite: params.preserved_suite,
            preserved_deployment: params.preserved_deployment,
            output_form_bundle: params.output_form_bundle,
        })
    }

    /// Borrows the previous authority [`PrincipalId`].
    #[must_use]
    pub fn previous_authority(&self) -> &PrincipalId {
        &self.previous_authority
    }

    /// Borrows the successor authority [`PrincipalId`].
    #[must_use]
    pub fn successor_authority(&self) -> &PrincipalId {
        &self.successor_authority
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

    /// Borrows the validated [`IdentityStageOutputFormBundle`].
    #[must_use]
    pub fn output_form_bundle(&self) -> &IdentityStageOutputFormBundle {
        &self.output_form_bundle
    }
}

impl IdentityStageOutput {
    /// Projects the closed [`IdentityStageOutputFormDescriptor`] for `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> IdentityStageOutputFormDescriptor {
        match self {
            Self::BoundIdentity(_) => IdentityStageOutputFormDescriptor::BoundIdentity,
            Self::RegisteredEnvelopeKeys(_) => {
                IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys
            }
            Self::RotatedPqKeyCommitment(_) => {
                IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment
            }
            Self::PairedReaderEnvelopeSync(_) => {
                IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync
            }
            Self::AdmittedDevice(_) => IdentityStageOutputFormDescriptor::AdmittedDevice,
            Self::RescopedDevice(_) => IdentityStageOutputFormDescriptor::RescopedDevice,
            Self::RevokedDevice(_) => IdentityStageOutputFormDescriptor::RevokedDevice,
            Self::PurgedRevokedDevice(_) => IdentityStageOutputFormDescriptor::PurgedRevokedDevice,
            Self::UpgradedCustody(_) => IdentityStageOutputFormDescriptor::UpgradedCustody,
            Self::RecoveredIdentity(_) => IdentityStageOutputFormDescriptor::RecoveredIdentity,
            Self::RotatedAuthority(_) => IdentityStageOutputFormDescriptor::RotatedAuthority,
        }
    }

    /// Borrows the validated [`IdentityStageOutputFormBundle`] carried by `self`.
    #[must_use]
    pub fn output_form_bundle(&self) -> &IdentityStageOutputFormBundle {
        match self {
            Self::BoundIdentity(output) => &output.output_form_bundle,
            Self::RegisteredEnvelopeKeys(output) => &output.output_form_bundle,
            Self::RotatedPqKeyCommitment(output) => &output.output_form_bundle,
            Self::PairedReaderEnvelopeSync(output) => &output.output_form_bundle,
            Self::AdmittedDevice(output) | Self::RescopedDevice(output) => {
                &output.output_form_bundle
            }
            Self::RevokedDevice(output) => &output.output_form_bundle,
            Self::PurgedRevokedDevice(output) => &output.output_form_bundle,
            Self::UpgradedCustody(output) => &output.output_form_bundle,
            Self::RecoveredIdentity(output) => &output.output_form_bundle,
            Self::RotatedAuthority(output) => &output.output_form_bundle,
        }
    }
}
