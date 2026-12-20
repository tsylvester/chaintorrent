//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`PairingOutputFormInheritance`] and the four output-form bundle structs in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};

use super::interface::{
    IssuedChallengeOutputForms, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingInputSlot, PairingKemSuite, PairingOutputFormInheritance, PairingOutputSlot,
    PairingSasConfirmationFormDescriptor, PreparedBootstrapOutputForms,
    SyncedReaderSecretsOutputForms, WrappedSecretsOutputForms,
};

const DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

/// Optional field overrides for [`build_pairing_output_form_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingOutputFormInheritanceOverrides {
    /// Optional replacement [`PairingOutputSlot`].
    pub output_slot: Option<PairingOutputSlot>,
    /// Optional replacement [`PairingInputSlot`].
    pub inherited_from_input_slot: Option<PairingInputSlot>,
}

/// Builds valid [`PairingOutputFormInheritance`].
#[must_use]
pub fn build_pairing_output_form_inheritance(
    overrides: PairingOutputFormInheritanceOverrides,
) -> PairingOutputFormInheritance {
    PairingOutputFormInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(PairingOutputSlot::PreparedReaderBootstrap),
        inherited_from_input_slot: overrides
            .inherited_from_input_slot
            .unwrap_or(PairingInputSlot::PrincipalIdentity),
    }
}

/// Optional field overrides for [`build_prepared_bootstrap_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PreparedBootstrapOutputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub ephemeral_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`EnvelopeSecretKeyFormDescriptor`].
    pub ephemeral_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement session-guard [`SingleUseFormDescriptor`].
    pub decapsulation_session_guard_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub device_binding_pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement inheritance edges set.
    pub inheritance: Option<BTreeSet<PairingOutputFormInheritance>>,
}

/// Builds valid [`PreparedBootstrapOutputForms`].
#[must_use]
pub fn build_prepared_bootstrap_output_forms(
    overrides: PreparedBootstrapOutputFormsOverrides,
) -> PreparedBootstrapOutputForms {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    PreparedBootstrapOutputForms {
        kem_suite,
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        ephemeral_public_key_form: overrides
            .ephemeral_public_key_form
            .unwrap_or_else(|| kem_suite.ephemeral_public_key_form()),
        ephemeral_secret_key_form: overrides
            .ephemeral_secret_key_form
            .unwrap_or_else(|| kem_suite.ephemeral_secret_key_form()),
        decapsulation_session_guard_form: overrides
            .decapsulation_session_guard_form
            .unwrap_or(DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM),
        device_binding_pop_form: overrides
            .device_binding_pop_form
            .unwrap_or_else(|| kem_suite.device_binding_pop_form()),
        inheritance: overrides.inheritance.unwrap_or_else(|| {
            BTreeSet::from([
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::PreparedReaderBootstrap,
                    inherited_from_input_slot: PairingInputSlot::PrincipalIdentity,
                },
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::PreparedReaderBootstrap,
                    inherited_from_input_slot: PairingInputSlot::IdentityPqAnchor,
                },
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::PreparedReaderBootstrap,
                    inherited_from_input_slot: PairingInputSlot::ReaderDeviceCommitment,
                },
            ])
        }),
    }
}

/// Optional field overrides for [`build_issued_challenge_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IssuedChallengeOutputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement pre-established session-key [`SingleUseFormDescriptor`].
    pub pre_established_session_key_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub device_binding_pop_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement inheritance edges set.
    pub inheritance: Option<BTreeSet<PairingOutputFormInheritance>>,
}

/// Builds valid [`IssuedChallengeOutputForms`].
#[must_use]
pub fn build_issued_challenge_output_forms(
    overrides: IssuedChallengeOutputFormsOverrides,
) -> IssuedChallengeOutputForms {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    IssuedChallengeOutputForms {
        kem_suite,
        pre_established_session_key_form: overrides
            .pre_established_session_key_form
            .unwrap_or(DEFAULT_EPHEMERAL_PAIRING_SINGLE_USE_FORM),
        device_binding_pop_form: overrides
            .device_binding_pop_form
            .unwrap_or_else(|| kem_suite.device_binding_pop_form()),
        inheritance: overrides.inheritance.unwrap_or_else(|| {
            BTreeSet::from([
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::IssuedRootChallenge,
                    inherited_from_input_slot: PairingInputSlot::PrincipalIdentity,
                },
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::IssuedRootChallenge,
                    inherited_from_input_slot: PairingInputSlot::ReaderEphemeralPublicKey,
                },
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::IssuedRootChallenge,
                    inherited_from_input_slot: PairingInputSlot::HedgedWrapCoins,
                },
            ])
        }),
    }
}

/// Optional field overrides for [`build_wrapped_secrets_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrappedSecretsOutputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingCommitRevealFormDescriptor`].
    pub commit_reveal_form: Option<PairingCommitRevealFormDescriptor>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement [`EnvelopeProductFormDescriptor`].
    pub pairwise_sync_envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement wrapped recipient secret-key forms set.
    pub wrapped_recipient_secret_key_forms: Option<BTreeSet<EnvelopeSecretKeyFormDescriptor>>,
    /// Optional replacement inheritance edges set.
    pub inheritance: Option<BTreeSet<PairingOutputFormInheritance>>,
}

/// Builds valid [`WrappedSecretsOutputForms`].
#[must_use]
pub fn build_wrapped_secrets_output_forms(
    overrides: WrappedSecretsOutputFormsOverrides,
) -> WrappedSecretsOutputForms {
    let kem_suite = overrides
        .kem_suite
        .unwrap_or(PairingKemSuite::PureMlKem1024);
    WrappedSecretsOutputForms {
        kem_suite,
        commit_reveal_form: overrides
            .commit_reveal_form
            .unwrap_or(PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        pairwise_sync_envelope_form: overrides
            .pairwise_sync_envelope_form
            .unwrap_or_else(|| kem_suite.pairwise_sync_envelope_form()),
        wrapped_recipient_secret_key_forms: overrides
            .wrapped_recipient_secret_key_forms
            .unwrap_or_else(|| {
                BTreeSet::from([EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient])
            }),
        inheritance: overrides.inheritance.unwrap_or_else(|| {
            BTreeSet::from([
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::WrappedSecretSyncEnvelope,
                    inherited_from_input_slot: PairingInputSlot::LocalPresenceNonce,
                },
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::WrappedSecretSyncEnvelope,
                    inherited_from_input_slot: PairingInputSlot::RecipientSecretsBundle,
                },
            ])
        }),
    }
}

/// Optional field overrides for [`build_synced_reader_secrets_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SyncedReaderSecretsOutputFormsOverrides {
    /// Optional replacement [`PairingKemSuite`].
    pub kem_suite: Option<PairingKemSuite>,
    /// Optional replacement [`PairingSasConfirmationFormDescriptor`].
    pub sas_confirmation_form: Option<PairingSasConfirmationFormDescriptor>,
    /// Optional replacement synced recipient secret-key forms set.
    pub synced_recipient_secret_key_forms: Option<BTreeSet<EnvelopeSecretKeyFormDescriptor>>,
    /// Optional replacement inheritance edges set.
    pub inheritance: Option<BTreeSet<PairingOutputFormInheritance>>,
}

/// Builds valid [`SyncedReaderSecretsOutputForms`].
#[must_use]
pub fn build_synced_reader_secrets_output_forms(
    overrides: SyncedReaderSecretsOutputFormsOverrides,
) -> SyncedReaderSecretsOutputForms {
    SyncedReaderSecretsOutputForms {
        kem_suite: overrides
            .kem_suite
            .unwrap_or(PairingKemSuite::PureMlKem1024),
        sas_confirmation_form: overrides
            .sas_confirmation_form
            .unwrap_or(PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval),
        synced_recipient_secret_key_forms: overrides
            .synced_recipient_secret_key_forms
            .unwrap_or_else(|| {
                BTreeSet::from([EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient])
            }),
        inheritance: overrides.inheritance.unwrap_or_else(|| {
            BTreeSet::from([
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::SyncedReaderSecrets,
                    inherited_from_input_slot: PairingInputSlot::EphemeralDecapsulationKey,
                },
                PairingOutputFormInheritance {
                    output_slot: PairingOutputSlot::SyncedReaderSecrets,
                    inherited_from_input_slot: PairingInputSlot::PairwiseSyncEnvelope,
                },
            ])
        }),
    }
}
