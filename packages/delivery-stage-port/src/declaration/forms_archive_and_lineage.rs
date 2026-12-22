//! Validated constructors and projections for [`ArchiveEnvelopePickupForm`], [`ClaimLineageForm`], and unified [`DeliveryStageFormDescriptor`] in [`super`].

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{ArchiveRecoveryChannel, ClaimLineageMode, DeliveryStageOperationKind};
use super::interface_error::DeliveryStageDeclarationError;
use super::interface_forms::{
    ArchiveEnvelopePickupForm, ArchiveEnvelopePickupFormConstructorParams,
    ArchiveEnvelopePickupFormTryNewReturn, ClaimLineageForm, ClaimLineageFormConstructorParams,
    ClaimLineageFormTryNewReturn, DeliveryStageFormDescriptor,
};

impl ArchiveEnvelopePickupForm {
    /// Refuses `Q17g` pairwise sync envelopes and validates envelope capability compatibility with `recovery_channel` (`CD-04`).
    pub fn try_new(
        params: ArchiveEnvelopePickupFormConstructorParams,
    ) -> ArchiveEnvelopePickupFormTryNewReturn {
        let Some(credential_form) = params.envelope_form.credential_form() else {
            return Err(
                DeliveryStageDeclarationError::PairwiseEnvelopeFormDisallowedForArchive {
                    envelope_form: params.envelope_form,
                },
            );
        };
        let chain_forms = params.recovery_channel.chain_forms();
        let capability_choice = credential_form.capability_choice();
        if !chain_forms.admits_capability_choice(capability_choice) {
            return Err(
                DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                    chain_forms,
                    capability_choice,
                },
            );
        }
        Ok(Self {
            recovery_channel: params.recovery_channel,
            envelope_form: params.envelope_form,
            credential_form,
            interval_form: params.interval_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
        })
    }

    /// Returns the archive recovery channel.
    #[must_use]
    pub const fn recovery_channel(&self) -> ArchiveRecoveryChannel {
        self.recovery_channel
    }

    /// Projects the settlement chain-forms profile.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.recovery_channel.chain_forms()
    }

    /// Projects the principal-identifier form descriptor.
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.recovery_channel.principal_form()
    }

    /// Projects the entitlement-identifier form descriptor.
    #[must_use]
    pub const fn entitlement_form(&self) -> EntitlementIdFormDescriptor {
        self.recovery_channel.entitlement_form()
    }

    /// Returns the recipient credential-envelope form descriptor.
    #[must_use]
    pub const fn envelope_form(&self) -> EnvelopeProductFormDescriptor {
        self.envelope_form
    }

    /// Returns the credential form wrapped inside the archived envelope.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }

    /// Projects the identity scope of the archived credential.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.credential_form.identity_scope()
    }

    /// Projects the envelope algebra identifier.
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_form.envelope_algebra()
    }

    /// Returns the target interval-index form descriptor.
    #[must_use]
    pub const fn interval_form(&self) -> IntervalIndexFormDescriptor {
        self.interval_form
    }

    /// Returns the minimum settlement finality tier.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_settlement_tier
    }

    /// Returns `false` (`CD-04`: public archive pickup requires zero recipient envelope secret).
    #[must_use]
    pub const fn requires_recipient_envelope_secret(&self) -> bool {
        false
    }
}

impl ClaimLineageForm {
    /// Validates claim-voucher, signed-intent, parameter-set, commitment-scheme, handover-scope, and replacement-statement invariants (`CD-03`, `CD-06`, `CD-08`, `LC-11`).
    pub fn try_new(params: ClaimLineageFormConstructorParams) -> ClaimLineageFormTryNewReturn {
        let expected_principal_form = params.chain_forms.principal_form();
        if params.claim_voucher_form.principal_form() != expected_principal_form {
            return Err(DeliveryStageDeclarationError::ClaimVoucherFormMismatch {
                chain_forms: params.chain_forms,
                expected_principal_form,
                claim_voucher_form: params.claim_voucher_form,
            });
        }
        if params.signed_intent_form.principal_form() != expected_principal_form {
            return Err(DeliveryStageDeclarationError::SignedIntentFormMismatch {
                chain_forms: params.chain_forms,
                expected_principal_form,
                signed_intent_form: params.signed_intent_form,
            });
        }
        let source_capability = params.source_parameter_set_form.capability_choice();
        if !params
            .chain_forms
            .admits_capability_choice(source_capability)
        {
            return Err(
                DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                    chain_forms: params.chain_forms,
                    capability_choice: source_capability,
                },
            );
        }
        let claimant_capability = params.claimant_parameter_set_form.capability_choice();
        if !params
            .chain_forms
            .admits_capability_choice(claimant_capability)
        {
            return Err(
                DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                    chain_forms: params.chain_forms,
                    capability_choice: claimant_capability,
                },
            );
        }
        if params.chain_forms == SuiteChainFormsIdentifier::ChainPq
            && params.sidecar_commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1
        {
            return Err(
                DeliveryStageDeclarationError::DisallowedCommitmentSchemeForChainForms {
                    chain_forms: params.chain_forms,
                    commitment_scheme: params.sidecar_commitment_scheme,
                },
            );
        }
        if params.lineage_mode == ClaimLineageMode::IssuanceSecretHandover {
            let actual_scope = params.source_parameter_set_form.identity_scope();
            if actual_scope != IdentityScope::Asset {
                return Err(
                    DeliveryStageDeclarationError::EscrowHandoverRequiresAssetScope {
                        source_parameter_set_form: params.source_parameter_set_form,
                        actual_scope,
                    },
                );
            }
        }
        match (params.lineage_mode, params.replacement_statement_form) {
            (ClaimLineageMode::VoluntaryReplacement, None) => {
                return Err(DeliveryStageDeclarationError::ReplacementStatementFormMissing);
            }
            (
                ClaimLineageMode::SidecarAddition
                | ClaimLineageMode::IssuanceSecretHandover
                | ClaimLineageMode::ParameterSetRetirement,
                Some(statement_form),
            ) => {
                return Err(
                    DeliveryStageDeclarationError::ReplacementStatementFormUnexpected {
                        lineage_mode: params.lineage_mode,
                        statement_form,
                    },
                );
            }
            (ClaimLineageMode::VoluntaryReplacement, Some(stmt)) => {
                if !stmt.admits_purpose(DeliveryPurpose::Replacement) {
                    return Err(
                        DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                            operation_kind: DeliveryStageOperationKind::ClaimLineage,
                            expected_purpose: DeliveryPurpose::Replacement,
                            statement_form: stmt,
                        },
                    );
                }
                if stmt.credential_form() != params.claimant_parameter_set_form.credential_form() {
                    return Err(
                        DeliveryStageDeclarationError::ReplacementStatementCredentialMismatch {
                            claimant_parameter_set_form: params.claimant_parameter_set_form,
                            statement_credential_form: stmt.credential_form(),
                        },
                    );
                }
            }
            (
                ClaimLineageMode::SidecarAddition
                | ClaimLineageMode::IssuanceSecretHandover
                | ClaimLineageMode::ParameterSetRetirement,
                None,
            ) => {}
        }
        Ok(Self {
            lineage_mode: params.lineage_mode,
            chain_forms: params.chain_forms,
            claim_voucher_form: params.claim_voucher_form,
            signed_intent_form: params.signed_intent_form,
            source_parameter_set_form: params.source_parameter_set_form,
            claimant_parameter_set_form: params.claimant_parameter_set_form,
            sidecar_commitment_scheme: params.sidecar_commitment_scheme,
            replacement_statement_form: params.replacement_statement_form,
        })
    }

    /// Returns the claim-lineage mode.
    #[must_use]
    pub const fn lineage_mode(&self) -> ClaimLineageMode {
        self.lineage_mode
    }

    /// Returns the settlement chain-forms profile.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the claim-voucher form descriptor.
    #[must_use]
    pub const fn claim_voucher_form(&self) -> ClaimVoucherFormDescriptor {
        self.claim_voucher_form
    }

    /// Returns the signed-intent form descriptor.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the source parameter-set form descriptor.
    #[must_use]
    pub const fn source_parameter_set_form(&self) -> ParameterSetFormDescriptor {
        self.source_parameter_set_form
    }

    /// Returns the claimant parameter-set form descriptor.
    #[must_use]
    pub const fn claimant_parameter_set_form(&self) -> ParameterSetFormDescriptor {
        self.claimant_parameter_set_form
    }

    /// Returns the sidecar Merkle commitment scheme.
    #[must_use]
    pub const fn sidecar_commitment_scheme(&self) -> CommitmentSchemeId {
        self.sidecar_commitment_scheme
    }

    /// Returns the optional replacement delivery-statement form descriptor.
    #[must_use]
    pub const fn replacement_statement_form(&self) -> Option<DeliveryStatementFormDescriptor> {
        self.replacement_statement_form
    }

    /// Projects the paired replacement delivery-proof form descriptor when present.
    #[must_use]
    pub const fn replacement_proof_form(&self) -> Option<DeliveryProofFormDescriptor> {
        match self.replacement_statement_form {
            Some(stmt) => Some(stmt.expected_proof_form()),
            None => None,
        }
    }

    /// Projects [`ReplayKeyingModeIdentifier::VoucherIdentifier`].
    #[must_use]
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::VoucherIdentifier
    }

    /// Returns `true` (`CD-06`: preserves asset ciphertext without re-encryption).
    #[must_use]
    pub const fn preserves_ciphertext_without_reencryption(&self) -> bool {
        self.lineage_mode
            .preserves_ciphertext_without_reencryption()
    }

    /// Returns `true` solely for [`ClaimLineageMode::ParameterSetRetirement`].
    #[must_use]
    pub const fn requires_zero_live_entitlements(&self) -> bool {
        self.lineage_mode.requires_zero_live_entitlements()
    }

    /// Returns `true` solely for optional [`ClaimLineageMode::IssuanceSecretHandover`].
    #[must_use]
    pub const fn requires_first_finder_presence(&self) -> bool {
        match self.lineage_mode {
            ClaimLineageMode::IssuanceSecretHandover => true,
            ClaimLineageMode::SidecarAddition
            | ClaimLineageMode::VoluntaryReplacement
            | ClaimLineageMode::ParameterSetRetirement => false,
        }
    }
}

impl DeliveryStageFormDescriptor {
    /// Projects the closed [`DeliveryStageOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> DeliveryStageOperationKind {
        match self {
            Self::Mint(_) => DeliveryStageOperationKind::Mint,
            Self::ResaleTransfer(_) => DeliveryStageOperationKind::ResaleTransfer,
            Self::AssetScopeGrant(_) => DeliveryStageOperationKind::AssetScopeGrant,
            Self::ArchiveEnvelopePickup(_) => DeliveryStageOperationKind::ArchiveEnvelopePickup,
            Self::ClaimLineage(_) => DeliveryStageOperationKind::ClaimLineage,
        }
    }

    /// Projects the settlement chain-forms profile.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        match self {
            Self::Mint(form) => form.chain_forms(),
            Self::ResaleTransfer(form) => form.chain_forms(),
            Self::AssetScopeGrant(form) => form.chain_forms(),
            Self::ArchiveEnvelopePickup(form) => form.chain_forms(),
            Self::ClaimLineage(form) => form.chain_forms(),
        }
    }

    /// Projects the optional verifiable-delivery purpose.
    #[must_use]
    pub const fn delivery_purpose(&self) -> Option<DeliveryPurpose> {
        match self {
            Self::Mint(_) => Some(DeliveryPurpose::Mint),
            Self::ResaleTransfer(_) => Some(DeliveryPurpose::Resale),
            Self::AssetScopeGrant(_) => Some(DeliveryPurpose::Grant),
            Self::ArchiveEnvelopePickup(_) => None,
            Self::ClaimLineage(form) => form.lineage_mode().delivery_purpose(),
        }
    }

    /// Projects the optional identity scope (`None` for non-replacement claim-lineage forms spanning distinct source and claimant scopes).
    #[must_use]
    pub const fn identity_scope(&self) -> Option<IdentityScope> {
        match self {
            Self::Mint(form) => Some(form.identity_scope()),
            Self::ResaleTransfer(form) => Some(form.identity_scope()),
            Self::AssetScopeGrant(form) => Some(form.identity_scope()),
            Self::ArchiveEnvelopePickup(form) => Some(form.identity_scope()),
            Self::ClaimLineage(form) => match form.replacement_statement_form() {
                Some(stmt) => Some(stmt.identity_scope()),
                None => None,
            },
        }
    }

    /// Projects the optional delivery-statement form descriptor.
    #[must_use]
    pub const fn statement_form(&self) -> Option<DeliveryStatementFormDescriptor> {
        match self {
            Self::Mint(form) => Some(form.statement_form()),
            Self::ResaleTransfer(form) => Some(form.statement_form()),
            Self::AssetScopeGrant(form) => Some(form.statement_form()),
            Self::ArchiveEnvelopePickup(_) => None,
            Self::ClaimLineage(form) => form.replacement_statement_form(),
        }
    }

    /// Projects the optional verifier form.
    #[must_use]
    pub const fn verifier_form(&self) -> Option<VerifierForm> {
        match self.statement_form() {
            Some(stmt) => Some(stmt.verifier_form()),
            None => None,
        }
    }

    /// Returns `true` when this form mutates entitlement ownership solely through verified delivery (`LC-11`).
    #[must_use]
    pub const fn requires_delivery_only_ownership_transition(&self) -> bool {
        match self {
            Self::Mint(_) | Self::ResaleTransfer(_) | Self::AssetScopeGrant(_) => true,
            Self::ArchiveEnvelopePickup(_) => false,
            Self::ClaimLineage(form) => form.lineage_mode().mutates_entitlement_ownership(),
        }
    }

    /// Returns `true` when this form chains a previous credential envelope (`CD-02`).
    #[must_use]
    pub const fn requires_previous_envelope_chain(&self) -> bool {
        match self.statement_form() {
            Some(stmt) => stmt.chains_previous_envelope(),
            None => false,
        }
    }
}
