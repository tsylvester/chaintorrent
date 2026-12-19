//! `Kmac256ValidatedInvocationForms` Option H1 cross-slot validation and validated-form accessors for [`super`].

use std::collections::BTreeSet;

use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KdfContextFormDescriptor, KdfDomainProfile,
    KdfKeyInputFormDescriptor, KdfOutputFormDescriptor, KdfOutputSlotInheritance, KdfPlanParams,
    KdfSlotForms,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};

use super::interface::{
    Kmac256DeclarationError, Kmac256ValidateInvocationFormsParams,
    Kmac256ValidateInvocationFormsReturn, Kmac256ValidatedInvocationForms,
};

const fn is_admitted_dual_kem_primary(primary_form: Option<CredentialForm>) -> bool {
    match primary_form {
        Some(CredentialForm::C12MpCat5Asset | CredentialForm::C12MpCat3Asset) => true,
        Some(
            CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement
            | CredentialForm::BonehBoyenBn254Asset
            | CredentialForm::BonehBoyenBn254Entitlement
            | CredentialForm::AlternativeDDualEntitlement,
        )
        | None => false,
    }
}

const fn is_admitted_dual_kem_secondary(secondary_form: Option<CredentialForm>) -> bool {
    match secondary_form {
        Some(CredentialForm::BonehBoyenBls12_381Entitlement) => true,
        Some(
            CredentialForm::C12MpCat5Asset
            | CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBn254Asset
            | CredentialForm::BonehBoyenBn254Entitlement
            | CredentialForm::AlternativeDDualEntitlement
            | CredentialForm::C12MpCat3Asset,
        )
        | None => false,
    }
}

const fn resolve_effective_capability(
    target_output_form: KdfOutputFormDescriptor,
    derivation_context: KdfContextFormDescriptor,
    primary_key: KdfKeyInputFormDescriptor,
) -> Option<AlgebraicCapabilityChoice> {
    match target_output_form.capability_choice() {
        Some(choice) => Some(choice),
        None => match derivation_context.capability_choice() {
            Some(choice) => Some(choice),
            None => primary_key.capability_choice(),
        },
    }
}

impl Kmac256ValidatedInvocationForms {
    /// Validates per-slot form descriptors, mode-aligned secondary-key presence, profile context kinds, Option H1 wrap-suite confinement, cross-slot relations, and single-use `IdentityScope` inheritance.
    pub fn try_new(
        params: Kmac256ValidateInvocationFormsParams,
    ) -> Kmac256ValidateInvocationFormsReturn {
        let validated_primary = params
            .slot_forms
            .primary_key
            .validate()
            .map_err(Kmac256DeclarationError::PortDeclaration)?;

        let domain_profile = params.plan_params.domain_profile();
        let validated_secondary = match (
            params.plan_params.operation_mode().requires_secondary_key(),
            params.slot_forms.secondary_key,
        ) {
            (false, None) => None,
            (false, Some(secondary_key_form)) => {
                return Err(Kmac256DeclarationError::UnexpectedSecondaryKeySlot {
                    domain_profile,
                    secondary_key_form,
                });
            }
            (true, None) => {
                return Err(Kmac256DeclarationError::MissingSecondaryKeySlot { domain_profile });
            }
            (true, Some(secondary_form)) => Some(
                secondary_form
                    .validate()
                    .map_err(Kmac256DeclarationError::PortDeclaration)?,
            ),
        };

        let validated_context = params
            .slot_forms
            .derivation_context
            .validate()
            .map_err(Kmac256DeclarationError::PortDeclaration)?;

        if let Some(expected_context_kind) = domain_profile.required_context_kind() {
            let actual_context_kind = validated_context.kind();
            if actual_context_kind != expected_context_kind {
                return Err(Kmac256DeclarationError::ContextKindMismatch {
                    domain_profile,
                    expected_context_kind,
                    actual_context_kind,
                });
            }
        }

        if let Some(wrap_suite) = validated_context.wrap_suite() {
            match wrap_suite {
                SidecarWrapSuiteIdentifier::Kmac256OptionH1 => {}
                SidecarWrapSuiteIdentifier::Blake3KeyedClassical => {
                    return Err(Kmac256DeclarationError::WrapSuiteMismatch {
                        expected_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
                        actual_wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                    });
                }
            }
        }

        let target_output_form = params.plan_params.target_output_form();
        match domain_profile {
            KdfDomainProfile::PublisherPieceGroupKey => {
                if let (Some(context_layout), Some(output_layout)) = (
                    validated_context.counter_layout(),
                    target_output_form.counter_layout(),
                ) && context_layout != output_layout
                {
                    return Err(Kmac256DeclarationError::CounterLayoutMismatch {
                        context_layout,
                        output_layout,
                    });
                }
            }
            KdfDomainProfile::SidecarWrappingMask => {
                if let Some(context_credential_form) = validated_context.credential_form()
                    && validated_primary.credential_form() != Some(context_credential_form)
                {
                    return Err(Kmac256DeclarationError::SidecarCredentialFormMismatch {
                        primary_key_credential_form: validated_primary.credential_form(),
                        context_credential_form,
                    });
                }
            }
            KdfDomainProfile::KemEncapsulatedKey => {
                let actual_bytes = validated_primary.declared_key_byte_length();
                if actual_bytes != C12_MP_ENCAPSULATED_KEY_BYTES {
                    return Err(Kmac256DeclarationError::LatticeFoSeedWidthMismatch {
                        expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                        actual_bytes,
                    });
                }
            }
            KdfDomainProfile::AlternativeDDualKem => {
                let primary_credential_form = validated_primary.credential_form();
                let secondary_credential_form = match validated_secondary {
                    Some(secondary_form) => secondary_form.credential_form(),
                    None => None,
                };
                if !is_admitted_dual_kem_primary(primary_credential_form)
                    || !is_admitted_dual_kem_secondary(secondary_credential_form)
                {
                    return Err(Kmac256DeclarationError::DualKemHalfFormMismatch {
                        primary_credential_form,
                        secondary_credential_form,
                    });
                }
            }
            KdfDomainProfile::Q17gHybridKem => {
                if let Some(secondary_form) = validated_secondary {
                    let primary_bytes = validated_primary.declared_key_byte_length();
                    let secondary_bytes = secondary_form.declared_key_byte_length();
                    if (primary_bytes, secondary_bytes)
                        != (KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES)
                    {
                        return Err(Kmac256DeclarationError::Q17gHybridHalfWidthMismatch {
                            primary_bytes,
                            secondary_bytes,
                        });
                    }
                }
            }
            KdfDomainProfile::PublisherRoot
            | KdfDomainProfile::AssetSeed
            | KdfDomainProfile::ParameterSetIssuanceSeed
            | KdfDomainProfile::ParameterSetPublicCoins
            | KdfDomainProfile::PieceGroupCapsuleCoins
            | KdfDomainProfile::PlaintextRootVerificationKey
            | KdfDomainProfile::HolderCustodySubkey
            | KdfDomainProfile::PairingKemHedgeSeed
            | KdfDomainProfile::Q17gEnvelopeWrapKey
            | KdfDomainProfile::EnvelopeStreamMask
            | KdfDomainProfile::CustomDerivationLabel
            | KdfDomainProfile::CustomDualPrfLabel => {}
        }

        match target_output_form {
            KdfOutputFormDescriptor::SingleUseSecret { .. } => {
                if let Some(output_scope) = target_output_form.identity_scope() {
                    let primary_scope = validated_primary.identity_scope();
                    if primary_scope != Some(output_scope) {
                        return Err(Kmac256DeclarationError::InheritedIdentityScopeMismatch {
                            primary_scope,
                            output_scope,
                        });
                    }
                }
            }
            KdfOutputFormDescriptor::MultiUseSecret { .. }
            | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
            | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. }
            | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
            | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => {}
        }

        let inherited_provenance = target_output_form.inherited_slot_provenance(domain_profile);
        let compatible_statement_forms = match resolve_effective_capability(
            target_output_form,
            validated_context,
            validated_primary,
        ) {
            Some(choice) => BTreeSet::from([
                CompatibilityStatementFormDescriptor::from_capability_choice(choice),
            ]),
            None => CompatibilityStatementFormDescriptor::ALL
                .into_iter()
                .collect(),
        };

        Ok(Self {
            plan_params: params.plan_params,
            slot_forms: KdfSlotForms {
                primary_key: validated_primary,
                secondary_key: validated_secondary,
                derivation_context: validated_context,
            },
            inherited_provenance,
            compatible_statement_forms,
        })
    }

    /// Borrows the validated [`KdfPlanParams`].
    #[must_use]
    pub const fn plan_params(&self) -> &KdfPlanParams {
        &self.plan_params
    }

    /// Returns the validated [`KdfSlotForms`].
    #[must_use]
    pub const fn slot_forms(&self) -> KdfSlotForms {
        self.slot_forms
    }

    /// Returns the static output-to-input [`KdfOutputSlotInheritance`] provenance slice for this invocation.
    #[must_use]
    pub const fn inherited_provenance(&self) -> &'static [KdfOutputSlotInheritance] {
        self.inherited_provenance
    }

    /// Borrows the ordered [`BTreeSet`] of [`CompatibilityStatementFormDescriptor`] variants compatible with this invocation.
    #[must_use]
    pub const fn compatible_statement_forms(
        &self,
    ) -> &BTreeSet<CompatibilityStatementFormDescriptor> {
        &self.compatible_statement_forms
    }
}
