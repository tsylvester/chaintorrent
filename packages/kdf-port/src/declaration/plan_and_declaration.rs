//! `KdfPlanParams` and `KdfMemberDeclaration` validation, canonical declaration tables, and accessors for [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;

use super::interface::{
    ALL_KEY_INPUT_KINDS, BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS,
    BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES, BLAKE3_KEYED_ACCEPTED_OPERATION_MODES,
    BLAKE3_KEYED_CROSS_SLOT_RELATIONS, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES,
    KMAC256_ACCEPTED_CONTEXT_KINDS, KMAC256_ACCEPTED_DOMAIN_PROFILES,
    KMAC256_ACCEPTED_OPERATION_MODES, KMAC256_CROSS_SLOT_RELATIONS, KdfContextKind,
    KdfCrashRepetition, KdfCrossSlotRelation, KdfCustomizationPolicy, KdfDeclarationDomain,
    KdfDeclarationError, KdfDomainProfile, KdfFinalityDeclaration, KdfIdentifier, KdfKeyInputKind,
    KdfMemberDeclaration, KdfMemberDeclarationConstructorParams, KdfMemberDeclarationTryNewReturn,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputKind, KdfOutputWidthDescriptor,
    KdfPlanParams, KdfPlanParamsConstructorParams, KdfPlanParamsTryNewReturn,
    MAX_KDF_CONTEXT_BYTES, MAX_KDF_CUSTOMIZATION_BYTES, MAX_KDF_KEY_BYTES, MAX_KDF_OUTPUT_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_KEY_BYTES, MIN_KDF_OUTPUT_BYTES,
    RESERVED_PROTOCOL_DOMAIN_PREFIX,
};

use super::interface_forms_and_error::InternalValidationReturn;

fn is_profile_output_compatible(
    domain_profile: KdfDomainProfile,
    output_width: KdfOutputWidthDescriptor,
    target_output_form: KdfOutputFormDescriptor,
) -> bool {
    let width_bytes = output_width.byte_length();
    if let Some(required_fixed_bytes) = domain_profile.required_fixed_output_bytes()
        && width_bytes != required_fixed_bytes
    {
        return false;
    }

    match domain_profile {
        KdfDomainProfile::PublisherPieceGroupKey => match target_output_form.kind() {
            KdfOutputKind::MultiUsePieceGroupKey | KdfOutputKind::SingleUsePieceGroupKey => true,
            KdfOutputKind::MultiUseSecret
            | KdfOutputKind::SingleUseSecret
            | KdfOutputKind::MultiUseEncapsulatedKey
            | KdfOutputKind::SingleUseEncapsulatedKey => false,
        },
        KdfDomainProfile::KemEncapsulatedKey => match target_output_form {
            KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                encapsulated_key_form,
            }
            | KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                encapsulated_key_form,
            } => match encapsulated_key_form {
                EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                | EncapsulatedKeyFormDescriptor::C12MpCat3Asset => true,
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
                | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement
                | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => false,
            },
            KdfOutputFormDescriptor::MultiUseSecret { .. }
            | KdfOutputFormDescriptor::SingleUseSecret { .. }
            | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
            | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. } => true,
        },
        KdfDomainProfile::AlternativeDDualKem => {
            if width_bytes != KDF_OUTPUT_256_BYTES && width_bytes != KDF_OUTPUT_512_BYTES {
                return false;
            }
            match target_output_form {
                KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
                    encapsulated_key_form,
                }
                | KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
                    encapsulated_key_form,
                } => match encapsulated_key_form {
                    EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => true,
                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset
                    | EncapsulatedKeyFormDescriptor::C12MpCat3Asset
                    | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset
                    | EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement
                    | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset
                    | EncapsulatedKeyFormDescriptor::BonehBoyenBn254Entitlement => false,
                },
                KdfOutputFormDescriptor::MultiUseSecret { .. }
                | KdfOutputFormDescriptor::SingleUseSecret { .. }
                | KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
                | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. } => true,
            }
        }
        KdfDomainProfile::PublisherRoot
        | KdfDomainProfile::AssetSeed
        | KdfDomainProfile::ParameterSetIssuanceSeed
        | KdfDomainProfile::ParameterSetPublicCoins
        | KdfDomainProfile::PieceGroupCapsuleCoins
        | KdfDomainProfile::SidecarWrappingMask
        | KdfDomainProfile::PlaintextRootVerificationKey
        | KdfDomainProfile::HolderCustodySubkey
        | KdfDomainProfile::PairingKemHedgeSeed
        | KdfDomainProfile::Q17gHybridKem
        | KdfDomainProfile::Q17gEnvelopeWrapKey
        | KdfDomainProfile::EnvelopeStreamMask
        | KdfDomainProfile::CustomDerivationLabel
        | KdfDomainProfile::CustomDualPrfLabel => true,
    }
}

impl KdfPlanParams {
    /// Validates and constructs [`KdfPlanParams`] enforcing mode, customization policy, output form, output width, and profile compatibility.
    pub fn try_new(params: KdfPlanParamsConstructorParams) -> KdfPlanParamsTryNewReturn {
        if params.domain_profile.operation_mode() != params.operation_mode {
            return Err(KdfDeclarationError::OperationModeProfileMismatch {
                operation_mode: params.operation_mode,
                domain_profile: params.domain_profile,
            });
        }

        let policy_matches_profile = match (
            params.domain_profile.fixed_customization_label(),
            &params.customization_policy,
        ) {
            (Some(_), KdfCustomizationPolicy::ProtocolDefault)
            | (None, KdfCustomizationPolicy::Custom(_)) => true,
            (Some(_), KdfCustomizationPolicy::Custom(_))
            | (None, KdfCustomizationPolicy::ProtocolDefault) => false,
        };
        if !policy_matches_profile {
            return Err(KdfDeclarationError::CustomizationPolicyProfileMismatch {
                domain_profile: params.domain_profile,
            });
        }

        let validated_output_form = params.target_output_form.validate()?;
        let declared_width_bytes = params.output_width.byte_length();
        let output_form_bytes = validated_output_form.declared_output_byte_length();
        if declared_width_bytes != output_form_bytes {
            return Err(KdfDeclarationError::OutputWidthFormLengthMismatch {
                declared_width_bytes,
                output_form_bytes,
            });
        }

        if !is_profile_output_compatible(
            params.domain_profile,
            params.output_width,
            validated_output_form,
        ) {
            return Err(KdfDeclarationError::ProfileOutputFormIncompatible {
                domain_profile: params.domain_profile,
                output_kind: validated_output_form.kind(),
                output_bytes: declared_width_bytes,
            });
        }

        Ok(Self {
            operation_mode: params.operation_mode,
            domain_profile: params.domain_profile,
            customization_policy: params.customization_policy,
            output_width: params.output_width,
            target_output_form: validated_output_form,
        })
    }

    /// Returns the validated [`KdfOperationMode`].
    #[must_use]
    pub const fn operation_mode(&self) -> KdfOperationMode {
        self.operation_mode
    }

    /// Returns the validated [`KdfDomainProfile`].
    #[must_use]
    pub const fn domain_profile(&self) -> KdfDomainProfile {
        self.domain_profile
    }

    /// Borrows the validated [`KdfCustomizationPolicy`].
    #[must_use]
    pub const fn customization_policy(&self) -> &KdfCustomizationPolicy {
        &self.customization_policy
    }

    /// Resolves the effective domain-customization label `&str` from either the fixed protocol constant or [`super::CustomDomainLabel`].
    #[must_use]
    pub fn effective_customization_label(&self) -> &str {
        match &self.customization_policy {
            KdfCustomizationPolicy::Custom(custom_label) => custom_label.as_str(),
            KdfCustomizationPolicy::ProtocolDefault => {
                match self.domain_profile.fixed_customization_label() {
                    Some(fixed_label) => fixed_label,
                    None => RESERVED_PROTOCOL_DOMAIN_PREFIX,
                }
            }
        }
    }

    /// Resolves the effective domain-customization `&[u8]` slice from either the fixed protocol constant or [`super::CustomDomainLabel`].
    #[must_use]
    pub fn effective_customization_bytes(&self) -> &[u8] {
        match &self.customization_policy {
            KdfCustomizationPolicy::Custom(custom_label) => custom_label.as_bytes(),
            KdfCustomizationPolicy::ProtocolDefault => {
                self.effective_customization_label().as_bytes()
            }
        }
    }

    /// Returns the validated [`KdfOutputWidthDescriptor`].
    #[must_use]
    pub const fn output_width(&self) -> KdfOutputWidthDescriptor {
        self.output_width
    }

    /// Returns the validated target [`KdfOutputFormDescriptor`].
    #[must_use]
    pub const fn target_output_form(&self) -> KdfOutputFormDescriptor {
        self.target_output_form
    }
}

impl KdfIdentifier {
    /// Projects the canonical [`KdfMemberDeclarationConstructorParams`] for this `kdf-port` member from static capability slices.
    #[must_use]
    pub fn declaration_params(self) -> KdfMemberDeclarationConstructorParams {
        match self {
            Self::Kmac256 => KdfMemberDeclarationConstructorParams {
                member: Self::Kmac256,
                accepted_operation_modes: KMAC256_ACCEPTED_OPERATION_MODES
                    .iter()
                    .copied()
                    .collect(),
                accepted_domain_profiles: KMAC256_ACCEPTED_DOMAIN_PROFILES
                    .iter()
                    .copied()
                    .collect(),
                accepted_primary_key_kinds: ALL_KEY_INPUT_KINDS.iter().copied().collect(),
                accepted_secondary_key_kinds: ALL_KEY_INPUT_KINDS.iter().copied().collect(),
                accepted_context_kinds: KMAC256_ACCEPTED_CONTEXT_KINDS.iter().copied().collect(),
                required_cross_slot_relations: KMAC256_CROSS_SLOT_RELATIONS
                    .iter()
                    .copied()
                    .collect(),
                min_key_bytes: MIN_KDF_KEY_BYTES,
                max_key_bytes: MAX_KDF_KEY_BYTES,
                min_customization_bytes: MIN_KDF_CUSTOMIZATION_BYTES,
                max_customization_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
                max_context_bytes: MAX_KDF_CONTEXT_BYTES,
                min_output_bytes: MIN_KDF_OUTPUT_BYTES,
                max_output_bytes: MAX_KDF_OUTPUT_BYTES,
                finality: KdfFinalityDeclaration::NoIrreversibleEffect,
                crash_repetition: KdfCrashRepetition::StatelessDeterministic,
                can_raise_post_admission_refusal: true,
                post_effect_refusal_possible: false,
            },
            Self::Blake3Keyed => KdfMemberDeclarationConstructorParams {
                member: Self::Blake3Keyed,
                accepted_operation_modes: BLAKE3_KEYED_ACCEPTED_OPERATION_MODES
                    .iter()
                    .copied()
                    .collect(),
                accepted_domain_profiles: BLAKE3_KEYED_ACCEPTED_DOMAIN_PROFILES
                    .iter()
                    .copied()
                    .collect(),
                accepted_primary_key_kinds: ALL_KEY_INPUT_KINDS.iter().copied().collect(),
                accepted_secondary_key_kinds: BTreeSet::new(),
                accepted_context_kinds: BLAKE3_KEYED_ACCEPTED_CONTEXT_KINDS
                    .iter()
                    .copied()
                    .collect(),
                required_cross_slot_relations: BLAKE3_KEYED_CROSS_SLOT_RELATIONS
                    .iter()
                    .copied()
                    .collect(),
                min_key_bytes: MIN_KDF_KEY_BYTES,
                max_key_bytes: MAX_KDF_KEY_BYTES,
                min_customization_bytes: MIN_KDF_CUSTOMIZATION_BYTES,
                max_customization_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
                max_context_bytes: MAX_KDF_CONTEXT_BYTES,
                min_output_bytes: MIN_KDF_OUTPUT_BYTES,
                max_output_bytes: MAX_KDF_OUTPUT_BYTES,
                finality: KdfFinalityDeclaration::NoIrreversibleEffect,
                crash_repetition: KdfCrashRepetition::StatelessDeterministic,
                can_raise_post_admission_refusal: true,
                post_effect_refusal_possible: false,
            },
        }
    }

    /// Constructs the validated canonical [`KdfMemberDeclaration`] for this `kdf-port` member.
    pub fn canonical_declaration(self) -> KdfMemberDeclarationTryNewReturn {
        KdfMemberDeclaration::try_new(self.declaration_params())
    }
}

fn validate_byte_range(
    min_bytes: usize,
    max_bytes: usize,
    floor_bytes: usize,
    ceiling_bytes: usize,
) -> InternalValidationReturn {
    if min_bytes < floor_bytes || min_bytes > max_bytes || max_bytes > ceiling_bytes {
        return Err(KdfDeclarationError::InvalidDeclarationByteBounds {
            min_bytes,
            max_bytes,
            ceiling_bytes,
        });
    }
    Ok(())
}

impl KdfMemberDeclaration {
    /// Validates capability sets, member mode/profile eligibility, byte bounds, and pure stateless effect/refusal invariants.
    pub fn try_new(
        params: KdfMemberDeclarationConstructorParams,
    ) -> KdfMemberDeclarationTryNewReturn {
        if params.accepted_operation_modes.is_empty() {
            return Err(KdfDeclarationError::EmptyDeclarationCapabilitySet {
                domain: KdfDeclarationDomain::OperationMode,
            });
        }
        if params.accepted_domain_profiles.is_empty() {
            return Err(KdfDeclarationError::EmptyDeclarationCapabilitySet {
                domain: KdfDeclarationDomain::DomainProfile,
            });
        }
        if params.accepted_primary_key_kinds.is_empty() {
            return Err(KdfDeclarationError::EmptyDeclarationCapabilitySet {
                domain: KdfDeclarationDomain::KeyInputKind,
            });
        }
        if params.accepted_context_kinds.is_empty() {
            return Err(KdfDeclarationError::EmptyDeclarationCapabilitySet {
                domain: KdfDeclarationDomain::ContextKind,
            });
        }
        if params.required_cross_slot_relations.is_empty() {
            return Err(KdfDeclarationError::EmptyDeclarationCapabilitySet {
                domain: KdfDeclarationDomain::CrossSlotRelation,
            });
        }

        for &mode in &params.accepted_operation_modes {
            if !params.member.admits_operation_mode(mode) {
                return Err(KdfDeclarationError::UnsupportedMemberOperationMode {
                    member: params.member,
                    operation_mode: mode,
                });
            }
        }

        let declares_dual_prf = params
            .accepted_operation_modes
            .contains(&KdfOperationMode::DualPrfCombine);
        if declares_dual_prf == params.accepted_secondary_key_kinds.is_empty() {
            return Err(KdfDeclarationError::SecondaryKeySetInconsistentWithMode {
                member: params.member,
            });
        }

        let member_is_pq = params.member.is_post_quantum_capable();
        for &profile in &params.accepted_domain_profiles {
            if !params
                .accepted_operation_modes
                .contains(&profile.operation_mode())
                || (!member_is_pq && profile.requires_post_quantum_kdf())
            {
                return Err(KdfDeclarationError::UnsupportedMemberDomainProfile {
                    member: params.member,
                    domain_profile: profile,
                });
            }
        }

        validate_byte_range(
            params.min_key_bytes,
            params.max_key_bytes,
            MIN_KDF_KEY_BYTES,
            MAX_KDF_KEY_BYTES,
        )?;
        validate_byte_range(
            params.min_customization_bytes,
            params.max_customization_bytes,
            MIN_KDF_CUSTOMIZATION_BYTES,
            MAX_KDF_CUSTOMIZATION_BYTES,
        )?;
        if !(1..=MAX_KDF_CONTEXT_BYTES).contains(&params.max_context_bytes) {
            return Err(KdfDeclarationError::InvalidDeclarationByteBounds {
                min_bytes: 1,
                max_bytes: params.max_context_bytes,
                ceiling_bytes: MAX_KDF_CONTEXT_BYTES,
            });
        }
        validate_byte_range(
            params.min_output_bytes,
            params.max_output_bytes,
            MIN_KDF_OUTPUT_BYTES,
            MAX_KDF_OUTPUT_BYTES,
        )?;

        if params.finality != KdfFinalityDeclaration::NoIrreversibleEffect {
            return Err(KdfDeclarationError::IrreversibleEffectForbiddenOnKdfPort {
                finality: params.finality,
            });
        }
        if params.crash_repetition != KdfCrashRepetition::StatelessDeterministic {
            return Err(KdfDeclarationError::InvalidCrashRepetitionForPureKdf {
                crash_repetition: params.crash_repetition,
            });
        }
        if !params.can_raise_post_admission_refusal || params.post_effect_refusal_possible {
            return Err(KdfDeclarationError::InvalidPostAdmissionRefusalFlags {
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
                post_effect_refusal_possible: params.post_effect_refusal_possible,
            });
        }

        Ok(Self {
            member: params.member,
            accepted_operation_modes: params.accepted_operation_modes,
            accepted_domain_profiles: params.accepted_domain_profiles,
            accepted_primary_key_kinds: params.accepted_primary_key_kinds,
            accepted_secondary_key_kinds: params.accepted_secondary_key_kinds,
            accepted_context_kinds: params.accepted_context_kinds,
            required_cross_slot_relations: params.required_cross_slot_relations,
            min_key_bytes: params.min_key_bytes,
            max_key_bytes: params.max_key_bytes,
            min_customization_bytes: params.min_customization_bytes,
            max_customization_bytes: params.max_customization_bytes,
            max_context_bytes: params.max_context_bytes,
            min_output_bytes: params.min_output_bytes,
            max_output_bytes: params.max_output_bytes,
            finality: params.finality,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            post_effect_refusal_possible: params.post_effect_refusal_possible,
        })
    }

    /// Returns the owning [`KdfIdentifier`] member.
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        self.member
    }

    /// Borrows the accepted [`KdfOperationMode`] ordered capability set.
    #[must_use]
    pub const fn accepted_operation_modes(&self) -> &BTreeSet<KdfOperationMode> {
        &self.accepted_operation_modes
    }

    /// Borrows the accepted [`KdfDomainProfile`] ordered capability set.
    #[must_use]
    pub const fn accepted_domain_profiles(&self) -> &BTreeSet<KdfDomainProfile> {
        &self.accepted_domain_profiles
    }

    /// Borrows the accepted primary-key [`KdfKeyInputKind`] ordered capability set.
    #[must_use]
    pub const fn accepted_primary_key_kinds(&self) -> &BTreeSet<KdfKeyInputKind> {
        &self.accepted_primary_key_kinds
    }

    /// Borrows the accepted secondary-key [`KdfKeyInputKind`] ordered capability set.
    #[must_use]
    pub const fn accepted_secondary_key_kinds(&self) -> &BTreeSet<KdfKeyInputKind> {
        &self.accepted_secondary_key_kinds
    }

    /// Borrows the accepted [`KdfContextKind`] ordered capability set.
    #[must_use]
    pub const fn accepted_context_kinds(&self) -> &BTreeSet<KdfContextKind> {
        &self.accepted_context_kinds
    }

    /// Borrows the required [`KdfCrossSlotRelation`] ordered capability set.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<KdfCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Returns the minimum accepted input-key byte length.
    #[must_use]
    pub const fn min_key_bytes(&self) -> usize {
        self.min_key_bytes
    }

    /// Returns the maximum accepted input-key byte length.
    #[must_use]
    pub const fn max_key_bytes(&self) -> usize {
        self.max_key_bytes
    }

    /// Returns the minimum accepted customization byte length.
    #[must_use]
    pub const fn min_customization_bytes(&self) -> usize {
        self.min_customization_bytes
    }

    /// Returns the maximum accepted customization byte length.
    #[must_use]
    pub const fn max_customization_bytes(&self) -> usize {
        self.max_customization_bytes
    }

    /// Returns the maximum accepted derivation-context byte length.
    #[must_use]
    pub const fn max_context_bytes(&self) -> usize {
        self.max_context_bytes
    }

    /// Returns the minimum emitted output byte length.
    #[must_use]
    pub const fn min_output_bytes(&self) -> usize {
        self.min_output_bytes
    }

    /// Returns the maximum emitted output byte length.
    #[must_use]
    pub const fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    /// Returns the validated [`KdfFinalityDeclaration`] (`NoIrreversibleEffect`).
    #[must_use]
    pub const fn finality(&self) -> KdfFinalityDeclaration {
        self.finality
    }

    /// Returns the validated [`KdfCrashRepetition`] (`StatelessDeterministic`).
    #[must_use]
    pub const fn crash_repetition(&self) -> KdfCrashRepetition {
        self.crash_repetition
    }

    /// Reports whether post-admission pre-effect `ValueRefusal` is possible (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Reports whether any refusal can follow an irreversible effect (`false`).
    #[must_use]
    pub const fn post_effect_refusal_possible(&self) -> bool {
        self.post_effect_refusal_possible
    }
}
