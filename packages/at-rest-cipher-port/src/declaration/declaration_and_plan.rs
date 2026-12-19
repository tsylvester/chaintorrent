//! [`super::AtRestCipherPlanParams`], [`super::AtRestInputSlotForms`], and [`super::AtRestCipherDeclaration`] validation, canonical member construction, and projection implementations.

use std::collections::BTreeSet;

use super::interface::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
    AtRestCipherDeclarationConstructorParams, AtRestCipherDeclarationError,
    AtRestCipherDeclarationTryNewReturn, AtRestCipherFinalityMode, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestCipherSuiteIdentifier,
    AtRestContextFormDescriptor, AtRestCrashRepetitionPolicy, AtRestCustodyPurpose,
    AtRestInnerDependencyKind, AtRestInputSlotForms, AtRestPlaintextTargetKind,
    AtRestPlanParamsValidationReturn, AtRestSlotRelationRule, DeviceCustodyRole,
    MAX_AT_REST_PLAINTEXT_BYTES, MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES,
    MIN_AT_REST_PLAINTEXT_BYTES,
};

impl AtRestCipherPlanParams {
    /// Validates consistency across `purpose`, `key_binding_mode`, and `device_role`.
    pub fn validate(self) -> AtRestPlanParamsValidationReturn {
        if self.purpose.key_binding_mode() != self.key_binding_mode {
            return Err(
                AtRestCipherDeclarationError::InvalidPlanKeyBindingForPurpose {
                    purpose: self.purpose,
                    key_binding_mode: self.key_binding_mode,
                },
            );
        }
        match self.purpose {
            AtRestCustodyPurpose::HolderKeyring => {
                if self.device_role.is_none() {
                    return Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
                        expected_role: Some(DeviceCustodyRole::Root),
                        actual_role: None,
                    });
                }
            }
            AtRestCustodyPurpose::PairwiseReaderSync => {
                if self.device_role != Some(DeviceCustodyRole::Reader) {
                    return Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
                        expected_role: Some(DeviceCustodyRole::Reader),
                        actual_role: self.device_role,
                    });
                }
            }
            AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot => {
                if self.device_role.is_some() {
                    return Err(AtRestCipherDeclarationError::DeviceRoleMismatch {
                        expected_role: None,
                        actual_role: self.device_role,
                    });
                }
            }
        }
        Ok(self)
    }
}

impl AtRestInputSlotForms {
    /// Projects the [`AtRestCipherOperation`] matching this input-slot envelope variant.
    #[must_use]
    pub const fn operation(self) -> AtRestCipherOperation {
        match self {
            Self::Seal(_) => AtRestCipherOperation::Seal,
            Self::Open(_) => AtRestCipherOperation::Open,
            Self::Erase(_) => AtRestCipherOperation::Erase,
        }
    }

    /// Projects the [`AtRestContextFormDescriptor`] carried on this input-slot envelope.
    #[must_use]
    pub const fn context_form(self) -> AtRestContextFormDescriptor {
        match self {
            Self::Seal(s) => s.context_form,
            Self::Open(o) => o.context_form,
            Self::Erase(e) => e.context_form,
        }
    }
}

impl AtRestCipherDeclaration {
    /// Validates cohesiveness, `MemoryOnly` exclusion (`CR-07`), byte ceilings, slot relations, and finality consistency.
    pub fn try_new(
        params: AtRestCipherDeclarationConstructorParams,
    ) -> AtRestCipherDeclarationTryNewReturn {
        let expected_suite = params.member_identifier.suite();
        if params.supported_suite != expected_suite {
            return Err(AtRestCipherDeclarationError::DeclarationSuiteMismatch {
                member_identifier: params.member_identifier,
                expected_suite,
                actual_suite: params.supported_suite,
            });
        }
        if AtRestCipherOperation::ALL
            .iter()
            .any(|op| !params.accepted_operations.contains(op))
        {
            return Err(AtRestCipherDeclarationError::NonCohesiveDeclaredOperations);
        }
        if params.accepted_context_forms.is_empty() {
            return Err(AtRestCipherDeclarationError::EmptyAcceptedContextForms);
        }
        if params.accepted_plaintext_target_kinds.is_empty() {
            return Err(AtRestCipherDeclarationError::EmptyAcceptedPlaintextTargets);
        }
        for target_kind in &params.accepted_plaintext_target_kinds {
            if target_kind.is_always_memory_only() {
                return Err(
                    AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                        target_kind: *target_kind,
                        material_kind: None,
                    },
                );
            }
        }
        let accepts_pairwise = params
            .accepted_context_forms
            .iter()
            .any(|cf| cf.purpose() == AtRestCustodyPurpose::PairwiseReaderSync);
        let min_required_ceiling = if accepts_pairwise {
            MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
        } else {
            MIN_AT_REST_PLAINTEXT_BYTES
        };
        if params.max_plaintext_bytes < min_required_ceiling
            || params.max_plaintext_bytes > MAX_AT_REST_PLAINTEXT_BYTES
        {
            return Err(
                AtRestCipherDeclarationError::DeclaredPlaintextCeilingOutOfBounds {
                    min_bytes: min_required_ceiling,
                    max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                    actual_bytes: params.max_plaintext_bytes,
                },
            );
        }
        if AtRestSlotRelationRule::ALL
            .iter()
            .any(|rule| !params.required_slot_relations.contains(rule))
        {
            return Err(AtRestCipherDeclarationError::IncompleteRequiredSlotRelations);
        }
        let finality_consistent = if params.performs_irreversible_side_effect {
            params.finality_mode.is_some()
                && (!params.can_refuse_after_irreversible_effect
                    || params.can_raise_runtime_refusal_or_failure)
        } else {
            params.finality_mode.is_none() && !params.can_refuse_after_irreversible_effect
        };
        if !finality_consistent {
            return Err(
                AtRestCipherDeclarationError::InconsistentIrreversibleFinalityDeclaration {
                    performs_irreversible_side_effect: params.performs_irreversible_side_effect,
                    finality_mode: params.finality_mode,
                    can_refuse_after_irreversible_effect: params
                        .can_refuse_after_irreversible_effect,
                },
            );
        }

        Ok(Self {
            member_identifier: params.member_identifier,
            supported_suite: params.supported_suite,
            accepted_operations: params.accepted_operations,
            accepted_context_forms: params.accepted_context_forms,
            accepted_plaintext_target_kinds: params.accepted_plaintext_target_kinds,
            max_plaintext_bytes: params.max_plaintext_bytes,
            required_slot_relations: params.required_slot_relations,
            declared_inner_dependencies: params.declared_inner_dependencies,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            finality_mode: params.finality_mode,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_runtime_refusal_or_failure: params.can_raise_runtime_refusal_or_failure,
            can_refuse_after_irreversible_effect: params.can_refuse_after_irreversible_effect,
        })
    }

    /// Infallibly constructs the canonical validated member declaration for `params.identifier` with zero runtime check or `try_new` delegation.
    #[must_use]
    pub fn canonical_for_member(params: AtRestCanonicalDeclarationParams) -> Self {
        match params.identifier {
            AtRestCipherIdentifier::Aes256Gcm => {
                let accepted_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind> =
                    AtRestPlaintextTargetKind::ALL
                        .into_iter()
                        .filter(|target| !target.is_always_memory_only())
                        .collect();
                Self {
                    member_identifier: params.identifier,
                    supported_suite: params.identifier.suite(),
                    accepted_operations: BTreeSet::from(AtRestCipherOperation::ALL),
                    accepted_context_forms: BTreeSet::from(AtRestContextFormDescriptor::ALL),
                    accepted_plaintext_target_kinds,
                    max_plaintext_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                    required_slot_relations: BTreeSet::from(AtRestSlotRelationRule::ALL),
                    declared_inner_dependencies: BTreeSet::from([
                        AtRestInnerDependencyKind::ProcessEntropy,
                    ]),
                    performs_irreversible_side_effect: false,
                    finality_mode: None,
                    crash_repetition_policy:
                        AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase,
                    can_raise_runtime_refusal_or_failure: true,
                    can_refuse_after_irreversible_effect: false,
                }
            }
        }
    }

    /// Returns the declared [`AtRestCipherIdentifier`].
    #[must_use]
    pub const fn member_identifier(&self) -> AtRestCipherIdentifier {
        self.member_identifier
    }

    /// Returns the supported [`AtRestCipherSuiteIdentifier`].
    #[must_use]
    pub const fn supported_suite(&self) -> AtRestCipherSuiteIdentifier {
        self.supported_suite
    }

    /// Borrows the ordered set of accepted [`AtRestCipherOperation`] variants.
    #[must_use]
    pub const fn accepted_operations(&self) -> &BTreeSet<AtRestCipherOperation> {
        &self.accepted_operations
    }

    /// Borrows the ordered set of accepted [`AtRestContextFormDescriptor`] variants.
    #[must_use]
    pub const fn accepted_context_forms(&self) -> &BTreeSet<AtRestContextFormDescriptor> {
        &self.accepted_context_forms
    }

    /// Borrows the ordered set of accepted [`AtRestPlaintextTargetKind`] variants.
    #[must_use]
    pub const fn accepted_plaintext_target_kinds(&self) -> &BTreeSet<AtRestPlaintextTargetKind> {
        &self.accepted_plaintext_target_kinds
    }

    /// Returns the maximum custody plaintext byte ceiling.
    #[must_use]
    pub const fn max_plaintext_bytes(&self) -> usize {
        self.max_plaintext_bytes
    }

    /// Borrows the ordered set of required [`AtRestSlotRelationRule`] invariants.
    #[must_use]
    pub const fn required_slot_relations(&self) -> &BTreeSet<AtRestSlotRelationRule> {
        &self.required_slot_relations
    }

    /// Borrows the ordered set of declared [`AtRestInnerDependencyKind`] selections.
    #[must_use]
    pub const fn declared_inner_dependencies(&self) -> &BTreeSet<AtRestInnerDependencyKind> {
        &self.declared_inner_dependencies
    }

    /// Reports whether this member itself performs an outside-service irreversible side effect.
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the optional [`AtRestCipherFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> Option<AtRestCipherFinalityMode> {
        self.finality_mode
    }

    /// Returns the declared [`AtRestCrashRepetitionPolicy`].
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> AtRestCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Reports whether runtime value refusals or process-boundary failures can arise after fold admission.
    #[must_use]
    pub const fn can_raise_runtime_refusal_or_failure(&self) -> bool {
        self.can_raise_runtime_refusal_or_failure
    }

    /// Reports whether a refusal can follow this member's own irreversible side effect.
    #[must_use]
    pub const fn can_refuse_after_irreversible_effect(&self) -> bool {
        self.can_refuse_after_irreversible_effect
    }

    /// Reports whether this declaration accepts `context_form`.
    #[must_use]
    pub fn admits_context_form(&self, context_form: AtRestContextFormDescriptor) -> bool {
        self.accepted_context_forms.contains(&context_form)
    }

    /// Reports whether this declaration accepts `target_kind`.
    #[must_use]
    pub fn admits_plaintext_target_kind(&self, target_kind: AtRestPlaintextTargetKind) -> bool {
        self.accepted_plaintext_target_kinds.contains(&target_kind)
    }
}
