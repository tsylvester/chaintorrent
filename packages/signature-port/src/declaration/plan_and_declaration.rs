//! Implementations of [`SignatureStagePlanParams`] and [`SignatureMemberDeclaration`] (`CR-03`, `LC08`, `S40`, `X33`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    DigitalSignatureFormDescriptor, MAX_DECLARED_COMPONENT_EXCLUSIONS, SignatureByteWidthBounds,
    SignatureCollaboratorSet, SignatureContextPolicy, SignatureEffectProfile, SignatureIdentifier,
    SignatureInputSlot, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureReplayBindingKind,
    SignatureSlotRelation, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};
use super::interface_error::SignatureDeclarationError;
use super::interface_products::{
    SignatureMemberDeclaration, SignatureMemberDeclarationParams,
    SignatureMemberDeclarationTryNewReturn, SignatureStagePlanParams,
    SignatureStagePlanParamsInput, SignatureStagePlanParamsTryNewReturn,
};

const fn replay_kind_for_optional_mode(
    mode: Option<ReplayKeyingModeIdentifier>,
) -> SignatureReplayBindingKind {
    match mode {
        None => SignatureReplayBindingKind::LayerScopedNoCounter,
        Some(ReplayKeyingModeIdentifier::IntentCounter) => {
            SignatureReplayBindingKind::ExplicitIntentCounter
        }
        Some(ReplayKeyingModeIdentifier::VoucherIdentifier) => {
            SignatureReplayBindingKind::ExplicitVoucherIdentifier
        }
        Some(ReplayKeyingModeIdentifier::RotationCounter) => {
            SignatureReplayBindingKind::ExplicitRotationCounter
        }
    }
}

impl SignatureStagePlanParams {
    /// Validates context bounds, mandatory layer replay-keying mode, and bounded non-zero `S40` component-exclusion entries (`CR-03`, `S40`, `X33`).
    pub fn try_new(params: SignatureStagePlanParamsInput) -> SignatureStagePlanParamsTryNewReturn {
        let policy_bounds = params.context_policy.context_byte_bounds();
        if params.declared_context_bounds.min_bytes() < policy_bounds.min_bytes() {
            return Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
                context_policy: params.context_policy,
                min_bytes: policy_bounds.min_bytes(),
                max_bytes: policy_bounds.max_bytes(),
                actual_bytes: params.declared_context_bounds.min_bytes(),
            });
        }
        if params.declared_context_bounds.max_bytes() > policy_bounds.max_bytes() {
            return Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
                context_policy: params.context_policy,
                min_bytes: policy_bounds.min_bytes(),
                max_bytes: policy_bounds.max_bytes(),
                actual_bytes: params.declared_context_bounds.max_bytes(),
            });
        }
        let expected_mode = params.layer_role.required_replay_keying_mode();
        if params.required_replay_mode != expected_mode {
            return Err(SignatureDeclarationError::ReplayBindingDisallowedForLayer {
                layer_role: params.layer_role,
                expected_mode,
                actual_kind: replay_kind_for_optional_mode(params.required_replay_mode),
            });
        }
        if params.disallowed_component_commitments.len() > MAX_DECLARED_COMPONENT_EXCLUSIONS {
            return Err(
                SignatureDeclarationError::TooManyDeclaredComponentExclusions {
                    actual_count: params.disallowed_component_commitments.len(),
                    max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
                },
            );
        }
        if params
            .disallowed_component_commitments
            .contains(&[0_u8; BYTES64_IDENTIFIER_BYTES])
        {
            return Err(SignatureDeclarationError::ZeroDeclaredComponentExclusion);
        }
        Ok(Self {
            operation: params.operation,
            layer_role: params.layer_role,
            context_policy: params.context_policy,
            declared_context_bounds: params.declared_context_bounds,
            required_replay_mode: params.required_replay_mode,
            disallowed_component_commitments: params.disallowed_component_commitments,
        })
    }

    /// Returns the stage's [`SignatureOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> SignatureOperationKind {
        self.operation
    }

    /// Returns the stage's [`SignatureLayerRole`].
    #[must_use]
    pub const fn layer_role(&self) -> SignatureLayerRole {
        self.layer_role
    }

    /// Returns the stage's [`SignatureContextPolicy`].
    #[must_use]
    pub const fn context_policy(&self) -> SignatureContextPolicy {
        self.context_policy
    }

    /// Returns the stage's declared domain-context byte-width bounds.
    #[must_use]
    pub const fn declared_context_bounds(&self) -> SignatureByteWidthBounds {
        self.declared_context_bounds
    }

    /// Returns the stage's required explicit replay-keying mode.
    #[must_use]
    pub const fn required_replay_mode(&self) -> Option<ReplayKeyingModeIdentifier> {
        self.required_replay_mode
    }

    /// Borrows the ordered set of excluded `64`-byte composite-component commitments (`S40`).
    #[must_use]
    pub const fn disallowed_component_commitments(
        &self,
    ) -> &BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> {
        &self.disallowed_component_commitments
    }

    /// Returns `true` if `commitment` is excluded from standalone reuse on this stage (`S40`).
    #[must_use]
    pub fn contains_disallowed_component_commitment(
        &self,
        commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    ) -> bool {
        self.disallowed_component_commitments.contains(commitment)
    }
}

impl SignatureMemberDeclaration {
    /// Validates `params` strictly against `params.scheme_id` without matching on `params.member_identifier` (`CR-03`, `LC08`, `S40`, `X33`).
    pub fn try_new(
        params: SignatureMemberDeclarationParams,
    ) -> SignatureMemberDeclarationTryNewReturn {
        let declared_scheme = params.scheme_id;
        let expected_set = SignatureCollaboratorSet::for_scheme(declared_scheme);
        if params.collaborator_set != expected_set {
            return Err(SignatureDeclarationError::CollaboratorSetMismatch {
                declared_scheme,
                expected_set,
                actual_set: params.collaborator_set,
            });
        }
        let expected_isolation = SignatureKeyUsageIsolation::for_scheme(declared_scheme);
        if params.key_usage_isolation != expected_isolation {
            return Err(SignatureDeclarationError::KeyUsageIsolationMismatch {
                expected_isolation,
                actual_isolation: params.key_usage_isolation,
            });
        }
        let expected_authority = declared_scheme.has_pq_rotation_and_migration_authority();
        if params.has_pq_rotation_and_migration_authority != expected_authority {
            return Err(SignatureDeclarationError::PqRotationAuthorityMismatch {
                declared_scheme,
                expected_authority,
                actual_authority: params.has_pq_rotation_and_migration_authority,
            });
        }
        if params.exposes_address_derivation {
            return Err(SignatureDeclarationError::AddressDerivationForbiddenOnSignaturePort);
        }
        if params.exposes_public_key_recovery {
            return Err(SignatureDeclarationError::SubsetPublicKeyRecoveryForbiddenOnSignaturePort);
        }

        if params.accepted_signing_key_forms.is_empty() {
            return Err(SignatureDeclarationError::EmptyAcceptedSlotForms {
                slot: SignatureInputSlot::SigningKey,
            });
        }
        for &form in &params.accepted_signing_key_forms {
            if form.scheme_id() != declared_scheme {
                return Err(
                    SignatureDeclarationError::ForeignSchemeFormInMemberDeclaration {
                        declared_scheme,
                        slot: SignatureInputSlot::SigningKey,
                    },
                );
            }
        }

        if params.accepted_verifying_key_forms.is_empty() {
            return Err(SignatureDeclarationError::EmptyAcceptedSlotForms {
                slot: SignatureInputSlot::VerifyingKey,
            });
        }
        for &form in &params.accepted_verifying_key_forms {
            if form.scheme_id() != declared_scheme {
                return Err(
                    SignatureDeclarationError::ForeignSchemeFormInMemberDeclaration {
                        declared_scheme,
                        slot: SignatureInputSlot::VerifyingKey,
                    },
                );
            }
        }

        if params.accepted_message_forms.is_empty() {
            return Err(SignatureDeclarationError::EmptyAcceptedSlotForms {
                slot: SignatureInputSlot::MessageTranscript,
            });
        }
        for &message_form in &params.accepted_message_forms {
            if !message_form.admits_scheme(declared_scheme) {
                return Err(
                    SignatureDeclarationError::DisallowedMessageFormInMemberDeclaration {
                        declared_scheme,
                        message_form,
                    },
                );
            }
        }

        if params.accepted_signature_forms.is_empty() {
            return Err(SignatureDeclarationError::EmptyAcceptedSlotForms {
                slot: SignatureInputSlot::DigitalSignature,
            });
        }
        for &form in &params.accepted_signature_forms {
            if form.scheme_id() != declared_scheme {
                return Err(
                    SignatureDeclarationError::ForeignSchemeFormInMemberDeclaration {
                        declared_scheme,
                        slot: SignatureInputSlot::DigitalSignature,
                    },
                );
            }
        }

        if params.emitted_signature_form
            != DigitalSignatureFormDescriptor::for_scheme(declared_scheme)
            || params.emitted_verification_form
                != SignatureVerificationFormDescriptor::for_scheme(declared_scheme)
        {
            return Err(SignatureDeclarationError::EmittedFormMismatchForScheme {
                declared_scheme,
            });
        }

        Ok(Self {
            member_identifier: params.member_identifier,
            scheme_id: declared_scheme,
            collaborator_set: params.collaborator_set,
            key_usage_isolation: params.key_usage_isolation,
            has_pq_rotation_and_migration_authority: params.has_pq_rotation_and_migration_authority,
            exposes_address_derivation: false,
            exposes_public_key_recovery: false,
            effect_profile: params.effect_profile,
            slot_relations: BTreeSet::from(SignatureSlotRelation::ALL),
            accepted_signing_key_forms: params.accepted_signing_key_forms,
            accepted_verifying_key_forms: params.accepted_verifying_key_forms,
            accepted_message_forms: params.accepted_message_forms,
            accepted_signature_forms: params.accepted_signature_forms,
            emitted_signature_form: params.emitted_signature_form,
            emitted_verification_form: params.emitted_verification_form,
        })
    }

    /// Returns the declared [`SignatureIdentifier`].
    #[must_use]
    pub const fn member_identifier(&self) -> SignatureIdentifier {
        self.member_identifier
    }

    /// Returns the declared cryptographic [`SignatureSchemeId`].
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        self.scheme_id
    }

    /// Returns the declared [`SignatureCollaboratorSet`].
    #[must_use]
    pub const fn collaborator_set(&self) -> SignatureCollaboratorSet {
        self.collaborator_set
    }

    /// Returns the declared [`SignatureKeyUsageIsolation`] (`S40`).
    #[must_use]
    pub const fn key_usage_isolation(&self) -> SignatureKeyUsageIsolation {
        self.key_usage_isolation
    }

    /// Returns `true` solely when `self.scheme_id() == SignatureSchemeId::MlDsa87` (`X33`).
    #[must_use]
    pub const fn has_pq_rotation_and_migration_authority(&self) -> bool {
        self.has_pq_rotation_and_migration_authority
    }

    /// Always `false` on `signature-port` (`CR-03`).
    #[must_use]
    pub const fn exposes_address_derivation(&self) -> bool {
        self.exposes_address_derivation
    }

    /// Always `false` on `signature-port` (`CR-03`).
    #[must_use]
    pub const fn exposes_public_key_recovery(&self) -> bool {
        self.exposes_public_key_recovery
    }

    /// Returns [`SignatureEffectProfile::PureInProcessTransform`].
    #[must_use]
    pub const fn effect_profile(&self) -> SignatureEffectProfile {
        self.effect_profile
    }

    /// Borrows the complete ordered set of required cross-slot relations (`SignatureSlotRelation::ALL`).
    #[must_use]
    pub const fn slot_relations(&self) -> &BTreeSet<SignatureSlotRelation> {
        &self.slot_relations
    }

    /// Borrows the non-empty ordered set of accepted [`SigningKeyFormDescriptor`] forms.
    #[must_use]
    pub const fn accepted_signing_key_forms(&self) -> &BTreeSet<SigningKeyFormDescriptor> {
        &self.accepted_signing_key_forms
    }

    /// Borrows the non-empty ordered set of accepted [`VerifyingKeyFormDescriptor`] forms.
    #[must_use]
    pub const fn accepted_verifying_key_forms(&self) -> &BTreeSet<VerifyingKeyFormDescriptor> {
        &self.accepted_verifying_key_forms
    }

    /// Borrows the non-empty ordered set of accepted [`SignatureMessageFormDescriptor`] forms.
    #[must_use]
    pub const fn accepted_message_forms(&self) -> &BTreeSet<SignatureMessageFormDescriptor> {
        &self.accepted_message_forms
    }

    /// Borrows the non-empty ordered set of accepted [`DigitalSignatureFormDescriptor`] forms.
    #[must_use]
    pub const fn accepted_signature_forms(&self) -> &BTreeSet<DigitalSignatureFormDescriptor> {
        &self.accepted_signature_forms
    }

    /// Returns the emitted [`DigitalSignatureFormDescriptor`] for `sign`.
    #[must_use]
    pub const fn emitted_signature_form(&self) -> DigitalSignatureFormDescriptor {
        self.emitted_signature_form
    }

    /// Returns the emitted [`SignatureVerificationFormDescriptor`] for `verify`.
    #[must_use]
    pub const fn emitted_verification_form(&self) -> SignatureVerificationFormDescriptor {
        self.emitted_verification_form
    }
}
