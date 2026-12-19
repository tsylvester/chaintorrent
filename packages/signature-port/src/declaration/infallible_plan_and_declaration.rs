//! Infallible and boundary-validated typed domain-context bounds, component exclusions, [`SignatureStagePlanParams::new`], and [`SignatureMemberDeclaration::new`] implementations (`CR-03@v3`, `LC08`, `S40`, `X33`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    DigitalSignatureFormDescriptor, MAX_DECLARED_COMPONENT_EXCLUSIONS,
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
    SignatureByteWidthBounds, SignatureCollaboratorSet, SignatureContextPolicy,
    SignatureEffectProfile, SignatureExactByteWidthParams, SignatureKeyUsageIsolation,
    SignatureSlotRelation, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};
use super::interface_error::SignatureDeclarationError;
use super::interface_plan_and_forms::{
    CompositeMlDsa65P384SigningKeyForm, CompositeMlDsa87P384SigningKeyForm,
    CompositeP384AcceptedMessageForm, DeclaredComponentExclusions,
    DeclaredComponentExclusionsConstructorParams, DeclaredComponentExclusionsTryNewReturn,
    EcdsaNistAcceptedMessageForm, Ed25519AcceptedMessageForm,
    EmptyDeclaredComponentExclusionsParams, ExactNonEmptyDomainContextBoundsParams,
    FullNonEmptyDomainContextBoundsParams, MlDsa65AcceptedMessageForm, MlDsa65SigningKeyForm,
    MlDsa87AcceptedMessageForm, MlDsa87SigningKeyForm, NonEmptyDomainContextBounds,
    NonEmptyDomainContextBoundsConstructorParams, NonEmptyDomainContextBoundsTryNewReturn,
    Secp256k1AcceptedMessageForm, SignatureContextPolicyBounds,
    SignatureMemberDeclarationFromSchemeParams, SignatureSchemeDeclarationForms,
    SignatureStagePlanParamsFromTypedParams,
};
use super::interface_products::{SignatureMemberDeclaration, SignatureStagePlanParams};

fn build_non_empty_widened_set<T: Copy, W: Ord>(
    primary: T,
    additional: BTreeSet<T>,
    widen: fn(T) -> W,
) -> BTreeSet<W> {
    let mut set = BTreeSet::from([widen(primary)]);
    for item in additional {
        set.insert(widen(item));
    }
    set
}

impl NonEmptyDomainContextBounds {
    /// Constructs full `[1, 255]` non-empty domain-context bounds infallibly with zero runtime checks (`CR-03@v3`).
    #[must_use]
    pub const fn full_policy_range(_params: FullNonEmptyDomainContextBoundsParams) -> Self {
        Self {
            min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
            max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
        }
    }

    /// Constructs single-length `[exact, exact]` non-empty domain-context bounds infallibly from a `NonZeroU8` (`CR-03@v3`).
    #[must_use]
    pub fn exact(params: ExactNonEmptyDomainContextBoundsParams) -> Self {
        let exact = usize::from(params.exact_bytes.get());
        Self {
            min_bytes: exact,
            max_bytes: exact,
        }
    }

    /// Validates `1 <= min_bytes <= max_bytes <= 255` at an unvalidated boundary (`CR-03@v3`).
    pub const fn try_new(
        params: NonEmptyDomainContextBoundsConstructorParams,
    ) -> NonEmptyDomainContextBoundsTryNewReturn {
        if params.min_bytes > params.max_bytes {
            return Err(SignatureDeclarationError::InvalidByteWidthBounds {
                min_bytes: params.min_bytes,
                max_bytes: params.max_bytes,
            });
        }
        if params.min_bytes < MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES {
            return Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
                max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
                actual_bytes: params.min_bytes,
            });
        }
        if params.max_bytes > MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES {
            return Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
                max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
                actual_bytes: params.max_bytes,
            });
        }
        Ok(Self {
            min_bytes: params.min_bytes,
            max_bytes: params.max_bytes,
        })
    }

    /// Returns the inclusive lower domain-context byte-length bound (`>= 1`).
    #[must_use]
    pub const fn min_bytes(self) -> usize {
        self.min_bytes
    }

    /// Returns the inclusive upper domain-context byte-length bound (`<= 255`).
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }

    /// Projects `self` into [`SignatureByteWidthBounds`].
    #[must_use]
    pub const fn into_byte_width_bounds(self) -> SignatureByteWidthBounds {
        SignatureByteWidthBounds {
            min_bytes: self.min_bytes,
            max_bytes: self.max_bytes,
        }
    }
}

impl SignatureContextPolicyBounds {
    /// Projects the [`SignatureContextPolicy`] discriminant of `self`.
    #[must_use]
    pub const fn context_policy(self) -> SignatureContextPolicy {
        match self {
            Self::RequiredNonEmpty { .. } => SignatureContextPolicy::RequiredNonEmpty,
            Self::EmptyExternalStandard => SignatureContextPolicy::EmptyExternalStandard,
        }
    }

    /// Projects `declared_bounds` on `RequiredNonEmpty` and `0..=0` via [`SignatureByteWidthBounds::exact`] on `EmptyExternalStandard`.
    #[must_use]
    pub const fn declared_context_bounds(self) -> SignatureByteWidthBounds {
        match self {
            Self::RequiredNonEmpty { declared_bounds } => declared_bounds.into_byte_width_bounds(),
            Self::EmptyExternalStandard => {
                SignatureByteWidthBounds::exact(SignatureExactByteWidthParams { exact_bytes: 0 })
            }
        }
    }
}

impl DeclaredComponentExclusions {
    /// Constructs an empty [`DeclaredComponentExclusions`] set infallibly with zero runtime checks (`S40`).
    #[must_use]
    pub fn empty(_params: EmptyDeclaredComponentExclusionsParams) -> Self {
        Self {
            commitments: BTreeSet::new(),
        }
    }

    /// Validates `<= MAX_DECLARED_COMPONENT_EXCLUSIONS` non-zero `64`-byte excluded component commitments (`S40`).
    pub fn try_new(
        params: DeclaredComponentExclusionsConstructorParams,
    ) -> DeclaredComponentExclusionsTryNewReturn {
        if params.commitments.len() > MAX_DECLARED_COMPONENT_EXCLUSIONS {
            return Err(
                SignatureDeclarationError::TooManyDeclaredComponentExclusions {
                    actual_count: params.commitments.len(),
                    max_count: MAX_DECLARED_COMPONENT_EXCLUSIONS,
                },
            );
        }
        if params
            .commitments
            .contains(&[0_u8; BYTES64_IDENTIFIER_BYTES])
        {
            return Err(SignatureDeclarationError::ZeroDeclaredComponentExclusion);
        }
        Ok(Self {
            commitments: params.commitments,
        })
    }

    /// Borrows the validated ordered set of excluded `64`-byte component commitments (`S40`).
    #[must_use]
    pub const fn commitments(&self) -> &BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> {
        &self.commitments
    }

    /// Moves out the validated ordered set of excluded `64`-byte component commitments (`S40`).
    #[must_use]
    pub fn into_commitments(self) -> BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.commitments
    }
}

impl SignatureStagePlanParams {
    /// Constructs [`SignatureStagePlanParams`] infallibly from typed bounds and exclusions, deriving `required_replay_mode` directly from `params.layer_role` with zero runtime checks (`CR-03@v3`, `S40`, `X33`).
    #[must_use]
    pub fn new(params: SignatureStagePlanParamsFromTypedParams) -> Self {
        Self {
            operation: params.operation,
            layer_role: params.layer_role,
            context_policy: params.context_policy_bounds.context_policy(),
            declared_context_bounds: params.context_policy_bounds.declared_context_bounds(),
            required_replay_mode: params.layer_role.required_replay_keying_mode(),
            disallowed_component_commitments: params
                .disallowed_component_exclusions
                .into_commitments(),
        }
    }
}

impl SignatureMemberDeclaration {
    /// Constructs [`SignatureMemberDeclaration`] infallibly from [`SignatureMemberDeclarationFromSchemeParams`] without matching on `params.member_identifier` (`CR-03@v3`, `LC08`, `S40`, `X33`).
    #[must_use]
    pub fn new(params: SignatureMemberDeclarationFromSchemeParams) -> Self {
        let scheme_id = params.scheme_forms.scheme_id();
        let (accepted_signing_key_forms, accepted_message_forms) = match params.scheme_forms {
            SignatureSchemeDeclarationForms::MlDsa87 {
                primary_signing_key_form,
                additional_signing_key_forms,
                primary_message_form,
                additional_message_forms,
            } => (
                build_non_empty_widened_set(
                    primary_signing_key_form,
                    additional_signing_key_forms,
                    MlDsa87SigningKeyForm::into_form_descriptor,
                ),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    MlDsa87AcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::MlDsa65 {
                primary_signing_key_form,
                additional_signing_key_forms,
                primary_message_form,
                additional_message_forms,
            } => (
                build_non_empty_widened_set(
                    primary_signing_key_form,
                    additional_signing_key_forms,
                    MlDsa65SigningKeyForm::into_form_descriptor,
                ),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    MlDsa65AcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::CompositeMlDsa87EcdsaP384Sha512 {
                primary_signing_key_form,
                additional_signing_key_forms,
                primary_message_form,
                additional_message_forms,
            } => (
                build_non_empty_widened_set(
                    primary_signing_key_form,
                    additional_signing_key_forms,
                    CompositeMlDsa87P384SigningKeyForm::into_form_descriptor,
                ),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    CompositeP384AcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::CompositeMlDsa65EcdsaP384Sha512 {
                primary_signing_key_form,
                additional_signing_key_forms,
                primary_message_form,
                additional_message_forms,
            } => (
                build_non_empty_widened_set(
                    primary_signing_key_form,
                    additional_signing_key_forms,
                    CompositeMlDsa65P384SigningKeyForm::into_form_descriptor,
                ),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    CompositeP384AcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::Ed25519 {
                primary_message_form,
                additional_message_forms,
            } => (
                BTreeSet::from([SigningKeyFormDescriptor::Ed25519IdentitySeed]),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    Ed25519AcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::Secp256k1 {
                primary_message_form,
                additional_message_forms,
            } => (
                BTreeSet::from([SigningKeyFormDescriptor::Secp256k1IdentityScalar]),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    Secp256k1AcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::EcdsaP256 {
                primary_message_form,
                additional_message_forms,
            } => (
                BTreeSet::from([SigningKeyFormDescriptor::EcdsaP256IdentityScalar]),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    EcdsaNistAcceptedMessageForm::into_form_descriptor,
                ),
            ),
            SignatureSchemeDeclarationForms::EcdsaP384 {
                primary_message_form,
                additional_message_forms,
            } => (
                BTreeSet::from([SigningKeyFormDescriptor::EcdsaP384IdentityScalar]),
                build_non_empty_widened_set(
                    primary_message_form,
                    additional_message_forms,
                    EcdsaNistAcceptedMessageForm::into_form_descriptor,
                ),
            ),
        };
        let emitted_signature_form = DigitalSignatureFormDescriptor::for_scheme(scheme_id);
        Self {
            member_identifier: params.member_identifier,
            scheme_id,
            collaborator_set: SignatureCollaboratorSet::for_scheme(scheme_id),
            key_usage_isolation: SignatureKeyUsageIsolation::for_scheme(scheme_id),
            has_pq_rotation_and_migration_authority: scheme_id
                .has_pq_rotation_and_migration_authority(),
            exposes_address_derivation: false,
            exposes_public_key_recovery: false,
            effect_profile: SignatureEffectProfile::PureInProcessTransform,
            slot_relations: BTreeSet::from(SignatureSlotRelation::ALL),
            accepted_signing_key_forms,
            accepted_verifying_key_forms: BTreeSet::from([VerifyingKeyFormDescriptor::for_scheme(
                scheme_id,
            )]),
            accepted_message_forms,
            accepted_signature_forms: BTreeSet::from([emitted_signature_form]),
            emitted_signature_form,
            emitted_verification_form: SignatureVerificationFormDescriptor::for_scheme(scheme_id),
        }
    }
}
