//! Invariant validation (`EnvelopeMemberDeclaration::try_new`) and typed read accessors for [`EnvelopeMemberDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_TAG_BYTES, EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::interface::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeDeclarationError,
    EnvelopeDeclaredEffect, EnvelopeFinalityMode, EnvelopeIdentifier, EnvelopeMemberDeclaration,
    EnvelopeMemberDeclarationConstructorParams, EnvelopeMemberDeclarationTryNewReturn,
    EnvelopeOperation, EnvelopeOperationSlotDeclaration, MAX_KEY_GENERATION_SEED_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, PairwiseHpkeKemId,
};
use super::interface_declaration_and_error::{InternalOperationArrayReturn, InternalUnitReturn};

const EXPECTED_SEED_MATERIAL_KINDS: [SecretMaterialKind; 2] = [
    SecretMaterialKind::DerivedKeyMaterial,
    SecretMaterialKind::EntropyDraw,
];

fn validate_member_projections(
    params: &EnvelopeMemberDeclarationConstructorParams,
) -> InternalUnitReturn {
    let id = params.identifier;
    if params.envelope_algebra != id.envelope_algebra() {
        return Err(EnvelopeDeclarationError::AlgebraMismatch {
            identifier: id,
            expected_algebra: id.envelope_algebra(),
            actual_algebra: params.envelope_algebra,
        });
    }
    if params.channel_role != id.channel_role() {
        return Err(EnvelopeDeclarationError::ChannelRoleMismatch {
            identifier: id,
            expected_role: id.channel_role(),
            actual_role: params.channel_role,
        });
    }
    if params.capability_choice != id.capability_choice() {
        return Err(EnvelopeDeclarationError::CapabilityChoiceMismatch {
            identifier: id,
            expected_choice: id.capability_choice(),
            actual_choice: params.capability_choice,
        });
    }
    if params.suite_envelope_construction != id.suite_envelope_construction() {
        return Err(EnvelopeDeclarationError::SuiteConstructionMismatch {
            identifier: id,
            expected_construction: id.suite_envelope_construction(),
            actual_construction: params.suite_envelope_construction,
        });
    }
    if params.compatibility_statement_form != id.compatibility_statement_form() {
        return Err(
            EnvelopeDeclarationError::CompatibilityStatementFormMismatch {
                identifier: id,
                expected_form: id.compatibility_statement_form(),
                actual_form: params.compatibility_statement_form,
            },
        );
    }
    if params.pairwise_hpke_kem_id != id.pairwise_hpke_kem_id() {
        return Err(EnvelopeDeclarationError::HpkeKemIdMismatch {
            identifier: id,
            expected_kem_id: id.pairwise_hpke_kem_id(),
            actual_kem_id: params.pairwise_hpke_kem_id,
        });
    }
    if params.did_key_agreement_suite != id.did_key_agreement_suite() {
        return Err(EnvelopeDeclarationError::DidKeyAgreementSuiteMismatch {
            identifier: id,
            expected_suite: id.did_key_agreement_suite(),
            actual_suite: params.did_key_agreement_suite,
        });
    }
    Ok(())
}

fn validate_key_pop_and_custody(
    params: &EnvelopeMemberDeclarationConstructorParams,
) -> InternalUnitReturn {
    let id = params.identifier;
    if params.public_key_form != id.public_key_form()
        || params.secret_key_form != id.secret_key_form()
        || params.pop_statement_form != id.pop_statement_form()
    {
        return Err(EnvelopeDeclarationError::KeyOrPopFormMismatch { identifier: id });
    }
    if params.secret_key_material_kind != id.secret_key_material_kind()
        || params.secret_key_custody_class != id.secret_key_custody_class()
    {
        return Err(EnvelopeDeclarationError::SecretKeyCustodyMismatch {
            identifier: id,
            expected_material_kind: id.secret_key_material_kind(),
            actual_material_kind: params.secret_key_material_kind,
            expected_custody_class: id.secret_key_custody_class(),
            actual_custody_class: params.secret_key_custody_class,
        });
    }
    Ok(())
}

fn validate_seed_and_pairwise_bounds(
    params: &EnvelopeMemberDeclarationConstructorParams,
) -> InternalUnitReturn {
    let id = params.identifier;
    if params
        .accepted_seed_material_kinds
        .contains(&SecretMaterialKind::HolderSeed)
        || params.pairwise_synced_secret_material_kind == Some(SecretMaterialKind::HolderSeed)
    {
        return Err(
            EnvelopeDeclarationError::HolderSeedDisallowedOnEnvelopeChannel { identifier: id },
        );
    }
    if params.accepted_seed_material_kinds != BTreeSet::from(EXPECTED_SEED_MATERIAL_KINDS)
        || params.min_seed_bytes != MIN_KEY_GENERATION_SEED_BYTES
        || params.max_seed_bytes != MAX_KEY_GENERATION_SEED_BYTES
    {
        return Err(EnvelopeDeclarationError::SeedByteBoundsMismatch {
            expected_min_bytes: MIN_KEY_GENERATION_SEED_BYTES,
            expected_max_bytes: MAX_KEY_GENERATION_SEED_BYTES,
            actual_min_bytes: params.min_seed_bytes,
            actual_max_bytes: params.max_seed_bytes,
        });
    }
    let pairwise_bounds_ok = match params.channel_role {
        EnvelopeChannelRole::RecipientDelivery => {
            params.pairwise_synced_secret_material_kind.is_none()
                && params.min_pairwise_plaintext_secrets_bytes == 0
                && params.max_pairwise_plaintext_secrets_bytes == 0
        }
        EnvelopeChannelRole::PairwiseDevicePairing => {
            params.pairwise_synced_secret_material_kind
                == Some(SecretMaterialKind::RecipientEnvelopeSecret)
                && params
                    .min_pairwise_plaintext_secrets_bytes
                    .checked_add(AES_256_GCM_TAG_BYTES)
                    == Some(MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES)
                && params
                    .max_pairwise_plaintext_secrets_bytes
                    .checked_add(AES_256_GCM_TAG_BYTES)
                    == Some(MAX_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES)
        }
    };
    if !pairwise_bounds_ok {
        return Err(EnvelopeDeclarationError::PairwiseSecretsBoundsMismatch {
            identifier: id,
            actual_material_kind: params.pairwise_synced_secret_material_kind,
            actual_min_bytes: params.min_pairwise_plaintext_secrets_bytes,
            actual_max_bytes: params.max_pairwise_plaintext_secrets_bytes,
        });
    }
    Ok(())
}

fn validate_forms_and_collaborators(
    params: &EnvelopeMemberDeclarationConstructorParams,
) -> InternalUnitReturn {
    let id = params.identifier;
    if params.accepted_credential_forms
        != id
            .accepted_credential_forms()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
        || params.accepted_envelope_forms
            != id
                .accepted_envelope_forms()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        || params.accepted_wrap_coins_forms
            != id
                .accepted_wrap_coins_forms()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
        || params.accepted_wrap_commit_modes
            != id
                .accepted_wrap_commit_modes()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
    {
        return Err(EnvelopeDeclarationError::AcceptedFormsMismatch { identifier: id });
    }
    if params.admitted_chain_forms
        != id
            .admitted_chain_forms()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
    {
        return Err(EnvelopeDeclarationError::AdmittedChainFormsMismatch { identifier: id });
    }
    if params.admitted_suite_kdfs
        != id
            .admitted_suite_kdfs()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
    {
        return Err(EnvelopeDeclarationError::AdmittedSuiteKdfMismatch { identifier: id });
    }
    if params.admitted_hash_to_scalars
        != id
            .admitted_hash_to_scalars()
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
    {
        return Err(EnvelopeDeclarationError::AdmittedHashToScalarMismatch { identifier: id });
    }
    Ok(())
}

fn validate_operation_declarations(
    identifier: EnvelopeIdentifier,
    operation_declarations: Vec<EnvelopeOperationSlotDeclaration>,
) -> InternalOperationArrayReturn {
    let expected = identifier.operation_declarations();
    for (idx, expected_decl) in expected.iter().enumerate() {
        if operation_declarations.get(idx) != Some(expected_decl) {
            return Err(EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
                identifier,
                operation: expected_decl.operation,
            });
        }
    }
    if let Some(extra) = operation_declarations.get(expected.len()) {
        return Err(EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
            identifier,
            operation: extra.operation,
        });
    }
    <[EnvelopeOperationSlotDeclaration; 4]>::try_from(operation_declarations).map_err(|_| {
        EnvelopeDeclarationError::OperationSlotOrRelationMismatch {
            identifier,
            operation: EnvelopeOperation::GenerateKeys,
        }
    })
}

fn validate_effect_and_refusal_posture(
    identifier: EnvelopeIdentifier,
    declared_effect: EnvelopeDeclaredEffect,
    crash_repetition_policy: EnvelopeCrashRepetitionPolicy,
    can_raise_post_admission_refusal: bool,
) -> InternalUnitReturn {
    match declared_effect {
        EnvelopeDeclaredEffect::StatelessInProcess => {}
        EnvelopeDeclaredEffect::Irreversible { finality_mode, .. } => {
            return Err(
                EnvelopeDeclarationError::IrreversibleEffectDisallowedForEnvelopeFamily {
                    identifier,
                    finality_mode,
                },
            );
        }
    }
    if crash_repetition_policy != EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded {
        return Err(EnvelopeDeclarationError::CrashRepetitionPolicyMismatch {
            identifier,
            expected_policy: EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded,
            actual_policy: crash_repetition_policy,
        });
    }
    if !can_raise_post_admission_refusal {
        return Err(EnvelopeDeclarationError::PostAdmissionRefusalMustBeDeclared { identifier });
    }
    Ok(())
}

impl EnvelopeMemberDeclaration {
    /// Validates static member projections, custody classes, `HolderSeed` exclusion, seed and checked `AES-256-GCM` pairwise bounds, accepted forms, suite bindings, four-operation slot tables, and stateless effect posture.
    pub fn try_new(
        params: EnvelopeMemberDeclarationConstructorParams,
    ) -> EnvelopeMemberDeclarationTryNewReturn {
        validate_member_projections(&params)?;
        validate_key_pop_and_custody(&params)?;
        validate_seed_and_pairwise_bounds(&params)?;
        validate_forms_and_collaborators(&params)?;
        let operation_declarations =
            validate_operation_declarations(params.identifier, params.operation_declarations)?;
        validate_effect_and_refusal_posture(
            params.identifier,
            params.declared_effect,
            params.crash_repetition_policy,
            params.can_raise_post_admission_refusal,
        )?;
        Ok(Self {
            identifier: params.identifier,
            envelope_algebra: params.envelope_algebra,
            channel_role: params.channel_role,
            capability_choice: params.capability_choice,
            suite_envelope_construction: params.suite_envelope_construction,
            compatibility_statement_form: params.compatibility_statement_form,
            pairwise_hpke_kem_id: params.pairwise_hpke_kem_id,
            did_key_agreement_suite: params.did_key_agreement_suite,
            public_key_form: params.public_key_form,
            secret_key_form: params.secret_key_form,
            secret_key_material_kind: params.secret_key_material_kind,
            secret_key_custody_class: params.secret_key_custody_class,
            pop_statement_form: params.pop_statement_form,
            accepted_seed_material_kinds: params.accepted_seed_material_kinds,
            min_seed_bytes: params.min_seed_bytes,
            max_seed_bytes: params.max_seed_bytes,
            accepted_credential_forms: params.accepted_credential_forms,
            accepted_envelope_forms: params.accepted_envelope_forms,
            accepted_wrap_coins_forms: params.accepted_wrap_coins_forms,
            accepted_wrap_commit_modes: params.accepted_wrap_commit_modes,
            pairwise_synced_secret_material_kind: params.pairwise_synced_secret_material_kind,
            min_pairwise_plaintext_secrets_bytes: params.min_pairwise_plaintext_secrets_bytes,
            max_pairwise_plaintext_secrets_bytes: params.max_pairwise_plaintext_secrets_bytes,
            admitted_chain_forms: params.admitted_chain_forms,
            admitted_suite_kdfs: params.admitted_suite_kdfs,
            admitted_hash_to_scalars: params.admitted_hash_to_scalars,
            operation_declarations,
            declared_effect: params.declared_effect,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
        })
    }

    /// Returns the validated [`EnvelopeIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> EnvelopeIdentifier {
        self.identifier
    }

    /// Returns the validated [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Returns the validated [`EnvelopeChannelRole`].
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        self.channel_role
    }

    /// Returns the validated recipient [`AlgebraicCapabilityChoice`], or `None` on `Q17g` pairwise members.
    #[must_use]
    pub const fn capability_choice(&self) -> Option<AlgebraicCapabilityChoice> {
        self.capability_choice
    }

    /// Returns the validated [`SuiteEnvelopeConstructionIdentifier`], or `None` on `Q17g` pairwise members.
    #[must_use]
    pub const fn suite_envelope_construction(&self) -> Option<SuiteEnvelopeConstructionIdentifier> {
        self.suite_envelope_construction
    }

    /// Returns the validated [`CompatibilityStatementFormDescriptor`], or `None` on `Q17g` pairwise members.
    #[must_use]
    pub const fn compatibility_statement_form(
        &self,
    ) -> Option<CompatibilityStatementFormDescriptor> {
        self.compatibility_statement_form
    }

    /// Returns the validated [`PairwiseHpkeKemId`] on `Q17g` pairwise members, or `None` on recipient members.
    #[must_use]
    pub const fn pairwise_hpke_kem_id(&self) -> Option<PairwiseHpkeKemId> {
        self.pairwise_hpke_kem_id
    }

    /// Returns the validated [`DidKeyAgreementSuiteIdentifier`], or `None` on classical `ElGamal`.
    #[must_use]
    pub const fn did_key_agreement_suite(&self) -> Option<DidKeyAgreementSuiteIdentifier> {
        self.did_key_agreement_suite
    }

    /// Returns the validated [`EnvelopePublicKeyFormDescriptor`].
    #[must_use]
    pub const fn public_key_form(&self) -> EnvelopePublicKeyFormDescriptor {
        self.public_key_form
    }

    /// Returns the validated [`EnvelopeSecretKeyFormDescriptor`].
    #[must_use]
    pub const fn secret_key_form(&self) -> EnvelopeSecretKeyFormDescriptor {
        self.secret_key_form
    }

    /// Returns the validated secret-key [`SecretMaterialKind`].
    #[must_use]
    pub const fn secret_key_material_kind(&self) -> SecretMaterialKind {
        self.secret_key_material_kind
    }

    /// Returns the validated secret-key [`SecretCustodyClass`].
    #[must_use]
    pub const fn secret_key_custody_class(&self) -> SecretCustodyClass {
        self.secret_key_custody_class
    }

    /// Returns the validated [`PopStatementFormDescriptor`].
    #[must_use]
    pub const fn pop_statement_form(&self) -> PopStatementFormDescriptor {
        self.pop_statement_form
    }

    /// Borrows the validated key-generation seed [`SecretMaterialKind`] set.
    #[must_use]
    pub const fn accepted_seed_material_kinds(&self) -> &BTreeSet<SecretMaterialKind> {
        &self.accepted_seed_material_kinds
    }

    /// Returns the validated inclusive minimum key-generation seed byte length (`32`).
    #[must_use]
    pub const fn min_seed_bytes(&self) -> usize {
        self.min_seed_bytes
    }

    /// Returns the validated inclusive maximum key-generation seed byte length (`64`).
    #[must_use]
    pub const fn max_seed_bytes(&self) -> usize {
        self.max_seed_bytes
    }

    /// Borrows the validated accepted [`CredentialForm`] set.
    #[must_use]
    pub const fn accepted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        &self.accepted_credential_forms
    }

    /// Borrows the validated accepted [`EnvelopeProductFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_envelope_forms(&self) -> &BTreeSet<EnvelopeProductFormDescriptor> {
        &self.accepted_envelope_forms
    }

    /// Borrows the validated accepted [`WrapCoinsFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_wrap_coins_forms(&self) -> &BTreeSet<WrapCoinsFormDescriptor> {
        &self.accepted_wrap_coins_forms
    }

    /// Borrows the validated accepted [`SingleUseCommitMode`] set.
    #[must_use]
    pub const fn accepted_wrap_commit_modes(&self) -> &BTreeSet<SingleUseCommitMode> {
        &self.accepted_wrap_commit_modes
    }

    /// Returns the validated `Q17g` pairwise synced secret [`SecretMaterialKind`], or `None` on recipient members.
    #[must_use]
    pub const fn pairwise_synced_secret_material_kind(&self) -> Option<SecretMaterialKind> {
        self.pairwise_synced_secret_material_kind
    }

    /// Returns the validated inclusive minimum `Q17g` pairwise plaintext `envelope_secrets` byte length.
    #[must_use]
    pub const fn min_pairwise_plaintext_secrets_bytes(&self) -> usize {
        self.min_pairwise_plaintext_secrets_bytes
    }

    /// Returns the validated inclusive maximum `Q17g` pairwise plaintext `envelope_secrets` byte length.
    #[must_use]
    pub const fn max_pairwise_plaintext_secrets_bytes(&self) -> usize {
        self.max_pairwise_plaintext_secrets_bytes
    }

    /// Borrows the validated admitted [`SuiteChainFormsIdentifier`] set.
    #[must_use]
    pub const fn admitted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        &self.admitted_chain_forms
    }

    /// Borrows the validated admitted [`SuiteKdfIdentifier`] set.
    #[must_use]
    pub const fn admitted_suite_kdfs(&self) -> &BTreeSet<SuiteKdfIdentifier> {
        &self.admitted_suite_kdfs
    }

    /// Borrows the validated admitted [`SuiteHashToScalarIdentifier`] set.
    #[must_use]
    pub const fn admitted_hash_to_scalars(&self) -> &BTreeSet<SuiteHashToScalarIdentifier> {
        &self.admitted_hash_to_scalars
    }

    /// Borrows the validated four-operation [`EnvelopeOperationSlotDeclaration`] slice.
    #[must_use]
    pub const fn operation_declarations(&self) -> &[EnvelopeOperationSlotDeclaration] {
        &self.operation_declarations
    }

    /// Performs an exhaustive four-operation lookup over [`EnvelopeOperation`] without heap allocation.
    #[must_use]
    pub const fn operation_declaration(
        &self,
        operation: EnvelopeOperation,
    ) -> &EnvelopeOperationSlotDeclaration {
        let [generate_keys, verify_pop, wrap, unwrap] = &self.operation_declarations;
        match operation {
            EnvelopeOperation::GenerateKeys => generate_keys,
            EnvelopeOperation::VerifyPop => verify_pop,
            EnvelopeOperation::Wrap => wrap,
            EnvelopeOperation::Unwrap => unwrap,
        }
    }

    /// Returns the validated [`EnvelopeDeclaredEffect`].
    #[must_use]
    pub const fn declared_effect(&self) -> EnvelopeDeclaredEffect {
        self.declared_effect
    }

    /// Returns the validated [`EnvelopeCrashRepetitionPolicy`].
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> EnvelopeCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Reports whether runtime post-admission `ValueRefusal` outcomes can occur (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Delegates irreversible-effect detection to [`EnvelopeDeclaredEffect::performs_irreversible_effect`].
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.declared_effect.performs_irreversible_effect()
    }

    /// Delegates finality-mode projection to [`EnvelopeDeclaredEffect::finality_mode`].
    #[must_use]
    pub const fn finality_mode(&self) -> Option<EnvelopeFinalityMode> {
        self.declared_effect.finality_mode()
    }

    /// Delegates post-effect refusal projection to [`EnvelopeDeclaredEffect::refusal_can_follow_own_effect`].
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.declared_effect.refusal_can_follow_own_effect()
    }
}
