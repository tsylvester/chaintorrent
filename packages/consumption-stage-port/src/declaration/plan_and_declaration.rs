//! Validated `ConsumptionStagePlanParams` and static `ConsumptionStageMemberDeclaration` implementations for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleOutboardForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::forms::is_memory_only_decrypt_single_use_form;
use super::interface::{
    AttemptAuthorizationFormDescriptor, ConsumptionCrashRepetition, ConsumptionCrossSlotRelation,
    ConsumptionDeclarationError, ConsumptionEffectClassification, ConsumptionInnerFamilyKind,
    ConsumptionInputSlot, ConsumptionOperationKind, ConsumptionPostAdmissionRefusal,
    ConsumptionStageIdentifier, ConsumptionStageMemberDeclaration,
    ConsumptionStageMemberDeclarationConstructorParams, ConsumptionStageMemberDeclarationReturn,
    ConsumptionStagePlanParams, ConsumptionStagePlanParamsConstructorParams,
    ConsumptionStagePlanParamsReturn, DecryptAndZeroizationFormDescriptor, HardZeroizationPolicy,
    MAX_ATTEMPT_BATCH_SIZE, MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MAX_QUORUM_CONFIGURED_NODES,
    MIN_ATTEMPT_BATCH_SIZE, MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MIN_QUORUM_CONFIGURED_NODES,
    MIN_QUORUM_REQUIRED_AGREEMENTS, PendingSettlementBackoffBounds,
    PieceAcquisitionReceiptFormDescriptor, PreDecapsulationReceiptFormDescriptor, QuorumViewPolicy,
};

const REQUIRED_AUTHORIZE_INNER_FAMILIES: [ConsumptionInnerFamilyKind; 4] = [
    ConsumptionInnerFamilyKind::ChainQuorumRead,
    ConsumptionInnerFamilyKind::ClockFreshness,
    ConsumptionInnerFamilyKind::DeviceSignature,
    ConsumptionInnerFamilyKind::CustodyRead,
];

fn validate_required_slot_sets(
    params: &ConsumptionStageMemberDeclarationConstructorParams,
) -> Result<(), ConsumptionDeclarationError> {
    let slot_checks = [
        (
            params.accepted_hash_card_forms.is_empty(),
            ConsumptionInputSlot::HashCard,
        ),
        (
            params.accepted_statement_forms.is_empty(),
            ConsumptionInputSlot::CompatibilityStatement,
        ),
        (
            params.accepted_release_set_forms.is_empty(),
            ConsumptionInputSlot::ReleaseCompatibilitySet,
        ),
        (
            params.accepted_piece_geometry_forms.is_empty(),
            ConsumptionInputSlot::PieceGeometry,
        ),
        (
            params.accepted_group_index_forms.is_empty(),
            ConsumptionInputSlot::GroupIndex,
        ),
        (
            params.accepted_commitment_schemes.is_empty()
                || params.accepted_disclosure_modes.is_empty(),
            ConsumptionInputSlot::MerkleRoot,
        ),
        (
            (params
                .accepted_disclosure_modes
                .contains(&PlaintextRootDisclosureMode::Public)
                || params
                    .accepted_disclosure_modes
                    .contains(&PlaintextRootDisclosureMode::Keyed))
                && params.accepted_plaintext_outboard_forms.is_empty(),
            ConsumptionInputSlot::PlaintextOutboard,
        ),
        (
            params.accepted_swarm_locator_forms.is_empty(),
            ConsumptionInputSlot::SwarmLocator,
        ),
        (
            params.accepted_credential_forms.is_empty(),
            ConsumptionInputSlot::Credential,
        ),
        (
            params.accepted_envelope_algebras.is_empty(),
            ConsumptionInputSlot::Envelope,
        ),
        (
            params.accepted_wrap_suites.is_empty(),
            ConsumptionInputSlot::SidecarEntry,
        ),
        (
            params.accepted_chain_forms.is_empty()
                || params.accepted_handshake_key_forms.is_empty(),
            ConsumptionInputSlot::AttemptContext,
        ),
        (
            params.accepted_single_use_decrypt_forms.is_empty(),
            ConsumptionInputSlot::SingleUseDecryptInput,
        ),
    ];
    for (is_empty, slot) in slot_checks {
        if is_empty {
            return Err(ConsumptionDeclarationError::EmptyDeclarationSet { slot });
        }
    }
    Ok(())
}

fn validate_plaintext_outboards(
    params: &ConsumptionStageMemberDeclarationConstructorParams,
) -> Result<(), ConsumptionDeclarationError> {
    let mut has_public_outboard = false;
    let mut has_keyed_outboard = false;
    for &form in &params.accepted_plaintext_outboard_forms {
        if form.role() != MerkleObjectRole::Plaintext {
            return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
        }
        let Some(mode) = form.disclosure_mode() else {
            return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
        };
        if !params.accepted_disclosure_modes.contains(&mode) {
            return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
        }
        match form {
            MerkleOutboardForm::PlaintextPublic { .. } => {
                has_public_outboard = true;
            }
            MerkleOutboardForm::PlaintextKeyed { scheme_id, .. } => {
                if !params.accepted_commitment_schemes.contains(&scheme_id) {
                    return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
                }
                has_keyed_outboard = true;
            }
            MerkleOutboardForm::Ciphertext { .. } | MerkleOutboardForm::Sidecar { .. } => {
                return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
            }
        }
    }
    if params
        .accepted_disclosure_modes
        .contains(&PlaintextRootDisclosureMode::Public)
        && !has_public_outboard
    {
        return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
    }
    if params
        .accepted_disclosure_modes
        .contains(&PlaintextRootDisclosureMode::Keyed)
        && !has_keyed_outboard
    {
        return Err(ConsumptionDeclarationError::AcquisitionFormInconsistent);
    }
    Ok(())
}

fn validate_declaration_policy_bounds(
    params: &ConsumptionStageMemberDeclarationConstructorParams,
) -> Result<(), ConsumptionDeclarationError> {
    if params.min_quorum_configured_nodes < MIN_QUORUM_CONFIGURED_NODES
        || params.min_quorum_configured_nodes > MAX_QUORUM_CONFIGURED_NODES
    {
        return Err(ConsumptionDeclarationError::QuorumNodeCountOutOfBounds {
            actual_nodes: params.min_quorum_configured_nodes,
            min_nodes: MIN_QUORUM_CONFIGURED_NODES,
            max_nodes: MAX_QUORUM_CONFIGURED_NODES,
        });
    }
    if params.min_quorum_required_agreements < MIN_QUORUM_REQUIRED_AGREEMENTS
        || params.min_quorum_required_agreements > params.min_quorum_configured_nodes
    {
        return Err(
            ConsumptionDeclarationError::QuorumAgreementCountOutOfBounds {
                actual_agreements: params.min_quorum_required_agreements,
                min_agreements: MIN_QUORUM_REQUIRED_AGREEMENTS,
                configured_nodes: params.min_quorum_configured_nodes,
            },
        );
    }
    if params.max_freshness_window_seconds < MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS
        || params.max_freshness_window_seconds > MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS
    {
        return Err(ConsumptionDeclarationError::FreshnessWindowOutOfBounds {
            window_seconds: params.max_freshness_window_seconds,
            min_seconds: MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        });
    }
    if params.max_pending_settlement_attempts < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
        || params.max_pending_settlement_attempts > MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS
    {
        return Err(ConsumptionDeclarationError::RetryAttemptBoundOutOfBounds {
            actual_attempts: params.max_pending_settlement_attempts,
            min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
            max_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
        });
    }
    if params.max_batch_size < MIN_ATTEMPT_BATCH_SIZE
        || params.max_batch_size > MAX_ATTEMPT_BATCH_SIZE
    {
        return Err(ConsumptionDeclarationError::BatchSizeOutOfBounds {
            actual_size: params.max_batch_size,
            max_size: MAX_ATTEMPT_BATCH_SIZE,
        });
    }
    Ok(())
}

impl ConsumptionStagePlanParams {
    /// Validates batch bounds and cross-form coherence across pre-decapsulation, acquisition, authorization, decrypt, quorum, and `HARD`-tier zeroization descriptors.
    pub fn try_new(
        params: ConsumptionStagePlanParamsConstructorParams,
    ) -> ConsumptionStagePlanParamsReturn {
        if params.max_batch_size < MIN_ATTEMPT_BATCH_SIZE
            || params.max_batch_size > MAX_ATTEMPT_BATCH_SIZE
        {
            return Err(ConsumptionDeclarationError::BatchSizeOutOfBounds {
                actual_size: params.max_batch_size,
                max_size: MAX_ATTEMPT_BATCH_SIZE,
            });
        }
        let coherent = params
            .pre_decapsulation_form
            .sidecar_root_form()
            .scheme_id()
            == Some(params.acquisition_form.commitment_scheme())
            && params
                .pre_decapsulation_form
                .hash_card_form()
                .admits_disclosure_mode(params.acquisition_form.plaintext_disclosure_mode())
            && params
                .pre_decapsulation_form
                .sidecar_entry_form()
                .credential_form()
                == params.decrypt_form.credential_form()
            && params
                .pre_decapsulation_form
                .sidecar_entry_form()
                .wrap_suite()
                == params.decrypt_form.wrapped_key_form().wrap_suite()
            && params
                .pre_decapsulation_form
                .piece_geometry_form()
                .counter_layout()
                == params.decrypt_form.piece_group_key_form().counter_layout()
            && params.pre_decapsulation_form.chain_forms()
                == params.authorization_form.chain_forms()
            && params.authorization_form.min_settlement_tier()
                == params.zeroization_policy.stop_attempts_tier()
            && params
                .authorization_form
                .require_chain_pq_state_and_receipt_proofs()
                == params.quorum_policy.require_chain_pq_proofs()
            && params.decrypt_form.stop_attempts_tier()
                == params.zeroization_policy.stop_attempts_tier();
        if !coherent {
            return Err(ConsumptionDeclarationError::PlanParamsFormInconsistent);
        }
        Ok(Self {
            operation: params.operation,
            pre_decapsulation_form: params.pre_decapsulation_form,
            acquisition_form: params.acquisition_form,
            authorization_form: params.authorization_form,
            decrypt_form: params.decrypt_form,
            quorum_policy: params.quorum_policy,
            pending_settlement_backoff: params.pending_settlement_backoff,
            zeroization_policy: params.zeroization_policy,
            max_batch_size: params.max_batch_size,
        })
    }

    /// Returns the planned consumption-stage operation kind.
    #[must_use]
    pub const fn operation(&self) -> ConsumptionOperationKind {
        self.operation
    }

    /// Returns the pre-decapsulation receipt form descriptor.
    #[must_use]
    pub const fn pre_decapsulation_form(&self) -> PreDecapsulationReceiptFormDescriptor {
        self.pre_decapsulation_form
    }

    /// Returns the piece acquisition receipt form descriptor.
    #[must_use]
    pub const fn acquisition_form(&self) -> PieceAcquisitionReceiptFormDescriptor {
        self.acquisition_form
    }

    /// Returns the attempt authorization form descriptor.
    #[must_use]
    pub const fn authorization_form(&self) -> AttemptAuthorizationFormDescriptor {
        self.authorization_form
    }

    /// Returns the decrypt and zeroization form descriptor.
    #[must_use]
    pub const fn decrypt_form(&self) -> DecryptAndZeroizationFormDescriptor {
        self.decrypt_form
    }

    /// Returns the 2-of-3 quorum view policy.
    #[must_use]
    pub const fn quorum_policy(&self) -> QuorumViewPolicy {
        self.quorum_policy
    }

    /// Returns the `PENDING_SETTLEMENT` exponential-backoff bounds.
    #[must_use]
    pub const fn pending_settlement_backoff(&self) -> PendingSettlementBackoffBounds {
        self.pending_settlement_backoff
    }

    /// Returns the `HARD`-tier zeroization policy.
    #[must_use]
    pub const fn zeroization_policy(&self) -> &HardZeroizationPolicy {
        &self.zeroization_policy
    }

    /// Returns the maximum paginated attempt batch size.
    #[must_use]
    pub const fn max_batch_size(&self) -> u16 {
        self.max_batch_size
    }
}

impl ConsumptionStageMemberDeclaration {
    /// Validates every slot set, metadata set, Option C1 plaintext outboard admission, mandatory `AuthorizeAttempt` inner family, recipient-only algebra, `MemoryOnly` single-use form, and policy ceiling.
    pub fn try_new(
        params: ConsumptionStageMemberDeclarationConstructorParams,
    ) -> ConsumptionStageMemberDeclarationReturn {
        validate_required_slot_sets(&params)?;
        if params.accepted_operations.is_empty()
            || params.required_cross_slot_relations.is_empty()
            || params.fixed_inner_families.is_empty()
        {
            return Err(ConsumptionDeclarationError::EmptyDeclarationMetadata);
        }
        validate_plaintext_outboards(&params)?;
        if params
            .accepted_operations
            .contains(&ConsumptionOperationKind::AuthorizeAttempt)
        {
            for inner_family in REQUIRED_AUTHORIZE_INNER_FAMILIES {
                if !params.fixed_inner_families.contains(&inner_family) {
                    return Err(ConsumptionDeclarationError::MissingRequiredInnerFamily {
                        inner_family,
                    });
                }
            }
        }
        for &algebra in &params.accepted_envelope_algebras {
            if algebra.is_pairwise_device_pairing_algebra() {
                return Err(
                    ConsumptionDeclarationError::PairwiseEnvelopeAlgebraRefused { algebra },
                );
            }
        }
        for &actual_form in &params.accepted_single_use_decrypt_forms {
            if !is_memory_only_decrypt_single_use_form(actual_form) {
                return Err(
                    ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused { actual_form },
                );
            }
        }
        validate_declaration_policy_bounds(&params)?;
        Ok(Self {
            identifier: params.identifier,
            accepted_operations: params.accepted_operations,
            accepted_hash_card_forms: params.accepted_hash_card_forms,
            accepted_statement_forms: params.accepted_statement_forms,
            accepted_release_set_forms: params.accepted_release_set_forms,
            accepted_piece_geometry_forms: params.accepted_piece_geometry_forms,
            accepted_group_index_forms: params.accepted_group_index_forms,
            accepted_commitment_schemes: params.accepted_commitment_schemes,
            accepted_disclosure_modes: params.accepted_disclosure_modes,
            accepted_plaintext_outboard_forms: params.accepted_plaintext_outboard_forms,
            accepted_swarm_locator_forms: params.accepted_swarm_locator_forms,
            accepted_credential_forms: params.accepted_credential_forms,
            accepted_envelope_algebras: params.accepted_envelope_algebras,
            accepted_wrap_suites: params.accepted_wrap_suites,
            accepted_chain_forms: params.accepted_chain_forms,
            accepted_handshake_key_forms: params.accepted_handshake_key_forms,
            accepted_single_use_decrypt_forms: params.accepted_single_use_decrypt_forms,
            required_cross_slot_relations: params.required_cross_slot_relations,
            fixed_inner_families: params.fixed_inner_families,
            effect_classification: params.effect_classification,
            crash_repetition: params.crash_repetition,
            post_admission_refusal: params.post_admission_refusal,
            min_quorum_configured_nodes: params.min_quorum_configured_nodes,
            min_quorum_required_agreements: params.min_quorum_required_agreements,
            max_freshness_window_seconds: params.max_freshness_window_seconds,
            max_pending_settlement_attempts: params.max_pending_settlement_attempts,
            max_batch_size: params.max_batch_size,
        })
    }

    /// Returns the production member identifier (`ReadPath`).
    #[must_use]
    pub const fn identifier(&self) -> ConsumptionStageIdentifier {
        self.identifier
    }

    /// Returns admitted consumption operations.
    #[must_use]
    pub const fn accepted_operations(&self) -> &BTreeSet<ConsumptionOperationKind> {
        &self.accepted_operations
    }

    /// Returns admitted deployment hash-card forms.
    #[must_use]
    pub const fn accepted_hash_card_forms(&self) -> &BTreeSet<DeploymentHashCardFormDescriptor> {
        &self.accepted_hash_card_forms
    }

    /// Returns admitted compatibility-statement forms.
    #[must_use]
    pub const fn accepted_statement_forms(
        &self,
    ) -> &BTreeSet<CompatibilityStatementFormDescriptor> {
        &self.accepted_statement_forms
    }

    /// Returns admitted release compatibility-set forms.
    #[must_use]
    pub const fn accepted_release_set_forms(
        &self,
    ) -> &BTreeSet<ReleaseCompatibilitySetFormDescriptor> {
        &self.accepted_release_set_forms
    }

    /// Returns admitted piece-geometry forms.
    #[must_use]
    pub const fn accepted_piece_geometry_forms(&self) -> &BTreeSet<PieceGeometryForm> {
        &self.accepted_piece_geometry_forms
    }

    /// Returns admitted group-index forms.
    #[must_use]
    pub const fn accepted_group_index_forms(&self) -> &BTreeSet<GroupIndexForm> {
        &self.accepted_group_index_forms
    }

    /// Returns admitted Merkle commitment schemes.
    #[must_use]
    pub const fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Returns admitted Option C1 plaintext disclosure modes.
    #[must_use]
    pub const fn accepted_disclosure_modes(&self) -> &BTreeSet<PlaintextRootDisclosureMode> {
        &self.accepted_disclosure_modes
    }

    /// Returns admitted Option C1 plaintext Bao outboard forms.
    #[must_use]
    pub const fn accepted_plaintext_outboard_forms(&self) -> &BTreeSet<MerkleOutboardForm> {
        &self.accepted_plaintext_outboard_forms
    }

    /// Returns admitted swarm-locator forms.
    #[must_use]
    pub const fn accepted_swarm_locator_forms(&self) -> &BTreeSet<SwarmLocatorForm> {
        &self.accepted_swarm_locator_forms
    }

    /// Returns admitted credential-KEM forms.
    #[must_use]
    pub const fn accepted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        &self.accepted_credential_forms
    }

    /// Returns admitted recipient-only envelope algebras.
    #[must_use]
    pub const fn accepted_envelope_algebras(&self) -> &BTreeSet<EnvelopeAlgebraIdentifier> {
        &self.accepted_envelope_algebras
    }

    /// Returns admitted sidecar wrap suites.
    #[must_use]
    pub const fn accepted_wrap_suites(&self) -> &BTreeSet<SidecarWrapSuiteIdentifier> {
        &self.accepted_wrap_suites
    }

    /// Returns admitted settlement chain-forms profiles.
    #[must_use]
    pub const fn accepted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        &self.accepted_chain_forms
    }

    /// Returns admitted handshake/device key-commitment forms.
    #[must_use]
    pub const fn accepted_handshake_key_forms(
        &self,
    ) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        &self.accepted_handshake_key_forms
    }

    /// Returns admitted `MemoryOnly` single-use decrypt input forms.
    #[must_use]
    pub const fn accepted_single_use_decrypt_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.accepted_single_use_decrypt_forms
    }

    /// Returns mandatory cross-slot security relations.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<ConsumptionCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Returns fixed inner family collaborators.
    #[must_use]
    pub const fn fixed_inner_families(&self) -> &BTreeSet<ConsumptionInnerFamilyKind> {
        &self.fixed_inner_families
    }

    /// Returns the non-irreversible side-effect classification.
    #[must_use]
    pub const fn effect_classification(&self) -> ConsumptionEffectClassification {
        self.effect_classification
    }

    /// Returns the crash-repetition posture.
    #[must_use]
    pub const fn crash_repetition(&self) -> ConsumptionCrashRepetition {
        self.crash_repetition
    }

    /// Returns the post-admission refusal classification.
    #[must_use]
    pub const fn post_admission_refusal(&self) -> ConsumptionPostAdmissionRefusal {
        self.post_admission_refusal
    }

    /// Returns the minimum configured quorum nodes ceiling.
    #[must_use]
    pub const fn min_quorum_configured_nodes(&self) -> u8 {
        self.min_quorum_configured_nodes
    }

    /// Returns the minimum required quorum agreements ceiling.
    #[must_use]
    pub const fn min_quorum_required_agreements(&self) -> u8 {
        self.min_quorum_required_agreements
    }

    /// Returns the maximum freshness window ceiling in seconds.
    #[must_use]
    pub const fn max_freshness_window_seconds(&self) -> u32 {
        self.max_freshness_window_seconds
    }

    /// Returns the maximum pending-settlement retry attempts ceiling.
    #[must_use]
    pub const fn max_pending_settlement_attempts(&self) -> u16 {
        self.max_pending_settlement_attempts
    }

    /// Returns the maximum attempt batch size ceiling.
    #[must_use]
    pub const fn max_batch_size(&self) -> u16 {
        self.max_batch_size
    }

    /// Structurally proves that this read-path stage performs zero irreversible side effects (`false`).
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        match self.effect_classification {
            ConsumptionEffectClassification::NonIrreversibleReadOnly => false,
        }
    }

    /// Structurally proves that no refusal can follow an own irreversible side effect (`false`).
    #[must_use]
    pub const fn refusal_can_follow_own_irreversible_effect(&self) -> bool {
        self.post_admission_refusal
            .can_follow_own_irreversible_effect()
    }
}
