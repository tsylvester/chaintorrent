//! Validated constructor, uniform swarm-locator validation helper, read-only accessors, form projection, and move destructuring for [`RegistrationAndSeedingInput`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, ContentTermsFormDescriptor, ContentTermsProduct, EntitlementId,
    ParameterSetDigest, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, SwarmLocatorForm, SwarmLocatorProduct, SwarmLocatorScope,
};

use crate::declaration::{
    RegistrationAndSeedingInputForm, RegistrationAndSeedingInputFormConstructorParams,
};
use crate::error::{
    FirstFinderStageErrorValidationError, NonEmptyRecoveredSignedIntents,
    NonEmptyRecoveredSignedIntentsConstructorParams,
};

use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::MAX_BOOTSTRAP_SWARM_LOCATORS;
use super::interface_inputs::{
    RegistrationAndSeedingInput, RegistrationAndSeedingInputConstructorParams,
    RegistrationAndSeedingInputParts, RegistrationAndSeedingInputReturn,
};

pub(super) fn validate_uniform_locators(
    locators: &[SwarmLocatorProduct],
    expected_scope: SwarmLocatorScope,
    required_scheme: Option<CommitmentSchemeId>,
) -> Result<SwarmLocatorForm, FirstFinderStagePortValidationError> {
    let Some(first) = locators.first() else {
        return Err(
            FirstFinderStagePortValidationError::SwarmLocatorCollectionOutOfBounds {
                expected_scope,
                actual_count: 0,
                max_count: MAX_BOOTSTRAP_SWARM_LOCATORS,
            },
        );
    };
    if locators.len() > MAX_BOOTSTRAP_SWARM_LOCATORS {
        return Err(
            FirstFinderStagePortValidationError::SwarmLocatorCollectionOutOfBounds {
                expected_scope,
                actual_count: locators.len(),
                max_count: MAX_BOOTSTRAP_SWARM_LOCATORS,
            },
        );
    }
    let first_form = first.form();
    let expected_scheme = required_scheme.unwrap_or_else(|| first_form.scheme_id());
    if first_form.scope() != expected_scope || first_form.scheme_id() != expected_scheme {
        return Err(
            FirstFinderStagePortValidationError::SwarmLocatorScopeOrSchemeDisagreement {
                expected_scope,
                expected_scheme,
                actual_form: first_form,
            },
        );
    }
    for locator in locators {
        let actual_form = locator.form();
        if actual_form.scope() != expected_scope || actual_form.scheme_id() != expected_scheme {
            return Err(
                FirstFinderStagePortValidationError::SwarmLocatorScopeOrSchemeDisagreement {
                    expected_scope,
                    expected_scheme,
                    actual_form,
                },
            );
        }
        if actual_form != first_form {
            return Err(
                FirstFinderStagePortValidationError::SwarmLocatorFormDisagreement {
                    expected_form: first_form,
                    actual_form,
                },
            );
        }
    }
    Ok(first_form)
}

impl RegistrationAndSeedingInput {
    /// Validates and constructs a move-only [`RegistrationAndSeedingInput`] (`FF-03`, `FF-05`, `FF-06`, `FF-07`, `FF-08`).
    pub fn try_new(
        params: RegistrationAndSeedingInputConstructorParams,
    ) -> RegistrationAndSeedingInputReturn {
        let hash_card_form = params.hash_card.form_descriptor();
        if hash_card_form != DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic {
            return Err(FirstFinderStagePortValidationError::NonEscrowHashCard {
                actual_form: hash_card_form,
            });
        }
        let content_terms_form = params.content_terms.form_descriptor();
        if content_terms_form != ContentTermsFormDescriptor::RightsHolder {
            return Err(
                FirstFinderStagePortValidationError::DisallowedEscrowContentTerms {
                    actual_form: content_terms_form,
                },
            );
        }
        let authority_pq_anchor_form = params.authority_pq_anchor.form_descriptor();
        if authority_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
            return Err(
                FirstFinderStagePortValidationError::NonInitialAuthorityPqAnchor {
                    actual_form: authority_pq_anchor_form,
                },
            );
        }

        let signed_intents = NonEmptyRecoveredSignedIntents::try_new(
            NonEmptyRecoveredSignedIntentsConstructorParams {
                signed_intents: params.signed_intents,
            },
        )
        .map_err(|err| FirstFinderStagePortValidationError::ErrorValidation(Box::new(err)))?;
        let expected_namespace = params.caip2_chain_id.namespace();
        let expected_principal_form = params.finder_principal.form_descriptor();
        for intent in signed_intents.as_slice() {
            let actual_namespace = intent.form_descriptor().caip2_namespace();
            let actual_principal_form = intent.form_descriptor().principal_form();
            if actual_namespace != expected_namespace
                || actual_principal_form != expected_principal_form
            {
                return Err(
                    FirstFinderStagePortValidationError::SignedIntentChainOrPrincipalDisagreement {
                        expected_namespace,
                        actual_namespace,
                        expected_principal_form,
                        actual_principal_form,
                    },
                );
            }
        }
        let Some(first_intent) = signed_intents.as_slice().first() else {
            return Err(FirstFinderStagePortValidationError::ErrorValidation(
                Box::new(FirstFinderStageErrorValidationError::EmptyRecoveredSignedIntents),
            ));
        };
        let signed_intent_form = first_intent.form_descriptor();

        let ciphertext_locator_form = validate_uniform_locators(
            &params.ciphertext_locators,
            SwarmLocatorScope::DeploymentCiphertext,
            None,
        )?;
        let expected_scheme = ciphertext_locator_form.scheme_id();
        let sidecar_locator_form = validate_uniform_locators(
            &params.sidecar_locators,
            SwarmLocatorScope::DeploymentSidecar,
            Some(expected_scheme),
        )?;

        if params.initial_candidate_peers.len() > MAX_BOOTSTRAP_SWARM_LOCATORS {
            return Err(
                FirstFinderStagePortValidationError::CandidatePeerCollectionOutOfBounds {
                    actual_count: params.initial_candidate_peers.len(),
                    max_count: MAX_BOOTSTRAP_SWARM_LOCATORS,
                },
            );
        }
        for peer in &params.initial_candidate_peers {
            let actual_scheme = peer.form().scheme_id();
            if actual_scheme != expected_scheme {
                return Err(
                    FirstFinderStagePortValidationError::CandidatePeerSchemeDisagreement {
                        expected_scheme,
                        actual_scheme,
                    },
                );
            }
        }

        let form_descriptor = RegistrationAndSeedingInputForm::try_new(
            RegistrationAndSeedingInputFormConstructorParams {
                authority_posture: hash_card_form.authority_posture(),
                hash_card_form,
                suite_id_form: params.suite_id.form_descriptor(),
                parameter_set_digest_form: params.parameter_set_digest.form_descriptor(),
                principal_form: expected_principal_form,
                entitlement_form: params.self_grant_entitlement.form_descriptor(),
                min_settlement_tier: params.min_settlement_tier,
                content_terms_form,
                handshake_key_commitment_form: params.handshake_key_commitment.form_descriptor(),
                authority_pq_anchor_form,
                signed_intent_form,
                caip2_namespace: expected_namespace,
                ciphertext_locator_form,
                sidecar_locator_form,
                idempotency_scope: params.idempotency_scope,
                outcome_record_version: params.outcome_record_version,
                output_slot_custody_mode: params.output_slot_custody_mode,
            },
        )
        .map_err(|err| FirstFinderStagePortValidationError::Declaration(Box::new(err)))?;

        Ok(Self {
            hash_card: params.hash_card,
            suite_id: params.suite_id,
            parameter_set_digest: params.parameter_set_digest,
            finder_principal: params.finder_principal,
            self_grant_entitlement: params.self_grant_entitlement,
            min_settlement_tier: params.min_settlement_tier,
            content_terms: params.content_terms,
            handshake_key_commitment: params.handshake_key_commitment,
            authority_pq_anchor: params.authority_pq_anchor,
            caip2_chain_id: params.caip2_chain_id,
            signed_intents,
            ciphertext_locators: params.ciphertext_locators,
            sidecar_locators: params.sidecar_locators,
            initial_candidate_peers: params.initial_candidate_peers,
            outcome_record_version: params.outcome_record_version,
            idempotency_scope: params.idempotency_scope,
            output_slot_custody_mode: params.output_slot_custody_mode,
            form_descriptor,
        })
    }

    /// Borrows the public First Finder escrow hash card.
    #[must_use]
    pub const fn hash_card(&self) -> &DeploymentHashCardProduct {
        &self.hash_card
    }

    /// Borrows the compatibility suite identifier.
    #[must_use]
    pub const fn suite_id(&self) -> &CompatibilitySuiteId {
        &self.suite_id
    }

    /// Borrows the parameter-set digest commitment.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }

    /// Borrows the finder principal identifier.
    #[must_use]
    pub const fn finder_principal(&self) -> &PrincipalId {
        &self.finder_principal
    }

    /// Borrows the self-grant entitlement identifier.
    #[must_use]
    pub const fn self_grant_entitlement(&self) -> &EntitlementId {
        &self.self_grant_entitlement
    }

    /// Returns the minimum settlement finality tier.
    #[must_use]
    pub const fn min_settlement_tier(&self) -> SettlementTierIdentifier {
        self.min_settlement_tier
    }

    /// Borrows the rights-holder content terms product.
    #[must_use]
    pub const fn content_terms(&self) -> &ContentTermsProduct {
        &self.content_terms
    }

    /// Borrows the handshake key commitment.
    #[must_use]
    pub const fn handshake_key_commitment(&self) -> &HandshakeKeyCommitment {
        &self.handshake_key_commitment
    }

    /// Borrows the initial `ML-DSA-87` post-quantum authority anchor.
    #[must_use]
    pub const fn authority_pq_anchor(&self) -> &PqKeyCommitment {
        &self.authority_pq_anchor
    }

    /// Borrows the `CAIP-2` chain identifier.
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// Borrows the validated non-empty move-only signed intents.
    #[must_use]
    pub const fn signed_intents(&self) -> &NonEmptyRecoveredSignedIntents {
        &self.signed_intents
    }

    /// Borrows the validated ciphertext swarm locators.
    #[must_use]
    pub fn ciphertext_locators(&self) -> &[SwarmLocatorProduct] {
        self.ciphertext_locators.as_slice()
    }

    /// Borrows the validated sidecar swarm locators.
    #[must_use]
    pub fn sidecar_locators(&self) -> &[SwarmLocatorProduct] {
        self.sidecar_locators.as_slice()
    }

    /// Borrows the validated optional initial candidate peer observations.
    #[must_use]
    pub fn initial_candidate_peers(&self) -> &[CandidatePeerProduct] {
        self.initial_candidate_peers.as_slice()
    }

    /// Returns the durable settlement outcome record version.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns the durable execution idempotency scope.
    #[must_use]
    pub const fn idempotency_scope(&self) -> ExecutionIdempotencyScopeKind {
        self.idempotency_scope
    }

    /// Returns the durable output-slot custody mode.
    #[must_use]
    pub const fn output_slot_custody_mode(&self) -> OutputSlotCustodyMode {
        self.output_slot_custody_mode
    }

    /// Returns the validated [`RegistrationAndSeedingInputForm`] descriptor.
    #[must_use]
    pub const fn form_descriptor(&self) -> RegistrationAndSeedingInputForm {
        self.form_descriptor
    }

    /// Consumes `self` by move and projects all validated fields into [`RegistrationAndSeedingInputParts`].
    #[must_use]
    pub fn into_parts(self) -> RegistrationAndSeedingInputParts {
        RegistrationAndSeedingInputParts {
            hash_card: self.hash_card,
            suite_id: self.suite_id,
            parameter_set_digest: self.parameter_set_digest,
            finder_principal: self.finder_principal,
            self_grant_entitlement: self.self_grant_entitlement,
            min_settlement_tier: self.min_settlement_tier,
            content_terms: self.content_terms,
            handshake_key_commitment: self.handshake_key_commitment,
            authority_pq_anchor: self.authority_pq_anchor,
            caip2_chain_id: self.caip2_chain_id,
            signed_intents: self.signed_intents,
            ciphertext_locators: self.ciphertext_locators,
            sidecar_locators: self.sidecar_locators,
            initial_candidate_peers: self.initial_candidate_peers,
            outcome_record_version: self.outcome_record_version,
            idempotency_scope: self.idempotency_scope,
            output_slot_custody_mode: self.output_slot_custody_mode,
        }
    }
}
