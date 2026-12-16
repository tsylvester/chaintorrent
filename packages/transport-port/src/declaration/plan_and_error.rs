//! Constructors, projections, and authority checks for [`TransportStagePlanParams`], [`TransportHolderScope`], and [`TransportDeclaration`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use super::interface::{
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportFinalityProfile,
    TransportIdentifier, TransportLocatorTranslationForm, TransportObjectKind,
    TransportObjectTargetForm, TransportOperationKind, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm,
};
use super::interface_declaration::{
    TransportDeclaration, TransportDeclarationConstructorParams, TransportDeclarationError,
    TransportDeclarationTryNewReturn, TransportHolderScope, TransportHolderScopeConstructorParams,
    TransportHolderScopeTryNewReturn, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParams, TransportStagePlanParamsTryNewReturn,
};

impl TransportStagePlanParams {
    /// Validates peer-dial-policy compatibility against `operation_kind` and constructs [`TransportStagePlanParams`].
    pub fn try_new(
        params: TransportStagePlanParamsConstructorParams,
    ) -> TransportStagePlanParamsTryNewReturn {
        if params.peer_dial_policy == Some(CandidatePeerPolicy::ObservedUnfiltered) {
            return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
        }
        let input_form = match (params.operation_kind, params.peer_dial_policy) {
            (TransportOperationKind::TranslateRootToLocator, Some(_)) => {
                return Err(TransportDeclarationError::PeerDialPolicyForbiddenOnTranslation);
            }
            (TransportOperationKind::TranslateRootToLocator, None) => {
                TransportTransferEnvelopeForm::TranslateRootToLocator {
                    target_form: params.target_form,
                    emitted_locator_kind: params.locator_kind,
                    emitted_swarm_codec_kind: params.swarm_codec_kind,
                }
            }
            (
                op @ (TransportOperationKind::AcquireVerifiedPieces
                | TransportOperationKind::StageVerifiedObjectForSeeding),
                None,
            ) => {
                return Err(
                    TransportDeclarationError::MissingPeerDialPolicyForNetworkOperation {
                        operation_kind: op,
                    },
                );
            }
            (TransportOperationKind::AcquireVerifiedPieces, Some(policy)) => {
                TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                    target_form: params.target_form,
                    accepted_locator_kind: params.locator_kind,
                    swarm_codec_kind: params.swarm_codec_kind,
                    candidate_peer_policy: policy,
                }
            }
            (TransportOperationKind::StageVerifiedObjectForSeeding, Some(policy)) => {
                TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                    target_form: params.target_form,
                    locator_kind: params.locator_kind,
                    swarm_codec_kind: params.swarm_codec_kind,
                    candidate_peer_policy: policy,
                }
            }
        };
        Ok(Self {
            operation_kind: params.operation_kind,
            target_form: params.target_form,
            locator_kind: params.locator_kind,
            swarm_codec_kind: params.swarm_codec_kind,
            peer_dial_policy: params.peer_dial_policy,
            input_form,
        })
    }

    /// Projects the selected [`TransportOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> TransportOperationKind {
        self.operation_kind
    }

    /// Projects the expected [`TransportObjectTargetForm`].
    #[must_use]
    pub const fn target_form(self) -> TransportObjectTargetForm {
        self.target_form
    }

    /// Projects the emitted or accepted [`SwarmLocatorKind`].
    #[must_use]
    pub const fn locator_kind(self) -> SwarmLocatorKind {
        self.locator_kind
    }

    /// Projects the [`SwarmCodecKind`].
    #[must_use]
    pub const fn swarm_codec_kind(self) -> SwarmCodecKind {
        self.swarm_codec_kind
    }

    /// Projects the validated optional [`CandidatePeerPolicy`].
    #[must_use]
    pub const fn peer_dial_policy(self) -> Option<CandidatePeerPolicy> {
        self.peer_dial_policy
    }

    /// Deterministically projects the expected [`TransportTransferEnvelopeForm`].
    #[must_use]
    pub const fn expected_input_form(self) -> TransportTransferEnvelopeForm {
        self.input_form
    }

    /// Deterministically projects the computed [`TransportVerifiedOutputForm`].
    #[must_use]
    pub const fn computed_output_form(self) -> TransportVerifiedOutputForm {
        match self.operation_kind {
            TransportOperationKind::TranslateRootToLocator => {
                TransportVerifiedOutputForm::LocatorTranslation(TransportLocatorTranslationForm {
                    target_form: self.target_form,
                    locator_kind: self.locator_kind,
                    swarm_codec_kind: self.swarm_codec_kind,
                })
            }
            TransportOperationKind::AcquireVerifiedPieces => {
                TransportVerifiedOutputForm::VerifiedPieceBatch {
                    target_form: self.target_form,
                    locator_kind: self.locator_kind,
                    swarm_codec_kind: self.swarm_codec_kind,
                }
            }
            TransportOperationKind::StageVerifiedObjectForSeeding => {
                TransportVerifiedOutputForm::StagedSeedReceipt {
                    target_form: self.target_form,
                    locator_kind: self.locator_kind,
                    swarm_codec_kind: self.swarm_codec_kind,
                }
            }
        }
    }
}

impl TransportHolderScope {
    /// Validates non-empty holder capability sets and bogon-filtered peer-dial-policy consistency and constructs [`TransportHolderScope`].
    pub fn try_new(
        params: TransportHolderScopeConstructorParams,
    ) -> TransportHolderScopeTryNewReturn {
        if params.allowed_operations.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AllowedOperations,
            });
        }
        if params.allowed_object_kinds.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AllowedObjectKinds,
            });
        }
        if params.allowed_locator_kinds.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AllowedLocatorKinds,
            });
        }
        if params
            .allowed_peer_dial_policies
            .contains(&CandidatePeerPolicy::ObservedUnfiltered)
        {
            return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
        }
        let permits_network = params
            .allowed_operations
            .iter()
            .any(|op| op.uses_network_peers());
        if permits_network && params.allowed_peer_dial_policies.is_empty() {
            return Err(
                TransportDeclarationError::PeerDialPoliciesRequiredWhenNetworkOperationsPermitted,
            );
        }
        if !permits_network && !params.allowed_peer_dial_policies.is_empty() {
            return Err(TransportDeclarationError::PeerDialPoliciesForbiddenOnTranslationOnlyScope);
        }
        Ok(Self {
            allowed_operations: params.allowed_operations,
            allowed_object_kinds: params.allowed_object_kinds,
            allowed_locator_kinds: params.allowed_locator_kinds,
            allowed_peer_dial_policies: params.allowed_peer_dial_policies,
        })
    }

    /// Borrows the permitted [`TransportOperationKind`] set.
    #[must_use]
    pub const fn allowed_operations(&self) -> &BTreeSet<TransportOperationKind> {
        &self.allowed_operations
    }

    /// Borrows the permitted [`TransportObjectKind`] set.
    #[must_use]
    pub const fn allowed_object_kinds(&self) -> &BTreeSet<TransportObjectKind> {
        &self.allowed_object_kinds
    }

    /// Borrows the permitted [`SwarmLocatorKind`] set.
    #[must_use]
    pub const fn allowed_locator_kinds(&self) -> &BTreeSet<SwarmLocatorKind> {
        &self.allowed_locator_kinds
    }

    /// Borrows the permitted [`CandidatePeerPolicy`] set.
    #[must_use]
    pub const fn allowed_peer_dial_policies(&self) -> &BTreeSet<CandidatePeerPolicy> {
        &self.allowed_peer_dial_policies
    }

    /// Returns whether `operation_kind` is permitted by this holder scope.
    #[must_use]
    pub fn permits_operation(&self, operation_kind: TransportOperationKind) -> bool {
        self.allowed_operations.contains(&operation_kind)
    }

    /// Returns whether every operation, object kind, locator kind, and peer dial policy in `plan_params` is permitted by this holder scope.
    #[must_use]
    pub fn permits_stage_plan_params(&self, plan_params: TransportStagePlanParams) -> bool {
        let policy_ok = match plan_params.peer_dial_policy() {
            None => !plan_params.operation_kind().uses_network_peers(),
            Some(policy) => self.allowed_peer_dial_policies.contains(&policy),
        };
        self.allowed_operations
            .contains(&plan_params.operation_kind())
            && self
                .allowed_object_kinds
                .contains(&plan_params.target_form().object_kind)
            && self
                .allowed_locator_kinds
                .contains(&plan_params.locator_kind())
            && policy_ok
    }

    /// Verifies that every capability set in `self` is a `BTreeSet::is_subset` of `parent` so holders never widen authority.
    #[must_use]
    pub fn is_narrower_or_equal_to(&self, parent: &Self) -> bool {
        self.allowed_operations
            .is_subset(&parent.allowed_operations)
            && self
                .allowed_object_kinds
                .is_subset(&parent.allowed_object_kinds)
            && self
                .allowed_locator_kinds
                .is_subset(&parent.allowed_locator_kinds)
            && self
                .allowed_peer_dial_policies
                .is_subset(&parent.allowed_peer_dial_policies)
    }
}

impl TransportDeclaration {
    /// Enforces cohesive full-trait operation support, complete cross-slot relation coverage, and non-empty bogon-filtered capability sets and constructs [`TransportDeclaration`].
    pub fn try_new(
        params: TransportDeclarationConstructorParams,
    ) -> TransportDeclarationTryNewReturn {
        if params.supported_operations.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::SupportedOperations,
            });
        }
        if params.accepted_object_kinds.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedObjectKinds,
            });
        }
        if params.accepted_commitment_schemes.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedCommitmentSchemes,
            });
        }
        if params.accepted_locator_kinds.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedLocatorKinds,
            });
        }
        if params.accepted_merkle_codecs.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedMerkleCodecs,
            });
        }
        if params.accepted_swarm_codecs.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedSwarmCodecs,
            });
        }
        if params.accepted_geometry_forms.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedGeometryForms,
            });
        }
        if params.accepted_peer_dial_policies.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::AcceptedPeerDialPolicies,
            });
        }
        if params.required_slot_relations.is_empty() {
            return Err(TransportDeclarationError::EmptyDeclaredCapabilitySet {
                field: TransportCapabilityField::RequiredSlotRelations,
            });
        }
        if params
            .accepted_peer_dial_policies
            .contains(&CandidatePeerPolicy::ObservedUnfiltered)
        {
            return Err(TransportDeclarationError::UnfilteredCandidatePeerPolicyForbidden);
        }
        for op in TransportOperationKind::ALL {
            if !params.supported_operations.contains(&op) {
                return Err(TransportDeclarationError::NonCohesiveOperationSet {
                    missing_operation: op,
                });
            }
        }
        for relation in TransportSlotRelation::ALL {
            if !params.required_slot_relations.contains(&relation) {
                return Err(TransportDeclarationError::IncompleteDeclaredSlotRelations {
                    missing_relation: relation,
                });
            }
        }
        Ok(Self {
            identifier: params.identifier,
            supported_operations: params.supported_operations,
            accepted_object_kinds: params.accepted_object_kinds,
            accepted_commitment_schemes: params.accepted_commitment_schemes,
            accepted_locator_kinds: params.accepted_locator_kinds,
            accepted_merkle_codecs: params.accepted_merkle_codecs,
            accepted_swarm_codecs: params.accepted_swarm_codecs,
            accepted_geometry_forms: params.accepted_geometry_forms,
            accepted_peer_dial_policies: params.accepted_peer_dial_policies,
            required_slot_relations: params.required_slot_relations,
            verification_authority: params.verification_authority,
            finality_profile: params.finality_profile,
            crash_repetition_policy: params.crash_repetition_policy,
            post_admission_refusal_capability: params.post_admission_refusal_capability,
        })
    }

    /// Returns the declared [`TransportIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> TransportIdentifier {
        self.identifier
    }

    /// Borrows the cohesive supported [`TransportOperationKind`] set.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<TransportOperationKind> {
        &self.supported_operations
    }

    /// Borrows the accepted [`TransportObjectKind`] set.
    #[must_use]
    pub const fn accepted_object_kinds(&self) -> &BTreeSet<TransportObjectKind> {
        &self.accepted_object_kinds
    }

    /// Borrows the accepted [`CommitmentSchemeId`] set.
    #[must_use]
    pub const fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Borrows the accepted [`SwarmLocatorKind`] set.
    #[must_use]
    pub const fn accepted_locator_kinds(&self) -> &BTreeSet<SwarmLocatorKind> {
        &self.accepted_locator_kinds
    }

    /// Borrows the accepted [`MerkleCodecKind`] set.
    #[must_use]
    pub const fn accepted_merkle_codecs(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_merkle_codecs
    }

    /// Borrows the accepted [`SwarmCodecKind`] set.
    #[must_use]
    pub const fn accepted_swarm_codecs(&self) -> &BTreeSet<SwarmCodecKind> {
        &self.accepted_swarm_codecs
    }

    /// Borrows the accepted [`PieceGeometryForm`] set.
    #[must_use]
    pub const fn accepted_geometry_forms(&self) -> &BTreeSet<PieceGeometryForm> {
        &self.accepted_geometry_forms
    }

    /// Borrows the accepted [`CandidatePeerPolicy`] set.
    #[must_use]
    pub const fn accepted_peer_dial_policies(&self) -> &BTreeSet<CandidatePeerPolicy> {
        &self.accepted_peer_dial_policies
    }

    /// Borrows the mandatory [`TransportSlotRelation`] set.
    #[must_use]
    pub const fn required_slot_relations(&self) -> &BTreeSet<TransportSlotRelation> {
        &self.required_slot_relations
    }

    /// Returns the declared [`TransportPieceVerificationAuthority`].
    #[must_use]
    pub const fn verification_authority(&self) -> TransportPieceVerificationAuthority {
        self.verification_authority
    }

    /// Returns the declared [`TransportFinalityProfile`].
    #[must_use]
    pub const fn finality_profile(&self) -> TransportFinalityProfile {
        self.finality_profile
    }

    /// Returns the declared [`TransportCrashRepetitionPolicy`].
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> TransportCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Returns the declared [`TransportPostAdmissionRefusalCapability`].
    #[must_use]
    pub const fn post_admission_refusal_capability(
        &self,
    ) -> TransportPostAdmissionRefusalCapability {
        self.post_admission_refusal_capability
    }
}
