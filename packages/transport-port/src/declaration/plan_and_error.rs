//! Constructors, projections, and authority checks for [`TransportStagePlanParams`], [`TransportHolderScope`], and [`TransportDeclaration`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use super::interface::{
    TransportCapabilityField, TransportCrashRepetitionPolicy, TransportDialingOperationKind,
    TransportFinalityProfile, TransportIdentifier, TransportLocatorTranslationForm,
    TransportObjectKind, TransportObjectTargetForm, TransportOperationKind,
    TransportPeerDialPolicy, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm,
};
use super::interface_declaration::{
    AdmittedTransportDeclarationParams, AdmittedTransportHolderScopeParams,
    AdmittedTransportStagePlanParams, InternalUnitReturn, TransportDeclaration,
    TransportDeclarationConstructorParams, TransportDeclarationError,
    TransportDeclarationTryNewReturn, TransportHolderOperationScope, TransportHolderScope,
    TransportHolderScopeConstructorParams, TransportHolderScopeTryNewReturn,
    TransportStageOperationPlan, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParams, TransportStagePlanParamsTryNewReturn,
};

fn ensure_non_empty<T>(set: &BTreeSet<T>, field: TransportCapabilityField) -> InternalUnitReturn {
    if set.is_empty() {
        Err(TransportDeclarationError::EmptyDeclaredCapabilitySet { field })
    } else {
        Ok(())
    }
}

fn build_non_empty_set<T: Ord>(first: T, mut additional: BTreeSet<T>) -> BTreeSet<T> {
    additional.insert(first);
    additional
}

fn build_non_empty_policy_set(
    first: TransportPeerDialPolicy,
    additional: BTreeSet<TransportPeerDialPolicy>,
) -> BTreeSet<CandidatePeerPolicy> {
    let mut policies = BTreeSet::from([first.into_candidate_peer_policy()]);
    for policy in additional {
        policies.insert(policy.into_candidate_peer_policy());
    }
    policies
}

macro_rules! impl_copy_accessors {
    ($($doc:literal => $fn_name:ident($self_ty:ident) -> $ret:ty { $field:ident }),+ $(,)?) => {
        $(
            #[doc = $doc]
            #[must_use]
            pub const fn $fn_name($self_ty: Self) -> $ret {
                $self_ty.$field
            }
        )+
    };
}

macro_rules! impl_ref_accessors {
    ($($doc:literal => $fn_name:ident(&self) -> $ret:ty { &$field:ident }),+ $(,)?) => {
        $(
            #[doc = $doc]
            #[must_use]
            pub const fn $fn_name(&self) -> $ret {
                &self.$field
            }
        )+
    };
}

macro_rules! impl_borrowed_copy_accessors {
    ($($doc:literal => $fn_name:ident(&self) -> $ret:ty { $field:ident }),+ $(,)?) => {
        $(
            #[doc = $doc]
            #[must_use]
            pub const fn $fn_name(&self) -> $ret {
                self.$field
            }
        )+
    };
}

impl TransportStagePlanParams {
    /// Constructs [`TransportStagePlanParams`] infallibly from [`AdmittedTransportStagePlanParams`] by exhaustive mapping with zero runtime checks.
    #[must_use]
    pub const fn from_operation_plan(params: AdmittedTransportStagePlanParams) -> Self {
        let (operation_kind, peer_dial_policy, input_form) = match params.operation_plan {
            TransportStageOperationPlan::TranslateRootToLocator => (
                TransportOperationKind::TranslateRootToLocator,
                None,
                TransportTransferEnvelopeForm::TranslateRootToLocator {
                    target_form: params.target_form,
                    emitted_locator_kind: params.locator_kind,
                    emitted_swarm_codec_kind: params.swarm_codec_kind,
                },
            ),
            TransportStageOperationPlan::Dialing {
                operation_kind,
                peer_dial_policy,
            } => {
                let op = operation_kind.into_operation_kind();
                let policy = peer_dial_policy.into_candidate_peer_policy();
                let form = match operation_kind {
                    TransportDialingOperationKind::AcquireVerifiedPieces => {
                        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                            target_form: params.target_form,
                            accepted_locator_kind: params.locator_kind,
                            swarm_codec_kind: params.swarm_codec_kind,
                            candidate_peer_policy: policy,
                        }
                    }
                    TransportDialingOperationKind::StageVerifiedObjectForSeeding => {
                        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                            target_form: params.target_form,
                            locator_kind: params.locator_kind,
                            swarm_codec_kind: params.swarm_codec_kind,
                            candidate_peer_policy: policy,
                        }
                    }
                };
                (op, Some(policy), form)
            }
        };
        Self {
            operation_kind,
            target_form: params.target_form,
            locator_kind: params.locator_kind,
            swarm_codec_kind: params.swarm_codec_kind,
            peer_dial_policy,
            input_form,
        }
    }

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

    impl_copy_accessors! {
        "Projects the selected [`TransportOperationKind`]." => operation_kind(self) -> TransportOperationKind { operation_kind },
        "Projects the expected [`TransportObjectTargetForm`]." => target_form(self) -> TransportObjectTargetForm { target_form },
        "Projects the emitted or accepted [`SwarmLocatorKind`]." => locator_kind(self) -> SwarmLocatorKind { locator_kind },
        "Projects the [`SwarmCodecKind`]." => swarm_codec_kind(self) -> SwarmCodecKind { swarm_codec_kind },
        "Projects the validated optional [`CandidatePeerPolicy`]." => peer_dial_policy(self) -> Option<CandidatePeerPolicy> { peer_dial_policy },
        "Deterministically projects the expected [`TransportTransferEnvelopeForm`]." => expected_input_form(self) -> TransportTransferEnvelopeForm { input_form },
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
    /// Constructs [`TransportHolderScope`] infallibly from [`AdmittedTransportHolderScopeParams`] by exhaustive mapping with zero runtime checks.
    #[must_use]
    pub fn from_admitted(params: AdmittedTransportHolderScopeParams) -> Self {
        let (allowed_operations, allowed_peer_dial_policies) = match params.operation_scope {
            TransportHolderOperationScope::TranslationOnly => (
                BTreeSet::from([TransportOperationKind::TranslateRootToLocator]),
                BTreeSet::new(),
            ),
            TransportHolderOperationScope::Dialing {
                first_dialing_operation,
                additional_operations,
                first_peer_dial_policy,
                additional_peer_dial_policies,
            } => (
                build_non_empty_set(
                    first_dialing_operation.into_operation_kind(),
                    additional_operations,
                ),
                build_non_empty_policy_set(first_peer_dial_policy, additional_peer_dial_policies),
            ),
        };
        Self {
            allowed_operations,
            allowed_object_kinds: build_non_empty_set(
                params.first_object_kind,
                params.additional_object_kinds,
            ),
            allowed_locator_kinds: build_non_empty_set(
                params.first_locator_kind,
                params.additional_locator_kinds,
            ),
            allowed_peer_dial_policies,
        }
    }

    /// Validates non-empty holder capability sets and bogon-filtered peer-dial-policy consistency and constructs [`TransportHolderScope`].
    pub fn try_new(
        params: TransportHolderScopeConstructorParams,
    ) -> TransportHolderScopeTryNewReturn {
        ensure_non_empty(
            &params.allowed_operations,
            TransportCapabilityField::AllowedOperations,
        )?;
        ensure_non_empty(
            &params.allowed_object_kinds,
            TransportCapabilityField::AllowedObjectKinds,
        )?;
        ensure_non_empty(
            &params.allowed_locator_kinds,
            TransportCapabilityField::AllowedLocatorKinds,
        )?;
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

    impl_ref_accessors! {
        "Borrows the permitted [`TransportOperationKind`] set." => allowed_operations(&self) -> &BTreeSet<TransportOperationKind> { &allowed_operations },
        "Borrows the permitted [`TransportObjectKind`] set." => allowed_object_kinds(&self) -> &BTreeSet<TransportObjectKind> { &allowed_object_kinds },
        "Borrows the permitted [`SwarmLocatorKind`] set." => allowed_locator_kinds(&self) -> &BTreeSet<SwarmLocatorKind> { &allowed_locator_kinds },
        "Borrows the permitted [`CandidatePeerPolicy`] set." => allowed_peer_dial_policies(&self) -> &BTreeSet<CandidatePeerPolicy> { &allowed_peer_dial_policies },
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
    /// Constructs [`TransportDeclaration`] infallibly from [`AdmittedTransportDeclarationParams`] with cohesive operations, mandatory slot relations, and non-empty bogon-filtered capability sets.
    #[must_use]
    pub fn from_admitted(params: AdmittedTransportDeclarationParams) -> Self {
        Self {
            identifier: params.identifier,
            supported_operations: TransportOperationKind::ALL.into_iter().collect(),
            accepted_object_kinds: build_non_empty_set(
                params.first_object_kind,
                params.additional_object_kinds,
            ),
            accepted_commitment_schemes: build_non_empty_set(
                params.first_commitment_scheme,
                params.additional_commitment_schemes,
            ),
            accepted_locator_kinds: build_non_empty_set(
                params.first_locator_kind,
                params.additional_locator_kinds,
            ),
            accepted_merkle_codecs: build_non_empty_set(
                params.first_merkle_codec,
                params.additional_merkle_codecs,
            ),
            accepted_swarm_codecs: build_non_empty_set(
                params.first_swarm_codec,
                params.additional_swarm_codecs,
            ),
            accepted_geometry_forms: build_non_empty_set(
                params.first_geometry_form,
                params.additional_geometry_forms,
            ),
            accepted_peer_dial_policies: build_non_empty_policy_set(
                params.first_peer_dial_policy,
                params.additional_peer_dial_policies,
            ),
            required_slot_relations: TransportSlotRelation::ALL.into_iter().collect(),
            verification_authority: params.verification_authority,
            finality_profile: params.finality_profile,
            crash_repetition_policy: params.crash_repetition_policy,
            post_admission_refusal_capability: params.post_admission_refusal_capability,
        }
    }

    /// Enforces cohesive full-trait operation support, complete cross-slot relation coverage, and non-empty bogon-filtered capability sets and constructs [`TransportDeclaration`].
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-DECLARATION-TRY-NEW-VALID, BRANCH-PLAN-PARAMS-VALID-AND-PROJECTIONS, BRANCH-HOLDER-SCOPE-VALID-AND-CHECKS
    /// // Contract: TransportDeclaration, TransportStagePlanParams, and TransportHolderScope validate cohesive operations, bogon-filtered peer dial policies, and non-widening holder authority.
    /// // Arrange: cohesive capability BTreeSets for TransportIdentifier::Rqbit, AcquireVerifiedPieces stage plan params, and a narrower holder scope.
    /// // Act: construct TransportDeclaration, TransportStagePlanParams, and parent/child TransportHolderScope instances.
    /// // Assert: declaration exposes StreamingMerkleRootOnly authority, child holder scope permits the stage plan params, and child is narrower than parent.
    /// use std::collections::BTreeSet;
    /// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
    /// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
    /// use protocol_products::swarm_locators::{
    ///     CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
    /// };
    /// use transport_port::declaration::{
    ///     TransportCrashRepetitionPolicy, TransportDeclaration,
    ///     TransportDeclarationConstructorParams, TransportDeclarationError,
    ///     TransportFinalityProfile, TransportHolderScope, TransportHolderScopeConstructorParams,
    ///     TransportIdentifier, TransportObjectKind, TransportObjectTargetForm,
    ///     TransportOperationKind, TransportPieceVerificationAuthority,
    ///     TransportPostAdmissionRefusalCapability, TransportSlotRelation, TransportStagePlanParams,
    ///     TransportStagePlanParamsConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let geometry_form = PieceGeometryForm::FieldFrame {
    ///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    ///     extent_width: ExtentWireWidth::SixtyFour,
    /// };
    /// let target_form = TransportObjectTargetForm {
    ///     object_kind: TransportObjectKind::DeploymentCiphertext,
    ///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
    ///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
    ///     geometry_form,
    /// };
    ///
    /// // Act
    /// let declaration = TransportDeclaration::try_new(TransportDeclarationConstructorParams {
    ///     identifier: TransportIdentifier::Rqbit,
    ///     supported_operations: TransportOperationKind::ALL.into_iter().collect(),
    ///     accepted_object_kinds: TransportObjectKind::ALL.into_iter().collect(),
    ///     accepted_commitment_schemes: CommitmentSchemeId::ALL.into_iter().collect(),
    ///     accepted_locator_kinds: [SwarmLocatorKind::BitTorrentV1].into_iter().collect(),
    ///     accepted_merkle_codecs: MerkleCodecKind::ALL.into_iter().collect(),
    ///     accepted_swarm_codecs: SwarmCodecKind::ALL.into_iter().collect(),
    ///     accepted_geometry_forms: BTreeSet::from([geometry_form]),
    ///     accepted_peer_dial_policies: BTreeSet::from([CandidatePeerPolicy::GlobalUnicastAdmitted]),
    ///     required_slot_relations: TransportSlotRelation::ALL.into_iter().collect(),
    ///     verification_authority: TransportPieceVerificationAuthority::StreamingMerkleRootOnly,
    ///     finality_profile: TransportFinalityProfile::NonIrreversible,
    ///     crash_repetition_policy: TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow,
    ///     post_admission_refusal_capability:
    ///         TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure,
    /// })?;
    /// let plan_params = TransportStagePlanParams::try_new(TransportStagePlanParamsConstructorParams {
    ///     operation_kind: TransportOperationKind::AcquireVerifiedPieces,
    ///     target_form,
    ///     locator_kind: SwarmLocatorKind::BitTorrentV1,
    ///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
    ///     peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
    /// })?;
    /// let parent_scope = TransportHolderScope::try_new(TransportHolderScopeConstructorParams {
    ///     allowed_operations: TransportOperationKind::ALL.into_iter().collect(),
    ///     allowed_object_kinds: TransportObjectKind::ALL.into_iter().collect(),
    ///     allowed_locator_kinds: SwarmLocatorKind::ALL.into_iter().collect(),
    ///     allowed_peer_dial_policies: BTreeSet::from([
    ///         CandidatePeerPolicy::LocalNetworkAdmitted,
    ///         CandidatePeerPolicy::GlobalUnicastAdmitted,
    ///     ]),
    /// })?;
    /// let child_scope = TransportHolderScope::try_new(TransportHolderScopeConstructorParams {
    ///     allowed_operations: BTreeSet::from([TransportOperationKind::AcquireVerifiedPieces]),
    ///     allowed_object_kinds: BTreeSet::from([TransportObjectKind::DeploymentCiphertext]),
    ///     allowed_locator_kinds: BTreeSet::from([SwarmLocatorKind::BitTorrentV1]),
    ///     allowed_peer_dial_policies: BTreeSet::from([CandidatePeerPolicy::GlobalUnicastAdmitted]),
    /// })?;
    ///
    /// // Assert
    /// assert_eq!(declaration.identifier(), TransportIdentifier::Rqbit);
    /// assert_eq!(
    ///     declaration.verification_authority(),
    ///     TransportPieceVerificationAuthority::StreamingMerkleRootOnly
    /// );
    /// assert_eq!(
    ///     plan_params.expected_input_form().operation_kind(),
    ///     TransportOperationKind::AcquireVerifiedPieces
    /// );
    /// assert!(child_scope.permits_stage_plan_params(plan_params));
    /// assert!(child_scope.is_narrower_or_equal_to(&parent_scope));
    /// assert!(!parent_scope.is_narrower_or_equal_to(&child_scope));
    /// # Ok::<(), TransportDeclarationError>(())
    /// ```
    pub fn try_new(
        params: TransportDeclarationConstructorParams,
    ) -> TransportDeclarationTryNewReturn {
        ensure_non_empty(
            &params.supported_operations,
            TransportCapabilityField::SupportedOperations,
        )?;
        ensure_non_empty(
            &params.accepted_object_kinds,
            TransportCapabilityField::AcceptedObjectKinds,
        )?;
        ensure_non_empty(
            &params.accepted_commitment_schemes,
            TransportCapabilityField::AcceptedCommitmentSchemes,
        )?;
        ensure_non_empty(
            &params.accepted_locator_kinds,
            TransportCapabilityField::AcceptedLocatorKinds,
        )?;
        ensure_non_empty(
            &params.accepted_merkle_codecs,
            TransportCapabilityField::AcceptedMerkleCodecs,
        )?;
        ensure_non_empty(
            &params.accepted_swarm_codecs,
            TransportCapabilityField::AcceptedSwarmCodecs,
        )?;
        ensure_non_empty(
            &params.accepted_geometry_forms,
            TransportCapabilityField::AcceptedGeometryForms,
        )?;
        ensure_non_empty(
            &params.accepted_peer_dial_policies,
            TransportCapabilityField::AcceptedPeerDialPolicies,
        )?;
        ensure_non_empty(
            &params.required_slot_relations,
            TransportCapabilityField::RequiredSlotRelations,
        )?;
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

    impl_borrowed_copy_accessors! {
        "Returns the declared [`TransportIdentifier`]." => identifier(&self) -> TransportIdentifier { identifier },
        "Returns the declared [`TransportPieceVerificationAuthority`]." => verification_authority(&self) -> TransportPieceVerificationAuthority { verification_authority },
        "Returns the declared [`TransportFinalityProfile`]." => finality_profile(&self) -> TransportFinalityProfile { finality_profile },
        "Returns the declared [`TransportCrashRepetitionPolicy`]." => crash_repetition_policy(&self) -> TransportCrashRepetitionPolicy { crash_repetition_policy },
        "Returns the declared [`TransportPostAdmissionRefusalCapability`]." => post_admission_refusal_capability(&self) -> TransportPostAdmissionRefusalCapability { post_admission_refusal_capability },
    }

    impl_ref_accessors! {
        "Borrows the cohesive supported [`TransportOperationKind`] set." => supported_operations(&self) -> &BTreeSet<TransportOperationKind> { &supported_operations },
        "Borrows the accepted [`TransportObjectKind`] set." => accepted_object_kinds(&self) -> &BTreeSet<TransportObjectKind> { &accepted_object_kinds },
        "Borrows the accepted [`CommitmentSchemeId`] set." => accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> { &accepted_commitment_schemes },
        "Borrows the accepted [`SwarmLocatorKind`] set." => accepted_locator_kinds(&self) -> &BTreeSet<SwarmLocatorKind> { &accepted_locator_kinds },
        "Borrows the accepted [`MerkleCodecKind`] set." => accepted_merkle_codecs(&self) -> &BTreeSet<MerkleCodecKind> { &accepted_merkle_codecs },
        "Borrows the accepted [`SwarmCodecKind`] set." => accepted_swarm_codecs(&self) -> &BTreeSet<SwarmCodecKind> { &accepted_swarm_codecs },
        "Borrows the accepted [`PieceGeometryForm`] set." => accepted_geometry_forms(&self) -> &BTreeSet<PieceGeometryForm> { &accepted_geometry_forms },
        "Borrows the accepted [`CandidatePeerPolicy`] set." => accepted_peer_dial_policies(&self) -> &BTreeSet<CandidatePeerPolicy> { &accepted_peer_dial_policies },
        "Borrows the mandatory [`TransportSlotRelation`] set." => required_slot_relations(&self) -> &BTreeSet<TransportSlotRelation> { &required_slot_relations },
    }
}
