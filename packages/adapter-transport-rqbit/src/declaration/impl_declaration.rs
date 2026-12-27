//! Implementations of [`RqbitInnerHashingSelection`] and [`RqbitTransportDeclaration`]
//! construction, read-only accessors, monotonic authority narrowing, and stage-plan admission
//! for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclaration, HashingOperationKind,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MerkleCodecKind, MerkleObjectRole,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use transport_port::declaration::{
    AdmittedTransportDeclarationParams, AdmittedTransportHolderScopeParams,
    TransportCapabilityField, TransportDeclaration, TransportDialingOperationKind,
    TransportHolderOperationScope, TransportHolderScope, TransportIdentifier, TransportObjectKind,
    TransportOperationKind, TransportPeerDialPolicy, TransportStagePlanParams,
};

use crate::settings::{
    MAX_CALL_DEADLINE_MILLIS, MAX_PEER_CONNECTIONS_PER_OBJECT, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_TOTAL_PEER_CONNECTIONS, MIN_CALL_DEADLINE_MILLIS,
    MIN_PEER_CONNECTIONS_PER_OBJECT, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_TOTAL_PEER_CONNECTIONS,
    RqbitTransportSettings,
};

use super::interface::{
    RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT, RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT,
    RQBIT_ACCEPTED_MERKLE_CODECS_COUNT, RQBIT_ACCEPTED_OBJECT_KINDS_COUNT,
    RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT, RQBIT_ACCEPTED_SWARM_CODECS_COUNT,
    RQBIT_TRANSPORT_CRASH_REPETITION_POLICY, RQBIT_TRANSPORT_FINALITY_PROFILE,
    RQBIT_TRANSPORT_IDENTIFIER, RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL,
    RQBIT_TRANSPORT_VERIFICATION_AUTHORITY, RqbitDeclarationBoundField,
    RqbitInnerHashingCompatibilityReturn, RqbitInnerHashingSelection, RqbitTransportDeclaration,
    RqbitTransportDeclarationConstructorParams, RqbitTransportDeclarationError,
    RqbitTransportDeclarationReturn, RqbitTransportDeclarationScopeKind,
    RqbitTransportInnerFamilyKind, RqbitTransportPlanAdmissionReturn,
};

pub(super) fn build_static_member_declaration() -> TransportDeclaration {
    TransportDeclaration::from_admitted(AdmittedTransportDeclarationParams {
        identifier: RQBIT_TRANSPORT_IDENTIFIER,
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::from([
            TransportObjectKind::HeaderSidecar,
            TransportObjectKind::RootScopedCiphertext,
        ]),
        first_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        additional_commitment_schemes: BTreeSet::from([CommitmentSchemeId::Blake3Bao1k]),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
        first_merkle_codec: MerkleCodecKind::FieldFrame,
        additional_merkle_codecs: BTreeSet::from([MerkleCodecKind::EvmAbi]),
        first_swarm_codec: SwarmCodecKind::FieldFrame,
        additional_swarm_codecs: BTreeSet::from([SwarmCodecKind::EvmAbi]),
        first_geometry_form: PieceGeometryForm::ALL[0],
        additional_geometry_forms: PieceGeometryForm::ALL.into_iter().collect(),
        first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
        additional_peer_dial_policies: BTreeSet::from([
            TransportPeerDialPolicy::GlobalUnicastAdmitted,
        ]),
        verification_authority: RQBIT_TRANSPORT_VERIFICATION_AUTHORITY,
        finality_profile: RQBIT_TRANSPORT_FINALITY_PROFILE,
        crash_repetition_policy: RQBIT_TRANSPORT_CRASH_REPETITION_POLICY,
        post_admission_refusal_capability: RQBIT_TRANSPORT_POST_ADMISSION_REFUSAL,
    })
}

pub(super) fn build_static_full_holder_scope() -> TransportHolderScope {
    TransportHolderScope::from_admitted(AdmittedTransportHolderScopeParams {
        operation_scope: TransportHolderOperationScope::Dialing {
            first_dialing_operation: TransportDialingOperationKind::AcquireVerifiedPieces,
            additional_operations: BTreeSet::from([
                TransportOperationKind::TranslateRootToLocator,
                TransportOperationKind::StageVerifiedObjectForSeeding,
            ]),
            first_peer_dial_policy: TransportPeerDialPolicy::LocalNetworkAdmitted,
            additional_peer_dial_policies: BTreeSet::from([
                TransportPeerDialPolicy::GlobalUnicastAdmitted,
            ]),
        },
        first_object_kind: TransportObjectKind::DeploymentCiphertext,
        additional_object_kinds: BTreeSet::from([
            TransportObjectKind::HeaderSidecar,
            TransportObjectKind::RootScopedCiphertext,
        ]),
        first_locator_kind: SwarmLocatorKind::BitTorrentV1,
        additional_locator_kinds: BTreeSet::new(),
    })
}

impl RqbitInnerHashingSelection {
    /// Constructs the fixed V1 inner `hashing-port` verification selection for
    /// `adapter-transport-rqbit`.
    #[must_use]
    pub fn fixed_v1() -> Self {
        Self {
            inner_family: RqbitTransportInnerFamilyKind::Hashing,
            required_operations: BTreeSet::from([HashingOperationKind::VerifySliceProof]),
            supported_hashing_members: BTreeSet::from(HashingIdentifier::ALL),
            accepted_commitment_schemes: BTreeSet::from(CommitmentSchemeId::ALL),
            accepted_object_roles: BTreeSet::from([
                MerkleObjectRole::Ciphertext,
                MerkleObjectRole::Sidecar,
            ]),
            accepted_merkle_codecs: BTreeSet::from(MerkleCodecKind::ALL),
            min_verified_slice_bytes: MAX_VERIFIED_SLICE_BYTES,
        }
    }

    /// Fixed inner verification family identifier (`RqbitTransportInnerFamilyKind::Hashing`).
    #[must_use]
    pub const fn inner_family(&self) -> RqbitTransportInnerFamilyKind {
        self.inner_family
    }

    /// Required `hashing-port` operation set (`{ HashingOperationKind::VerifySliceProof }`).
    #[must_use]
    pub const fn required_operations(&self) -> &BTreeSet<HashingOperationKind> {
        &self.required_operations
    }

    /// Supported `hashing-port` concrete member set (`{ CtMerkle, Blake3Bao }`).
    #[must_use]
    pub const fn supported_hashing_members(&self) -> &BTreeSet<HashingIdentifier> {
        &self.supported_hashing_members
    }

    /// Accepted verified-streaming commitment schemes (`{ CtMerkle512_4kV1, Blake3Bao1k }`).
    #[must_use]
    pub const fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Accepted Merkle object roles (`{ Ciphertext, Sidecar }`).
    #[must_use]
    pub const fn accepted_object_roles(&self) -> &BTreeSet<MerkleObjectRole> {
        &self.accepted_object_roles
    }

    /// Accepted canonical Merkle wire codecs (`{ FieldFrame, EvmAbi }`).
    #[must_use]
    pub const fn accepted_merkle_codecs(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_merkle_codecs
    }

    /// Minimum required verified slice byte ceiling (`MAX_VERIFIED_SLICE_BYTES`).
    #[must_use]
    pub const fn min_verified_slice_bytes(&self) -> usize {
        self.min_verified_slice_bytes
    }

    /// Verifies that a wired [`HashingMemberDeclaration`] satisfies exact `(identifier,
    /// commitment_scheme_id)` alignment, covers both `Ciphertext` and `Sidecar` roles and both
    /// `FieldFrame` and `EvmAbi` codecs, and supports at least `self.min_verified_slice_bytes`.
    pub fn accepts_hashing_member(
        &self,
        member: &HashingMemberDeclaration,
    ) -> RqbitInnerHashingCompatibilityReturn {
        let scheme_matches = match (member.identifier(), member.commitment_scheme_id()) {
            (HashingIdentifier::CtMerkle, CommitmentSchemeId::CtMerkle512_4kV1)
            | (HashingIdentifier::Blake3Bao, CommitmentSchemeId::Blake3Bao1k) => true,
            (HashingIdentifier::CtMerkle, CommitmentSchemeId::Blake3Bao1k)
            | (HashingIdentifier::Blake3Bao, CommitmentSchemeId::CtMerkle512_4kV1) => false,
        };
        if !scheme_matches {
            return Err(RqbitTransportDeclarationError::HashingSchemeMismatch {
                identifier: member.identifier(),
                commitment_scheme_id: member.commitment_scheme_id(),
            });
        }
        for &required_role in &self.accepted_object_roles {
            if !member.accepted_object_roles().contains(&required_role) {
                return Err(RqbitTransportDeclarationError::HashingRoleMissing {
                    missing_role: required_role,
                });
            }
        }
        for &required_codec in &self.accepted_merkle_codecs {
            if !member.accepted_codec_kinds().contains(&required_codec) {
                return Err(RqbitTransportDeclarationError::HashingCodecMissing {
                    missing_codec: required_codec,
                });
            }
        }
        if member.max_verified_slice_bytes() < self.min_verified_slice_bytes {
            return Err(
                RqbitTransportDeclarationError::HashingSliceCeilingTooSmall {
                    required_min_bytes: self.min_verified_slice_bytes,
                    actual_max_bytes: member.max_verified_slice_bytes(),
                },
            );
        }
        Ok(())
    }
}

impl RqbitTransportDeclaration {
    /// Validates `BitTorrentV1`-only locator admission, full static capability coverage on
    /// `member_declaration`, operational bounds, cross-field ordering, and scope consistency.
    pub fn try_new(
        params: RqbitTransportDeclarationConstructorParams,
    ) -> RqbitTransportDeclarationReturn {
        for &locator_kind in params.member_declaration.accepted_locator_kinds() {
            match locator_kind {
                SwarmLocatorKind::BitTorrentV1 => {}
                SwarmLocatorKind::MerkleStreamNative => {
                    return Err(RqbitTransportDeclarationError::UnsupportedLocatorKind {
                        locator_kind,
                    });
                }
            }
        }
        for &locator_kind in params.holder_scope.allowed_locator_kinds() {
            match locator_kind {
                SwarmLocatorKind::BitTorrentV1 => {}
                SwarmLocatorKind::MerkleStreamNative => {
                    return Err(RqbitTransportDeclarationError::UnsupportedLocatorKind {
                        locator_kind,
                    });
                }
            }
        }
        if params.member_declaration.accepted_object_kinds().len()
            != RQBIT_ACCEPTED_OBJECT_KINDS_COUNT
        {
            return Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedObjectKinds,
            });
        }
        if params
            .member_declaration
            .accepted_commitment_schemes()
            .len()
            != RQBIT_ACCEPTED_COMMITMENT_SCHEMES_COUNT
        {
            return Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
            });
        }
        if params.member_declaration.accepted_merkle_codecs().len()
            != RQBIT_ACCEPTED_MERKLE_CODECS_COUNT
        {
            return Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedMerkleCodecs,
            });
        }
        if params.member_declaration.accepted_swarm_codecs().len()
            != RQBIT_ACCEPTED_SWARM_CODECS_COUNT
        {
            return Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedSwarmCodecs,
            });
        }
        if params.member_declaration.accepted_geometry_forms().len()
            != RQBIT_ACCEPTED_GEOMETRY_FORMS_COUNT
        {
            return Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedGeometryForms,
            });
        }
        if params
            .member_declaration
            .accepted_peer_dial_policies()
            .len()
            != RQBIT_ACCEPTED_PEER_DIAL_POLICIES_COUNT
        {
            return Err(RqbitTransportDeclarationError::IncompleteCapabilitySet {
                capability_field: TransportCapabilityField::AcceptedPeerDialPolicies,
            });
        }

        if params.max_peer_connections_per_object < MIN_PEER_CONNECTIONS_PER_OBJECT {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::PerObjectPeerLimit,
                actual: u64::from(params.max_peer_connections_per_object),
                limit: u64::from(MIN_PEER_CONNECTIONS_PER_OBJECT),
            });
        }
        if params.max_peer_connections_per_object > MAX_PEER_CONNECTIONS_PER_OBJECT {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::PerObjectPeerLimit,
                actual: u64::from(params.max_peer_connections_per_object),
                limit: u64::from(MAX_PEER_CONNECTIONS_PER_OBJECT),
            });
        }
        if params.max_total_peer_connections < MIN_TOTAL_PEER_CONNECTIONS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::TotalPeerLimit,
                actual: u64::from(params.max_total_peer_connections),
                limit: u64::from(MIN_TOTAL_PEER_CONNECTIONS),
            });
        }
        if params.max_total_peer_connections > MAX_TOTAL_PEER_CONNECTIONS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::TotalPeerLimit,
                actual: u64::from(params.max_total_peer_connections),
                limit: u64::from(MAX_TOTAL_PEER_CONNECTIONS),
            });
        }
        if params.max_total_peer_connections < params.max_peer_connections_per_object {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::PeerLimitOrdering,
                actual: u64::from(params.max_total_peer_connections),
                limit: u64::from(params.max_peer_connections_per_object),
            });
        }
        if params.call_deadline_millis < MIN_CALL_DEADLINE_MILLIS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::CallDeadline,
                actual: params.call_deadline_millis,
                limit: MIN_CALL_DEADLINE_MILLIS,
            });
        }
        if params.call_deadline_millis > MAX_CALL_DEADLINE_MILLIS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::CallDeadline,
                actual: params.call_deadline_millis,
                limit: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if params.retry_backoff_ceiling_millis < MIN_RETRY_BACKOFF_CEILING_MILLIS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::RetryBackoffCeiling,
                actual: params.retry_backoff_ceiling_millis,
                limit: MIN_RETRY_BACKOFF_CEILING_MILLIS,
            });
        }
        if params.retry_backoff_ceiling_millis > MAX_RETRY_BACKOFF_CEILING_MILLIS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::RetryBackoffCeiling,
                actual: params.retry_backoff_ceiling_millis,
                limit: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            });
        }
        if params.retry_backoff_ceiling_millis > params.call_deadline_millis {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::BackoffDeadlineOrdering,
                actual: params.retry_backoff_ceiling_millis,
                limit: params.call_deadline_millis,
            });
        }
        if params.max_retry_attempts > MAX_RETRY_ATTEMPTS {
            return Err(RqbitTransportDeclarationError::BoundViolation {
                field: RqbitDeclarationBoundField::RetryAttempts,
                actual: u64::from(params.max_retry_attempts),
                limit: u64::from(MAX_RETRY_ATTEMPTS),
            });
        }

        match params.scope_kind {
            RqbitTransportDeclarationScopeKind::StaticFullCapability => {
                if params.holder_scope != build_static_full_holder_scope()
                    || params.max_peer_connections_per_object != MAX_PEER_CONNECTIONS_PER_OBJECT
                    || params.max_total_peer_connections != MAX_TOTAL_PEER_CONNECTIONS
                    || params.call_deadline_millis != MAX_CALL_DEADLINE_MILLIS
                    || params.retry_backoff_ceiling_millis != MAX_RETRY_BACKOFF_CEILING_MILLIS
                    || params.max_retry_attempts != MAX_RETRY_ATTEMPTS
                {
                    return Err(RqbitTransportDeclarationError::ScopeSettingsMismatch {
                        scope_kind: params.scope_kind,
                    });
                }
            }
            RqbitTransportDeclarationScopeKind::HolderScoped => {}
        }

        Ok(Self {
            scope_kind: params.scope_kind,
            member_declaration: params.member_declaration,
            holder_scope: params.holder_scope,
            inner_hashing_selection: RqbitInnerHashingSelection::fixed_v1(),
            max_peer_connections_per_object: params.max_peer_connections_per_object,
            max_total_peer_connections: params.max_total_peer_connections,
            call_deadline_millis: params.call_deadline_millis,
            retry_backoff_ceiling_millis: params.retry_backoff_ceiling_millis,
            max_retry_attempts: params.max_retry_attempts,
        })
    }

    /// Declaration scope classification (`StaticFullCapability` or `HolderScoped`).
    #[must_use]
    pub const fn scope_kind(&self) -> RqbitTransportDeclarationScopeKind {
        self.scope_kind
    }

    /// Declared transport adapter member identifier (`TransportIdentifier::Rqbit`).
    #[must_use]
    pub const fn member_id(&self) -> TransportIdentifier {
        self.member_declaration.identifier()
    }

    /// Static full-capability [`TransportDeclaration`] for `TransportIdentifier::Rqbit`.
    #[must_use]
    pub const fn member_declaration(&self) -> &TransportDeclaration {
        &self.member_declaration
    }

    /// Holder-scoped least-authority capability envelope.
    #[must_use]
    pub const fn holder_scope(&self) -> &TransportHolderScope {
        &self.holder_scope
    }

    /// Fixed inner `hashing-port` verification selection.
    #[must_use]
    pub const fn inner_hashing_selection(&self) -> &RqbitInnerHashingSelection {
        &self.inner_hashing_selection
    }

    /// Declared inner family set for pre-fold declaration-graph cycle checks
    /// (`{ RqbitTransportInnerFamilyKind::Hashing }`).
    #[must_use]
    pub fn declared_inner_families(&self) -> BTreeSet<RqbitTransportInnerFamilyKind> {
        BTreeSet::from([self.inner_hashing_selection.inner_family()])
    }

    /// Admitted maximum peer connections per swarm object.
    #[must_use]
    pub const fn max_peer_connections_per_object(&self) -> u16 {
        self.max_peer_connections_per_object
    }

    /// Admitted maximum total peer connections across the transport adapter.
    #[must_use]
    pub const fn max_total_peer_connections(&self) -> u16 {
        self.max_total_peer_connections
    }

    /// Admitted process-boundary call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Admitted exponential-backoff retry ceiling in milliseconds.
    #[must_use]
    pub const fn retry_backoff_ceiling_millis(&self) -> u64 {
        self.retry_backoff_ceiling_millis
    }

    /// Admitted maximum bounded retry attempts.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Monotonically narrows this declaration's holder scope and operational bounds to `settings`,
    /// refusing any capability or operational-bound widening.
    pub fn narrow_for_holder_settings(
        &self,
        settings: &RqbitTransportSettings,
    ) -> RqbitTransportDeclarationReturn {
        if !settings
            .holder_scope()
            .is_narrower_or_equal_to(&self.holder_scope)
        {
            return Err(RqbitTransportDeclarationError::HolderScopeWidening);
        }
        if settings.max_peer_connections_per_object() > self.max_peer_connections_per_object {
            return Err(RqbitTransportDeclarationError::OperationalLimitWidening {
                field: RqbitDeclarationBoundField::PerObjectPeerLimit,
                parent_limit: u64::from(self.max_peer_connections_per_object),
                requested_limit: u64::from(settings.max_peer_connections_per_object()),
            });
        }
        if settings.max_total_peer_connections() > self.max_total_peer_connections {
            return Err(RqbitTransportDeclarationError::OperationalLimitWidening {
                field: RqbitDeclarationBoundField::TotalPeerLimit,
                parent_limit: u64::from(self.max_total_peer_connections),
                requested_limit: u64::from(settings.max_total_peer_connections()),
            });
        }
        if settings.call_deadline_millis() > self.call_deadline_millis {
            return Err(RqbitTransportDeclarationError::OperationalLimitWidening {
                field: RqbitDeclarationBoundField::CallDeadline,
                parent_limit: self.call_deadline_millis,
                requested_limit: settings.call_deadline_millis(),
            });
        }
        if settings.retry_backoff_ceiling_millis() > self.retry_backoff_ceiling_millis {
            return Err(RqbitTransportDeclarationError::OperationalLimitWidening {
                field: RqbitDeclarationBoundField::RetryBackoffCeiling,
                parent_limit: self.retry_backoff_ceiling_millis,
                requested_limit: settings.retry_backoff_ceiling_millis(),
            });
        }
        if settings.max_retry_attempts() > self.max_retry_attempts {
            return Err(RqbitTransportDeclarationError::OperationalLimitWidening {
                field: RqbitDeclarationBoundField::RetryAttempts,
                parent_limit: u64::from(self.max_retry_attempts),
                requested_limit: u64::from(settings.max_retry_attempts()),
            });
        }

        Ok(Self {
            scope_kind: RqbitTransportDeclarationScopeKind::HolderScoped,
            member_declaration: self.member_declaration.clone(),
            holder_scope: settings.holder_scope().clone(),
            inner_hashing_selection: self.inner_hashing_selection.clone(),
            max_peer_connections_per_object: settings.max_peer_connections_per_object(),
            max_total_peer_connections: settings.max_total_peer_connections(),
            call_deadline_millis: settings.call_deadline_millis(),
            retry_backoff_ceiling_millis: settings.retry_backoff_ceiling_millis(),
            max_retry_attempts: settings.max_retry_attempts(),
        })
    }

    /// Admits stage [`TransportStagePlanParams`] under `execution_scope` ahead of adapter
    /// construction, refusing irreversible saga scopes, V2-reserved `MerkleStreamNative` locators,
    /// and any plan exceeding `self.holder_scope`.
    pub fn admits_stage_plan_params(
        &self,
        plan_params: &TransportStagePlanParams,
        execution_scope: IdempotencyScopeKind,
    ) -> RqbitTransportPlanAdmissionReturn {
        match execution_scope {
            IdempotencyScopeKind::StageExecution | IdempotencyScopeKind::InnerFamilyCall => {}
            IdempotencyScopeKind::SagaRun
            | IdempotencyScopeKind::SagaCompensation
            | IdempotencyScopeKind::SagaFinalizer => {
                return Err(RqbitTransportDeclarationError::ExecutionScopeDisallowed {
                    execution_scope,
                });
            }
        }
        match plan_params.locator_kind() {
            SwarmLocatorKind::BitTorrentV1 => {}
            SwarmLocatorKind::MerkleStreamNative => {
                return Err(RqbitTransportDeclarationError::PlanLocatorUnsupported {
                    locator_kind: SwarmLocatorKind::MerkleStreamNative,
                });
            }
        }
        if !self.holder_scope.permits_stage_plan_params(*plan_params) {
            return Err(RqbitTransportDeclarationError::PlanScopeRefused {
                operation_kind: plan_params.operation_kind(),
                object_kind: plan_params.target_form().object_kind,
                locator_kind: plan_params.locator_kind(),
                peer_dial_policy: plan_params.peer_dial_policy(),
            });
        }
        Ok(())
    }
}
