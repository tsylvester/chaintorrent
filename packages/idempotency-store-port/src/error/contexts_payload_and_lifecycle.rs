//! Deduplication descriptor projection, key-payload mismatch, record-not-found, and record-not-settled refusal context implementations for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, ServiceDeduplicationIdentity,
};

use super::interface::{
    DeduplicationConflictProjection, DeduplicationDescriptorSummary,
    IdempotencyStoreErrorBuildReason, KeyPayloadMismatchContext,
    KeyPayloadMismatchContextConstructorParams, KeyPayloadMismatchContextReturn,
    KeyPayloadMismatchFromWitnessParams, RecordNotFoundContext,
    RecordNotFoundContextConstructorParams, RecordNotFoundContextReturn,
    RecordNotFoundFromKeyParams, RecordNotSettledContext, RecordNotSettledContextConstructorParams,
    RecordNotSettledContextReturn, RecordNotSettledFromStageLeaseParams,
};

impl DeduplicationDescriptorSummary {
    /// Summarizes a [`ServiceDeduplicationIdentity`] exclusively into closed identifiers and form descriptors without exposing raw principal bytes or host resource labels.
    #[must_use]
    pub fn from_identity(identity: &ServiceDeduplicationIdentity) -> Self {
        let deduplication_form = identity.form_descriptor();
        let replay_keying_mode = identity.replay_keying_mode();
        match identity {
            ServiceDeduplicationIdentity::ChainIntent {
                chain_id,
                acting_principal,
                ..
            } => Self {
                deduplication_form,
                replay_keying_mode,
                caip2_namespace: Some(chain_id.namespace()),
                principal_form: Some(acting_principal.form_descriptor()),
                deployment_id_form: None,
                minimum_settlement_tier: None,
                pq_commitment_form: None,
                rotation_signer_scheme: None,
                commitment_scheme: None,
            },
            ServiceDeduplicationIdentity::ClaimVoucher { chain_id, .. } => Self {
                deduplication_form,
                replay_keying_mode,
                caip2_namespace: Some(chain_id.namespace()),
                principal_form: None,
                deployment_id_form: None,
                minimum_settlement_tier: None,
                pq_commitment_form: None,
                rotation_signer_scheme: None,
                commitment_scheme: None,
            },
            ServiceDeduplicationIdentity::KeyRotation {
                acting_principal,
                pq_commitment_form,
                signer_scheme,
                ..
            } => Self {
                deduplication_form,
                replay_keying_mode,
                caip2_namespace: None,
                principal_form: Some(acting_principal.form_descriptor()),
                deployment_id_form: None,
                minimum_settlement_tier: None,
                pq_commitment_form: Some(*pq_commitment_form),
                rotation_signer_scheme: Some(*signer_scheme),
                commitment_scheme: None,
            },
            ServiceDeduplicationIdentity::RegistryDeployment {
                deployment_id,
                minimum_tier,
                ..
            } => Self {
                deduplication_form,
                replay_keying_mode,
                caip2_namespace: None,
                principal_form: None,
                deployment_id_form: Some(deployment_id.form_descriptor()),
                minimum_settlement_tier: Some(*minimum_tier),
                pq_commitment_form: None,
                rotation_signer_scheme: None,
                commitment_scheme: None,
            },
            ServiceDeduplicationIdentity::MerkleArtifact { artifact_root } => Self {
                deduplication_form,
                replay_keying_mode,
                caip2_namespace: None,
                principal_form: None,
                deployment_id_form: None,
                minimum_settlement_tier: None,
                pq_commitment_form: None,
                rotation_signer_scheme: None,
                commitment_scheme: Some(artifact_root.scheme_id()),
            },
            ServiceDeduplicationIdentity::HostResource { .. } => Self {
                deduplication_form,
                replay_keying_mode,
                caip2_namespace: None,
                principal_form: None,
                deployment_id_form: None,
                minimum_settlement_tier: None,
                pq_commitment_form: None,
                rotation_signer_scheme: None,
                commitment_scheme: None,
            },
        }
    }
}

impl KeyPayloadMismatchContext {
    /// Projects a [`KeyPayloadMismatchContext`] infallibly from a validated [`crate::declaration::StagePayloadMismatchWitness`].
    #[must_use]
    pub fn from_mismatch_witness(params: KeyPayloadMismatchFromWitnessParams) -> Self {
        let parts = params.witness.into_parts();
        let key_parts = parts.stage_key.into_record_key().into_parts();
        Self {
            namespace: key_parts.namespace,
            stage_key: key_parts.key,
            recorded_fingerprint: parts.recorded_fingerprint,
            presented_fingerprint: parts.presented_fingerprint,
            recorded_deduplication: parts.recorded_deduplication,
            presented_deduplication: parts.presented_deduplication,
        }
    }

    /// Validates `StageLeasesAndOutcomes` scope admission and non-identical `(fingerprint, deduplication)` pairs.
    pub fn try_new(
        params: KeyPayloadMismatchContextConstructorParams,
    ) -> KeyPayloadMismatchContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind,
            });
        }
        if params.recorded_fingerprint == params.presented_fingerprint
            && params.recorded_deduplication == params.presented_deduplication
        {
            return Err(IdempotencyStoreErrorBuildReason::IdenticalKeyPayloadNotMismatched);
        }
        Ok(Self {
            namespace: params.namespace,
            stage_key: params.stage_key,
            recorded_fingerprint: params.recorded_fingerprint,
            presented_fingerprint: params.presented_fingerprint,
            recorded_deduplication: params.recorded_deduplication,
            presented_deduplication: params.presented_deduplication,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the recorded [`InputFingerprint`].
    #[must_use]
    pub const fn recorded_fingerprint(&self) -> InputFingerprint {
        self.recorded_fingerprint
    }

    /// Returns the presented retry [`InputFingerprint`].
    #[must_use]
    pub const fn presented_fingerprint(&self) -> InputFingerprint {
        self.presented_fingerprint
    }

    /// Borrows the recorded optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn recorded_deduplication(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.recorded_deduplication.as_ref()
    }

    /// Borrows the presented optional [`ServiceDeduplicationIdentity`].
    #[must_use]
    pub const fn presented_deduplication(&self) -> Option<&ServiceDeduplicationIdentity> {
        self.presented_deduplication.as_ref()
    }

    /// Reports whether `recorded_fingerprint` and `presented_fingerprint` differ.
    #[must_use]
    pub fn fingerprints_differ(&self) -> bool {
        self.recorded_fingerprint != self.presented_fingerprint
    }

    /// Reports whether `recorded_deduplication` and `presented_deduplication` differ.
    #[must_use]
    pub fn deduplication_identities_differ(&self) -> bool {
        self.recorded_deduplication != self.presented_deduplication
    }

    /// Projects form-descriptor-only [`DeduplicationConflictProjection`] without exposing raw principal bytes or host labels.
    #[must_use]
    pub fn project_deduplication_descriptors(&self) -> DeduplicationConflictProjection {
        DeduplicationConflictProjection {
            recorded: self
                .recorded_deduplication
                .as_ref()
                .map(DeduplicationDescriptorSummary::from_identity),
            presented: self
                .presented_deduplication
                .as_ref()
                .map(DeduplicationDescriptorSummary::from_identity),
        }
    }
}

impl RecordNotFoundContext {
    /// Projects a [`RecordNotFoundContext`] infallibly from a validated [`crate::declaration::NamespacedRecordKey`].
    #[must_use]
    pub fn from_record_key(params: RecordNotFoundFromKeyParams) -> Self {
        let parts = params.record_key.into_parts();
        Self {
            namespace: parts.namespace,
            table_kind: parts.table_kind,
            stage_key: parts.key,
        }
    }

    /// Validates `table_kind.admits_scope_kind(stage_key.scope_kind())`.
    pub fn try_new(params: RecordNotFoundContextConstructorParams) -> RecordNotFoundContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !params.table_kind.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: params.table_kind,
                scope_kind,
            });
        }
        Ok(Self {
            namespace: params.namespace,
            table_kind: params.table_kind,
            stage_key: params.stage_key,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.table_kind
    }

    /// Returns the absent [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }
}

impl RecordNotSettledContext {
    /// Projects a [`RecordNotSettledContext`] infallibly from a validated [`crate::declaration::InFlightStageLease`].
    #[must_use]
    pub fn from_in_flight_stage(params: RecordNotSettledFromStageLeaseParams) -> Self {
        Self {
            namespace: params.lease.namespace().clone(),
            stage_key: params.lease.stage_key(),
            current_grant: params.lease.active_fencing_token(),
            lease_expires_at_unix_millis: params.lease.lease_expires_at_unix_millis(),
        }
    }

    /// Validates `StageLeasesAndOutcomes` scope admission and `lease_expires_at_unix_millis > stage_key.issued_at_unix_millis()`.
    pub fn try_new(
        params: RecordNotSettledContextConstructorParams,
    ) -> RecordNotSettledContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind,
            });
        }
        let issued_at_unix_millis = params.stage_key.issued_at_unix_millis();
        if params.lease_expires_at_unix_millis <= issued_at_unix_millis {
            return Err(
                IdempotencyStoreErrorBuildReason::LeaseExpiryNotAfterKeyIssue {
                    issued_at_unix_millis,
                    lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
                },
            );
        }
        Ok(Self {
            namespace: params.namespace,
            stage_key: params.stage_key,
            current_grant: params.current_grant,
            lease_expires_at_unix_millis: params.lease_expires_at_unix_millis,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the unsettled stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the current authoritative [`FencingToken`] grant.
    #[must_use]
    pub const fn current_grant(&self) -> FencingToken {
        self.current_grant
    }

    /// Returns the active lease expiry deadline in Unix milliseconds.
    #[must_use]
    pub const fn lease_expires_at_unix_millis(&self) -> u64 {
        self.lease_expires_at_unix_millis
    }
}
