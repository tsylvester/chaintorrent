//! Implementations for [`super::SeedHostCapacityQuota`], [`super::SeedHostAuthorityScope`], [`super::SeedHostPlanParams`], [`super::SeedHostInputForm`], [`super::SeedHostOutputForm`], [`super::SeedHostFinalityDeclaration`], and [`super::SeedHostDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use super::interface::{
    InternalPublicMaterialReturn, MIN_BOUNDED_QUOTA_BYTES, SeedHostAuthorityScope,
    SeedHostAuthorityScopeConstructorParams, SeedHostAuthorityScopeTryNewReturn,
    SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams,
    SeedHostCapacityQuotaTryNewReturn, SeedHostDeclarationError, SeedHostEvictionPolicy,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostPlanParams, SeedHostPlanParamsConstructorParams, SeedHostPlanParamsTryNewReturn,
    SeedHostQuotaAdditionParams, SeedHostQuotaAdditionReturn, SeedHostQuotaMode,
    VoluntaryHoldingPolicy,
};

pub(super) fn validate_public_single_use_ticket_form(
    form: SingleUseFormDescriptor,
) -> InternalPublicMaterialReturn {
    match form.payload_kind() {
        SingleUsePayloadKind::Secret => {
            return Err(SeedHostDeclarationError::SecretSingleUseTicketForbidden);
        }
        SingleUsePayloadKind::Public => {}
    }
    let Some(material_kind) = form.public_material_kind() else {
        return Err(SeedHostDeclarationError::SecretSingleUseTicketForbidden);
    };
    match material_kind {
        PublicSingleUseMaterialKind::DeploymentId
        | PublicSingleUseMaterialKind::PresenceConfirmationNonce => Ok(material_kind),
        PublicSingleUseMaterialKind::PayloadCipherIv
        | PublicSingleUseMaterialKind::SignedIntent
        | PublicSingleUseMaterialKind::ClaimVoucher => {
            Err(SeedHostDeclarationError::UnsupportedSingleUseTicketMaterial { material_kind })
        }
    }
}

impl SeedHostCapacityQuota {
    /// Validates `(mode, max_bytes)` coherence (`None` under `Unbounded`, `Some(>= 1)` under `BoundedBytes`).
    pub const fn try_new(
        params: SeedHostCapacityQuotaConstructorParams,
    ) -> SeedHostCapacityQuotaTryNewReturn {
        match (params.mode, params.max_bytes) {
            (SeedHostQuotaMode::Unbounded, Some(unexpected_max_bytes)) => {
                Err(SeedHostDeclarationError::UnboundedQuotaCarriesByteLimit {
                    unexpected_max_bytes,
                })
            }
            (SeedHostQuotaMode::Unbounded, None) => Ok(Self {
                mode: SeedHostQuotaMode::Unbounded,
                max_bytes: None,
            }),
            (SeedHostQuotaMode::BoundedBytes, None) => {
                Err(SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit)
            }
            (SeedHostQuotaMode::BoundedBytes, Some(limit)) => {
                if limit < MIN_BOUNDED_QUOTA_BYTES {
                    Err(SeedHostDeclarationError::BoundedQuotaMissingOrZeroByteLimit)
                } else {
                    Ok(Self {
                        mode: SeedHostQuotaMode::BoundedBytes,
                        max_bytes: Some(limit),
                    })
                }
            }
        }
    }

    /// Returns the quota mode (`Unbounded` or `BoundedBytes`).
    #[must_use]
    pub const fn mode(self) -> SeedHostQuotaMode {
        self.mode
    }

    /// Returns `Some(limit)` under `BoundedBytes` or `None` under `Unbounded`.
    #[must_use]
    pub const fn max_bytes(self) -> Option<u64> {
        self.max_bytes
    }

    /// Evaluates whether `self` fits within `ceiling`, refusing `Unbounded` under a `BoundedBytes` ceiling.
    #[must_use]
    pub const fn fits_within(self, ceiling: Self) -> bool {
        match (self.mode, self.max_bytes, ceiling.mode, ceiling.max_bytes) {
            (
                SeedHostQuotaMode::Unbounded | SeedHostQuotaMode::BoundedBytes,
                _,
                SeedHostQuotaMode::Unbounded,
                _,
            ) => true,
            (SeedHostQuotaMode::Unbounded, _, SeedHostQuotaMode::BoundedBytes, _) => false,
            (
                SeedHostQuotaMode::BoundedBytes,
                Some(self_limit),
                SeedHostQuotaMode::BoundedBytes,
                Some(ceiling_limit),
            ) => self_limit <= ceiling_limit,
            (SeedHostQuotaMode::BoundedBytes, None, SeedHostQuotaMode::BoundedBytes, _)
            | (SeedHostQuotaMode::BoundedBytes, Some(_), SeedHostQuotaMode::BoundedBytes, None) => {
                false
            }
        }
    }

    /// Evaluates `current_total_bytes + additional_bytes <= max_bytes` using overflow-checked `u64::checked_add`.
    pub const fn admits_additional_bytes(
        self,
        params: SeedHostQuotaAdditionParams,
    ) -> SeedHostQuotaAdditionReturn {
        let Some(projected_total) = params
            .current_total_bytes
            .checked_add(params.additional_bytes)
        else {
            return Err(SeedHostDeclarationError::CapacityByteArithmeticOverflow {
                current_total_bytes: params.current_total_bytes,
                additional_bytes: params.additional_bytes,
            });
        };
        match (self.mode, self.max_bytes) {
            (SeedHostQuotaMode::Unbounded, _) => Ok(true),
            (SeedHostQuotaMode::BoundedBytes, Some(limit)) => Ok(projected_total <= limit),
            (SeedHostQuotaMode::BoundedBytes, None) => Ok(false),
        }
    }
}

impl SeedHostAuthorityScope {
    /// Validates non-empty required sets and custody-mutation/eviction holding-kind authority.
    pub fn try_new(
        params: SeedHostAuthorityScopeConstructorParams,
    ) -> SeedHostAuthorityScopeTryNewReturn {
        if params.admitted_operations.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAdmittedOperations);
        }
        if params.admitted_object_roles.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAdmittedObjectRoles);
        }
        if params.admitted_commitment_schemes.is_empty() {
            return Err(SeedHostDeclarationError::EmptyAdmittedCommitmentSchemes);
        }
        let admits_holding_mutation = params
            .admitted_operations
            .contains(&SeedHostOperationKind::PinCustody)
            || params
                .admitted_operations
                .contains(&SeedHostOperationKind::UpdateHoldingPolicy)
            || params
                .admitted_operations
                .contains(&SeedHostOperationKind::EvictVoluntary);
        if admits_holding_mutation && params.admitted_holding_kinds.is_empty() {
            return Err(SeedHostDeclarationError::CustodyMutationRequiresAdmittedHoldingKind);
        }
        if params
            .admitted_operations
            .contains(&SeedHostOperationKind::EvictVoluntary)
            && !params
                .admitted_holding_kinds
                .contains(&SeedHostHoldingKind::Voluntary)
        {
            return Err(
                SeedHostDeclarationError::VoluntaryEvictionRequiresVoluntaryHoldingAuthority,
            );
        }
        Ok(Self {
            admitted_operations: params.admitted_operations,
            admitted_object_roles: params.admitted_object_roles,
            admitted_holding_kinds: params.admitted_holding_kinds,
            admitted_commitment_schemes: params.admitted_commitment_schemes,
            max_capacity_quota: params.max_capacity_quota,
        })
    }

    /// Borrows the non-empty granted operation set.
    #[must_use]
    pub const fn admitted_operations(&self) -> &BTreeSet<SeedHostOperationKind> {
        &self.admitted_operations
    }

    /// Borrows the non-empty granted object-role set.
    #[must_use]
    pub const fn admitted_object_roles(&self) -> &BTreeSet<SeedHostObjectRole> {
        &self.admitted_object_roles
    }

    /// Borrows the granted holding-kind retention set.
    #[must_use]
    pub const fn admitted_holding_kinds(&self) -> &BTreeSet<SeedHostHoldingKind> {
        &self.admitted_holding_kinds
    }

    /// Borrows the non-empty granted commitment-scheme set.
    #[must_use]
    pub const fn admitted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.admitted_commitment_schemes
    }

    /// Returns the granted capacity quota ceiling.
    #[must_use]
    pub const fn max_capacity_quota(&self) -> SeedHostCapacityQuota {
        self.max_capacity_quota
    }

    /// Verifies that `requested` never widens operations, roles, holding kinds, commitment schemes, or capacity quota beyond `self`.
    #[must_use]
    pub fn admits_subscope(&self, requested: &Self) -> bool {
        requested
            .admitted_operations
            .is_subset(&self.admitted_operations)
            && requested
                .admitted_object_roles
                .is_subset(&self.admitted_object_roles)
            && requested
                .admitted_holding_kinds
                .is_subset(&self.admitted_holding_kinds)
            && requested
                .admitted_commitment_schemes
                .is_subset(&self.admitted_commitment_schemes)
            && requested
                .max_capacity_quota
                .fits_within(self.max_capacity_quota)
    }

    /// Verifies that every selection in `plan_params` is contained within this holder authority scope.
    #[must_use]
    pub fn admits_plan_params(&self, plan_params: &SeedHostPlanParams) -> bool {
        self.admitted_operations.contains(&plan_params.operation())
            && plan_params
                .object_role()
                .is_none_or(|role| self.admitted_object_roles.contains(&role))
            && plan_params
                .holding_kind()
                .is_none_or(|hk| self.admitted_holding_kinds.contains(&hk))
            && self
                .admitted_commitment_schemes
                .contains(&plan_params.commitment_scheme_id())
            && plan_params
                .capacity_quota()
                .fits_within(self.max_capacity_quota)
    }
}

impl SeedHostPlanParams {
    /// Validates per-operation object-role, holding-kind, finality, and crash-repetition rules without runtime payload inspection.
    pub const fn try_new(
        params: SeedHostPlanParamsConstructorParams,
    ) -> SeedHostPlanParamsTryNewReturn {
        match params.operation {
            SeedHostOperationKind::PinCustody
            | SeedHostOperationKind::FinalizeCustody
            | SeedHostOperationKind::CompensateCustody
            | SeedHostOperationKind::UpdateHoldingPolicy
            | SeedHostOperationKind::ChallengeCustody => {
                if params.object_role.is_none() {
                    return Err(SeedHostDeclarationError::MissingObjectRoleForOperation {
                        operation: params.operation,
                    });
                }
            }
            SeedHostOperationKind::EvictVoluntary | SeedHostOperationKind::InspectArchive => {}
        }

        match (params.operation, params.holding_kind) {
            (
                SeedHostOperationKind::PinCustody | SeedHostOperationKind::UpdateHoldingPolicy,
                None,
            ) => {
                return Err(SeedHostDeclarationError::MissingHoldingKindForOperation {
                    operation: params.operation,
                });
            }
            (SeedHostOperationKind::EvictVoluntary, None) => {
                return Err(SeedHostDeclarationError::MissingHoldingKindForOperation {
                    operation: params.operation,
                });
            }
            (SeedHostOperationKind::EvictVoluntary, Some(SeedHostHoldingKind::Obligated)) => {
                return Err(SeedHostDeclarationError::ObligatedHoldingEvictionForbidden);
            }
            (
                SeedHostOperationKind::FinalizeCustody
                | SeedHostOperationKind::CompensateCustody
                | SeedHostOperationKind::ChallengeCustody,
                Some(_),
            ) => {
                return Err(
                    SeedHostDeclarationError::UnexpectedHoldingKindForOperation {
                        operation: params.operation,
                    },
                );
            }
            (
                SeedHostOperationKind::PinCustody | SeedHostOperationKind::UpdateHoldingPolicy,
                Some(_),
            )
            | (SeedHostOperationKind::EvictVoluntary, Some(SeedHostHoldingKind::Voluntary))
            | (
                SeedHostOperationKind::FinalizeCustody
                | SeedHostOperationKind::CompensateCustody
                | SeedHostOperationKind::ChallengeCustody,
                None,
            )
            | (SeedHostOperationKind::InspectArchive, Some(_) | None) => {}
        }

        if params.operation.is_irreversible() {
            let Some(finality) = params.requested_finality else {
                return Err(
                    SeedHostDeclarationError::MissingFinalityForIrreversibleOperation {
                        operation: params.operation,
                    },
                );
            };
            if params.operation.is_saga_settlement_step() {
                match finality {
                    SeedHostFinalityMode::Resumable => {}
                    SeedHostFinalityMode::Compensable => {
                        return Err(
                            SeedHostDeclarationError::SagaSettlementRequiresResumableFinality {
                                operation: params.operation,
                            },
                        );
                    }
                }
            }
        } else {
            if params.requested_finality.is_some() {
                return Err(
                    SeedHostDeclarationError::UnexpectedFinalityForReadOnlyOperation {
                        operation: params.operation,
                    },
                );
            }
            if params.admits_crash_repetition {
                return Err(
                    SeedHostDeclarationError::UnexpectedCrashRepetitionForReadOnlyOperation {
                        operation: params.operation,
                    },
                );
            }
        }

        Ok(Self {
            operation: params.operation,
            object_role: params.object_role,
            commitment_scheme_id: params.commitment_scheme_id,
            merkle_codec_kind: params.merkle_codec_kind,
            swarm_codec_kind: params.swarm_codec_kind,
            emitted_locator_kind: params.emitted_locator_kind,
            holding_kind: params.holding_kind,
            voluntary_policy: params.voluntary_policy,
            capacity_quota: params.capacity_quota,
            eviction_policy: params.eviction_policy,
            requested_finality: params.requested_finality,
            admits_crash_repetition: params.admits_crash_repetition,
        })
    }

    /// Returns the stage operation.
    #[must_use]
    pub const fn operation(&self) -> SeedHostOperationKind {
        self.operation
    }

    /// Returns the optional stage object role.
    #[must_use]
    pub const fn object_role(&self) -> Option<SeedHostObjectRole> {
        self.object_role
    }

    /// Returns the stage commitment scheme.
    #[must_use]
    pub const fn commitment_scheme_id(&self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }

    /// Returns the stage Merkle canonical wire codec.
    #[must_use]
    pub const fn merkle_codec_kind(&self) -> MerkleCodecKind {
        self.merkle_codec_kind
    }

    /// Returns the stage swarm-locator canonical wire codec.
    #[must_use]
    pub const fn swarm_codec_kind(&self) -> SwarmCodecKind {
        self.swarm_codec_kind
    }

    /// Returns the stage emitted swarm-locator addressing family.
    #[must_use]
    pub const fn emitted_locator_kind(&self) -> SwarmLocatorKind {
        self.emitted_locator_kind
    }

    /// Returns the optional holding retention reason.
    #[must_use]
    pub const fn holding_kind(&self) -> Option<SeedHostHoldingKind> {
        self.holding_kind
    }

    /// Returns the voluntary retention policy.
    #[must_use]
    pub const fn voluntary_policy(&self) -> VoluntaryHoldingPolicy {
        self.voluntary_policy
    }

    /// Returns the stage capacity quota ceiling.
    #[must_use]
    pub const fn capacity_quota(&self) -> SeedHostCapacityQuota {
        self.capacity_quota
    }

    /// Returns the stage over-quota eviction policy.
    #[must_use]
    pub const fn eviction_policy(&self) -> SeedHostEvictionPolicy {
        self.eviction_policy
    }

    /// Returns the optional requested finality mode.
    #[must_use]
    pub const fn requested_finality(&self) -> Option<SeedHostFinalityMode> {
        self.requested_finality
    }

    /// Returns whether post-crash repetition is admitted.
    #[must_use]
    pub const fn admits_crash_repetition(&self) -> bool {
        self.admits_crash_repetition
    }
}
