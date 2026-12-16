//! Implementations for [`super::SeedHostHoldingRecord`], [`super::SeedHostCapacitySnapshot`], and [`super::SeedHostDeduplicationIdentity`].

use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootProduct};
use protocol_products::piece_geometry::{DecodePieceGeometryReceiptParams, PieceGeometryProduct};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use super::interface::{
    MAX_OBJECT_SWARM_LOCATORS, ObjectSeedingDirective, SEED_HOST_DEDUPLICATION_ID_BYTES,
    SeedHostCapacityQuota, SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams,
    SeedHostCapacitySnapshotTryNewReturn, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostDeclarationError, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParams, SeedHostDeduplicationIdentityTryNewReturn,
    SeedHostEvictionPolicy, SeedHostHoldingKind, SeedHostHoldingRecord,
    SeedHostHoldingRecordConstructorParams, SeedHostHoldingRecordTryNewReturn, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, VoluntaryHoldingPolicy,
};
use super::tickets_and_records::extract_verified_root_scheme;

impl SeedHostHoldingRecord {
    /// Validates object-role, Merkle-root, geometry byte parity, bounded locator alignment, and `audit_status`/`custody_state` invariants.
    pub fn try_new(
        params: SeedHostHoldingRecordConstructorParams,
    ) -> SeedHostHoldingRecordTryNewReturn {
        let actual_role =
            SeedHostObjectRole::try_from_merkle_object_role(params.object_root.form().role())?;
        if actual_role != params.object_role {
            return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                expected_role: params.object_role,
                actual_role,
            });
        }
        let expected_scheme_id: CommitmentSchemeId =
            extract_verified_root_scheme(params.object_root.form())?;

        match params.object_role {
            SeedHostObjectRole::Ciphertext => {
                if params.parameter_set_digest.is_some() {
                    return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                        operation: SeedHostOperationKind::PinCustody,
                        slot: SeedHostInputSlot::ParameterSetDigest,
                    });
                }
            }
            SeedHostObjectRole::Sidecar => {
                if params.piece_geometry.is_some() {
                    return Err(SeedHostDeclarationError::UnexpectedInputSlotForOperation {
                        operation: SeedHostOperationKind::PinCustody,
                        slot: SeedHostInputSlot::PieceGeometry,
                    });
                }
                if params.deployment_id.is_some() != params.parameter_set_digest.is_some() {
                    if params.deployment_id.is_none() {
                        return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                            operation: SeedHostOperationKind::PinCustody,
                            slot: SeedHostInputSlot::DeploymentId,
                        });
                    }
                    return Err(SeedHostDeclarationError::MissingRequiredInputSlot {
                        operation: SeedHostOperationKind::PinCustody,
                        slot: SeedHostInputSlot::ParameterSetDigest,
                    });
                }
            }
        }

        if params.locators.len() > MAX_OBJECT_SWARM_LOCATORS {
            return Err(SeedHostDeclarationError::LocatorCountExceedsMaximum {
                actual_count: params.locators.len(),
                max_count: MAX_OBJECT_SWARM_LOCATORS,
            });
        }
        let expected_scope = match params.object_role {
            SeedHostObjectRole::Ciphertext => {
                if params.deployment_id.is_some() {
                    SwarmLocatorScope::DeploymentCiphertext
                } else {
                    SwarmLocatorScope::RootOnly
                }
            }
            SeedHostObjectRole::Sidecar => {
                if params.deployment_id.is_some() && params.parameter_set_digest.is_some() {
                    SwarmLocatorScope::DeploymentSidecar
                } else {
                    SwarmLocatorScope::RootOnly
                }
            }
        };
        for locator in &params.locators {
            let loc_form = locator.form();
            if loc_form.scheme_id() != expected_scheme_id {
                return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                    expected_scheme_id,
                    actual_scheme_id: loc_form.scheme_id(),
                });
            }
            if loc_form.scope() != expected_scope {
                return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                    expected_scope,
                    actual_scope: loc_form.scope(),
                });
            }
        }

        if let Some(ref geom_product) = params.piece_geometry {
            let decoded = geom_product
                .decode_receipt(DecodePieceGeometryReceiptParams {
                    accepted_form: geom_product.form(),
                })
                .map_err(SeedHostDeclarationError::PieceGeometry)?;
            let geometry_total_bytes = decoded.geometry.addressable_extent().total_bytes();
            if geometry_total_bytes != u128::from(params.total_byte_length) {
                return Err(
                    SeedHostDeclarationError::CiphertextGeometryTotalBytesMismatch {
                        geometry_total_bytes,
                        merkle_total_bytes: params.total_byte_length,
                    },
                );
            }
        }

        let has_audit_status = params.audit_status.is_some();
        if has_audit_status != params.custody_state.is_visible_in_archive() {
            return Err(
                SeedHostDeclarationError::AuditStatusInconsistentWithCustodyState {
                    custody_state: params.custody_state,
                    has_audit_status,
                },
            );
        }

        Ok(Self {
            object_role: params.object_role,
            object_root: params.object_root,
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            piece_geometry: params.piece_geometry,
            total_byte_length: params.total_byte_length,
            holding_kind: params.holding_kind,
            seeding_directive: params.seeding_directive,
            custody_state: params.custody_state,
            audit_status: params.audit_status,
            locators: params.locators,
        })
    }

    /// Returns the object role (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the authenticated `bytes64` object Merkle root product.
    #[must_use]
    pub const fn object_root(&self) -> &MerkleRootProduct {
        &self.object_root
    }

    /// Borrows any bound `DeploymentId`.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        self.deployment_id.as_ref()
    }

    /// Borrows any bound `ParameterSetDigest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        self.parameter_set_digest.as_ref()
    }

    /// Borrows any bound `PieceGeometryProduct`.
    #[must_use]
    pub const fn piece_geometry(&self) -> Option<&PieceGeometryProduct> {
        self.piece_geometry.as_ref()
    }

    /// Returns the total committed object byte length.
    #[must_use]
    pub const fn total_byte_length(&self) -> u64 {
        self.total_byte_length
    }

    /// Returns the holding retention reason (`Obligated` or `Voluntary`).
    #[must_use]
    pub const fn holding_kind(&self) -> SeedHostHoldingKind {
        self.holding_kind
    }

    /// Returns the swarm seeding directive (`Seed` or `DoNotSeed`).
    #[must_use]
    pub const fn seeding_directive(&self) -> ObjectSeedingDirective {
        self.seeding_directive
    }

    /// Returns the current custody lifecycle state.
    #[must_use]
    pub const fn custody_state(&self) -> SeedHostCustodyState {
        self.custody_state
    }

    /// Returns any recorded custody verification status.
    #[must_use]
    pub const fn audit_status(&self) -> Option<SeedHostCustodyAuditStatus> {
        self.audit_status
    }

    /// Borrows the bounded swarm locators attached to this holding.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }
}

impl SeedHostCapacitySnapshot {
    /// Verifies `obligated_bytes.checked_add(voluntary_bytes) == Some(total_held_bytes)` prior to admitting the snapshot.
    pub const fn try_new(
        params: SeedHostCapacitySnapshotConstructorParams,
    ) -> SeedHostCapacitySnapshotTryNewReturn {
        let Some(sum) = params.obligated_bytes.checked_add(params.voluntary_bytes) else {
            return Err(SeedHostDeclarationError::CapacityByteArithmeticOverflow {
                current_total_bytes: params.obligated_bytes,
                additional_bytes: params.voluntary_bytes,
            });
        };
        if sum != params.total_held_bytes {
            return Err(SeedHostDeclarationError::TotalHeldBytesMismatch {
                obligated_bytes: params.obligated_bytes,
                voluntary_bytes: params.voluntary_bytes,
                declared_total_bytes: params.total_held_bytes,
            });
        }
        Ok(Self {
            capacity_quota: params.capacity_quota,
            eviction_policy: params.eviction_policy,
            voluntary_policy: params.voluntary_policy,
            obligated_bytes: params.obligated_bytes,
            voluntary_bytes: params.voluntary_bytes,
            total_held_bytes: params.total_held_bytes,
            obligated_object_count: params.obligated_object_count,
            voluntary_object_count: params.voluntary_object_count,
        })
    }

    /// Returns the active capacity ceiling.
    #[must_use]
    pub const fn capacity_quota(&self) -> SeedHostCapacityQuota {
        self.capacity_quota
    }

    /// Returns the active over-quota eviction policy.
    #[must_use]
    pub const fn eviction_policy(&self) -> SeedHostEvictionPolicy {
        self.eviction_policy
    }

    /// Returns the active voluntary retention policy.
    #[must_use]
    pub const fn voluntary_policy(&self) -> VoluntaryHoldingPolicy {
        self.voluntary_policy
    }

    /// Returns total bytes held under `Obligated` custody.
    #[must_use]
    pub const fn obligated_bytes(&self) -> u64 {
        self.obligated_bytes
    }

    /// Returns total bytes held under `Voluntary` custody.
    #[must_use]
    pub const fn voluntary_bytes(&self) -> u64 {
        self.voluntary_bytes
    }

    /// Returns the validated sum `obligated_bytes + voluntary_bytes`.
    #[must_use]
    pub const fn total_held_bytes(&self) -> u64 {
        self.total_held_bytes
    }

    /// Returns the count of `Obligated` objects held.
    #[must_use]
    pub const fn obligated_object_count(&self) -> u64 {
        self.obligated_object_count
    }

    /// Returns the count of `Voluntary` objects held.
    #[must_use]
    pub const fn voluntary_object_count(&self) -> u64 {
        self.voluntary_object_count
    }
}

impl SeedHostDeduplicationIdentity {
    /// Refuses `[0_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]` and admits non-zero `64`-byte deduplication digests.
    pub fn try_new(
        params: SeedHostDeduplicationIdentityConstructorParams,
    ) -> SeedHostDeduplicationIdentityTryNewReturn {
        if params.bytes == [0_u8; SEED_HOST_DEDUPLICATION_ID_BYTES] {
            return Err(SeedHostDeclarationError::ZeroDeduplicationIdentity);
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Borrows the non-zero `64`-byte deduplication identity buffer.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SEED_HOST_DEDUPLICATION_ID_BYTES] {
        &self.bytes
    }
}
