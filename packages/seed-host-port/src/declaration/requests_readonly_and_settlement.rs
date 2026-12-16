//! Implementations for [`super::SeedHostSettlementRequest`], [`super::SeedHostChallengeCustodyRequest`], and [`super::SeedHostInspectArchiveRequest`].

use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{MerkleCustodyChallengeProduct, MerkleRootProduct};
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use super::interface::{
    MAX_OBJECT_SWARM_LOCATORS, SeedHostChallengeCustodyRequest,
    SeedHostChallengeCustodyRequestConstructorParams, SeedHostChallengeCustodyRequestTryNewReturn,
    SeedHostDeclarationError, SeedHostHoldingKind, SeedHostInspectArchiveRequest,
    SeedHostInspectArchiveRequestConstructorParams, SeedHostInspectArchiveRequestTryNewReturn,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostSettlementRequest,
    SeedHostSettlementRequestConstructorParams, SeedHostSettlementRequestTryNewReturn,
};
use super::tickets_and_records::extract_verified_root_scheme;

impl SeedHostSettlementRequest {
    /// Refuses non-settlement operations and forbidden or mismatched Merkle roles.
    pub fn try_new(
        params: SeedHostSettlementRequestConstructorParams,
    ) -> SeedHostSettlementRequestTryNewReturn {
        if !params.operation.is_saga_settlement_step() {
            return Err(SeedHostDeclarationError::InvalidSettlementOperation {
                operation: params.operation,
            });
        }
        let actual_role =
            SeedHostObjectRole::try_from_merkle_object_role(params.target_root.form().role())?;
        if actual_role != params.object_role {
            return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                expected_role: params.object_role,
                actual_role,
            });
        }
        Ok(Self {
            operation: params.operation,
            object_role: params.object_role,
            target_root: params.target_root,
        })
    }

    /// Returns the saga settlement operation (`FinalizeCustody` or `CompensateCustody`).
    #[must_use]
    pub const fn operation(&self) -> SeedHostOperationKind {
        self.operation
    }

    /// Returns the target object role.
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the target Merkle root product.
    #[must_use]
    pub const fn target_root(&self) -> &MerkleRootProduct {
        &self.target_root
    }
}

impl SeedHostChallengeCustodyRequest {
    /// Validates target Merkle role, `Request`-only challenge phase, bounded locator count, and scheme/scope alignment.
    pub fn try_new(
        params: SeedHostChallengeCustodyRequestConstructorParams,
    ) -> SeedHostChallengeCustodyRequestTryNewReturn {
        let actual_role =
            SeedHostObjectRole::try_from_merkle_object_role(params.target_root.form().role())?;
        if actual_role != params.object_role {
            return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                expected_role: params.object_role,
                actual_role,
            });
        }
        let expected_scheme_id = extract_verified_root_scheme(params.target_root.form())?;
        if params.challenge_request.form().is_audit_packet() {
            return Err(SeedHostDeclarationError::ChallengeRequestSlotCarriesAuditPacketForm);
        }
        if params.challenge_request.form().scheme_id() != expected_scheme_id {
            return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id: params.challenge_request.form().scheme_id(),
            });
        }
        if params.locators.len() > MAX_OBJECT_SWARM_LOCATORS {
            return Err(SeedHostDeclarationError::LocatorCountExceedsMaximum {
                actual_count: params.locators.len(),
                max_count: MAX_OBJECT_SWARM_LOCATORS,
            });
        }
        let mut first_codec = None;
        for locator in &params.locators {
            let loc_form = locator.form();
            if loc_form.scheme_id() != expected_scheme_id {
                return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                    expected_scheme_id,
                    actual_scheme_id: loc_form.scheme_id(),
                });
            }
            match (params.object_role, loc_form.scope()) {
                (SeedHostObjectRole::Ciphertext, SwarmLocatorScope::DeploymentSidecar) => {
                    return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                        expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                        actual_scope: SwarmLocatorScope::DeploymentSidecar,
                    });
                }
                (SeedHostObjectRole::Sidecar, SwarmLocatorScope::DeploymentCiphertext) => {
                    return Err(SeedHostDeclarationError::LocatorScopeMismatch {
                        expected_scope: SwarmLocatorScope::DeploymentSidecar,
                        actual_scope: SwarmLocatorScope::DeploymentCiphertext,
                    });
                }
                (
                    SeedHostObjectRole::Ciphertext,
                    SwarmLocatorScope::RootOnly | SwarmLocatorScope::DeploymentCiphertext,
                )
                | (
                    SeedHostObjectRole::Sidecar,
                    SwarmLocatorScope::RootOnly | SwarmLocatorScope::DeploymentSidecar,
                ) => {}
            }
            if let Some(expected_codec) = first_codec {
                if loc_form.codec_kind() != expected_codec {
                    return Err(SeedHostDeclarationError::SwarmCodecMismatch {
                        expected_codec,
                        actual_codec: loc_form.codec_kind(),
                    });
                }
            } else {
                first_codec = Some(loc_form.codec_kind());
            }
        }
        Ok(Self {
            object_role: params.object_role,
            target_root: params.target_root,
            challenge_request: params.challenge_request,
            locators: params.locators,
        })
    }

    /// Returns the challenged object role.
    #[must_use]
    pub const fn object_role(&self) -> SeedHostObjectRole {
        self.object_role
    }

    /// Borrows the target Merkle root product.
    #[must_use]
    pub const fn target_root(&self) -> &MerkleRootProduct {
        &self.target_root
    }

    /// Borrows the `Request`-phase custody challenge product.
    #[must_use]
    pub const fn challenge_request(&self) -> &MerkleCustodyChallengeProduct {
        &self.challenge_request
    }

    /// Borrows the optional swarm locators identifying the challenged holding.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }
}

impl SeedHostInspectArchiveRequest {
    /// Refuses `Plaintext` or `ClaimSet` forms or role mismatches on `target_root` and admits archive inspection queries.
    pub fn try_new(
        params: SeedHostInspectArchiveRequestConstructorParams,
    ) -> SeedHostInspectArchiveRequestTryNewReturn {
        if let Some(ref root) = params.target_root {
            let actual_role = SeedHostObjectRole::try_from_merkle_object_role(root.form().role())?;
            if let Some(expected_role) = params.object_role
                && actual_role != expected_role
            {
                return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                    expected_role,
                    actual_role,
                });
            }
        }
        Ok(Self {
            object_role: params.object_role,
            target_root: params.target_root,
            deployment_id: params.deployment_id,
            holding_kind: params.holding_kind,
        })
    }

    /// Returns any `SeedHostObjectRole` filter.
    #[must_use]
    pub const fn object_role(&self) -> Option<SeedHostObjectRole> {
        self.object_role
    }

    /// Borrows any `MerkleRootProduct` filter.
    #[must_use]
    pub const fn target_root(&self) -> Option<&MerkleRootProduct> {
        self.target_root.as_ref()
    }

    /// Borrows any `DeploymentId` filter.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        self.deployment_id.as_ref()
    }

    /// Returns any `SeedHostHoldingKind` filter.
    #[must_use]
    pub const fn holding_kind(&self) -> Option<SeedHostHoldingKind> {
        self.holding_kind
    }
}
