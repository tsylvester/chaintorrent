//! [`ImportedHardBFreezeSnapshot`], [`ChainPqBFreezeContinuitySummary`], and [`ChainServiceCapabilities`] implementations for [`super`].

use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleRootNarrowing};

use crate::ledger_views::{BFreezeContinuityPosture, BaseCatalogPricingPolicy, ChainIdentifier};

use super::interface::EVM_BLOCK_HASH_BYTES;
use super::interface_capabilities::{
    ChainPqBFreezeContinuitySummary, ChainServiceCapabilities, ImportedHardBFreezeSnapshot,
    ImportedHardBFreezeSnapshotConstructorParams, ImportedHardBFreezeSnapshotTryNewReturn,
    ValidatedImportedHardBFreezeSnapshotParams,
};
use super::interface_error::ChainDeclarationError;

impl ImportedHardBFreezeSnapshot {
    /// Validates positive `B_freeze` block height, non-zero `Base` hashes, `CtMerkle512_4kV1` genesis root, zero `secp256k1` authority (`X33`), and zero swarm re-encryption (`LC09`, `S43`, `R11`, `R13`).
    pub fn try_new(
        params: ImportedHardBFreezeSnapshotConstructorParams,
    ) -> ImportedHardBFreezeSnapshotTryNewReturn {
        if params.base_freeze_block_height == 0
            || params.base_freeze_block_hash == [0_u8; EVM_BLOCK_HASH_BYTES]
            || params.base_freeze_state_root == [0_u8; EVM_BLOCK_HASH_BYTES]
            || params.secp256k1_migration_authority_admitted
            || params.swarm_ciphertext_reencryption_required
        {
            return Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot);
        }
        let imported_genesis_state_root = match params.imported_genesis_state_root.into_narrowing()
        {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => ct_root,
            MerkleRootNarrowing::Blake3Bao1k(_) => {
                return Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot);
            }
        };
        Ok(Self {
            base_freeze_block_height: params.base_freeze_block_height,
            base_freeze_block_hash: params.base_freeze_block_hash,
            base_freeze_state_root: params.base_freeze_state_root,
            imported_genesis_state_root,
            verified_mldsa87_anchor_records: params.verified_mldsa87_anchor_records,
            auto_refunded_undelivered_locks: params.auto_refunded_undelivered_locks,
        })
    }

    /// Infallibly constructs [`ImportedHardBFreezeSnapshot`] from pre-validated typed state.
    #[must_use]
    pub const fn from_validated(params: ValidatedImportedHardBFreezeSnapshotParams) -> Self {
        Self {
            base_freeze_block_height: params.base_freeze_block_height.get(),
            base_freeze_block_hash: params.base_freeze_block_hash.to_bytes(),
            base_freeze_state_root: params.base_freeze_state_root.to_bytes(),
            imported_genesis_state_root: params.imported_genesis_state_root,
            verified_mldsa87_anchor_records: params.verified_mldsa87_anchor_records,
            auto_refunded_undelivered_locks: params.auto_refunded_undelivered_locks,
        }
    }

    /// Positive `Base` `Hard`-finalized `B_freeze` block height.
    #[must_use]
    pub const fn base_freeze_block_height(&self) -> u64 {
        self.base_freeze_block_height
    }

    /// Non-zero `32`-byte `Base` `B_freeze` block hash.
    #[must_use]
    pub const fn base_freeze_block_hash(&self) -> &[u8; EVM_BLOCK_HASH_BYTES] {
        &self.base_freeze_block_hash
    }

    /// Non-zero `32`-byte `Base` `B_freeze` world state root.
    #[must_use]
    pub const fn base_freeze_state_root(&self) -> &[u8; EVM_BLOCK_HASH_BYTES] {
        &self.base_freeze_state_root
    }

    /// Narrowed `CtMerkle512_4kV1` `Chain_PQ` genesis state root.
    #[must_use]
    pub const fn imported_genesis_state_root(&self) -> &CtMerkle512Root {
        &self.imported_genesis_state_root
    }

    /// Count of `ML-DSA-87`-anchored records imported across `B_freeze`.
    #[must_use]
    pub const fn verified_mldsa87_anchor_records(&self) -> u64 {
        self.verified_mldsa87_anchor_records
    }

    /// Count of undelivered payment locks auto-refunded at `B_freeze`.
    #[must_use]
    pub const fn auto_refunded_undelivered_locks(&self) -> u64 {
        self.auto_refunded_undelivered_locks
    }

    /// Always returns `false` because classical `secp256k1` holds zero migration authority (`X33`).
    #[must_use]
    pub const fn secp256k1_migration_authority_admitted(&self) -> bool {
        false
    }

    /// Always returns `false` because swarm ciphertext objects require zero re-encryption across `B_freeze` (`LC09`, `S43`, `R11`, `R13`).
    #[must_use]
    pub const fn swarm_ciphertext_reencryption_required(&self) -> bool {
        false
    }
}

impl ChainPqBFreezeContinuitySummary {
    /// Projects the closed [`BFreezeContinuityPosture`] identifier for `self`.
    #[must_use]
    pub const fn posture(&self) -> BFreezeContinuityPosture {
        match self {
            Self::PreCutoverBaseLive => BFreezeContinuityPosture::PreCutoverBaseLive,
            Self::ImportedHardSnapshot(_) => BFreezeContinuityPosture::ImportedHardBFreezeSnapshot,
        }
    }
}

impl ChainServiceCapabilities {
    /// Projects the owning [`ChainIdentifier`] (`Base` vs `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        match self {
            Self::Base(_) => ChainIdentifier::Base,
            Self::ChainPq(_) => ChainIdentifier::ChainPq,
        }
    }

    /// Projects the matching [`ChainFormsIdentifier`] (`Evm` vs `Pq`).
    #[must_use]
    pub const fn chain_forms_identifier(&self) -> ChainFormsIdentifier {
        self.chain_identifier().chain_forms_identifier()
    }

    /// Borrows the validated `CAIP-2` chain identifier.
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Caip2ChainId {
        match self {
            Self::Base(b) => b.caip2_chain_id(),
            Self::ChainPq(p) => p.caip2_chain_id(),
        }
    }

    /// Borrows the protocol registry contract principal.
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        match self {
            Self::Base(b) => b.registry_contract(),
            Self::ChainPq(p) => p.registry_contract(),
        }
    }

    /// Borrows the adapter registry contract principal.
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        match self {
            Self::Base(b) => b.adapter_registry_contract(),
            Self::ChainPq(p) => p.adapter_registry_contract(),
        }
    }

    /// Declared TLS 1.3 peer-authentication profile form.
    #[must_use]
    pub const fn tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        match self {
            Self::Base(b) => b.tls_profile_form(),
            Self::ChainPq(p) => p.tls_profile_form(),
        }
    }

    /// Independent RPC quorum endpoint count (`>= 3`).
    #[must_use]
    pub const fn quorum_endpoint_count(&self) -> u8 {
        match self {
            Self::Base(b) => b.quorum_endpoint_count(),
            Self::ChainPq(p) => p.quorum_endpoint_count(),
        }
    }

    /// Returns `true` when `verifier_form` is admitted by `self`.
    #[must_use]
    pub fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool {
        match self {
            Self::Base(b) => b.admitted_verifier_forms().contains(&verifier_form),
            Self::ChainPq(p) => p.admitted_verifier_forms().contains(&verifier_form),
        }
    }

    /// Returns `true` when `terms_form` is admitted by `self`.
    #[must_use]
    pub fn admits_content_terms_form(&self, terms_form: ContentTermsFormDescriptor) -> bool {
        match self {
            Self::Base(b) => b.admitted_content_terms_forms().contains(&terms_form),
            Self::ChainPq(p) => p.admitted_content_terms_forms().contains(&terms_form),
        }
    }

    /// Returns `true` when `asset_form` is admitted by `self`.
    #[must_use]
    pub fn admits_payment_asset_form(&self, asset_form: PaymentAssetIdFormDescriptor) -> bool {
        match self {
            Self::Base(b) => b.admitted_payment_asset_forms().contains(&asset_form),
            Self::ChainPq(p) => p.admitted_payment_asset_forms().contains(&asset_form),
        }
    }

    /// Enforces `$0.00`-only `FirstFinderEscrowPublic` across both chains, refuses confidential and priced rights-holder catalogs on `Base`, and requires `ProjectDogfoodFlowProof` for priced `ProjectPackage` on `Base` (`LC-03`, `S23`, `S43`).
    #[must_use]
    pub fn admits_hash_card_form(
        &self,
        hash_card_form: DeploymentHashCardFormDescriptor,
        is_priced: bool,
    ) -> bool {
        match self {
            Self::Base(b) => match hash_card_form {
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
                | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder => {
                    !is_priced
                }
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => {
                    !is_priced
                        || b.admitted_pricing_policies()
                            .contains(&BaseCatalogPricingPolicy::ProjectDogfoodFlowProof)
                }
                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => false,
            },
            Self::ChainPq(_) => match hash_card_form {
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => !is_priced,
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
                | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
                | DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => true,
            },
        }
    }
}
