//! Boundary and infallible constructors and accessors for `SettlementHeaderRoots`, `SettlementReference`, `ReferenceTierInspectionView`, `AttemptContext`, and `BS36` authorization batch requests, item evaluations, and batch pages.

use chain_forms_port::declaration::EVM_TRANSCRIPT_DIGEST_BYTES;
use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, EntitlementIdReceiptParams, PrincipalId,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdAdmissionReturn, Caip2ChainIdConstructorParams,
};

use super::interface::ChainIdentifier;
use super::interface_error::{ChainLedgerViewError, InternalCheckReturn, InternalNextOffsetReturn};
use super::interface_references_and_auth::{
    BaseSettlementReference, ChainPqMultiRootHeaderParams, ChainPqSettlementReference,
    ReferenceTierInspectionView, ReferenceTierInspectionViewConstructorParams,
    ReferenceTierInspectionViewTryNewReturn, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementHeaderRootsTryNewReturn, SettlementReference,
    SettlementReferenceAgeReturn, SettlementReferenceChainNarrowing,
    SettlementReferenceConstructorParams, SettlementReferenceTryNewReturn,
    ValidatedSettlementReferenceParams,
};

pub(super) fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0_u8)
}

pub(super) fn chain_from_principal_form(form: PrincipalIdFormDescriptor) -> ChainIdentifier {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => ChainIdentifier::Base,
        PrincipalIdFormDescriptor::ProtocolBytes64 => ChainIdentifier::ChainPq,
    }
}

pub(super) fn validate_principal_for_chain(
    chain: ChainIdentifier,
    principal: &PrincipalId,
) -> InternalCheckReturn {
    let actual_form = principal.form_descriptor();
    if actual_form != chain.principal_form() {
        return Err(ChainLedgerViewError::PrincipalFormMismatch { chain, actual_form });
    }
    let _ = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: actual_form,
        })
        .map_err(ChainLedgerViewError::DeploymentIdentity)?;
    Ok(())
}

pub(super) fn validate_entitlement_for_chain(
    chain: ChainIdentifier,
    entitlement: &EntitlementId,
) -> InternalCheckReturn {
    let actual_form = entitlement.form_descriptor();
    if actual_form != chain.entitlement_form() {
        return Err(ChainLedgerViewError::EntitlementFormMismatch { chain, actual_form });
    }
    let _ = entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: actual_form,
        })
        .map_err(ChainLedgerViewError::DeploymentIdentity)?;
    Ok(())
}

pub(super) fn validate_freshness_window(seconds: u32) -> InternalCheckReturn {
    if seconds == 0 || seconds > MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS {
        return Err(ChainLedgerViewError::InvalidFreshnessWindowSeconds {
            actual_seconds: seconds,
            max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
        });
    }
    Ok(())
}

pub(super) fn validate_pagination_bounds(
    page_offset: u32,
    page_items: usize,
    total_items: u32,
    next_page_offset: Option<u32>,
) -> InternalNextOffsetReturn {
    if page_items == 0 && total_items == 0 {
        if page_offset != 0 || next_page_offset.is_some() {
            return Err(ChainLedgerViewError::InvalidPaginationBounds {
                page_offset,
                page_items,
                total_items,
            });
        }
        return Ok(None);
    }
    if page_items == 0 {
        return Err(ChainLedgerViewError::InvalidPaginationBounds {
            page_offset,
            page_items,
            total_items,
        });
    }
    let len_u32 =
        u32::try_from(page_items).map_err(|_| ChainLedgerViewError::ArithmeticOverflow)?;
    let end_offset = page_offset
        .checked_add(len_u32)
        .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
    if end_offset > total_items {
        return Err(ChainLedgerViewError::InvalidPaginationBounds {
            page_offset,
            page_items,
            total_items,
        });
    }
    let expected_next = if end_offset < total_items {
        Some(end_offset)
    } else {
        None
    };
    if next_page_offset != expected_next {
        return Err(ChainLedgerViewError::InvalidPaginationBounds {
            page_offset,
            page_items,
            total_items,
        });
    }
    Ok(expected_next)
}

impl SettlementHeaderRoots {
    /// Validates that every `32`-byte (`BaseEvm`) or `64`-byte (`ChainPqMultiRoot`) header digest is non-zero (`LC-04`, `LC-06`, `LC04`).
    pub fn try_new(
        params: SettlementHeaderRootsConstructorParams,
    ) -> SettlementHeaderRootsTryNewReturn {
        match params {
            SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash,
                state_root,
            } => {
                if is_all_zero(&block_hash) || is_all_zero(&state_root) {
                    return Err(ChainLedgerViewError::AllZeroHeaderDigest);
                }
                let mut block_hash_64b = [0_u8; BYTES64_IDENTIFIER_BYTES];
                let mut state_root_64b = [0_u8; BYTES64_IDENTIFIER_BYTES];
                block_hash_64b[..EVM_TRANSCRIPT_DIGEST_BYTES].copy_from_slice(&block_hash);
                state_root_64b[..EVM_TRANSCRIPT_DIGEST_BYTES].copy_from_slice(&state_root);
                Ok(Self {
                    chain_identifier: ChainIdentifier::Base,
                    block_hash_64b,
                    state_root_64b,
                    ancestry_mmr_root_64b: [0_u8; BYTES64_IDENTIFIER_BYTES],
                    receipts_root_64b: [0_u8; BYTES64_IDENTIFIER_BYTES],
                    tx_envelope_root_64b: [0_u8; BYTES64_IDENTIFIER_BYTES],
                    witness_root_64b: [0_u8; BYTES64_IDENTIFIER_BYTES],
                    validators_hash_64b: [0_u8; BYTES64_IDENTIFIER_BYTES],
                    next_validators_hash_64b: [0_u8; BYTES64_IDENTIFIER_BYTES],
                })
            }
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(pq) => {
                if is_all_zero(&pq.block_hash)
                    || is_all_zero(&pq.state_root_64b)
                    || is_all_zero(&pq.ancestry_mmr_root_64b)
                    || is_all_zero(&pq.receipts_root_64b)
                    || is_all_zero(&pq.tx_envelope_root_64b)
                    || is_all_zero(&pq.witness_root_64b)
                    || is_all_zero(&pq.validators_hash_64b)
                    || is_all_zero(&pq.next_validators_hash_64b)
                {
                    return Err(ChainLedgerViewError::AllZeroHeaderDigest);
                }
                Ok(Self {
                    chain_identifier: ChainIdentifier::ChainPq,
                    block_hash_64b: pq.block_hash,
                    state_root_64b: pq.state_root_64b,
                    ancestry_mmr_root_64b: pq.ancestry_mmr_root_64b,
                    receipts_root_64b: pq.receipts_root_64b,
                    tx_envelope_root_64b: pq.tx_envelope_root_64b,
                    witness_root_64b: pq.witness_root_64b,
                    validators_hash_64b: pq.validators_hash_64b,
                    next_validators_hash_64b: pq.next_validators_hash_64b,
                })
            }
        }
    }

    /// Projects the owning [`ChainIdentifier`] (`Base` vs `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Projects the validated [`ChainPqMultiRootHeaderParams`] on `ChainPq`, or `None` on `Base`.
    #[must_use]
    pub const fn chain_pq_multi_root(&self) -> Option<ChainPqMultiRootHeaderParams> {
        match self.chain_identifier {
            ChainIdentifier::Base => None,
            ChainIdentifier::ChainPq => Some(ChainPqMultiRootHeaderParams {
                block_hash: self.block_hash_64b,
                state_root_64b: self.state_root_64b,
                ancestry_mmr_root_64b: self.ancestry_mmr_root_64b,
                receipts_root_64b: self.receipts_root_64b,
                tx_envelope_root_64b: self.tx_envelope_root_64b,
                witness_root_64b: self.witness_root_64b,
                validators_hash_64b: self.validators_hash_64b,
                next_validators_hash_64b: self.next_validators_hash_64b,
            }),
        }
    }

    /// Borrows the validated `32`-byte (`Base`) or `64`-byte (`ChainPq`) block hash slice.
    #[must_use]
    pub fn block_hash_bytes(&self) -> &[u8] {
        match self.chain_identifier {
            ChainIdentifier::Base => &self.block_hash_64b[..EVM_TRANSCRIPT_DIGEST_BYTES],
            ChainIdentifier::ChainPq => &self.block_hash_64b,
        }
    }

    /// Borrows the validated `32`-byte (`Base`) or `64`-byte (`ChainPq`) state root slice.
    #[must_use]
    pub fn state_root_bytes(&self) -> &[u8] {
        match self.chain_identifier {
            ChainIdentifier::Base => &self.state_root_64b[..EVM_TRANSCRIPT_DIGEST_BYTES],
            ChainIdentifier::ChainPq => &self.state_root_64b,
        }
    }
}

impl SettlementReference {
    /// Validates boundary parameters and constructs a monotonic [`SettlementReference`].
    pub fn try_new(
        params: SettlementReferenceConstructorParams,
    ) -> SettlementReferenceTryNewReturn {
        if params.chain_id_number == 0 {
            return Err(ChainLedgerViewError::ZeroChainIdNumber);
        }
        if params.block_timestamp_unix_seconds == 0 {
            return Err(ChainLedgerViewError::ZeroTimestamp);
        }
        let actual_chain = params.header_roots.chain_identifier();
        if params.chain_identifier != actual_chain {
            return Err(ChainLedgerViewError::ChainIdentifierMismatch {
                expected: params.chain_identifier,
                actual: actual_chain,
            });
        }
        Ok(Self {
            chain_identifier: params.chain_identifier,
            chain_id_number: params.chain_id_number,
            block_height: params.block_height,
            settlement_tier: params.settlement_tier,
            block_timestamp_unix_seconds: params.block_timestamp_unix_seconds,
            header_roots: params.header_roots,
        })
    }

    /// Constructs a [`SettlementReference`] infallibly from pre-validated typed state with zero runtime checks.
    #[must_use]
    pub const fn from_validated(params: ValidatedSettlementReferenceParams) -> Self {
        Self {
            chain_identifier: params.header_roots.chain_identifier(),
            chain_id_number: params.chain_id_number.get(),
            block_height: params.block_height,
            settlement_tier: params.settlement_tier,
            block_timestamp_unix_seconds: params.block_timestamp_unix_seconds.get(),
            header_roots: params.header_roots,
        }
    }

    /// Returns the owning [`ChainIdentifier`].
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Returns the non-zero numeric chain ID.
    #[must_use]
    pub const fn chain_id_number(&self) -> u64 {
        self.chain_id_number
    }

    /// Returns the consensus block height.
    #[must_use]
    pub const fn block_height(&self) -> u64 {
        self.block_height
    }

    /// Returns the observed [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn settlement_tier(&self) -> SettlementTierIdentifier {
        self.settlement_tier
    }

    /// Returns the non-zero consensus block Unix timestamp in seconds.
    #[must_use]
    pub const fn block_timestamp_unix_seconds(&self) -> u64 {
        self.block_timestamp_unix_seconds
    }

    /// Returns the validated [`SettlementHeaderRoots`].
    #[must_use]
    pub const fn header_roots(&self) -> &SettlementHeaderRoots {
        &self.header_roots
    }

    /// Derives the `CAIP-2` `<namespace>:<chain_id>` identifier for this reference.
    pub fn caip2_chain_id(&self) -> Caip2ChainIdAdmissionReturn {
        Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: self.chain_identifier.caip2_namespace(),
            chain_id: self.chain_id_number,
        })
    }

    /// Returns `true` when `self.settlement_tier` meets or exceeds `minimum_tier` (`LC-04`).
    #[must_use]
    pub const fn satisfies_minimum_tier(&self, minimum_tier: SettlementTierIdentifier) -> bool {
        self.settlement_tier.satisfies_minimum(minimum_tier)
    }

    /// Returns `true` when `self.settlement_tier` has reached `Hard` or `Settled` destruction finality (`LC-04`).
    #[must_use]
    pub const fn has_reached_hard_destruction_tier(&self) -> bool {
        self.settlement_tier
            .satisfies_minimum(SettlementTierIdentifier::Hard)
    }

    /// Computes elapsed age in seconds via `u64::checked_sub`, refusing observations earlier than `block_timestamp_unix_seconds`.
    pub fn age_seconds_at(&self, observed_at_unix_seconds: u64) -> SettlementReferenceAgeReturn {
        observed_at_unix_seconds
            .checked_sub(self.block_timestamp_unix_seconds)
            .ok_or(ChainLedgerViewError::ObservationPrecedesReference {
                reference_unix_seconds: self.block_timestamp_unix_seconds,
                observed_unix_seconds: observed_at_unix_seconds,
            })
    }

    /// Narrows `self` by [`ChainIdentifier`] with zero runtime checks.
    #[must_use]
    pub const fn into_chain_narrowing(self) -> SettlementReferenceChainNarrowing {
        match self.chain_identifier {
            ChainIdentifier::Base => {
                SettlementReferenceChainNarrowing::Base(BaseSettlementReference { inner: self })
            }
            ChainIdentifier::ChainPq => {
                SettlementReferenceChainNarrowing::ChainPq(ChainPqSettlementReference {
                    inner: self,
                })
            }
        }
    }
}

impl BaseSettlementReference {
    /// Borrows the inner [`SettlementReference`].
    #[must_use]
    pub const fn as_settlement_reference(&self) -> &SettlementReference {
        &self.inner
    }

    /// Unwraps the narrowed reference back into [`SettlementReference`].
    #[must_use]
    pub const fn into_settlement_reference(self) -> SettlementReference {
        self.inner
    }
}

impl ChainPqSettlementReference {
    /// Borrows the inner [`SettlementReference`].
    #[must_use]
    pub const fn as_settlement_reference(&self) -> &SettlementReference {
        &self.inner
    }

    /// Unwraps the narrowed reference back into [`SettlementReference`].
    #[must_use]
    pub const fn into_settlement_reference(self) -> SettlementReference {
        self.inner
    }
}

impl ReferenceTierInspectionView {
    /// Validates pricing finality floor, optional stricter local tier floor, optional `Hard` destruction reference, and `tau_soft` freshness (`LC-04`).
    pub fn try_new(
        params: ReferenceTierInspectionViewConstructorParams,
    ) -> ReferenceTierInspectionViewTryNewReturn {
        let _ = params
            .declared_minimum_tier
            .validate_for_deployment_pricing(params.is_priced)
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        validate_freshness_window(params.tau_soft_seconds)?;
        let effective_read_tier = match params.stricter_local_tier_floor {
            Some(local_floor) => {
                if !local_floor.satisfies_minimum(params.declared_minimum_tier) {
                    return Err(ChainLedgerViewError::StricterFloorBelowDeclaredMinimum {
                        declared_minimum: params.declared_minimum_tier,
                        local_floor,
                    });
                }
                local_floor
            }
            None => params.declared_minimum_tier,
        };
        if !params
            .read_reference
            .satisfies_minimum_tier(effective_read_tier)
        {
            return Err(ChainLedgerViewError::InsufficientSettlementTier {
                required_minimum: effective_read_tier,
                actual_tier: params.read_reference.settlement_tier(),
            });
        }
        if let Some(hard_ref) = params.hard_destruction_reference {
            if hard_ref.chain_identifier() != params.read_reference.chain_identifier()
                || hard_ref.chain_id_number() != params.read_reference.chain_id_number()
                || !hard_ref.has_reached_hard_destruction_tier()
            {
                return Err(ChainLedgerViewError::InvalidHardDestructionReference);
            }
            if params.read_reference.has_reached_hard_destruction_tier()
                && hard_ref.block_height() > params.read_reference.block_height()
            {
                return Err(ChainLedgerViewError::InvalidHardDestructionReference);
            }
        }
        let reference_age_seconds = params
            .read_reference
            .age_seconds_at(params.observed_at_unix_seconds)?;
        let is_within_tau_soft = reference_age_seconds <= u64::from(params.tau_soft_seconds);
        Ok(Self {
            is_priced: params.is_priced,
            declared_minimum_tier: params.declared_minimum_tier,
            stricter_local_tier_floor: params.stricter_local_tier_floor,
            effective_read_tier,
            read_reference: params.read_reference,
            hard_destruction_reference: params.hard_destruction_reference,
            tau_soft_seconds: params.tau_soft_seconds,
            observed_at_unix_seconds: params.observed_at_unix_seconds,
            reference_age_seconds,
            is_within_tau_soft,
        })
    }

    /// Returns whether the inspected deployment is priced.
    #[must_use]
    pub const fn is_priced(&self) -> bool {
        self.is_priced
    }

    /// Returns the deployment-declared minimum settlement tier.
    #[must_use]
    pub const fn declared_minimum_tier(&self) -> SettlementTierIdentifier {
        self.declared_minimum_tier
    }

    /// Returns the optional stricter local client tier floor.
    #[must_use]
    pub const fn stricter_local_tier_floor(&self) -> Option<SettlementTierIdentifier> {
        self.stricter_local_tier_floor
    }

    /// Returns the effective read tier (`max(declared_minimum_tier, stricter_local_tier_floor)`).
    #[must_use]
    pub const fn effective_read_tier(&self) -> SettlementTierIdentifier {
        self.effective_read_tier
    }

    /// Returns the read [`SettlementReference`].
    #[must_use]
    pub const fn read_reference(&self) -> &SettlementReference {
        &self.read_reference
    }

    /// Returns the optional `Hard` destruction [`SettlementReference`].
    #[must_use]
    pub const fn hard_destruction_reference(&self) -> Option<&SettlementReference> {
        self.hard_destruction_reference.as_ref()
    }

    /// Returns `tau_soft_seconds`.
    #[must_use]
    pub const fn tau_soft_seconds(&self) -> u32 {
        self.tau_soft_seconds
    }

    /// Returns `observed_at_unix_seconds`.
    #[must_use]
    pub const fn observed_at_unix_seconds(&self) -> u64 {
        self.observed_at_unix_seconds
    }

    /// Returns `reference_age_seconds`.
    #[must_use]
    pub const fn reference_age_seconds(&self) -> u64 {
        self.reference_age_seconds
    }

    /// Returns whether `reference_age_seconds <= u64::from(tau_soft_seconds)`.
    #[must_use]
    pub const fn is_within_tau_soft(&self) -> bool {
        self.is_within_tau_soft
    }
}
