//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`ChainLedgerViewError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::ChainLedgerViewError;

impl Display for ChainLedgerViewError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper failure: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper failure: {inner}"),
            Self::IdempotencyPrimitive(inner) => {
                write!(f, "idempotency primitive failure: {inner}")
            }
            Self::DeploymentIdentity(inner) => write!(f, "deployment identity failure: {inner}"),
            Self::PieceGeometry(inner) => write!(f, "piece geometry failure: {inner}"),
            Self::MerkleCommitment(inner) => write!(f, "merkle commitment failure: {inner}"),
            Self::KeyCommitment(inner) => write!(f, "key commitment failure: {inner}"),
            Self::SwarmLocators(inner) => write!(f, "swarm locators failure: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms failure: {inner}"),
            Self::EnvelopeForms(inner) => write!(f, "envelope forms failure: {inner}"),
            Self::DeliveryStatements(inner) => write!(f, "delivery statements failure: {inner}"),
            Self::IntentAndVoucherForms(inner) => {
                write!(f, "intent and voucher forms failure: {inner}")
            }
            Self::CompatibilitySuite(inner) => write!(f, "compatibility suite failure: {inner}"),
            Self::ChainFormsDeclaration(inner) => {
                write!(f, "chain-forms declaration failure: {inner}")
            }
            Self::EnvelopeDeclaration(inner) => write!(f, "envelope declaration failure: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' in domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} in domain {}",
                domain.name()
            ),
            Self::ZeroChainIdNumber => {
                write!(f, "settlement reference chain_id_number must be >= 1")
            }
            Self::ZeroTimestamp => write!(f, "timestamp must be >= 1"),
            Self::AllZeroHeaderDigest => {
                write!(f, "settlement header root digest cannot be all-zero")
            }
            Self::ChainIdentifierMismatch { expected, actual } => write!(
                f,
                "chain identifier mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::SettlementReferenceMismatch => write!(
                f,
                "embedded record settlement_reference disagreed with enclosing view"
            ),
            Self::ObservationPrecedesReference {
                reference_unix_seconds,
                observed_unix_seconds,
            } => write!(
                f,
                "observed timestamp {observed_unix_seconds}s precedes block timestamp {reference_unix_seconds}s"
            ),
            Self::InvalidFreshnessWindowSeconds {
                actual_seconds,
                max_seconds,
            } => write!(
                f,
                "freshness window {actual_seconds}s fell outside 1..={max_seconds}s"
            ),
            Self::StricterFloorBelowDeclaredMinimum {
                declared_minimum,
                local_floor,
            } => write!(
                f,
                "local settlement tier floor {} is weaker than declared minimum {}",
                local_floor.name(),
                declared_minimum.name()
            ),
            Self::InsufficientSettlementTier {
                required_minimum,
                actual_tier,
            } => write!(
                f,
                "settlement tier {} does not satisfy required minimum {}",
                actual_tier.name(),
                required_minimum.name()
            ),
            Self::InvalidHardDestructionReference => {
                write!(
                    f,
                    "hard destruction settlement reference violated Hard finality or chain bounds"
                )
            }
            Self::PrincipalFormMismatch { chain, actual_form } => write!(
                f,
                "principal form {} does not match chain {}",
                actual_form.name(),
                chain.name()
            ),
            Self::EntitlementFormMismatch { chain, actual_form } => write!(
                f,
                "entitlement form {} does not match chain {}",
                actual_form.name(),
                chain.name()
            ),
            Self::StandaloneClassicalCapabilityRefusedOnChainPq { capability } => write!(
                f,
                "standalone classical capability {} refused on chain_pq",
                capability.name()
            ),
            Self::ClassicalSignerRefusedOnChainPq { scheme_id } => write!(
                f,
                "classical signer scheme {} refused on chain_pq",
                scheme_id.name()
            ),
            Self::InvalidPqRotationAuthorityFlag { scheme_id } => write!(
                f,
                "invalid post-quantum rotation authority flag for signer scheme {}",
                scheme_id.name()
            ),
            Self::BaseCatalogPricingPolicyViolation {
                is_priced,
                disclosure_mode,
            } => write!(
                f,
                "base catalog pricing policy violated for is_priced={is_priced}, disclosure_mode={}",
                disclosure_mode.name()
            ),
            Self::BasePricingPolicyPresenceMismatch { chain } => write!(
                f,
                "base_pricing_policy presence disagreed with chain {}",
                chain.name()
            ),
            Self::CollectionCountOutOfBounds {
                min_items,
                max_items,
                actual_items,
            } => write!(
                f,
                "collection count {actual_items} fell outside {min_items}..={max_items}"
            ),
            Self::DuplicateCollectionKey => write!(f, "duplicate domain key in ledger collection"),
            Self::NonAscendingSequenceOrder => {
                write!(f, "append-only sequence numbers are not strictly ascending")
            }
            Self::InvalidPaginationBounds {
                page_offset,
                page_items,
                total_items,
            } => write!(
                f,
                "invalid pagination bounds: offset={page_offset}, items={page_items}, total={total_items}"
            ),
            Self::ArithmeticOverflow => write!(f, "checked integer arithmetic overflowed"),
            Self::InconsistentAuthorizationEvaluation => {
                write!(f, "inconsistent BS36 authorization evaluation state")
            }
            Self::OpenGrantRequestCannotAuthorize => {
                write!(f, "grant request confers zero decryption authority")
            }
            Self::InvalidGrantRequestState => {
                write!(
                    f,
                    "inconsistent grant-request status, close timestamp, or entitlement binding"
                )
            }
            Self::InvalidAccountSignerState => {
                write!(f, "invalid account device-signer registry state")
            }
            Self::InvalidRegisteredEnvelopeKeyState => {
                write!(f, "invalid registered recipient envelope-key state")
            }
            Self::LocatorBindingMismatch => {
                write!(
                    f,
                    "swarm locator scope or target identity binding disagreed with deployment view"
                )
            }
            Self::CommitmentSchemeMismatch { expected, actual } => write!(
                f,
                "commitment scheme mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::PlaintextRootDisclosureMismatch => {
                write!(
                    f,
                    "plaintext-root commitment disagreed with asset_root or deployment commitment scheme"
                )
            }
            Self::AdvisoryPresenceMismatch => {
                write!(f, "advisory backlink presence disagreed with advisory_root")
            }
            Self::InvalidAliasBindingRecord => {
                write!(f, "invalid append-only alias binding record")
            }
            Self::RecordFieldMismatch => {
                write!(
                    f,
                    "cross-checked decoded product fields disagreed with enclosing ledger view"
                )
            }
            Self::RetiredParameterSetHasLiveEntitlements {
                live_entitlement_count,
            } => write!(
                f,
                "retired parameter set still carries {live_entitlement_count} live entitlements"
            ),
            Self::NoLiveParameterSetForDeployedAsset => {
                write!(
                    f,
                    "deployed asset must carry at least one live parameter set"
                )
            }
            Self::ProtocolSupplyCapForbidden => {
                write!(
                    f,
                    "protocol-imposed entitlement supply ceiling is forbidden"
                )
            }
            Self::SupplyCountInconsistent => {
                write!(
                    f,
                    "entitlement supply counts or price/asset-kind pairing are inconsistent"
                )
            }
            Self::InvalidEscrowOrClaimState => {
                write!(
                    f,
                    "invalid First-Finder zero-price escrow or claim anchor state"
                )
            }
            Self::DirectTransferOrApprovalNotDisabled => {
                write!(
                    f,
                    "direct non-delivery entitlement transfers and approvals must be disabled"
                )
            }
            Self::MissingIntervalEnvelopeDigest => {
                write!(f, "recorded interval envelope digest cannot be all-zero")
            }
            Self::ReentrancyGuardNotPostFinalState => {
                write!(
                    f,
                    "settlement transition must enforce post-final-state reentrancy guard"
                )
            }
            Self::InvalidTransitionIntervalProgression => {
                write!(
                    f,
                    "entitlement transition violated interval or counterparty progression"
                )
            }
            Self::InvalidUnsignedTxidWidth {
                chain,
                actual_bytes,
            } => write!(
                f,
                "unsigned_txid width {actual_bytes}B disagreed with chain {}",
                chain.name()
            ),
            Self::AllZeroUnsignedTxid => write!(f, "unsigned_txid cannot be all-zero"),
            Self::InvalidPaymentLockBounds => {
                write!(
                    f,
                    "payment lock violated counterparty, CAIP-19, expiry, or status bounds"
                )
            }
            Self::ProofPacketRequiresChainPq { actual_chain } => write!(
                f,
                "CT-JMT-512 and receipt proof packets require chain_pq, got {}",
                actual_chain.name()
            ),
            Self::ProofPacketExceedsFourKibCeiling {
                actual_bytes,
                exclusive_ceiling_bytes,
            } => write!(
                f,
                "proof packet size {actual_bytes}B reached or exceeded exclusive ceiling {exclusive_ceiling_bytes}B"
            ),
            Self::InvalidProofInclusionPayload => {
                write!(
                    f,
                    "proof inclusion leaf or primary event topic payload is invalid"
                )
            }
            Self::NonRecipientEnvelopeChannel { channel_role } => write!(
                f,
                "non-recipient envelope channel {} is disallowed on-chain",
                channel_role.name()
            ),
            Self::ArchiveSourceChainMismatch { chain, source_kind } => write!(
                f,
                "archive envelope source {} disagreed with lookup chain {}",
                source_kind.name(),
                chain.name()
            ),
            Self::FeeEstimateArithmeticMismatch => {
                write!(
                    f,
                    "fee or vector resource estimate failed non-zero or checked-total bounds"
                )
            }
            Self::InconsistentSponsorshipQuotaStatus { expected, actual } => write!(
                f,
                "sponsorship quota status mismatch: expected {}, got {}",
                expected.name(),
                actual.name()
            ),
            Self::ChainPqPosturePresenceMismatch { chain } => write!(
                f,
                "chain_pq precompile posture presence disagreed with chain {}",
                chain.name()
            ),
        }
    }
}

impl Error for ChainLedgerViewError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::IdempotencyPrimitive(inner) => Some(inner),
            Self::DeploymentIdentity(inner) => Some(inner),
            Self::PieceGeometry(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::KeyCommitment(inner) => Some(inner),
            Self::SwarmLocators(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::DeliveryStatements(inner) => Some(inner),
            Self::IntentAndVoucherForms(inner) => Some(inner),
            Self::CompatibilitySuite(inner) => Some(inner),
            Self::ChainFormsDeclaration(inner) => Some(inner),
            Self::EnvelopeDeclaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::ZeroChainIdNumber
            | Self::ZeroTimestamp
            | Self::AllZeroHeaderDigest
            | Self::ChainIdentifierMismatch { .. }
            | Self::SettlementReferenceMismatch
            | Self::ObservationPrecedesReference { .. }
            | Self::InvalidFreshnessWindowSeconds { .. }
            | Self::StricterFloorBelowDeclaredMinimum { .. }
            | Self::InsufficientSettlementTier { .. }
            | Self::InvalidHardDestructionReference
            | Self::PrincipalFormMismatch { .. }
            | Self::EntitlementFormMismatch { .. }
            | Self::StandaloneClassicalCapabilityRefusedOnChainPq { .. }
            | Self::ClassicalSignerRefusedOnChainPq { .. }
            | Self::InvalidPqRotationAuthorityFlag { .. }
            | Self::BaseCatalogPricingPolicyViolation { .. }
            | Self::BasePricingPolicyPresenceMismatch { .. }
            | Self::CollectionCountOutOfBounds { .. }
            | Self::DuplicateCollectionKey
            | Self::NonAscendingSequenceOrder
            | Self::InvalidPaginationBounds { .. }
            | Self::ArithmeticOverflow
            | Self::InconsistentAuthorizationEvaluation
            | Self::OpenGrantRequestCannotAuthorize
            | Self::InvalidGrantRequestState
            | Self::InvalidAccountSignerState
            | Self::InvalidRegisteredEnvelopeKeyState
            | Self::LocatorBindingMismatch
            | Self::CommitmentSchemeMismatch { .. }
            | Self::PlaintextRootDisclosureMismatch
            | Self::AdvisoryPresenceMismatch
            | Self::InvalidAliasBindingRecord
            | Self::RecordFieldMismatch
            | Self::RetiredParameterSetHasLiveEntitlements { .. }
            | Self::NoLiveParameterSetForDeployedAsset
            | Self::ProtocolSupplyCapForbidden
            | Self::SupplyCountInconsistent
            | Self::InvalidEscrowOrClaimState
            | Self::DirectTransferOrApprovalNotDisabled
            | Self::MissingIntervalEnvelopeDigest
            | Self::ReentrancyGuardNotPostFinalState
            | Self::InvalidTransitionIntervalProgression
            | Self::InvalidUnsignedTxidWidth { .. }
            | Self::AllZeroUnsignedTxid
            | Self::InvalidPaymentLockBounds
            | Self::ProofPacketRequiresChainPq { .. }
            | Self::ProofPacketExceedsFourKibCeiling { .. }
            | Self::InvalidProofInclusionPayload
            | Self::NonRecipientEnvelopeChannel { .. }
            | Self::ArchiveSourceChainMismatch { .. }
            | Self::FeeEstimateArithmeticMismatch
            | Self::InconsistentSponsorshipQuotaStatus { .. }
            | Self::ChainPqPosturePresenceMismatch { .. } => None,
        }
    }
}
