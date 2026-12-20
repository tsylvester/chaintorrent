//! Public slot form bundles, move-only `WalletInput`/`WalletOutput`, `WalletStagePlanParams`, and `WalletMemberDeclaration` interface types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseWrapper,
};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, IntentActionKind, SignedIntentFormDescriptor, SignedIntentProduct,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    WalletCrashRepetition, WalletCrossSlotRelation, WalletCustodyIsolationPosture,
    WalletEffectPosture, WalletIdentifier, WalletInheritedProperty, WalletInnerFamilyKind,
    WalletInputSlot, WalletOperationKind, WalletOutputSlot, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{
    Caip10AccountId, ChainPqCaip10AccountId, Eip155Caip10AccountId, VerifiedChainPqCallBounds,
    VerifiedChainPqContractSet, VerifiedDualChainContractSet, VerifiedEvmContractSet,
    WalletAccessScope, WalletCallBounds,
};
use super::interface_error::WalletDeclarationError;
use super::interface_products::{WalletSessionBinding, WalletSigningRequest};

/// Per-slot closed form bundle projected from [`WalletInput`] without consuming move-only slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletInputForms {
    /// Requested signing-only external wallet operation.
    pub operation: WalletOperationKind,
    /// Closed form descriptor of `WalletInput::session_binding`.
    pub session_form: WalletSessionFormDescriptor,
    /// Closed form descriptor of optional `WalletInput::signing_request`.
    pub signing_request_form: Option<WalletSigningRequestFormDescriptor>,
    /// Closed form descriptor of optional `WalletInput::signer_key_commitment`.
    pub signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Closed form descriptor of optional `WalletInput::pq_rotation_anchor`.
    pub pq_rotation_anchor_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Closed form descriptor of optional `WalletInput::presence_ticket`.
    pub presence_ticket_form: Option<SingleUseFormDescriptor>,
    /// Closed form descriptor of optional `WalletInput::session_auth_token`.
    pub session_auth_secret_form: Option<SecretFormDescriptor>,
}

/// Single output-slot inheritance edge mapping an output slot property to its source input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletOutputInheritanceRule {
    /// Target output slot carrying the inherited property.
    pub output_slot: WalletOutputSlot,
    /// Inherited form property propagated deterministically across the boundary.
    pub inherited_property: WalletInheritedProperty,
    /// Source input slot from which the property is inherited.
    pub source_input_slot: WalletInputSlot,
}

/// Canonical bundle of output-slot inheritance rules paired into [`WalletOutputForms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletOutputSlotInheritance {
    /// Verified session member inherited from `SessionBinding`.
    pub verified_session_member: WalletOutputInheritanceRule,
    /// Verified session `CAIP-2` namespace inherited from `SessionBinding`.
    pub verified_session_namespace: WalletOutputInheritanceRule,
    /// Verified session principal form inherited from `SessionBinding`.
    pub verified_session_principal_form: WalletOutputInheritanceRule,
    /// Verified session signing protocol inherited from `SessionBinding`.
    pub verified_session_signing_protocol: WalletOutputInheritanceRule,
    /// Emitted signed-intent `CAIP-2` namespace inherited from `SigningRequest`.
    pub signed_intent_namespace: WalletOutputInheritanceRule,
    /// Emitted signed-intent principal form inherited from `SigningRequest`.
    pub signed_intent_principal_form: WalletOutputInheritanceRule,
    /// Emitted signed-intent signing protocol inherited from `SigningRequest`.
    pub signed_intent_signing_protocol: WalletOutputInheritanceRule,
    /// Emitted signed-intent form descriptor inherited from `SigningRequest`.
    pub signed_intent_emitted_form: WalletOutputInheritanceRule,
}

/// Per-slot closed output form bundle projected from [`WalletOutput`] or [`WalletStagePlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletOutputForms {
    /// Executed signing-only external wallet operation.
    pub operation: WalletOperationKind,
    /// Closed form descriptor of the verified active session binding.
    pub verified_session_form: WalletSessionFormDescriptor,
    /// Closed form descriptor of the optional emitted `SignedIntentProduct`.
    pub emitted_signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Canonical output-slot inheritance rule bundle.
    pub inheritance: WalletOutputSlotInheritance,
}

/// Parameters consumed by [`WalletInput::compute_input_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WalletInputFingerprintParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating per-product `KMAC256` component digests.
    pub secret: &'a SecretWrapper,
    /// Keying material for `KMAC256` component and composite digests (`1..=MAX_DIGEST_KEY_BYTE_LENGTH`).
    pub digest_key: &'a [u8],
    /// Public caller transcript context (`0..=MAX_PRODUCT_DIGEST_CONTEXT_BYTES`).
    pub context: &'a [u8],
}

/// Two-arm return type for [`WalletInput::validate_signing_only_isolation`].
pub type WalletIsolationValidationReturn =
    Result<WalletCustodyIsolationPosture, WalletDeclarationError>;

/// Two-arm return type for [`WalletInput::compute_input_fingerprint`].
pub type WalletInputFingerprintReturn = Result<InputFingerprint, WalletDeclarationError>;

/// Move-only (`!Clone`, `!Copy`) external wallet family boundary input object (`IW-07`, `BS32`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WalletInput {
    /// Requested signing-only operation (`InspectActiveSession` or `SignExplicitNonceIntent`).
    pub operation: WalletOperationKind,
    /// Active external wallet session binding.
    pub session_binding: WalletSessionBinding,
    /// Optional unsigned signing request (`Some` on `SignExplicitNonceIntent`).
    pub signing_request: Option<WalletSigningRequest>,
    /// Optional expected signer key commitment.
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional post-quantum anchor commitment.
    pub pq_rotation_anchor: Option<PqKeyCommitment>,
    /// Optional move-only public `PresenceConfirmationNonce` single-use ticket.
    pub presence_ticket: Option<SingleUseWrapper>,
    /// Optional transient memory-only `VerificationSecret` transport authentication token.
    pub session_auth_token: Option<SecretWrapper>,
}

/// Move-only (`!Clone`, `!Copy`) external wallet family boundary output object (`IW-07`, `BS32`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct WalletOutput {
    /// Executed signing-only operation.
    pub operation: WalletOperationKind,
    /// Verified active external wallet session binding.
    pub verified_session: WalletSessionBinding,
    /// Optional emitted move-only `SignedIntentProduct`.
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional consumption receipt when an inbound `presence_ticket` was committed.
    pub presence_commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Boundary constructor parameters for [`WalletStagePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletStagePlanParamsConstructorParams {
    /// Planned signing-only wallet operation.
    pub operation: WalletOperationKind,
    /// Target `CAIP-2` chain identifier.
    pub target_chain_id: Caip2ChainId,
    /// Expected signing protocol matching `target_chain_id.namespace()`.
    pub expected_signing_protocol: WalletSigningProtocol,
    /// Expected session form descriptor matching `target_chain_id.namespace()`.
    pub expected_session_form: WalletSessionFormDescriptor,
    /// Expected signing-request form (`None` on `InspectActiveSession`; compatible `Some` on `SignExplicitNonceIntent`).
    pub expected_signing_request_form: Option<WalletSigningRequestFormDescriptor>,
    /// Expected `CAIP-10` signer account matching `target_chain_id`.
    pub expected_signer_account: Caip10AccountId,
    /// Non-empty bounded set of allowed target contract principals matching `expected_signing_protocol.principal_form()`.
    pub allowed_target_contracts: BTreeSet<PrincipalId>,
    /// Non-empty set of allowed intent actions.
    pub allowed_actions: BTreeSet<IntentActionKind>,
    /// Non-empty set of allowed signer schemes admitted for every allowed action.
    pub allowed_signing_schemes: BTreeSet<SignatureSchemeId>,
    /// Required post-quantum anchor policy for the planned stage.
    pub pq_anchor_requirement: WalletPqAnchorRequirement,
    /// Required single-use presence-ticket policy for the planned stage.
    pub presence_ticket_policy: WalletPresenceTicketPolicy,
    /// Required transport session authentication secret policy.
    pub session_auth_policy: WalletSessionAuthPolicy,
    /// Process-boundary deadline, RPC intake ceiling, and retry bounds.
    pub call_bounds: WalletCallBounds,
}

/// Validated plan parameters governing pre-fold acceptance and execution of a `wallet-port` stage (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletStagePlanParams {
    pub(super) operation: WalletOperationKind,
    pub(super) target_chain_id: Caip2ChainId,
    pub(super) expected_signing_protocol: WalletSigningProtocol,
    pub(super) expected_session_form: WalletSessionFormDescriptor,
    pub(super) expected_signing_request_form: Option<WalletSigningRequestFormDescriptor>,
    pub(super) expected_signer_account: Caip10AccountId,
    pub(super) allowed_target_contracts: BTreeSet<PrincipalId>,
    pub(super) allowed_actions: BTreeSet<IntentActionKind>,
    pub(super) allowed_signing_schemes: BTreeSet<SignatureSchemeId>,
    pub(super) pq_anchor_requirement: WalletPqAnchorRequirement,
    pub(super) presence_ticket_policy: WalletPresenceTicketPolicy,
    pub(super) session_auth_policy: WalletSessionAuthPolicy,
    pub(super) call_bounds: WalletCallBounds,
}

/// Two-arm boundary return type for [`WalletStagePlanParams::try_new`].
pub type WalletStagePlanParamsReturn = Result<WalletStagePlanParams, WalletDeclarationError>;

/// Closed canonical namespace profile consumed infallibly by [`WalletMemberDeclaration::from_profile`] (`BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanonicalWalletNamespaceProfile {
    /// `EIP-1193` browser provider strictly scoped to `Base` `eip155:<chain_id>`.
    Eip1193BaseOnly {
        /// Primary `Base` `eip155` `CAIP-10` signer account.
        primary_account: Eip155Caip10AccountId,
        /// Verified non-empty bounded `EvmBytes20` target contract allowlist.
        contracts: VerifiedEvmContractSet,
        /// Validated process-boundary call bounds.
        call_bounds: WalletCallBounds,
    },
    /// `WalletConnect v2` scoped exclusively to `Base` `eip155:<chain_id>`.
    WalletConnectBaseOnly {
        /// Primary `Base` `eip155` `CAIP-10` signer account.
        primary_account: Eip155Caip10AccountId,
        /// Verified non-empty bounded `EvmBytes20` target contract allowlist.
        contracts: VerifiedEvmContractSet,
        /// Validated process-boundary call bounds.
        call_bounds: WalletCallBounds,
    },
    /// `WalletConnect v2` scoped exclusively to `Chain_PQ` `chainpq:<chain_id>`.
    WalletConnectChainPqOnly {
        /// Primary `Chain_PQ` `chainpq` `CAIP-10` signer account.
        primary_account: ChainPqCaip10AccountId,
        /// Verified non-empty bounded `ProtocolBytes64` target contract allowlist.
        contracts: VerifiedChainPqContractSet,
        /// Validated `Chain_PQ`-floor call bounds (`>= 12 KiB`).
        call_bounds: VerifiedChainPqCallBounds,
    },
    /// `WalletConnect v2` dual-chain profile supporting both `Base` `eip155` and `Chain_PQ` `chainpq`.
    WalletConnectDualChain {
        /// Primary `Base` `eip155` `CAIP-10` signer account.
        base_account: Box<Eip155Caip10AccountId>,
        /// Primary `Chain_PQ` `chainpq` `CAIP-10` signer account.
        chain_pq_account: Box<ChainPqCaip10AccountId>,
        /// Verified non-empty bounded dual-chain (`EvmBytes20` + `ProtocolBytes64`) target contract allowlist (`<= MAX_WALLET_ALLOWED_CONTRACTS`).
        contracts: VerifiedDualChainContractSet,
        /// Validated `Chain_PQ`-floor call bounds (`>= 12 KiB`).
        call_bounds: VerifiedChainPqCallBounds,
    },
}

/// Pre-validated canonical declaration parameters for infallible [`WalletMemberDeclaration::from_profile`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalWalletDeclarationParams {
    /// Pre-validated member and namespace profile enforcing `Eip1193` `Base`-only isolation.
    pub profile: CanonicalWalletNamespaceProfile,
    /// Mandatory primary allowed intent action guaranteeing a non-empty action set.
    pub primary_action: IntentActionKind,
    /// Optional additional allowed intent actions.
    pub additional_actions: BTreeSet<IntentActionKind>,
    /// Transport session authentication secret policy.
    pub session_auth_policy: WalletSessionAuthPolicy,
    /// Declared acyclic inner family dependencies (confined to `Signature`).
    pub declared_inner_families: BTreeSet<WalletInnerFamilyKind>,
}

/// Boundary constructor parameters for [`WalletMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletMemberDeclarationConstructorParams {
    /// External wallet member identifier (`Eip1193` or `WalletConnect`).
    pub member_id: WalletIdentifier,
    /// Validated holder-scoped least-authority access scope matching `member_id`.
    pub access_scope: WalletAccessScope,
    /// Validated deadline, RPC response ceiling, and retry bounds.
    pub call_bounds: WalletCallBounds,
    /// Closed custody-isolation posture (`SigningOnlyZeroCustodySecrets`).
    pub isolation_posture: WalletCustodyIsolationPosture,
    /// Non-empty set of accepted wallet operations.
    pub accepted_operations: BTreeSet<WalletOperationKind>,
    /// Non-empty set of accepted session form descriptors belonging to `member_id`.
    pub accepted_session_forms: BTreeSet<WalletSessionFormDescriptor>,
    /// Non-empty set of accepted signing-request form descriptors matching `accepted_session_forms`.
    pub accepted_signing_request_forms: BTreeSet<WalletSigningRequestFormDescriptor>,
    /// Non-empty set of accepted handshake key-commitment form descriptors.
    pub accepted_signer_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    /// Accepted post-quantum anchor form descriptors (required when `ChainPq` or `RotatePqKeyCommitment` is declared).
    pub accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    /// Accepted single-use presence-ticket payload kinds (`Secret` refused).
    pub accepted_presence_ticket_payload_kinds: BTreeSet<SingleUsePayloadKind>,
    /// Transport session authentication secret policy.
    pub session_auth_policy: WalletSessionAuthPolicy,
    /// Non-empty set of supported signature schemes (`MlDsa87` required when `ChainPq` or `RotatePqKeyCommitment` is declared).
    pub supported_signing_schemes: BTreeSet<SignatureSchemeId>,
    /// Non-empty set of emitted signed-intent form descriptors matching `accepted_signing_request_forms`.
    pub emitted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    /// Non-empty set of output-slot inheritance rules.
    pub output_inheritance_rules: BTreeSet<WalletOutputInheritanceRule>,
    /// Non-empty set of required cross-slot invariants.
    pub required_cross_slot_relations: BTreeSet<WalletCrossSlotRelation>,
    /// Declared acyclic inner family dependencies (`Signature` only).
    pub declared_inner_families: BTreeSet<WalletInnerFamilyKind>,
    /// Non-irreversible signing-only effect posture.
    pub effect_posture: WalletEffectPosture,
    /// Side-effect-free crash-repetition posture.
    pub crash_repetition: WalletCrashRepetition,
}

/// Validated pre-fold static or service-read external wallet member declaration (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletMemberDeclaration {
    pub(super) member_id: WalletIdentifier,
    pub(super) access_scope: WalletAccessScope,
    pub(super) call_bounds: WalletCallBounds,
    pub(super) isolation_posture: WalletCustodyIsolationPosture,
    pub(super) accepted_operations: BTreeSet<WalletOperationKind>,
    pub(super) accepted_session_forms: BTreeSet<WalletSessionFormDescriptor>,
    pub(super) accepted_signing_request_forms: BTreeSet<WalletSigningRequestFormDescriptor>,
    pub(super) accepted_signer_commitment_forms: BTreeSet<HandshakeKeyCommitmentFormDescriptor>,
    pub(super) accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    pub(super) accepted_presence_ticket_payload_kinds: BTreeSet<SingleUsePayloadKind>,
    pub(super) session_auth_policy: WalletSessionAuthPolicy,
    pub(super) supported_signing_schemes: BTreeSet<SignatureSchemeId>,
    pub(super) emitted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    pub(super) output_inheritance_rules: BTreeSet<WalletOutputInheritanceRule>,
    pub(super) required_cross_slot_relations: BTreeSet<WalletCrossSlotRelation>,
    pub(super) declared_inner_families: BTreeSet<WalletInnerFamilyKind>,
    pub(super) effect_posture: WalletEffectPosture,
    pub(super) crash_repetition: WalletCrashRepetition,
}

/// Two-arm boundary return type for [`WalletMemberDeclaration::try_new`].
pub type WalletMemberDeclarationReturn = Result<WalletMemberDeclaration, WalletDeclarationError>;
