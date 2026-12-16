//! Secret-free uniquely owned [`ChainFormsDeclarationError`] surface and `test-support` strategy aliases and four-slot conformance types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementsError, VerifierForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeFormsError, PopStatementFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};

use super::interface::{
    ChainFormsDomain, ChainFormsIdentifier, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{ChainIntentTranscriptProduct, ChainStatementTranscriptProduct};

/// Uniquely owned thread-safe secret-free error surface for [`super`] (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFormsDeclarationError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] `KMAC256` key-bound error surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] error surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`protocol_products::deployment_identity`] product or identifier error surfaced intact.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`protocol_products::merkle_commitment`] commitment or scheme error surfaced intact.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`protocol_products::key_commitment`] anchor or signature-scheme error surfaced intact.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`protocol_products::credential_forms`] credential-form or scope error surfaced intact.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::envelope_and_pop_forms`] PoP or envelope error surfaced intact.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`protocol_products::delivery_statements`] statement, verifier, or purpose error surfaced intact.
    DeliveryStatements(DeliveryStatementsError),
    /// Underlying [`protocol_products::intent_and_voucher_forms`] `CAIP-2`, action, or `IntentNonce` error surfaced intact.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Underlying [`protocol_products::compatibility_suite`] compatibility-suite error surfaced intact.
    CompatibilitySuite(CompatibilitySuiteError),
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier or form-descriptor domain rejecting `unrecognized_name`.
        domain: ChainFormsDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Closed identifier or form-descriptor domain rejecting `wire_code`.
        domain: ChainFormsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Product wrapper carried a `0`-byte buffer lacking the leading `1`-byte [`super::ChainFormsEncodingVersion`] tag.
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized or unsupported leading [`super::ChainFormsEncodingVersion`] wire byte (`0_u8` or `2_u8..=u8::MAX`).
    UnsupportedEncodingVersion {
        /// Rejected leading `u8` encoding-version wire code.
        wire_code: u8,
    },
    /// Versioned product encoding exceeded its declared `*ENCODED_BYTES` byte ceiling.
    EncodedLengthExceedsCeiling {
        /// Actual byte length of the versioned encoding.
        actual_bytes: usize,
        /// Maximum permitted versioned encoding byte length.
        max_bytes: usize,
    },
    /// Versioned product encoding lacked its mandatory domain-separation tag prefix.
    InvalidDomainTagPrefix,
    /// Fixed-width or `u32be`-prefixed wire field exceeded remaining frame bytes (`BS33`).
    TruncatedProductFrame {
        /// Byte count required by the field or length prefix.
        required_bytes: usize,
        /// Remaining unread bytes in the frame buffer.
        remaining_bytes: usize,
    },
    /// Frame parsing left unconsumed trailing bytes after the final canonical slice (`BS33`).
    TrailingBytesAfterFrame {
        /// Unconsumed trailing byte count.
        trailing_bytes: usize,
    },
    /// Canonical `V1`-prefixed re-encoding differed from stored wire bytes.
    NonCanonicalReencoding,
    /// Caller-supplied keyed-digest `context` exceeded [`protocol_products::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual `context` byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while sizing an encoding or keyed-digest transcript.
    DigestTranscriptLengthOverflow {
        /// Caller `context` byte length (`0` when sizing a product encoding).
        context_bytes: usize,
        /// Product or payload encoding byte length.
        encoding_bytes: usize,
    },
    /// Delivery-statement form is unsupported on the selected chain-forms member (`CR-09`, `S32`).
    UnsupportedStatementFormForChain {
        /// Selected chain-forms member (`Pq` refusing standalone classical `ChainedSchnorr*`).
        chain_forms: ChainFormsIdentifier,
        /// Rejected [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
    },
    /// Off-chain `Q17g` pairwise device-pairing PoP was supplied for an on-chain recipient registration transcript.
    PairwisePopDisallowedOnChain {
        /// Rejected pairwise [`PopStatementFormDescriptor`].
        pop_form: PopStatementFormDescriptor,
    },
    /// Recipient PoP form is unsupported on the selected chain-forms member (such as classical `Schnorr*` on `Chain_PQ`).
    UnsupportedPopFormForChain {
        /// Selected chain-forms member.
        chain_forms: ChainFormsIdentifier,
        /// Rejected [`PopStatementFormDescriptor`].
        pop_form: PopStatementFormDescriptor,
    },
    /// Statement-transcript form descriptor disagreed with the view variant, embedded wire tag, or accepted receipt form.
    StatementTranscriptFormMismatch {
        /// Expected [`ChainStatementTranscriptFormDescriptor`].
        expected_form: ChainStatementTranscriptFormDescriptor,
        /// Actual [`ChainStatementTranscriptFormDescriptor`] encountered.
        actual_form: ChainStatementTranscriptFormDescriptor,
    },
    /// `DeliveryPurpose` is disallowed by `statement_form` (including `Grant` under `IdentityScope::Entitlement`).
    PurposeDisallowedForStatementForm {
        /// Governing [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Disallowed [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// Inner `(verifier_form, credential_form, identity_scope)` metadata disagreed with `statement_form`.
    DeliveryCollaboratorMismatch {
        /// Governing [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Supplied [`VerifierForm`].
        verifier_form: VerifierForm,
        /// Supplied [`CredentialForm`].
        credential_form: CredentialForm,
        /// Supplied [`IdentityScope`].
        identity_scope: IdentityScope,
    },
    /// Statement or intent carried `chain_id == 0`.
    ZeroChainId,
    /// Delivery statement transcript carried `expiry_unix_seconds == 0`.
    ZeroSettlementExpiry,
    /// `asset_root_scheme` disagreed with `asset_root.scheme_id()`, or `Blake3Bao1k` was supplied on `Chain_PQ`.
    AssetRootSchemeMismatch {
        /// Declared [`CommitmentSchemeId`] in transcript metadata.
        declared_scheme: CommitmentSchemeId,
        /// Actual or required [`CommitmentSchemeId`].
        actual_scheme: CommitmentSchemeId,
    },
    /// Recipient post-quantum anchor carried a rotated rather than compact [`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`] form.
    NonInitialPqAnchorForm {
        /// Rejected [`PqKeyCommitmentFormDescriptor`].
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// `(source_entitlement != target_entitlement)` disagreed with `purpose.requires_distinct_entitlements()`.
    EntitlementRelationViolation {
        /// Delivery [`DeliveryPurpose`] whose entitlement equality/distinctness rule failed.
        purpose: DeliveryPurpose,
    },
    /// `(old_interval, new_interval)` violated `purpose`'s checked interval progression.
    IntervalTransitionViolation {
        /// Delivery [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
        /// Decoded `old_interval`.
        old_interval: u64,
        /// Decoded `new_interval`.
        new_interval: u64,
    },
    /// `author_principal == recipient_principal` on a purpose requiring distinct principals (`Resale` or `Grant`).
    SelfTransferPrincipalRefused {
        /// Transfer [`DeliveryPurpose`] refusing self-transfer.
        purpose: DeliveryPurpose,
    },
    /// Statement `transcript_digest` or PoP `public_key_digest` was all-zero.
    ZeroTranscriptDigest,
    /// `Alternative D` `shared_t3_context_digest` was all-zero (`S32`).
    ZeroSharedT3ContextDigest,
    /// `canonical_transcript_bytes` or `canonical_unsigned_transcript_bytes` was all-zero.
    ZeroCanonicalTranscriptBytes,
    /// Statement `canonical_transcript_bytes.len()` fell outside `MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES..=MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES`.
    StatementTranscriptWireLengthOutOfBounds {
        /// Minimum permitted wire byte length (`64`).
        min_bytes: usize,
        /// Maximum permitted wire byte length (`524_288`).
        max_bytes: usize,
        /// Actual wire byte length supplied.
        actual_bytes: usize,
    },
    /// Canonical transcript byte slice failed `word_layout.is_word_aligned(len)` (`32` B on `evm`; `64` B on `pq`, `BS33`).
    TranscriptNotWordAligned {
        /// Governing [`ChainWordLayout`].
        word_layout: ChainWordLayout,
        /// Required positive word multiple (`32` or `64`).
        word_bytes: usize,
        /// Unaligned byte length encountered.
        actual_bytes: usize,
    },
    /// Intent-transcript form descriptor disagreed with the view variant, embedded wire tag, or accepted receipt form.
    IntentTranscriptFormMismatch {
        /// Expected [`ChainIntentTranscriptFormDescriptor`].
        expected_form: ChainIntentTranscriptFormDescriptor,
        /// Actual [`ChainIntentTranscriptFormDescriptor`] encountered.
        actual_form: ChainIntentTranscriptFormDescriptor,
    },
    /// `Caip2ChainId::namespace()` disagreed with [`ChainIntentTranscriptFormDescriptor::caip2_namespace`] (`BS32`).
    Caip2NamespaceMismatch {
        /// Expected [`Caip2ChainNamespace`] (`Eip155` vs `ChainPq`).
        expected_namespace: Caip2ChainNamespace,
        /// Actual [`Caip2ChainNamespace`] encountered.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Non-`IntentCounter` replay-keying mode was encountered on an unsigned intent transcript (`X33`).
    InvalidIntentReplayKeyingMode {
        /// Rejected [`ReplayKeyingModeIdentifier`].
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Unsigned intent transcript carried `expires_at_unix_seconds == 0`.
    ZeroIntentExpiry,
    /// Unsigned intent `call_payload.len()` fell outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
    IntentCallPayloadLengthOutOfBounds {
        /// Minimum permitted call-payload byte length (`1`).
        min_bytes: usize,
        /// Maximum permitted call-payload byte length (`1_572_864`).
        max_bytes: usize,
        /// Actual call-payload byte length supplied.
        actual_bytes: usize,
    },
    /// An `EIP-712` (`domain_separator`, `struct_hash`, `signing_digest`), `unsigned_intent_digest`, or `unsigned_txid` digest was all-zero (`X33`).
    ZeroIntentDigest,
    /// Intent `canonical_unsigned_transcript_bytes.len()` fell outside `MIN_INTENT_TRANSCRIPT_WIRE_BYTES..=MAX_INTENT_TRANSCRIPT_WIRE_BYTES`.
    IntentTranscriptWireLengthOutOfBounds {
        /// Minimum permitted wire byte length (`64`).
        min_bytes: usize,
        /// Maximum permitted wire byte length (`1_573_504`).
        max_bytes: usize,
        /// Actual wire byte length supplied.
        actual_bytes: usize,
    },
    /// Decoded principal byte slice or form disagreed with the chain's [`PrincipalIdFormDescriptor`] (`20` B vs `64` B, `LC04`).
    InvalidPrincipalByteWidth {
        /// Expected [`PrincipalIdFormDescriptor`].
        form_descriptor: PrincipalIdFormDescriptor,
        /// Actual byte width encountered.
        actual_bytes: usize,
    },
    /// Decoded entitlement byte slice or form disagreed with the chain's [`EntitlementIdFormDescriptor`] (`32` B vs `64` B, `LC04`).
    InvalidEntitlementByteWidth {
        /// Expected [`EntitlementIdFormDescriptor`].
        form_descriptor: EntitlementIdFormDescriptor,
        /// Actual byte width encountered.
        actual_bytes: usize,
    },
    /// [`super::ChainFormsPlanParams::validate`] detected fields disagreeing with `expected_chain_forms`.
    InconsistentPlanParams {
        /// Selected [`ChainFormsIdentifier`] whose projected fields disagreed.
        identifier: ChainFormsIdentifier,
    },
    /// [`super::ChainFormsDeclaration::validate`] detected fields differing from `ChainFormsDeclaration::for_identifier(identifier)`.
    InconsistentDeclaration {
        /// Selected [`ChainFormsIdentifier`] whose static declaration was tampered or non-canonical.
        identifier: ChainFormsIdentifier,
    },
}

/// Named `proptest` strategy type for [`ChainStatementTranscriptProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type ChainStatementTranscriptProductStrategy = BoxedStrategy<ChainStatementTranscriptProduct>;

/// Named `proptest` strategy type for [`ChainIntentTranscriptProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type ChainIntentTranscriptProductStrategy = BoxedStrategy<ChainIntentTranscriptProduct>;

/// Closed identifier naming every valid round-trip and malformed-refusal conformance check in [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsDeclarationConformanceCheck {
    /// Valid [`ChainStatementTranscriptProduct`] `decode_receipt` round-trip and canonical re-encoding check (`1_u8`).
    StatementTranscriptValidRoundTrip,
    /// Malformed [`ChainStatementTranscriptProduct`] `decode_receipt` refusal check (`2_u8`).
    StatementTranscriptMalformedRefusal,
    /// Valid [`ChainIntentTranscriptProduct`] `decode_receipt` round-trip and canonical re-encoding check (`3_u8`).
    IntentTranscriptValidRoundTrip,
    /// Malformed [`ChainIntentTranscriptProduct`] `decode_receipt` refusal check (`4_u8`).
    IntentTranscriptMalformedRefusal,
}

/// Closed product sample carried inside [`ChainFormsDeclarationRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ChainFormsDeclarationProductSample {
    /// Owned [`ChainStatementTranscriptProduct`] sample.
    StatementTranscript(ChainStatementTranscriptProduct),
    /// Owned [`ChainIntentTranscriptProduct`] sample.
    IntentTranscript(ChainIntentTranscriptProduct),
}

/// Persisted regression fixture replayed ahead of seeded `proptest` generation in [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationRegressionCase {
    /// Target [`ChainFormsDeclarationConformanceCheck`] asserted on `sample`.
    pub check: ChainFormsDeclarationConformanceCheck,
    /// Valid or malformed boundary-product sample replayed by the conformance runner.
    pub sample: ChainFormsDeclarationProductSample,
}

/// Fieldless collaborator struct for [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsDeclarationConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsDeclarationConformanceParams {
    /// Seeded `proptest` case count executed per closed descriptor variant and check.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte `ChaCha` seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression payload replayed ahead of seeded generation by [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainFormsDeclarationConformancePayload {
    /// Persisted regression fixtures evaluated before seeded `proptest` strategies.
    pub regression_cases: Vec<ChainFormsDeclarationRegressionCase>,
}

/// Summary returned when [`super::run_chain_forms_declaration_conformance`] verifies all replayed and seeded cases.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsDeclarationConformanceSuccessReturn {
    /// Total number of persisted, boundary, and seeded cases verified via checked `usize::checked_add`.
    pub cases_verified: usize,
}

/// Secret-free typed conformance error returned by [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFormsDeclarationConformanceError {
    /// A valid persisted or generated sample failed `decode_receipt` or deterministic `try_new` round-trip equality.
    ValidSampleRejected {
        /// Violated valid-sample [`ChainFormsDeclarationConformanceCheck`].
        check: ChainFormsDeclarationConformanceCheck,
        /// Shrunk or replayed counterexample fixture.
        minimized_regression: Box<ChainFormsDeclarationRegressionCase>,
        /// Underlying [`ChainFormsDeclarationError`] surfaced intact via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// A malformed persisted or generated sample unexpectedly passed `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated malformed-refusal [`ChainFormsDeclarationConformanceCheck`].
        check: ChainFormsDeclarationConformanceCheck,
        /// Shrunk or replayed malformed counterexample fixture.
        minimized_regression: Box<ChainFormsDeclarationRegressionCase>,
    },
    /// Checked `usize::checked_add` overflowed while tallying verified conformance cases.
    CaseCountOverflow {
        /// Accumulated verified case count prior to addition.
        accumulated_cases: usize,
        /// Additional verified case count that overflowed `usize`.
        added_cases: usize,
    },
}

/// Two-arm return type for [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type ChainFormsDeclarationConformanceReturn =
    Result<ChainFormsDeclarationConformanceSuccessReturn, ChainFormsDeclarationConformanceError>;

/// Four-slot standalone function type for [`super::run_chain_forms_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type ChainFormsDeclarationConformanceFn = fn(
    &ChainFormsDeclarationConformanceDeps,
    ChainFormsDeclarationConformanceParams,
    ChainFormsDeclarationConformancePayload,
) -> ChainFormsDeclarationConformanceReturn;
