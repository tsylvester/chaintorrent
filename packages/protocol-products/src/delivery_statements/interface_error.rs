//! Uniquely owned thread-safe secret-free [`DeliveryStatementsError`] and `test-support` relational pair, strategy aliases, and four-slot conformance types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use canonical_codec::field_frame::CanonicalCodecError;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use crate::credential_forms::{CredentialForm, CredentialFormsError, IdentityScope};
use crate::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use crate::envelope_and_pop_forms::EnvelopeFormsError;
use crate::key_commitment::{KeyCommitmentError, PqKeyCommitmentFormDescriptor};
use crate::merkle_commitment::MerkleCommitmentError;

use super::interface::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, DeliveryStatementsDomain, VerifierForm,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{DeliveryProofProduct, DeliveryStatementProduct};

/// Uniquely owned thread-safe secret-free error surface for [`super`] (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStatementsError {
    /// Underlying canonical frame or `EvmAbiCodec` refusal.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] `KMAC256` key-bound refusal.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`crate::deployment_identity`] product or identifier refusal.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`crate::merkle_commitment`] asset-root or scheme refusal.
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`crate::key_commitment`] post-quantum anchor or signature-scheme refusal.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`crate::credential_forms`] credential-form or identity-scope refusal.
    CredentialForms(CredentialFormsError),
    /// Underlying [`crate::envelope_and_pop_forms`] public-key or envelope refusal.
    EnvelopeForms(EnvelopeFormsError),
    /// Product wrapper carried an empty `0`-byte buffer lacking the leading `1`-byte `DeliveryStatementsEncodingVersion` tag (`XA-01@v2`).
    EmptyProductEncoding,
    /// Product wrapper carried an unrecognized or unsupported leading `DeliveryStatementsEncodingVersion` wire byte (`XA-01@v2`).
    UnsupportedEncodingVersion {
        /// Unrecognized leading encoding-version wire byte.
        wire_code: u8,
    },
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier or form-descriptor domain rejecting `unrecognized_name`.
        domain: DeliveryStatementsDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownU8WireCode {
        /// Closed `u8`-coded domain rejecting `wire_code`.
        domain: DeliveryStatementsDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Boundary `u16` wire code matched no closed variant in `domain`.
    UnknownU16WireCode {
        /// Closed `u16`-coded domain rejecting `wire_code`.
        domain: DeliveryStatementsDomain,
        /// Unrecognized `u16` wire code.
        wire_code: u16,
    },
    /// Caller-supplied keyed-digest `context` exceeded [`crate::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual `context` byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted `context` byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `u32::try_from` or `usize::checked_add` length framing overflowed while sizing a versioned encoding or keyed-digest transcript.
    DigestTranscriptLengthOverflow {
        /// Caller `context` byte length (`0` when sizing a versioned product or sub-frame encoding).
        context_bytes: usize,
        /// Product or sub-frame encoding byte length.
        encoding_bytes: usize,
    },
    /// `DeliveryStatementFormDescriptor::resolve` received an incompatible `(verifier_form, credential_form)` pair (`CR-09@v2`, `S32@v2`).
    IncompatibleCredentialFormForVerifier {
        /// Requested [`VerifierForm`].
        verifier_form: VerifierForm,
        /// Incompatible [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// `DeliveryPurpose::Grant` was attempted under [`IdentityScope::Entitlement`] (`CD-08@v2`, `S32@v2`).
    HolderAssistedGrantRefusedForEntitlementScope {
        /// Entitlement-scoped [`CredentialForm`].
        credential_form: CredentialForm,
        /// Rejected [`IdentityScope`] ([`IdentityScope::Entitlement`]).
        identity_scope: IdentityScope,
    },
    /// `DeliveryPurpose` is disallowed by the target statement or proof form's relation mode (`CD-01`, `CD-02`).
    PurposeDisallowedForForm {
        /// Disallowed [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// Statement form descriptor disagreed with the view or accepted receipt form.
    DeliveryStatementFormMismatch {
        /// Expected [`DeliveryStatementFormDescriptor`].
        expected_form: DeliveryStatementFormDescriptor,
        /// Actual [`DeliveryStatementFormDescriptor`] encountered.
        actual_form: DeliveryStatementFormDescriptor,
    },
    /// Proof form descriptor disagreed with the view or accepted receipt form.
    DeliveryProofFormMismatch {
        /// Expected [`DeliveryProofFormDescriptor`].
        expected_form: DeliveryProofFormDescriptor,
        /// Actual [`DeliveryProofFormDescriptor`] encountered.
        actual_form: DeliveryProofFormDescriptor,
    },
    /// Decoded wire [`DeliveryStatementVersion`] disagreed with the accepted form descriptor.
    DeliveryStatementVersionMismatch {
        /// Expected [`DeliveryStatementVersion`] projected by the accepted form.
        expected_version: DeliveryStatementVersion,
        /// Actual [`DeliveryStatementVersion`] decoded from the wire header.
        actual_version: DeliveryStatementVersion,
    },
    /// Inner view or decoded wire [`VerifierForm`] disagreed with the form descriptor.
    VerifierFormMismatch {
        /// Expected [`VerifierForm`] projected by the form descriptor.
        expected_verifier_form: VerifierForm,
        /// Actual [`VerifierForm`] encountered.
        actual_verifier_form: VerifierForm,
    },
    /// Inner view or decoded wire [`CredentialForm`] disagreed with the statement form descriptor.
    CredentialFormMismatch {
        /// Expected [`CredentialForm`] projected by the statement form descriptor.
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] encountered.
        actual_form: CredentialForm,
    },
    /// Decoded wire [`IdentityScope`] disagreed with the statement form descriptor.
    IdentityScopeMismatch {
        /// Expected [`IdentityScope`] projected by the statement form descriptor.
        expected_scope: IdentityScope,
        /// Actual [`IdentityScope`] decoded from the wire header.
        actual_scope: IdentityScope,
    },
    /// Statement `chain_id` was `0` (`XA-01`).
    ZeroChainId,
    /// Statement `expiry_unix_seconds` was `0` (`XA-01`).
    ZeroSettlementExpiry,
    /// Author or recipient [`PrincipalIdFormDescriptor`] differed from `entitlement_contract.form_descriptor()`.
    PrincipalFormMismatch {
        /// Expected [`PrincipalIdFormDescriptor`] established by `entitlement_contract`.
        expected_form: PrincipalIdFormDescriptor,
        /// Mismatched [`PrincipalIdFormDescriptor`] on author or recipient principal.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Decoded principal byte slice length disagreed with `principal_form` (`20` vs `64` B).
    InvalidPrincipalByteWidth {
        /// Declared [`PrincipalIdFormDescriptor`].
        form_descriptor: PrincipalIdFormDescriptor,
        /// Actual decoded byte length.
        actual_bytes: usize,
    },
    /// Target [`EntitlementIdFormDescriptor`] differed from `source_entitlement.form_descriptor()`.
    EntitlementFormMismatch {
        /// Expected [`EntitlementIdFormDescriptor`] established by `source_entitlement`.
        expected_form: EntitlementIdFormDescriptor,
        /// Mismatched [`EntitlementIdFormDescriptor`] on `target_entitlement`.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// `(principal_form, entitlement_form)` was neither `(EvmBytes20, EvmUint256)` nor `(ProtocolBytes64, ProtocolBytes64)`.
    IncompatiblePrincipalAndEntitlementWidths {
        /// Principal addressing form descriptor.
        principal_form: PrincipalIdFormDescriptor,
        /// Incompatible entitlement addressing form descriptor.
        entitlement_form: EntitlementIdFormDescriptor,
    },
    /// Decoded entitlement byte slice length disagreed with `entitlement_form` (`32` vs `64` B).
    InvalidEntitlementByteWidth {
        /// Declared [`EntitlementIdFormDescriptor`].
        form_descriptor: EntitlementIdFormDescriptor,
        /// Actual decoded byte length.
        actual_bytes: usize,
    },
    /// `recipient_pq_key_commitment` carried a rotated rather than compact [`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`] form.
    NonInitialPqAnchorForm {
        /// Non-initial [`PqKeyCommitmentFormDescriptor`] encountered.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// `(source_entitlement != target_entitlement)` disagreed with `purpose.requires_distinct_entitlements()`.
    EntitlementRelationViolation {
        /// Statement [`DeliveryPurpose`] whose entitlement equality/distinctness rule failed.
        purpose: DeliveryPurpose,
    },
    /// `(old_interval, new_interval)` violated `purpose`'s interval counter progression (`CD-01`, `CD-02`).
    IntervalTransitionViolation {
        /// Statement [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
        /// Decoded `old_interval` value.
        old_interval: u64,
        /// Decoded `new_interval` value.
        new_interval: u64,
    },
    /// `author_principal == recipient_principal` on a purpose requiring distinct principals (`Resale` or `Grant`).
    SelfTransferPrincipalRefused {
        /// Transfer [`DeliveryPurpose`] refusing self-transfer.
        purpose: DeliveryPurpose,
    },
    /// `Alternative D` `shared_t3_context_digest` was all-zero (`S32`, `XA-01`).
    ZeroSharedT3ContextDigest,
    /// Chained `*Transfer` `previous_envelope_digest` was all-zero (`CD-02`, `XA-01`).
    ZeroPreviousEnvelopeDigest,
    /// An embedded `EnvelopePublicKeyProduct` carried `suite_id != common.suite_id`.
    PublicKeySuiteMismatch,
    /// An embedded `EnvelopeProduct` carried `parameter_set_digest != common.parameter_set_digest`.
    EnvelopeParameterSetDigestMismatch,
    /// A chained `*Transfer` statement carried identical `previous_envelope == new_envelope` (`E_o == E_n`).
    UnchangedChainedEnvelope,
    /// An embedded public-key or envelope sub-frame failed canonical re-encoding byte equality.
    NonCanonicalEmbeddedSubframe,
    /// A `32`-byte Schnorr challenge or response scalar was all-zero (`CR-09`, `XA-01`).
    ZeroSchnorrScalar,
    /// A `32`-byte Schnorr scalar was unreduced (`>= scalar_modulus`, `CR-09`, `XA-01`).
    NonCanonicalSchnorrScalarModulus {
        /// Owning [`VerifierForm`] identifying the violated scalar modulus (`BLS12-381` vs `BN254`).
        verifier_form: VerifierForm,
    },
    /// A `128`-byte `EIP-197` `BN254` `G2` first message was all-zero (`CR-09`, `XA-01`).
    ZeroBn254G2FirstMessage,
    /// A `32`-byte coordinate word of an `EIP-197` `BN254` `G2` first message was `>= BN254_BASE_FIELD_MODULUS_BE`.
    NonCanonicalBn254G2Coordinate,
    /// An `Lnp22Ve` `64`-byte `E84` Fiat–Shamir round challenge digest was all-zero (`CR-09`, `S32`, `XA-01`).
    ZeroLnp22RoundChallengeDigest {
        /// Zero-based offending round index (`0..4`).
        round_index: usize,
    },
    /// Two `Lnp22Ve` `E84` Fiat–Shamir rounds carried identical `64`-byte challenge digests.
    DuplicateLnp22RoundChallengeDigest {
        /// Earlier zero-based round index (`0..3`).
        first_round: usize,
        /// Later zero-based round index (`first_round + 1..4`).
        second_round: usize,
    },
    /// `abdlop_commitment_and_opening_bytes` was non-empty yet all-zero (`CR-09`, `S32`, `XA-01`).
    ZeroLnp22CommitmentAndOpeningBytes,
    /// Cross-product `(DeliveryStatementProduct, DeliveryProofProduct)` form, purpose, or `shared_t3_context_digest` disagreed.
    StatementProofRelationMismatch,
}

/// Relational `(DeliveryStatementProduct, DeliveryProofProduct)` pair used across `test-support` builders, `proptest` generators, and conformance replay.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelatedDeliveryStatementProofPair {
    /// Verifiable-delivery statement boundary product.
    pub statement: DeliveryStatementProduct,
    /// Companion verifiable-delivery proof boundary product.
    pub proof: DeliveryProofProduct,
}

/// Seeded `proptest` strategy alias for [`DeliveryStatementProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryStatementProductStrategy = BoxedStrategy<DeliveryStatementProduct>;

/// Seeded `proptest` strategy alias for [`DeliveryProofProduct`].
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryProofProductStrategy = BoxedStrategy<DeliveryProofProduct>;

/// Seeded `proptest` strategy alias for [`RelatedDeliveryStatementProofPair`].
#[cfg(any(test, feature = "test-support"))]
pub type RelatedDeliveryStatementProofPairStrategy =
    BoxedStrategy<RelatedDeliveryStatementProofPair>;

/// Closed identifier naming every valid round-trip, malformed-refusal, relational, and `CD-08` grant-scope conformance check in [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStatementsConformanceCheck {
    /// Valid [`DeliveryStatementProduct`] decode round-trip, deterministic re-encoding, and `CD-08` `EntitlementScope` grant-refusal check.
    DeliveryStatementValidRoundTrip,
    /// Malformed [`DeliveryStatementProduct`] receipt-decoder refusal check.
    DeliveryStatementMalformedRefusal,
    /// Valid [`DeliveryProofProduct`] decode round-trip, deterministic re-encoding, and `CD-08` conjunctive grant-refusal check.
    DeliveryProofValidRoundTrip,
    /// Malformed [`DeliveryProofProduct`] receipt-decoder refusal check.
    DeliveryProofMalformedRefusal,
    /// Valid relational [`RelatedDeliveryStatementProofPair`] cross-product receipt-decoder check.
    RelatedStatementProofPairValid,
    /// Relationally mismatched [`RelatedDeliveryStatementProofPair`] receipt-decoder refusal check.
    MismatchedStatementProofPairRefusal,
    /// `CD-08` `EntitlementScope` holder-assisted `Grant` refusal check across `EntitlementScope` statement and conjunctive proof forms.
    EntitlementScopeGrantRefusal,
}

/// Closed boundary-product or relational-pair sample carried inside [`DeliveryStatementsRegressionCase`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStatementsProductSample {
    /// Owned [`DeliveryStatementProduct`] sample.
    DeliveryStatement(DeliveryStatementProduct),
    /// Owned [`DeliveryProofProduct`] sample.
    DeliveryProof(DeliveryProofProduct),
    /// Owned relational [`RelatedDeliveryStatementProofPair`] sample.
    StatementProofPair(RelatedDeliveryStatementProofPair),
}

/// Persisted product-form or relational regression fixture replayed ahead of seeded `proptest` generation in [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStatementsRegressionCase {
    /// Target [`DeliveryStatementsConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: DeliveryStatementsConformanceCheck,
    /// Product or relational-pair sample replayed against `check`.
    pub sample: DeliveryStatementsProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementsConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryStatementsConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStatementsConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<DeliveryStatementsRegressionCase>,
}

/// Success return value of [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryStatementsConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStatementsConformanceError {
    /// A valid-form sample or related `(statement, proof)` pair failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`DeliveryStatementsConformanceCheck`].
        check: DeliveryStatementsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<DeliveryStatementsRegressionCase>,
        /// Underlying [`DeliveryStatementsError`] returned by `decode_receipt` or `try_new`.
        error: DeliveryStatementsError,
    },
    /// Re-encoding a decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`DeliveryStatementsConformanceCheck`].
        check: DeliveryStatementsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<DeliveryStatementsRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// An `EntitlementScope` statement or conjunctive proof violated `CD-08` grant-refusal gating.
    EntitlementScopeGrantViolation {
        /// Violated [`DeliveryStatementsConformanceCheck`].
        check: DeliveryStatementsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<DeliveryStatementsRegressionCase>,
    },
    /// A malformed-encoding or mismatched-relation sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedOrMismatchedSampleAccepted {
        /// Violated [`DeliveryStatementsConformanceCheck`].
        check: DeliveryStatementsConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<DeliveryStatementsRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryStatementsConformanceReturn =
    Result<DeliveryStatementsConformanceSuccessReturn, DeliveryStatementsConformanceError>;

/// Four-slot standalone function type for [`super::run_delivery_statements_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type DeliveryStatementsConformanceFn = fn(
    &DeliveryStatementsConformanceDeps,
    DeliveryStatementsConformanceParams,
    DeliveryStatementsConformancePayload,
) -> DeliveryStatementsConformanceReturn;
