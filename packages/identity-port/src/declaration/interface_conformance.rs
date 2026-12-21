//! `test-support` strategy aliases, conformance check and regression types, four-slot conformance runner signature types, and conformance error surface for [`super`].

use std::collections::BTreeSet;

use proptest::prelude::BoxedStrategy;

use super::interface_error::IdentityDeclarationError;
use super::interface_products::{
    DidAnchorRecordProduct, EscrowIdentityCommitmentProduct, PublisherAuthorityBindingProduct,
};

/// Named `proptest` boxed strategy alias yielding [`PublisherAuthorityBindingProduct`] instances.
pub type PublisherAuthorityBindingProductStrategy = BoxedStrategy<PublisherAuthorityBindingProduct>;

/// Named `proptest` boxed strategy alias yielding [`EscrowIdentityCommitmentProduct`] instances.
pub type EscrowIdentityCommitmentProductStrategy = BoxedStrategy<EscrowIdentityCommitmentProduct>;

/// Named `proptest` boxed strategy alias yielding [`DidAnchorRecordProduct`] instances.
pub type DidAnchorRecordProductStrategy = BoxedStrategy<DidAnchorRecordProduct>;

/// Closed identifier naming every valid round-trip, malformed-refusal, and empty/version-refusal conformance check across [`super`]'s three boundary products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityDeclarationConformanceCheck {
    /// Valid [`PublisherAuthorityBindingProduct`] decode and deterministic re-encode check.
    PublisherBindingValidRoundTrip,
    /// Malformed [`PublisherAuthorityBindingProduct`] fail-closed decode refusal check.
    PublisherBindingMalformedRefusal,
    /// Valid [`EscrowIdentityCommitmentProduct`] decode and deterministic re-encode check.
    EscrowCommitmentValidRoundTrip,
    /// Malformed [`EscrowIdentityCommitmentProduct`] fail-closed decode refusal check.
    EscrowCommitmentMalformedRefusal,
    /// Valid [`DidAnchorRecordProduct`] decode and deterministic re-encode check.
    DidAnchorRecordValidRoundTrip,
    /// Malformed [`DidAnchorRecordProduct`] fail-closed decode refusal check.
    DidAnchorRecordMalformedRefusal,
    /// Empty or unsupported encoding-version refusal check across all three owned products.
    EmptyOrUnsupportedVersionRefused,
}

/// Closed boundary-product sample carried inside an [`IdentityDeclarationRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IdentityDeclarationProductSample {
    /// Owned [`PublisherAuthorityBindingProduct`] sample.
    PublisherBinding(PublisherAuthorityBindingProduct),
    /// Owned [`EscrowIdentityCommitmentProduct`] sample.
    EscrowCommitment(EscrowIdentityCommitmentProduct),
    /// Owned [`DidAnchorRecordProduct`] sample.
    DidAnchorRecord(DidAnchorRecordProduct),
}

/// Persisted or minimized conformance regression fixture replayed ahead of seeded generation in [`super::run_identity_declaration_conformance`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationRegressionCase {
    /// Target [`IdentityDeclarationConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: IdentityDeclarationConformanceCheck,
    /// Product wrapper instance replayed against `check`.
    pub sample: IdentityDeclarationProductSample,
}

/// Collaborator dependencies slot for [`super::run_identity_declaration_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformanceDeps;

/// Seed, sample-count, and persistence control parameters for [`super::run_identity_declaration_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Payload slot supplying persisted regression fixtures replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformancePayload {
    /// Persisted [`IdentityDeclarationRegressionCase`] fixtures replayed before seeded strategies.
    pub regression_cases: Vec<IdentityDeclarationRegressionCase>,
}

/// Success summary returned by [`super::run_identity_declaration_conformance`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformanceSuccessReturn {
    /// Set of closed conformance checks verified during the run.
    pub verified_checks: BTreeSet<IdentityDeclarationConformanceCheck>,
    /// Number of regression fixtures replayed cleanly.
    pub regression_cases_verified: usize,
    /// Total number of valid and malformed samples verified across all checks.
    pub samples_verified: usize,
}

/// Secret-free thread-safe conformance failure returned by [`super::run_identity_declaration_conformance`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityDeclarationConformanceError {
    /// Valid sample failed its owning `decode_receipt` or re-encode `try_new` check.
    ValidSampleDecodeFailed {
        /// Conformance check that detected the failure.
        check: IdentityDeclarationConformanceCheck,
        /// Minimized failing regression fixture.
        minimized_regression: Box<IdentityDeclarationRegressionCase>,
        /// Underlying [`IdentityDeclarationError`] surfaced from decode or re-encode.
        error: IdentityDeclarationError,
    },
    /// Valid sample decoded cleanly but re-encoded to non-identical canonical bytes.
    NonDeterministicReencode {
        /// Conformance check that detected non-determinism.
        check: IdentityDeclarationConformanceCheck,
        /// Minimized failing regression fixture.
        minimized_regression: Box<IdentityDeclarationRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// Empty or unsupported-version product sample was unexpectedly accepted by `decode_receipt`.
    EmptyOrUnsupportedVersionAccepted {
        /// Conformance check that detected the acceptance.
        check: IdentityDeclarationConformanceCheck,
        /// Minimized failing regression fixture.
        minimized_regression: Box<IdentityDeclarationRegressionCase>,
    },
    /// Malformed product sample was unexpectedly accepted by `decode_receipt`.
    MalformedSampleAccepted {
        /// Conformance check that detected the acceptance.
        check: IdentityDeclarationConformanceCheck,
        /// Minimized failing regression fixture.
        minimized_regression: Box<IdentityDeclarationRegressionCase>,
    },
}

/// Two-arm return type for [`super::run_identity_declaration_conformance`].
pub type IdentityDeclarationConformanceReturn =
    Result<IdentityDeclarationConformanceSuccessReturn, IdentityDeclarationConformanceError>;

pub(super) type InternalConformanceUnitReturn = Result<(), IdentityDeclarationConformanceError>;

/// Function-pointer signature alias for [`super::run_identity_declaration_conformance`].
pub type IdentityDeclarationConformanceFn = fn(
    &IdentityDeclarationConformanceDeps,
    IdentityDeclarationConformanceParams,
    IdentityDeclarationConformancePayload,
) -> IdentityDeclarationConformanceReturn;
