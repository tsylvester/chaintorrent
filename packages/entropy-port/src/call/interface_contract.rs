//! `test-support` producer and consumer contract-runner parameter, payload, outcome, and future types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::acceptance::EntropyCompositionRefusal;
use crate::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyOutputForms,
    EntropyRequestFormDescriptor, EntropyRequestProduct, MalformedEntropyRequestCase,
};
use crate::error::EntropyError;

use super::interface::EntropyCallDeps;

/// Bounded per-invocation ceiling on seeded interior draw-width evaluations in [`super::run_entropy_producer_contract`] and [`super::run_entropy_consumer_contract`] (`64`).
pub const MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT: usize = 64;

/// Shared contract-runner parameters binding a member [`EntropyDeclaration`], deterministic sample `seed`, and bounded `interior_sample_count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyContractParams {
    /// Member declaration supplying identifier, draw-width bounds, slot relation, and output inheritance.
    pub declaration: EntropyDeclaration,
    /// Deterministic PRNG seed driving interior draw-width and malformed-encoding generation.
    pub seed: u64,
    /// Requested interior draw-width sample count bounded by [`MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`].
    pub interior_sample_count: usize,
}

/// Shared contract-runner payload carrying the per-run [`StageIdempotencyKey`] execution context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyContractPayload {
    /// Stage idempotency key forwarded into every [`super::call_entropy`] invocation.
    pub idempotency_key: StageIdempotencyKey,
}

/// Producer contract-runner success summary reporting the total number of verified draw-width samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyProducerContractSuccessReturn {
    /// Total count of boundary and interior draw-width samples verified across [`super::call_entropy`] and receipt decoding.
    pub verified_sample_count: usize,
}

/// Secret-free uniquely owned failure returned by [`super::run_entropy_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum EntropyProducerContractErrorReturn {
    /// Requested `interior_sample_count` exceeded [`MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`].
    InteriorSampleCountExceedsMaximum {
        /// Requested interior sample count.
        requested_count: usize,
        /// Maximum permitted interior sample count ([`MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`]).
        max_count: usize,
    },
    /// Constructing an accepted [`EntropyRequestProduct`] sample returned an [`EntropyDeclarationError`].
    RequestSampleEncoding(EntropyDeclarationError),
    /// Pre-run [`crate::acceptance::accept_entropy`] refused an in-bounds sample.
    UnexpectedCompositionRefusal(EntropyCompositionRefusal),
    /// [`super::call_entropy`] failed for an accepted in-bounds `draw_byte_length`.
    CallInvocation {
        /// Accepted draw byte width that failed invocation.
        draw_byte_length: usize,
        /// Intact [`EntropyError`] returned by [`super::call_entropy`].
        error: EntropyError,
    },
    /// Emitted [`EntropyOutputForms`] disagreed with [`crate::acceptance::accept_entropy`]'s computed output forms.
    OutputFormMismatch {
        /// Expected output slot form descriptors computed by [`crate::acceptance::accept_entropy`].
        expected: EntropyOutputForms,
        /// Actual output slot form descriptors projected from [`crate::declaration::EntropyOutput::output_forms`].
        actual: EntropyOutputForms,
    },
    /// [`crate::declaration::EntropyDrawProduct::decode_receipt`] rejected the emitted draw product.
    DrawReceiptConformance {
        /// Expected secret draw form descriptor.
        expected_form: EntropyDrawFormDescriptor,
        /// Intact receipt-decoder [`EntropyDeclarationError`].
        error: EntropyDeclarationError,
    },
    /// Decoded [`crate::declaration::EntropyDrawView`] or [`crate::declaration::EntropyDrawProduct`] violated its canonical descriptor or secret-free diagnostic contract.
    NonCanonicalDescriptorDiagnostic {
        /// Expected secret draw form descriptor whose diagnostic or wrapper invariant failed.
        expected_form: EntropyDrawFormDescriptor,
    },
}

/// Direct two-arm outcome of [`super::run_entropy_producer_contract`].
pub type EntropyProducerContractReturn =
    Result<EntropyProducerContractSuccessReturn, EntropyProducerContractErrorReturn>;

/// Heap-allocated, sendable future resolving to [`EntropyProducerContractReturn`].
pub type EntropyProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = EntropyProducerContractReturn> + Send + 'a>>;

/// Higher-ranked function-pointer signature of [`super::run_entropy_producer_contract`].
pub type EntropyProducerContractFn = for<'a> fn(
    &'a EntropyCallDeps,
    EntropyContractParams,
    EntropyContractPayload,
) -> EntropyProducerContractFuture<'a>;

/// Consumer contract-runner success summary reporting verified accepted-sample, boundary-refusal, and malformed-refusal counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyConsumerContractSuccessReturn {
    /// Count of accepted boundary and interior draw-width samples verified.
    pub verified_accepted_sample_count: usize,
    /// Count of out-of-bounds and cross-slot mismatched receipt refusals verified.
    pub verified_boundary_refusal_count: usize,
    /// Count of malformed canonical request-encoding value refusals verified.
    pub verified_malformed_refusal_count: usize,
}

/// Secret-free uniquely owned failure returned by [`super::run_entropy_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum EntropyConsumerContractErrorReturn {
    /// Requested `interior_sample_count` exceeded [`MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`].
    InteriorSampleCountExceedsMaximum {
        /// Requested interior sample count.
        requested_count: usize,
        /// Maximum permitted interior sample count ([`MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`]).
        max_count: usize,
    },
    /// Constructing an accepted sample, boundary fixture, or malformed-encoding fixture returned an [`EntropyDeclarationError`].
    FixturePreparation(EntropyDeclarationError),
    /// Pre-run [`crate::acceptance::accept_entropy`] refused an accepted in-bounds sample.
    UnexpectedCompositionRefusal(EntropyCompositionRefusal),
    /// [`super::call_entropy`] failed on an accepted in-bounds `draw_byte_length` sample.
    AcceptedSampleCall {
        /// Accepted draw byte width that failed invocation.
        draw_byte_length: usize,
        /// Intact [`EntropyError`] returned by [`super::call_entropy`].
        error: EntropyError,
    },
    /// Emitted [`EntropyOutputForms`] on an accepted sample disagreed with [`crate::acceptance::accept_entropy`]'s computed output forms.
    AcceptedSampleOutputFormMismatch {
        /// Expected output slot form descriptors computed by [`crate::acceptance::accept_entropy`].
        expected: EntropyOutputForms,
        /// Actual output slot form descriptors projected from [`crate::declaration::EntropyOutput::output_forms`].
        actual: EntropyOutputForms,
    },
    /// [`crate::declaration::EntropyDrawProduct::decode_receipt`] rejected the draw product returned for an accepted sample.
    AcceptedSampleReceiptDecode {
        /// Expected secret draw form descriptor.
        expected_form: EntropyDrawFormDescriptor,
        /// Intact receipt-decoder [`EntropyDeclarationError`].
        error: EntropyDeclarationError,
    },
    /// [`crate::acceptance::accept_entropy`] unexpectedly admitted an out-of-bounds or cross-slot mismatched boundary fixture.
    BoundaryAcceptedByFold {
        /// Tested stage plan `draw_byte_length`.
        plan_draw_byte_length: usize,
        /// Tested request slot form descriptor.
        request_form: EntropyRequestFormDescriptor,
        /// Output forms erroneously computed by [`crate::acceptance::accept_entropy`].
        computed_output: EntropyOutputForms,
    },
    /// Selected member unexpectedly returned `Ok` on an out-of-bounds or cross-slot mismatched boundary receipt.
    BoundaryAcceptedByMember {
        /// Tested stage plan `draw_byte_length`.
        plan_draw_byte_length: usize,
        /// Tested request slot form descriptor.
        request_form: EntropyRequestFormDescriptor,
        /// Secret-free output forms projected before dropping `EntropyOutput`.
        output_forms: EntropyOutputForms,
    },
    /// Selected member refused an out-of-bounds or cross-slot mismatched receipt with an unexpected disposition or refusal detail.
    UnexpectedBoundaryError {
        /// Tested stage plan `draw_byte_length`.
        plan_draw_byte_length: usize,
        /// Tested request slot form descriptor.
        request_form: EntropyRequestFormDescriptor,
        /// Intact non-conformant [`EntropyError`].
        error: EntropyError,
    },
    /// Selected member unexpectedly returned `Ok` on a malformed canonical [`EntropyRequestProduct`] encoding.
    MalformedEncodingAccepted {
        /// Accepted request slot form descriptor under which the malformed encoding was submitted.
        accepted_form: EntropyRequestFormDescriptor,
        /// Secret-free output forms projected before dropping `EntropyOutput`.
        output_forms: EntropyOutputForms,
    },
    /// Selected member rejected a malformed canonical [`EntropyRequestProduct`] encoding with a non-`ValueRefusal` disposition.
    UnexpectedMalformedDisposition {
        /// Accepted request slot form descriptor under which the malformed encoding was submitted.
        accepted_form: EntropyRequestFormDescriptor,
        /// Intact non-conformant [`EntropyError`].
        error: EntropyError,
    },
}

/// Direct two-arm outcome of [`super::run_entropy_consumer_contract`].
pub type EntropyConsumerContractReturn =
    Result<EntropyConsumerContractSuccessReturn, EntropyConsumerContractErrorReturn>;

/// Heap-allocated, sendable future resolving to [`EntropyConsumerContractReturn`].
pub type EntropyConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = EntropyConsumerContractReturn> + Send + 'a>>;

/// Higher-ranked function-pointer signature of [`super::run_entropy_consumer_contract`].
pub type EntropyConsumerContractFn = for<'a> fn(
    &'a EntropyCallDeps,
    EntropyContractParams,
    EntropyContractPayload,
) -> EntropyConsumerContractFuture<'a>;

/// Rendered secret-free diagnostic strings inspected by [`super::run_entropy_producer_contract`].
pub(super) struct RenderedDrawDiagnostics {
    pub(super) product_debug: String,
    pub(super) product_display: String,
    pub(super) view_debug: String,
    pub(super) view_display: String,
}

/// Diagnostic rendering function pointer used by producer contract verification.
pub(super) type RenderDrawDiagnosticsFn = fn(
    &crate::declaration::EntropyDrawProduct,
    &crate::declaration::EntropyDrawView,
) -> RenderedDrawDiagnostics;

/// Internal execution parameters for producer contract verification.
pub(super) struct ProducerContractExecutionParams {
    pub(super) contract_params: EntropyContractParams,
    pub(super) render_diagnostics: RenderDrawDiagnosticsFn,
}

/// Internal execution payload pairing the stage idempotency key with draw widths to encode and verify.
pub(super) struct ProducerContractExecutionPayload {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) sample_widths: Vec<usize>,
}

/// Named outcome of producer diagnostic conformance checking.
pub(super) type ProducerDrawDiagnosticCheckReturn = Result<(), EntropyProducerContractErrorReturn>;

/// Paired stage plan draw width and untrusted or mismatched request product for boundary refusal testing.
pub(super) struct BoundaryRefusalFixture {
    pub(super) plan_draw_byte_length: usize,
    pub(super) request_product: EntropyRequestProduct,
}

/// Named outcome of boundary refusal fixture preparation.
pub(super) type ConsumerBoundaryFixturesReturn =
    Result<Vec<BoundaryRefusalFixture>, EntropyDeclarationError>;

/// Named outcome of accepted request product encoding.
pub(super) type EncodedRequestProductsReturn =
    Result<Vec<EntropyRequestProduct>, EntropyDeclarationError>;

/// Internal execution payload for consumer contract verification.
pub(super) struct ConsumerContractExecutionPayload {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) accepted_widths: Vec<usize>,
    pub(super) boundary_fixtures: Vec<BoundaryRefusalFixture>,
    pub(super) malformed_cases: Vec<MalformedEntropyRequestCase>,
}
