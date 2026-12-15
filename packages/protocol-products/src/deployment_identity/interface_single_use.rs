//! Move-only single-use `deployment_id` custody types (`FF-04`) and secret-free [`DeploymentIdentityError`] surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseWrapper, SingleUseWrapperError,
};
use canonical_codec::field_frame::CanonicalCodecError;

use super::interface::{
    ContentTermsFormDescriptor, ContentTermsPolicyIdentifier, DeploymentId,
    DeploymentIdFormDescriptor, DeploymentIdView, DeploymentIdentityDomain,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};

/// Form-encoder input parameters for [`SingleUseDeploymentId::try_new`] (`FF-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseDeploymentIdConstructorParams {
    /// Closed form descriptor governing canonical `bytes64` ABI layout and single-use wrapper custody.
    pub form_descriptor: DeploymentIdFormDescriptor,
    /// Non-zero `64`-byte deployment allocation view.
    pub view: DeploymentIdView,
}

/// Two-arm form-encoder return type for [`SingleUseDeploymentId::try_new`].
pub type SingleUseDeploymentIdTryNewReturn = Result<SingleUseDeploymentId, DeploymentIdentityError>;

/// Move-only single-use boundary product wrapping a registry-assigned non-reusable `deployment_id` allocation (`FF-04`).
pub struct SingleUseDeploymentId {
    pub(super) form_descriptor: DeploymentIdFormDescriptor,
    pub(super) wrapper: SingleUseWrapper,
}

/// Secret-free consumption receipt paired with the recorded [`DeploymentId`] returned by [`SingleUseDeploymentId::commit`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseDeploymentIdCommitOutcome {
    /// Secret-free consumption receipt emitted by [`SingleUseWrapper::commit`].
    pub commit_receipt: SingleUseCommitReceipt,
    /// Recorded canonical [`DeploymentId`] bound on commit consumption.
    pub deployment_id: DeploymentId,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`DeploymentIdentityError`] with the unconsumed [`SingleUseDeploymentId`].
pub struct SingleUseDeploymentIdCommitError {
    pub(super) reason: DeploymentIdentityError,
    pub(super) unconsumed: SingleUseDeploymentId,
}

/// Two-arm consuming transition return type for [`SingleUseDeploymentId::commit`].
pub type SingleUseDeploymentIdCommitReturn =
    Result<SingleUseDeploymentIdCommitOutcome, SingleUseDeploymentIdCommitError>;

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeploymentIdentityError {
    CanonicalCodec(CanonicalCodecError),
    SecretWrapper(SecretWrapperError),
    SingleUseWrapper(SingleUseWrapperError),
    EmptyProductEncoding,
    UnsupportedEncodingVersion {
        wire_code: u8,
    },
    UnknownIdentifierName {
        domain: DeploymentIdentityDomain,
        unrecognized_name: String,
    },
    UnknownWireCode {
        domain: DeploymentIdentityDomain,
        wire_code: u8,
    },
    PricedDeploymentRequiresSoftOrHigherTier {
        attempted_tier: SettlementTierIdentifier,
    },
    DigestContextExceedsMaximum {
        actual_bytes: usize,
        max_bytes: usize,
    },
    DigestTranscriptLengthOverflow {
        context_bytes: usize,
        encoding_bytes: usize,
    },
    ZeroDeploymentId,
    ZeroCompatibilitySuiteId,
    ZeroParameterSetDigest,
    PrincipalIdFormMismatch {
        expected_form: PrincipalIdFormDescriptor,
        actual_form: PrincipalIdFormDescriptor,
    },
    ZeroPrincipalId {
        form_descriptor: PrincipalIdFormDescriptor,
    },
    EntitlementIdFormMismatch {
        expected_form: EntitlementIdFormDescriptor,
        actual_form: EntitlementIdFormDescriptor,
    },
    ZeroEntitlementId {
        form_descriptor: EntitlementIdFormDescriptor,
    },
    IntervalIndexFormMismatch {
        expected_form: IntervalIndexFormDescriptor,
        actual_form: IntervalIndexFormDescriptor,
    },
    NonZeroGenesisInterval {
        actual_interval: u64,
    },
    ZeroPostGenesisInterval,
    PaymentAssetIdFormMismatch {
        expected_form: PaymentAssetIdFormDescriptor,
        actual_form: PaymentAssetIdFormDescriptor,
    },
    PaymentAssetKindMismatch {
        expected_kind: PaymentAssetKindIdentifier,
        actual_kind: PaymentAssetKindIdentifier,
    },
    ZeroPaymentAssetId,
    InvalidCaip19AssetType {
        byte_length: usize,
    },
    ContentTermsFormMismatch {
        expected_form: ContentTermsFormDescriptor,
        actual_form: ContentTermsFormDescriptor,
    },
    ContentTermsPolicyMismatch {
        expected_policy: ContentTermsPolicyIdentifier,
        actual_policy: ContentTermsPolicyIdentifier,
    },
    InvalidLicenseIdentifier {
        byte_length: usize,
    },
    ZeroContentTermsDigest,
    InvalidContentTermsText {
        byte_length: usize,
    },
    ProjectContentTermsMissingObligations {
        obligates_entitlement_for_use: bool,
        obligates_license_per_distributed_copy: bool,
    },
}
