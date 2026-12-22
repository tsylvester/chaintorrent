//! Uniquely owned secret-free typed declaration error surface [`IdentityStageDeclarationError`] for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};

use super::interface::{
    IdentityDevicePermission, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageDeclarationDomain, IdentityStageDeclarationSetKind, IdentityStageOperationKind,
    IdentityStageOutputFormDescriptor,
};

/// Uniquely owned secret-free typed declaration, plan, fresh-input, and boundary-output error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageDeclarationError {
    /// Unrecognized boundary spelling for a closed identifier or policy enum.
    UnknownIdentifierName {
        /// Closed identifier domain that refused `unrecognized_name`.
        domain: IdentityStageDeclarationDomain,
        /// Unrecognized boundary spelling string.
        unrecognized_name: String,
    },
    /// Required member-declaration `BTreeSet` field was empty.
    EmptyDeclarationSet {
        /// Closed declaration set kind that was empty.
        set_kind: IdentityStageDeclarationSetKind,
    },
    /// Pairwise pairing algebra appeared inside a recipient-delivery declaration set (`IW-03`, `IW-05`).
    NonRecipientEnvelopeFormInRecipientSet {
        /// Disallowed non-recipient envelope algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Recipient-delivery algebra appeared inside a `Q17g` pairwise declaration set (`IW-05`, `X33`).
    NonPairwiseEnvelopeFormInPairwiseSet {
        /// Disallowed non-pairwise envelope algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// `operation_side_effects` keys did not match `accepted_operations` identically.
    OperationSideEffectKeySetMismatch {
        /// First operation missing from one side of the key-set equality check.
        operation: IdentityStageOperationKind,
    },
    /// `CAIP-2` chain namespace disagreed with `SuiteChainFormsIdentifier` (`IW-07`, `LC-13`).
    Caip2NamespaceMismatchForChainForms {
        /// Selected chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Actual `CAIP-2` chain namespace carried on `caip2_chain_id`.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Signing origin disallowed the operation's required signed-intent form (`IW-07`).
    SigningOriginDisallowsIntentForm {
        /// Selected signing origin.
        signing_origin: IdentitySigningOrigin,
        /// Disallowed signed-intent form descriptor.
        intent_form: SignedIntentFormDescriptor,
    },
    /// Stage plan declared zero `IW-02` required custody capabilities.
    EmptyRequiredCustodyCapabilities,
    /// Reader device attempted an operation or recovery mode restricted to [`IdentityDeviceRole::Root`] (`IW-05`, `LC-13`).
    RootDeviceRoleRequired {
        /// Operation that requires root device authority.
        operation: IdentityStageOperationKind,
    },
    /// Handshake key-commitment form was disallowed for identity binding on `chain_forms` (`IW-03`, `X33`).
    HandshakeFormDisallowedForBinding {
        /// Selected chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed handshake key-commitment form descriptor.
        handshake_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Non-recipient algebra supplied where a recipient-delivery envelope algebra is required (`IW-01`, `IW-03`, `IW-05`).
    NonRecipientEnvelopeAlgebra {
        /// Disallowed non-recipient envelope algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// Credential form was incompatible with the selected recipient envelope algebra (`IW-01`, `IW-03`).
    IncompatibleCredentialFormForEnvelopeAlgebra {
        /// Selected recipient envelope algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Incompatible credential form.
        credential_form: CredentialForm,
    },
    /// Algebraic capability choice was disallowed for `chain_forms` (`IW-03`, `X33`).
    CapabilityChoiceDisallowedForChainForms {
        /// Selected chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed algebraic capability choice.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Non-pairwise algebra supplied for `Q17g` reader pairing (`IW-05`, `X33`).
    NonPairwisePairingAlgebra {
        /// Disallowed non-pairwise envelope algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
    },
    /// `Q17g` reader pairing targeted a non-`Reader` device role (`IW-05`).
    PairingTargetMustBeReader {
        /// Disallowed target device role.
        target_device_role: IdentityDeviceRole,
    },
    /// Device signature scheme was disallowed on `chain_forms` (`IW-05`, `LC-13`, `X33`).
    DeviceSchemeDisallowed {
        /// Selected chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed device signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Device admission or rescoping supplied an empty permission set (`IW-05`, `LC-13`).
    EmptyDevicePermissionSet,
    /// Permission was disallowed for `role` (`ControlBranch` on `Reader`, `IW-05`, `LC-13`).
    PermissionDisallowedForDeviceRole {
        /// Target device role.
        role: IdentityDeviceRole,
        /// Disallowed device permission.
        permission: IdentityDevicePermission,
    },
    /// Revocation state-view freshness age was zero (on plan ceiling) or exceeded `max_seconds` (`EC-04`).
    InvalidRevocationViewAgeBound {
        /// Supplied age or ceiling in seconds.
        actual_seconds: u32,
        /// Inclusive upper bound in seconds (`MAX_REVOCATION_VIEW_AGE_SECONDS`).
        max_seconds: u32,
    },
    /// Revoked-device local purge omitted `PersistedEnvelopes` or `RecipientEnvelopeSecrets` (`EC-04`).
    IncompleteRevokedDevicePurgeTargets,
    /// Custody adapter version was zero (`< MIN_CUSTODY_ADAPTER_VERSION`, `IW-02`).
    ZeroCustodyAdapterVersion,
    /// Custody upgrade plan declared zero protected secret material kinds (`IW-02`).
    EmptyProtectedSecretKinds,
    /// `MemoryOnly` secret material kind was supplied to custody persistence or upgrade (`IW-04`).
    MemoryOnlySecretKindForbiddenInCustody {
        /// Disallowed `MemoryOnly` secret material kind.
        material_kind: SecretMaterialKind,
    },
    /// Authority rotation requested on a non-`ExplicitPublisher` posture (`IW-06`).
    AuthorityRotationRequiresExplicitPublisher {
        /// Disallowed deployment authority posture.
        actual_posture: DeploymentAuthorityPosture,
    },
    /// Output form descriptor did not match the declared `operation_kind`.
    OutputFormOperationMismatch {
        /// Expected identity-stage operation kind.
        expected_operation: IdentityStageOperationKind,
        /// Mismatched output form descriptor.
        actual_output_form: IdentityStageOutputFormDescriptor,
    },
    /// Output form bundle declared zero input-slot provenance inheritance links.
    EmptyOutputFieldInheritance,
    /// `Q17g` pairing fresh input carried a non-`PresenceConfirmationNonce` single-use token (`IW-05`).
    InvalidPresenceConfirmationForm {
        /// Disallowed single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// `Q17g` pairing fresh input carried non-pairwise wrap coins (`IW-05`, `X33`).
    InvalidPairwiseWrapCoinsForm {
        /// Disallowed wrap-coins form descriptor.
        actual_form: WrapCoinsFormDescriptor,
    },
    /// Custody upgrade fresh input carried an all-zero `64`-byte `wrapping_key_id` (`IW-02`).
    ZeroCustodyWrappingKeyId,
    /// Custody upgrade fresh input carried an all-zero `64`-byte `derivation_params_digest` (`IW-02`).
    ZeroCustodyDerivationParamsDigest,
    /// Authority rotation fresh input or output named the same principal for current/previous and successor (`IW-06`).
    UnchangedAuthorityPrincipal,
    /// `Q17g` pairing output carried a non-pairwise envelope product (`IW-05`).
    NonPairwiseSyncEnvelopeForm {
        /// Disallowed envelope product form descriptor.
        actual_form: EnvelopeProductFormDescriptor,
    },
    /// Custody upgrade output failed to advance `active_adapter_version` strictly past `previous_version` (`IW-02`).
    CustodyUpgradeVersionDidNotAdvance {
        /// Retired previous custody adapter version.
        previous_version: u32,
        /// Non-advancing active custody adapter version.
        active_version: u32,
    },
}
