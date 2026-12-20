//! Four-slot acceptance signature types, direct two-arm return aliases, and secret-free composition refusal for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyCrashRepetitionBehavior, CustodyDeclarationError, CustodyIdentifier,
    CustodyInputFormDescriptor, CustodyInputSlot, CustodyKdfProfile, CustodyMemberDeclaration,
    CustodyOperationKind, CustodyOutputFormDescriptor, CustodyRecoveryMode, CustodyStagePlanParams,
    CustodyUserPresenceMode, DeviceRole, RecipientEnvelopeAlgebra, WrappingKeyProtectionKind,
};

/// Fieldless collaborator-dependencies slot for [`super::accept_custody`].
///
/// Omits `Default` in production code because pure family acceptance invokes zero external or inner-family ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyAcceptanceDeps;

/// Fixed member capability declaration and stage plan parameters consumed by [`super::accept_custody`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyAcceptanceParams {
    /// Selected custody member's pre-fold static capability declaration.
    pub declaration: CustodyMemberDeclaration,
    /// Stage plan parameters governing role confinement, version, protection, KDF, presence, and finality wiring.
    pub plan_params: CustodyStagePlanParams,
}

/// Per-stage input form descriptor and optional pre-decode wrapper and key-scope observations checked by [`super::accept_custody`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyAcceptancePayload {
    /// Closed operation input form descriptor from [`crate::declaration`].
    pub input_form: CustodyInputFormDescriptor,
    /// Optional runtime idempotency-key scope observed ahead of decode (`None` during pre-fold DAG admission).
    pub observed_key_scope: Option<IdempotencyScopeKind>,
    /// Optional pre-decode [`SecretFormDescriptor`] set observed on secret-accepting operations.
    pub secret_slot_forms: BTreeSet<SecretFormDescriptor>,
    /// Optional pre-decode [`SingleUseFormDescriptor`] observed on `StoreErasedRzIssuanceSecret`.
    pub single_use_issuance_form: Option<SingleUseFormDescriptor>,
    /// Optional pre-decode [`EnvelopeSecretKeyFormDescriptor`] set observed on recipient-envelope provisioning.
    pub envelope_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
}

/// Uniquely owned secret-free thread-safe pre-run and pre-decode composition refusal returned by [`super::accept_custody`] (`IC-05`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyCompositionRefusal {
    /// Callee slot-relation, secret-custody, single-use issuance, or pairwise-algebra refusal from [`crate::declaration`].
    Declaration(CustodyDeclarationError),
    /// Member declaration does not support the planned [`CustodyOperationKind`].
    UnsupportedOperation {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Planned operation absent from `supported_operations`.
        operation: CustodyOperationKind,
    },
    /// Input form descriptor targets a different [`CustodyOperationKind`] than `plan_params`.
    OperationKindMismatch {
        /// Operation declared by stage plan parameters.
        planned_operation: CustodyOperationKind,
        /// Operation projected by `payload.input_form`.
        input_operation: CustodyOperationKind,
    },
    /// Member declaration does not support the planned [`DeviceRole`].
    UnsupportedDeviceRole {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Planned device role absent from `supported_device_roles`.
        device_role: DeviceRole,
    },
    /// Input form descriptor requires a different [`DeviceRole`] than `plan_params`.
    DeviceRoleMismatch {
        /// Device role declared by stage plan parameters.
        planned_role: DeviceRole,
        /// Device role projected by `payload.input_form`.
        input_role: DeviceRole,
    },
    /// Member declaration does not support the planned [`WrappingKeyProtectionKind`].
    UnsupportedWrappingProtection {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Planned protection kind absent from `supported_wrapping_protections`.
        wrapping_key_protection: WrappingKeyProtectionKind,
    },
    /// Input form descriptor carries a [`WrappingKeyProtectionKind`] disagreeing with `plan_params`.
    WrappingProtectionMismatch {
        /// Protection kind declared by stage plan parameters.
        planned_protection: WrappingKeyProtectionKind,
        /// Protection kind carried on `payload.input_form`.
        input_protection: WrappingKeyProtectionKind,
    },
    /// Member declaration does not support the planned [`CustodyKdfProfile`].
    UnsupportedKdfProfile {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Planned KDF profile absent from `supported_kdf_profiles`.
        kdf_profile: CustodyKdfProfile,
    },
    /// Input form descriptor carries a [`CustodyKdfProfile`] disagreeing with `plan_params`.
    KdfProfileMismatch {
        /// KDF profile declared by stage plan parameters.
        planned_kdf_profile: CustodyKdfProfile,
        /// KDF profile carried on `payload.input_form`.
        input_kdf_profile: CustodyKdfProfile,
    },
    /// Member declaration does not support the planned [`CustodyUserPresenceMode`].
    UnsupportedUserPresenceMode {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Planned user-presence mode absent from `supported_user_presence_modes`.
        user_presence_mode: CustodyUserPresenceMode,
    },
    /// Non-irreversible read-only custody stage cannot set `admits_crash_repetition = true`.
    ReadOnlyForbidsCrashRepetitionAdmission {
        /// Read-only custody operation refusing crash-repetition admission.
        operation: CustodyOperationKind,
    },
    /// Irreversible custody member may repeat after crash, but stage plan did not admit crash repetition.
    UnadmittedCrashRepetition {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Irreversible custody operation requiring repetition admission.
        operation: CustodyOperationKind,
        /// Member's declared crash-repetition behavior.
        behavior: CustodyCrashRepetitionBehavior,
    },
    /// Observed runtime [`IdempotencyScopeKind`] disagrees with stage plan's `execution_scope`.
    IdempotencyScopeMismatch {
        /// Expected execution scope (`None` for read-only, `Some` for irreversible stages).
        expected_scope: Option<ExecutionIdempotencyScopeKind>,
        /// Observed runtime idempotency scope kind.
        actual_scope: IdempotencyScopeKind,
    },
    /// Payload supplied a secret, single-use issuance, or recipient envelope descriptor for an operation that accepts no such slot.
    UnexpectedSlotDescriptor {
        /// Planned custody operation.
        operation: CustodyOperationKind,
        /// Disallowed input slot for `operation`.
        slot: CustodyInputSlot,
    },
    /// Accepted [`SecretFormDescriptor`] declared a byte length outside `[min_bytes, max_bytes]`.
    SecretByteLengthOutOfBounds {
        /// Out-of-bounds secret form descriptor.
        secret_form: SecretFormDescriptor,
        /// Inclusive minimum allowed secret byte length.
        min_bytes: usize,
        /// Inclusive maximum allowed secret byte length.
        max_bytes: usize,
    },
    /// Accepted [`SingleUseFormDescriptor`] declared a byte length outside `[min_bytes, max_bytes]`.
    SingleUseByteLengthOutOfBounds {
        /// Out-of-bounds single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
        /// Inclusive minimum allowed single-use byte length.
        min_bytes: usize,
        /// Inclusive maximum allowed single-use byte length.
        max_bytes: usize,
    },
    /// Member declaration does not support a required [`PrincipalIdFormDescriptor`].
    UnsupportedPrincipalIdForm {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required principal identity form absent from `supported_principal_id_forms`.
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Member declaration does not support a required [`SignatureSchemeId`].
    UnsupportedSigningScheme {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required signing scheme absent from `supported_signing_schemes`.
        signing_scheme: SignatureSchemeId,
    },
    /// Member declaration does not support a required [`HandshakeKeyCommitmentFormDescriptor`].
    UnsupportedHandshakeCommitmentForm {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required handshake commitment form absent from `supported_handshake_commitment_forms`.
        handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Member declaration does not support a required [`PqKeyCommitmentFormDescriptor`].
    UnsupportedPqAnchorForm {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required post-quantum anchor form absent from `supported_pq_anchor_forms`.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Member declaration does not support a required [`RecipientEnvelopeAlgebra`].
    UnsupportedRecipientEnvelopeAlgebra {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required recipient envelope algebra absent from `supported_recipient_envelope_algebras`.
        recipient_algebra: RecipientEnvelopeAlgebra,
    },
    /// Member declaration does not support the requested [`CustodyRecoveryMode`].
    UnsupportedRecoveryMode {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Requested recovery mode absent from `supported_recovery_modes`.
        recovery_mode: CustodyRecoveryMode,
    },
    /// Input or secret slot requires `Root` publisher derivation seed custody, but `supports_root_publisher_seed` is `false`.
    PublisherSeedUnsupported {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
    },
    /// Member declaration does not support the required [`IssuanceSecretFormDescriptor`].
    UnsupportedIssuanceSecretForm {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required issuance-secret form absent from `supported_erased_rz_issuance_forms`.
        issuance_secret_form: IssuanceSecretFormDescriptor,
    },
    /// Member declaration does not support a required held-envelope upgrade verification [`CredentialForm`] suite.
    UnsupportedUpgradeVerificationSuite {
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
        /// Required credential-KEM suite absent from `supported_upgrade_verification_suites`.
        credential_form: CredentialForm,
    },
}

/// Direct two-arm family acceptance return type carrying [`CustodyOutputFormDescriptor`] or [`CustodyCompositionRefusal`] with zero per-function wrapper.
pub type CustodyAcceptanceReturn = Result<CustodyOutputFormDescriptor, CustodyCompositionRefusal>;

/// Four-slot standalone acceptance function-pointer type implemented by [`super::accept_custody`].
pub type CustodyAcceptanceFn = fn(
    &CustodyAcceptanceDeps,
    CustodyAcceptanceParams,
    CustodyAcceptancePayload,
) -> CustodyAcceptanceReturn;

pub(super) type InternalAcceptanceCheckReturn = Result<(), CustodyCompositionRefusal>;

pub(super) struct ValidatedSlotObservations {
    pub(super) requests_publisher_seed: bool,
    pub(super) envelope_algebras: BTreeSet<RecipientEnvelopeAlgebra>,
}

pub(super) type InternalSlotObservationReturn =
    Result<ValidatedSlotObservations, CustodyCompositionRefusal>;
