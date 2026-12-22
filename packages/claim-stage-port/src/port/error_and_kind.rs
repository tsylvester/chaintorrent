//! Implementation of [`ClaimStageObservationKind`], [`ClaimStagePortValidationError`] `Display`/`Error::source`, and shared internal validation helpers for [`super`].

use std::collections::HashSet;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor,
};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct, SwarmLocatorScope};

use super::interface_error::{
    ClaimStageObservationKind, ClaimStageObservationKindAdmissionReturn,
    ClaimStagePortValidationError,
};

impl ClaimStageObservationKind {
    /// Complete ordered list of all [`ClaimStageObservationKind`] variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`, reserving `0_u8` outside `ALL`).
    pub const ALL: [Self; 3] = [Self::Unrecorded, Self::SettledOutput, Self::RefusedOutcome];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unrecorded => "unrecorded",
            Self::SettledOutput => "settled_output",
            Self::RefusedOutcome => "refused_outcome",
        }
    }

    /// Admits boundary text into [`ClaimStageObservationKind`], refusing unrecognized spellings fail-closed.
    pub fn try_from_name(name: &str) -> ClaimStageObservationKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            ClaimStagePortValidationError::UnrecognizedObservationKindName {
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the nonzero canonical `u8` wire code of `self` (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unrecorded => 1_u8,
            Self::SettledOutput => 2_u8,
            Self::RefusedOutcome => 3_u8,
        }
    }

    /// Admits a nonzero boundary wire code into [`ClaimStageObservationKind`], refusing `0_u8` and unrecognized codes fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> ClaimStageObservationKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(ClaimStagePortValidationError::InvalidObservationKindWireCode { wire_code })
    }
}

impl TryFrom<&str> for ClaimStageObservationKind {
    type Error = ClaimStagePortValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ClaimStageObservationKind {
    type Error = ClaimStagePortValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl Display for ClaimStagePortValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnrecognizedObservationKindName { unrecognized_name } => write!(
                f,
                "unrecognized observation kind name `{unrecognized_name}`"
            ),
            Self::InvalidObservationKindWireCode { wire_code } => {
                write!(f, "invalid observation kind wire code `{wire_code}`")
            }
            Self::ZeroVerifierKeyId => {
                write!(f, "verifier_key_id must not be all-zero")
            }
            Self::DisallowedVerifierKeyScheme {
                form_descriptor,
                scheme_id,
            } => write!(
                f,
                "verifier key commitment form `{}` disallows signature scheme `{}`",
                form_descriptor.name(),
                scheme_id.name()
            ),
            Self::InvalidVerifierKeyValidityWindow {
                valid_from_unix_seconds,
                valid_until_unix_seconds,
            } => write!(
                f,
                "invalid verifier key validity window [{valid_from_unix_seconds}, {valid_until_unix_seconds}]"
            ),
            Self::PrincipalNamespaceMismatch {
                caip2_namespace,
                principal_form,
            } => write!(
                f,
                "principal form `{}` disagrees with CAIP-2 namespace `{}`",
                principal_form.name(),
                caip2_namespace.name()
            ),
            Self::MissingVoucherSpendKey => {
                write!(
                    f,
                    "voucher_spend key is required for claim-voucher operations"
                )
            }
            Self::UnexpectedVoucherSpendKey { operation } => write!(
                f,
                "voucher_spend key is disallowed for operation `{}`",
                operation.name()
            ),
            Self::InvalidSidecarRootRole { actual_role } => write!(
                f,
                "sidecar root must carry role `sidecar`, got `{}`",
                actual_role.name()
            ),
            Self::LocatorCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            } => write!(
                f,
                "swarm locator count {actual_count} outside admitted bounds {min_count}..={max_count}"
            ),
            Self::InvalidLocatorScope {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "swarm locator scope `{}` disagrees with expected scope `{}`",
                actual_scope.name(),
                expected_scope.name()
            ),
            Self::MixedSwarmLocatorForms => {
                write!(f, "swarm locators must share a uniform SwarmLocatorForm")
            }
            Self::DuplicateSwarmLocator => {
                write!(f, "duplicate SwarmLocatorProduct entry in locator list")
            }
            Self::SidecarEntryCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            } => write!(
                f,
                "sidecar entry count {actual_count} outside admitted bounds {min_count}..={max_count}"
            ),
            Self::MixedSidecarEntryForms => {
                write!(
                    f,
                    "sidecar entries must share a uniform SidecarEntryFormDescriptor"
                )
            }
            Self::HashCardDisclosureDisallowed {
                hash_card_form,
                disclosure_mode,
            } => write!(
                f,
                "hash card form `{}` disallows plaintext disclosure mode `{}`",
                hash_card_form.name(),
                disclosure_mode.name()
            ),
            Self::ZeroSettlementTimestamp => {
                write!(f, "settled_at_unix_millis must be at least 1")
            }
            Self::ClaimedDeploymentCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            } => write!(
                f,
                "claimed deployment count {actual_count} outside admitted bounds {min_count}..={max_count}"
            ),
            Self::DuplicateClaimedDeploymentId => {
                write!(f, "duplicate DeploymentId entry in claimed_deployment_ids")
            }
            Self::InvalidClaimSetRootRole { actual_role } => write!(
                f,
                "claim-set root must carry role `claim_set`, got `{}`",
                actual_role.name()
            ),
            Self::LiveParameterSetCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "live parameter-set count {actual_count} outside admitted bounds {min_count}..={max_count}"
            ),
            Self::InvalidHandoverAcceptancePolicy { actual_policy } => write!(
                f,
                "handover acceptance output requires `encrypted_with_compatibility_proof`, got `{}`",
                actual_policy.name()
            ),
            Self::InvalidHandoverAcceptanceCustodyMode { actual_mode } => write!(
                f,
                "handover acceptance output requires `encrypted_single_use_claim_once`, got `{}`",
                actual_mode.name()
            ),
            Self::StatementProofMismatch => {
                write!(
                    f,
                    "delivery statement expected_proof_form disagrees with delivery proof form"
                )
            }
            Self::EnvelopeMismatch => {
                write!(
                    f,
                    "envelope product form or algebra disagrees with declared expectation"
                )
            }
            Self::InvalidAddedSidecarMutationPolicy { actual_policy } => write!(
                f,
                "added-sidecar output requires `append_for_newly_live_set`, got `{}`",
                actual_policy.name()
            ),
            Self::InvalidPlaintextRootRole { actual_role } => write!(
                f,
                "plaintext root must carry role `plaintext`, got `{}`",
                actual_role.name()
            ),
            Self::InvalidCiphertextRootRole { actual_role } => write!(
                f,
                "ciphertext root must carry role `ciphertext`, got `{}`",
                actual_role.name()
            ),
            Self::CoveredParameterSetCountOutOfBounds {
                min_count,
                max_count,
                actual_count,
            } => write!(
                f,
                "covered parameter-set digest count {actual_count} outside admitted bounds {min_count}..={max_count}"
            ),
            Self::DuplicateCoveredParameterSetDigest => {
                write!(
                    f,
                    "duplicate ParameterSetDigest entry in covered_parameter_set_digests"
                )
            }
            Self::InvalidReplacementDeliveryPurpose { actual_purpose } => write!(
                f,
                "voluntary credential replacement requires `replacement` delivery purpose, got `{}`",
                actual_purpose.name()
            ),
            Self::InvalidReplacementIntervalForm { actual_form } => write!(
                f,
                "voluntary credential replacement requires `post_genesis_positive` interval form, got `{}`",
                actual_form.name()
            ),
            Self::InvalidRetirementLifecycleAction { actual_action } => write!(
                f,
                "parameter-set retirement output requires `retire_when_zero_live_entitlements`, got `{}`",
                actual_action.name()
            ),
            Self::NonZeroRemainingLiveEntitlements {
                remaining_live_entitlement_count,
            } => write!(
                f,
                "parameter-set retirement requires 0 remaining live entitlements, got {remaining_live_entitlement_count}"
            ),
        }
    }
}

impl Error for ClaimStagePortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

pub(super) const fn voucher_caip2_namespace(
    voucher_form: ClaimVoucherFormDescriptor,
) -> Caip2ChainNamespace {
    match voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => Caip2ChainNamespace::Eip155,
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => Caip2ChainNamespace::ChainPq,
    }
}

pub(super) const fn principal_matches_caip2_namespace(
    namespace: Caip2ChainNamespace,
    principal_form: PrincipalIdFormDescriptor,
) -> bool {
    match (namespace, principal_form) {
        (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::EvmBytes20)
        | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::ProtocolBytes64) => true,
        (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::ProtocolBytes64)
        | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::EvmBytes20) => false,
    }
}

pub(super) const fn chain_forms_matches_caip2_namespace(
    namespace: Caip2ChainNamespace,
    chain_forms: SuiteChainFormsIdentifier,
) -> bool {
    match (namespace, chain_forms) {
        (Caip2ChainNamespace::Eip155, SuiteChainFormsIdentifier::Evm)
        | (Caip2ChainNamespace::ChainPq, SuiteChainFormsIdentifier::ChainPq) => true,
        (Caip2ChainNamespace::Eip155, SuiteChainFormsIdentifier::ChainPq)
        | (Caip2ChainNamespace::ChainPq, SuiteChainFormsIdentifier::Evm) => false,
    }
}

pub(super) const fn entitlement_matches_caip2_namespace(
    namespace: Caip2ChainNamespace,
    entitlement_form: EntitlementIdFormDescriptor,
) -> bool {
    match (namespace, entitlement_form) {
        (Caip2ChainNamespace::Eip155, EntitlementIdFormDescriptor::EvmUint256)
        | (Caip2ChainNamespace::ChainPq, EntitlementIdFormDescriptor::ProtocolBytes64) => true,
        (Caip2ChainNamespace::Eip155, EntitlementIdFormDescriptor::ProtocolBytes64)
        | (Caip2ChainNamespace::ChainPq, EntitlementIdFormDescriptor::EvmUint256) => false,
    }
}

pub(super) fn validate_swarm_locators(
    locators: &[SwarmLocatorProduct],
    expected_scope: SwarmLocatorScope,
    max_count: usize,
) -> Result<SwarmLocatorForm, ClaimStagePortValidationError> {
    let Some(first) = locators.first() else {
        return Err(ClaimStagePortValidationError::LocatorCountOutOfBounds {
            min_count: 1,
            max_count,
            actual_count: 0,
        });
    };
    if locators.len() > max_count {
        return Err(ClaimStagePortValidationError::LocatorCountOutOfBounds {
            min_count: 1,
            max_count,
            actual_count: locators.len(),
        });
    }
    let uniform_form = first.form();
    let mut seen: HashSet<&SwarmLocatorProduct> = HashSet::with_capacity(locators.len());
    for locator in locators {
        let form = locator.form();
        if form.scope() != expected_scope {
            return Err(ClaimStagePortValidationError::InvalidLocatorScope {
                expected_scope,
                actual_scope: form.scope(),
            });
        }
        if form != uniform_form {
            return Err(ClaimStagePortValidationError::MixedSwarmLocatorForms);
        }
        if !seen.insert(locator) {
            return Err(ClaimStagePortValidationError::DuplicateSwarmLocator);
        }
    }
    Ok(uniform_form)
}
