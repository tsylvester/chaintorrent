//! Closed identifier `ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `TryFrom`, and failure-category disposition/recovery mappings for [`super`].

use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition,
};

use super::interface::{
    AppleNotarizationErrorAdmissionError, AppleNotarizationErrorDomain,
    AppleNotarizationErrorDomainAdmissionReturn, AppleNotarizationFailureCategory,
    AppleNotarizationFailureCategoryAdmissionReturn, InternalErrorAdmissionReturn,
    SecurityFrameworkFailureReason, SecurityFrameworkFailureReasonAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: AppleNotarizationErrorDomain,
    candidate: &str,
) -> InternalErrorAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(
        AppleNotarizationErrorAdmissionError::UnrecognizedIdentifierName {
            domain,
            unrecognized_name: candidate.to_owned(),
        },
    )
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: AppleNotarizationErrorDomain,
    wire_code: u8,
) -> InternalErrorAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(AppleNotarizationErrorAdmissionError::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_wire_coded_closed_enum {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( $variant:ident => ($name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = AppleNotarizationErrorAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = AppleNotarizationErrorAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_closed_enum!(
    AppleNotarizationErrorDomain,
    AppleNotarizationErrorDomainAdmissionReturn,
    AppleNotarizationErrorDomain::Domain,
    3,
    [
        Domain => ("domain", 1_u8),
        FailureCategory => ("failure_category", 2_u8),
        SecurityFrameworkFailureReason => ("security_framework_failure_reason", 3_u8),
    ]
);

impl_wire_coded_closed_enum!(
    AppleNotarizationFailureCategory,
    AppleNotarizationFailureCategoryAdmissionReturn,
    AppleNotarizationErrorDomain::FailureCategory,
    6,
    [
        ArtifactIntegrity => ("artifact_integrity", 1_u8),
        PlatformCompatibility => ("platform_compatibility", 2_u8),
        SignerLifecycle => ("signer_lifecycle", 3_u8),
        NotarizationTrust => ("notarization_trust", 4_u8),
        BoundaryContract => ("boundary_contract", 5_u8),
        HostSecurityFramework => ("host_security_framework", 6_u8),
    ]
);

impl AppleNotarizationFailureCategory {
    /// Deterministic pre-effect disposition derived strictly from this failure category.
    #[must_use]
    pub const fn pre_effect_disposition(self) -> PreEffectArtifactVerifierDisposition {
        match self {
            Self::ArtifactIntegrity
            | Self::PlatformCompatibility
            | Self::SignerLifecycle
            | Self::NotarizationTrust
            | Self::BoundaryContract => PreEffectArtifactVerifierDisposition::ValueRefusal,
            Self::HostSecurityFramework => PreEffectArtifactVerifierDisposition::PreEffectFailure,
        }
    }

    /// Widened concrete-independent [`ArtifactVerifierDisposition`] derived from [`Self::pre_effect_disposition`].
    #[must_use]
    pub const fn disposition(self) -> ArtifactVerifierDisposition {
        self.pre_effect_disposition().into_disposition()
    }

    /// Closed fail-closed [`ArtifactVerifierRecoveryAction`] derived strictly from this failure category (`XA-04`).
    #[must_use]
    pub const fn recovery_action(self) -> ArtifactVerifierRecoveryAction {
        match self.pre_effect_disposition() {
            PreEffectArtifactVerifierDisposition::ValueRefusal => {
                ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
            }
            PreEffectArtifactVerifierDisposition::PreEffectFailure => {
                ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
            }
        }
    }
}

impl_wire_coded_closed_enum!(
    SecurityFrameworkFailureReason,
    SecurityFrameworkFailureReasonAdmissionReturn,
    AppleNotarizationErrorDomain::SecurityFrameworkFailureReason,
    4,
    [
        CodeSignatureApiRejected => ("code_signature_api_rejected", 1_u8),
        NotarizationTicketApiRejected => ("notarization_ticket_api_rejected", 2_u8),
        TrustEvaluationUnavailable => ("trust_evaluation_unavailable", 3_u8),
        VerificationDeadlineExceeded => ("verification_deadline_exceeded", 4_u8),
    ]
);
