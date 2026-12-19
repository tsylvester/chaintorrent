//! Closed identifier `ALL` arrays, canonical lowercase snake-case spellings, nonzero `u8` wire codes, boundary admissions, and [`SimulatedSwarmObjectKey::from_target`] for [`super`].

use crate::declaration::SwarmObjectTarget;

use super::interface::{
    SimulatedSwarmObjectKey, TransportPortContractPhase, TransportPortContractPhaseAdmissionReturn,
    TransportSimulatedWireFraming, TransportSimulatedWireFramingAdmissionReturn,
    TransportSubstituteDomain, TransportSubstituteDomainAdmissionReturn,
    TransportSubstituteFaultPersistence, TransportSubstituteFaultPersistenceAdmissionReturn,
};
use super::interface_violation::TransportPortContractViolation;

macro_rules! impl_substitute_identifier {
    (
        $ty:ident,
        $ret:ty,
        $domain:expr,
        $len:literal,
        [ $( $variant:ident => ($spelling:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete closed variant slice in strictly ascending `Ord` and `wire_code` order (`0_u8` reserved outside `ALL`).
            pub const ALL: [Self; $len] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $spelling ),+
                }
            }

            /// Returns the distinct nonzero `u8` wire code for this variant (`0_u8` reserved outside `ALL`).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code ),+
                }
            }

            /// Admits boundary text matching a variant in [`Self::ALL`] or fails closed with [`TransportPortContractViolation::UnknownIdentifierName`].
            pub fn try_from_name(name: &str) -> $ret {
                for candidate in Self::ALL {
                    if candidate.name() == name {
                        return Ok(candidate);
                    }
                }
                Err(TransportPortContractViolation::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a boundary `u8` wire code matching a variant in [`Self::ALL`] or fails closed with [`TransportPortContractViolation::UnknownWireCode`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                for candidate in Self::ALL {
                    if candidate.wire_code() == wire_code {
                        return Ok(candidate);
                    }
                }
                Err(TransportPortContractViolation::UnknownWireCode {
                    domain: $domain,
                    wire_code,
                })
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = TransportPortContractViolation;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = TransportPortContractViolation;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_substitute_identifier!(
    TransportSubstituteDomain,
    TransportSubstituteDomainAdmissionReturn,
    TransportSubstituteDomain::Domain,
    4,
    [
        Domain => ("domain", 1_u8),
        WireFraming => ("wire_framing", 2_u8),
        FaultPersistence => ("fault_persistence", 3_u8),
        PortContractPhase => ("port_contract_phase", 4_u8),
    ]
);

impl_substitute_identifier!(
    TransportSimulatedWireFraming,
    TransportSimulatedWireFramingAdmissionReturn,
    TransportSubstituteDomain::WireFraming,
    2,
    [
        LegacySha1PieceHashPassed => ("legacy_sha1_piece_hash_passed", 1_u8),
        NativeStreamingFrameReceived => ("native_streaming_frame_received", 2_u8),
    ]
);

impl_substitute_identifier!(
    TransportSubstituteFaultPersistence,
    TransportSubstituteFaultPersistenceAdmissionReturn,
    TransportSubstituteDomain::FaultPersistence,
    2,
    [
        OneShot => ("one_shot", 1_u8),
        Permanent => ("permanent", 2_u8),
    ]
);

impl_substitute_identifier!(
    TransportPortContractPhase,
    TransportPortContractPhaseAdmissionReturn,
    TransportSubstituteDomain::PortContractPhase,
    8,
    [
        PreconditionAndScopeCheck => ("precondition_and_scope_check", 1_u8),
        ProducerAndConsumerContracts => ("producer_and_consumer_contracts", 2_u8),
        RootTranslationAndObjectIsolation => ("root_translation_and_object_isolation", 3_u8),
        MultiHomedSharedObjectTransfer => ("multi_homed_shared_object_transfer", 4_u8),
        IncrementalStagingAndWindowAcquisition => ("incremental_staging_and_window_acquisition", 5_u8),
        HolderScopeAndDirectPortGate => ("holder_scope_and_direct_port_gate", 6_u8),
        CorruptedPieceMerkleRefusal => ("corrupted_piece_merkle_refusal", 7_u8),
        InterruptionAndMissingWindowResume => ("interruption_and_missing_window_resume", 8_u8),
    ]
);

impl SimulatedSwarmObjectKey {
    /// Projects the root-and-geometry storage key from a validated [`SwarmObjectTarget`] (`SW-01`, `EC-02`).
    #[must_use]
    pub fn from_target(target: &SwarmObjectTarget) -> Self {
        Self {
            object_role: target.form().object_kind.merkle_object_role(),
            object_root: target.decoded_root(),
            total_byte_length: target.total_byte_length(),
            piece_size_bytes: target.piece_size_bytes(),
            piece_count: target.piece_count(),
        }
    }
}
