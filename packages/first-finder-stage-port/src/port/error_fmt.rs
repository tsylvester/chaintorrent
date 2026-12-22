//! Secret-free `Display` and `std::error::Error` (with delegated `source`) implementations for [`FirstFinderStagePortValidationError`] in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface_error::FirstFinderStagePortValidationError;

impl Display for FirstFinderStagePortValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized port identifier spelling '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized port wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::LifecycleActionDisallowedForPhaseFinality {
                phase,
                finality_mode,
                lifecycle_action,
            } => write!(
                f,
                "lifecycle action '{}' is disallowed for phase '{}' with finality mode '{}'",
                lifecycle_action.name(),
                phase.name(),
                finality_mode.name()
            ),
            Self::InvalidUpstreamPackageKey {
                byte_length,
                max_bytes,
            } => write!(
                f,
                "upstream package key invalid (byte_length={byte_length}, max_bytes={max_bytes})"
            ),
            Self::NonUniversalPlaintextRoot { actual_form } => write!(
                f,
                "foreground plaintext root must be universal PlaintextPublic, got {actual_form:?}"
            ),
            Self::PlaintextOutboardFormDisagreement {
                expected_codec,
                actual_form,
            } => write!(
                f,
                "plaintext outboard must be PlaintextPublic with codec '{}', got {actual_form:?}",
                expected_codec.name()
            ),
            Self::InvalidUpstreamAttestationScheme {
                presence,
                actual_scheme,
            } => write!(
                f,
                "invalid upstream attestation scheme {actual_scheme:?} for presence '{}'",
                presence.name()
            ),
            Self::TarballByteLengthOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "tarball byte length {actual_bytes} outside [{min_bytes}, {max_bytes}]"
            ),
            Self::ForegroundServeMustPrecedeBackgroundBootstrap => write!(
                f,
                "foreground CAS serve must precede background bootstrap completion"
            ),
            Self::ReleaseSetDisallowsStatementForm {
                release_form,
                statement_form,
            } => write!(
                f,
                "release compatibility set '{}' disallows statement form '{}'",
                release_form.name(),
                statement_form.name()
            ),
            Self::InvalidPayloadCipherIvForm {
                expected_bytes,
                actual_form,
            } => write!(
                f,
                "payload cipher IV must be PublicUnscoped PayloadCipherIv of {expected_bytes} bytes, got {actual_form}"
            ),
            Self::GroupIndexListOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "group index list length {actual_count} outside 1..={max_count}"
            ),
            Self::PieceGeometryGroupIndexDisagreement {
                geometry_encoding,
                group_index_encoding,
            } => write!(
                f,
                "group index wire encoding '{}' disagrees with piece geometry encoding '{}'",
                group_index_encoding.name(),
                geometry_encoding.name()
            ),
            Self::PieceGroupKeyCountDisagreement {
                expected_count,
                actual_count,
            } => write!(
                f,
                "piece-group key count {actual_count} disagrees with group index count {expected_count}"
            ),
            Self::PieceGroupKeyCounterLayoutDisagreement {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "piece-group key counter layout '{}' disagrees with piece geometry layout '{}'",
                actual_layout.name(),
                expected_layout.name()
            ),
            Self::InvalidBootstrapMerkleRoot {
                expected_role,
                actual_form,
            } => write!(
                f,
                "bootstrap Merkle root must carry role '{}', got {actual_form:?}",
                expected_role.name()
            ),
            Self::BootstrapCommitmentSchemeDisagreement {
                ciphertext_scheme,
                sidecar_scheme,
            } => write!(
                f,
                "ciphertext root scheme '{}' disagrees with sidecar root scheme '{}'",
                ciphertext_scheme.name(),
                sidecar_scheme.name()
            ),
            Self::InvalidTransientSecret {
                expected_kind,
                actual_form,
            } => write!(
                f,
                "transient bootstrap secret must be memory-only '{}', got {actual_form}",
                expected_kind.name()
            ),
            Self::TrapdoorIntermediatePolicyDisagreement {
                uses_lattice,
                has_trapdoor_intermediate,
            } => write!(
                f,
                "trapdoor intermediate presence ({has_trapdoor_intermediate}) disagrees with lattice policy ({uses_lattice})"
            ),
            Self::DependencyClosureRootsDisagreement {
                origin,
                actual_count,
                max_count,
            } => write!(
                f,
                "dependency-closure asset root count {actual_count} violates origin '{}' ceiling {max_count}",
                origin.name()
            ),
            Self::NonUniversalDependencyClosureRoot { actual_form } => write!(
                f,
                "dependency-closure asset root must be universal PlaintextPublic, got {actual_form:?}"
            ),
            Self::NonAssetEscrowParameterSet { actual_scope } => write!(
                f,
                "escrow parameter set must declare asset identity scope, got '{}'",
                actual_scope.name()
            ),
            Self::EscrowCredentialFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "escrow credential form '{}' disagrees with expected '{}'",
                actual_form.name(),
                expected_form.name()
            ),
            Self::NonMintReissueWitness { actual_origin } => write!(
                f,
                "self-grant reissue witness must declare mint_issuance origin, got '{}'",
                actual_origin.name()
            ),
            Self::SidecarCollectionOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "sidecar collection length {actual_count} outside 1..={max_count}"
            ),
            Self::SidecarCollectionArityDisagreement {
                capsule_count,
                encapsulated_key_count,
                wrapped_key_count,
                sidecar_entry_count,
            } => write!(
                f,
                "sidecar collection counts disagree (capsules={capsule_count}, encapsulated_keys={encapsulated_key_count}, wrapped_keys={wrapped_key_count}, sidecar_entries={sidecar_entry_count})"
            ),
            Self::SidecarWrapSuiteDisagreement {
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "sidecar wrap suite '{}' disagrees with uniform suite '{}'",
                actual_suite.name(),
                expected_suite.name()
            ),
            Self::WrappedPieceGroupKeyCounterLayoutDisagreement {
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "wrapped piece-group key counter layout '{}' disagrees with uniform layout '{}'",
                actual_layout.name(),
                expected_layout.name()
            ),
            Self::IncompatibleSidecarWrapSuite {
                credential_form,
                wrap_suite,
            } => write!(
                f,
                "sidecar wrap suite '{}' is incompatible with credential form '{}'",
                wrap_suite.name(),
                credential_form.name()
            ),
            Self::IncompatibleSelfGrantEnvelopeOrCoins => write!(
                f,
                "self-grant recipient envelope public key, envelope, and wrap coins disagree"
            ),
            Self::SelfGrantStatementRefusesMint { statement_form } => write!(
                f,
                "self-grant delivery statement '{}' refuses mint delivery purpose",
                statement_form.name()
            ),
            Self::IncompatibleSelfGrantDelivery {
                expected_proof_form,
                actual_proof_form,
            } => write!(
                f,
                "self-grant proof form '{}' disagrees with expected '{}'",
                actual_proof_form.name(),
                expected_proof_form.name()
            ),
            Self::NonGenesisSelfGrantInterval { actual_form } => write!(
                f,
                "self-grant interval must be genesis_zero, got '{}'",
                actual_form.name()
            ),
            Self::NonEscrowHashCard { actual_form } => write!(
                f,
                "First Finder deployment hash card must be first_finder_escrow_public, got '{}'",
                actual_form.name()
            ),
            Self::DisallowedEscrowContentTerms { actual_form } => write!(
                f,
                "First Finder escrow content terms must be rights_holder, got '{}'",
                actual_form.name()
            ),
            Self::NonInitialAuthorityPqAnchor { actual_form } => write!(
                f,
                "authority PQ anchor must be initial_ml_dsa_87_anchor, got '{}'",
                actual_form.name()
            ),
            Self::SignedIntentChainOrPrincipalDisagreement {
                expected_namespace,
                actual_namespace,
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "signed intent namespace '{}' / principal '{}' disagrees with expected '{}' / '{}'",
                actual_namespace.name(),
                actual_principal_form.name(),
                expected_namespace.name(),
                expected_principal_form.name()
            ),
            Self::SwarmLocatorCollectionOutOfBounds {
                expected_scope,
                actual_count,
                max_count,
            } => write!(
                f,
                "swarm locator collection for scope '{}' has length {actual_count} outside 1..={max_count}",
                expected_scope.name()
            ),
            Self::SwarmLocatorScopeOrSchemeDisagreement {
                expected_scope,
                expected_scheme,
                actual_form,
            } => write!(
                f,
                "swarm locator form {actual_form:?} disagrees with scope '{}' and scheme '{}'",
                expected_scope.name(),
                expected_scheme.name()
            ),
            Self::SwarmLocatorFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "swarm locator list mixes form {actual_form:?} with expected uniform {expected_form:?}"
            ),
            Self::CandidatePeerCollectionOutOfBounds {
                actual_count,
                max_count,
            } => write!(
                f,
                "initial candidate peer count {actual_count} exceeds maximum {max_count}"
            ),
            Self::CandidatePeerSchemeDisagreement {
                expected_scheme,
                actual_scheme,
            } => write!(
                f,
                "candidate peer scheme '{}' disagrees with deployment scheme '{}'",
                actual_scheme.name(),
                expected_scheme.name()
            ),
            Self::CrossSlotGroupCountDisagreement {
                deployment_group_count,
                sidecar_group_count,
            } => write!(
                f,
                "cross-slot group count disagreement: deployment has {deployment_group_count}, sidecar has {sidecar_group_count}"
            ),
            Self::CrossSlotCounterLayoutDisagreement {
                deployment_layout,
                sidecar_layout,
            } => write!(
                f,
                "cross-slot counter layout disagreement: deployment '{}', sidecar '{}'",
                deployment_layout.name(),
                sidecar_layout.name()
            ),
            Self::CrossSlotCommitmentSchemeDisagreement {
                deployment_scheme,
                locator_scheme,
            } => write!(
                f,
                "cross-slot commitment scheme disagreement: deployment '{}', locators '{}'",
                deployment_scheme.name(),
                locator_scheme.name()
            ),
            Self::InvalidDeploymentIdCommitReceipt {
                expected_form,
                actual_form,
                commit_mode,
            } => write!(
                f,
                "deployment_id commit receipt form {actual_form} (mode '{}') invalid for expected {expected_form}",
                commit_mode.name()
            ),
            Self::RaceLoserCannotRetainIssuanceSecret => write!(
                f,
                "escrow race loser cannot retain escrow issuance-secret custody"
            ),
            Self::RaceLoserRequiresMaterialZeroization => write!(
                f,
                "loser_material_zeroized flag disagrees with race_disposition zeroization requirement"
            ),
            Self::CanonicalWinnerRequiresSeedingAndSelfGrant => write!(
                f,
                "canonical escrow winner completion requires active persistent seeding and settled self-grant"
            ),
            Self::CheckpointFencingTokenDisagreement {
                expected_token,
                envelope_token,
            } => write!(
                f,
                "checkpoint settlement envelope fencing token {envelope_token} disagrees with expected lease grant {expected_token}"
            ),
            Self::Declaration(inner) => write!(f, "declaration validation failed: {inner}"),
            Self::ErrorValidation(inner) => {
                write!(
                    f,
                    "single-use recovery collection validation failed: {inner}"
                )
            }
        }
    }
}

impl Error for FirstFinderStagePortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner.as_ref()),
            Self::ErrorValidation(inner) => Some(inner.as_ref()),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::LifecycleActionDisallowedForPhaseFinality { .. }
            | Self::InvalidUpstreamPackageKey { .. }
            | Self::NonUniversalPlaintextRoot { .. }
            | Self::PlaintextOutboardFormDisagreement { .. }
            | Self::InvalidUpstreamAttestationScheme { .. }
            | Self::TarballByteLengthOutOfBounds { .. }
            | Self::ForegroundServeMustPrecedeBackgroundBootstrap
            | Self::ReleaseSetDisallowsStatementForm { .. }
            | Self::InvalidPayloadCipherIvForm { .. }
            | Self::GroupIndexListOutOfBounds { .. }
            | Self::PieceGeometryGroupIndexDisagreement { .. }
            | Self::PieceGroupKeyCountDisagreement { .. }
            | Self::PieceGroupKeyCounterLayoutDisagreement { .. }
            | Self::InvalidBootstrapMerkleRoot { .. }
            | Self::BootstrapCommitmentSchemeDisagreement { .. }
            | Self::InvalidTransientSecret { .. }
            | Self::TrapdoorIntermediatePolicyDisagreement { .. }
            | Self::DependencyClosureRootsDisagreement { .. }
            | Self::NonUniversalDependencyClosureRoot { .. }
            | Self::NonAssetEscrowParameterSet { .. }
            | Self::EscrowCredentialFormDisagreement { .. }
            | Self::NonMintReissueWitness { .. }
            | Self::SidecarCollectionOutOfBounds { .. }
            | Self::SidecarCollectionArityDisagreement { .. }
            | Self::SidecarWrapSuiteDisagreement { .. }
            | Self::WrappedPieceGroupKeyCounterLayoutDisagreement { .. }
            | Self::IncompatibleSidecarWrapSuite { .. }
            | Self::IncompatibleSelfGrantEnvelopeOrCoins
            | Self::SelfGrantStatementRefusesMint { .. }
            | Self::IncompatibleSelfGrantDelivery { .. }
            | Self::NonGenesisSelfGrantInterval { .. }
            | Self::NonEscrowHashCard { .. }
            | Self::DisallowedEscrowContentTerms { .. }
            | Self::NonInitialAuthorityPqAnchor { .. }
            | Self::SignedIntentChainOrPrincipalDisagreement { .. }
            | Self::SwarmLocatorCollectionOutOfBounds { .. }
            | Self::SwarmLocatorScopeOrSchemeDisagreement { .. }
            | Self::SwarmLocatorFormDisagreement { .. }
            | Self::CandidatePeerCollectionOutOfBounds { .. }
            | Self::CandidatePeerSchemeDisagreement { .. }
            | Self::CrossSlotGroupCountDisagreement { .. }
            | Self::CrossSlotCounterLayoutDisagreement { .. }
            | Self::CrossSlotCommitmentSchemeDisagreement { .. }
            | Self::InvalidDeploymentIdCommitReceipt { .. }
            | Self::RaceLoserCannotRetainIssuanceSecret
            | Self::RaceLoserRequiresMaterialZeroization
            | Self::CanonicalWinnerRequiresSeedingAndSelfGrant
            | Self::CheckpointFencingTokenDisagreement { .. } => None,
        }
    }
}
