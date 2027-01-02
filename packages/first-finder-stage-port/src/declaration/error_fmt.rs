//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::FirstFinderStageDeclarationError`].

use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface_error::FirstFinderStageDeclarationError;

impl Display for FirstFinderStageDeclarationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized identifier spelling '{unrecognized_name}' for domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized wire code {wire_code} for domain '{}'",
                domain.name()
            ),
            Self::EmptyDeclaredSlotSet { slot_kind } => write!(
                formatter,
                "declared slot set '{}' must not be empty",
                slot_kind.name()
            ),
            Self::DeclaredSlotSetExceedsMaximum {
                slot_kind,
                actual_count,
                max_count,
            } => write!(
                formatter,
                "declared slot set '{}' count {actual_count} exceeds maximum {max_count}",
                slot_kind.name()
            ),
            Self::InvalidStreamingFrameBounds {
                max_verified_slice_bytes,
                max_frame_bytes,
                slice_ceiling_bytes,
                frame_ceiling_bytes,
            } => write!(
                formatter,
                "invalid First Finder streaming slice/frame ceilings (slice={max_verified_slice_bytes}, frame={max_frame_bytes}) against protocol ceilings (slice<={slice_ceiling_bytes}, frame<={frame_ceiling_bytes})"
            ),
            Self::InvalidOpaqueMediaType {
                byte_length,
                max_bytes,
            } => write!(
                formatter,
                "invalid opaque RFC 6838 media_type descriptor (byte_length={byte_length}, max_bytes={max_bytes})"
            ),
            Self::NonUniversalPlaintextRootForm { actual_form } => write!(
                formatter,
                "foreground ingest requires universal PlaintextPublic Merkle root form, got {actual_form:?}"
            ),
            Self::InvalidAttestationSchemePairing {
                presence,
                scheme_id,
            } => write!(
                formatter,
                "invalid upstream attestation pairing: presence '{}' with scheme {scheme_id:?}",
                presence.name()
            ),
            Self::DeploymentIdSingleUseFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "deployment_id single-use form mismatch: expected {expected_form}, got {actual_form}"
            ),
            Self::InvalidCiphertextOrSidecarRootForm {
                expected_role,
                actual_form,
            } => write!(
                formatter,
                "expected Merkle root role '{}', got {actual_form:?}",
                expected_role.name()
            ),
            Self::CommitmentSchemeDisagreement {
                ciphertext_scheme,
                sidecar_scheme,
            } => write!(
                formatter,
                "ciphertext scheme '{}' disagrees with sidecar scheme '{}'",
                ciphertext_scheme.name(),
                sidecar_scheme.name()
            ),
            Self::GeometryWireEncodingMismatch {
                geometry_encoding,
                group_index_encoding,
            } => write!(
                formatter,
                "piece-geometry wire encoding '{}' disagrees with group-index encoding '{}'",
                geometry_encoding.name(),
                group_index_encoding.name()
            ),
            Self::PieceGroupKeyCounterLayoutMismatch {
                geometry_layout,
                key_layout,
            } => write!(
                formatter,
                "piece-geometry counter layout '{}' disagrees with piece-group key layout '{}'",
                geometry_layout.name(),
                key_layout.name()
            ),
            Self::NonMemoryOnlyTransientSecret {
                expected_kind,
                actual_form,
            } => write!(
                formatter,
                "transient bootstrap secret must be MemoryOnly '{}', got {actual_form}",
                expected_kind.name()
            ),
            Self::TrapdoorIntermediatePolicyMismatch {
                uses_lattice,
                has_trapdoor_form,
            } => write!(
                formatter,
                "trapdoor intermediate policy mismatch: uses_lattice={uses_lattice}, has_trapdoor_form={has_trapdoor_form}"
            ),
            Self::NonAssetEscrowIdentityScope { actual_scope } => write!(
                formatter,
                "First Finder escrow requires asset_scope, got '{}'",
                actual_scope.name()
            ),
            Self::NonCustodyProtectedIssuanceSecret { actual_form } => write!(
                formatter,
                "escrow issuance secret must be AssetScoped CustodyProtected IssuanceSecret, got {actual_form}"
            ),
            Self::EscrowCredentialFormDisagreement {
                parameter_set_form,
                mismatched_form,
            } => write!(
                formatter,
                "escrow credential form '{}' disagrees with '{}'",
                parameter_set_form.name(),
                mismatched_form.name()
            ),
            Self::NonMintWitnessOrigin { actual_origin } => write!(
                formatter,
                "escrow self-grant witness requires mint_issuance origin, got '{}'",
                actual_origin.name()
            ),
            Self::IncompatibleSidecarWrapSuite {
                credential_form,
                wrap_suite,
            } => write!(
                formatter,
                "sidecar wrap suite '{}' is incompatible with escrow credential form '{}'",
                wrap_suite.name(),
                credential_form.name()
            ),
            Self::IncompatibleFinderEnvelopePublicKeyForm {
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "finder envelope public-key form mismatch: expected '{}', got '{}'",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleSelfGrantEnvelopeForm {
                expected_form,
                actual_form,
            } => write!(
                formatter,
                "self-grant envelope form mismatch: expected '{}', got '{}'",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleEnvelopeOrWrapCoinsForm {
                envelope_form,
                wrap_coins_form,
            } => write!(
                formatter,
                "self-grant wrap coins '{}' do not match envelope form '{}'",
                wrap_coins_form.name(),
                envelope_form.name()
            ),
            Self::SelfGrantStatementRefusesMint { statement_form } => write!(
                formatter,
                "self-grant delivery statement form '{}' refuses mint purpose",
                statement_form.name()
            ),
            Self::IncompatibleSelfGrantDeliveryForm {
                expected_proof_form,
                actual_proof_form,
            } => write!(
                formatter,
                "self-grant delivery proof mismatch: expected '{}', got '{}'",
                expected_proof_form.name(),
                actual_proof_form.name()
            ),
            Self::NonGenesisSelfGrantIntervalForm { actual_form } => write!(
                formatter,
                "self-grant interval must be genesis zero, got '{}'",
                actual_form.name()
            ),
            Self::NonEscrowAuthorityPosture { actual_posture } => write!(
                formatter,
                "registration requires first_finder_escrow posture, got '{}'",
                actual_posture.name()
            ),
            Self::NonEscrowHashCardForm { actual_form } => write!(
                formatter,
                "registration requires first_finder_escrow_public hash card form, got '{}'",
                actual_form.name()
            ),
            Self::DisallowedEscrowContentTermsForm { actual_form } => write!(
                formatter,
                "escrow registration requires rights_holder content terms, got '{}'",
                actual_form.name()
            ),
            Self::NonInitialPqAnchorForm { actual_form } => write!(
                formatter,
                "registration requires initial ML-DSA-87 PQ anchor form, got '{}'",
                actual_form.name()
            ),
            Self::SignedIntentPrincipalFormMismatch {
                expected_principal_form,
                actual_principal_form,
            } => write!(
                formatter,
                "signed intent principal form mismatch: expected '{}', got '{}'",
                expected_principal_form.name(),
                actual_principal_form.name()
            ),
            Self::Caip2NamespaceMismatch {
                expected_namespace,
                actual_namespace,
            } => write!(
                formatter,
                "CAIP-2 chain namespace mismatch: expected '{}', got '{}'",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::InvalidSwarmLocatorScope {
                expected_scope,
                actual_form,
            } => write!(
                formatter,
                "expected swarm locator scope '{}', got {actual_form:?}",
                expected_scope.name()
            ),
            Self::SwarmLocatorSchemeDisagreement {
                ciphertext_scheme,
                sidecar_scheme,
            } => write!(
                formatter,
                "ciphertext locator scheme '{}' disagrees with sidecar locator scheme '{}'",
                ciphertext_scheme.name(),
                sidecar_scheme.name()
            ),
            Self::NonStageExecutionIdempotencyScope { actual_scope } => write!(
                formatter,
                "First Finder registration requires stage_execution idempotency scope, got '{}'",
                actual_scope.name()
            ),
            Self::IncompatiblePlanWrapSuite {
                statement_form,
                wrap_suite,
            } => write!(
                formatter,
                "plan wrap suite '{}' is incompatible with compatibility statement '{}'",
                wrap_suite.name(),
                statement_form.name()
            ),
            Self::CompletionRequiresSelfGrantAndSeeding => write!(
                formatter,
                "First Finder completion policy requires both self-grant mint and persistent seeding"
            ),
            Self::IrreversibleStageMustDeclareIrreversibleEffect => write!(
                formatter,
                "First Finder stage member declaration must declare performs_irreversible_side_effect=true"
            ),
            Self::IncompletePhaseFinalityMap { missing_phase } => write!(
                formatter,
                "phase finality map omits required bootstrap phase '{}'",
                missing_phase.name()
            ),
            Self::DisallowedPhaseFinalityMode {
                phase,
                expected_mode,
                actual_mode,
            } => write!(
                formatter,
                "bootstrap phase '{}' requires finality mode '{}', got '{}'",
                phase.name(),
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::PostEffectRefusalRequiresPostAdmissionRefusal => write!(
                formatter,
                "refusal_can_follow_own_effect requires can_raise_post_admission_refusal=true"
            ),
            Self::MissingRequiredIntentAction { missing_action } => write!(
                formatter,
                "member declaration omits required escrow intent action '{}'",
                missing_action.name()
            ),
            Self::MissingRequiredCrossSlotRelation { missing_relation } => write!(
                formatter,
                "member declaration omits required cross-slot relation '{}'",
                missing_relation.name()
            ),
            Self::MissingRequiredOutputInheritance { missing_rule } => write!(
                formatter,
                "member declaration omits required output-inheritance rule '{}'",
                missing_rule.name()
            ),
            Self::MissingRequiredInnerFamily { missing_family } => write!(
                formatter,
                "member declaration omits required inner family selection '{}'",
                missing_family.name()
            ),
        }
    }
}

impl std::error::Error for FirstFinderStageDeclarationError {}
