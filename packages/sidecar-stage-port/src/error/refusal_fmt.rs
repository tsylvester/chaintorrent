//! Secret-free `Display` implementations for [`SidecarStageRefusalDetail`], [`PreEffectSidecarRefusalDetail`], and [`NonRecoverableSidecarRefusalDetail`].

use std::fmt::{self, Display, Formatter};

use super::interface::{
    NonRecoverableSidecarRefusalDetail, PreEffectSidecarRefusalDetail, SidecarStageRefusalDetail,
};

impl Display for SidecarStageRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => write!(
                f,
                "receipt_form_refusal(expected_slot={})",
                expected_slot.name()
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "unselected_identifier(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "replayed_failure(record_version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
                outcome.record_version().name(),
                outcome.observation().fact_kind().name(),
                outcome.fencing_token().sequence(),
                outcome.settled_at_unix_millis()
            ),
            Self::LiveLeaseConflict => f.write_str("live_lease_conflict"),
            Self::KeyPayloadMismatch => f.write_str("key_payload_mismatch"),
            Self::AlreadyClaimedSingleUseOutput => f.write_str("already_claimed_single_use_output"),
            Self::PreDecapsulationHashCardRefusal {
                deployment_id,
                suite_id,
                authority_posture,
                disclosure_mode,
            } => write!(
                f,
                "pre_decapsulation_hash_card_refusal(deployment_form={}, suite_form={}, authority_posture={}, disclosure_mode={})",
                deployment_id.form_descriptor().name(),
                suite_id.form_descriptor().name(),
                authority_posture.name(),
                disclosure_mode.name()
            ),
            Self::ManifestBoundsRefusal {
                counter_layout,
                group_count,
                max_admitted_groups,
                offending_group_index,
            } => match offending_group_index {
                Some(group_index) => write!(
                    f,
                    "manifest_bounds_refusal(counter_layout={}, group_count={group_count}, max_admitted_groups={max_admitted_groups}, offending_group_index={})",
                    counter_layout.name(),
                    group_index.index()
                ),
                None => write!(
                    f,
                    "manifest_bounds_refusal(counter_layout={}, group_count={group_count}, max_admitted_groups={max_admitted_groups}, offending_group_index=none)",
                    counter_layout.name()
                ),
            },
            Self::ParameterSetNotLive {
                deployment_id,
                parameter_set_digest,
                credential_form,
                identity_scope,
            } => write!(
                f,
                "parameter_set_not_live(deployment_form={}, parameter_set_form={}, credential_form={}, identity_scope={})",
                deployment_id.form_descriptor().name(),
                parameter_set_digest.form_descriptor().name(),
                credential_form.name(),
                identity_scope.name()
            ),
            Self::SidecarRootMismatch {
                deployment_id,
                parameter_set_digest,
                commitment_scheme,
                expected_sidecar_root,
                actual_sidecar_root,
            } => write!(
                f,
                "sidecar_root_mismatch(deployment_form={}, parameter_set_form={}, commitment_scheme={}, expected_root_bytes={}, actual_root_bytes={})",
                deployment_id.form_descriptor().name(),
                parameter_set_digest.form_descriptor().name(),
                commitment_scheme.name(),
                expected_sidecar_root.as_bytes().len(),
                actual_sidecar_root.as_bytes().len()
            ),
            Self::SidecarLocatorBindingMismatch {
                deployment_id,
                parameter_set_digest,
                locator_kind,
                locator_scope,
            } => write!(
                f,
                "sidecar_locator_binding_mismatch(deployment_form={}, parameter_set_form={}, locator_kind={}, locator_scope={})",
                deployment_id.form_descriptor().name(),
                parameter_set_digest.form_descriptor().name(),
                locator_kind.name(),
                locator_scope.name()
            ),
            Self::PreDecapsulationEntryOrCapsuleRefusal {
                deployment_id,
                parameter_set_digest,
                group_index,
                entry_form,
                wrap_suite,
                capability_choice,
            } => write!(
                f,
                "pre_decapsulation_entry_or_capsule_refusal(deployment_form={}, parameter_set_form={}, group_index={}, entry_form={}, wrap_suite={}, capability_choice={})",
                deployment_id.form_descriptor().name(),
                parameter_set_digest.form_descriptor().name(),
                group_index.index(),
                entry_form.name(),
                wrap_suite.name(),
                capability_choice.name()
            ),
            Self::Declaration(err) => write!(f, "declaration_refusal({err})"),
            Self::SecretWrapper(err) => write!(f, "secret_wrapper_refusal({err})"),
            Self::SingleUseWrapper(err) => write!(f, "single_use_wrapper_refusal({err})"),
            Self::DeploymentIdentity(err) => write!(f, "deployment_identity_refusal({err})"),
            Self::PieceGeometry(err) => write!(f, "piece_geometry_refusal({err})"),
            Self::MerkleCommitment(err) => write!(f, "merkle_commitment_refusal({err})"),
            Self::SwarmLocators(err) => write!(f, "swarm_locators_refusal({err})"),
            Self::CredentialForms(err) => write!(f, "credential_forms_refusal({err})"),
            Self::CapsuleAndKeyForms(err) => write!(f, "capsule_and_key_forms_refusal({err})"),
            Self::CompatibilitySuite(err) => write!(f, "compatibility_suite_refusal({err})"),
        }
    }
}

impl Display for PreEffectSidecarRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.clone().into_refusal_detail(), f)
    }
}

impl Display for NonRecoverableSidecarRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.clone().into_refusal_detail(), f)
    }
}
