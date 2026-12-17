//! `KdfInvocationKind`, `KdfPortParams`, derivation-context structs, and `KdfContextInput` projections, member/suite admissions, byte-ceiling checks, and metadata-only diagnostics for [`super`].

use std::fmt::{Debug, Display, Formatter};

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    KdfContextFormDescriptor, KdfContextKind, KdfCustomizationPolicy, KdfDomainProfile,
    KdfIdentifier, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    MAX_KDF_CONTEXT_BYTES,
};

use super::interface::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext,
    KdfContextInput, KdfInvocationKind, KdfPortParams, PairwiseSessionTranscriptContext,
    SidecarParameterSetGroupContext,
};

impl KdfInvocationKind {
    /// Complete ordered slice of both closed [`KdfInvocationKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Total canonical lowercase snake-case spelling for this invocation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`, reserving `0_u8` outside `ALL`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Fresh => 1_u8,
            Self::ResumeByKey => 2_u8,
        }
    }
}

impl KdfPortParams {
    /// Projects the validated [`KdfOperationMode`] from `self.plan_params`.
    #[must_use]
    pub const fn operation_mode(&self) -> KdfOperationMode {
        self.plan_params.operation_mode()
    }

    /// Projects the validated [`KdfDomainProfile`] from `self.plan_params`.
    #[must_use]
    pub const fn domain_profile(&self) -> KdfDomainProfile {
        self.plan_params.domain_profile()
    }

    /// Borrows the validated [`KdfCustomizationPolicy`] from `self.plan_params`.
    #[must_use]
    pub const fn customization_policy(&self) -> &KdfCustomizationPolicy {
        self.plan_params.customization_policy()
    }

    /// Resolves the effective domain-customization label `&str` from `self.plan_params`.
    #[must_use]
    pub fn effective_customization_label(&self) -> &str {
        self.plan_params.effective_customization_label()
    }

    /// Resolves the effective domain-customization `&[u8]` slice from `self.plan_params`.
    #[must_use]
    pub fn effective_customization_bytes(&self) -> &[u8] {
        self.plan_params.effective_customization_bytes()
    }

    /// Projects the validated [`KdfOutputWidthDescriptor`] from `self.plan_params`.
    #[must_use]
    pub const fn output_width(&self) -> KdfOutputWidthDescriptor {
        self.plan_params.output_width()
    }

    /// Projects the validated target [`KdfOutputFormDescriptor`] from `self.plan_params`.
    #[must_use]
    pub const fn target_output_form(&self) -> KdfOutputFormDescriptor {
        self.plan_params.target_output_form()
    }

    /// Reports whether `member` is eligible to execute these plan parameters (`Kmac256` on all plans; `Blake3Keyed` confined strictly to classical single-key plans).
    #[must_use]
    pub const fn admits_member(&self, member: KdfIdentifier) -> bool {
        if !member.admits_operation_mode(self.operation_mode()) {
            return false;
        }
        if !member.is_post_quantum_capable() && self.domain_profile().requires_post_quantum_kdf() {
            return false;
        }
        match self.target_output_form().capability_choice() {
            Some(capability_choice) => member.admits_capability_choice(capability_choice),
            None => true,
        }
    }

    /// Reports whether `suite_kdf` is eligible to execute these plan parameters over [`protocol_products::compatibility_suite`].
    #[must_use]
    pub const fn admits_suite_kdf(&self, suite_kdf: SuiteKdfIdentifier) -> bool {
        let member = KdfIdentifier::from_suite_kdf_identifier(suite_kdf);
        let suite_capability_admitted = match self.target_output_form().capability_choice() {
            Some(capability_choice) => suite_kdf.admits_capability_choice(capability_choice),
            None => true,
        };
        self.admits_member(member) && suite_capability_admitted
    }
}

impl BoundedPublicTranscriptContext {
    /// Returns the public derivation-context byte length (`transcript_bytes.len()`).
    #[must_use]
    pub fn byte_length(&self) -> usize {
        self.transcript_bytes.len()
    }

    /// Reports whether `byte_length()` lies within `0..=MAX_KDF_CONTEXT_BYTES`.
    #[must_use]
    pub fn is_within_declared_ceiling(&self) -> bool {
        self.transcript_bytes.len() <= MAX_KDF_CONTEXT_BYTES
    }
}

impl Debug for BoundedPublicTranscriptContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedPublicTranscriptContext")
            .field("kind", &KdfContextKind::BoundedPublicTranscript.name())
            .field("byte_length", &self.transcript_bytes.len())
            .finish()
    }
}

impl Display for BoundedPublicTranscriptContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(byte_length={})",
            KdfContextKind::BoundedPublicTranscript.name(),
            self.transcript_bytes.len()
        )
    }
}

impl PairwiseSessionTranscriptContext {
    /// Returns the pairwise session transcript byte length (`transcript_bytes.len()`).
    #[must_use]
    pub fn byte_length(&self) -> usize {
        self.transcript_bytes.len()
    }

    /// Reports whether `byte_length()` is non-empty and within `1..=MAX_KDF_CONTEXT_BYTES`.
    #[must_use]
    pub fn is_non_empty_within_declared_ceiling(&self) -> bool {
        (1_usize..=MAX_KDF_CONTEXT_BYTES).contains(&self.transcript_bytes.len())
    }
}

impl Debug for PairwiseSessionTranscriptContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairwiseSessionTranscriptContext")
            .field("kind", &KdfContextKind::PairwiseSessionTranscript.name())
            .field("byte_length", &self.transcript_bytes.len())
            .finish()
    }
}

impl Display for PairwiseSessionTranscriptContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(byte_length={})",
            KdfContextKind::PairwiseSessionTranscript.name(),
            self.transcript_bytes.len()
        )
    }
}

impl DeploymentPieceGroupContext {
    /// Computes [`KdfContextFormDescriptor::DeploymentPieceGroup`] without decoding private product bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> KdfContextFormDescriptor {
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form: self.deployment_id.form_descriptor(),
            group_index_form: self.group_index.form(),
            counter_layout: self.counter_layout,
        }
    }
}

impl Debug for DeploymentPieceGroupContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentPieceGroupContext")
            .field("kind", &KdfContextKind::DeploymentPieceGroup.name())
            .field(
                "deployment_id_form",
                &self.deployment_id.form_descriptor().name(),
            )
            .field("group_index_form", &self.group_index.form().name())
            .field("counter_layout", &self.counter_layout.name())
            .finish()
    }
}

impl Display for DeploymentPieceGroupContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(deployment_id={}, group_index={}, counter_layout={})",
            KdfContextKind::DeploymentPieceGroup.name(),
            self.deployment_id.form_descriptor().name(),
            self.group_index.form().name(),
            self.counter_layout.name()
        )
    }
}

impl SidecarParameterSetGroupContext {
    /// Computes [`KdfContextFormDescriptor::SidecarParameterSetGroup`] without decoding private product bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> KdfContextFormDescriptor {
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_digest_form: self.parameter_set_digest.form_descriptor(),
            group_index_form: self.group_index.form(),
            counter_layout: self.counter_layout,
            credential_form: self.credential_form,
            wrap_suite: self.wrap_suite,
        }
    }

    /// Maps `self.wrap_suite` onto its bijective [`SuiteKdfIdentifier`] over [`protocol_products::compatibility_suite`].
    #[must_use]
    pub const fn suite_kdf_identifier(&self) -> SuiteKdfIdentifier {
        KdfIdentifier::from_sidecar_wrap_suite(self.wrap_suite).to_suite_kdf_identifier()
    }
}

impl Debug for SidecarParameterSetGroupContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarParameterSetGroupContext")
            .field("kind", &KdfContextKind::SidecarParameterSetGroup.name())
            .field(
                "deployment_id_form",
                &self.deployment_id.form_descriptor().name(),
            )
            .field(
                "parameter_set_digest_form",
                &self.parameter_set_digest.form_descriptor().name(),
            )
            .field("group_index_form", &self.group_index.form().name())
            .field("counter_layout", &self.counter_layout.name())
            .field("credential_form", &self.credential_form.name())
            .field("wrap_suite", &self.wrap_suite.name())
            .finish()
    }
}

impl Display for SidecarParameterSetGroupContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(deployment_id={}, parameter_set_digest={}, group_index={}, counter_layout={}, credential_form={}, wrap_suite={})",
            KdfContextKind::SidecarParameterSetGroup.name(),
            self.deployment_id.form_descriptor().name(),
            self.parameter_set_digest.form_descriptor().name(),
            self.group_index.form().name(),
            self.counter_layout.name(),
            self.credential_form.name(),
            self.wrap_suite.name()
        )
    }
}

impl DualKemCapsuleTranscriptContext {
    /// Computes [`KdfContextFormDescriptor::DualKemCapsuleTranscript`] without decoding private product bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> KdfContextFormDescriptor {
        KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form: self.deployment_id.form_descriptor(),
            parameter_set_digest_form: self.parameter_set_digest.form_descriptor(),
            group_index_form: self.group_index.form(),
            capsule_form: self.capsule.form_descriptor(),
        }
    }
}

impl Debug for DualKemCapsuleTranscriptContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualKemCapsuleTranscriptContext")
            .field("kind", &KdfContextKind::DualKemCapsuleTranscript.name())
            .field(
                "deployment_id_form",
                &self.deployment_id.form_descriptor().name(),
            )
            .field(
                "parameter_set_digest_form",
                &self.parameter_set_digest.form_descriptor().name(),
            )
            .field("group_index_form", &self.group_index.form().name())
            .field("capsule_form", &self.capsule.form_descriptor().name())
            .finish()
    }
}

impl Display for DualKemCapsuleTranscriptContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}(deployment_id={}, parameter_set_digest={}, group_index={}, capsule_form={})",
            KdfContextKind::DualKemCapsuleTranscript.name(),
            self.deployment_id.form_descriptor().name(),
            self.parameter_set_digest.form_descriptor().name(),
            self.group_index.form().name(),
            self.capsule.form_descriptor().name()
        )
    }
}

impl KdfContextInput {
    /// Projects this context slot's closed [`KdfContextFormDescriptor`] without reading transcript or encoded product bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> KdfContextFormDescriptor {
        match self {
            Self::BoundedPublicTranscript(_) => KdfContextFormDescriptor::BoundedPublicTranscript,
            Self::DeploymentPieceGroup(ctx) => ctx.form_descriptor(),
            Self::SidecarParameterSetGroup(ctx) => ctx.form_descriptor(),
            Self::DualKemCapsuleTranscript(ctx) => ctx.form_descriptor(),
            Self::PairwiseSessionTranscript(_) => {
                KdfContextFormDescriptor::PairwiseSessionTranscript
            }
        }
    }

    /// Classifies this context slot onto [`KdfContextKind`].
    #[must_use]
    pub const fn kind(&self) -> KdfContextKind {
        self.form_descriptor().kind()
    }

    /// Returns `Some(byte_length)` on byte-transcript context variants, or `None` on structured product-backed variants.
    #[must_use]
    pub fn transcript_byte_length(&self) -> Option<usize> {
        match self {
            Self::BoundedPublicTranscript(ctx) => Some(ctx.byte_length()),
            Self::PairwiseSessionTranscript(ctx) => Some(ctx.byte_length()),
            Self::DeploymentPieceGroup(_)
            | Self::SidecarParameterSetGroup(_)
            | Self::DualKemCapsuleTranscript(_) => None,
        }
    }

    /// Projects the bound [`CounterLayout`] on geometric piece-group and sidecar context variants, or `None` otherwise.
    #[must_use]
    pub const fn counter_layout(&self) -> Option<CounterLayout> {
        self.form_descriptor().counter_layout()
    }

    /// Projects the bound [`CredentialForm`] on sidecar and dual-KEM capsule context variants, or `None` otherwise.
    #[must_use]
    pub const fn credential_form(&self) -> Option<CredentialForm> {
        self.form_descriptor().credential_form()
    }

    /// Projects the bound [`AlgebraicCapabilityChoice`] on sidecar and dual-KEM capsule context variants, or `None` otherwise.
    #[must_use]
    pub const fn capability_choice(&self) -> Option<AlgebraicCapabilityChoice> {
        self.form_descriptor().capability_choice()
    }

    /// Projects the bound [`SidecarWrapSuiteIdentifier`] on sidecar context variants, or `None` otherwise.
    #[must_use]
    pub const fn wrap_suite(&self) -> Option<SidecarWrapSuiteIdentifier> {
        self.form_descriptor().wrap_suite()
    }

    /// Projects `Some(SuiteKdfIdentifier)` on [`Self::SidecarParameterSetGroup`], or `None` on all other context variants.
    #[must_use]
    pub const fn suite_kdf_identifier(&self) -> Option<SuiteKdfIdentifier> {
        match self {
            Self::SidecarParameterSetGroup(ctx) => Some(ctx.suite_kdf_identifier()),
            Self::BoundedPublicTranscript(_)
            | Self::DeploymentPieceGroup(_)
            | Self::DualKemCapsuleTranscript(_)
            | Self::PairwiseSessionTranscript(_) => None,
        }
    }
}

impl Debug for KdfContextInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BoundedPublicTranscript(ctx) => {
                f.debug_tuple("BoundedPublicTranscript").field(ctx).finish()
            }
            Self::DeploymentPieceGroup(ctx) => {
                f.debug_tuple("DeploymentPieceGroup").field(ctx).finish()
            }
            Self::SidecarParameterSetGroup(ctx) => f
                .debug_tuple("SidecarParameterSetGroup")
                .field(ctx)
                .finish(),
            Self::DualKemCapsuleTranscript(ctx) => f
                .debug_tuple("DualKemCapsuleTranscript")
                .field(ctx)
                .finish(),
            Self::PairwiseSessionTranscript(ctx) => f
                .debug_tuple("PairwiseSessionTranscript")
                .field(ctx)
                .finish(),
        }
    }
}

impl Display for KdfContextInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BoundedPublicTranscript(ctx) => Display::fmt(ctx, f),
            Self::DeploymentPieceGroup(ctx) => Display::fmt(ctx, f),
            Self::SidecarParameterSetGroup(ctx) => Display::fmt(ctx, f),
            Self::DualKemCapsuleTranscript(ctx) => Display::fmt(ctx, f),
            Self::PairwiseSessionTranscript(ctx) => Display::fmt(ctx, f),
        }
    }
}
