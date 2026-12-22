//! Behavioral implementations for [`InstallStageInvocationKind`], [`OnboardingSecretInput`], [`InstallStageInput`], [`InstallStageInvocationEnvelope`], and [`InstallStagePortPayload`] including secret-free `Debug`, by-move single-use recovery, and test-configuration constant-time equality for [`super`].

use std::collections::BTreeSet;
use std::fmt::{self, Debug, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{InstallStageInputSlot, OnboardingSecretFormDescriptor};
use crate::error::{UnconsumedInstallStageInputEntry, UnconsumedInstallStageInputs};

use super::interface_inputs::{
    InstallStageInput, InstallStageInvocationEnvelope, InstallStageInvocationKind,
    InstallStagePortPayload, OnboardingSecretInput,
};

impl InstallStageInvocationKind {
    /// Complete closed list of invocation-envelope kinds in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Returns the canonical lowercase snake-case spelling for direct instrumentation and diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }
}

impl OnboardingSecretInput {
    /// Reads the closed [`SingleUseFormDescriptor`] of `secret_material` without borrowing, copying, or exposing raw secret bytes (`SI-11`, `IC-04`).
    #[must_use]
    pub const fn secret_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.secret_material.form_descriptor()
    }

    /// Consumes `self` by value and moves `secret_material` intact into an [`UnconsumedInstallStageInputEntry`] keyed by [`InstallStageInputSlot::OnboardingSecret`] (`SI-11`, `IC-04`).
    #[must_use]
    pub fn into_unconsumed_input_entry(self) -> UnconsumedInstallStageInputEntry {
        UnconsumedInstallStageInputEntry {
            slot: InstallStageInputSlot::OnboardingSecret,
            input: self.secret_material,
        }
    }
}

impl Debug for OnboardingSecretInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnboardingSecretInput")
            .field("form", &self.form)
            .field("secret_material", &self.secret_material.form_descriptor())
            .field(
                "identity_anchor_commitment",
                &self.identity_anchor_commitment,
            )
            .field("did_document_anchor", &self.did_document_anchor)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for OnboardingSecretInput {
    fn eq(&self, other: &Self) -> bool {
        self.form == other.form
            && self.identity_anchor_commitment == other.identity_anchor_commitment
            && self.did_document_anchor == other.did_document_anchor
            && self.secret_material == other.secret_material
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for OnboardingSecretInput {}

impl InstallStageInput {
    /// Projects mandatory `PlatformContext` and every populated optional slot onto a canonical `BTreeSet<InstallStageInputSlot>` without reading raw secret bytes.
    #[must_use]
    pub fn present_slots(&self) -> BTreeSet<InstallStageInputSlot> {
        let mut slots = BTreeSet::new();
        let _ = slots.insert(InstallStageInputSlot::PlatformContext);
        if self.artifact_bundle.is_some() {
            let _ = slots.insert(InstallStageInputSlot::ArtifactBundle);
        }
        if self.store_root_layout.is_some() {
            let _ = slots.insert(InstallStageInputSlot::StoreRootLayout);
        }
        if self.consent_record.is_some() {
            let _ = slots.insert(InstallStageInputSlot::ConsentRecord);
        }
        if self.redirect_config.is_some() {
            let _ = slots.insert(InstallStageInputSlot::RedirectConfig);
        }
        if self.composition_plan.is_some() {
            let _ = slots.insert(InstallStageInputSlot::CompositionPlan);
        }
        if self.onboarding_secret.is_some() {
            let _ = slots.insert(InstallStageInputSlot::OnboardingSecret);
        }
        if self.update_manifest.is_some() {
            let _ = slots.insert(InstallStageInputSlot::UpdateManifest);
        }
        if self.repair_request.is_some() {
            let _ = slots.insert(InstallStageInputSlot::RepairRequest);
        }
        if self.uninstall_request.is_some() {
            let _ = slots.insert(InstallStageInputSlot::UninstallRequest);
        }
        slots
    }

    /// Returns `true` when `onboarding_secret` is populated without consuming or reading raw secret bytes (`SI-11`, `SI-20`, `IC-04`).
    #[must_use]
    pub const fn has_onboarding_secret(&self) -> bool {
        self.onboarding_secret.is_some()
    }

    /// Projects the closed [`OnboardingSecretFormDescriptor`] when `onboarding_secret` is present, or `None` when absent (`SI-11`, `SI-20`, `IC-04`).
    #[must_use]
    pub const fn onboarding_secret_form(&self) -> Option<OnboardingSecretFormDescriptor> {
        match &self.onboarding_secret {
            Some(secret) => Some(secret.form),
            None => None,
        }
    }

    /// Consumes `self` by value and recovers any move-only single-use onboarding secret into [`UnconsumedInstallStageInputs`] (`SI-11`, `IC-04`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs {
        match self.onboarding_secret {
            Some(secret) => {
                UnconsumedInstallStageInputs::single(secret.into_unconsumed_input_entry())
            }
            None => UnconsumedInstallStageInputs::empty(),
        }
    }
}

impl Debug for InstallStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageInput")
            .field("platform_context", &self.platform_context)
            .field("artifact_bundle", &self.artifact_bundle)
            .field("store_root_layout", &self.store_root_layout)
            .field("consent_record", &self.consent_record)
            .field("redirect_config", &self.redirect_config)
            .field("composition_plan", &self.composition_plan)
            .field("onboarding_secret", &self.onboarding_secret)
            .field("update_manifest", &self.update_manifest)
            .field("repair_request", &self.repair_request)
            .field("uninstall_request", &self.uninstall_request)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for InstallStageInput {
    fn eq(&self, other: &Self) -> bool {
        self.platform_context == other.platform_context
            && self.artifact_bundle == other.artifact_bundle
            && self.store_root_layout == other.store_root_layout
            && self.consent_record == other.consent_record
            && self.redirect_config == other.redirect_config
            && self.composition_plan == other.composition_plan
            && self.onboarding_secret == other.onboarding_secret
            && self.update_manifest == other.update_manifest
            && self.repair_request == other.repair_request
            && self.uninstall_request == other.uninstall_request
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for InstallStageInput {}

impl InstallStageInvocationEnvelope {
    /// Classifies this invocation envelope as [`InstallStageInvocationKind::Fresh`] or [`InstallStageInvocationKind::ResumeByKey`].
    #[must_use]
    pub const fn kind(&self) -> InstallStageInvocationKind {
        match self {
            Self::Fresh(_) => InstallStageInvocationKind::Fresh,
            Self::ResumeByKey => InstallStageInvocationKind::ResumeByKey,
        }
    }

    /// Returns `true` when this envelope carries unconsumed caller-supplied single-use onboarding inputs (`SI-11`, `SI-15`, `IC-07`).
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        match self {
            Self::Fresh(input) => input.has_onboarding_secret(),
            Self::ResumeByKey => false,
        }
    }

    /// Consumes `self` by value and moves any unconsumed single-use onboarding inputs into [`UnconsumedInstallStageInputs`] (`SI-11`, `SI-15`, `IC-07`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs {
        match self {
            Self::Fresh(input) => input.into_unconsumed_inputs(),
            Self::ResumeByKey => UnconsumedInstallStageInputs::empty(),
        }
    }
}

impl Debug for InstallStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(input) => f.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for InstallStageInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(lhs), Self::Fresh(rhs)) => lhs == rhs,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for InstallStageInvocationEnvelope {}

impl InstallStagePortPayload {
    /// Returns the closed invocation-envelope discriminant (`Fresh` or `ResumeByKey`) for this port payload.
    #[must_use]
    pub const fn invocation_kind(&self) -> InstallStageInvocationKind {
        self.envelope.kind()
    }

    /// Returns `true` when this payload carries unconsumed single-use onboarding inputs (`SI-11`, `SI-15`, `IC-07`).
    #[must_use]
    pub fn has_unconsumed_inputs(&self) -> bool {
        self.envelope.has_unconsumed_inputs()
    }

    /// Consumes `self` by value and recovers any unconsumed single-use onboarding inputs by move (`SI-11`, `SI-15`, `IC-07`).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> UnconsumedInstallStageInputs {
        self.envelope.into_unconsumed_inputs()
    }
}

impl Debug for InstallStagePortPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStagePortPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("reclaimed_fencing_token", &self.reclaimed_fencing_token)
            .field("envelope", &self.envelope)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for InstallStagePortPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key
            && self.reclaimed_fencing_token == other.reclaimed_fencing_token
            && self.envelope == other.envelope
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for InstallStagePortPayload {}
