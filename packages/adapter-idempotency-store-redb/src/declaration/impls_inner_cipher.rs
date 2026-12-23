//! Fixed least-authority inner `at-rest-cipher-port` and aggregate [`RedbInnerFamilySelections`] constructors, accessors, and verifiers for [`super`].

use std::collections::BTreeSet;

use at_rest_cipher_port::declaration::{
    AtRestCipherDeclaration, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherSuiteIdentifier, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestPlaintextTargetKind, MAX_AT_REST_PLAINTEXT_BYTES,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;

use super::interface::{
    REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT, REDB_INNER_AT_REST_PURPOSES_COUNT,
    REDB_INNER_AT_REST_TARGET_KINDS_COUNT, RedbCanonicalInnerAtRestCipherParams,
    RedbCanonicalInnerClockParams, RedbDeclarationError, RedbInnerAtRestCipherSelection,
    RedbInnerAtRestCipherSelectionConstructorParams, RedbInnerAtRestCipherSelectionReturn,
    RedbInnerClockSelection, RedbInnerFamilyKind, RedbInnerFamilySelections,
    RedbInnerFamilySelectionsParams, RedbInnerFilesystemSelection,
    RedbInnerSelectionVerificationReturn, RedbScopedInnerFilesystemParams,
    RedbScopedInnerSelectionsParams, RedbStaticInnerFilesystemParams,
    RedbStaticInnerSelectionsParams, VerifyRedbInnerDeclarationsParams,
};

const CANONICAL_AT_REST_PURPOSES: [AtRestCustodyPurpose; REDB_INNER_AT_REST_PURPOSES_COUNT] = [
    AtRestCustodyPurpose::InFlightLease,
    AtRestCustodyPurpose::SettledOutcomeSlot,
];

const CANONICAL_AT_REST_CONTEXT_FORMS: [AtRestContextFormDescriptor;
    REDB_INNER_AT_REST_CONTEXT_FORMS_COUNT] = [
    AtRestContextFormDescriptor::InFlightLeaseEvm,
    AtRestContextFormDescriptor::InFlightLeasePq,
    AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
    AtRestContextFormDescriptor::SettledOutcomeMultiUsePq,
    AtRestContextFormDescriptor::SettledOutcomeSingleUseEvm,
    AtRestContextFormDescriptor::SettledOutcomeSingleUsePq,
];

const CANONICAL_AT_REST_TARGETS: [AtRestPlaintextTargetKind;
    REDB_INNER_AT_REST_TARGET_KINDS_COUNT] = [
    AtRestPlaintextTargetKind::SecretBuffer,
    AtRestPlaintextTargetKind::SingleUseBuffer,
    AtRestPlaintextTargetKind::EnvelopeSecretKey,
    AtRestPlaintextTargetKind::IssuanceSecret,
];

impl RedbInnerAtRestCipherSelection {
    /// Infallibly constructs the canonical lease/outcome `Aes256Gcm` inner selection with zero runtime check.
    #[must_use]
    pub fn from_canonical(params: RedbCanonicalInnerAtRestCipherParams) -> Self {
        let RedbCanonicalInnerAtRestCipherParams {} = params;
        Self {
            identifier: AtRestCipherIdentifier::Aes256Gcm,
            required_suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
            required_operations: BTreeSet::from(AtRestCipherOperation::ALL),
            required_purposes: BTreeSet::from(CANONICAL_AT_REST_PURPOSES),
            required_context_forms: BTreeSet::from(CANONICAL_AT_REST_CONTEXT_FORMS),
            required_plaintext_target_kinds: BTreeSet::from(CANONICAL_AT_REST_TARGETS),
            max_required_plaintext_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        }
    }

    /// Validates and constructs an inner `at-rest-cipher-port` selection enforcing `CR-07` memory-only exclusion and lease/outcome confinement.
    pub fn try_new(
        params: RedbInnerAtRestCipherSelectionConstructorParams,
    ) -> RedbInnerAtRestCipherSelectionReturn {
        if params.identifier != AtRestCipherIdentifier::Aes256Gcm {
            return Err(RedbDeclarationError::UnexpectedInnerAtRestIdentifier {
                actual_identifier: params.identifier,
            });
        }
        if params.required_suite != AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag {
            return Err(RedbDeclarationError::InvalidInnerAtRestSuite {
                expected_suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
                actual_suite: params.required_suite,
            });
        }
        for op in AtRestCipherOperation::ALL {
            if !params.required_operations.contains(&op) {
                return Err(RedbDeclarationError::MissingInnerAtRestOperation {
                    missing_operation: op,
                });
            }
        }
        let canonical_purposes = BTreeSet::from(CANONICAL_AT_REST_PURPOSES);
        for purpose in &params.required_purposes {
            if !canonical_purposes.contains(purpose) {
                return Err(RedbDeclarationError::DisallowedInnerAtRestPurpose {
                    disallowed_purpose: *purpose,
                });
            }
        }
        for purpose in &canonical_purposes {
            if !params.required_purposes.contains(purpose) {
                return Err(RedbDeclarationError::MissingInnerAtRestPurpose {
                    missing_purpose: *purpose,
                });
            }
        }
        let canonical_contexts = BTreeSet::from(CANONICAL_AT_REST_CONTEXT_FORMS);
        for context in &params.required_context_forms {
            if !canonical_contexts.contains(context) {
                return Err(RedbDeclarationError::DisallowedInnerAtRestContextForm {
                    disallowed_form: *context,
                });
            }
        }
        for context in &canonical_contexts {
            if !params.required_context_forms.contains(context) {
                return Err(RedbDeclarationError::MissingInnerAtRestContextForm {
                    missing_form: *context,
                });
            }
        }
        let canonical_targets = BTreeSet::from(CANONICAL_AT_REST_TARGETS);
        for target in &params.required_plaintext_target_kinds {
            if target.is_always_memory_only() {
                return Err(RedbDeclarationError::MemoryOnlyAtRestTargetForbidden {
                    target_kind: *target,
                });
            }
            if !canonical_targets.contains(target) {
                return Err(RedbDeclarationError::DisallowedInnerAtRestTargetKind {
                    disallowed_target: *target,
                });
            }
        }
        for target in &canonical_targets {
            if !params.required_plaintext_target_kinds.contains(target) {
                return Err(RedbDeclarationError::MissingInnerAtRestTargetKind {
                    missing_target: *target,
                });
            }
        }
        if params.max_required_plaintext_bytes != MAX_AT_REST_PLAINTEXT_BYTES {
            return Err(
                RedbDeclarationError::InnerAtRestPlaintextCeilingInsufficient {
                    required_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                    supported_bytes: params.max_required_plaintext_bytes,
                },
            );
        }
        Ok(Self {
            identifier: params.identifier,
            required_suite: params.required_suite,
            required_operations: params.required_operations,
            required_purposes: params.required_purposes,
            required_context_forms: params.required_context_forms,
            required_plaintext_target_kinds: params.required_plaintext_target_kinds,
            max_required_plaintext_bytes: params.max_required_plaintext_bytes,
        })
    }

    /// Returns the selected inner [`AtRestCipherIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> AtRestCipherIdentifier {
        self.identifier
    }

    /// Returns the required [`AtRestCipherSuiteIdentifier`].
    #[must_use]
    pub const fn required_suite(&self) -> AtRestCipherSuiteIdentifier {
        self.required_suite
    }

    /// Borrows the required cohesive [`AtRestCipherOperation`] set.
    #[must_use]
    pub const fn required_operations(&self) -> &BTreeSet<AtRestCipherOperation> {
        &self.required_operations
    }

    /// Borrows the exact required [`AtRestCustodyPurpose`] set.
    #[must_use]
    pub const fn required_purposes(&self) -> &BTreeSet<AtRestCustodyPurpose> {
        &self.required_purposes
    }

    /// Borrows the exact required [`AtRestContextFormDescriptor`] set.
    #[must_use]
    pub const fn required_context_forms(&self) -> &BTreeSet<AtRestContextFormDescriptor> {
        &self.required_context_forms
    }

    /// Borrows the exact required custody-protected [`AtRestPlaintextTargetKind`] set.
    #[must_use]
    pub const fn required_plaintext_target_kinds(&self) -> &BTreeSet<AtRestPlaintextTargetKind> {
        &self.required_plaintext_target_kinds
    }

    /// Returns the required plaintext byte ceiling.
    #[must_use]
    pub const fn max_required_plaintext_bytes(&self) -> usize {
        self.max_required_plaintext_bytes
    }

    /// Verifies that a candidate upstream [`AtRestCipherDeclaration`] satisfies every member, suite, context-form, target-kind, and plaintext-ceiling bound (`CR-07`).
    pub fn verify_at_rest_cipher_declaration(
        &self,
        candidate: &AtRestCipherDeclaration,
    ) -> RedbInnerSelectionVerificationReturn {
        if candidate.member_identifier() != self.identifier {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::AtRestCipher.name(),
                actual_identifier = candidate.member_identifier().name(),
                "inner at-rest cipher declaration identifier mismatch"
            );
            return Err(RedbDeclarationError::UnexpectedInnerAtRestIdentifier {
                actual_identifier: candidate.member_identifier(),
            });
        }
        if candidate.supported_suite() != self.required_suite {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::AtRestCipher.name(),
                expected_suite = self.required_suite.name(),
                actual_suite = candidate.supported_suite().name(),
                "inner at-rest cipher declaration suite mismatch"
            );
            return Err(RedbDeclarationError::InvalidInnerAtRestSuite {
                expected_suite: self.required_suite,
                actual_suite: candidate.supported_suite(),
            });
        }
        for context in &self.required_context_forms {
            if !candidate.admits_context_form(*context) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::AtRestCipher.name(),
                    missing_form = context.name(),
                    "inner at-rest cipher declaration omitted required context form"
                );
                return Err(RedbDeclarationError::MissingInnerAtRestContextForm {
                    missing_form: *context,
                });
            }
        }
        for target in &self.required_plaintext_target_kinds {
            if !candidate.admits_plaintext_target_kind(*target) {
                tracing::warn!(
                    member_id = IdempotencyStoreIdentifier::Redb.name(),
                    inner_family = RedbInnerFamilyKind::AtRestCipher.name(),
                    missing_target = target.name(),
                    "inner at-rest cipher declaration omitted required plaintext target kind"
                );
                return Err(RedbDeclarationError::MissingInnerAtRestTargetKind {
                    missing_target: *target,
                });
            }
        }
        if candidate.max_plaintext_bytes() < self.max_required_plaintext_bytes {
            tracing::warn!(
                member_id = IdempotencyStoreIdentifier::Redb.name(),
                inner_family = RedbInnerFamilyKind::AtRestCipher.name(),
                required_bytes = self.max_required_plaintext_bytes,
                supported_bytes = candidate.max_plaintext_bytes(),
                "inner at-rest cipher declaration plaintext ceiling insufficient"
            );
            return Err(
                RedbDeclarationError::InnerAtRestPlaintextCeilingInsufficient {
                    required_bytes: self.max_required_plaintext_bytes,
                    supported_bytes: candidate.max_plaintext_bytes(),
                },
            );
        }
        Ok(())
    }
}

impl RedbInnerFamilySelections {
    /// Infallibly builds static-ceiling inner family selections across `clock-port`, `filesystem-port`, and `at-rest-cipher-port`.
    #[must_use]
    pub fn from_static_ceiling(params: RedbStaticInnerSelectionsParams) -> Self {
        let RedbStaticInnerSelectionsParams {} = params;
        Self {
            clock: RedbInnerClockSelection::from_canonical(RedbCanonicalInnerClockParams {}),
            filesystem: RedbInnerFilesystemSelection::from_static_ceiling(
                RedbStaticInnerFilesystemParams {},
            ),
            at_rest_cipher: RedbInnerAtRestCipherSelection::from_canonical(
                RedbCanonicalInnerAtRestCipherParams {},
            ),
        }
    }

    /// Infallibly builds holder-narrowed inner family selections bound to `params.settings`.
    #[must_use]
    pub fn from_settings(params: RedbScopedInnerSelectionsParams<'_>) -> Self {
        Self {
            clock: RedbInnerClockSelection::from_canonical(RedbCanonicalInnerClockParams {}),
            filesystem: RedbInnerFilesystemSelection::from_settings(
                RedbScopedInnerFilesystemParams {
                    settings: params.settings,
                },
            ),
            at_rest_cipher: RedbInnerAtRestCipherSelection::from_canonical(
                RedbCanonicalInnerAtRestCipherParams {},
            ),
        }
    }

    /// Infallibly assembles already-validated inner selections into [`RedbInnerFamilySelections`].
    #[must_use]
    pub fn from_selections(params: RedbInnerFamilySelectionsParams) -> Self {
        Self {
            clock: params.clock,
            filesystem: params.filesystem,
            at_rest_cipher: params.at_rest_cipher,
        }
    }

    /// Borrows the inner `clock-port` selection.
    #[must_use]
    pub const fn clock(&self) -> &RedbInnerClockSelection {
        &self.clock
    }

    /// Borrows the inner `filesystem-port` selection.
    #[must_use]
    pub const fn filesystem(&self) -> &RedbInnerFilesystemSelection {
        &self.filesystem
    }

    /// Borrows the inner `at-rest-cipher-port` selection.
    #[must_use]
    pub const fn at_rest_cipher(&self) -> &RedbInnerAtRestCipherSelection {
        &self.at_rest_cipher
    }

    /// Returns the complete ordered set of declared inner families (`RedbInnerFamilyKind::ALL`).
    #[must_use]
    pub fn declared_inner_families(&self) -> BTreeSet<RedbInnerFamilyKind> {
        BTreeSet::from(RedbInnerFamilyKind::ALL)
    }

    /// Verifies candidate upstream `clock-port`, `filesystem-port`, and `at-rest-cipher-port` declarations in canonical `RedbInnerFamilyKind::ALL` order.
    pub fn verify_inner_declarations(
        &self,
        params: VerifyRedbInnerDeclarationsParams<'_>,
    ) -> RedbInnerSelectionVerificationReturn {
        self.clock.verify_clock_declaration(params.clock)?;
        self.filesystem
            .verify_filesystem_declaration(params.filesystem)?;
        self.at_rest_cipher
            .verify_at_rest_cipher_declaration(params.at_rest_cipher)
    }
}
