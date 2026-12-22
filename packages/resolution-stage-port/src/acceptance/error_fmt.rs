//! Secret-free `Display` and `std::error::Error` implementations for [`ResolutionStageCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{ResolutionStageInputForm, ResolutionStageOutputForm};

use super::interface::ResolutionStageCompositionRefusal;

fn fmt_merkle_root_form(form: MerkleRootForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    match form {
        MerkleRootForm::PlaintextPublic { codec_kind } => {
            write!(f, "plaintext_public({})", codec_kind.name())
        }
        MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => write!(
            f,
            "plaintext_keyed({}, {})",
            scheme_id.name(),
            codec_kind.name()
        ),
        MerkleRootForm::PlaintextAbsent { codec_kind } => {
            write!(f, "plaintext_absent({})", codec_kind.name())
        }
        MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        } => write!(f, "ciphertext({}, {})", scheme_id.name(), codec_kind.name()),
        MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        } => write!(f, "sidecar({}, {})", scheme_id.name(), codec_kind.name()),
        MerkleRootForm::ClaimSet { codec_kind } => {
            write!(f, "claim_set({})", codec_kind.name())
        }
    }
}

fn fmt_input_form(form: ResolutionStageInputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    match form {
        ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form,
        } => {
            f.write_str("resolve_package_cache_only(")?;
            fmt_merkle_root_form(plaintext_root_form, f)?;
            f.write_str(")")
        }
        ResolutionStageInputForm::ResolvePackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            principal_form,
        } => write!(
            f,
            "resolve_package_hedged({}, {}, {}, {})",
            commitment_scheme.name(),
            statement_form.name(),
            hash_card_form.name(),
            principal_form.name()
        ),
        ResolutionStageInputForm::SynthesizeOutagePackument {
            commitment_scheme,
            hash_card_form,
            principal_form,
        } => write!(
            f,
            "synthesize_outage_packument({}, {}, {})",
            commitment_scheme.name(),
            hash_card_form.name(),
            principal_form.name()
        ),
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            signed_intent_form,
            caip2_namespace,
            finality_mode,
        } => write!(
            f,
            "enqueue_grant_request_batch({}, {}, {}, {})",
            principal_form.name(),
            signed_intent_form.name(),
            caip2_namespace.name(),
            finality_mode.name()
        ),
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        } => write!(
            f,
            "prefetch_set_match({}, {}, {}, {})",
            commitment_scheme.name(),
            locator_kind.name(),
            credential_form.name(),
            finality_mode.name()
        ),
        ResolutionStageInputForm::EvaluateIndependenceHealth {
            operating_mode,
            tls_profile_form,
            secret_custody_class,
        } => write!(
            f,
            "evaluate_independence_health({}, {}, {})",
            operating_mode.name(),
            tls_profile_form.name(),
            secret_custody_class.name()
        ),
    }
}

fn fmt_output_form(form: ResolutionStageOutputForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    match form {
        ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form,
        } => {
            f.write_str("resolved_package_cache_only(")?;
            fmt_merkle_root_form(plaintext_root_form, f)?;
            f.write_str(")")
        }
        ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            non_blocking_upstream_serve,
        } => write!(
            f,
            "resolved_package_hedged({}, {}, {}, non_blocking_upstream_serve={non_blocking_upstream_serve})",
            commitment_scheme.name(),
            statement_form.name(),
            hash_card_form.name()
        ),
        ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme,
            dist_tags_best_effort,
        } => write!(
            f,
            "synthesized_outage_packument({}, dist_tags_best_effort={dist_tags_best_effort})",
            commitment_scheme.name()
        ),
        ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form,
            caip2_namespace,
            finality_mode,
            open_request_authorizes_nothing,
        } => write!(
            f,
            "enqueued_grant_request_batch({}, {}, {}, open_request_authorizes_nothing={open_request_authorizes_nothing})",
            principal_form.name(),
            caip2_namespace.name(),
            finality_mode.name()
        ),
        ResolutionStageOutputForm::PrefetchedSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        } => write!(
            f,
            "prefetched_set_match({}, {}, {}, {})",
            commitment_scheme.name(),
            locator_kind.name(),
            credential_form.name(),
            finality_mode.name()
        ),
        ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode,
            active_probe_verified,
        } => write!(
            f,
            "evaluated_independence_health({}, active_probe_verified={active_probe_verified})",
            operating_mode.name()
        ),
    }
}

impl Display for ResolutionStageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedOperatingMode {
                member_id,
                operating_mode,
            } => write!(
                f,
                "resolution stage member '{}' does not support operating mode '{}'",
                member_id.name(),
                operating_mode.name()
            ),
            Self::UnsupportedOperationKind {
                member_id,
                operation_kind,
            } => write!(
                f,
                "resolution stage member '{}' does not support operation '{}'",
                member_id.name(),
                operation_kind.name()
            ),
            Self::InputFormOperationMismatch {
                expected_operation,
                actual_operation,
                input_slot,
            } => write!(
                f,
                "input slot '{}' carries operation '{}' which disagrees with planned operation '{}'",
                input_slot.name(),
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::InputFormOperatingModeMismatch {
                expected_mode,
                required_mode,
                input_slot,
            } => write!(
                f,
                "input slot '{}' requires operating mode '{}' which disagrees with planned operating mode '{}'",
                input_slot.name(),
                required_mode.name(),
                expected_mode.name()
            ),
            Self::UnacceptedInputForm {
                member_id,
                input_slot,
                input_form,
            } => {
                write!(
                    f,
                    "resolution stage member '{}' does not admit input slot '{}' form ",
                    member_id.name(),
                    input_slot.name()
                )?;
                fmt_input_form(*input_form, f)
            }
            Self::MissingRequiredInnerFamilySlot {
                member_id,
                operating_mode,
                operation_kind,
                missing_slot,
            } => write!(
                f,
                "resolution stage member '{}' omits required inner family slot '{}' for mode '{}' and operation '{}'",
                member_id.name(),
                missing_slot.name(),
                operating_mode.name(),
                operation_kind.name()
            ),
            Self::MissingRequiredCrossSlotRelation {
                member_id,
                operating_mode,
                operation_kind,
                missing_relation,
            } => write!(
                f,
                "resolution stage member '{}' omits required cross-slot relation '{}' for mode '{}' and operation '{}'",
                member_id.name(),
                missing_relation.name(),
                operating_mode.name(),
                operation_kind.name()
            ),
            Self::ConsentRequiredForOperation {
                operating_mode,
                operation_kind,
            } => write!(
                f,
                "explicit user consent is required before admitting operation '{}' in operating mode '{}'",
                operation_kind.name(),
                operating_mode.name()
            ),
            Self::CrossSlotRelationViolation {
                relation,
                input_slot,
            } => write!(
                f,
                "input slot '{}' violates mandatory cross-slot relation '{}'",
                input_slot.name(),
                relation.name()
            ),
            Self::ReleaseSetStatementFormIncompatible {
                release_set_form,
                statement_form,
            } => write!(
                f,
                "admitted release compatibility set '{}' does not admit statement form '{}'",
                release_set_form.name(),
                statement_form.name()
            ),
            Self::ChainNamespacePrincipalMismatch {
                expected_namespace,
                principal_form,
                input_slot,
            } => write!(
                f,
                "input slot '{}' principal form '{}' disagrees with expected CAIP-2 namespace '{}'",
                input_slot.name(),
                principal_form.name(),
                expected_namespace.name()
            ),
            Self::GrantBatchNamespaceMismatch {
                policy_namespace,
                input_namespace,
            } => write!(
                f,
                "grant-batch policy CAIP-2 namespace '{}' disagrees with input slot CAIP-2 namespace '{}'",
                policy_namespace.name(),
                input_namespace.name()
            ),
            Self::UnsupportedFinalityMode {
                member_id,
                finality_mode,
            } => write!(
                f,
                "resolution stage member '{}' does not support finality mode '{}'",
                member_id.name(),
                finality_mode.name()
            ),
            Self::InputFormFinalityModeMismatch {
                plan_finality_mode,
                slot_finality_mode,
                input_slot,
            } => write!(
                f,
                "input slot '{}' finality mode '{}' disagrees with planned finality mode '{}'",
                input_slot.name(),
                slot_finality_mode.name(),
                plan_finality_mode.name()
            ),
            Self::IrreversibleEffectDeclarationMismatch {
                member_id,
                operation_kind,
            } => write!(
                f,
                "resolution stage member '{}' denies irreversible side effects but was planned for irreversible operation '{}'",
                member_id.name(),
                operation_kind.name()
            ),
            Self::IncompatibleCrashRepetitionPolicy {
                member_id,
                operation_kind,
                actual_policy,
            } => write!(
                f,
                "resolution stage member '{}' declares crash-repetition policy '{}' incompatible with lease-fenced operation '{}'",
                member_id.name(),
                actual_policy.name(),
                operation_kind.name()
            ),
            Self::CompensableFinalityRequiredAfterEffect {
                member_id,
                operation_kind,
                actual_finality_mode,
            } => write!(
                f,
                "resolution stage member '{}' can refuse after its own effect during '{}' and requires compensable finality rather than '{}'",
                member_id.name(),
                operation_kind.name(),
                actual_finality_mode.name()
            ),
            Self::UndeclaredEmittedOutputForm {
                member_id,
                output_form,
            } => {
                write!(
                    f,
                    "resolution stage member '{}' does not declare computed emitted output form ",
                    member_id.name()
                )?;
                fmt_output_form(*output_form, f)
            }
        }
    }
}

impl Error for ResolutionStageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
