//! Concrete-independent `ClaimVerifierDisposition`, `ClaimVerifierRefusalDetail`, and thread-safe `ClaimVerifierError` (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-04`, `XA-11`, `X33`) over [`crate::declaration`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-error folder sits over [`crate::declaration`] with zero process-boundary dependencies and zero concrete or adapter package dependencies, owning the one error type every `claim-verifier-port` member, call entrypoint, and port substitute returns.
//! `ClaimVerifierError` pairs a `ClaimVerifierDisposition` with either an opaque member error source or a family-level `ClaimVerifierRefusalDetail`, names the failed capability by `ClaimVerifierIdentifier` and `ClaimVerifierOperationKind`, names a safe `ClaimVerifierRecoveryAction` (`XA-04`), and carries every unconsumed single-use input by move (`PC-06`).
//! Every `claim-verifier-port` member is non-irreversible, so a failure carries no store custody, outcome record, lease, or idempotency key: the whole recovery state of a failed operation is the input the error returns.
//!
//! Requirements:
//! - `PC-03`
//! - `PC-04`
//! - `PC-06`
//! - `PC-07`
//! - `XA-04`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in declared, strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`. Neither is admitted from boundary input, so neither carries a text or wire-code admission.
//!   - `ClaimVerifierDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`), the concrete-independent disposition set every family error states.
//!     The claim-verifier constructors yield `ValueRefusal` and `PreEffectFailure` alone, because no member performs an irreversible effect that could settle or remain in flight.
//!   - `ClaimVerifierRecoveryAction` (`SelectConfiguredMember`, `CorrectRequest`, `SupplyNewProof`, `RequestNewVoucher`, `RestoreVerifierAndResubmit`, spellings `"select_configured_member"`, `"correct_request"`, `"supply_new_proof"`, `"request_new_voucher"`, `"restore_verifier_and_resubmit"`), the safe recovery actions of `XA-04`.
//!     No action accepts a revoked or rotated key, weakens the `XA-11` TLS profile, skips a verification, or depends on a First Finder, a portal, or a maintainer commitment (`PC-04`, `PC-07`).
//!     An action states what the caller does next and never instructs an automatic retry; retries belong to a member's declared retry settings over `ClaimVerifierTransientFailureKind`.
//! - `ClaimVerifierUnconsumedInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`), the closed per-operation recovery payload: `VoucherRequest(Option<SingleUseWrapper>)` returning the raw proof material, `KeyQuery`, and `VoucherVerification(Option<Box<ClaimVoucherProduct>>)` returning the claim voucher.
//!   `Some` carries the unconsumed product itself; `None` states that the product is consumed or destroyed. `VerifierKeyQueryInput` holds no single-use product and is rebuilt freely, so `KeyQuery` carries nothing.
//!   The variant is the sole record of the failed operation, so an error cannot pair one operation with another operation's input. Its derived `Debug` renders only the carried wrappers' form descriptors.
//! - `ClaimVerifierRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`), the family-level refusals raised where no live member error exists:
//!   - `UnselectedIdentifier`: the call's member map holds no entry for the error's `member_id`; the variant holds no second copy of the identifier.
//!   - `ReceiptFormRefusal { slot: ClaimVerifierDeclarationSetSlot }`: a received or requested form is outside what the declaration or plan params accept in the named slot.
//!   - `SlotRelationRefusal { relation: ClaimVerifierSlotRelation }`: the named cross-slot invariant does not hold, covering verifier-key status and validity window (`PC-07`), distinct dual-voucher attestor keys (`PC-03`), and explicit-nonce deduplication (`X33`).
//!   - `Declaration(ClaimVerifierDeclarationError)`: a declaration value or conformance refusal raised by family-level code, carried unchanged.
//!   - `VoucherForms(IntentAndVoucherFormsError)`: a claim-voucher receipt-decoder refusal raised by family-level code, carried unchanged.
//!   - Refusals a member observes, such as a rejected proof, a revoked key, or a spent `VoucherNonce` reported by its verifier or chain, travel as that member's own source and are never restated as a family detail.
//!   - The irreversible-only refusals (replayed failure, live lease, key-payload mismatch, already-claimed output) have no variant, because no member holds store custody.
//! - Constructor params (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, zero production `Default`, all fields public):
//!   - `ClaimVerifierMemberErrorConstructorParams { pub member_id: ClaimVerifierIdentifier, pub unconsumed: ClaimVerifierUnconsumedInput, pub source: Box<dyn std::error::Error + Send + Sync + 'static> }`.
//!   - `ClaimVerifierRefusalConstructorParams { pub member_id: ClaimVerifierIdentifier, pub unconsumed: ClaimVerifierUnconsumedInput, pub detail: ClaimVerifierRefusalDetail }`.
//! - `ClaimVerifierError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `std::error::Error`, never reference-shared through `Arc` or `Rc`) holding private `member_id`, `unconsumed`, and a closed private cause behind a uniquely owned `Box` (keeping `Result<_, ClaimVerifierError>` pointer-sized across `claim-verifier-port/{port,call,port_substitute}` and adapters), where the cause is exactly one of a member value refusal with its opaque source, a member pre-effect failure with its opaque source, or a `ClaimVerifierRefusalDetail`.
//!   - The disposition is read from the cause and never stored beside it, so no error pairs a family detail with a pre-effect failure or states a post-effect disposition.
//!   - Infallible constructors, so reporting a failure never loses the input it returns: `value_refusal(params: ClaimVerifierMemberErrorConstructorParams) -> Self`, `pre_effect_failure(params: ClaimVerifierMemberErrorConstructorParams) -> Self`, and `family_refusal(params: ClaimVerifierRefusalConstructorParams) -> Self`.
//!   - Accessors: `disposition(&self) -> ClaimVerifierDisposition`, `member_id(&self) -> ClaimVerifierIdentifier`, `operation_kind(&self) -> ClaimVerifierOperationKind`, `unconsumed(&self) -> &ClaimVerifierUnconsumedInput`, `refusal_detail(&self) -> Option<&ClaimVerifierRefusalDetail>`, `member_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, and `recovery_action(&self) -> ClaimVerifierRecoveryAction`.
//!   - Consuming extractor `into_unconsumed(self) -> ClaimVerifierUnconsumedInput`, the by-value recovery every orchestrating stage uses (`PC-06`).
//!   - The member source is recovered by reference through standard error-trait downcasting, only by code that names the member; this folder names no member error type.
//!   - The recovery action is derived from the cause and unconsumed input on every read and never stored, so it cannot disagree with them.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `PartialEq` and `Eq` on `ClaimVerifierUnconsumedInput`, `ClaimVerifierRefusalConstructorParams`, and `ClaimVerifierError`, delegating to the `test-support` equality of `SingleUseWrapper` and `ClaimVoucherProduct`; equality exists only under test configuration because those products compare only there.
//!   - `ClaimVerifierMemberErrorConstructorParamsOverrides` and `build_claim_verifier_member_error_constructor_params`, taking the handed member `source` ahead of `overrides` because an opaque source has no constant default.
//!   - `ClaimVerifierRefusalConstructorParamsOverrides` and `build_claim_verifier_refusal_constructor_params`, and `ClaimVerifierErrorOverrides` (`member_id`, `unconsumed`, `detail`) and `build_claim_verifier_error`, which constructs through `family_refusal`.
//!   - Builder defaults are `ClaimVerifierIdentifier::Attestor`, `ClaimVerifierUnconsumedInput::KeyQuery`, and, for refusal builders, `ClaimVerifierRefusalDetail::UnselectedIdentifier`. Enum values have no builders; their carried products are built by their owners' builders.
//!
//! Branches (`ClaimVerifierDisposition` and `ClaimVerifierRecoveryAction` `ALL`, `Ord`, and `name`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: each identifier's `ALL` slice is inspected across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks variants in declared order. Dependency: `Ord::cmp`. Outcome: `ALL` and `BTreeSet` iteration orders match and are strictly ascending.
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any variant of either identifier is queried via `name`. Decision: exhaustive `match` maps every variant to its distinct declared spelling. Dependency: none. Outcome: returns the variant's `&'static str` spelling.
//!
//! Branches (`ClaimVerifierError::value_refusal`, `ClaimVerifierError::pre_effect_failure`, and `ClaimVerifierError::family_refusal`):
//! - `BRANCH-MEMBER-VALUE-REFUSAL`: Condition: a member holds its own error for a payload or a verifier service that definitively refuses with no effect performed. Decision: records `source` as a member value refusal and moves `member_id`, `unconsumed`, and `source` unchanged (`PC-06`). Dependency: none. Outcome: returns `ClaimVerifierError` whose disposition is `ValueRefusal` and whose cause holds the member source.
//! - `BRANCH-MEMBER-PRE-EFFECT-FAILURE`: Condition: a member holds its own error for a failure that yields no verifier decision, such as an unavailable endpoint, a rate limit, an elapsed deadline, or a refused `XA-11` TLS handshake.
//!   Decision: records `source` as a member pre-effect failure and moves `member_id`, `unconsumed`, and `source` unchanged. Dependency: none. Outcome: returns `ClaimVerifierError` whose disposition is `PreEffectFailure` and whose cause holds the member source.
//! - `BRANCH-FAMILY-REFUSAL`: Condition: family-level code refuses and no live member error exists. Decision: records `detail` as the cause and moves `member_id`, `unconsumed`, and `detail` unchanged; a family detail always states a refusal with no effect performed. Dependency: none. Outcome: returns `ClaimVerifierError` whose disposition is `ValueRefusal` and whose cause is the refusal detail.
//!
//! Branches (`ClaimVerifierError::disposition`, `member_id`, `operation_kind`, `unconsumed`, `refusal_detail`, `member_source`, and `into_unconsumed`):
//! - `BRANCH-DISPOSITION-PROJECTION`: Condition: the cause is a member value refusal, a member pre-effect failure, or a refusal detail. Decision: exhaustive `match` over the private cause. Dependency: none. Outcome: returns `PreEffectFailure` for a member pre-effect failure and `ValueRefusal` otherwise.
//! - `BRANCH-MEMBER-ID-PROJECTION`: Condition: the caller queries the failing member identifier via `member_id`. Decision: reads private `member_id` without inspecting payload bytes. Dependency: none. Outcome: returns `ClaimVerifierIdentifier` by value.
//! - `BRANCH-OPERATION-PROJECTION`: Condition: `unconsumed` is `VoucherRequest`, `KeyQuery`, or `VoucherVerification`. Decision: exhaustive `match` names the matching `ClaimVerifierOperationKind`. Dependency: none. Outcome: returns `RequestVoucher`, `QueryKeys`, or `VerifyVoucher`.
//! - `BRANCH-UNCONSUMED-BORROW`: Condition: the caller inspects the carried recovery payload by shared reference via `unconsumed`. Decision: borrows private `unconsumed` in place without cloning, committing, or exposing payload bytes (`PC-03`, `PC-06`). Dependency: none. Outcome: returns `&ClaimVerifierUnconsumedInput`.
//! - `BRANCH-CAUSE-MEMBER`: Condition: the cause is a member source. Decision: exhaustive `match` over the private cause. Dependency: none. Outcome: `member_source` returns `Some` borrowing the source and `refusal_detail` returns `None`.
//! - `BRANCH-CAUSE-FAMILY`: Condition: the cause is a refusal detail. Decision: exhaustive `match` over the private cause. Dependency: none. Outcome: `refusal_detail` returns `Some` borrowing the detail and `member_source` returns `None`.
//! - `BRANCH-INTO-UNCONSUMED`: Condition: the caller consumes the error to recover its input. Decision: moves `unconsumed` out without cloning, committing, or exposing payload bytes (`PC-03`, `PC-06`). Dependency: none. Outcome: returns `ClaimVerifierUnconsumedInput`.
//!
//! Branches (`ClaimVerifierError::recovery_action`, an exhaustive `match` with no wildcard arm over cause, unconsumed input, and `ClaimVerifierSlotRelation`):
//! - `BRANCH-RECOVERY-SELECT-MEMBER`: Condition: the detail is `UnselectedIdentifier`. Decision: only configuration can supply the missing member. Dependency: none. Outcome: returns `SelectConfiguredMember`.
//! - `BRANCH-RECOVERY-CORRECT-REQUEST`: Condition: the detail is `ReceiptFormRefusal` (including the `TlsProfileForm` slot under `XA-11`), `Declaration`, or `SlotRelationRefusal` of `NamespaceMatchesVoucherAndPrincipal` or `ClaimantDistinctFromRegistry`; or the cause is a member source with `ValueRefusal` on `KeyQuery`.
//!   Decision: the request itself is at fault, so resubmitting it unchanged cannot succeed. Dependency: none. Outcome: returns `CorrectRequest`.
//! - `BRANCH-RECOVERY-REQUEST-NEW-VOUCHER`: Condition: the detail is `VoucherForms` or `SlotRelationRefusal` of `VoucherWindowWithinKeyValidity`, `KeyStatusAdmitsOperation`, `DualVoucherDistinctAttestorKeys`, or `ExplicitNonceDeduplication`; or the cause is a member source on `VoucherVerification` with `ValueRefusal`, or with `PreEffectFailure` and `None`.
//!   Decision: the voucher is refused or no longer held, so only a freshly issued voucher with its own nonce under an admissible key can proceed (`PC-07`, `X33`). Dependency: none. Outcome: returns `RequestNewVoucher`.
//! - `BRANCH-RECOVERY-SUPPLY-NEW-PROOF`: Condition: the cause is a member source on `VoucherRequest` with `ValueRefusal`, or with `PreEffectFailure` and `None`.
//!   Decision: the proof is refused or no longer held, so the claimant supplies proof established afresh from upstream (`PC-04`, `PC-06`). Dependency: none. Outcome: returns `SupplyNewProof`.
//! - `BRANCH-RECOVERY-RESTORE-AND-RESUBMIT`: Condition: the cause is a member source with `PreEffectFailure` on `KeyQuery`, `VoucherRequest(Some)`, or `VoucherVerification(Some)`.
//!   Decision: the input is intact and unjudged, so it is resubmitted once the verifier endpoint and its `XA-11` TLS profile are healthy, never over a weakened profile. Dependency: none. Outcome: returns `RestoreVerifierAndResubmit`.
//!
//! Branches (`ClaimVerifierError` `std::fmt::Display`, `std::fmt::Debug`, and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY`: Condition: the error is formatted via `std::fmt::Display`. Decision: renders the member, operation, disposition, cause, and recovery action from closed identifier spellings; a family cause renders its detail variant (`UnselectedIdentifier`, `ReceiptFormRefusal` with its slot spelling, `SlotRelationRefusal` with its relation spelling, `Declaration`, or `VoucherForms`) without interpolating carried error text, and a member cause renders a fixed member-failure statement, never the source's text (`XA-04`, `PC-06`).
//!   Dependency: `ClaimVerifierIdentifier::name`, `ClaimVerifierOperationKind::name`, `ClaimVerifierDisposition::name`, `ClaimVerifierDeclarationSetSlot::name`, `ClaimVerifierSlotRelation::name`, `ClaimVerifierRecoveryAction::name`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free message naming the failed capability and safe recovery action and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-DEBUG`: Condition: the error is formatted via `std::fmt::Debug`. Decision: renders member, unconsumed input, and cause through their own `Debug` implementations, which hold form descriptors and secret-free facts alone (`PC-06`). Dependency: `SingleUseWrapper::fmt` and `ClaimVoucherProduct::fmt`. Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-MEMBER`: Condition: the cause is a member source. Decision: surfaces the source unchanged. Dependency: none. Outcome: `source` returns `Some` borrowing the member error.
//! - `BRANCH-ERROR-SOURCE-CARRIED`: Condition: the detail is `Declaration` or `VoucherForms`. Decision: surfaces the carried error unchanged. Dependency: none. Outcome: `source` returns `Some` borrowing the carried error.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: the detail is `UnselectedIdentifier`, `ReceiptFormRefusal`, or `SlotRelationRefusal`. Decision: the refusal originates at family level with no lower error. Dependency: none. Outcome: `source` returns `None`.
//!
//! Branches (`ClaimVerifierError::eq`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-ERROR-EQ-MATCH`: Condition: two errors carry equal `member_id`, `unconsumed`, and cause arm, with equal refusal details where the cause is a detail. Decision: compares every owned field other than the opaque source, whose contents a test compares after downcasting. Dependency: `ClaimVerifierUnconsumedInput::eq` and `ClaimVerifierRefusalDetail::eq`. Outcome: returns `true`.
//! - `BRANCH-TEST-ERROR-EQ-MISMATCH`: Condition: two errors differ in `member_id`, `unconsumed`, cause arm, or refusal detail. Decision: the same field comparison. Dependency: `ClaimVerifierUnconsumedInput::eq` and `ClaimVerifierRefusalDetail::eq`. Outcome: returns `false`.

use std::error::Error;
use std::fmt;

use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
};

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_eq_and_builders;
#[cfg(test)]
mod test_recovery_and_fmt;
#[cfg(test)]
mod test_source;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use interface::{ClaimVerifierErrorCause, ClaimVerifierErrorInner};

impl ClaimVerifierDisposition {
    /// Complete closed disposition set in declared, strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total lowercase snake-case canonical spelling for this disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }
}

impl ClaimVerifierRecoveryAction {
    /// Complete closed recovery-action set in declared, strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::SelectConfiguredMember,
        Self::CorrectRequest,
        Self::SupplyNewProof,
        Self::RequestNewVoucher,
        Self::RestoreVerifierAndResubmit,
    ];

    /// Total lowercase snake-case canonical spelling for this safe recovery action (`XA-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SelectConfiguredMember => "select_configured_member",
            Self::CorrectRequest => "correct_request",
            Self::SupplyNewProof => "supply_new_proof",
            Self::RequestNewVoucher => "request_new_voucher",
            Self::RestoreVerifierAndResubmit => "restore_verifier_and_resubmit",
        }
    }
}

impl ClaimVerifierError {
    /// Constructs a member-sourced value refusal carrying `params.source` and `params.unconsumed` unchanged (`PC-06`).
    #[must_use]
    pub fn value_refusal(params: ClaimVerifierMemberErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(ClaimVerifierErrorInner {
                member_id: params.member_id,
                unconsumed: params.unconsumed,
                cause: ClaimVerifierErrorCause::MemberValueRefusal(params.source),
            }),
        }
    }

    /// Constructs a member-sourced pre-effect failure carrying `params.source` and `params.unconsumed` unchanged (`PC-06`).
    #[must_use]
    pub fn pre_effect_failure(params: ClaimVerifierMemberErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(ClaimVerifierErrorInner {
                member_id: params.member_id,
                unconsumed: params.unconsumed,
                cause: ClaimVerifierErrorCause::MemberPreEffectFailure(params.source),
            }),
        }
    }

    /// Constructs a family-level refusal carrying `params.detail` and `params.unconsumed` unchanged (`PC-06`).
    #[must_use]
    pub fn family_refusal(params: ClaimVerifierRefusalConstructorParams) -> Self {
        Self {
            inner: Box::new(ClaimVerifierErrorInner {
                member_id: params.member_id,
                unconsumed: params.unconsumed,
                cause: ClaimVerifierErrorCause::FamilyRefusal(params.detail),
            }),
        }
    }

    /// Projects the concrete-independent [`ClaimVerifierDisposition`] directly from the closed cause.
    #[must_use]
    pub fn disposition(&self) -> ClaimVerifierDisposition {
        match &self.inner.cause {
            ClaimVerifierErrorCause::MemberValueRefusal(_)
            | ClaimVerifierErrorCause::FamilyRefusal(_) => ClaimVerifierDisposition::ValueRefusal,
            ClaimVerifierErrorCause::MemberPreEffectFailure(_) => {
                ClaimVerifierDisposition::PreEffectFailure
            }
        }
    }

    /// Returns the failing family member identifier without inspecting payload bytes.
    #[must_use]
    pub fn member_id(&self) -> ClaimVerifierIdentifier {
        self.inner.member_id
    }

    /// Projects the failed [`ClaimVerifierOperationKind`] from the unconsumed recovery payload variant.
    #[must_use]
    pub fn operation_kind(&self) -> ClaimVerifierOperationKind {
        match &self.inner.unconsumed {
            ClaimVerifierUnconsumedInput::VoucherRequest(_) => {
                ClaimVerifierOperationKind::RequestVoucher
            }
            ClaimVerifierUnconsumedInput::KeyQuery => ClaimVerifierOperationKind::QueryKeys,
            ClaimVerifierUnconsumedInput::VoucherVerification(_) => {
                ClaimVerifierOperationKind::VerifyVoucher
            }
        }
    }

    /// Borrows the carried per-operation recovery payload in place without cloning or exposing payload bytes (`PC-03`, `PC-06`).
    #[must_use]
    pub fn unconsumed(&self) -> &ClaimVerifierUnconsumedInput {
        &self.inner.unconsumed
    }

    /// Returns the family-level refusal detail when no live member error exists.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&ClaimVerifierRefusalDetail> {
        match &self.inner.cause {
            ClaimVerifierErrorCause::FamilyRefusal(detail) => Some(detail),
            ClaimVerifierErrorCause::MemberValueRefusal(_)
            | ClaimVerifierErrorCause::MemberPreEffectFailure(_) => None,
        }
    }

    /// Borrows the opaque member error source for typed downcasting by callers naming the member.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.inner.cause {
            ClaimVerifierErrorCause::MemberValueRefusal(source)
            | ClaimVerifierErrorCause::MemberPreEffectFailure(source) => Some(source.as_ref()),
            ClaimVerifierErrorCause::FamilyRefusal(_) => None,
        }
    }

    /// Derives the safe [`ClaimVerifierRecoveryAction`] directly from the cause and unconsumed input (`XA-04`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
    #[must_use]
    pub fn recovery_action(&self) -> ClaimVerifierRecoveryAction {
        match &self.inner.cause {
            ClaimVerifierErrorCause::FamilyRefusal(detail) => match detail {
                ClaimVerifierRefusalDetail::UnselectedIdentifier => {
                    ClaimVerifierRecoveryAction::SelectConfiguredMember
                }
                ClaimVerifierRefusalDetail::ReceiptFormRefusal { slot: _ }
                | ClaimVerifierRefusalDetail::Declaration(_) => {
                    ClaimVerifierRecoveryAction::CorrectRequest
                }
                ClaimVerifierRefusalDetail::SlotRelationRefusal { relation } => match relation {
                    ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal
                    | ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry => {
                        ClaimVerifierRecoveryAction::CorrectRequest
                    }
                    ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity
                    | ClaimVerifierSlotRelation::KeyStatusAdmitsOperation
                    | ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys
                    | ClaimVerifierSlotRelation::ExplicitNonceDeduplication => {
                        ClaimVerifierRecoveryAction::RequestNewVoucher
                    }
                },
                ClaimVerifierRefusalDetail::VoucherForms(_) => {
                    ClaimVerifierRecoveryAction::RequestNewVoucher
                }
            },
            ClaimVerifierErrorCause::MemberValueRefusal(_) => match &self.inner.unconsumed {
                ClaimVerifierUnconsumedInput::KeyQuery => {
                    ClaimVerifierRecoveryAction::CorrectRequest
                }
                ClaimVerifierUnconsumedInput::VoucherRequest(Some(_) | None) => {
                    ClaimVerifierRecoveryAction::SupplyNewProof
                }
                ClaimVerifierUnconsumedInput::VoucherVerification(Some(_) | None) => {
                    ClaimVerifierRecoveryAction::RequestNewVoucher
                }
            },
            ClaimVerifierErrorCause::MemberPreEffectFailure(_) => match &self.inner.unconsumed {
                ClaimVerifierUnconsumedInput::KeyQuery
                | ClaimVerifierUnconsumedInput::VoucherRequest(Some(_))
                | ClaimVerifierUnconsumedInput::VoucherVerification(Some(_)) => {
                    ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit
                }
                ClaimVerifierUnconsumedInput::VoucherRequest(None) => {
                    ClaimVerifierRecoveryAction::SupplyNewProof
                }
                ClaimVerifierUnconsumedInput::VoucherVerification(None) => {
                    ClaimVerifierRecoveryAction::RequestNewVoucher
                }
            },
        }
    }

    /// Consumes the error and returns the unconsumed per-operation recovery payload by move (`PC-03`, `PC-06`).
    #[must_use]
    pub fn into_unconsumed(self) -> ClaimVerifierUnconsumedInput {
        self.inner.unconsumed
    }
}

impl fmt::Debug for ClaimVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVerifierError")
            .field("member_id", &self.inner.member_id)
            .field("unconsumed", &self.inner.unconsumed)
            .field("cause", &self.inner.cause)
            .finish()
    }
}

impl fmt::Display for ClaimVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "claim_verifier member={} operation={} disposition={} cause=",
            self.member_id().name(),
            self.operation_kind().name(),
            self.disposition().name()
        )?;
        match &self.inner.cause {
            ClaimVerifierErrorCause::MemberValueRefusal(_) => {
                write!(f, "member_value_refusal")?;
            }
            ClaimVerifierErrorCause::MemberPreEffectFailure(_) => {
                write!(f, "member_pre_effect_failure")?;
            }
            ClaimVerifierErrorCause::FamilyRefusal(detail) => match detail {
                ClaimVerifierRefusalDetail::UnselectedIdentifier => {
                    write!(f, "unselected_identifier")?;
                }
                ClaimVerifierRefusalDetail::ReceiptFormRefusal { slot } => {
                    write!(f, "receipt_form_refusal(slot={})", slot.name())?;
                }
                ClaimVerifierRefusalDetail::SlotRelationRefusal { relation } => {
                    write!(f, "slot_relation_refusal(relation={})", relation.name())?;
                }
                ClaimVerifierRefusalDetail::Declaration(_) => {
                    write!(f, "declaration")?;
                }
                ClaimVerifierRefusalDetail::VoucherForms(_) => {
                    write!(f, "voucher_forms")?;
                }
            },
        }
        write!(f, " recovery_action={}", self.recovery_action().name())
    }
}

impl Error for ClaimVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            ClaimVerifierErrorCause::MemberValueRefusal(source)
            | ClaimVerifierErrorCause::MemberPreEffectFailure(source) => Some(source.as_ref()),
            ClaimVerifierErrorCause::FamilyRefusal(detail) => match detail {
                ClaimVerifierRefusalDetail::Declaration(inner) => Some(inner),
                ClaimVerifierRefusalDetail::VoucherForms(inner) => Some(inner),
                ClaimVerifierRefusalDetail::UnselectedIdentifier
                | ClaimVerifierRefusalDetail::ReceiptFormRefusal { slot: _ }
                | ClaimVerifierRefusalDetail::SlotRelationRefusal { relation: _ } => None,
            },
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ClaimVerifierError {
    fn eq(&self, other: &Self) -> bool {
        let causes_match = match (&self.inner.cause, &other.inner.cause) {
            (
                ClaimVerifierErrorCause::MemberValueRefusal(_),
                ClaimVerifierErrorCause::MemberValueRefusal(_),
            )
            | (
                ClaimVerifierErrorCause::MemberPreEffectFailure(_),
                ClaimVerifierErrorCause::MemberPreEffectFailure(_),
            ) => true,
            (
                ClaimVerifierErrorCause::FamilyRefusal(left),
                ClaimVerifierErrorCause::FamilyRefusal(right),
            ) => left == right,
            (
                ClaimVerifierErrorCause::MemberValueRefusal(_),
                ClaimVerifierErrorCause::MemberPreEffectFailure(_)
                | ClaimVerifierErrorCause::FamilyRefusal(_),
            )
            | (
                ClaimVerifierErrorCause::MemberPreEffectFailure(_),
                ClaimVerifierErrorCause::MemberValueRefusal(_)
                | ClaimVerifierErrorCause::FamilyRefusal(_),
            )
            | (
                ClaimVerifierErrorCause::FamilyRefusal(_),
                ClaimVerifierErrorCause::MemberValueRefusal(_)
                | ClaimVerifierErrorCause::MemberPreEffectFailure(_),
            ) => false,
        };
        self.inner.member_id == other.inner.member_id
            && self.inner.unconsumed == other.inner.unconsumed
            && causes_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ClaimVerifierError {}
