//! Protocol-fixed static member declaration constants for [`super`].

use redirect_port::declaration::{
    MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
    RedirectCrashRepetitionMode, RedirectFinalityMode, RedirectIdentifier,
    RedirectInnerSelectionPosture,
};

/// Closed family member identifier owned by `adapter-redirect-npm` (`RedirectIdentifier::Npm`).
pub const NPM_REDIRECT_IDENTIFIER: RedirectIdentifier = RedirectIdentifier::Npm;

/// Declared irreversible-effect finality mode (`RedirectFinalityMode::Compensable`) requiring both idempotent compensating restore and idempotent saga finalization (`SI-07`, `IC-06`).
pub const NPM_REDIRECT_FINALITY_MODE: RedirectFinalityMode = RedirectFinalityMode::Compensable;

/// Declared crash-repetition posture (`RedirectCrashRepetitionMode::IdempotentByRecordedIdentity`) deduplicating repeats by recorded idempotency key and input fingerprint (`IC-06`).
pub const NPM_REDIRECT_CRASH_REPETITION_MODE: RedirectCrashRepetitionMode =
    RedirectCrashRepetitionMode::IdempotentByRecordedIdentity;

/// Declared inner-family selection posture (`RedirectInnerSelectionPosture::None`); `filesystem-port` and `idempotency-store-port` are injected directly as process-boundary collaborators.
pub const NPM_REDIRECT_INNER_SELECTION_POSTURE: RedirectInnerSelectionPosture =
    RedirectInnerSelectionPosture::None;

/// Minimum admitted `PresenceConfirmationNonce` byte width (`16_usize`, `128`-bit guessing resistance).
pub const NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES: usize = MIN_PRESENCE_CONFIRMATION_NONCE_BYTES;

/// Maximum admitted `PresenceConfirmationNonce` byte width (`128_usize`).
pub const NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES: usize = MAX_PRESENCE_CONFIRMATION_NONCE_BYTES;

/// Declares irreversible host-level `.npmrc` side-effect custody (`true`, `SI-07`, `IC-06`).
pub const NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT: bool = true;

/// Declares post-admission refusal capability for host configuration drift or permission refusals (`true`, `SI-07`, `IC-06`).
pub const NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true;

/// Declares that post-effect observation or persistence failures may follow an applied host mutation (`true`, `IC-06`).
pub const NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE: bool = true;
