//! Monotonic lease [`FencingToken`] and [`FencingTokenComparison`] implementations for [`super`].

use super::interface::{
    FencingToken, FencingTokenComparison, FencingTokenConstructorParams, FencingTokenReturn,
    INITIAL_FENCING_TOKEN_VALUE, IdempotencyPrimitiveError,
};

impl FencingTokenComparison {
    /// All closed [`FencingTokenComparison`] variants in canonical ascending `tag` (`1_u8..=3_u8`) and `Ord` order.
    pub const ALL: [Self; 3] = [Self::Superseded, Self::Current, Self::AheadOfGrant];

    /// Returns the total canonical snake-case spelling for this grant-ordering classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Superseded => "superseded",
            Self::Current => "current",
            Self::AheadOfGrant => "ahead_of_grant",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=3_u8`) for this grant-ordering classification.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Superseded => 1_u8,
            Self::Current => 2_u8,
            Self::AheadOfGrant => 3_u8,
        }
    }
}

impl FencingToken {
    /// Constructs the initial lease grant token at [`INITIAL_FENCING_TOKEN_VALUE`] (`1`).
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            sequence: INITIAL_FENCING_TOKEN_VALUE,
        }
    }

    /// Validates that `params.sequence >= INITIAL_FENCING_TOKEN_VALUE` and constructs [`FencingToken`].
    pub const fn try_new(params: FencingTokenConstructorParams) -> FencingTokenReturn {
        if params.sequence < INITIAL_FENCING_TOKEN_VALUE {
            Err(IdempotencyPrimitiveError::ZeroFencingToken)
        } else {
            Ok(Self {
                sequence: params.sequence,
            })
        }
    }

    /// Returns the private nonzero `u64` grant sequence.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// Computes the strictly greater successor grant token, refusing wrap-around at `u64::MAX`.
    pub const fn advance(self) -> FencingTokenReturn {
        match self.sequence.checked_add(1) {
            Some(sequence) => Ok(Self { sequence }),
            None => Err(IdempotencyPrimitiveError::FencingTokenOverflow),
        }
    }

    /// Orders this token against the store's `current_grant` via [`Ord::cmp`].
    #[must_use]
    pub fn compare_to_grant(self, current_grant: Self) -> FencingTokenComparison {
        match self.cmp(&current_grant) {
            std::cmp::Ordering::Less => FencingTokenComparison::Superseded,
            std::cmp::Ordering::Equal => FencingTokenComparison::Current,
            std::cmp::Ordering::Greater => FencingTokenComparison::AheadOfGrant,
        }
    }

    /// Returns `true` when this token's sequence is strictly less than `current_grant`.
    #[must_use]
    pub fn is_superseded_by(self, current_grant: Self) -> bool {
        self.compare_to_grant(current_grant) == FencingTokenComparison::Superseded
    }

    /// Confirms this token equals `current_grant`, refusing superseded or unissued tokens fail-closed.
    pub fn verify_active_grant(self, current_grant: Self) -> FencingTokenReturn {
        match self.compare_to_grant(current_grant) {
            FencingTokenComparison::Superseded => {
                Err(IdempotencyPrimitiveError::SupersededFencingToken {
                    presented: self,
                    current_grant,
                })
            }
            FencingTokenComparison::AheadOfGrant => {
                Err(IdempotencyPrimitiveError::UnissuedFencingToken {
                    presented: self,
                    current_grant,
                })
            }
            FencingTokenComparison::Current => Ok(self),
        }
    }
}

impl std::fmt::Display for FencingToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FencingToken({})", self.sequence())
    }
}
