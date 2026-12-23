//! Cancel-safe single-owning turn coordinator and committed-snapshot state for [`super`].

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll};

use boundary_wrappers::idempotency_primitives::{FencingToken, FencingTokenConstructorParams};

use super::interface::{CoordinatorState, StoreCoordinator};

impl StoreCoordinator {
    /// Initializes an unloaded, unlocked coordinator with zero host I/O.
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(CoordinatorState {
                locked: false,
                next_waiter_id: 1_u64,
                waiters: VecDeque::new(),
                committed_snapshot: None,
                next_fs_fencing_sequence: 1_u64,
            }),
        }
    }

    /// Acquires exclusive logical ownership of the store coordinator without holding a mutex across `.await`.
    pub(super) fn acquire_turn(&self) -> AcquireTurnFuture<'_> {
        AcquireTurnFuture {
            coordinator: self,
            waiter_id: None,
        }
    }

    /// Returns a cloned copy of the last durably committed `redb` image snapshot, if loaded.
    pub(super) fn committed_snapshot_clone(&self) -> Option<Vec<u8>> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.committed_snapshot.clone()
    }

    /// Updates the committed `redb` snapshot bytes synchronously after durable persistence succeeds.
    pub(super) fn set_committed_snapshot(&self, snapshot: Vec<u8>) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.committed_snapshot = Some(snapshot);
    }

    /// Invalidates the cached snapshot after an unsettled persistence failure so the next call reloads ground truth from `filesystem-port`.
    pub(super) fn clear_committed_snapshot(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.committed_snapshot = None;
    }

    /// Allocates the next monotonic non-zero [`FencingToken`] for inner `filesystem-port` write operations.
    pub(super) fn next_filesystem_fencing_token(&self) -> FencingToken {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let seq = guard.next_fs_fencing_sequence;
        guard.next_fs_fencing_sequence = seq.saturating_add(1_u64).max(1_u64);
        FencingToken::try_new(FencingTokenConstructorParams { sequence: seq })
            .unwrap_or_else(|_| FencingToken::initial())
    }

    fn release_turn(&self) {
        let next_waker = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.locked = false;
            guard.waiters.pop_front().map(|(_, waker)| waker)
        };
        if let Some(waker) = next_waker {
            waker.wake();
        }
    }

    fn remove_waiter(&self, target_id: u64) {
        let next_waker = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let before = guard.waiters.len();
            guard.waiters.retain(|(id, _)| *id != target_id);
            let was_already_popped = guard.waiters.len() == before;
            if was_already_popped && !guard.locked {
                guard.waiters.pop_front().map(|(_, waker)| waker)
            } else {
                None
            }
        };
        if let Some(waker) = next_waker {
            waker.wake();
        }
    }
}

/// Cancel-safe RAII turn guard releasing exclusive logical store ownership and waking the next waiter on drop.
pub(super) struct CoordinatorTurnGuard<'a> {
    coordinator: &'a StoreCoordinator,
}

impl Drop for CoordinatorTurnGuard<'_> {
    fn drop(&mut self) {
        self.coordinator.release_turn();
    }
}

/// Non-blocking future waiting in FIFO order for exclusive store turn ownership.
pub(super) struct AcquireTurnFuture<'a> {
    coordinator: &'a StoreCoordinator,
    waiter_id: Option<u64>,
}

impl<'a> Future for AcquireTurnFuture<'a> {
    type Output = CoordinatorTurnGuard<'a>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self
            .coordinator
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !guard.locked {
            guard.locked = true;
            if let Some(id) = self.waiter_id.take() {
                guard.waiters.retain(|(existing, _)| *existing != id);
            }
            drop(guard);
            return Poll::Ready(CoordinatorTurnGuard {
                coordinator: self.coordinator,
            });
        }
        let waker = cx.waker().clone();
        if let Some(existing_id) = self.waiter_id {
            let mut updated = false;
            for (id, slot) in &mut guard.waiters {
                if *id == existing_id {
                    *slot = waker.clone();
                    updated = true;
                    break;
                }
            }
            if !updated {
                guard.waiters.push_back((existing_id, waker));
            }
        } else {
            let id = guard.next_waiter_id;
            guard.next_waiter_id = id.saturating_add(1_u64);
            guard.waiters.push_back((id, waker));
            drop(guard);
            self.waiter_id = Some(id);
            return Poll::Pending;
        }
        Poll::Pending
    }
}

impl Drop for AcquireTurnFuture<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.coordinator.remove_waiter(id);
        }
    }
}
