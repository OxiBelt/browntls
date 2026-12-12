//! Shared cap for incomplete inner datagrams across protected front paths.

use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_PER_TUNNEL: usize = 128 * 1024;

/// A 16 MiB aggregate budget for incomplete datagrams across the tunnels of
/// one client-facing adapter. Idle tunnels hold no reservation.
pub struct TunnelReassemblyBudget {
    used: AtomicUsize,
}

impl TunnelReassemblyBudget {
    /// A fresh budget to share among one adapter's forward and path tunnels.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
        })
    }

    /// The allocation currently charged to this budget.
    pub fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// A lease for one tunnel. Drop releases its allocation and any growth
    /// reserved ahead of a cancellable read.
    pub fn lease(self: &Arc<Self>) -> TunnelReassemblyLease {
        TunnelReassemblyLease {
            budget: Arc::clone(self),
            held: 0,
        }
    }
}

impl fmt::Debug for TunnelReassemblyBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelReassemblyBudget")
            .field("used_bytes", &self.used_bytes())
            .finish()
    }
}

/// Accounting for one protected path. Call [`Self::reserve_growth`] before
/// reading an outer datagram, then [`Self::settle`] with the tunnel's actual
/// [`BackendTunnel::reassembly_bytes`](super::BackendTunnel::reassembly_bytes).
/// The reserve step charges possible growth before the read and Drop releases
/// it if a task is cancelled during that read.
pub struct TunnelReassemblyLease {
    budget: Arc<TunnelReassemblyBudget>,
    held: usize,
}

impl TunnelReassemblyLease {
    /// Reserves the largest amount the tunnel can allocate beyond `current`
    /// while processing one outer datagram. `current` must equal the amount
    /// last settled to this lease.
    pub fn reserve_growth(&mut self, current: usize) -> bool {
        if current > MAX_PER_TUNNEL || self.held != current {
            return false;
        }
        let growth = MAX_PER_TUNNEL - current;
        if self.add(growth) {
            self.held += growth;
            true
        } else {
            false
        }
    }

    /// Replaces the conservative reservation with the tunnel's actual
    /// reassembly allocation. False means the measured amount cannot fit.
    pub fn settle(&mut self, actual: usize) -> bool {
        if actual > MAX_PER_TUNNEL {
            return false;
        }
        if actual > self.held {
            let growth = actual - self.held;
            if !self.add(growth) {
                return false;
            }
        } else {
            self.release(self.held - actual);
        }
        self.held = actual;
        true
    }

    /// The measured allocation plus any reserved growth held by this lease.
    pub fn held_bytes(&self) -> usize {
        self.held
    }

    fn add(&self, bytes: usize) -> bool {
        self.budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|next| *next <= MAX_BYTES)
            })
            .is_ok()
    }

    fn release(&self, bytes: usize) {
        if bytes != 0 {
            let _ = self
                .budget
                .used
                .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                    Some(used.saturating_sub(bytes))
                });
        }
    }
}

impl Drop for TunnelReassemblyLease {
    fn drop(&mut self) {
        self.release(self.held);
    }
}

impl fmt::Debug for TunnelReassemblyLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelReassemblyLease")
            .field("held_bytes", &self.held)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn idle_paths_do_not_consume_the_aggregate_budget() {
        let budget = TunnelReassemblyBudget::new();
        let leases: Vec<_> = (0..256).map(|_| budget.lease()).collect();
        assert_eq!(budget.used_bytes(), 0);
        drop(leases);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn reservation_is_bounded_and_released_on_cancellation() {
        let budget = TunnelReassemblyBudget::new();
        let mut leases: Vec<_> = (0..128).map(|_| budget.lease()).collect();
        for lease in &mut leases {
            assert!(lease.reserve_growth(0));
        }
        assert_eq!(budget.used_bytes(), MAX_BYTES);
        assert!(!budget.lease().reserve_growth(0));
        assert!(leases[0].settle(24 * 1024));
        assert_eq!(budget.used_bytes(), MAX_BYTES - MAX_PER_TUNNEL + 24 * 1024);
        drop(leases);
        assert_eq!(budget.used_bytes(), 0);
    }
}
