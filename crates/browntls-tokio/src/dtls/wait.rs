//! The operation deadline and timer wakeup shared by the clients that one
//! caller drives: [`super::UdpClient`] and the low-level driver.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::Context;
use std::time::Duration;

use tokio::time::{Instant, Sleep, sleep_until};

// Owned by an operation future, never by the connection: dropping a
// future releases its timer but preserves the client's fixed clock origin.
pub(super) struct Wait {
    pub(super) deadline: Option<Duration>,
    pub(super) sleep: Option<Pin<Box<Sleep>>>,
}

impl Wait {
    pub(super) fn check(&self, now: Duration) -> io::Result<()> {
        if self.deadline.is_some_and(|deadline| deadline <= now) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DTLS operation timeout",
            ));
        }
        Ok(())
    }

    pub(super) fn poll_wake(
        &mut self,
        cx: &mut Context<'_>,
        origin: Instant,
        timer: Option<Duration>,
    ) {
        let Some(deadline) = self.deadline.into_iter().chain(timer).min() else {
            return;
        };
        // A duration beyond Instant's range is not a reachable wakeup;
        // avoid panicking for caller-supplied Duration::MAX timeouts.
        let Some(instant) = origin.checked_add(deadline) else {
            return;
        };
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(sleep_until(instant)));
        if sleep.deadline() != instant {
            sleep.as_mut().reset(instant);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }
}

pub(super) fn transient(error: &io::Error) -> bool {
    // ICMP is unauthenticated and must not masquerade as close_notify.
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::future::poll_fn;
    use std::task::Poll;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn operation_timer_wakes_at_elapsed_deadline_and_does_not_restart() {
        let origin = Instant::now();
        let mut wait = Wait {
            deadline: Some(Duration::from_millis(100)),
            sleep: None,
        };
        // Register an earlier core wakeup, then move it later. The fixed
        // operation deadline must still win over the moved core timer.
        poll_fn(|cx| {
            wait.poll_wake(cx, origin, Some(Duration::from_millis(20)));
            Poll::Ready(())
        })
        .await;
        tokio::time::advance(Duration::from_millis(30)).await;
        assert!(wait.check(origin.elapsed()).is_ok());
        poll_fn(|cx| {
            wait.poll_wake(cx, origin, Some(Duration::from_secs(1)));
            Poll::Ready(())
        })
        .await;
        assert_eq!(
            wait.sleep.as_ref().unwrap().deadline(),
            origin + Duration::from_millis(100)
        );
        tokio::time::advance(Duration::from_millis(70)).await;
        assert_eq!(
            wait.check(origin.elapsed()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_timeout_beyond_instants_range_does_not_panic() {
        let origin = Instant::now();
        let mut wait = Wait {
            deadline: Some(Duration::MAX),
            sleep: None,
        };
        poll_fn(|cx| {
            wait.poll_wake(cx, origin, None);
            Poll::Ready(())
        })
        .await;
        assert!(wait.check(origin.elapsed()).is_ok());
    }
}
