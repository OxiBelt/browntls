//! Sending: replies, cookie answers, path probes and each association's
//! sealed datagrams, in rotating order under a work budget.

use std::io;
use std::net::SocketAddr;
use std::ops::Bound::{Excluded, Unbounded};
use std::task::{Context, Poll};

use browntls_core::Error;

use super::super::{poll_send_datagram, poll_send_output};
use super::UdpServer;

impl UdpServer {
    // Visit peers in rotating address order. One peer can send at most one
    // datagram per pass; send failures remove only the affected peer.
    pub(super) fn fail_send(&mut self, peer: SocketAddr, err: &io::Error) {
        self.fail(peer, Error::General(format!("DTLS UDP send failed: {err}")));
        self.remove(peer);
    }

    pub(super) fn poll_output(
        &mut self,
        cx: &mut Context<'_>,
        budget: &mut usize,
        target: Option<SocketAddr>,
    ) -> io::Result<()> {
        while *budget > 0 {
            let Some((owner, destination, data)) = self.replies.front_mut() else {
                break;
            };
            let owner = *owner;
            let Poll::Ready(result) =
                poll_send_datagram(data, |out| self.socket.poll_send_to(cx, out, *destination))
            else {
                break;
            };
            self.replies.pop_front();
            *budget -= 1;
            if let Err(err) = result {
                let Some(owner) = owner else {
                    // Best-effort, to a path its association left.
                    continue;
                };
                self.fail_send(owner, &err);
                if target == Some(owner) {
                    return Err(err);
                }
            }
        }
        if *budget == 0 && !self.replies.is_empty() {
            cx.waker().wake_by_ref();
        }
        if *budget > 0
            && let Some((peer, out)) = self.retry.as_mut()
            && poll_send_datagram(out, |out| self.socket.poll_send_to(cx, out, *peer)).is_ready()
        {
            self.retry = None;
            *budget -= 1;
        }
        let keys: Vec<_> = if let Some(cursor) = self.send_cursor {
            self.peers
                .range((Excluded(cursor), Unbounded))
                .chain(self.peers.range(..=cursor))
                .map(|(peer, _)| *peer)
                .collect()
        } else {
            self.peers.keys().copied().collect()
        };
        let now = self.now();
        let mut more = false;
        for peer in keys {
            if *budget == 0 {
                more = true;
                break;
            }
            self.send_cursor = Some(peer);
            if self.poll_replacement_output(cx, peer, now) {
                *budget -= 1;
                more = true;
                if *budget == 0 {
                    continue;
                }
            }
            let Some(mut entry) = self.peers.get_mut(&peer) else {
                continue;
            };
            self.cids.replace(peer, entry.conn.local_connection_ids());
            if let Some((destination, probe)) = &mut entry.probe {
                match poll_send_datagram(probe, |out| {
                    self.socket.poll_send_to(cx, out, *destination)
                }) {
                    Poll::Ready(Ok(())) => {
                        entry.probe = None;
                        *budget -= 1;
                    }
                    Poll::Ready(Err(err)) => {
                        self.fail_send(peer, &err);
                        if target == Some(peer) {
                            return Err(err);
                        }
                        continue;
                    }
                    Poll::Pending => continue,
                }
                if *budget == 0 {
                    more = true;
                    continue;
                }
            }
            if entry.out.is_empty() {
                entry.out_protocol = true;
                if let Err(err) = entry.conn.write_datagram(&mut entry.out, now) {
                    entry.out.clear();
                    // A connection that failed while writing (its output
                    // limit, say) queued its fatal alert: send it now.
                    let alert = !entry.retiring
                        && entry
                            .conn
                            .write_datagram(&mut entry.out, now)
                            .unwrap_or_else(|_| {
                                entry.out.clear();
                                false
                            });
                    self.fail(peer, err);
                    if !alert {
                        continue;
                    }
                    let Some(retired) = self.peers.get_mut(&peer) else {
                        continue;
                    };
                    entry = retired;
                }
                entry.serviced_timeout = None;
            }
            if !entry.out.is_empty() {
                let too_big = |len| entry.conn.datagram_too_big(len);
                match poll_send_output(&mut entry.out, entry.out_protocol, too_big, |out| {
                    #[cfg(test)]
                    if let Some(answer) = self.send_hook.answer() {
                        return answer;
                    }
                    self.socket.poll_send_to(cx, out, entry.active)
                }) {
                    Poll::Ready(Ok(())) => {
                        entry.serviced_timeout = None;
                        *budget -= 1;
                    }
                    Poll::Ready(Err(err))
                        if !entry.out_protocol
                            && browntls_core::dtls::is_datagram_too_big(&err) =>
                    {
                        // Application data too big for the path: dropped,
                        // and the association stays (`send_to`).
                        entry.refused = Some(err);
                        *budget -= 1;
                    }
                    Poll::Ready(Err(err)) => {
                        self.fail_send(peer, &err);
                        if target == Some(peer) {
                            return Err(err);
                        }
                        continue;
                    }
                    Poll::Pending => continue,
                }
            }
            let Some(entry) = self.peers.get(&peer) else {
                continue;
            };
            if entry.retiring && entry.out.is_empty() && !entry.conn.wants_write(now) {
                self.remove(peer);
            } else if entry.out.is_empty() && entry.conn.wants_write(now) {
                more = true;
            }
        }
        if more {
            cx.waker().wake_by_ref();
        }
        Ok(())
    }
}
