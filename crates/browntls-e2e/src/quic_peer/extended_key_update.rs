//! A bounded post-handshake exchange on the ordered QUIC test transport.
//! Each peer keeps its original header keys for the life of the connection.

use browntls::crypto::hash::Output;
use browntls::crypto::native::hash::SHA256;
use browntls::quic::{DirectionalKeys, HeaderProtectionKey, Keys, PacketKey, PacketKeySet};

use super::super::quic_wire::{open_phase, seal_phase};
use super::{
    Driver, EXPORTER_CONTEXT, EXPORTER_LABEL, EXPORTER_LEN, Failure, Frame, ONE_RTT,
    ONE_RTT_PACKET, ONE_RTT_PN, Result, Wire,
};

const UPDATE_COUNT: usize = 3;

impl Driver {
    pub(super) fn exercise_extended_key_updates(&mut self) -> Result<(), Failure> {
        if !self.conn.is_extended_key_update_negotiated() {
            self.extended_key_updates = Some(0);
            return Ok(());
        }

        // The successful 1-RTT exchange models transport confirmation.
        self.conn
            .confirm_handshake()
            .map_err(|error| self.tls_failure(error))?;
        let Keys { local, remote } = self
            .one_rtt
            .take()
            .ok_or_else(|| "missing initial 1-RTT keys for Extended Key Update".to_owned())?;
        let DirectionalKeys {
            header: local_header,
            packet: local,
        } = local;
        let DirectionalKeys {
            header: remote_header,
            packet: remote,
        } = remote;
        let mut packets = Packets {
            local_header,
            remote_header,
            next_send: ONE_RTT_PN + 1,
            next_recv: ONE_RTT_PN + 1,
        };
        let mut current = PacketKeySet { local, remote };
        let mut proof = self.exporter_proof(0)?;
        if self.legacy_exporter_proof()?.as_ref() == proof.as_ref() {
            return Err(self.violation("generation 0 exporter equals the TLS exporter".into()));
        }
        packets.send(&mut self.wire, &*current.local, 0, proof.as_ref())?;
        let peer = packets.receive(&mut self.wire, &*current.remote, 0, None)?;
        self.check_exporter_proof(&proof, &peer)?;

        for generation in 1..=UPDATE_COUNT as u64 {
            let initiate = self.is_client() == (generation & 1 != 0);
            if initiate {
                self.conn
                    .start_extended_key_update()
                    .map_err(|error| self.tls_failure(error))?;
                self.send_update()?;
                self.receive_update()?;
            } else {
                self.receive_update()?;
                if self.conn.take_extended_key_update().is_some() {
                    return Err(self.violation("update available before sending response".into()));
                }
                self.send_update()?;
            }

            let update = self
                .conn
                .take_extended_key_update()
                .ok_or_else(|| "missing packet keys after Extended Key Update".to_owned())?;
            if update.generation != generation || update.initiated != initiate {
                return Err(self.violation("unexpected Extended Key Update metadata".into()));
            }
            if initiate {
                // The responder can still send with its previous write key.
                let tail =
                    packets.receive(&mut self.wire, &*current.remote, generation - 1, None)?;
                self.check_exporter_proof(&proof, &tail)?;
                let next_proof = self.exporter_proof(generation)?;
                packets.send(
                    &mut self.wire,
                    &*update.keys.local,
                    generation,
                    next_proof.as_ref(),
                )?;
            } else {
                packets.send(
                    &mut self.wire,
                    &*current.local,
                    generation - 1,
                    proof.as_ref(),
                )?;
                if self.exporter_proof(generation).is_ok() {
                    return Err(
                        self.violation("responder exposed exporter before key phase".into())
                    );
                }
            }

            let peer = packets.receive(
                &mut self.wire,
                &*update.keys.remote,
                generation,
                Some(&*current.remote),
            )?;
            self.conn
                .confirm_extended_key_update(generation)
                .map_err(|error| self.tls_failure(error))?;
            let next_proof = self.exporter_proof(generation)?;
            self.check_exporter_proof(&next_proof, &peer)?;
            if next_proof.as_ref() == proof.as_ref()
                || self.exporter_proof(generation - 1)?.as_ref() != proof.as_ref()
            {
                return Err(
                    self.violation("unexpected Extended Key Update exporter rotation".into())
                );
            }
            if !initiate {
                packets.send(
                    &mut self.wire,
                    &*update.keys.local,
                    generation,
                    next_proof.as_ref(),
                )?;
            }
            // The responder initiates the next exchange. First require
            // an authenticated acknowledgment of its current-phase packet.
            // The test transport encodes the acknowledged number as a u32.
            if initiate {
                let acknowledged = (packets.next_recv - 1).to_be_bytes();
                packets.send(
                    &mut self.wire,
                    &*update.keys.local,
                    generation,
                    &acknowledged,
                )?;
            } else {
                let ack =
                    packets.receive(&mut self.wire, &*update.keys.remote, generation, None)?;
                if ack != (packets.next_send - 1).to_be_bytes() {
                    return Err(self.violation("incorrect phase acknowledgment".into()));
                }
            }
            if !self.conn.discard_exporter(generation - 1)
                || self.exporter_proof(generation - 1).is_ok()
            {
                return Err(self.violation("previous exporter was retained after discard".into()));
            }
            current = update.keys;
            proof = next_proof;
        }
        self.extended_key_updates = Some(UPDATE_COUNT);
        Ok(())
    }

    fn send_update(&mut self) -> Result<(), Failure> {
        let mut data = Vec::new();
        if self.conn.write_hs(&mut data).is_some() || data.is_empty() {
            return Err(self.violation("expected only Extended Key Update CRYPTO data".into()));
        }
        self.wire.send(ONE_RTT, &data)?;
        Ok(())
    }

    fn receive_update(&mut self) -> Result<(), Failure> {
        let data = match self.wire.recv()? {
            Frame::Crypto(ONE_RTT, data) if !data.is_empty() => data,
            Frame::Close(code) => return Err(Failure::Peer(code)),
            _ => return Err(self.violation("expected Extended Key Update CRYPTO data".into())),
        };
        self.record_crypto_level(ONE_RTT);
        let consumed = self
            .conn
            .read_hs_partial(&data)
            .map_err(|error| self.tls_failure(error))?;
        if consumed != data.len() {
            return Err(self.violation("extra CRYPTO data after Extended Key Update".into()));
        }
        Ok(())
    }

    fn exporter_proof(&self, generation: u64) -> Result<Output, Failure> {
        let bytes = self
            .conn
            .export_keying_material_at(
                generation,
                [0u8; EXPORTER_LEN],
                EXPORTER_LABEL,
                Some(EXPORTER_CONTEXT),
            )
            .map_err(|e| format!("exporter generation {generation}: {e}"))?;
        Ok(SHA256.hash(&bytes))
    }

    fn legacy_exporter_proof(&self) -> Result<Output, Failure> {
        let bytes = self
            .conn
            .export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, Some(EXPORTER_CONTEXT))
            .map_err(|e| format!("exporter: {e}"))?;
        Ok(SHA256.hash(&bytes))
    }

    fn check_exporter_proof(&mut self, local: &Output, peer: &[u8]) -> Result<(), Failure> {
        if local.as_ref() == peer {
            Ok(())
        } else {
            Err(self.violation("Extended Key Update exporters differ".into()))
        }
    }
}

struct Packets {
    local_header: Box<dyn HeaderProtectionKey>,
    remote_header: Box<dyn HeaderProtectionKey>,
    next_send: u32,
    next_recv: u32,
}

impl Packets {
    fn send(
        &mut self,
        wire: &mut Wire,
        key: &dyn PacketKey,
        generation: u64,
        payload: &[u8],
    ) -> Result<(), Failure> {
        let packet = seal_phase(
            &*self.local_header,
            key,
            self.next_send,
            generation & 1 != 0,
            payload,
        )?;
        wire.send(ONE_RTT_PACKET, &packet)?;
        self.next_send += 1;
        Ok(())
    }

    fn receive(
        &mut self,
        wire: &mut Wire,
        key: &dyn PacketKey,
        generation: u64,
        previous: Option<&dyn PacketKey>,
    ) -> Result<Vec<u8>, Failure> {
        let packet = match wire.recv()? {
            Frame::Packet(ONE_RTT_PACKET, packet) => packet,
            Frame::Close(code) => return Err(Failure::Peer(code)),
            _ => return Err("expected a protected 1-RTT test packet".to_owned().into()),
        };
        let pn = self.next_recv;
        let phase = generation & 1 != 0;
        let payload = open_phase(&*self.remote_header, key, pn, phase, &packet)?;
        if let Some(previous) = previous
            && open_phase(&*self.remote_header, previous, pn, phase, &packet).is_ok()
        {
            return Err("new 1-RTT packet opened with previous keys"
                .to_owned()
                .into());
        }
        self.next_recv += 1;
        Ok(payload)
    }
}
