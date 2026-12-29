//! Scripted packet exchanges over ordered frames. Both sides infer the
//! path from frame order, keeping the header and payload identical so
//! that the wrong-path check specifically tests the nonce.

use browntls::quic::{
    DirectionalKeys, HeaderProtectionKey, Keys, PacketKey, PacketKeySet, Version,
};

use super::super::quic_wire::{open_phase, seal_phase};
use super::{
    CLIENT_PARAMS, CLIENT_PAYLOAD, Driver, Failure, Frame, ONE_RTT_PACKET, ONE_RTT_PN, Result,
    SERVER_PARAMS, SERVER_PAYLOAD, V2_CLIENT_PARAMS, V2_SERVER_PARAMS, Wire,
};

/// Fixed nonempty connection IDs and initial_max_path_id = 1.
pub(super) fn parameters(v2: bool, client: bool, multipath: bool) -> Vec<u8> {
    let base: &[u8] = match (v2, client, multipath) {
        (true, true, _) => V2_CLIENT_PARAMS,
        (true, false, _) => V2_SERVER_PARAMS,
        (false, true, true) => &[0x0f, 1, 1],
        (false, false, true) => &[0, 1, 3, 0x0f, 1, 2],
        (false, true, false) => CLIENT_PARAMS,
        (false, false, false) => SERVER_PARAMS,
    };
    let mut params = base.to_vec();
    if multipath {
        params.extend_from_slice(&[0x3e, 1, 1]);
    }
    params
}

impl Driver {
    pub(super) fn check_multipath_parameters(&mut self) -> Result<(), Failure> {
        let expected = parameters(self.conn.version() == Version::V2, !self.is_client(), true);
        if self.conn.selected_suite_supports_multipath() != Some(true)
            || self.conn.fresh_quic_transport_parameters() != Some(expected.as_slice())
        {
            return Err(self.violation("expected multipath transport parameters".into()));
        }
        Ok(())
    }

    pub(super) fn take_packets(&mut self) -> Result<(Packets, PacketKeySet), Failure> {
        let Keys { local, remote } = self
            .one_rtt
            .take()
            .ok_or_else(|| "missing initial 1-RTT keys for key update".to_owned())?;
        let DirectionalKeys {
            header: local_header,
            packet: local,
        } = local;
        let DirectionalKeys {
            header: remote_header,
            packet: remote,
        } = remote;
        let packets = Packets {
            multipath: self.multipath,
            local_header,
            remote_header,
            next_send: ONE_RTT_PN + 1,
            next_recv: ONE_RTT_PN + 1,
        };
        Ok((packets, PacketKeySet { local, remote }))
    }

    pub(super) fn exercise_multipath(&mut self) -> Result<(), Failure> {
        let (mut packets, first) = self.take_packets()?;
        let mut secrets = self
            .next
            .take()
            .ok_or("missing ordinary update secrets".to_owned())?;
        let (send, expect) = if self.is_client() {
            (CLIENT_PAYLOAD, SERVER_PAYLOAD)
        } else {
            (SERVER_PAYLOAD, CLIENT_PAYLOAD)
        };
        packets.send(&mut self.wire, &*first.local, 0, send)?;
        if packets.receive(&mut self.wire, &*first.remote, 0, None)? != expect {
            return Err(self.violation("multipath payload differs".into()));
        }
        let next = secrets.next_packet_keys();
        packets.send(&mut self.wire, &*next.local, 1, send)?;
        if packets.receive(&mut self.wire, &*next.remote, 1, Some(&*first.remote))? != expect {
            return Err(self.violation("updated multipath payload differs".into()));
        }
        Ok(())
    }
}

pub(super) struct Packets {
    multipath: bool,
    local_header: Box<dyn HeaderProtectionKey>,
    remote_header: Box<dyn HeaderProtectionKey>,
    pub(super) next_send: u32,
    pub(super) next_recv: u32,
}

impl Packets {
    pub(super) fn send(
        &mut self,
        wire: &mut Wire,
        key: &dyn PacketKey,
        generation: u64,
        payload: &[u8],
    ) -> Result<(), Failure> {
        for path in 0..=u32::from(self.multipath) {
            let packet = seal_phase(
                &*self.local_header,
                key,
                self.next_send,
                generation & 1 != 0,
                self.multipath.then_some(path),
                payload,
            )?;
            wire.send(ONE_RTT_PACKET, &packet)?;
        }
        self.next_send += 1;
        Ok(())
    }

    pub(super) fn receive(
        &mut self,
        wire: &mut Wire,
        key: &dyn PacketKey,
        generation: u64,
        previous: Option<&dyn PacketKey>,
    ) -> Result<Vec<u8>, Failure> {
        let mut received = None;
        for path in 0..=u32::from(self.multipath) {
            let packet = match wire.recv()? {
                Frame::Packet(ONE_RTT_PACKET, packet) => packet,
                Frame::Close(code) => return Err(Failure::Peer(code)),
                _ => return Err("expected a protected 1-RTT test packet".to_owned().into()),
            };
            let open = |key: &dyn PacketKey, path| {
                open_phase(
                    &*self.remote_header,
                    key,
                    self.next_recv,
                    generation & 1 != 0,
                    path,
                    &packet,
                )
            };
            let id = self.multipath.then_some(path);
            let payload = open(key, id)?;
            if self.multipath && open(key, Some(path ^ 1)).is_ok() {
                return Err("packet opened on the wrong path".to_owned().into());
            }
            if let Some(old) = previous
                && open(old, id).is_ok()
            {
                return Err("packet opened under the old key".to_owned().into());
            }
            if received.as_ref().is_some_and(|first| first != &payload) {
                return Err("payload differs across paths".to_owned().into());
            }
            received = Some(payload);
        }
        self.next_recv += 1;
        received.ok_or_else(|| "missing 1-RTT payload".to_owned().into())
    }
}
