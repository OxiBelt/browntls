//! QUIC Extended Key Update (draft-ietf-quic-extended-key-update-03 §5,
//! draft-ietf-tls-extended-key-update-14 §§7, 10 and 11).

use super::{
    KeySchedule, KeyScheduleTraffic, SecretKind, TLS13_LABEL_PREFIX, export_from_secret,
    hkdf_expand_label_block,
};
use crate::crypto::SharedSecret;
use crate::crypto::tls13::OkmBlock;
use crate::error::Error;
use crate::key_log::KeyLog;
use crate::tls13::Tls13CipherSuite;

#[cfg(all(test, feature = "std", any(feature = "native", feature = "rustcrypto")))]
mod tests;

/// The generation-zero exporter is derived at server Finished (§11.1).
/// Only negotiated handshakes keep this state until client Finished.
pub(super) struct Initial {
    exporter: OkmBlock,
    #[cfg(feature = "key-log")]
    logged_random: Option<[u8; 32]>,
}

impl Initial {
    pub(super) fn new(
        ks: &KeySchedule,
        server_finished: &[u8],
        #[cfg(feature = "key-log")] logged_random: Option<[u8; 32]>,
    ) -> Self {
        Self {
            exporter: hkdf_expand_label_block(&*ks.current, b"exporter eku", server_finished),
            #[cfg(feature = "key-log")]
            logged_random,
        }
    }
}

impl KeyScheduleTraffic {
    /// Consumes generation zero after client Finished. Return the schedule,
    /// static TLS exporter and generation-zero EKU exporter separately.
    /// The main secret and the TLS layer's duplicate application secrets
    /// drop here. QUIC owns the 1-RTT handoff.
    pub(crate) fn into_eku(
        self,
        client_finished: &[u8],
    ) -> Result<(EkuSchedule, EkuExporter, EkuExporter), Error> {
        let initial = self
            .eku
            .ok_or_else(|| Error::general("extended key update not negotiated"))?;
        let suite = self.ks.suite;
        if client_finished.len() != suite.common.hash_provider.output_len()
            || client_finished.len() > OkmBlock::MAX_LEN
        {
            return Err(Error::general(
                "invalid extended key update transcript digest",
            ));
        }
        let schedule = EkuSchedule {
            suite,
            salt: self.ks.derive_for_empty_hash(),
            transcript: OkmBlock::new(client_finished),
            #[cfg(feature = "key-log")]
            logged_random: initial.logged_random,
        };
        Ok((
            schedule,
            EkuExporter {
                suite,
                secret: self.current_exporter_secret,
            },
            EkuExporter {
                suite,
                secret: initial.exporter,
            },
        ))
    }
}

/// Only the next extract salt and the last digest are needed for §7.
/// Both are overwritten on advance and zeroised on drop.
pub(crate) struct EkuSchedule {
    suite: &'static Tls13CipherSuite,
    salt: OkmBlock,
    transcript: OkmBlock,
    #[cfg(feature = "key-log")]
    logged_random: Option<[u8; 32]>,
}

impl EkuSchedule {
    /// Called once per accepted exchange, with the checked, incremented
    /// generation number and both complete TLS Handshake encodings. A
    /// losing crossed request contributes no bytes to this transcript.
    pub(crate) fn advance(
        &mut self,
        shared: &SharedSecret,
        request: &[u8],
        response: &[u8],
        _generation: u64,
        _key_log: &dyn KeyLog,
    ) -> (OkmBlock, OkmBlock, EkuExporter) {
        let mut hash = self.suite.common.hash_provider.start();
        hash.update(self.transcript.as_ref());
        hash.update(request);
        hash.update(response);
        self.transcript = OkmBlock::new(hash.finish().as_ref());

        let ks = KeySchedule {
            current: self
                .suite
                .hkdf_provider
                .extract_from_secret(Some(self.salt.as_ref()), shared.secret_bytes()),
            suite: self.suite,
            prefix: TLS13_LABEL_PREFIX,
        };
        self.salt = ks.derive_for_empty_hash();
        let digest = self.transcript.as_ref();
        let client = ks.derive(SecretKind::ClientApplicationTrafficSecret, digest);
        let server = ks.derive(SecretKind::ServerApplicationTrafficSecret, digest);
        let exporter = EkuExporter {
            suite: self.suite,
            secret: ks.derive(SecretKind::ExporterMasterSecret, digest),
        };
        drop(ks);

        #[cfg(feature = "key-log")]
        if let Some(random) = &self.logged_random {
            for (label, secret) in [
                ("CLIENT_TRAFFIC_SECRET", &client),
                ("SERVER_TRAFFIC_SECRET", &server),
                ("EXPORTER_SECRET", &exporter.secret),
            ] {
                let numbered = alloc::format!("{label}_{_generation}");
                crate::key_log::emit(_key_log, &numbered, random, secret.as_ref());
            }
        }
        (client, server, exporter)
    }
}

/// One independently discardable RFC 9846 §7.5 exporter.
pub(crate) struct EkuExporter {
    suite: &'static Tls13CipherSuite,
    secret: OkmBlock,
}

impl EkuExporter {
    pub(crate) fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        export_from_secret(
            self.suite,
            TLS13_LABEL_PREFIX,
            &self.secret,
            out,
            label,
            context,
        )
    }
}
