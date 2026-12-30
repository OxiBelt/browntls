//! An independent computation of the TLS 1.3 early exporter (RFC 9846 §7.5)
//! on the `sha2` crate, from the `EARLY_EXPORTER_SECRET` a connection logs.
//! Two browntls endpoints agree on a value also when both derive it wrongly,
//! for example under the label prefix of another protocol.

use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256, Sha384};

/// Keeps the last `EARLY_EXPORTER_SECRET` logged.
#[derive(Debug, Default)]
pub struct EarlyExporterLog(Mutex<Vec<u8>>);

impl EarlyExporterLog {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// `TLS-Exporter(label, context, 32)` over the logged secret, with the
    /// HkdfLabel prefix `prefix` (`"tls13 "`, or `"dtls13"` in DTLS 1.3,
    /// RFC 9147 §5.9).
    pub fn export(&self, prefix: &str, label: &[u8], context: &[u8]) -> [u8; 32] {
        let secret = self.0.lock().unwrap();
        match secret.len() {
            32 => export::<Sha256>(&secret, prefix, label, context),
            48 => export::<Sha384>(&secret, prefix, label, context),
            n => panic!("no early exporter secret was logged ({n} bytes)"),
        }
    }
}

impl browntls_core::KeyLog for EarlyExporterLog {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        if label == "EARLY_EXPORTER_SECRET" {
            *self.0.lock().unwrap() = secret.to_vec();
        }
    }
}

fn export<D: Digest>(secret: &[u8], prefix: &str, label: &[u8], context: &[u8]) -> [u8; 32] {
    let hash_len = D::digest(b"").len();
    let derived = expand_label::<D>(secret, prefix, label, &D::digest(b""), hash_len);
    let out = expand_label::<D>(&derived, prefix, b"exporter", &D::digest(context), 32);
    out.try_into().unwrap()
}

/// HKDF-Expand-Label for at most one block of output.
fn expand_label<D: Digest>(
    secret: &[u8],
    prefix: &str,
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut info = u16::try_from(len).unwrap().to_be_bytes().to_vec();
    info.push(u8::try_from(prefix.len() + label.len()).unwrap());
    info.extend_from_slice(prefix.as_bytes());
    info.extend_from_slice(label);
    info.push(u8::try_from(context.len()).unwrap());
    info.extend_from_slice(context);
    info.push(1);
    let mut block = hmac::<D>(secret, &info);
    block.truncate(len);
    assert_eq!(block.len(), len, "more than one block");
    block
}

/// RFC 2104 HMAC with a key no longer than the hash's block.
fn hmac<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let block_len = if D::digest(b"").len() == 32 { 64 } else { 128 };
    let pad = |byte: u8| {
        let mut block = vec![byte; block_len];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let inner = D::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    D::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .to_vec()
}
