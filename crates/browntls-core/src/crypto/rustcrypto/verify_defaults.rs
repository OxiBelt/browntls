//! The provider's default certificate path algorithms: the classical and
//! ML-DSA ones followed by composite ML-DSA (RFC 10073) and SLH-DSA
//! (RFC 9909).
//!
//! The list is re-exported from [`super`] (the `rustcrypto` module), which
//! documents the provider's defaults and how to turn the post-quantum
//! algorithms off. It mirrors the native provider's list of the same name,
//! without `id-MLDSA87-Ed448-SHAKE256` and the classical Ed448 algorithm,
//! which this provider does not implement.

use browntls_pki::SignatureVerificationAlgorithm;

use super::verify_composite::COMPOSITE_ML_DSA_VERIFICATION_ALGS;
use super::verify_mldsa::ALL_VERIFICATION_ALGS_WITH_ML_DSA;
use super::verify_slhdsa::SLH_DSA_VERIFICATION_ALGS;
use crate::crypto::verify_list::concat;

static COMPOSITE_THEN_SLH_DSA: [&dyn SignatureVerificationAlgorithm;
    COMPOSITE_ML_DSA_VERIFICATION_ALGS.len() + SLH_DSA_VERIFICATION_ALGS.len()] = concat(
    COMPOSITE_ML_DSA_VERIFICATION_ALGS,
    SLH_DSA_VERIFICATION_ALGS,
);

static DEFAULT: [&dyn SignatureVerificationAlgorithm;
    ALL_VERIFICATION_ALGS_WITH_ML_DSA.len() + COMPOSITE_THEN_SLH_DSA.len()] =
    concat(ALL_VERIFICATION_ALGS_WITH_ML_DSA, &COMPOSITE_THEN_SLH_DSA);

/// The certificate path algorithms of the provider's default table,
/// [`SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13`](super::SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13)
/// (its `all` list), and of
/// [`SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY`](super::SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY):
/// [`ALL_VERIFICATION_ALGS_WITH_ML_DSA`] (the classical algorithms, then
/// ML-DSA), followed by [`COMPOSITE_ML_DSA_VERIFICATION_ALGS`] (RFC 10073)
/// and [`SLH_DSA_VERIFICATION_ALGS`] (RFC 9909), computed from those lists
/// at compile time so that it cannot drift from them.
///
/// It applies wherever the `all` list of a
/// [`WebPkiSupportedAlgorithms`](crate::webpki::WebPkiSupportedAlgorithms)
/// does, as [`ALL_VERIFICATION_ALGS_WITH_ML_DSA`] describes: certificate
/// signatures in path validation by the default
/// [`WebPkiServerVerifier`](crate::client::WebPkiServerVerifier) and
/// [`WebPkiClientVerifier`](crate::server::WebPkiClientVerifier), CRL
/// signatures, and OCSP response and delegated OCSP responder certificate
/// signatures. Composite ML-DSA and SLH-DSA CAs, intermediates, CRL issuers
/// and OCSP responders are therefore accepted by default. Certificate
/// Transparency logs cannot have these keys, for the reasons given there.
///
/// The list is the native provider's `DEFAULT_VERIFICATION_ALGS` without
/// Ed448: this provider has no Ed448, so it verifies seventeen of the
/// eighteen RFC 10073 composites, not `id-MLDSA87-Ed448-SHAKE256`, whose
/// signatures it refuses as signed with an unsupported algorithm (and
/// whose private keys its key loader refuses like the others').
///
/// No standardised TLS signature scheme exists for composite ML-DSA or SLH-DSA,
/// and none is added: the TLS scheme mappings do not name these algorithms, so
/// an end-entity certificate with such a key validates as a path but cannot
/// authenticate a TLS handshake (no scheme can verify its
/// `CertificateVerify` or `ServerKeyExchange`), and the provider's key
/// loader refuses such private keys with an error that says so. Nothing
/// these algorithms add is visible in a ClientHello or CertificateRequest.
///
/// Changed: the default table's `all` list was
/// [`ALL_VERIFICATION_ALGS_WITH_ML_DSA`], and the provider's defaults now
/// also accept composite ML-DSA and SLH-DSA signatures. For TLS 1.3 ML-DSA
/// without them, see the
/// [module documentation](super#turning-ml-dsa-off).
///
/// A TLS handshake message received by `browntls-core` is limited to 65535
/// octets (a received message over that is refused with
/// [`InvalidMessage::HandshakePayloadTooLarge`](crate::InvalidMessage::HandshakePayloadTooLarge)),
/// the `Certificate` message included. SLH-DSA signatures are 7856 to 49856
/// octets long, so a chain whose signatures add up to more than about
/// 64,000 octets cannot be sent to a browntls peer: two "192f" or "256f"
/// signatures, or "256f" with "128f" or "192s" (such as a "128f" root over
/// a "256f" intermediate), fail the handshake on the receiving side.
/// Composite ML-DSA signatures (at most 5,139 octets) leave room for
/// several certificates. See the SLH-DSA X.509 identifiers row of
/// `docs/Roadmap.md` ("New RFC capabilities by standing").
///
/// The key usage rules of RFC 9909 §6 and RFC 10073 §5.2 apply to keys
/// with these identifiers with or without this list (see
/// `browntls_pki::alg_id`). Verifying an SLH-DSA signature with the
/// `slh-dsa` crate costs a fraction of a millisecond to a few milliseconds
/// depending on the parameter set and the hardware, several times an RSA
/// or ECDSA verification. Path validation bounds the number of signatures
/// it checks and checks them from the trust anchor down, stopping at the
/// first failure, so a peer forces an SLH-DSA verification only with a key
/// that is trusted: the anchor's or one in a certificate that already
/// verified under it. A signature of the wrong length is refused before
/// any SLH-DSA hashing.
///
/// The classical table [`SUPPORTED_SIG_ALGS`](super::SUPPORTED_SIG_ALGS)
/// turns these algorithms off together with ML-DSA;
/// [`SUPPORTED_SIG_ALGS_WITH_ML_DSA`](super::SUPPORTED_SIG_ALGS_WITH_ML_DSA)
/// keeps ML-DSA certificate paths and leaves them out.
pub static DEFAULT_VERIFICATION_ALGS: &[&dyn SignatureVerificationAlgorithm] = &DEFAULT;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rustcrypto::{
        ML_DSA_VERIFICATION_ALGS, SUPPORTED_SIG_ALGS, SUPPORTED_SIG_ALGS_WITH_ML_DSA,
        SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13, SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY,
        default_provider,
    };

    fn same(
        a: &dyn SignatureVerificationAlgorithm,
        b: &dyn SignatureVerificationAlgorithm,
    ) -> bool {
        core::ptr::addr_eq(
            a as *const dyn SignatureVerificationAlgorithm,
            b as *const dyn SignatureVerificationAlgorithm,
        ) && a.public_key_alg_id() == b.public_key_alg_id()
            && a.signature_alg_id() == b.signature_alg_id()
    }

    fn same_list(
        a: &[&dyn SignatureVerificationAlgorithm],
        b: &[&dyn SignatureVerificationAlgorithm],
    ) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(*a, *b))
    }

    /// Classical, then ML-DSA, then composite ML-DSA, then SLH-DSA.
    #[test]
    fn order_and_contents() {
        let parts: [&[&dyn SignatureVerificationAlgorithm]; 4] = [
            SUPPORTED_SIG_ALGS.all,
            ML_DSA_VERIFICATION_ALGS,
            COMPOSITE_ML_DSA_VERIFICATION_ALGS,
            SLH_DSA_VERIFICATION_ALGS,
        ];
        let mut rest = DEFAULT_VERIFICATION_ALGS;
        for part in parts {
            let (head, tail) = rest.split_at(part.len());
            assert!(same_list(head, part));
            rest = tail;
        }
        assert!(rest.is_empty());
        assert_eq!(DEFAULT_VERIFICATION_ALGS.len(), 12 + 3 + 17 + 24);
        // No identifier pair appears twice, so the order decides nothing.
        for (i, a) in DEFAULT_VERIFICATION_ALGS.iter().enumerate() {
            for b in &DEFAULT_VERIFICATION_ALGS[i + 1..] {
                assert!(
                    a.public_key_alg_id() != b.public_key_alg_id()
                        || a.signature_alg_id() != b.signature_alg_id(),
                    "{a:?} {b:?}"
                );
            }
        }
        // Ed448, classical or composite, is not there.
        for id in [
            browntls_pki::alg_id::ED448,
            browntls_pki::alg_id::MLDSA87_ED448_SHAKE256,
        ] {
            assert!(
                !DEFAULT_VERIFICATION_ALGS
                    .iter()
                    .any(|a| a.public_key_alg_id() == id || a.signature_alg_id() == id)
            );
        }
    }

    /// The default table and the legacy RSA opt-in use the list; the
    /// classical and ML-DSA X.509 tables do not, and no table maps a TLS
    /// scheme to a composite or SLH-DSA algorithm.
    #[test]
    fn tables_using_the_list() {
        let provider = default_provider();
        for table in [
            provider.signature_verification_algorithms,
            SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13,
            SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY,
        ] {
            assert!(same_list(table.all, DEFAULT_VERIFICATION_ALGS));
        }
        assert!(same_list(
            SUPPORTED_SIG_ALGS_WITH_ML_DSA.all,
            ALL_VERIFICATION_ALGS_WITH_ML_DSA
        ));
        let new: alloc::vec::Vec<_> = COMPOSITE_ML_DSA_VERIFICATION_ALGS
            .iter()
            .chain(SLH_DSA_VERIFICATION_ALGS)
            .collect();
        for table in [
            &SUPPORTED_SIG_ALGS,
            &SUPPORTED_SIG_ALGS_WITH_ML_DSA,
            &SUPPORTED_SIG_ALGS_WITH_ML_DSA_TLS13,
            &SUPPORTED_SIG_ALGS_WITH_RSA_PKCS1_LEGACY,
        ] {
            if table.all.len() < DEFAULT_VERIFICATION_ALGS.len() {
                for alg in table.all {
                    assert!(!new.iter().any(|n| same(**n, *alg)), "{alg:?}");
                }
            }
            for (scheme, algs) in table.mapping {
                for alg in *algs {
                    assert!(!new.iter().any(|n| same(**n, *alg)), "{scheme:?}");
                }
            }
        }
    }

    /// The list is the native provider's without Ed448, in the same order
    /// for what both have.
    #[cfg(feature = "native")]
    #[test]
    fn matches_the_native_list_without_ed448() {
        use crate::crypto::native;
        use browntls_pki::alg_id;
        let ids = |list: &[&dyn SignatureVerificationAlgorithm]| {
            list.iter()
                .map(|a| (a.public_key_alg_id(), a.signature_alg_id()))
                .collect::<alloc::vec::Vec<_>>()
        };
        let native_new = ids(native::COMPOSITE_ML_DSA_VERIFICATION_ALGS)
            .into_iter()
            .chain(ids(native::SLH_DSA_VERIFICATION_ALGS))
            .filter(|(k, _)| *k != alg_id::MLDSA87_ED448_SHAKE256)
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(ids(&COMPOSITE_THEN_SLH_DSA), native_new);
        assert_eq!(
            ids(ML_DSA_VERIFICATION_ALGS),
            ids(native::ML_DSA_VERIFICATION_ALGS)
        );
    }
}
