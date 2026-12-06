//! TLS 1.2 client authentication of the server and emission of the client
//! flight.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{
    AlertDescription, ClientAuthDetails, ClientConnectionData, ClientContext, ConnectionSecrets,
    ContentType, Error, ExpectCcs, ExpectNewTicket, ExpectServerDone, HandshakeMessagePayload,
    HandshakePayload, HandshakeSignatureValid, HandshakeType, KxState, Message, MessagePayload,
    NextStateOrError, PeerMisbehaved, ProtocolVersion, ServerCertVerified, ServerKxParams, Side,
    State, emit_certverify, emit_client_kx, emit_finished, is_certless, mac_order, tls13,
};
use crate::revocation::finish_or_pause;

impl State<ClientConnectionData> for ExpectServerDone {
    fn handle(self: Box<Self>, cx: &mut ClientContext<'_>, m: Message<'_>) -> NextStateOrError {
        let mut st = *self;
        match &m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHelloDone),
                ..
            } => {}
            payload => {
                return Err(crate::check::inappropriate_handshake_message(
                    payload,
                    &[ContentType::Handshake],
                    &[HandshakeType::ServerHelloDone],
                ));
            }
        }
        st.transcript.add_message(&m);
        if cx.common.openpgp.is_some() {
            return super::openpgp::verify_server(st, cx);
        }

        // Plain SRP (RFC 5054 §2.7) and TLS-PWD (RFC 8492): the password
        // authenticates the server, which sent no Certificate and an
        // unsigned ServerKeyExchange.
        if is_certless(st.suite) {
            return st.finish_client_flight(cx, HandshakeSignatureValid::assertion());
        }

        // 1. Verify the server's certificate chain.
        let (end_entity, intermediates) =
            st.server_cert.cert_chain.0.split_first().ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::DecodeError,
                    Error::NoCertificatesPresented,
                )
            })?;
        let now = st.config.current_time()?;
        let identity = cx.data.certificate_identity(&st.server_name);
        let verification = st
            .config
            .verifier()
            .verify_server_cert_with_context(
                end_entity,
                intermediates,
                identity,
                &st.server_cert.evidence(),
                now,
                st.hello.verification_context(),
            )
            .map_err(|err| tls13::send_cert_path_error_alert(cx.common, err))?;
        let matched_identity = identity
            .matched_reference(verification.matched_reference)
            .map_err(|err| tls13::send_cert_path_error_alert(cx.common, err))?;
        let transparency_status = verification.transparency;

        // 2. Verify the signature over the key exchange parameters
        //    (RFC 5246 §7.4.3: client_random || server_random || params).
        //    The ML-DSA schemes, which a hello that also offered TLS 1.3
        //    may have listed, are not for TLS 1.2 whatever the suite says;
        //    nor are the legacy schemes of RFC 9963, which no hello lists.
        let Some(sig) = &st.server_kx.sig else {
            return Err(Error::General("unsigned ServerKeyExchange".into()));
        };
        if !st.hello.offered_sigschemes.contains(&sig.scheme)
            || !st.suite.sign.contains(&sig.scheme)
            || sig.scheme.is_tls13_only()
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::SignedKxWithWrongAlgorithm,
            ));
        }
        let mut message = Vec::with_capacity(64 + 128);
        message.extend_from_slice(&st.randoms.client);
        message.extend_from_slice(&st.randoms.server);
        st.server_kx.params.encode(&mut message);
        let sig_verified = st
            .config
            .verifier()
            .verify_tls12_signature(&message, end_entity, sig)
            .map_err(|err| tls13::send_cert_verify_error_alert(cx.common, err))?;

        finish_or_pause(cx, verification.revocation, move |cx, status| {
            cx.common.matched_service_identity = matched_identity;
            cx.common.peer_revocation_status = status;
            cx.data.transparency.info = st.server_cert.transparency_info.take();
            cx.data.transparency.status = transparency_status;
            st.finish_client_flight(cx, sig_verified)
        })
    }
}

impl ExpectServerDone {
    pub(super) fn finish_client_flight(
        self,
        cx: &mut ClientContext<'_>,
        sig_verified: HandshakeSignatureValid,
    ) -> NextStateOrError {
        let mut st = self;
        let cert_verified = ServerCertVerified::assertion();
        // A plain SRP server sends no certificate (RFC 5054 §2.7), and an
        // OpenPGP one no X.509 chain (`CommonState::peer_openpgp` names it).
        let openpgp = cx.common.openpgp.is_some();
        let chain = core::mem::take(&mut st.server_cert.cert_chain);
        cx.common.peer_certificates = (!is_certless(st.suite) && !openpgp).then_some(chain);

        // 3. Our SupplementalData (RFC 4680 §3), then our certificate (or
        //    the URLs of RFC 6066 §5, or an OpenPGP certificate of RFC
        //    6091), if requested. A user mapping hint (RFC 4681) maps an
        //    X.509 client certificate, so none goes with an OpenPGP one.
        let entries = crate::supplemental::client::entries(
            &st.config,
            &mut cx.data.supplemental,
            !openpgp && matches!(st.client_auth, Some(ClientAuthDetails::Verify { .. })),
        );
        crate::supplemental::handshake::emit(cx.common, &mut st.transcript, entries);
        if let Some(client_auth) = st.client_auth.take() {
            st.client_auth = Some(match openpgp {
                true => super::openpgp::emit_client_certificate(
                    &mut st.transcript,
                    client_auth,
                    &st.config,
                    cx.common,
                ),
                false => super::certificate_url::emit_client_certificate(
                    &mut st.transcript,
                    client_auth,
                    st.hello.certificate_url_accepted,
                    st.hello.own_raw_key,
                    cx.common,
                ),
            });
        }

        // 4. Our key exchange, and the master secret.
        #[cfg_attr(not(feature = "native"), allow(clippy::infallible_destructuring_match))]
        let params = match &st.server_kx.params {
            ServerKxParams::Ecdh(params) => params,
            #[cfg(feature = "native")]
            ServerKxParams::Srp(params) => {
                let secrets = super::srp::key_exchange(
                    cx,
                    &st.config,
                    params,
                    &mut st.transcript,
                    st.using_ems,
                    st.randoms,
                    st.suite,
                )?;
                return st.finish_after_key_exchange(cx, secrets, cert_verified, sig_verified);
            }
            #[cfg(feature = "native")]
            ServerKxParams::Pwd(params) => {
                let secrets = super::pwd::key_exchange(
                    cx,
                    &st.config,
                    params,
                    &mut st.transcript,
                    st.using_ems,
                    st.randoms,
                    st.suite,
                )?;
                return st.finish_after_key_exchange(cx, secrets, cert_verified, sig_verified);
            }
        };
        let group = st
            .config
            .find_kx_group(params.curve_params.named_group, ProtocolVersion::TLSv1_2)
            .ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::SelectedUnofferedKxGroup,
                )
            })?;
        cx.common.kx_state = KxState::Started(group);
        let kx = group.start()?;
        emit_client_kx(&mut st.transcript, kx.pub_key(), cx.common);

        // RFC 7627 §4: the extended master secret uses the session hash,
        // which covers the transcript through ClientKeyExchange.
        let ems_seed = st.using_ems.then(|| st.transcript.current_hash());
        let secrets = ConnectionSecrets::from_key_exchange(
            kx,
            &params.public.0,
            ems_seed,
            st.randoms,
            st.suite,
        )
        .map_err(|err| match err {
            Error::PeerMisbehaved(_) => cx
                .common
                .send_fatal_alert(AlertDescription::IllegalParameter, err),
            other => other,
        })?;
        cx.common.kx_state.complete();
        st.finish_after_key_exchange(cx, secrets, cert_verified, sig_verified)
    }

    /// Starts encryption with `secrets` and sends the rest of our flight.
    fn finish_after_key_exchange(
        self,
        cx: &mut ClientContext<'_>,
        secrets: ConnectionSecrets,
        cert_verified: ServerCertVerified,
        sig_verified: HandshakeSignatureValid,
    ) -> NextStateOrError {
        let mut st = self;
        #[cfg(feature = "key-log")]
        crate::key_log::emit(
            &*st.config.key_log,
            "CLIENT_RANDOM",
            &secrets.randoms.client,
            secrets.master_secret(),
        );
        cx.common
            .start_encryption_tls12(&secrets, Side::Client, mac_order(st.using_etm));

        // 5. CertificateVerify over every handshake message so far.
        if let Some(ClientAuthDetails::Verify { signer, .. }) = &st.client_auth {
            emit_certverify(&mut st.transcript, &**signer, cx.common)?;
        }

        // 6. ChangeCipherSpec and Finished.
        cx.common.send_change_cipher_spec();
        emit_finished(&secrets, &mut st.transcript, cx.common);

        let next = ExpectCcs {
            config: st.config,
            secrets,
            resuming_session: None,
            session_id: st.session_id,
            server_name: st.server_name,
            using_ems: st.using_ems,
            transcript: st.transcript,
            ticket: None,
            resuming: false,
            cert_verified,
            sig_verified,
            cached_info: st.hello.cached_info.take(),
        };
        Ok(if st.must_issue_new_ticket {
            Box::new(ExpectNewTicket { next })
        } else {
            Box::new(next)
        })
    }
}
