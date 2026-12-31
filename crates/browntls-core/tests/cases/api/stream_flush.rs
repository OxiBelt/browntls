// Buffered transport behavior shared by both provider API test targets.

mod stream_flush {
    use super::*;

    /// Accepts output into a buffer and delivers it only when flush succeeds.
    #[derive(Default)]
    struct BufferedTransport {
        pending: Vec<u8>,
        delivered: Vec<u8>,
        flush_failures_remaining: usize,
        read_calls: usize,
    }

    impl Read for BufferedTransport {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read_calls += 1;
            if buf.is_empty() {
                return Ok(0);
            }
            Err(std::io::ErrorKind::WouldBlock.into())
        }
    }

    impl Write for BufferedTransport {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.pending.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.flush_failures_remaining > 0 {
                self.flush_failures_remaining -= 1;
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            self.delivered.append(&mut self.pending);
            Ok(())
        }
    }

    #[test]
    fn flush_drains_queued_output_through_buffered_transport() {
        let (mut client, mut server) = connected_pair();
        let payload = b"queued before flushing";
        client.writer().write_all(payload).unwrap();
        assert!(client.wants_write());
        let mut transport = BufferedTransport::default();

        Stream::new(&mut client, &mut transport).flush().unwrap();

        assert!(!client.wants_write());
        assert!(transport.pending.is_empty());
        assert_eq!(
            received_plaintext(&mut server, &transport.delivered),
            payload
        );
    }

    #[test]
    fn flush_propagates_would_block_from_buffered_transport() {
        let (mut client, _server) = connected_pair();
        client.writer().write_all(b"buffered output").unwrap();
        assert!(client.wants_write());
        let mut transport = BufferedTransport {
            flush_failures_remaining: 1,
            ..BufferedTransport::default()
        };

        let error = Stream::new(&mut client, &mut transport)
            .flush()
            .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert!(!client.wants_write());
        assert!(!transport.pending.is_empty());
        assert!(transport.delivered.is_empty());
    }

    #[test]
    fn flush_of_established_idle_connection_does_not_read_transport() {
        let (mut client, _server) = connected_pair();
        let mut transport = BufferedTransport::default();

        Stream::new(&mut client, &mut transport).flush().unwrap();

        assert_eq!(transport.read_calls, 0);
        assert!(transport.pending.is_empty());
        assert!(transport.delivered.is_empty());
    }

    #[test]
    fn flush_retries_transport_after_write_or_vectored_write() {
        for vectored in [false, true] {
            let (mut client, mut server) = connected_pair();
            let payload = b"retry buffered application data";
            let mut transport = BufferedTransport {
                flush_failures_remaining: 1,
                ..BufferedTransport::default()
            };
            {
                let mut stream = Stream::new(&mut client, &mut transport);
                let written = if vectored {
                    stream.write_vectored(&[
                        IoSlice::new(&payload[..12]),
                        IoSlice::new(&payload[12..]),
                    ])
                } else {
                    stream.write(payload)
                }
                .unwrap();
                assert_eq!(written, payload.len());
                assert!(!stream.conn.wants_write());
                assert!(!stream.sock.pending.is_empty());
                assert!(stream.sock.delivered.is_empty());

                stream.flush().unwrap();
            }
            assert!(transport.pending.is_empty());
            assert_eq!(transport.read_calls, 0);
            assert_eq!(
                received_plaintext(&mut server, &transport.delivered),
                payload
            );
        }
    }

    #[test]
    fn owned_flush_retries_transport_after_write() {
        let (client, mut server) = connected_pair();
        let payload = b"owned buffered output";
        let transport = BufferedTransport {
            flush_failures_remaining: 1,
            ..BufferedTransport::default()
        };
        let mut stream = StreamOwned::new(client, transport);
        stream.write_all(payload).unwrap();
        assert!(!stream.conn.wants_write());
        assert!(!stream.sock.pending.is_empty());
        assert!(stream.sock.delivered.is_empty());

        stream.flush().unwrap();

        let (_, transport) = stream.into_parts();
        assert!(transport.pending.is_empty());
        assert_eq!(transport.read_calls, 0);
        assert_eq!(
            received_plaintext(&mut server, &transport.delivered),
            payload
        );
    }

    #[test]
    fn flush_reports_transport_errors_until_retry_succeeds() {
        let (mut client, mut server) = connected_pair();
        let payload = b"still waiting to flush";
        let mut transport = BufferedTransport {
            flush_failures_remaining: 2,
            ..BufferedTransport::default()
        };
        {
            let mut stream = Stream::new(&mut client, &mut transport);
            stream.write_all(payload).unwrap();
            assert!(!stream.conn.wants_write());

            let error = stream.flush().unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
            assert!(!stream.sock.pending.is_empty());
            assert!(stream.sock.delivered.is_empty());
            stream.flush().unwrap();
        }
        assert!(transport.pending.is_empty());
        assert_eq!(transport.read_calls, 0);
        assert_eq!(
            received_plaintext(&mut server, &transport.delivered),
            payload
        );
    }
}
