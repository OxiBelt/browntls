//! A minimal HTTP/1.0 client for OCSP requests (RFC 6960 Appendix A, RFC
//! 5019 §5): one `POST` of an `application/ocsp-request` to an `http://`
//! URL, no redirects, a bounded answer.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The longest response head read.
const MAX_HEAD: usize = 16 * 1024;

/// The parts of an `http://` URL.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Url<'a> {
    /// The host as written for the `Host` header (brackets kept for IPv6).
    authority: &'a str,
    /// The host to connect to (brackets removed).
    host: &'a str,
    port: u16,
    path: &'a str,
}

impl<'a> Url<'a> {
    /// Parses `http://host[:port][/path]`. Other schemes (`https://`
    /// included: OCSP is served over plain HTTP, its answers being signed)
    /// and user information are refused.
    pub(crate) fn parse(url: &'a str) -> io::Result<Self> {
        let bad = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{url:?} is not an http:// URL"),
            )
        };
        let rest = url.strip_prefix("http://").ok_or_else(bad)?;
        if !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad());
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(bad());
        }
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let (host, after) = inner.split_once(']').ok_or_else(bad)?;
            let port = match after {
                "" => 80,
                p => p
                    .strip_prefix(':')
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(bad)?,
            };
            (host, port)
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, port.parse().map_err(|_| bad())?),
                None => (authority, 80),
            }
        };
        if host.is_empty() || port == 0 {
            return Err(bad());
        }
        Ok(Self {
            authority,
            host,
            port,
            path,
        })
    }
}

/// POSTs `body` to `url` and returns the body of a `200` answer of at most
/// `max_len` bytes, within `deadline`.
pub(crate) async fn post_ocsp(
    url: &str,
    body: &[u8],
    max_len: usize,
    deadline: Duration,
) -> io::Result<Vec<u8>> {
    let parsed = Url::parse(url)?;
    tokio::time::timeout(deadline, exchange(&parsed, body, max_len))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no OCSP answer in time"))?
}

async fn exchange(url: &Url<'_>, body: &[u8], max_len: usize) -> io::Result<Vec<u8>> {
    let mut sock = TcpStream::connect((url.host, url.port)).await?;
    let head = format!(
        "POST {} HTTP/1.0\r\nHost: {}\r\nContent-Type: application/ocsp-request\r\n\
         Accept: application/ocsp-response\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        url.path,
        url.authority,
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body).await?;
    sock.flush().await?;
    // Read the whole answer (the server closes it), bounded.
    let limit = MAX_HEAD + max_len;
    let mut answer = Vec::new();
    let read = (&mut sock)
        .take(u64::try_from(limit + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut answer)
        .await?;
    if read > limit {
        return Err(invalid("the OCSP answer is too long"));
    }
    parse_answer(&answer, max_len)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// The body of an HTTP answer, which must have status 200.
fn parse_answer(answer: &[u8], max_len: usize) -> io::Result<Vec<u8>> {
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .filter(|&end| end <= MAX_HEAD)
        .ok_or_else(|| invalid("malformed HTTP answer"))?;
    let head = std::str::from_utf8(&answer[..end]).map_err(|_| invalid("malformed HTTP answer"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut words = status.split(' ');
    let (Some(version), Some(code)) = (words.next(), words.next()) else {
        return Err(invalid("malformed HTTP status line"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(invalid("malformed HTTP status line"));
    }
    if code != "200" {
        return Err(io::Error::other(format!(
            "the OCSP responder answered {}",
            status.escape_debug()
        )));
    }
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(invalid("malformed HTTP header"));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| invalid("malformed Content-Length"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.eq_ignore_ascii_case("chunked");
            if !chunked {
                return Err(invalid("unsupported Transfer-Encoding"));
            }
        }
    }
    let rest = &answer[end + 4..];
    let body = if chunked {
        dechunk(rest, max_len)?
    } else if let Some(length) = length {
        rest.get(..length)
            .ok_or_else(|| invalid("the OCSP answer is shorter than its Content-Length"))?
            .to_vec()
    } else {
        rest.to_vec()
    };
    if body.len() > max_len {
        return Err(invalid("the OCSP response is too long"));
    }
    Ok(body)
}

/// Decodes a chunked body (RFC 9112 §7.1), without trailers.
fn dechunk(mut data: &[u8], max_len: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| invalid("malformed chunk"))?;
        let size_text = std::str::from_utf8(&data[..line_end])
            .map_err(|_| invalid("malformed chunk"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| invalid("malformed chunk size"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(size) > max_len {
            return Err(invalid("the OCSP response is too long"));
        }
        let chunk = data.get(..size).ok_or_else(|| invalid("truncated chunk"))?;
        body.extend_from_slice(chunk);
        data = data
            .get(size..)
            .and_then(|d| d.strip_prefix(b"\r\n"))
            .ok_or_else(|| invalid("malformed chunk"))?;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn urls() {
        let url = Url::parse("http://ocsp.example:8080/a/b").unwrap();
        assert_eq!(
            url,
            Url {
                authority: "ocsp.example:8080",
                host: "ocsp.example",
                port: 8080,
                path: "/a/b"
            }
        );
        let url = Url::parse("http://[::1]").unwrap();
        assert_eq!((url.host, url.port, url.path), ("::1", 80, "/"));
        for bad in [
            "https://ocsp.example/",
            "http://",
            "http://user@host/",
            "http://host:0/",
            "http://host:x/",
            "http://ho st/",
            "ftp://host/",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn answers() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef";
        assert_eq!(parse_answer(ok, 100).unwrap(), b"abc");
        let close = b"HTTP/1.0 200 OK\r\n\r\nxyz";
        assert_eq!(parse_answer(close, 100).unwrap(), b"xyz");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_answer(chunked, 100).unwrap(), b"abcde");
        assert!(parse_answer(chunked, 4).is_err());
        assert!(parse_answer(b"HTTP/1.1 404 Not Found\r\n\r\n", 100).is_err());
        assert!(parse_answer(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nab", 100).is_err());
        assert!(parse_answer(b"garbage", 100).is_err());
        assert!(parse_answer(ok, 2).is_err());
    }
}
