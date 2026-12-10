//! A minimal HTTP/1.0 client for OCSP requests (RFC 6960 Appendix A, RFC
//! 9919 §6): one `GET` with the request in the path when the URL fits in
//! 255 bytes, otherwise one `POST` of an `application/ocsp-request`, to an
//! `http://` URL, no redirects, a bounded answer.

use std::io;
use std::time::Duration;

use crate::encoding;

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
        // Fragments and backslashes are refused, as
        // `RevocationQuery::http_request` of browntls-core refuses them.
        if !url.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad());
        }
        if url.contains(['#', '\\']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{url:?} has a fragment or a backslash"),
            ));
        }
        let (authority, path) = match rest.find(['/', '?']) {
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

/// The longest URL sent by `GET`, scheme and host included (RFC 9919 §6).
const GET_URL_LIMIT: usize = 255;

/// How a request reaches the responder.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Method {
    /// The request, base64 and URL encoded, appended to the responder URL.
    Get(String),
    /// The DER request as the body.
    Post,
}

impl Method {
    /// The method RFC 9919 §6 asks for: `GET` (so that the answer can be
    /// cached) when the whole URL with the encoded request fits in 255
    /// bytes, `POST` otherwise. The request goes at the end of the path,
    /// before any query (as `RevocationQuery::http_request` of
    /// browntls-core does).
    pub(crate) fn for_request(url: &str, request: &[u8]) -> Self {
        // RFC 6960 Appendix A.1: {url}/{url-encoding of base64 of DER}.
        let (base, query) = match url.split_once('?') {
            Some((base, query)) => (base, Some(query)),
            None => (url, None),
        };
        let mut get = String::from(base);
        if !get.ends_with('/') {
            get.push('/');
        }
        for c in encoding::base64(request).chars() {
            match c {
                '+' => get.push_str("%2B"),
                '/' => get.push_str("%2F"),
                '=' => get.push_str("%3D"),
                c => get.push(c),
            }
        }
        if let Some(query) = query {
            get.push('?');
            get.push_str(query);
        }
        if get.len() <= GET_URL_LIMIT {
            Self::Get(get)
        } else {
            Self::Post
        }
    }
}

/// Sends `request` to `url` by `method` and returns the body of a `200`
/// answer of at most `max_len` bytes, within `deadline`. `no_cache` asks
/// caches on the way to forward the request (RFC 9919 §7.2: only after a
/// stale answer).
pub(crate) async fn fetch_ocsp(
    url: &str,
    method: &Method,
    request: &[u8],
    no_cache: bool,
    max_len: usize,
    deadline: Duration,
) -> io::Result<Vec<u8>> {
    let parsed = match method {
        Method::Get(get) => Url::parse(get)?,
        Method::Post => Url::parse(url)?,
    };
    let body = match method {
        Method::Get(_) => None,
        Method::Post => Some(request),
    };
    tokio::time::timeout(deadline, exchange(&parsed, body, no_cache, max_len))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no OCSP answer in time"))?
}

async fn exchange(
    url: &Url<'_>,
    body: Option<&[u8]>,
    no_cache: bool,
    max_len: usize,
) -> io::Result<Vec<u8>> {
    let mut sock = TcpStream::connect((url.host, url.port)).await?;
    sock.write_all(request_head(url, body, no_cache).as_bytes())
        .await?;
    if let Some(body) = body {
        sock.write_all(body).await?;
    }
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

/// The request line and header fields.
fn request_head(url: &Url<'_>, body: Option<&[u8]>, no_cache: bool) -> String {
    // `http://host?query` has an empty path, sent as `/`.
    let slash = if url.path.starts_with('?') { "/" } else { "" };
    let mut head = match body {
        Some(body) => format!(
            "POST {slash}{} HTTP/1.0\r\nHost: {}\r\nContent-Type: application/ocsp-request\r\n\
             Content-Length: {}\r\n",
            url.path,
            url.authority,
            body.len()
        ),
        None => format!(
            "GET {slash}{} HTTP/1.0\r\nHost: {}\r\n",
            url.path, url.authority
        ),
    };
    head.push_str("Accept: application/ocsp-response\r\n");
    if no_cache {
        head.push_str("Pragma: no-cache\r\nCache-Control: no-cache\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    head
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
        let url = Url::parse("http://host?id=1").unwrap();
        assert_eq!((url.authority, url.path), ("host", "?id=1"));
        assert!(request_head(&url, Some(b""), false).starts_with("POST /?id=1 HTTP/1.0\r\n"));
        for bad in [
            "http://host/a#x",
            "http://host\\a",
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

    /// RFC 9919 Appendix B.4: 99 bytes, 132 in base64.
    const B4_REQUEST: &str = "MGEwXzBdMFswWTANBglghkgBZQMEAgEFAAQgOplGd1aAc6cHv95QGGNF5M1hNNsI\
                              Xrqh0QQl8DtvCOoEIEdKbKMB8j3J9/cHhwThx/X8lucWdfbtiC56tlw/WEVDAgQB\
                              qvAN";

    fn b4() -> Vec<u8> {
        let request: String = B4_REQUEST.split_whitespace().collect();
        let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
        for c in request.bytes().filter(|&c| c != b'=') {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                _ => 63,
            };
            acc = (acc << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    #[test]
    fn get_or_post() {
        let request = b4();
        assert_eq!(request.len(), 99);
        // The encoded request (138 bytes once "/" is escaped) leaves room
        // for a URL of up to 117 bytes.
        let url = "http://ocsp.example.com";
        let Method::Get(get) = Method::for_request(url, &request) else {
            panic!("POST for a short URL");
        };
        assert_eq!(
            get,
            "http://ocsp.example.com/MGEwXzBdMFswWTANBglghkgBZQMEAgEFAAQgOplGd1aAc6cHv95Q\
             GGNF5M1hNNsIXrqh0QQl8DtvCOoEIEdKbKMB8j3J9%2FcHhwThx%2FX8lucWdfbtiC56tlw%2FWEV\
             DAgQBqvAN"
        );
        assert!(!get.contains(char::is_whitespace));
        // A trailing slash is not doubled.
        assert_eq!(
            Method::for_request("http://ocsp.example.com/", &request),
            Method::Get(get.clone())
        );
        let longest = format!("http://{}", "a".repeat(GET_URL_LIMIT - get.len() + 23 - 7));
        assert!(matches!(
            Method::for_request(&longest, &request),
            Method::Get(g) if g.len() == GET_URL_LIMIT
        ));
        let longer = format!("{longest}b");
        assert_eq!(Method::for_request(&longer, &request), Method::Post);
        // The request goes before a query.
        let tail = &get["http://ocsp.example.com/".len()..];
        assert_eq!(
            Method::for_request("http://ocsp.example.com/a?id=1", &request),
            Method::Get(format!("http://ocsp.example.com/a/{tail}?id=1"))
        );
    }

    #[test]
    fn request_heads() {
        let url = Url::parse("http://ocsp.example:8080/x/MEow").unwrap();
        let get = request_head(&url, None, false);
        assert_eq!(
            get,
            "GET /x/MEow HTTP/1.0\r\nHost: ocsp.example:8080\r\n\
             Accept: application/ocsp-response\r\nConnection: close\r\n\r\n"
        );
        // RFC 9919 §7.2: no no-cache field unless asked.
        assert!(!get.contains("no-cache"));
        let again = request_head(&url, None, true);
        assert!(again.contains("\r\nPragma: no-cache\r\nCache-Control: no-cache\r\n"));
        let post = request_head(&url, Some(&[1, 2, 3]), false);
        assert!(post.starts_with("POST /x/MEow HTTP/1.0\r\n"), "{post}");
        assert!(post.contains("Content-Type: application/ocsp-request\r\nContent-Length: 3\r\n"));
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
