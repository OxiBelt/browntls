# Fizz patch: notice

This directory holds a modification of third-party source code. It is test
tooling for the Docker end-to-end tests only: no browntls crate packages it,
and no browntls library code is derived from it.

- Upstream: Fizz, <https://github.com/facebookincubator/fizz>
- Version: tag `v2026.12.07.00`, commit
  `547612813e8ab19c82c0c0c38ba36151af86d428`
- Licence: BSD-3-Clause ([`LICENSE`](LICENSE), the licence text of the
  upstream repository at that commit)
- Copyright: Copyright (c) 2018-present, Facebook, Inc. (the licence and
  the header of the modified files)
- Modified files: `ExportedAuthenticator.cpp`, `ExportedAuthenticator.h`
  and `Util.h` of `fizz/extensions/exportedauth`
- Changes:
  [`fizz-exported-authenticator.patch`](fizz-exported-authenticator.patch),
  written for browntls's end-to-end tests from the text of RFC 9261,
  corrects three departures from it, and lifts one API limit; the
  [image](../../fizz.Dockerfile) lists them:
  - authenticator requests are encoded and parsed as handshake messages
    with their type and length (§4), a client's as a
    `ClientCertificateRequest` (type 17), so `getAuthenticatorRequest`
    takes the direction the request travels;
  - an answer is signed only with a scheme from the request's
    `signature_algorithms` (§5.2.2), and is otherwise empty (§6);
  - a server's authenticator without a request gets a random 32-octet
    context (§5.2.1) and a scheme from the ClientHello's
    `signature_algorithms` (§5.2.2); a client's, or one without such a
    scheme, is refused;
  - (the API limit) `getAuthenticatorRequest` accepts an empty
    `certificate_request_context`, which §4 and §7.1 allow (0 to 255
    octets).

The patch is a derivative work of the files it changes and is distributed
under the same licence, BSD-3-Clause, as those files. The upstream files are
not copied here; the image applies the patch to the pinned sources at build
time.
