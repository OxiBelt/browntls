# Wireshark patch: notice

This directory holds a modification of third-party source code. It is test
tooling for the Docker end-to-end tests only: it is used to build the
tshark test image, no browntls crate packages it, and no browntls library
code is derived from it.

- Upstream: Wireshark, <https://gitlab.com/wireshark/wireshark>
- Version: v4.6.4, commit `93282876538d78a2927108dd71ee0ff370aedb0a`
- Licence: GPL-2.0-or-later ([`COPYING`](COPYING), the licence text of the
  upstream repository at that commit; `SPDX-License-Identifier:
  GPL-2.0-or-later` in the headers of the modified files)
- Copyright: Copyright 1998 Gerald Combs and contributors (the headers of
  the modified files: "Wireshark - Network traffic analyzer, By Gerald
  Combs, Copyright 1998 Gerald Combs", with Copyright (c) 2006 Authesserre
  Samuel, (c) 2007 Mikael Magnusson, (c) 2013 Hauke Mehrtens, (c) 2014
  Peter Wu, and Paolo Abeni as an author)
- Modified files: `epan/dissectors/packet-dtls.c` and
  `epan/dissectors/packet-tls-utils.c`
- Changes: [`wireshark-dtls-ech.patch`](wireshark-dtls-ech.patch), written
  for browntls's end-to-end tests from RFC 9849 §5.1-§5.2 and RFC 9147
  §5.3, lets tshark decrypt Encrypted Client Hello over DTLS 1.3; the
  [image](../../tshark.Dockerfile) lists the changes.

The patch is a derivative work of the files it changes and is distributed
under the same licence as those files, GPL-2.0-or-later. It is separate
from browntls's own code, which is licensed under Apache-2.0, and is only
applied to the pinned Wireshark sources when the test image is built. The
upstream files are not copied here.
