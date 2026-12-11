# TLS-Attacker patch: notice

This directory holds a modification of third-party source code. It is test
tooling for the Docker end-to-end tests only: no browntls crate packages it,
and no browntls library code is derived from it.

- Upstream: TLS-Attacker, <https://github.com/tls-attacker/TLS-Attacker>
- Version: tls-core 7.14.0a, the sources jar of Maven Central
  (`de.rub.nds.tls.attacker:tls-core:7.14.0a:jar:sources`, SHA-256
  `e56d92b744560be06fafdd1b58e517f3e0c0d8b6ed323945510c6ec4f09c6d33`)
- Licence: Apache-2.0 ([`LICENSE`](LICENSE)). The text is taken from the
  upstream repository at tag `v7.14.0`, because the 7.14.0a artifact on
  Maven Central carries no licence file; its POM declares Apache-2.0.
- Copyright: Copyright 2014-2023 Ruhr University Bochum, Paderborn
  University, Technology Innovation Institute, and Hackmanit GmbH (the
  header of the modified files)
- Modified files: `PWDComputations.java` and
  `PWDProtectExtensionPreparator.java` of package
  `de.rub.nds.tlsattacker.core.protocol`
- Changes: [`tlsattacker-pwd.patch`](tlsattacker-pwd.patch), written for
  browntls's end-to-end tests, corrects four departures from RFC 8492; the
  [image](../../tlsattacker-pwd.Dockerfile) lists them.

The patch is a derivative work of the files it changes and is distributed
under the same licence, Apache-2.0, as those files and as browntls itself.
The upstream files are not copied here; the image applies the patch to the
pinned sources jar at build time.
