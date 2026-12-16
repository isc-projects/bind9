.. Copyright (C) Internet Systems Consortium, Inc. ("ISC")
..
.. SPDX-License-Identifier: MPL-2.0
..
.. This Source Code Form is subject to the terms of the Mozilla Public
.. License, v. 2.0.  If a copy of the MPL was not distributed with this
.. file, you can obtain one at https://mozilla.org/MPL/2.0/.
..
.. See the COPYRIGHT file distributed with this work for additional
.. information regarding copyright ownership.

BIND 9.21.29
------------

New Features
~~~~~~~~~~~~

- Implement notify-defer and notify-delay for Generalized DNS
  Notifications. ``6777ca42aa``

  BIND now also uses ``notify-defer`` and ``notify-delay`` for CDS
  notify messages. :gl:`#6420` :gl:`!12882`

Removed Features
~~~~~~~~~~~~~~~~

- Drop the tweak-release-notes skill. ``7823dc664f``

  The skill now lives in the bind9-qa repository, next to the
  bind-release skill that drives the rest of the release process and
  calls it for the "Tweak and reword release notes" step. Keeping a copy
  here would let the two drift apart and load both versions in a bind9
  checkout. See isc-projects/bind9-qa!249. :gl:`!13145`

Feature Changes
~~~~~~~~~~~~~~~

- Log the client address of DNS error reports. ``376fa29366``

  When `log-report-channel` is enabled for a zone, the messages written
  to the `dns-reporting-agent` logging category now end with the address
  of the client that sent the error report, for example
  `dns-reporting-agent '_er.1.example.com.7._er.agent.example/IN' from
  192.0.2.1`. :gl:`#5945` :gl:`!13140`

- Answer ANY queries only over TCP. ``1d6b10b6ab``

  Queries of type ANY received over UDP are now always answered with an
  empty truncated response, which makes the client retry over TCP; the
  actual response is only sent over TCP. This prevents ANY queries from
  being used for reflection and amplification attacks. dig, host, and
  nslookup already use TCP for ANY queries by default. :gl:`!13107`

- Do not cache synth-from-dnssec anchors. ``331079b901``

  Synth-from-dnssec needs to avoid shadowing local zones. This was
  achieved by building a cached table with local zones, forward-only
  zones and root hints.

  Building this table was surprisingly expensive at start time for the
  1m zone synthetic test, and removing it doesn't show any impact in
  Shotgun, so we simplify zone and view configuration by removing it.
  :gl:`!12877`

- Drop the Assisted-by commit trailer requirement. ``5ced5b5af3``

  Commits to BIND 9 no longer need an Assisted-by trailer, and new
  commits should not carry one. The contribution guidelines now state
  that LLMs are tools like any other and that the human submitter is
  always responsible for the result. The danger checks no longer
  validate the trailer; AI tools named in Co-Authored-By or
  Signed-off-by are still rejected. :gl:`!13200`

- Harden and clean up the HMAC integration. ``598a7f88c8``

  isc_hmac() now returns ISC_R_NOSPACE when the output buffer is too
  small; with the OpenSSL 1.1 API the buffer size was ignored, although
  all current callers pass a large enough buffer. The hashed copy of a
  long HMAC secret is now wiped after the key is created, and the
  warning about deprecated K* file pairs for HMAC no longer logs an
  empty line. :gl:`!13174`

- Refuse recursive ANY queries. ``28cf210c7e``

  Recursive queries of type ANY that cannot be answered from
  authoritative data are now answered with REFUSED, even when records
  for the name are already cached; the resolver no longer sends ANY
  queries upstream, and delv refuses them. Authoritative answers are
  unchanged, and the cache can still be inspected with non-recursive ANY
  queries (dig +norecurse). :gl:`!13103`

- Reject standalone RRSIG queries with FORMERR. ``41514f7405``

  Queries for type RRSIG alone are now rejected with FORMERR by
  authoritative and recursive servers; signatures are returned with the
  records they cover when DNSSEC is requested. The resolver and delv no
  longer send such queries upstream. :gl:`!13059`

- Speed up RSA and ECDSA validation and tighten key handling.
  ``ba536407c5``

  DNSSEC validation is faster for RSA signatures with OpenSSL 3 and for
  ECDSA signatures with OpenSSL 1.1.1 and LibreSSL. ECDSA keys are
  checked more strictly when loaded, and generating an ECDSA key for a
  PKCS#11 key store now fails with OpenSSL 1.1.1 and LibreSSL instead of
  silently creating the key on disk. :gl:`!13172`

Bug Fixes
~~~~~~~~~

- Allow values > 255 for "delv +maxtotalqueries" ``4ba30bfa7d``

  The `dns_client_setmaxqueries()` function took a `uint8_t` parameter,
  but `delv +maxtotalqueries` was range-checked as an `unsigned int`.
  This has been corrected by allowing `unsigned int` in `dns_client`.
  :gl:`#6311` :gl:`!12955`

- Suppress "error reading" logs when using Offline KSK. ``d8537e1d7b``

  When in Offline KSK mode, "error reading" log warnings were still
  being emitted when the key files could not be found. With this feature
  enabled it is expected that the key files for the KSK are not
  available, and these log messages are now being suppressed.
  :gl:`#6370` :gl:`!12665`

- Fix an assertion failure when resolving queries with the CD bit set.
  ``729e88d6ad``

  A validating resolver could terminate with an assertion failure when
  the answer to a query with the CD (checking disabled) bit set arrived
  after a validated negative answer for the same name and type had been
  cached. This has been fixed. :gl:`#6464` :gl:`!12950`

- Fix an issue with outgoing shared TCP connections. ``05ea051386``

  In certain situations, like when the answer to a query arrived after
  the resolver has given up on it, BIND could treat it as unexpected and
  close the shared TCP connection instead of ignoring the outstanding
  answer. This has been fixed. :gl:`#6469` :gl:`!13085`

- Correctly silence "type redirect" deprecation warning. ``978d42a65c``

  `named-checkconf -i` should silence warning messages about deprecated
  options, but the messages about `type redirect` zones were still
  printed. This has been fixed. :gl:`#6480` :gl:`!12999`

- Fix errors with DELEG server names containing backslash.
  ``5bde5f9184``

  Corrected errors in which buffer length counting was incorrect when
  characters needed escaping with backslashes. :gl:`#6499` :gl:`!13049`

- Fix excessive retries when key files are missing. ``f13d302fb6``

  When key files are not available to `named`, the rekey code was
  retried excessively. This has been fixed and now it will retry in 10
  minutes, or the `dnssec-loadkeys-interval`, whichever is shorter.
  :gl:`#6523` :gl:`!13104`

- Authoritative inline-signing on zones without NS at the apex.
  ``f4854a0116``

  Zones without an NS RRset at the apex are now legal when DELEG is used
  for the delegation, but the change to make them legal had not been
  applied to the signed portion of an inline-signing zone, so such zones
  were rejected when using ``dnssec-policy``. This is now fixed.
  :gl:`#6540` :gl:`!13173`

- Timeout error on send command in interactive nsupdate mode.
  ``9306f8565a``

  When using `nsupdate` in interactive mode, the `send` command could
  fail with an immediate timeout error. This is now fixed. :gl:`#6544`
  :gl:`!13162`

- Stop crafted delegations from stalling the resolver. ``7c1e974790``

  A client allowed to use recursion, working with the authoritative
  server of a zone it controls, could make the resolver learn a large
  set of specially named delegations and then, with a couple of hundred
  queries per second, keep it from answering most of its other clients.
  Storing a newly learned delegation no longer gets more expensive with
  the delegations already known. Only the 9.21 development releases from
  9.21.21 on were affected. :gl:`#6553`. :gl:`!13186`

- Fix a regression in stub zone handling for DS queries. ``17b525367d``

  When DELEG processing was introduced in the zone database, the
  special-case handling of at-parent types in stub zones was
  accidentally removed, which enabled a query for type DS to crash
  named. This has been fixed. :gl:`#6564` :gl:`!13188`

- Hide shared secrets in "rndc showconf" output. ``de906e7116``

  \`rndc showconf -user\` and \`rndc showconf -effective\` printed TSIG
  key secrets and \`cookie-secret\` in full. The control channel is
  authenticated but not encrypted, so when \`rndc\` was used over a
  network, anyone able to observe the traffic could learn these secrets,
  including the \`rndc\` key itself if it was defined in \`named.conf\`.

  The secrets are now replaced with question marks, as in
  \`named-checkconf -p -x\`. :gl:`#6578` :gl:`!13199`

- Fix SERVFAIL for KEY queries at CNAME names in signed zones.
  ``0acf186ea3``

  An authoritative server answered a query for the ``KEY`` type at a
  name holding a ``CNAME`` record with an empty answer instead of the
  ``CNAME``. In a DNSSEC-signed zone, validating BIND resolvers rejected
  that response and returned SERVFAIL. The ``CNAME`` is now returned, as
  for any other record type. :gl:`!13089`

- Fix fuzzing. ``8dd7c1c95b``

  :gl:`!12182`


