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

Notes for BIND 9.21.29
----------------------

New Features
~~~~~~~~~~~~

- Implement notify-defer and notify-delay for Generalized DNS
  Notifications.

  BIND now also uses ``notify-defer`` and ``notify-delay`` for CDS
  notify messages. :gl:`#6420`

Feature Changes
~~~~~~~~~~~~~~~

- Log the client address of DNS error reports.

  When `log-report-channel` is enabled for a zone, the messages written
  to the `dns-reporting-agent` logging category now end with the address
  of the client that sent the error report, for example
  `dns-reporting-agent '_er.1.example.com.7._er.agent.example/IN' from
  192.0.2.1`. :gl:`#5945`

- Answer ANY queries only over TCP.

  Queries of type ANY received over UDP are now always answered with an
  empty truncated response, which makes the client retry over TCP; the
  actual response is only sent over TCP. This prevents ANY queries from
  being used for reflection and amplification attacks. dig, host, and
  nslookup already use TCP for ANY queries by default.

- Refuse recursive ANY queries.

  Recursive queries of type ANY that cannot be answered from
  authoritative data are now answered with REFUSED, even when records
  for the name are already cached; the resolver no longer sends ANY
  queries upstream, and delv refuses them. Authoritative answers are
  unchanged, and the cache can still be inspected with non-recursive ANY
  queries (dig +norecurse).

- Reject standalone RRSIG queries with FORMERR.

  Queries for type RRSIG alone are now rejected with FORMERR by
  authoritative and recursive servers; signatures are returned with the
  records they cover when DNSSEC is requested. The resolver and delv no
  longer send such queries upstream.

Bug Fixes
~~~~~~~~~

- Suppress "error reading" logs when using Offline KSK.

  When in Offline KSK mode, "error reading" log warnings were still
  being emitted when the key files could not be found. With this feature
  enabled it is expected that the key files for the KSK are not
  available, and these log messages are now being suppressed.
  :gl:`#6370`

- Fix an assertion failure when resolving queries with the CD bit set.

  A validating resolver could terminate with an assertion failure when
  the answer to a query with the CD (checking disabled) bit set arrived
  after a validated negative answer for the same name and type had been
  cached. This has been fixed. :gl:`#6464`

- Fix an issue with outgoing shared TCP connections.

  In certain situations, like when the answer to a query arrived after
  the resolver has given up on it, BIND could treat it as unexpected and
  close the shared TCP connection instead of ignoring the outstanding
  answer. This has been fixed. :gl:`#6469`

- Fix excessive retries when key files are missing.

  When key files are not available to `named`, the rekey code was
  retried excessively. This has been fixed and now it will retry in 10
  minutes, or the `dnssec-loadkeys-interval`, whichever is shorter.
  :gl:`#6523`

- Authoritative inline-signing on zones without NS at the apex.

  Zones without an NS RRset at the apex are now legal when DELEG is used
  for the delegation, but the change to make them legal had not been
  applied to the signed portion of an inline-signing zone, so such zones
  were rejected when using ``dnssec-policy``. This is now fixed.
  :gl:`#6540`

- Timeout error on send command in interactive nsupdate mode.

  When using `nsupdate` in interactive mode, the `send` command could
  fail with an immediate timeout error. This is now fixed. :gl:`#6544`

- Fix a regression in stub zone handling for DS queries.

  When DELEG processing was introduced in the zone database, the
  special-case handling of at-parent types in stub zones was
  accidentally removed, which enabled a query for type DS to crash
  named. This has been fixed. :gl:`#6564`

- Hide shared secrets in "rndc showconf" output.

  \`rndc showconf -user\` and \`rndc showconf -effective\` printed TSIG
  key secrets and \`cookie-secret\` in full. The control channel is
  authenticated but not encrypted, so when \`rndc\` was used over a
  network, anyone able to observe the traffic could learn these secrets,
  including the \`rndc\` key itself if it was defined in \`named.conf\`.

  The secrets are now replaced with question marks, as in
  \`named-checkconf -p -x\`. :gl:`#6578`


