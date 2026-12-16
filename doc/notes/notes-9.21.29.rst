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

- Implement :any:`notify-defer` and :any:`notify-delay` for Generalized
  DNS Notifications.

  BIND now also uses :any:`notify-defer` and :any:`notify-delay` for CDS
  NOTIFY messages. :gl:`#6420`

Feature Changes
~~~~~~~~~~~~~~~

- Log the client address of DNS error reports.

  When :any:`log-report-channel` is enabled for a zone, the messages
  written to the ``dns-reporting-agent`` logging category now end with
  the address of the client that sent the error report, for example
  ``dns-reporting-agent '_er.1.example.com.7._er.agent.example/IN' from
  192.0.2.1``. :gl:`#5945`

- Answer ANY queries only over TCP.

  Queries of type ANY received over UDP are now always answered with an
  empty truncated response, which makes the client retry over TCP; the
  actual response is only sent over TCP. This prevents ANY queries from
  being used for reflection and amplification attacks. :iscman:`dig`,
  :iscman:`host`, and :iscman:`nslookup` already use TCP for ANY queries
  by default. :gl:`!13107`

- Refuse recursive ANY queries.

  Recursive queries of type ANY that cannot be answered from
  authoritative data are now answered with REFUSED, even when records
  for the name are already cached; the resolver no longer sends ANY
  queries upstream, and :iscman:`delv` refuses them. Authoritative
  answers are unchanged, and the cache can still be inspected with
  non-recursive ANY queries (:option:`dig +norecurse`). :gl:`!13103`

- Reject standalone RRSIG queries with FORMERR.

  Queries for type RRSIG alone are now rejected with FORMERR by
  authoritative and recursive servers; signatures are returned with the
  records they cover when DNSSEC is requested. The resolver and
  :iscman:`delv` no longer send such queries upstream. :gl:`!13059`

Bug Fixes
~~~~~~~~~

- Suppress "error reading" logs when using Offline KSK.

  In Offline KSK mode, "error reading" warnings were logged when the
  key files could not be found. As the KSK files are expected to be
  unavailable in this mode, these messages are now suppressed.
  :gl:`#6370`

- Fix an assertion failure when resolving queries with the CD bit set.

  A validating resolver could terminate with an assertion failure when
  the answer to a query with the CD (checking disabled) bit set arrived
  after a validated negative answer for the same name and type had been
  cached. This has been fixed. :gl:`#6464`

- Fix an issue with outgoing shared TCP connections.

  In certain situations, such as when the answer to a query arrived
  after the query had timed out, BIND could treat the answer as
  unexpected and close the shared TCP connection instead of ignoring
  it. This has been fixed. :gl:`#6469`

- Fix excessive retries when key files are missing.

  When key files were not available to :iscman:`named`, rekeying was
  retried excessively. It is now retried after 10 minutes or after
  :any:`dnssec-loadkeys-interval`, whichever is shorter. :gl:`#6523`

- Fix inline-signing of zones without NS records at the apex.

  Zones without an NS RRset at the apex are now allowed when DELEG is
  used for the delegation, but this change had not been applied to the
  signed version of an inline-signing zone, so such zones were rejected
  when using :any:`dnssec-policy`. This has been fixed. :gl:`#6540`

- Fix immediate timeout errors in interactive :iscman:`nsupdate` mode.

  When :iscman:`nsupdate` was used in interactive mode, the ``send``
  command could fail with an immediate timeout error. This has been
  fixed. :gl:`#6544`

- Fix a regression in stub zone handling for DS queries.

  When DELEG processing was introduced in the zone database, the
  special-case handling of at-parent types in stub zones was
  accidentally removed, which allowed a query for type DS to crash
  :iscman:`named`. This has been fixed. :gl:`#6564`

- Hide shared secrets in :option:`rndc showconf` output.

  Previously, ``rndc showconf -user`` and ``rndc showconf -effective``
  printed TSIG key secrets and the :any:`cookie-secret` in full. The
  control channel is authenticated but not encrypted, so when
  :iscman:`rndc` was used over a network, anyone able to observe the
  traffic could learn these secrets, including the :iscman:`rndc` key
  itself if it was defined in :iscman:`named.conf`.

  The secrets are now replaced with question marks, as in the output of
  :option:`named-checkconf -p` with :option:`named-checkconf -x`.
  :gl:`#6578`
