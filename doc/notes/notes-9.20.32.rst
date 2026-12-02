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

Notes for BIND 9.20.32
----------------------

Removed Features
~~~~~~~~~~~~~~~~

- Remove legacy special handling for SIG, NXT, and KEY records.

  BIND no longer applies legacy :rfc:`2535` handling to the obsolete
  SIG, NXT and KEY record types; they are now served as plain zone
  data. Zones with both a CNAME and a KEY and/or NXT at the same name
  (invalid under :rfc:`2181`) now fail to load and must be corrected.
  :gl:`#6007`

Feature Changes
~~~~~~~~~~~~~~~

- Reject standalone RRSIG queries with FORMERR.

  Queries for type RRSIG alone are now rejected with FORMERR by
  authoritative and recursive servers; signatures are returned with the
  records they cover when DNSSEC is requested. The resolver and
  :iscman:`delv` no longer send such queries upstream. :gl:`!13087`

Bug Fixes
~~~~~~~~~

- Suppress "error reading" logs when using Offline KSK.

  In Offline KSK mode, "error reading" warnings were logged when the
  key files could not be found. As the KSK files are expected to be
  unavailable in this mode, these messages are now suppressed.
  :gl:`#6370`

- Fix an issue with outgoing shared TCP connections.

  In certain situations, such as when the answer to a query arrived
  after the query had timed out, BIND could treat the answer as
  unexpected and close the shared TCP connection instead of ignoring
  it. This has been fixed. :gl:`#6469`

- Fix excessive retries when key files are missing.

  When key files were not available to :iscman:`named`, rekeying was
  retried excessively. It is now retried after 10 minutes or after
  :any:`dnssec-loadkeys-interval`, whichever is shorter. :gl:`#6523`

- Fix immediate timeout errors in interactive :iscman:`nsupdate` mode.

  When :iscman:`nsupdate` was used in interactive mode, the ``send``
  command could fail with an immediate timeout error. This has been
  fixed. :gl:`#6544`
