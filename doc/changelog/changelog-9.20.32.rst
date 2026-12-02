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

BIND 9.20.32
------------

Removed Features
~~~~~~~~~~~~~~~~

- Remove legacy special handling for SIG, NXT, and KEY records.
  ``4766c9fdd2``

  BIND no longer applies legacy :rfc:`2535` handling to the obsolete
  `SIG`, `NXT` and `KEY` record types; they are now served as plain zone
  data. Zones with both a `CNAME` and a `KEY` and or `NXT` at the same
  name — invalid under :rfc:`2181` — will now fail to load and must be
  corrected. :gl:`#6007` :gl:`!13088`

Feature Changes
~~~~~~~~~~~~~~~

- Do not cache synth-from-dnssec anchors. ``7e61a19f6b``

  Synth-from-dnssec needs to avoid shadowing local zones. This was
  achieved by building a cached table with local zones, forward-only
  zones and root hints.

  Building this table was surprisingly expensive at start time for the
  1m zone synthetic test, and removing it doesn't show any impact in
  Shotgun, so we simplify zone and view configuration by removing it.
  :gl:`!13105`

- Drop the Assisted-by commit trailer requirement. ``eca8762f2b``

  Commits to BIND 9 no longer need an Assisted-by trailer, and new
  commits should not carry one. The contribution guidelines now state
  that LLMs are tools like any other and that the human submitter is
  always responsible for the result. The danger checks no longer
  validate the trailer; AI tools named in Co-Authored-By or
  Signed-off-by are still rejected. :gl:`!13203`

- Reject standalone RRSIG queries with FORMERR. ``cbc4d0d184``

  Queries for type RRSIG alone are now rejected with FORMERR by
  authoritative and recursive servers; signatures are returned with the
  records they cover when DNSSEC is requested. The resolver and delv no
  longer send such queries upstream. :gl:`!13087`

Bug Fixes
~~~~~~~~~

- Allow values > 255 for "delv +maxtotalqueries" ``1cb5883cde``

  The `dns_client_setmaxqueries()` function took a `uint8_t` parameter,
  but `delv +maxtotalqueries` was range-checked as an `unsigned int`.
  This has been corrected by allowing `unsigned int` in `dns_client`.
  :gl:`#6311` :gl:`!13197`

- Suppress "error reading" logs when using Offline KSK. ``c920f82756``

  When in Offline KSK mode, "error reading" log warnings were still
  being emitted when the key files could not be found. With this feature
  enabled it is expected that the key files for the KSK are not
  available, and these log messages are now being suppressed.
  :gl:`#6370` :gl:`!13101`

- Fix an issue with outgoing shared TCP connections. ``bbb2b72494``

  In certain situations, like when the answer to a query arrived after
  the resolver has given up on it, BIND could treat it as unexpected and
  close the shared TCP connection instead of ignoring the outstanding
  answer. This has been fixed. :gl:`#6469` :gl:`!13106`

- Correctly silence "type redirect" deprecation warning. ``909b5576f0``

  `named-checkconf -i` should silence warning messages about deprecated
  options, but the messages about `type redirect` zones were still
  printed. This has been fixed. :gl:`#6480` :gl:`!13078`

- Fix excessive retries when key files are missing. ``931f337418``

  When key files are not available to `named`, the rekey code was
  retried excessively. This has been fixed and now it will retry in 10
  minutes, or the `dnssec-loadkeys-interval`, whichever is shorter.
  :gl:`#6523` :gl:`!13127`

- Timeout error on send command in interactive nsupdate mode.
  ``c38deafe10``

  When using `nsupdate` in interactive mode, the `send` command could
  fail with an immediate timeout error. This is now fixed. :gl:`#6544`
  :gl:`!13187`

- Fix fuzzing. ``b810b3568e``

  :gl:`!13176`


