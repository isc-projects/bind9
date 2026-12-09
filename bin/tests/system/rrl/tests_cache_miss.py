# Copyright (C) Internet Systems Consortium, Inc. ("ISC")
#
# SPDX-License-Identifier: MPL-2.0
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, you can obtain one at https://mozilla.org/MPL/2.0/.
#
# See the COPYRIGHT file distributed with this work for additional
# information regarding copyright ownership.

import dns.name

import isctest


def test_rrl_recursive_answer_after_cache_miss(ns5):
    qname = dns.name.from_text("cache-miss.ent.flushed.")
    query = isctest.query.create(qname, "A", dnssec=False)

    response = isctest.query.udp(query, ns5.ip)
    isctest.check.noerror(response)
    isctest.check.notcflag(response)

    # Exhaust the QNAME/A response bucket with cache hits.  The first one
    # still gets a full answer if a new second has started since the answer
    # above.
    response = isctest.query.udp(query, ns5.ip)
    isctest.check.noerror(response)
    for _ in range(10):
        response = isctest.query.udp(query, ns5.ip)
        isctest.check.noerror(response)
        isctest.check.tcflag(response)

    # Leave the cache with a name above QNAME but no NS RRset at or above it.
    # A cache miss in that state must not count as the RRL check for the
    # answer that recursion produces.
    zone = qname.parent().parent()
    for name in [qname, zone]:
        ns5.rndc(f"flushname {name}")

    with ns5.watch_log_from_here() as watcher:
        response = isctest.query.udp(query, ns5.ip)
        watcher.wait_for_line(f"fetch: {qname.to_text(omit_final_dot=True)}/A")
    isctest.check.tcflag(response)
