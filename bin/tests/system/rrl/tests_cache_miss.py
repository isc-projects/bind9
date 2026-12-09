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

import dns.flags
import pytest

import isctest

QNAME = "cache-miss.a3.tld3."


def query():
    return isctest.query.create(QNAME, "A", dnssec=False)


@pytest.mark.xfail  # isc-projects/bind9#6681
def test_rrl_recursive_answer_after_cache_miss(ns5):
    response = isctest.query.udp(query(), ns5.ip)
    isctest.check.noerror(response)
    assert not response.flags & dns.flags.TC

    # Exhaust the QNAME/A response bucket with cache hits.  The first one
    # still gets a full answer if a new second has started since the answer
    # above.
    response = isctest.query.udp(query(), ns5.ip)
    isctest.check.noerror(response)
    for _ in range(10):
        response = isctest.query.udp(query(), ns5.ip)
        isctest.check.noerror(response)
        assert response.flags & dns.flags.TC

    # Leave the cache with a name above QNAME but no NS RRset at or above it.
    # A cache miss in that state must not count as the RRL check for the
    # answer that recursion produces.
    for name in [QNAME, "tld3."]:
        ns5.rndc(f"flushname {name}")

    response = isctest.query.udp(query(), ns5.ip)
    assert response.flags & dns.flags.TC
