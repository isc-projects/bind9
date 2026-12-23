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

from re import compile as Re

import time

import dns.rrset
import pytest

import isctest

ALIAS = "www.gslb.example."
TARGET = "target.gslb.example."

# ns2 has "prefetch 10 16".
PREFETCH_TRIGGER = 10

pytestmark = pytest.mark.extra_artifacts(
    [
        "ans*/dsset-*",
        "ans*/keys/",
        "ans*/zones/*.db",
        "ans*/zones/*.db.signed",
    ]
)


def bootstrap():
    zone = isctest.zone.Zone("example.", isctest.template.ANS1, signed=True)
    zone.configure(csk=True)
    return {"trust_anchors": zone.trust_anchors()}


def test_cname_prefetch_asks_for_client_qtype(ans3, ns2):
    """
    ans3 answers A queries for www.gslb.example with a CNAME that the zone
    does not hold, with the lowest TTL that ns2 prefetches.  When an A query
    finds the cached CNAME close to its expiry, ns2 must refresh it with an
    A query.  A CNAME query would get NODATA from ans3, and a negative entry
    would take the place of the CNAME in the cache.
    """
    msg = isctest.query.create(ALIAS, "A")
    answer = [
        dns.rrset.from_text(ALIAS, 16, "IN", "CNAME", TARGET),
        dns.rrset.from_text(TARGET, 300, "IN", "A", "192.0.2.1"),
    ]

    res = isctest.query.udp(msg, ns2.ip)
    isctest.check.noerror(res)
    assert res.answer == answer, res

    # Wait until the TTL of the cached CNAME is within the prefetch trigger.
    time.sleep(res.answer[0].ttl - PREFETCH_TRIGGER + 1)

    with ans3.watch_log_from_here() as watcher:
        res = isctest.query.udp(msg, ns2.ip)
        isctest.check.noerror(res)
        assert res.answer == answer, res
        assert 0 < res.answer[0].ttl <= PREFETCH_TRIGGER, res
        prefetch = watcher.wait_for_line(Re(r"Received www\.gslb\.example/IN/(\w+) "))
    assert prefetch.group(1) == "A"
