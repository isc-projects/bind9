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

import pytest

from filters.common import ARTIFACTS

import isctest

pytestmark = pytest.mark.extra_artifacts(ARTIFACTS)


def bootstrap():
    return {
        "family": "v4",
        "filtertype": "a",
    }


def test_dns64_filter_a_reentry(ns5):
    msg = isctest.query.create("nodata.test.", "aaaa", dnssec=False)
    with ns5.watch_log_from_here() as watcher:
        res = isctest.query.tcp(msg, ns5.ip, attempts=1)

        # ans6 holds the A answer back until the NODATA has expired from the
        # cache, so filter-a has to query AAAA again; without that, the bug
        # is not exercised at all
        watcher.wait_for_sequence(
            [
                Re(r"fetch: nodata\.test/AAAA$"),
                Re(r"fetch: nodata\.test/A$"),
                Re(r"fetch: nodata\.test/AAAA$"),
            ]
        )

    isctest.check.noerror(res)
    answer = res.get_rrset(res.answer, "nodata.test.", "in", "aaaa")
    assert answer is not None, res
    assert answer[0].address == "64:ff9b::c000:201"


# filter-a looks up AAAA for a client's A query; DNS64 must not take the
# answer to that lookup, a NODATA or an RRset of excluded addresses, for an
# answer to a client's AAAA query and synthesize AAAA records
@pytest.mark.parametrize(
    "label, a_addresses",
    [
        pytest.param("no-aaaa", ["192.0.2.1"], id="no-aaaa"),
        pytest.param("excluded-aaaa", [], id="excluded-aaaa"),
    ],
)
def test_dns64_filter_a_query_a(label, a_addresses, ns5):
    qname = f"{label}.test."
    msg = isctest.query.create(qname, "a", dnssec=False)
    with ns5.watch_log_from_here() as watcher:
        res = isctest.query.tcp(msg, ns5.ip, attempts=1)

        watcher.wait_for_sequence(
            [
                Re(rf"fetch: {label}\.test/A$"),
                Re(rf"fetch: {label}\.test/AAAA$"),
            ]
        )

    isctest.check.noerror(res)
    assert res.get_rrset(res.answer, qname, "in", "aaaa") is None, res
    a_rrset = res.get_rrset(res.answer, qname, "in", "a")
    assert [rdata.address for rdata in a_rrset or []] == a_addresses, res
