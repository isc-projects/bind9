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

from dns import rcode, rdatatype
from dns.edns import EDECode

import pytest

import isctest
import isctest.mark

pytestmark = pytest.mark.extra_artifacts(
    [
        "*/K*",
        "*/NSEC*",
        "*/dsset-*",
        "*/*.bk",
        "*/*.conf",
        "*/*.db",
        "*/*.id",
        "*/*.jnl",
        "*/*.jbk",
        "*/*.key",
        "*/*.signed",
        "*/settime.out.*",
        "*/trusted.keys",
        "*/*.bad",
        "*/*.next",
        "*/*.stripped",
        "*/*.tmp",
        "*/*.stage?",
        "*/*.patched",
        "*/*.lower",
        "*/*.upper",
        "*/*.unsplit",
        "kasp.conf",
    ]
)


def test_positive_validation_dname_at_apex():
    # an apex DNAME is signed by the DNSKEY living at the DNAME owner
    # name itself; fetching that key must not be mistaken for a
    # non-advancing alias chain (GL #6176)
    msg = isctest.query.create("a.dname-at-apex-nsec3.example", "A")
    res = isctest.query.tcp(msg, "10.53.0.4")
    isctest.check.noerror(res)
    isctest.check.adflag(res)
    answers = {(str(rr.name), rr.rdtype) for rr in res.answer}
    assert ("dname-at-apex-nsec3.example.", rdatatype.DNAME) in answers
    assert ("a.example.", rdatatype.A) in answers


@pytest.mark.parametrize("transport", ["udp", "tcp"])
@pytest.mark.parametrize(
    "use_edns,dnssec", [(False, False), (True, False), (True, True)]
)
def test_rrsig_query_formerr(transport, use_edns, dnssec):
    # Standalone RRSIG queries fail for signed and unsigned names,
    # on authoritative servers and resolvers, with and without EDNS.
    for server in ("10.53.0.3", "10.53.0.4"):
        for qname in ("secure.example", "a.insecure.example"):
            msg = isctest.query.create(qname, "RRSIG", use_edns=use_edns, dnssec=dnssec)
            res = getattr(isctest.query, transport)(
                msg, server, expected_rcode=rcode.FORMERR
            )
            isctest.check.formerr(res)
            isctest.check.empty_answer(res)
            if use_edns:
                isctest.check.ede(res, 30)


def test_any_query_refused():
    # a resolver refuses ANY queries with EDE 21 (Not Supported),
    # with or without DNSSEC requested
    for do in (False, True):
        msg = isctest.query.create("foo.example", "ANY", dnssec=do)
        res = isctest.query.tcp(msg, "10.53.0.4")
        isctest.check.refused(res)
        isctest.check.empty_answer(res)
        isctest.check.ede(res, EDECode.NOT_SUPPORTED)


def test_unknown_algorithms():
    # check that unknown DNSKEY algorithm using a HMAC code point validates as insecure
    msg = isctest.query.create("dnskey-163-unknown.example", "A", dnssec=False)
    res1 = isctest.query.tcp(msg, "10.53.0.3")
    res2 = isctest.query.tcp(msg, "10.53.0.4")
    isctest.check.noerror(res1)
    isctest.check.noerror(res2)
    isctest.check.noadflag(res2)


def test_legacy_dnssec_types_are_signed():
    """
    SIG (24), NXT (30) and KEY (25) records carry a covering RRSIG.

    Per RFC 3755 SIG and NXT are obsolete and treated as opaque zone
    data; KEY remains valid for SIG(0)/TKEY use.  All three are
    ordinary zone data and must be signed like any other RRset.
    """
    for owner, rrtype in [
        ("sigrr.secure.example", "SIG"),
        ("nxtrr.secure.example", "NXT"),
        ("keyrr.secure.example", "KEY"),
    ]:
        expected = rdatatype.from_text(rrtype)
        msg = isctest.query.create(owner, rrtype, cd=True)
        res = isctest.query.tcp(msg, "10.53.0.3")
        isctest.check.noerror(res)
        assert any(
            rr.rdtype == expected for rr in res.answer
        ), f"{rrtype} record missing in answer for {owner}: {res.answer}"
        assert any(
            rr.rdtype == rdatatype.RRSIG and rr.covers == expected for rr in res.answer
        ), f"RRSIG({rrtype}) missing in answer for {owner}: {res.answer}"


def test_ds_keytag_flood(ns4):
    # GL #5349: a securely-delegated zone whose parent DS RRset is flooded
    # with many mismatched DS records (each a unique key tag) must be
    # rejected without unbounded per-DS matching work.  The per-fetch
    # validation quota caps the DS x DNSKEY matching, so the DNSKEY fetch
    # fails with ISC_R_QUOTA and the answer is SERVFAIL.  An unbounded
    # walk would grind through every DS and never hit the quota.
    with ns4.watch_log_from_here() as watcher:
        msg = isctest.query.create("keytrap.example", "SOA")
        res = isctest.query.tcp(msg, "10.53.0.4")
        isctest.check.servfail(res)
        watcher.wait_for_line("quota reached resolving 'keytrap.example/DNSKEY/IN'")


def test_ds_keytag_flood_combinations(ns4):
    # GL #5349: the parent DS RRset here is smaller than the per-fetch
    # validation quota, but the child DNSKEY RRset has several keys, so the
    # DS-by-DNSKEY combination count exceeds the up-front product cap.  The
    # DNSKEY fetch must fail terminally with the validation quota (SERVFAIL,
    # no retry).  Without the product cap the per-DS walk would finish below
    # the quota and never reject the zone; returning ISC_R_RANGE instead of
    # ISC_R_QUOTA would log "out of range" and retry rather than stop here.
    with ns4.watch_log_from_here() as watcher:
        msg = isctest.query.create("keytrap2.example", "SOA")
        res = isctest.query.tcp(msg, "10.53.0.4")
        isctest.check.servfail(res)
        watcher.wait_for_line("quota reached resolving 'keytrap2.example/DNSKEY/IN'")


def test_ds_keytag_flood_ignores_unsupported_ds():
    # GL #5349: unsupported DS algorithms and digest types do not reach
    # DNSKEY matching and therefore must not contribute to its combination
    # cap.  The raw DS-by-DNSKEY count exceeds the cap, but the delegation has
    # one supported DS and must validate successfully.
    msg = isctest.query.create("keytrap3.example", "SOA")
    res = isctest.query.tcp(msg, "10.53.0.4")
    isctest.check.noerror(res)
    isctest.check.adflag(res)


def test_cd_any(ns4):
    ns4.rndc("flush")
    msg = isctest.query.create("a.secure.example", "A")
    isctest.query.tcp(msg, "10.53.0.4")
    msg = isctest.query.create("a.secure.example", "AAAA", cd=1)
    isctest.query.tcp(msg, "10.53.0.4")

    # recursive ANY queries are refused; inspect the cache with
    # non-recursive ones instead
    msg = isctest.query.create("a.secure.example", "ANY", cd=1, rd=False)
    res = isctest.query.tcp(msg, "10.53.0.4")
    isctest.check.rr_count_eq(res.answer, 4)
    isctest.check.noadflag(res)

    msg = isctest.query.create("a.secure.example", "ANY", rd=False)
    res = isctest.query.tcp(msg, "10.53.0.4")
    isctest.check.rr_count_eq(res.answer, 2)
    isctest.check.adflag(res)
