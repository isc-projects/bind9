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

"""
A referral into a zone that is at its fetches-per-zone limit.

ns3 is a resolver with "fetches-per-zone 10".  ans1 is the root server
and delegates example. to ans2, which never answers, so fetches for
names below example. stay counted in that zone until it is at its
limit.  A DS query for example. is then sent to the parent zone's
server, ans1, whose referral to example. also carries a record in its
answer section.  The fetch cannot follow the referral, so the client
must get SERVFAIL.

The limit leaves room for the fetches the resolver starts in the root
zone on its own behalf while it handles the first query (priming, QNAME
minimization).
"""

from re import compile as Re

import socket

import dns.query

import isctest

FETCHES_PER_ZONE = 10  # as in ns3/named.conf.j2


def hold_query(sock, ns3, named_port, name):
    msg = isctest.query.create(name, "A")
    dns.query.send_udp(sock, msg, (ns3.ip, named_port))


def test_referral_with_answer_into_full_zone(ns3, ans2, named_port):
    # One query more than the limit, as the resolver's own lookups in
    # example. may or may not have taken one of the slots; the log tells
    # when the zone is full.
    with socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as sock, ns3.watch_log_from_here() as full:
        # The delegation is cached once ans2 sees the first query; the
        # fetches after it start in example. right away.
        with ans2.watch_log_from_here() as held:
            hold_query(sock, ns3, named_port, "hold0.example.")
            held.wait_for_line(Re(r"Received hold0\.example/IN/A "))
        for i in range(1, FETCHES_PER_ZONE + 1):
            hold_query(sock, ns3, named_port, f"hold{i}.example.")
        full.wait_for_line(Re(r"too many simultaneous fetches for example "))

    # TCP, so that a resolver that died is noticed at once.
    msg = isctest.query.create("example.", "DS")
    res = isctest.query.tcp(msg, ns3.ip)
    isctest.check.servfail(res)
