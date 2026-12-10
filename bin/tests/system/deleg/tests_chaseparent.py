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
A recursive DELEG query for a delegation in a local zone.

ns3 is primary for example and recurses for its clients; the zone
delegates child.sub.example to ns2 (sub.example is empty non-terminal).
"""

import pytest

from isctest.template import NS2, NS3, zones
from isctest.zone import Zone

import isctest

DELEG = 61440


def bootstrap():
    cse = Zone("child.sub.example.", NS2)

    e = Zone("example.", NS3)
    e.delegations = [cse]
    e.configure()

    return {
        "trust_anchors": [],
        "zones": zones([e, cse]),
    }


@pytest.mark.requires_zones_loaded("ns3")
def test_deleg_chaseparent(ns3):
    # No DE flag, so the authoritative zone (which uses NS only) does
    # not find a DELEG. But since ns3 is authoritative, the hints and
    # cache are not used. As a result, `dns_view_bestzonecut()` does
    # not return a delegset in a resolver context. This is expected
    # by the resolver and it does not crash. (Checked during the test
    # teardown phase.)
    msg = isctest.query.create("child.sub.example.", DELEG, deleg=False)
    res = isctest.query.tcp(msg, ns3.ip)
    isctest.check.servfail(res)
