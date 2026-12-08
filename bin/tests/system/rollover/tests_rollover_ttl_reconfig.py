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

import copy
import shutil

import pytest

from isctest.util import param
from rollover.common import CDSS, DEFAULT_CONFIG, DURATION, ROLLOVER_MARK, TIMEDELTA

import isctest

pytestmark = ROLLOVER_MARK


def bootstrap():
    data = {
        "testconf": "ttl",
        "trust_anchors": [],
    }

    shutil.copyfile("ns3/template.db.in", "ns3/longer-ttl.db")
    shutil.copyfile("ns3/template.db.in", "ns3/shorter-ttl.db")

    return data


@pytest.fixture(scope="module", autouse=True)
def after_servers_start(ns3, templates):
    isctest.kasp.wait_keymgr_done(ns3, "shorter-ttl.kasp")
    isctest.kasp.wait_keymgr_done(ns3, "longer-ttl.kasp")

    templates.render("ns3/named-ttl.conf", {"change_ttl": True})
    ns3.reconfigure()


@pytest.mark.parametrize(
    "zone, policy, ttl",
    [
        param("shorter-ttl", "short-ttl", "PT1H"),
        param("longer-ttl", "long-ttl", "P1D"),
    ],
)
def test_ttl_reconfig(zone, policy, ttl, ns3, default_algorithm):
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["dnskey-ttl"] = TIMEDELTA[ttl]

    isctest.kasp.wait_keymgr_done(ns3, f"{zone}.kasp", reconfig=True)

    step = {
        "zone": f"{zone}.kasp",
        "cdss": CDSS,
        "keyprops": [
            f"csk {DURATION['P6M']} {default_algorithm.number} {default_algorithm.bits} goal:omnipresent dnskey:rumoured krrsig:rumoured zrrsig:rumoured ds:hidden sep",
        ],
        "nextev": None,
    }
    isctest.kasp.check_rollover_step(ns3, config, policy, step)

    assert f"zone {zone}.kasp/IN (signed): dsyncfetch" not in ns3.log
