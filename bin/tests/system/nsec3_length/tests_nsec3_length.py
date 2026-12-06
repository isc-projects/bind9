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

import dns.rdatatype

import isctest

pytestmark = isctest.mark.with_ecdsa_deterministic


def bootstrap():
    zone = isctest.zone.Zone("evil.test.", isctest.template.ANS1, signed=True)
    zone.configure(csk=True, nsec3=isctest.zone.Nsec3Params(optout=True))

    return {"trust_anchors": zone.trust_anchors()}


def test_nsec3_invalid_length(ns2):
    """
    Reproducer for #5749: an NSEC3 whose next hash is longer than a hash
    can be must not make the validator read past its buffer.

    Without the fix, only an ASAN build fails this test.
    """
    res = isctest.query.tcp(
        isctest.query.create("xxx.evil.test", dns.rdatatype.A), ns2.ip, attempts=1
    )
    isctest.check.servfail(res)
