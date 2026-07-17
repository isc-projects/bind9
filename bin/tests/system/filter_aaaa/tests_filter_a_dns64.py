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

import pytest

import isctest

pytestmark = pytest.mark.extra_artifacts(
    [
        "ns*/trusted.conf",
        "ns1/K*",
        "ns1/dsset-*",
        "ns1/*.signed",
        "ns1/signer.err",
        "ns4/K*",
        "ns4/dsset-*",
        "ns4/*.signed",
        "ns4/signer.err",
    ]
)


def bootstrap():
    return {
        "filtertype": "a",
    }


def test_dns64_filter_a_reentry():
    msg = isctest.query.create("nodata.test.", "aaaa", dnssec=False)
    res = isctest.query.tcp(msg, "10.53.0.5", attempts=1)
    isctest.check.noerror(res)
    answer = res.get_rrset(res.answer, "nodata.test.", "in", "aaaa")
    assert answer is not None, res
    assert answer[0].address == "64:ff9b::c000:201"
