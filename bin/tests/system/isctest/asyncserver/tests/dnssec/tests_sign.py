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
Signatures made by QueryContext.sign()
"""

import dns.dnssec
import dns.message
import dns.name
import dns.rdatatype
import pytest

from isctest.template import ANS3

import isctest

pytestmark = [pytest.mark.asyncserver_test, isctest.mark.with_ecdsa_deterministic]

ZONE = "sign.test."
CHILD = f"child.{ZONE}"


def bootstrap():
    zone = isctest.zone.Zone(ZONE, ANS3, signed=True)
    zone.configure()
    return {}


def query(qname: str, qtype: dns.rdatatype.RdataType) -> dns.message.Message:
    msg = isctest.query.create(qname, qtype, rd=False)
    return isctest.query.tcp(msg, ANS3.ip, timeout=3, attempts=1)


@pytest.mark.parametrize(
    "qname, signer",
    [
        (f"default.{CHILD}", ZONE),
        (f"signer.{CHILD}", CHILD),
    ],
)
def test_signature_names_the_signer_and_verifies_with_the_zone_key(qname, signer):
    res = query(qname, dns.rdatatype.TXT)
    isctest.check.noerror(res)
    txt_rrset, txt_rrsig = res.answer
    signer_name = dns.name.from_text(signer)
    assert txt_rrsig[0].signer == signer_name

    (dnskey_rrset,) = (
        rrset
        for rrset in query(ZONE, dns.rdatatype.DNSKEY).answer
        if rrset.rdtype == dns.rdatatype.DNSKEY
    )
    dns.dnssec.validate(txt_rrset, txt_rrsig, {signer_name: dnskey_rrset})
