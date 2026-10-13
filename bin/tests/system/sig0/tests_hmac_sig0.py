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

import base64

import dns.flags
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

import isctest


def make_sig0_query(qname_str, key_name_str, truncate_sig):
    root = dns.name.from_text(".")
    qname = dns.name.from_text(qname_str)
    query = dns.message.make_query(qname, dns.rdatatype.A)
    query.flags |= dns.flags.RD

    # Constants so that they don't affect the signature
    query.id = 1234
    key_tag = 11622
    expiration = 0x7FFFFFFF
    inception = 0
    # Precalculated HMAC
    signature = bytes.fromhex(
        "c5bc8e6b21adca9245d1c9e03324ff30d9fb2ef095e9212ea386161a19f5d413"
    )
    if truncate_sig:
        signature = signature[0:1]

    # SIG(0) covers the whole message: type NONE, labels 0, TTL 0;
    # algorithm 163 is HMAC-SHA256
    sig_rr = dns.rdata.from_text(
        dns.rdataclass.ANY,
        dns.rdatatype.SIG,
        f"NONE 163 0 0 {expiration} {inception} {key_tag} {key_name_str} "
        + base64.b64encode(signature).decode(),
    )
    sig_rrset = dns.rrset.from_rdata(root, 0, sig_rr)
    query.additional.append(sig_rrset)

    return query


# GL#6120: SIG(0) should not support HMAC, and even if it does, truncated
# signatures should not be accepted
def test_sig0_hmac():
    query_full = make_sig0_query("test.example2.", "sig0.example2.", False)
    res = isctest.query.tcp(query_full, "10.53.0.1")
    isctest.check.servfail(res)

    query_truncared = make_sig0_query("test.example2.", "sig0.example2.", True)
    res = isctest.query.tcp(query_truncared, "10.53.0.1")
    isctest.check.servfail(res)
