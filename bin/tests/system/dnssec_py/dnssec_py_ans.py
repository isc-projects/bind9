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

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    rdata: str | dns.rdata.Rdata,
    ttl: int = 300,
) -> dns.rrset.RRset:
    if isinstance(rdata, dns.rdata.Rdata):
        return dns.rrset.from_rdata(owner, ttl, rdata)
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


def expand_wildcard(
    wildcard_rrset: dns.rrset.RRset, qname: dns.name.Name
) -> dns.rrset.RRset:
    expanded_rrset = wildcard_rrset.copy()
    expanded_rrset.name = qname
    return expanded_rrset
