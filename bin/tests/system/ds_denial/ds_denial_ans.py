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

from collections.abc import Iterable

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.zone import Nsec3Params


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    rdata: str | dns.rdata.Rdata,
    ttl: int = 300,
) -> dns.rrset.RRset:
    if isinstance(rdata, dns.rdata.Rdata):
        return dns.rrset.from_rdata(owner, ttl, rdata)
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


def a(owner: str | dns.name.Name, address: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.A, address)


def nsec3(
    name: dns.name.Name,
    origin: dns.name.Name,
    params: Nsec3Params,
    types: Iterable[dns.rdatatype.RdataType] = (dns.rdatatype.NS,),
) -> dns.rrset.RRset:
    return rrset(
        params.owner(name, origin=origin),
        dns.rdatatype.NSEC3,
        params.rdata(next_name=name, types=types),
    )
