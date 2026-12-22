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
import dns.zone

from isctest.zone import Nsec3Params


def rrset(
    owner: dns.name.Name | str,
    rtype: dns.rdatatype.RdataType,
    rdata: str | dns.rdata.Rdata,
    ttl: int = 300,
) -> dns.rrset.RRset:
    if isinstance(rdata, dns.rdata.Rdata):
        return dns.rrset.from_rdata(owner, ttl, rdata)
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rtype, rdata)


def minimal_covering_nsec3(
    name: dns.name.Name, zone: dns.zone.Zone, opt_out: bool = False
) -> dns.rrset.RRset:
    assert zone.origin
    nsec3 = Nsec3Params.from_zone(zone)
    return rrset(
        nsec3.owner(name, origin=zone.origin, offset=-1),
        dns.rdatatype.NSEC3,
        nsec3.rdata(
            next_name=name,
            types=[dns.rdatatype.TXT, dns.rdatatype.RRSIG],
            offset=+1,
            optout=opt_out,
        ),
    )
