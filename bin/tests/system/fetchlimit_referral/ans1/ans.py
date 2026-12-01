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
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer
from isctest.asyncserver.handlers import SingleResponseHandler
from isctest.asyncserver.matchers import Qname, Qtype
from isctest.template import ANS2


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    rdata: str,
    ttl: int = 300,
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


def ns(owner: str | dns.name.Name, target: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.NS, target)


def a(owner: str | dns.name.Name, address: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.A, address)


class ReferralWithAnswerHandler(SingleResponseHandler):
    """
    The referral with an unrelated record in the ANSWER section, which the
    resolver processes as an answer that may be a delegation rather than as a
    plain referral.
    """

    matcher = Qname("example.") & Qtype(dns.rdatatype.DS)
    rcode = dns.rcode.NOERROR
    answer = [a("unrelated.", "192.0.2.1")]
    authority = [ns(matcher.of(Qname).qname, f"ns.{matcher.of(Qname).qname}")]
    additional = [a(f"ns.{matcher.of(Qname).qname}", ANS2.ip)]


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handlers(ReferralWithAnswerHandler())
    server.run()


if __name__ == "__main__":
    main()
