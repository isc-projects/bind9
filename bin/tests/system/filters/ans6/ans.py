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

from collections.abc import AsyncGenerator

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import IgnoreAllQueries, SingleResponseHandler
from isctest.asyncserver.matchers import FirstN, Once, Qname, Qtype

DNS64_TRIGGER = "nodata.test."
NO_AAAA = "no-aaaa.test."
EXCLUDED_AAAA = "excluded-aaaa.test."


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    *rdata: str,
    ttl: int = 60,
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, *rdata)


def soa() -> dns.rrset.RRset:
    return rrset(
        "test.", dns.rdatatype.SOA, "ns.test. hostmaster.test. 1 2 3 4 1", ttl=1
    )


def a(owner: str | dns.name.Name, address: str = "192.0.2.1") -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.A, address)


def aaaa(owner: str | dns.name.Name, address: str = "2001:db8::1") -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.AAAA, address)


class IgnoreFirstTwoAHandler(IgnoreAllQueries):
    """
    Leave the resolver's first two A queries for DNS64_TRIGGER unanswered, so
    that the A answer arrives after the one-second NODATA has expired.  This
    relies on named waiting at least 1.2 seconds for an answer from a
    forwarder before it retries: its third A query comes at least 2.4 seconds
    after the NODATA.  The reentry test fails if the NODATA has not expired
    by then.

    Delaying the A answer instead does not work: named discards an answer
    that arrives after it has given up on the query.
    """

    matcher = FirstN(2, Qname(DNS64_TRIGGER) & Qtype(dns.rdatatype.A))


class NodataOnceHandler(SingleResponseHandler):
    """
    Answer only the first AAAA query for DNS64_TRIGGER, with NODATA, so the
    DNS64 resolver looks up an A record.  If the NODATA expires from the cache
    before the A answer arrives, filter-a re-enters and re-queries AAAA
    (answered by AaaaHandler), triggering the reentry bug.
    """

    matcher = Once(Qname(DNS64_TRIGGER) & Qtype(dns.rdatatype.AAAA))
    authority = [soa()]


class AHandler(ResponseHandler):
    """
    Answer the A query of either case: the one the DNS64 resolver makes after
    the NODATA to a client's AAAA query, and a client's own A query, for the
    names whose AAAA filter-a then looks up on its own.
    """

    matcher = Qname(DNS64_TRIGGER, NO_AAAA, EXCLUDED_AAAA) & Qtype(dns.rdatatype.A)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.response.answer.append(a(qctx.qname))
        yield DnsResponseSend(qctx.response)


class AaaaHandler(SingleResponseHandler):
    matcher = Qname(DNS64_TRIGGER) & Qtype(dns.rdatatype.AAAA)
    answer = [aaaa(matcher.of(Qname).qname)]


class AaaaNodataHandler(SingleResponseHandler):
    """
    Answer filter-a's AAAA query with a NODATA, which DNS64 would take for a
    reason to synthesize AAAA records if the client had asked for AAAA.
    """

    matcher = Qname(NO_AAAA) & Qtype(dns.rdatatype.AAAA)
    authority = [soa()]


class AaaaExcludedHandler(SingleResponseHandler):
    """
    Answer filter-a's AAAA query with an address the resolver's dns64
    excludes, the other reason for DNS64 to synthesize AAAA records.
    """

    matcher = Qname(EXCLUDED_AAAA) & Qtype(dns.rdatatype.AAAA)
    answer = [aaaa(matcher.of(Qname).qname, "::1")]


class FallbackHandler(SingleResponseHandler):
    rcode = dns.rcode.NXDOMAIN
    authority = [soa()]


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        IgnoreFirstTwoAHandler(),
        NodataOnceHandler(),
    )
    server.install_response_handlers(
        AHandler(),
        AaaaHandler(),
        AaaaNodataHandler(),
        AaaaExcludedHandler(),
    )
    server.install_response_handlers(FallbackHandler())
    server.run()


if __name__ == "__main__":
    main()
