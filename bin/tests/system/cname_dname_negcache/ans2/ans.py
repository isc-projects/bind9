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

import asyncio

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import (
    AsyncDnsServer,
    QueryContext,
    ResponseAction,
    ResponseHandler,
)
from isctest.asyncserver.handlers import ResponseHandlerWrapper, SingleResponseHandler
from isctest.asyncserver.matchers import Qname, Qtype
from isctest.template import ANS2


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    rdata: str,
    ttl: int = 300,
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


def ns(owner: str | dns.name.Name, target: str | dns.name.Name) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.NS, f"{target}")


def soa(owner: str | dns.name.Name) -> dns.rrset.RRset:
    return rrset(
        owner,
        dns.rdatatype.SOA,
        "ns.test. op.ns.test. 2081509183 86400 3600 3600000 300",
    )


def dname(owner: str | dns.name.Name, target: str | dns.name.Name) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.DNAME, f"{target}")


def cname(owner: str | dns.name.Name, target: str | dns.name.Name) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.CNAME, f"{target}")


class UntilPositiveSent(ResponseHandlerWrapper):
    """
    Hold the responses of the wrapped handler until the positive answer has
    been sent.
    """

    def __init__(self, inner: ResponseHandler, positive_sent: asyncio.Event) -> None:
        super().__init__(inner)
        self._positive_sent = positive_sent

    async def _on_query_received(self, qctx: QueryContext) -> None:
        await self._positive_sent.wait()


class SignalsPositiveSent(ResponseHandlerWrapper):
    """
    Set the event the negative answer waits for when the response of the
    wrapped handler is sent.
    """

    def __init__(self, inner: ResponseHandler, positive_sent: asyncio.Event) -> None:
        super().__init__(inner)
        self._positive_sent = positive_sent

    def _modify_response(
        self, qctx: QueryContext, response_action: ResponseAction
    ) -> None:
        self._positive_sent.set()


class FooTestNsHandler(SingleResponseHandler):
    matcher = Qname("foo.test.") & Qtype(dns.rdatatype.NS)
    answer = [ns(matcher.of(Qname).qname, f"ns.{matcher.of(Qname).qname}")]
    additional = [rrset(f"ns.{matcher.of(Qname).qname}", dns.rdatatype.A, ANS2.ip)]


class DnameNegHandler(SingleResponseHandler):
    matcher = Qname("foo.test.") & Qtype(dns.rdatatype.DNAME)
    authority = [soa(matcher.of(Qname).qname)]
    # Wait for the positive answer to get cached.
    delay = 0.1


class DnamePosHandler(SingleResponseHandler):
    matcher = Qname("a.foo.test.") & Qtype(dns.rdatatype.A)
    answer = [
        dname(matcher.of(Qname).qname.parent(), "bar.test."),
        cname(matcher.of(Qname).qname, "a.bar.test."),
    ]


class CnameNegHandler(SingleResponseHandler):
    matcher = Qname("cname.foo.test.") & Qtype(dns.rdatatype.CNAME)
    authority = [soa(matcher.of(Qname).qname)]
    # Wait for the positive answer to get cached.
    delay = 0.1


class CnamePosHandler(SingleResponseHandler):
    matcher = Qname("cname.foo.test.") & Qtype(dns.rdatatype.A)
    answer = [cname(matcher.of(Qname).qname, matcher.of(Qname).qname)]


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    dname_positive_sent = asyncio.Event()
    cname_positive_sent = asyncio.Event()
    server.install_response_handlers(
        FooTestNsHandler(),
        UntilPositiveSent(DnameNegHandler(), dname_positive_sent),
        SignalsPositiveSent(DnamePosHandler(), dname_positive_sent),
        UntilPositiveSent(CnameNegHandler(), cname_positive_sent),
        SignalsPositiveSent(CnamePosHandler(), cname_positive_sent),
    )
    server.run()


if __name__ == "__main__":
    main()
