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

import dns.edns
import dns.rcode
import dns.rdatatype

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import SingleResponseHandler
from isctest.asyncserver.matchers import Qname, Qtype

from ..ecs_ans import ClientSubnet, NoSubnetHandler, subnet_text, txt


class RefuseOptionHandler(SingleResponseHandler):
    """
    Refuse a query that has a client subnet option, as a server that does
    not accept the option does.
    """

    matcher = (
        Qname("picky.ecs-misbehaviors.test.")
        & Qtype(dns.rdatatype.TXT)
        & ClientSubnet()
    )
    rcode = dns.rcode.REFUSED


class OmitOptionHandler(ResponseHandler):
    """
    Answer without the client subnet option of the query, as a server that
    does not know the option does.  The answer also tells the transport of
    the query.
    """

    matcher = (
        Qname(
            "silent.ecs-misbehaviors.test.",
            "silent-anonymous.ecs-misbehaviors.test.",
        )
        & Qtype(dns.rdatatype.TXT)
        & ClientSubnet()
    )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        query_option = self.matcher.of(ClientSubnet).matched_option
        text = f"{subnet_text(query_option)} over {qctx.protocol.name}"
        qctx.prepare_new_response(with_zone_data=False)
        qctx.response.answer.append(txt(qctx.qname, text))
        yield DnsResponseSend(qctx.response)


class MismatchedOptionHandler(ResponseHandler):
    """
    Answer with the client subnet option of another network than that of
    the query.
    """

    matcher = (
        Qname("other-subnet.ecs-misbehaviors.test.")
        & Qtype(dns.rdatatype.TXT)
        & ClientSubnet()
    )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        query_option = self.matcher.of(ClientSubnet).matched_option
        response_option = dns.edns.ECSOption(
            "203.0.113.0", query_option.srclen, query_option.srclen
        )
        qctx.prepare_new_response(with_zone_data=False)
        qctx.response.answer.append(txt(qctx.qname, subnet_text(query_option)))
        qctx.add_edns_options(response_option)
        yield DnsResponseSend(qctx.response)


class UnsolicitedOptionHandler(ResponseHandler):
    """
    Answer a query that has no client subnet option with a response that
    has one.
    """

    matcher = (
        Qname("unsolicited.plain-misbehaviors.test.")
        & Qtype(dns.rdatatype.TXT)
        & ~ClientSubnet()
    )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)
        qctx.response.answer.append(txt(qctx.qname, "none"))
        qctx.add_edns_options(dns.edns.ECSOption("192.0.2.0", 24, 24))
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        RefuseOptionHandler(),
        OmitOptionHandler(),
        MismatchedOptionHandler(),
        UnsolicitedOptionHandler(),
    )
    server.install_response_handlers(NoSubnetHandler())
    server.run()


if __name__ == "__main__":
    main()
