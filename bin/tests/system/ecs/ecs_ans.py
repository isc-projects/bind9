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
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.matchers import Matcher, Qtype


def rrset(
    owner: str | dns.name.Name,
    rdtype: dns.rdatatype.RdataType,
    rdata: str,
    ttl: int = 300,
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


def txt(owner: str | dns.name.Name, text: str, ttl: int = 300) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.TXT, f'"{text}"', ttl)


def subnet_text(option: dns.edns.ECSOption) -> str:
    """
    The client subnet of `option`, as "192.0.2.0/24".
    """
    return f"{option.address}/{option.srclen}"


class ClientSubnet(Matcher):
    """
    Match queries with a client subnet option, of the given address family
    when there is one.

    The option is kept in `matched_option` for the handler to read.
    """

    IPV4 = 1

    def __init__(self, family: int | None = None) -> None:
        self._family = family
        self._matched_option: dns.edns.ECSOption | None = None

    @property
    def matched_option(self) -> dns.edns.ECSOption:
        assert self._matched_option is not None, f"{self} has not matched yet"
        return self._matched_option

    def match(self, qctx: QueryContext) -> bool:
        for option in qctx.query.get_options(dns.edns.OptionType.ECS):
            assert isinstance(option, dns.edns.ECSOption)
            if self._family is None or option.family == self._family:
                self._matched_option = option
                return True
        return False

    def __str__(self) -> str:
        if self._family is None:
            return "with a client subnet option"
        return f"with a client subnet option of address family {self._family}"


class NoSubnetHandler(ResponseHandler):
    """
    Tell that the query had no client subnet option.
    """

    matcher = Qtype(dns.rdatatype.TXT) & ~ClientSubnet()

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)
        qctx.response.answer.append(txt(qctx.qname, "none"))
        yield DnsResponseSend(qctx.response)
