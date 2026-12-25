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

import abc

import dns.edns
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import (
    AsyncDnsServer,
    QueryContext,
    ResponseAction,
    ResponseHandler,
)
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import ResponseHandlerWrapper
from isctest.asyncserver.matchers import Domain, LabelPredicate, Qname, Qtype

from ..ecs_ans import ClientSubnet, NoSubnetHandler, rrset, subnet_text, txt


def a(owner: str | dns.name.Name, address: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.A, address)


def cname(owner: str | dns.name.Name, target: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.CNAME, target)


def echo_subnet_option(option: dns.edns.ECSOption, scope: int) -> dns.edns.ECSOption:
    """
    The client subnet option for the response to a query with `option`,
    when the answer is valid for the first `scope` bits of the address.
    """
    return dns.edns.ECSOption(option.address, option.srclen, scope)


class ScopeLabel(LabelPredicate):
    """
    Match queries whose second label from the left is a scope prefix
    length, as "24" in "anonymous.24.scope.ecs.test.".
    """

    def __init__(self) -> None:
        super().__init__(1, bytes.isdigit, "is a scope prefix length")


class SubnetAnswerHandler(ResponseHandler, abc.ABC):
    """
    Answer a query that has a client subnet option with the record from
    `record()`, and send the option back with the scope prefix length from
    `scope()`; subclasses define both.  The matcher of every subclass must
    include ClientSubnet().
    """

    @abc.abstractmethod
    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        raise NotImplementedError

    @abc.abstractmethod
    def scope(self, qctx: QueryContext) -> int:
        raise NotImplementedError

    @property
    def query_option(self) -> dns.edns.ECSOption:
        return self.matcher.of(ClientSubnet).matched_option

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        response_option = echo_subnet_option(self.query_option, self.scope(qctx))
        qctx.prepare_new_response(with_zone_data=False)
        qctx.response.answer.append(self.record(qctx))
        qctx.add_edns_options(response_option)
        yield DnsResponseSend(qctx.response)


class ScopedSubnetHandler(SubnetAnswerHandler):
    """
    "<label>.<scope>.scope.ecs.test.": tell the client subnet of the query,
    in an answer whose scope prefix length is <scope>.
    """

    matcher = (
        Domain("scope.ecs.test.")
        & ScopeLabel()
        & Qtype(dns.rdatatype.TXT)
        & ClientSubnet()
    )

    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        return txt(qctx.qname, subnet_text(self.query_option))

    def scope(self, qctx: QueryContext) -> int:
        return int(self.matcher.of(ScopeLabel).matched_label)


class ScopedAliasHandler(SubnetAnswerHandler):
    """
    "<label>.<scope>.alias.ecs.test.": answer with an alias whose scope
    prefix length is <scope>.  The target has a scope prefix length of 16.
    """

    matcher = (
        Domain("alias.ecs.test.")
        & ScopeLabel()
        & Qtype(dns.rdatatype.TXT)
        & ClientSubnet()
    )

    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        return cname(qctx.qname, "target.16.scope.ecs.test.")

    def scope(self, qctx: QueryContext) -> int:
        return int(self.matcher.of(ScopeLabel).matched_label)


class SignAnswers(ResponseHandlerWrapper):
    """
    Sign the one RRset in the ANSWER section of the responses of the wrapped
    handler, with the key of the zone of the query.
    """

    def _modify_response(
        self, qctx: QueryContext, response_action: ResponseAction
    ) -> None:
        assert isinstance(
            response_action, DnsResponseSend
        ), "SignAnswers can only wrap handlers that yield DnsResponseSend"
        (answer,) = response_action.response.answer
        response_action.response.answer.append(qctx.sign(answer))


class SecureSubnetHandler(SubnetAnswerHandler):
    """
    Tell the client subnet of a query for a name in the signed zone
    "secure.test.", in an answer for that subnet only.  SignAnswers() adds
    the signatures.
    """

    matcher = Domain("secure.test.") & Qtype(dns.rdatatype.TXT) & ClientSubnet()

    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        return txt(qctx.qname, subnet_text(self.query_option))

    def scope(self, qctx: QueryContext) -> int:
        return self.query_option.srclen


class ShortLivedSubnetHandler(SubnetAnswerHandler):
    """
    Tell the client subnet of a query for "short-lived.ecs.test.", in an
    answer for that subnet only that a cache can keep for 3 seconds.
    """

    matcher = Qname("short-lived.ecs.test.") & Qtype(dns.rdatatype.TXT) & ClientSubnet()

    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        return txt(qctx.qname, subnet_text(self.query_option), ttl=3)

    def scope(self, qctx: QueryContext) -> int:
        return self.query_option.srclen


class SubnetHandler(SubnetAnswerHandler):
    """
    Tell the client subnet of the query, in an answer for that subnet only.
    """

    matcher = Qtype(dns.rdatatype.TXT) & ClientSubnet()

    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        return txt(qctx.qname, subnet_text(self.query_option))

    def scope(self, qctx: QueryContext) -> int:
        return self.query_option.srclen


class SubnetAddressHandler(SubnetAnswerHandler):
    """
    Answer an A query with the address of its IPv4 client subnet, for that
    subnet only.
    """

    matcher = Qtype(dns.rdatatype.A) & ClientSubnet(ClientSubnet.IPV4)

    def record(self, qctx: QueryContext) -> dns.rrset.RRset:
        return a(qctx.qname, self.query_option.address)

    def scope(self, qctx: QueryContext) -> int:
        return self.query_option.srclen


class ZoneDataForSubnetHandler(ResponseHandler):
    """
    Answer from the zone data, for the client subnet of the query only.
    """

    matcher = ClientSubnet()

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        query_option = self.matcher.of(ClientSubnet).matched_option
        response_option = echo_subnet_option(query_option, query_option.srclen)
        qctx.add_edns_options(response_option)
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        ScopedSubnetHandler(),
        ScopedAliasHandler(),
        SignAnswers(SecureSubnetHandler()),
        ShortLivedSubnetHandler(),
    )
    server.install_response_handlers(
        SubnetHandler(),
        NoSubnetHandler(),
        SubnetAddressHandler(),
    )
    server.install_response_handlers(ZoneDataForSubnetHandler())
    server.run()


if __name__ == "__main__":
    main()
