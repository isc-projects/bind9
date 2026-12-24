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

"""
EDNS Client Subnet (RFC 7871) in a resolver.

ans2 is the authoritative server of "ecs.test.", "plain.test." and the
signed zone "secure.test.".  Its answer to a TXT query tells the client
subnet option of the query, as "192.0.2.0/24", or "none".  A test thus
sees which subnet a resolver sent, and an answer that tells the subnet of
an earlier query came from the cache of the resolver.

ans11 is the authoritative server of "ecs-misbehaviors.test." and
"plain-misbehaviors.test.".  It mishandles the client subnet option in
the ways a resolver has to cope with.

The resolvers ns3 to ns7 have "ecs.test" in 'ecs-zones', and ns3 also
has "ecs-misbehaviors.test".  ns3 and ns4 accept the client subnet
option of the client 10.53.0.8 ('ecs-forward'); the tests use it to make
queries for clients in other networks.  ns3 also sends the queries for
"forward.test." to ans2 as its forwarder, and it answers with stale data
before it refreshes that.  ns7 also has "secure.test" in 'ecs-zones' and
validates the answers for it.  ns10 sends all its queries to ans2 as its
forwarder; it has no 'ecs-zones', and an 'ecs-forward' that permits no
client.  ns9 has no client subnet statement at all.
"""

from re import compile as Re
from re import escape

import time

import dns.edns
import dns.message
import dns.rdatatype
import pytest

from isctest.template import ANS2, ANS11, zones
from isctest.zone import Zone, configure_root

import isctest

FORWARDER = "10.53.0.8"
OTHER_CLIENT = "10.53.0.9"
CLIENT_IN_OTHER_NETWORK = "10.53.1.1"


def bootstrap():
    # The resolvers have these zones in 'ecs-zones'...
    ecs = Zone("ecs.test", ANS2)
    ecs_misbehaviors = Zone("ecs-misbehaviors.test", ANS11)

    # ...and they do not have these.
    plain = Zone("plain.test", ANS2)
    plain_misbehaviors = Zone("plain-misbehaviors.test", ANS11)

    # ns7 has this zone in 'ecs-zones', and its key as a trust anchor.
    secure = Zone("secure.test", ANS2, signed=True)

    delegations = [ecs, ecs_misbehaviors, plain, plain_misbehaviors, secure]
    for zone in delegations:
        zone.configure()
    root = configure_root(delegations, signed=False)

    return {
        "trust_anchors": secure.trust_anchors(),
        "zones": zones([root]),
    }


def subnet(address: str, source: int, scope: int = 0) -> dns.edns.ECSOption:
    return dns.edns.ECSOption(address, source, scope)


def resolve(
    ns,
    qname: str,
    qtype: dns.rdatatype.RdataType = dns.rdatatype.TXT,
    client: str = OTHER_CLIENT,
    option: dns.edns.ECSOption | None = None,
    rd: bool = True,
) -> dns.message.Message:
    """
    Ask the resolver `ns` from the address `client`, with the client
    subnet `option` when there is one.
    """
    query = isctest.query.create(qname, qtype, rd=rd)
    if option is not None:
        query.use_edns(
            edns=0,
            ednsflags=query.ednsflags,
            payload=query.payload,
            options=[option],
        )
    return isctest.query.udp(query, ns.ip, source=client)


def resolve_for(ns, qname: str, option: dns.edns.ECSOption) -> dns.message.Message:
    """
    Ask the resolver `ns` for a TXT record for a client in the subnet of
    `option`.
    """
    return resolve(ns, qname, client=FORWARDER, option=option)


def subnet_at_server(response: dns.message.Message) -> str:
    """
    The client subnet of the query that ans2 or ans11 answered with
    `response`.
    """
    isctest.check.noerror(response)
    texts = [
        rdata.strings[0].decode()
        for rrset in response.answer
        if rrset.rdtype == dns.rdatatype.TXT
        for rdata in rrset
    ]
    assert len(texts) == 1, response
    return texts[0]


def subnet_option(response: dns.message.Message) -> dns.edns.Option:
    """
    The client subnet option of `response`.
    """
    options = response.get_options(dns.edns.OptionType.ECS)
    assert len(options) == 1, response
    return options[0]


def queries_received(ans, qname: str, qtype: str, protocol: str = "") -> int:
    """
    The number of queries that `ans` got, over `protocol` ("UDP" or "TCP")
    only when it is given.
    """
    name = escape(qname.rstrip("."))
    transport = rf" .* \({protocol}\)" if protocol else ""
    return len(
        ans.log.grep(Re(rf"Received {name}/IN/{qtype} .* query from{transport}"))
    )


def test_prefix_of_client_address_is_sent(ns3):
    """
    The server of a domain in 'ecs-zones' gets the first 24 bits of the
    client address.  The client sent no option, thus it gets none.
    """
    response = resolve(ns3, "client.ecs.test.")
    assert subnet_at_server(response) == "10.53.0.0/24"
    assert not response.get_options(dns.edns.OptionType.ECS)


def test_no_option_outside_ecs_zones(ns3):
    response = resolve(ns3, "client.plain.test.")
    assert subnet_at_server(response) == "none"

    response = resolve(ns3, "anonymous.plain.test.", option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "none"


def test_no_option_for_server_of_parent_domain(ns1, ns7):
    """
    ns7 has QNAME minimization off, thus it sends the full query to the
    root server ns1 first.  The root is not in 'ecs-zones'.
    """
    response = resolve(ns7, "client.ecs.test.")
    assert subnet_at_server(response) == "10.53.0.0/24"

    assert Re(r"query: client\.ecs\.test IN TXT ") in ns1.log
    assert Re(r"query: client\.ecs\.test IN TXT .*\[ECS ") not in ns1.log


def test_forwarder_gets_the_option_for_ecs_zones(ns3):
    response = resolve(ns3, "client.ecs.forward.test.")
    assert subnet_at_server(response) == "10.53.0.0/24"

    response = resolve(ns3, "anonymous.ecs.forward.test.", option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"

    response = resolve(ns3, "client.forward.test.")
    assert subnet_at_server(response) == "none"


def test_forwarder_gets_the_option_without_address_outside_ecs_zones(ns3):
    """
    A forwarder that gets no option can take the address of the resolver
    for that of the client.  The request of a client for an answer for
    no subnet thus goes on to a forwarder for each name.
    """
    qname = "anonymous.forward.test."

    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"
    assert subnet_option(response) == subnet("0.0.0.0", 0, 0)


def test_answer_of_forwarder_without_address_is_for_such_queries_only(ns3, ans2):
    """
    Outside 'ecs-zones' a client without the option has no subnet.  It
    does not get the answer to a query that asked for no subnet, but its
    own answer is good for such a query too.
    """
    qname = "anonymous-cached.forward.test."

    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"

    response = resolve(ns3, qname)
    assert subnet_at_server(response) == "none"

    received = queries_received(ans2, qname, "TXT")
    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "none"
    assert queries_received(ans2, qname, "TXT") == received


def test_ecs_forward_alone_turns_the_option_handling_on(ns10):
    """
    ns10 sends no address prefix.  Because 'ecs-forward' is set, it
    refuses the prefix of a client, and it passes the request for no
    subnet on to its forwarder.
    """
    response = resolve(ns10, "client.plain.test.")
    assert subnet_at_server(response) == "none"

    response = resolve(ns10, "refused.plain.test.", option=subnet("192.0.2.0", 24))
    isctest.check.refused(response)

    response = resolve(ns10, "anonymous.plain.test.", option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"


def test_shorter_prefix_for_one_domain(ns3):
    """
    ns3 has 'short.ecs.test bits-v4 16 bits-v6 32' in 'ecs-zones'.
    """
    response = resolve(ns3, "short.ecs.test.")
    assert subnet_at_server(response) == "10.53.0.0/16"

    response = resolve_for(ns3, "short.ecs.test.", subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "192.0.0.0/16"

    response = resolve_for(ns3, "short.ecs.test.", subnet("2001:db8:1:ab12::", 64))
    assert subnet_at_server(response) == "2001:db8::/32"


@pytest.mark.parametrize(
    "qname, option, sent, scope",
    [
        ("host.ecs.test.", subnet("192.0.2.77", 32), "192.0.2.0/24", 24),
        ("half.ecs.test.", subnet("192.0.2.128", 25), "192.0.2.0/24", 24),
        ("wide.ecs.test.", subnet("198.51.0.0", 16), "198.51.0.0/16", 16),
        (
            "ipv6.ecs.test.",
            subnet("2001:db8:1:ab12::", 64),
            "2001:db8:1:ab00::/56",
            56,
        ),
    ],
)
def test_option_of_permitted_client_is_passed_on(ns3, qname, option, sent, scope):
    """
    The option of a client in 'ecs-forward' goes to the server, cut to
    the length in 'ecs-bits'.  The client gets its option back, with the
    scope of the answer.
    """
    response = resolve_for(ns3, qname, option)
    assert subnet_at_server(response) == sent
    assert subnet_option(response) == subnet(option.address, option.srclen, scope)


def test_option_outside_ecs_zones_gets_scope_zero(ns3):
    response = resolve_for(ns3, "forwarded.plain.test.", subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "none"
    assert subnet_option(response) == subnet("192.0.2.0", 24, 0)


def test_option_of_other_client_is_refused(ns3):
    response = resolve(ns3, "refused.ecs.test.", option=subnet("192.0.2.0", 24))
    isctest.check.refused(response)
    isctest.check.ede(response, dns.edns.EDECode.PROHIBITED)


def test_option_of_other_client_is_refused_without_recursion(ns3):
    """
    A query without recursion gets its answer from the cache.  The cache
    has the answer for the subnet of the client, not for the subnet of
    the option, thus such a query is refused too.
    """
    qname = "norecursion.ecs.test."
    assert subnet_at_server(resolve(ns3, qname)) == "10.53.0.0/24"

    response = resolve(ns3, qname, rd=False)
    assert subnet_at_server(response) == "10.53.0.0/24"

    response = resolve(ns3, qname, rd=False, option=subnet("192.0.2.0", 24))
    isctest.check.refused(response)


def test_option_without_address_is_accepted_from_each_client(ns3):
    """
    A source prefix length of 0 asks the resolver not to send the address
    of the client.  It needs no permission.
    """
    response = resolve(ns3, "anonymous.ecs.test.", option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"
    assert subnet_option(response) == subnet("0.0.0.0", 0, 0)


def test_scope_of_answer_to_query_without_address_is_not_used(ns3, ans2):
    """
    ans2 gives the scope 24 to its answer for "*.24.scope.ecs.test.", also
    when the query has no address.  The client asked for no subnet, thus its
    reply has the scope 0, from the server and from the cache alike.
    """
    qname = "anonymous.24.scope.ecs.test."

    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"
    assert subnet_option(response) == subnet("0.0.0.0", 0, 0)

    received = queries_received(ans2, qname, "TXT")
    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"
    assert subnet_option(response) == subnet("0.0.0.0", 0, 0)
    assert queries_received(ans2, qname, "TXT") == received


def test_answer_to_query_without_address_is_for_such_queries_only(ns3):
    """
    ans2 gives the scope 0 to its answer for a query without address.
    That does not make it an answer for all clients (RFC 7871, section
    7.3.1).
    """
    qname = "anonymous-cached.ecs.test."

    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"

    response = resolve(ns3, qname)
    assert subnet_at_server(response) == "10.53.0.0/24"

    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0"


def test_answer_is_cached_for_its_scope(ns3):
    qname = "cached.16.scope.ecs.test."

    response = resolve_for(ns3, qname, subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"
    assert subnet_option(response) == subnet("192.0.2.0", 24, 16)

    # A client in the same /16 network gets the cached answer.
    response = resolve_for(ns3, qname, subnet("192.0.99.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"
    assert subnet_option(response) == subnet("192.0.99.0", 24, 16)

    # A client in another network gets an answer of its own.
    response = resolve_for(ns3, qname, subnet("198.51.100.0", 24))
    assert subnet_at_server(response) == "198.51.100.0/24"

    response = resolve(ns3, qname)
    assert subnet_at_server(response) == "10.53.0.0/24"

    # The first answer is still there.
    response = resolve_for(ns3, qname, subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"


def test_answer_with_scope_zero_is_for_all_clients(ns3):
    qname = "cached.0.scope.ecs.test."

    response = resolve_for(ns3, qname, subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"
    assert subnet_option(response) == subnet("192.0.2.0", 24, 0)

    response = resolve_for(ns3, qname, subnet("198.51.100.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"

    response = resolve(ns3, qname)
    assert subnet_at_server(response) == "192.0.2.0/24"


def test_negative_answer_is_for_all_clients(ns3, ans2):
    """
    ans2 gives the scope 24 to its negative answer.  The cache has it for
    all clients, thus the reply has the scope 0, from the server and from
    the cache alike.
    """
    qname = "missing.ecs.test."

    def resolve_missing(address: str) -> None:
        response = resolve(
            ns3,
            qname,
            dns.rdatatype.AAAA,
            client=FORWARDER,
            option=subnet(address, 24),
        )
        isctest.check.nxdomain(response)
        assert subnet_option(response) == subnet(address, 24, 0)

    resolve_missing("192.0.2.0")
    received = queries_received(ans2, qname, "AAAA")
    assert received > 0

    resolve_missing("198.51.100.0")
    assert queries_received(ans2, qname, "AAAA") == received


@pytest.mark.parametrize(
    "qname, scope",
    [
        ("chain.24.alias.ecs.test.", 24),
        ("chain.8.alias.ecs.test.", 16),
    ],
)
def test_scope_of_alias_chain_is_the_longest(ns3, qname, scope):
    """
    ans2 answers with an alias that has the scope in its name; the target
    of the alias has the scope 16.
    """
    response = resolve_for(ns3, qname, subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"
    assert subnet_option(response) == subnet("192.0.2.0", 24, scope)


def test_query_is_sent_again_without_option_after_refused(ns3, ans11):
    """
    ans11 refuses the queries for "picky.ecs-misbehaviors.test." that have
    the option.  Its answer to the query without the option is for all
    clients, so the resolver does not take it from UDP.
    """
    qname = "picky.ecs-misbehaviors.test."

    response = resolve(ns3, qname)
    assert subnet_at_server(response) == "none"
    assert queries_received(ans11, qname, "TXT", "TCP") == 1


def test_query_is_sent_again_over_tcp_when_option_is_missing(ns3, ans11):
    """
    ans11 answers the queries for "silent.ecs-misbehaviors.test." without
    the option.  Such an answer is for all clients, so the resolver does not
    take it from UDP.
    """
    with ns3.watch_log_from_here() as watcher:
        response = resolve(ns3, "silent.ecs-misbehaviors.test.")
        watcher.wait_for_line(
            f"missing expected client subnet option from {ans11.ip}#{ns3.ports.dns}"
        )
    assert subnet_at_server(response) == "10.53.0.0/24 over TCP"


def test_answer_without_option_to_query_without_address_is_taken_from_udp(ns3):
    """
    All the queries that ask for an answer for no subnet share one fetch,
    so the answer of ans11 without the option needs no second query.
    """
    qname = "silent-anonymous.ecs-misbehaviors.test."

    response = resolve(ns3, qname, option=subnet("0.0.0.0", 0))
    assert subnet_at_server(response) == "0.0.0.0/0 over UDP"


def test_option_of_another_subnet_is_an_error(ns3):
    """
    ans11 answers the queries for "other-subnet.ecs-misbehaviors.test."
    with the option of a network that the query did not have.
    """
    response = resolve(ns3, "other-subnet.ecs-misbehaviors.test.")
    isctest.check.servfail(response)


def test_option_that_was_not_asked_for_is_an_error(ns3):
    """
    ans11 adds the option to its answers for
    "unsolicited.plain-misbehaviors.test.".
    """
    response = resolve(ns3, "unsolicited.plain-misbehaviors.test.")
    isctest.check.servfail(response)


def test_option_that_was_not_asked_for_can_be_ignored(ns5):
    """
    ns5 has 'ignore-ecs-opt yes' for ans11.
    """
    response = resolve(ns5, "unsolicited.plain-misbehaviors.test.")
    assert subnet_at_server(response) == "none"


def test_resolver_without_client_subnet_statements_ignores_the_option(ns9):
    """
    ns9 sends no option, it refuses no query because of an option, and it
    accepts the option that ans11 adds to its answers for
    "unsolicited.plain-misbehaviors.test.".
    """
    response = resolve(ns9, "client.ecs.test.")
    assert subnet_at_server(response) == "none"

    response = resolve(ns9, "ignored.ecs.test.", option=subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "none"

    response = resolve(ns9, "unsolicited.plain-misbehaviors.test.")
    assert subnet_at_server(response) == "none"


def test_no_option_for_server_without_support(ns5):
    """
    ns5 has 'ecs no' for ans2.
    """
    response = resolve(ns5, "client.ecs.test.")
    assert subnet_at_server(response) == "none"


def test_answer_of_server_without_support_is_not_taken_from_udp(ns5, ans2):
    """
    The answer of ans2 to a query without the option is for all clients.
    ns5 still has one fetch for each client subnet, and so many queries
    can be open at one time; it does not take such an answer from UDP.
    """
    qname = "unsupported.ecs.test."

    response = resolve(ns5, qname)
    assert subnet_at_server(response) == "none"
    assert queries_received(ans2, qname, "TXT", "TCP") == 1

    received = queries_received(ans2, qname, "TXT")
    response = resolve(ns5, qname, client=CLIENT_IN_OTHER_NETWORK)
    assert subnet_at_server(response) == "none"
    assert queries_received(ans2, qname, "TXT") == received


def test_privacy_hides_the_client_address(ns4):
    """
    ns4 has 'ecs-privacy yes'.  The option of a permitted client still
    goes to the server.
    """
    response = resolve(ns4, "client.ecs.test.")
    assert subnet_at_server(response) == "0.0.0.0/0"

    response = resolve_for(ns4, "forwarded.ecs.test.", subnet("192.0.2.0", 24))
    assert subnet_at_server(response) == "192.0.2.0/24"


def test_option_is_sent_for_the_listed_types_only(ns6):
    """
    ns6 has 'ecs-types A'.  ans2 answers an A query that has the option
    with the address of the option.
    """
    response = resolve(ns6, "typed.ecs.test.", dns.rdatatype.A)
    isctest.check.noerror(response)
    assert [rdata.address for rrset in response.answer for rdata in rrset] == [
        "10.53.0.0"
    ]

    response = resolve(ns6, "typed.ecs.test.")
    assert subnet_at_server(response) == "none"


@isctest.mark.with_ecdsa_deterministic
def test_signed_answer_is_validated_for_each_subnet(ns7, ans2):
    """
    ans2 signs its answers for "secure.test.", and ns7 validates them.  The
    answer for each subnet is secure, from the server and from the cache
    alike.
    """
    qname = "validated.secure.test."
    clients = {OTHER_CLIENT: "10.53.0.0/24", CLIENT_IN_OTHER_NETWORK: "10.53.1.0/24"}

    for client, sent in clients.items():
        response = resolve(ns7, qname, client=client)
        assert subnet_at_server(response) == sent
        isctest.check.adflag(response)

    received = queries_received(ans2, qname, "TXT")
    for client, sent in clients.items():
        response = resolve(ns7, qname, client=client)
        assert subnet_at_server(response) == sent
        isctest.check.adflag(response)
    assert queries_received(ans2, qname, "TXT") == received

    # In the dump, an answer for a subnet is a comment, and its signature
    # is on one line.
    dump = dump_cache(ns7, "-ecscache")
    for sent in clients.values():
        prefix = escape(sent)
        assert (
            Re(rf"^;validated\.secure\.test\.\s.*\sTXT\s.* address prefix = {prefix}$")
            in dump
        )
        assert (
            Re(
                r"^;validated\.secure\.test\.\s.*\sRRSIG\s+TXT\s.*"
                rf" address prefix = {prefix}$"
            )
            in dump
        )


def is_stale(response: dns.message.Message) -> bool:
    return any(
        error.code == dns.edns.EDECode.STALE_ANSWER
        for error in response.extended_errors()
    )


def test_stale_answer_is_refreshed_for_its_subnet(ns3, ans2):
    """
    ans2 gives a TTL of 3 seconds to its answers for
    "short-lived.ecs.test.".  A client gets the stale answer for its own
    subnet, and the refresh that follows is for that subnet only.
    """
    qname = "short-lived.ecs.test."
    first, second = subnet("192.0.2.0", 24), subnet("198.51.100.0", 24)

    assert subnet_at_server(resolve_for(ns3, qname, first)) == "192.0.2.0/24"
    assert subnet_at_server(resolve_for(ns3, qname, second)) == "198.51.100.0/24"
    received = queries_received(ans2, qname, "TXT")

    time.sleep(4)

    response = resolve_for(ns3, qname, first)
    assert subnet_at_server(response) == "192.0.2.0/24"
    assert is_stale(response)

    def refreshed() -> bool:
        response = resolve_for(ns3, qname, first)
        assert subnet_at_server(response) == "192.0.2.0/24"
        return not is_stale(response)

    isctest.run.retry_with_timeout(refreshed, timeout=5, delay=0.1)
    assert queries_received(ans2, qname, "TXT") > received

    response = resolve_for(ns3, qname, second)
    assert subnet_at_server(response) == "198.51.100.0/24"
    assert is_stale(response)


def dump_cache(ns, what: str) -> isctest.text.TextFile:
    with ns.watch_log_from_here() as watcher:
        ns.rndc(f"dumpdb {what}")
        watcher.wait_for_line("dumpdb complete")
    return isctest.text.TextFile(f"{ns.identifier}/named_dump.db")


def test_dumpdb_ecscache_shows_the_subnets(ns3):
    for qname in (
        "dumped.0.scope.ecs.test.",
        "dumped.16.scope.ecs.test.",
        "dumped.32.scope.ecs.test.",
    ):
        response = resolve_for(ns3, qname, subnet("192.0.2.0", 24))
        assert subnet_at_server(response) == "192.0.2.0/24"

    dump = dump_cache(ns3, "-cache")
    assert Re(r"^dumped\.0\.scope\.ecs\.test\..*\sTXT\s") in dump
    assert "dumped.16.scope" not in dump
    assert "address prefix" not in dump

    dump = dump_cache(ns3, "-ecscache")
    assert Re(r"^dumped\.0\.scope\.ecs\.test\..*\sTXT\s") in dump
    assert (
        Re(r"^;dumped\.16\.scope\.ecs\.test\..* address prefix = 192\.0\.0\.0/16$")
        in dump
    )
    assert (
        Re(r"^;dumped\.32\.scope\.ecs\.test\..* address prefix = 192\.0\.2\.0/24/32$")
        in dump
    )


def test_dumpdb_all_of_resolver_without_client_subnets(ns9):
    """
    The cache dump of ns9 has no answers for subnets, so 'rndc dumpdb -all'
    writes it as 'rndc dumpdb -cache' does: a name with two types is there
    one time.
    """
    for qtype in (dns.rdatatype.A, dns.rdatatype.TXT):
        isctest.check.noerror(resolve(ns9, "a.plain.test.", qtype))

    dump = dump_cache(ns9, "-all")
    assert len(dump.grep(Re(r"^a\.plain\.test\.\s"))) == 1


def test_flushname_removes_the_answers_for_all_subnets(ns3, ans2):
    qname = "flushed.ecs.test."
    options = [subnet("192.0.2.0", 24), subnet("198.51.100.0", 24)]

    for option in options:
        resolve_for(ns3, qname, option)
    received = queries_received(ans2, qname, "TXT")
    assert received >= 2

    for option in options:
        resolve_for(ns3, qname, option)
    assert queries_received(ans2, qname, "TXT") == received

    ns3.rndc(f"flushname {qname}")

    for option in options:
        resolve_for(ns3, qname, option)
    assert queries_received(ans2, qname, "TXT") >= received + 2
