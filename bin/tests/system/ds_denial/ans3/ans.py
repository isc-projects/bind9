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
import dns.rdatatype

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.handlers import SingleResponseHandler
from isctest.asyncserver.matchers import Qname, Qtype
from isctest.zone import Nsec3Params

from ..ds_denial_ans import a, nsec3

CHILD = "child.sibling-nsec3.test."
VICTIM = f"victim.{CHILD}"


class AttackNsHandler(SingleResponseHandler):
    matcher = Qname(CHILD) & Qtype(dns.rdatatype.NS)
    rcode = dns.rcode.NXDOMAIN


class AttackAHandler(SingleResponseHandler):
    """
    This handler imitates successfully spoofing an unsigned response to an A
    query for a name below "victim.child.sibling-nsec3.test.".  The subsequent
    DS query is handled by AttackDsHandler.
    """

    matcher = Qname(f"spoofed.{VICTIM}") & Qtype(dns.rdatatype.A)
    answer = [a(matcher.of(Qname).qname, "6.6.6.60")]


class AttackDsHandler(ResponseHandler):
    """
    This handler imitates successfully spoofing a response to a DS query for
    "victim.child.sibling-nsec3.test.", an ordinary name in the child zone
    ("child.sibling-nsec3.test.") that owns a TXT record and is not a
    delegation.  The spoofed response is the child zone's genuine NODATA
    response, which proves that the name has no DS, with a forged NSEC3 record
    prepended to its AUTHORITY section; that forged record is signed using a
    sibling zone's ("attacker.sibling-nsec3.test.") signing key and claims that
    the name is a delegation.  The sibling zone's NSEC3 salt is chosen
    specifically so that the NSEC3 hash for "victim.child.sibling-nsec3.test."
    salted with the sibling zone's salt sorts before the NSEC3 hash for the
    same name salted with the child zone's salt: the resolver keeps the NSEC3
    records of a negative response ordered by owner name, and a vulnerable one
    acts on the first record whose hash matches the name.  A vulnerable
    resolver treats such a response as sufficient to prove that the name is an
    insecure delegation.
    """

    matcher = Qname(VICTIM) & Qtype(dns.rdatatype.DS)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        assert qctx.zone
        assert qctx.zone.origin
        parent_origin = qctx.zone.origin.parent()
        sibling_origin = dns.name.from_text("attacker", origin=parent_origin)

        # The sibling zone's salt is chosen in bootstrap() in
        # tests_ds_denial_sibling.py so that the forged NSEC3 record sorts
        # before the child zone's genuine one; see the docstring above.
        sibling_nsec3 = Nsec3Params.from_zone(qctx.zones[sibling_origin])
        forged_nsec3_rrset = nsec3(qctx.qname, sibling_origin, sibling_nsec3)

        sibling_key = qctx.keys[sibling_origin][0]
        forged_nsec3_rrsig = qctx.sign(forged_nsec3_rrset, key=sibling_key)

        qctx.response.authority.insert(0, forged_nsec3_rrset)
        qctx.response.authority.insert(1, forged_nsec3_rrsig)

        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_rcode=dns.rcode.NOERROR, default_aa=True)
    server.install_response_handlers(
        AttackNsHandler(),
        AttackAHandler(),
        AttackDsHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
