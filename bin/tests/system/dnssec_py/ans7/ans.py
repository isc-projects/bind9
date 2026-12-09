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

import dns.dnssec
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.dnssec import SigningKey
from isctest.asyncserver.handlers import SingleResponseHandler
from isctest.asyncserver.matchers import Domain, Qtype
from isctest.template import ANS7

from ..dnssec_py_ans import rrset

ZONE = "attack.delegationtrap."


def zone_key(qctx: QueryContext) -> SigningKey:
    return qctx.keys[dns.name.from_text(ZONE)][0]


class ZoneCutHandler(ResponseHandler, abc.ABC):
    """
    A port of the DelegationTrap vector from the ReTrap PoC: the "deep
    delegation hierarchy" algorithmic-complexity attack of issue #5347
    (part of the #5341 meta-issue).

    The server is authoritative for the whole subtree of ZONE and pretends
    that *every* label below the apex is its own secure zone, all sharing
    the key of the apex.  The zone the test signs provides only that key;
    none of its data is served.

    Because the A answer is returned directly (no referral) but its RRSIG
    signer is the immediate parent, a validating resolver must build the
    whole chain of trust label by label: for a query with a depth-D name it
    fetches and validates DNSKEY + DS at each of the D levels.  This is the
    "chain-of-trust construction" cost the attack amplifies, and it is
    bounded by the number of queries a single recursion may send
    (max-recursion-queries).
    """

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)

        answer = self.answer(qctx)
        answer_rrsig = qctx.sign(answer, key=zone_key(qctx), signer=self.signer(qctx))
        qctx.response.answer.append(answer)
        qctx.response.answer.append(answer_rrsig)

        yield DnsResponseSend(qctx.response)

    @abc.abstractmethod
    def answer(self, qctx: QueryContext) -> dns.rrset.RRset:
        raise NotImplementedError

    def signer(self, qctx: QueryContext) -> dns.name.Name:
        return qctx.qname.parent()


class AHandler(ZoneCutHandler):
    matcher = Domain(ZONE) & Qtype(dns.rdatatype.A)

    def answer(self, qctx: QueryContext) -> dns.rrset.RRset:
        return rrset(qctx.qname, dns.rdatatype.A, ANS7.ip)


class DnskeyHandler(ZoneCutHandler):
    matcher = Domain(ZONE) & Qtype(dns.rdatatype.DNSKEY)

    def answer(self, qctx: QueryContext) -> dns.rrset.RRset:
        dnskey_rdata = zone_key(qctx).dnskey[0]
        return rrset(qctx.qname, dns.rdatatype.DNSKEY, dnskey_rdata)

    def signer(self, qctx: QueryContext) -> dns.name.Name:
        return qctx.qname


class DsHandler(ZoneCutHandler):
    matcher = Domain(ZONE) & Qtype(dns.rdatatype.DS)

    def answer(self, qctx: QueryContext) -> dns.rrset.RRset:
        dnskey_rdata = zone_key(qctx).dnskey[0]
        ds_rdata = dns.dnssec.make_ds(
            qctx.qname, dnskey_rdata, dns.dnssec.DSDigest.SHA256
        )
        return rrset(qctx.qname, dns.rdatatype.DS, ds_rdata)


class EmptyAnswerHandler(SingleResponseHandler):
    """
    Answer any other type with an empty NOERROR; the zone itself would deny
    the name.
    """

    matcher = Domain(ZONE)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        AHandler(),
        DnskeyHandler(),
        DsHandler(),
    )
    server.install_response_handlers(EmptyAnswerHandler())
    server.run()


if __name__ == "__main__":
    main()
