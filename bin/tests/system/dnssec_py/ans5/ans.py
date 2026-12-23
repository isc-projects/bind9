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

import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.matchers import Qname, Qtype
from isctest.zone import Nsec3Params

from ..dnssec_py_ans import expand_wildcard, rrset

PARENT = "f217.test."
ZONE = f"evil.{PARENT}"
FORGED_A = "192.0.2.217"
VALID_A = "192.0.2.218"

INVALID_NSEC3_HASH = "00000000"
LOWEST_NSEC3_HASH = "0" * 32
SECOND_LOWEST_NSEC3_HASH = "0" * 31 + "1"
HIGHEST_NSEC3_HASH = "V" * 32


def nsec(owner: str, next_name: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.NSEC, f"{next_name} A RRSIG NSEC")


def nsec3(owner: str, next_hash: str) -> dns.rrset.RRset:
    return rrset(owner, dns.rdatatype.NSEC3, f"1 0 0 - {next_hash} A RRSIG")


def garbage_rrsig(qctx: QueryContext, signed: dns.rrset.RRset) -> dns.rrset.RRset:
    """
    A signature for 'signed' that does not verify, naming ZONE as the
    signer although the key is its parent's.
    """
    zone = dns.name.from_text(ZONE)
    parent_key = qctx.keys[zone.parent()][0]
    return qctx.sign(signed, key=parent_key, signer=zone, bogus=True)


class ForgedWildcardAnswerHandler(ResponseHandler, abc.ABC):
    """
    Answer with a forged A record below ZONE, the insecure child of a
    signed zone.  Its garbage RRSIG has the labels field of *.ZONE, so the
    resolver treats the answer as a wildcard expansion and looks for a
    NOQNAME proof (findnoqname()).

    Subclasses provide the proof in the AUTHORITY section.  Its owner
    carries both denial types (NSEC and NSEC3), in the wire orders that
    made the resolver's dns_rdataset_addnoqname() and
    dns_rdataset_getnoqname() disagree about which proof to cache (#5985,
    #6369).
    """

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)

        wildcard_a_rrset = rrset(f"*.{ZONE}", dns.rdatatype.A, FORGED_A)
        wildcard_a_rrsig = garbage_rrsig(qctx, wildcard_a_rrset)
        qctx.response.answer.append(expand_wildcard(wildcard_a_rrset, qctx.qname))
        qctx.response.answer.append(expand_wildcard(wildcard_a_rrsig, qctx.qname))
        qctx.response.authority.extend(self.proof(qctx))

        yield DnsResponseSend(qctx.response)

    @abc.abstractmethod
    def proof(self, qctx: QueryContext) -> list[dns.rrset.RRset]:
        raise NotImplementedError


class SignedNsecUnsignedNsec3Handler(ForgedWildcardAnswerHandler):
    """
    The proof owner carries a signed NSEC followed by an unsigned NSEC3
    (#5985).  The NSEC3 owner label is not a valid hash, so findnoqname()
    selects the NSEC.
    """

    matcher = Qname(f"www.{ZONE}") & Qtype(dns.rdatatype.A)

    def proof(self, qctx: QueryContext) -> list[dns.rrset.RRset]:
        nsec_rrset = nsec(f"{INVALID_NSEC3_HASH}.{ZONE}", f"zzz.{ZONE}")
        return [
            nsec_rrset,
            garbage_rrsig(qctx, nsec_rrset),
            nsec3(f"{INVALID_NSEC3_HASH}.{ZONE}", HIGHEST_NSEC3_HASH),
        ]


class SignedNsec3UnsignedNsecHandler(ForgedWildcardAnswerHandler):
    """
    The proof owner carries a signed NSEC3 covering the hashed qname,
    followed by an unsigned NSEC that does not cover the qname (#6369), so
    findnoqname() selects the NSEC3.
    """

    matcher = Qname(f"nsec3.{ZONE}") & Qtype(dns.rdatatype.A)

    def proof(self, qctx: QueryContext) -> list[dns.rrset.RRset]:
        nsec3_rrset = nsec3(f"{LOWEST_NSEC3_HASH}.{ZONE}", HIGHEST_NSEC3_HASH)
        return [
            nsec3_rrset,
            garbage_rrsig(qctx, nsec3_rrset),
            nsec(f"{LOWEST_NSEC3_HASH}.{ZONE}", f"{SECOND_LOWEST_NSEC3_HASH}.{ZONE}"),
        ]


class BothSignedHandler(ForgedWildcardAnswerHandler):
    """
    Both denial types are signed at the proof owner, but only the NSEC3
    covers the qname, so findnoqname() selects the NSEC3.

    NOTE: Keep the NSEC3 first and the NSEC last.  Before #6369, the
    cache ignored the choice of findnoqname() and stored the last proof
    at the owner instead.  Here, the last proof is the NSEC.  A resolver
    with that bug would therefore serve the NSEC, and
    test_resolver_keeps_selected_proof would fail.

    If the order were reversed, the last proof would be the NSEC3.  The
    buggy resolver would then serve the correct proof by accident, and
    test_resolver_keeps_selected_proof would pass despite the bug.
    """

    matcher = Qname(f"both.{ZONE}") & Qtype(dns.rdatatype.A)

    def proof(self, qctx: QueryContext) -> list[dns.rrset.RRset]:
        nsec3_rrset = nsec3(f"{LOWEST_NSEC3_HASH}.{ZONE}", HIGHEST_NSEC3_HASH)
        nsec_rrset = nsec(
            f"{LOWEST_NSEC3_HASH}.{ZONE}", f"{SECOND_LOWEST_NSEC3_HASH}.{ZONE}"
        )
        return [
            nsec3_rrset,
            garbage_rrsig(qctx, nsec3_rrset),
            nsec_rrset,
            garbage_rrsig(qctx, nsec_rrset),
        ]


class ValidNsec3GarbageNsecHandler(ResponseHandler):
    """
    Answer in PARENT, the signed parent of ZONE, with an A record expanded
    from a wildcard, with a signature that verifies, and with a correctly
    signed NSEC3 covering the hashed qname as its NOQNAME proof.  The NSEC3
    owner also carries an NSEC that covers nothing, with a garbage RRSIG,
    last in wire order: the validator accepts the NSEC3, and the cache must
    not store the NSEC in its place.
    """

    matcher = Qname(f"authentic.{PARENT}") & Qtype(dns.rdatatype.A)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)

        wildcard_a_rrset = rrset(f"*.{PARENT}", dns.rdatatype.A, VALID_A)
        wildcard_a_rrsig = qctx.sign(wildcard_a_rrset)
        qctx.response.answer.append(expand_wildcard(wildcard_a_rrset, qctx.qname))
        qctx.response.answer.append(expand_wildcard(wildcard_a_rrsig, qctx.qname))

        nsec3_params = Nsec3Params()
        nsec3_owner = nsec3_params.owner(
            qctx.qname, origin=dns.name.from_text(PARENT), offset=-1
        )
        nsec3_rdata = nsec3_params.rdata(
            next_name=qctx.qname,
            types=[dns.rdatatype.A, dns.rdatatype.RRSIG],
            offset=+1,
        )
        nsec3_rrset = rrset(nsec3_owner, dns.rdatatype.NSEC3, nsec3_rdata)
        nsec_rrset = nsec(nsec3_owner.to_text(), f"0.{nsec3_owner}")
        qctx.response.authority.append(nsec3_rrset)
        qctx.response.authority.append(qctx.sign(nsec3_rrset))
        qctx.response.authority.append(nsec_rrset)
        qctx.response.authority.append(qctx.sign(nsec_rrset, bogus=True))

        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        SignedNsecUnsignedNsec3Handler(),
        SignedNsec3UnsignedNsecHandler(),
        BothSignedHandler(),
        ValidNsec3GarbageNsecHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
