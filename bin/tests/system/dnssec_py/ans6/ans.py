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
from isctest.asyncserver.matchers import Domain, Qtype
from isctest.zone import Nsec3Params

from ..dnssec_py_ans import expand_wildcard, rrset

PARENT = "rrsig-labels-signer."
ZONE = f"attacker.{PARENT}"


class WildcardLabelsUnderflowHandler(ResponseHandler):
    """
    Answer with an A record whose RRSIG is made over *.PARENT with the key
    of ZONE.  Its Labels field is 1 while the signer name has 3 labels, and
    dns_dnssec_verify() must refuse Labels less than that minus one.  The
    NSEC3 record covers the hash of ZONE, as the next-closer proof.
    """

    matcher = Domain(ZONE) & Qtype(dns.rdatatype.A)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)

        wildcard_a_rrset = rrset(f"*.{PARENT}", dns.rdatatype.A, "192.0.2.1")
        wildcard_a_rrsig = qctx.sign(wildcard_a_rrset)
        qctx.response.answer.append(expand_wildcard(wildcard_a_rrset, qctx.qname))
        qctx.response.answer.append(expand_wildcard(wildcard_a_rrsig, qctx.qname))

        origin = dns.name.from_text(ZONE)
        nsec3 = Nsec3Params()
        nsec3_owner = nsec3.owner(origin, origin=origin, offset=-1)
        nsec3_rdata = nsec3.rdata(
            next_name=origin,
            types=[dns.rdatatype.A, dns.rdatatype.RRSIG],
            offset=+1,
        )
        nsec3_rrset = rrset(nsec3_owner, dns.rdatatype.NSEC3, nsec3_rdata)
        qctx.response.authority.append(nsec3_rrset)
        qctx.response.authority.append(qctx.sign(nsec3_rrset))

        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(WildcardLabelsUnderflowHandler())
    server.run()


if __name__ == "__main__":
    main()
