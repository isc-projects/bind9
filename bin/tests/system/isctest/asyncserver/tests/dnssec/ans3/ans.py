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
from isctest.asyncserver.matchers import Qname

ZONE = "sign.test."
CHILD = f"child.{ZONE}"


def txt(name: dns.name.Name) -> dns.rrset.RRset:
    return dns.rrset.from_text(
        name, 300, dns.rdataclass.IN, dns.rdatatype.TXT, '"asyncserver"'
    )


class DefaultSignerHandler(ResponseHandler):
    """
    Sign a record with the key of the zone.
    """

    matcher = Qname(f"default.{CHILD}")

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)
        txt_rrset = txt(qctx.qname)
        txt_rrsig = qctx.sign(txt_rrset)
        qctx.response.answer = [txt_rrset, txt_rrsig]
        yield DnsResponseSend(qctx.response)


class OtherSignerHandler(ResponseHandler):
    """
    Sign a record with the key of the zone, naming CHILD as the signer.
    """

    matcher = Qname(f"signer.{CHILD}")

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        qctx.prepare_new_response(with_zone_data=False)
        txt_rrset = txt(qctx.qname)
        txt_rrsig = qctx.sign(txt_rrset, signer=dns.name.from_text(CHILD))
        qctx.response.answer = [txt_rrset, txt_rrsig]
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer(default_aa=True, default_rcode=dns.rcode.NOERROR)
    server.install_response_handlers(
        DefaultSignerHandler(),
        OtherSignerHandler(),
    )
    server.run()


if __name__ == "__main__":
    main()
