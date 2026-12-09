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
ans6 answers priming with NODATA, so the cache never holds a root NS
RRset and rndc flushname can recreate that state without the race.
"""

from collections.abc import AsyncGenerator

import dns.rdatatype

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.matchers import Qname, Qtype


class RootNsNodataHandler(ResponseHandler):
    """
    Answer the priming query with NODATA, so that the resolver never caches
    a root NS RRset.
    """

    matcher = Qname(".") & Qtype(dns.rdatatype.NS)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        assert qctx.soa
        qctx.response.answer.clear()
        qctx.response.authority.append(qctx.soa)
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handlers(RootNsNodataHandler())
    server.run()


if __name__ == "__main__":
    main()
