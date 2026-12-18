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

from isctest.asyncserver import (
    AsyncDnsServer,
    DnsProtocol,
    QueryContext,
    ResponseHandler,
)
from isctest.asyncserver.actions import BytesResponseSend
from isctest.asyncserver.matchers import Protocol


class TwoResponsesInOneWriteHandler(ResponseHandler):
    """
    Answer every TCP query with two framed copies of the response in a
    single write, which only works if the server adds no length prefix of
    its own.
    """

    matcher = Protocol(DnsProtocol.TCP)

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[BytesResponseSend, None]:
        framed = qctx.response.to_wire(prepend_length=True)
        yield BytesResponseSend(framed * 2, prepend_length=False)


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handlers(TwoResponsesInOneWriteHandler())
    server.run()


if __name__ == "__main__":
    main()
