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

import dns.rdatatype

from isctest.asyncserver import AsyncDnsServer, QueryContext, ResponseHandler
from isctest.asyncserver.actions import DnsResponseSend
from isctest.asyncserver.matchers import Domain

from ..dnssec_py_ans import rrset

ZONE = "sibling-ds."


class SiblingDsReferralHandler(ResponseHandler):
    """
    Add a DS record for sibling.ZONE to the referrals for child.ZONE, which
    the zone data already answers with the NS delegation and its glue.  The
    resolver should reject the referral because the DS owner name does not
    match the delegation (NS) name.
    """

    matcher = Domain(f"child.{ZONE}")

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[DnsResponseSend, None]:
        ds_rrset = rrset(f"sibling.{ZONE}", dns.rdatatype.DS, f"0 8 2 {'00' * 32}")
        qctx.response.authority.append(ds_rrset)
        yield DnsResponseSend(qctx.response)


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handlers(SiblingDsReferralHandler())
    server.run()


if __name__ == "__main__":
    main()
