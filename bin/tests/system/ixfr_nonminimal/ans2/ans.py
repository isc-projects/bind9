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

import dns.rcode
import dns.rdatatype

from isctest.asyncserver import ControllableAsyncDnsServer
from isctest.asyncserver.commands import SwitchControlCommand
from isctest.asyncserver.handlers import AxfrHandler, SingleResponseHandler
from isctest.asyncserver.matchers import Qtype

from ..ixfr_nonminimal_ans import SoaHandler, a, ns, soa, txt


class InitialIxfrHandler(SingleResponseHandler):
    matcher = Qtype(dns.rdatatype.IXFR)
    answer = (
        soa(1),
        ns(),
        txt("initial AXFR"),
        a("10.0.0.61", owner="a.nil."),
        a("10.0.0.62", owner="b.nil."),
        soa(1),
    )


class InitialAxfrHandler(AxfrHandler):
    initial_soa = soa(1)
    zone_contents = (
        ns(),
        txt("initial AXFR"),
        a("10.0.0.61", owner="a.nil."),
        a("10.0.0.62", owner="b.nil."),
    )
    final_soa = soa(1)


class UnchangedIxfrHandler(SingleResponseHandler):
    """
    IXFR from serial 1 -> 2.

    The diff deletes nothing for the A rrset at a.nil., but re-adds
    "a.nil. A 10.0.0.61" which already exists. This causes the merge
    to find no new records, triggering DNS_R_UNCHANGED.

    We also add a new TXT record so the IXFR has at least one real
    change (the SOA serial bump + TXT addition).
    """

    matcher = Qtype(dns.rdatatype.IXFR)
    answer = (
        soa(2),
        soa(1),
        soa(2),
        txt("unchanged ixfr test"),
        a("10.0.0.61", owner="a.nil."),  # already exists -> DNS_R_UNCHANGED
        soa(2),
    )


def main() -> None:
    server = ControllableAsyncDnsServer(
        default_aa=True, default_rcode=dns.rcode.NOERROR
    )
    switch_command = SwitchControlCommand(
        {
            "initial_axfr": (
                SoaHandler(1),
                InitialIxfrHandler(),
                InitialAxfrHandler(),
            ),
            "unchanged_ixfr": (
                SoaHandler(2),
                UnchangedIxfrHandler(),
            ),
        }
    )
    server.install_control_command(switch_command)
    server.run()


if __name__ == "__main__":
    main()
