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
        a("10.0.0.62", owner="b.nil."),
        soa(1),
    )


class InitialAxfrHandler(AxfrHandler):
    initial_soa = soa(1)
    zone_contents = (
        ns(),
        txt("initial AXFR"),
        a("10.0.0.62", owner="b.nil."),
    )
    final_soa = soa(1)


class NxrrsetIxfrHandler(SingleResponseHandler):
    """
    IXFR from serial 1 -> 2.

    Deletes the only A record at b.nil. (10.0.0.62).  Since this is
    the last record in that rdataset, subtractrdataset() returns
    DNS_R_NXRRSET.

    Also adds a TXT record so the zone has a real change beyond the
    SOA serial bump.
    """

    matcher = Qtype(dns.rdatatype.IXFR)
    answer = (
        soa(2),
        soa(1),
        a("10.0.0.62", owner="b.nil."),
        txt("initial AXFR"),
        soa(2),
        txt("nxrrset ixfr test"),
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
            "nxrrset_ixfr": (
                SoaHandler(2),
                NxrrsetIxfrHandler(),
            ),
        }
    )
    server.install_control_command(switch_command)
    server.run()


if __name__ == "__main__":
    main()
