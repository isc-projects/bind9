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

import dns.rdataclass
import dns.rdatatype

import isctest

FORGED_A = "6.6.6.60"


def has_a(response, section, owner, address):
    rrset = response.get_rrset(section, owner, dns.rdataclass.IN, dns.rdatatype.A)
    return rrset is not None and any(rdata.address == address for rdata in rrset)


def check_no_downgrade(response, qname):
    """
    The forged proof must not downgrade the signed namespace.
    """
    isctest.check.servfail(response)
    isctest.check.noadflag(response)
    assert not has_a(response, response.answer, qname, FORGED_A), response.to_text()


def check_refusal_logged(server, qname, expected_log):
    """
    Check that the validator logged why it refused the forged proof.

    Call this after the query has returned, never around it:
    watch_log_from_start() rescans named.run from the beginning, so the
    line is already there, and an assertion that fails inside a WatchLog
    context manager is masked on the way out by the "wait_for_*() was not
    called" exception __exit__ raises.  Keeping check_no_downgrade()
    outside the block lets a real regression report the forged answer
    rather than a missing log line.
    """
    with server.watch_log_from_start() as watcher:
        watcher.wait_for_line(f"validating {qname.rstrip('.')}/A: {expected_log}")
