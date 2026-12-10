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

import isctest

SUFFIX = ".l1.l2.l3.l4.l5.l6.l7.l8.l9.l10.deep"


def qmin_count(ns):
    return len(ns.log.grep("QNAME minimization"))


# The test relies on log being printed in debug.
@isctest.mark.with_developer
def test_qmin_limit(ns7):
    """
    Exercise the DNS_QMIN_MAXLABELS limit when all the intermediate labels are
    already known (as negative entries) in the resolver cache. The resolver does
    at most DNS_QMIN_MAXLABELS DB lookups, then skips qmin and asks the closest
    upstream server.
    """

    # Warm the cache. The resolver will know about all non terminals between
    # l4 and deep.
    msg = isctest.query.create(f"q1{SUFFIX}", "AAAA")
    with ns7.watch_log_from_here() as watcher:
        res = isctest.query.udp(msg, ns7.ip)
        watcher.wait_for_line("query_reset")
    isctest.check.noerror(res)
    isctest.check.has_answer(res)
    q1_qname_min_count = qmin_count(ns7)

    # This will make intermediate DB lookup from deep up to l6 before bailing
    # off and ask upstream the whole name.
    msg = isctest.query.create(f"q2{SUFFIX}", "AAAA")
    with ns7.watch_log_from_here() as watcher:
        res = isctest.query.udp(msg, ns7.ip)

        # In this context, 128 is a sentinel value saying named skipped the qmin
        # resolution early (after DNS_QMIN_MAXLABELS) and asked for the full name.
        watcher.wait_for_sequence(
            [
                f"fctx_create: q2{SUFFIX}",
                f"QNAME minimization - not minimized, qmintype 28 qminname q2{SUFFIX} - fctx->qmin_labels/nlabels=128/13",
                f"(q2{SUFFIX}/AAAA): query_reset",
            ]
        )

    # And this proves the check above was the only qmin attempt for q2. So named
    # disabled qmin only after DNS_QMIN_MAXLABELS DB lookups, otherwise
    # fctx->qmin_labels wouldn't be 128 above.
    q2_qname_min_count = qmin_count(ns7)
    assert q2_qname_min_count == q1_qname_min_count + 1
    isctest.check.noerror(res)
    isctest.check.has_answer(res)
