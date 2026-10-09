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

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from itertools import count
from time import sleep

import os

import dns.message

import isctest

# ISO datetime format without msec (the %z directive parses the trailing "Z"
# as UTC, yielding timezone-aware datetimes)
FMT = "%Y-%m-%dT%H:%M:%S%z"

# The constants were taken from BIND 9 source code (lib/dns/zone.c)
max_refresh = timedelta(seconds=2419200)  # 4 weeks
max_expires = timedelta(seconds=14515200)  # 24 weeks
dayzero = datetime.fromtimestamp(0, timezone.utc).replace(microsecond=0)

# Wait for the secondary zone files to appear to extract their mtime
MAX_SECONDARY_ZONE_WAITTIME_SEC = 5


# Generic helper functions
def check_expires(expires, min_time, max_time):
    assert expires >= min_time
    assert expires <= max_time


def check_refresh(refresh, min_time, max_time):
    assert refresh >= min_time
    assert refresh <= max_time


def check_loaded(loaded, expected, now):
    # Sanity check the zone timers values
    assert (loaded - expected).total_seconds() < MAX_SECONDARY_ZONE_WAITTIME_SEC
    assert loaded <= now


def check_zone_timers(loaded, expires, refresh, loaded_exp):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    # Sanity checks the zone timers values
    if expires is not None:
        check_expires(expires, now, now + max_expires)
    if refresh is not None:
        check_refresh(refresh, now, now + max_refresh)
    check_loaded(loaded, loaded_exp, now)


def check_rtt(rtt_before, rtt_after, rtt_expected):
    for bucket, expected in rtt_expected:
        delta = rtt_after.get(bucket, 0) - rtt_before.get(bucket, 0)
        assert delta == expected, f"bucket {bucket}: {delta} != {expected}"


#
# The output is gibberish, but at least make sure it does not crash.
#
def check_manykeys(name, zone=None):
    # pylint: disable=unused-argument
    assert name == "manykeys"


def zone_mtime(zonedir, name):
    try:
        si = os.stat(os.path.join(zonedir, f"{name}.db"))
    except FileNotFoundError:
        return dayzero

    mtime = datetime.fromtimestamp(si.st_mtime, timezone.utc).replace(microsecond=0)

    return mtime


def test_zone_timers_primary(fetch_zones, load_timers, **kwargs):
    statsip = kwargs["statsip"]
    statsport = kwargs["statsport"]
    zonedir = kwargs["zonedir"]

    zones = fetch_zones(statsip, statsport)

    for zone in zones:
        name, loaded, expires, refresh = load_timers(zone, True)
        mtime = zone_mtime(zonedir, name)
        check_zone_timers(loaded, expires, refresh, mtime)


def test_zone_timers_secondary(fetch_zones, load_timers, **kwargs):
    statsip = kwargs["statsip"]
    statsport = kwargs["statsport"]
    zonedir = kwargs["zonedir"]

    # If any one of the zone files isn't ready, then retry until timeout.
    tries = MAX_SECONDARY_ZONE_WAITTIME_SEC
    while tries >= 0:
        zones = fetch_zones(statsip, statsport)
        again = False
        for zone in zones:
            name, loaded, expires, refresh = load_timers(zone, False)
            mtime = zone_mtime(zonedir, name)
            if (mtime != dayzero) or (tries == 0):
                # mtime was either retrieved successfully or no tries were
                # left, run the check anyway.
                check_zone_timers(loaded, expires, refresh, mtime)
            else:
                tries = tries - 1
                again = True
                break
        if again:
            sleep(1)
        else:
            break


def test_zone_with_many_keys(fetch_zones, load_zone, **kwargs):
    statsip = kwargs["statsip"]
    statsport = kwargs["statsport"]

    zones = fetch_zones(statsip, statsport)

    for zone in zones:
        name = load_zone(zone)
        if name == "manykeys":
            check_manykeys(name)


def create_msg(qname, qtype):
    msg = dns.message.make_query(
        qname, qtype, want_dnssec=True, use_edns=0, payload=4096
    )

    return msg


def create_expected(data):
    expected = {
        "dns-tcp-requests-sizes-received-ipv4": defaultdict(int),
        "dns-tcp-responses-sizes-sent-ipv4": defaultdict(int),
        "dns-tcp-requests-sizes-received-ipv6": defaultdict(int),
        "dns-tcp-responses-sizes-sent-ipv6": defaultdict(int),
        "dns-udp-requests-sizes-received-ipv4": defaultdict(int),
        "dns-udp-requests-sizes-received-ipv6": defaultdict(int),
        "dns-udp-responses-sizes-sent-ipv4": defaultdict(int),
        "dns-udp-responses-sizes-sent-ipv6": defaultdict(int),
    }

    for k, v in data.items():
        for kk, vv in v.items():
            expected[k][kk] += vv

    return expected


def update_expected(expected, key, msg):
    # Message.to_wire(), which dns.query calls on send, records the exact
    # octets in Message.wire, so size requests after they have been sent
    msg_len = len(msg.wire)
    bucket_num = (msg_len // 16) * 16
    bucket = f"{bucket_num}-{bucket_num + 15}"

    expected[key][bucket] += 1


def check_traffic(data, expected):
    def ordered(obj):
        if isinstance(obj, dict):
            return sorted((k, ordered(v)) for k, v in obj.items())
        if isinstance(obj, list):
            return sorted(ordered(x) for x in obj)
        return obj

    ordered_data = ordered(data)
    ordered_expected = ordered(expected)

    assert len(ordered_data) == 8
    assert len(ordered_expected) == 8
    assert len(data) == len(ordered_data)
    assert len(expected) == len(ordered_expected)

    assert ordered_data == ordered_expected


def wait_for_traffic(fetch_traffic, statsip, statsport, expected):
    # named updates the counters asynchronously, so a snapshot taken right
    # after the query may lag; re-fetch until it matches (or time out).
    def fetch_and_check():
        check_traffic(fetch_traffic(statsip, statsport), expected)
        return True

    isctest.run.retry_with_timeout(fetch_and_check, timeout=10)


def test_traffic(fetch_traffic, **kwargs):
    statsip = kwargs["statsip"]
    statsport = kwargs["statsport"]

    data = fetch_traffic(statsip, statsport)
    exp = create_expected(data)

    msg = create_msg("short.example.", "TXT")
    ans = isctest.query.udp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)
    update_expected(exp, "dns-udp-requests-sizes-received-ipv4", msg)
    update_expected(exp, "dns-udp-responses-sizes-sent-ipv4", ans)
    wait_for_traffic(fetch_traffic, statsip, statsport, exp)

    msg = create_msg("long.example.", "TXT")
    ans = isctest.query.udp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)
    update_expected(exp, "dns-udp-requests-sizes-received-ipv4", msg)
    update_expected(exp, "dns-udp-responses-sizes-sent-ipv4", ans)
    wait_for_traffic(fetch_traffic, statsip, statsport, exp)

    msg = create_msg("short.example.", "TXT")
    ans = isctest.query.tcp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)
    update_expected(exp, "dns-tcp-requests-sizes-received-ipv4", msg)
    update_expected(exp, "dns-tcp-responses-sizes-sent-ipv4", ans)
    wait_for_traffic(fetch_traffic, statsip, statsport, exp)

    msg = create_msg("long.example.", "TXT")
    ans = isctest.query.tcp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)
    update_expected(exp, "dns-tcp-requests-sizes-received-ipv4", msg)
    update_expected(exp, "dns-tcp-responses-sizes-sent-ipv4", ans)
    wait_for_traffic(fetch_traffic, statsip, statsport, exp)


# Each test_rtt attempt gets a fresh label so that its latency queries are
# never answered from the resolver cache (a flaky retry reuses the same
# named instance).
_RTT_RUN_IDS = count()


def test_rtt(fetch_views, **kwargs):
    statsip = kwargs["statsip"]
    statsport = kwargs["statsport"]

    # The histograms accumulate for the lifetime of named, so check the
    # change of the counters rather than their absolute values to allow
    # re-running the test against the same instance (e.g. a flaky retry).
    before = fetch_views(statsip, statsport)

    runid = f"run{next(_RTT_RUN_IDS)}"

    # auth query, 0 delay is expected, only for "in"
    msg = create_msg("a.example2.", "TXT")
    ans = isctest.query.tcp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)

    # resolver query with a 530ms delay for both "in" and "out"
    msg = create_msg(f"530.{runid}.latency.example2.", "A")
    ans = isctest.query.tcp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)

    # resolver query with a 540ms delay for both "in" and "out"
    msg = create_msg(f"540.{runid}.latency.example2.", "A")
    ans = isctest.query.tcp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)

    # resolver query with a 730ms delay for both "in" and "out"
    msg = create_msg(f"730.{runid}.latency.example2.", "A")
    ans = isctest.query.tcp(msg, statsip, attempts=1)
    isctest.check.noerror(ans)

    after = fetch_views(statsip, statsport)

    check_rtt(
        before["in-queries-rtt"],
        after["in-queries-rtt"],
        [["~0", 1], ["512-575", 2], ["704-767", 1]],
    )
    check_rtt(
        before["out-queries-rtt"],
        after["out-queries-rtt"],
        [["512-575", 2], ["704-767", 1]],
    )
