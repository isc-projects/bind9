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

import base64
import socket
import time

from h2.connection import H2Connection

import dns.message
import dns.name
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

import isctest.mark

pytestmark = [isctest.mark.with_libnghttp2]


def sig0_wire():
    now = int(time.time())

    # SIG(0) signs the whole message rather than an RR type, so the covered
    # type is NONE and the labels field is zero.  The algorithm and key tag
    # could be anything for this attack, and so could the invalid signature,
    # which is 256 zero bytes.
    sig = dns.rdata.from_text(
        dns.rdataclass.ANY,
        dns.rdatatype.SIG,
        f"NONE RSASHA256 0 0 {now + 300} {now - 300} 123 sig0.invalid. "
        + base64.b64encode(bytes(256)).decode(),
    )

    msg = dns.message.make_query(
        ".",
        dns.rdatatype.SOA,
        dns.rdataclass.IN,
    )

    msg.additional.append(
        dns.rrset.from_rdata(
            dns.name.root,
            0,
            sig,
        )
    )

    return msg.to_wire()


def test_sig0_doh(ns1, named_httpsport):
    msg = sig0_wire()

    ctx = dns.query.make_ssl_context(verify=False, check_hostname=False)

    with (
        socket.create_connection((ns1.ip, named_httpsport)) as sock,
        ctx.wrap_socket(sock) as conn,
    ):
        h2 = H2Connection()
        h2.initiate_connection()

        stream = h2.get_next_available_stream_id()
        h2.send_headers(
            stream,
            [
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", f"{ns1.ip}:{named_httpsport}"),
                (":path", "/dns-query"),
                ("content-type", "application/dns-message"),
                ("content-length", str(len(msg))),
            ],
        )
        h2.send_data(stream, msg, end_stream=True)

        # Send the query and immediately close the connection.
        # named should gracefully handle the fact the connection is
        # now closed after it checked the message signature.
        conn.sendall(h2.data_to_send())

    # If the server succesfully restarted, it means it didn't crash.
    with ns1.watch_log_from_here() as watcher:
        ns1.rndc("reload")
        watcher.wait_for_line("running")
