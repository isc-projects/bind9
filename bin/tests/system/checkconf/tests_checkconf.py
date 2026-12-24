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

from pathlib import Path

import os

import pytest

import isctest


def test_checkconf_effective():
    cmd = isctest.run.cmd([os.environ["CHECKCONF"], "-e", "effective.conf"])
    assert b"listen-on port 5353 {\n\t\t127.1.2.3/32;\n\t};" in cmd.proc.stdout
    assert 'view "_bind" chaos {' in cmd.out
    assert 'remote-servers "_default_iana_root_zone_primaries" {' in cmd.out
    assert b'view "foo" {\n}' in cmd.proc.stdout

    # builtin-trust-anchors is non documented and internal clause only, it must
    # not be visible.
    assert "builtin-trust-anchors" not in cmd.out


def test_checkconf_builtin():
    cmd = isctest.run.cmd([os.environ["CHECKCONF"], "-b"])
    assert b'listen-on  {\n\t\t"any";\n\t};' in cmd.proc.stdout
    assert 'view "_bind" chaos {' in cmd.out
    assert 'remote-servers "_default_iana_root_zone_primaries" {' in cmd.out

    # builtin-trust-anchors is non documented and internal clause only, it must
    # not be visible.
    assert "builtin-trust-anchors" not in cmd.out


# Because this is specifically testing an issue occuring in an included file,
# the `bad-` pattern can't be used here.
def test_checkconf_included_unexpectedeof():
    cmd = isctest.run.cmd(
        [os.environ["CHECKCONF"], "truncated-with-include.conf"],
        raise_on_exception=False,
    )

    assert (
        b"included-truncated.conf:1: unknown option 'b'\nincluded-truncated.conf:1: unexpected end of input \nincluded-truncated.conf:1: isc_symtab_define() failed \n"
        == cmd.proc.stdout
    )
    assert cmd.proc.returncode != 0


def dnstap_confs(pattern):
    # Collection happens before the test directory becomes the working
    # directory, so look next to this file.
    return sorted(path.name for path in Path(__file__).parent.glob(pattern))


# The dnstap-*.conf files are kept out of the bad-*/good-* loops in tests.sh
# because they only make sense when dnstap support is compiled in.
@isctest.mark.with_dnstap
@pytest.mark.parametrize("conf", dnstap_confs("dnstap-bad-*.conf"))
def test_checkconf_dnstap_bad(conf):
    cmd = isctest.run.cmd([os.environ["CHECKCONF"], conf], raise_on_exception=False)
    assert cmd.proc.returncode == 1


@isctest.mark.with_dnstap
@pytest.mark.parametrize("conf", dnstap_confs("dnstap-good-*.conf"))
def test_checkconf_dnstap_good(conf):
    isctest.run.cmd([os.environ["CHECKCONF"], conf])


def test_checkconf_ecs_warnings():
    """
    named reduces a client subnet prefix length that is too long, and it
    accepts a domain in 'ecs-zones' that has no use for the client subnet.
    named-checkconf warns about both.
    """
    cmd = isctest.run.cmd([os.environ["CHECKCONF"], "warn-ecs.conf"])
    for warning in (
        "warn-ecs.conf:4: '.' is the root or a top-level domain",
        "warn-ecs.conf:5: 'com' is the root or a top-level domain",
        "warn-ecs.conf:6: '2.0.192.in-addr.arpa' is a reverse zone",
        "warn-ecs.conf:7: '8.b.d.0.1.0.0.2.ip6.arpa' is a reverse zone",
        "warn-ecs.conf:8: 'bits-v4' cannot exceed 24 and will be reduced",
        "warn-ecs.conf:8: 'bits-v6' cannot exceed 56 and will be reduced",
        "warn-ecs.conf:2: the IPv4 prefix length of 'ecs-bits' cannot exceed 24",
        "warn-ecs.conf:2: the IPv6 prefix length of 'ecs-bits' cannot exceed 56",
    ):
        assert warning in cmd.out
