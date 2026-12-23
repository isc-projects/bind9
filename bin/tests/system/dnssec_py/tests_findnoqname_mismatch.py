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
The resolver must cache the NOQNAME proof that findnoqname() selected, and
serve it back, when the proof owner carries both NSEC and NSEC3 records in
any wire order (#5985, #6369).
"""

import dns.name
import dns.rdataclass
import dns.rdatatype
import pytest

from dnssec_py.common import DNSSEC_PY_MARK
from isctest.template import ANS5
from isctest.zone import Zone

import isctest

PARENT = "f217.test."
ZONE = f"evil.{PARENT}"
ATTACK = f"www.{ZONE}"
ATTACK_NSEC3 = f"nsec3.{ZONE}"
ATTACK_BOTH = f"both.{ZONE}"
WILDCARD_LABELS = 3
INVALID_NSEC3_HASH = "00000000"
LOWEST_NSEC3_HASH = "0" * 32
FORGED_A = "192.0.2.217"

pytestmark = [isctest.mark.with_ecdsa_deterministic, DNSSEC_PY_MARK]


def bootstrap():
    zone = Zone(ZONE, ANS5)
    zone.configure()

    parent = Zone(PARENT, ANS5, signed=True)
    parent.delegations = [zone]
    parent.configure(csk=True)

    return {"trust_anchors": parent.trust_anchors()}


def _query(server, qname, qtype):
    query = isctest.query.create(qname, qtype)
    return isctest.query.tcp(query, server, attempts=1, timeout=5)


def _rrset(response, section, owner, rdtype, covers=None):
    if covers is None:
        return response.get_rrset(
            section, dns.name.from_text(owner), dns.rdataclass.IN, rdtype
        )
    return response.get_rrset(
        section,
        dns.name.from_text(owner),
        dns.rdataclass.IN,
        rdtype,
        covers=covers,
    )


def _has_a(response, section, owner, address):
    rrset = _rrset(response, section, owner, dns.rdatatype.A)
    return rrset is not None and any(rdata.address == address for rdata in rrset)


def _check_rrsig(response, section, owner, rdtype, signer, labels=None):
    rrsig = _rrset(response, section, owner, dns.rdatatype.RRSIG, covers=rdtype)
    assert rrsig is not None, response.to_text()
    assert rrsig[0].signer == dns.name.from_text(signer), response.to_text()
    if labels is not None:
        assert rrsig[0].labels == labels, response.to_text()


def _check_proof(response, owner, rdtype, signed):
    """
    Check the denial type 'rdtype' is present at 'owner', signed or not.
    """
    assert _rrset(response, response.authority, owner, rdtype), response.to_text()
    rrsig = _rrset(response, response.authority, owner, dns.rdatatype.RRSIG, rdtype)
    if signed:
        _check_rrsig(response, response.authority, owner, rdtype, ZONE)
    else:
        assert rrsig is None, response.to_text()


def _check_authority_order(response, *rdtypes):
    """
    Check the AUTHORITY section holds RRsets of 'rdtypes', in that order.
    """
    types = [rrset.rdtype for rrset in response.authority]
    assert types == list(rdtypes), response.to_text()


def _check_forged_answer(server, qname):
    response = _query(server.ip, qname, "A")
    isctest.check.noerror(response)
    assert _has_a(response, response.answer, qname, FORGED_A), response.to_text()
    _check_rrsig(
        response, response.answer, qname, dns.rdatatype.A, ZONE, WILDCARD_LABELS
    )
    return response


@pytest.mark.asyncserver_test
def test_malicious_findnoqname_addnoqname_mismatch(ans5):
    # #5985: signed NSEC followed by unsigned NSEC3
    response = _check_forged_answer(ans5, ATTACK)
    _check_proof(
        response, f"{INVALID_NSEC3_HASH}.{ZONE}", dns.rdatatype.NSEC, signed=True
    )
    _check_proof(
        response, f"{INVALID_NSEC3_HASH}.{ZONE}", dns.rdatatype.NSEC3, signed=False
    )
    _check_authority_order(
        response, dns.rdatatype.NSEC, dns.rdatatype.RRSIG, dns.rdatatype.NSEC3
    )


@pytest.mark.asyncserver_test
def test_malicious_nsec3_then_unsigned_nsec(ans5):
    # #6369: signed NSEC3 followed by unsigned NSEC
    response = _check_forged_answer(ans5, ATTACK_NSEC3)
    _check_proof(
        response, f"{LOWEST_NSEC3_HASH}.{ZONE}", dns.rdatatype.NSEC3, signed=True
    )
    _check_proof(
        response, f"{LOWEST_NSEC3_HASH}.{ZONE}", dns.rdatatype.NSEC, signed=False
    )
    _check_authority_order(
        response, dns.rdatatype.NSEC3, dns.rdatatype.RRSIG, dns.rdatatype.NSEC
    )


@pytest.mark.asyncserver_test
def test_malicious_both_signed(ans5):
    # both denial types signed, covering NSEC3 first
    response = _check_forged_answer(ans5, ATTACK_BOTH)
    _check_proof(
        response, f"{LOWEST_NSEC3_HASH}.{ZONE}", dns.rdatatype.NSEC, signed=True
    )
    _check_proof(
        response, f"{LOWEST_NSEC3_HASH}.{ZONE}", dns.rdatatype.NSEC3, signed=True
    )
    _check_authority_order(
        response,
        dns.rdatatype.NSEC3,
        dns.rdatatype.RRSIG,
        dns.rdatatype.NSEC,
        dns.rdatatype.RRSIG,
    )


def _check_cached_proof(ns9, qname, owner, selected, other):
    # The trigger query caches the forged answer along with the NOQNAME
    # proof that findnoqname() selected...
    _check_forged_answer(ns9, qname)

    # ...and the cached answer is served with that same proof.
    response = _check_forged_answer(ns9, qname)
    _check_proof(response, owner, selected, signed=True)
    assert (
        _rrset(response, response.authority, owner, other) is None
    ), response.to_text()

    # named is still alive
    response = _query(ns9.ip, PARENT, "SOA")
    isctest.check.noerror(response)


def test_resolver_findnoqname_addnoqname_mismatch(ns9):
    # #5985: signed NSEC followed by unsigned NSEC3
    _check_cached_proof(
        ns9,
        ATTACK,
        f"{INVALID_NSEC3_HASH}.{ZONE}",
        dns.rdatatype.NSEC,
        dns.rdatatype.NSEC3,
    )


def test_resolver_nsec3_then_unsigned_nsec(ns9):
    # #6369: signed NSEC3 followed by unsigned NSEC
    _check_cached_proof(
        ns9,
        ATTACK_NSEC3,
        f"{LOWEST_NSEC3_HASH}.{ZONE}",
        dns.rdatatype.NSEC3,
        dns.rdatatype.NSEC,
    )


def test_resolver_keeps_selected_proof(ns9):
    # both denial types signed: the covering NSEC3 was selected, not the
    # NSEC that comes last in wire order
    _check_cached_proof(
        ns9,
        ATTACK_BOTH,
        f"{LOWEST_NSEC3_HASH}.{ZONE}",
        dns.rdatatype.NSEC3,
        dns.rdatatype.NSEC,
    )
