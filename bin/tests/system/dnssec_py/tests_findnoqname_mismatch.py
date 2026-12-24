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
from isctest.zone import Nsec3Params, Zone

import isctest

PARENT = "f217.test."
ZONE = f"evil.{PARENT}"
ATTACK = f"www.{ZONE}"
ATTACK_NSEC3 = f"nsec3.{ZONE}"
ATTACK_BOTH = f"both.{ZONE}"
ATTACK_SECURE = f"authentic.{PARENT}"
INVALID_NSEC3_HASH = "00000000"
LOWEST_NSEC3_HASH = "0" * 32
SECURE_PROOF_OWNER = (
    Nsec3Params()
    .owner(ATTACK_SECURE, origin=dns.name.from_text(PARENT), offset=-1)
    .to_text()
)
FORGED_A = "192.0.2.217"
VALID_A = "192.0.2.218"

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
    Check the denial type 'rdtype' is present at 'owner', signed by the
    zone right above 'owner' or not signed at all.
    """
    assert _rrset(response, response.authority, owner, rdtype), response.to_text()
    rrsig = _rrset(response, response.authority, owner, dns.rdatatype.RRSIG, rdtype)
    if signed:
        zone = dns.name.from_text(owner).parent().to_text()
        _check_rrsig(response, response.authority, owner, rdtype, zone)
    else:
        assert rrsig is None, response.to_text()


def _check_authority_order(response, *rdtypes):
    """
    Check the AUTHORITY section holds RRsets of 'rdtypes', in that order.
    """
    types = [rrset.rdtype for rrset in response.authority]
    assert types == list(rdtypes), response.to_text()


def _check_wildcard_answer(server, qname, address):
    """
    Check the answer is 'address', expanded from the wildcard of the zone
    right above 'qname' and signed by that zone.
    """
    response = _query(server.ip, qname, "A")
    isctest.check.noerror(response)
    assert _has_a(response, response.answer, qname, address), response.to_text()
    zone = dns.name.from_text(qname).parent()
    _check_rrsig(
        response, response.answer, qname, dns.rdatatype.A, zone.to_text(), len(zone) - 1
    )
    return response


@pytest.mark.asyncserver_test
def test_malicious_findnoqname_addnoqname_mismatch(ans5):
    # #5985: signed NSEC followed by unsigned NSEC3
    response = _check_wildcard_answer(ans5, ATTACK, FORGED_A)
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
    response = _check_wildcard_answer(ans5, ATTACK_NSEC3, FORGED_A)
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
    response = _check_wildcard_answer(ans5, ATTACK_BOTH, FORGED_A)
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


@pytest.mark.asyncserver_test
def test_malicious_valid_nsec3_garbage_nsec(ans5):
    # secure zone: valid answer, signed NSEC3, then garbage-signed NSEC
    response = _check_wildcard_answer(ans5, ATTACK_SECURE, VALID_A)
    _check_proof(response, SECURE_PROOF_OWNER, dns.rdatatype.NSEC3, signed=True)
    _check_proof(response, SECURE_PROOF_OWNER, dns.rdatatype.NSEC, signed=True)
    _check_authority_order(
        response,
        dns.rdatatype.NSEC3,
        dns.rdatatype.RRSIG,
        dns.rdatatype.NSEC,
        dns.rdatatype.RRSIG,
    )


def _check_cached_proof(ns9, qname, address, owner, selected, other):
    # The trigger query caches the answer along with the NOQNAME proof
    # that the resolver selected...
    _check_wildcard_answer(ns9, qname, address)

    # ...and the cached answer is served with that same proof.
    cached = _check_wildcard_answer(ns9, qname, address)
    _check_proof(cached, owner, selected, signed=True)
    assert _rrset(cached, cached.authority, owner, other) is None, cached.to_text()

    # named is still alive
    response = _query(ns9.ip, PARENT, "SOA")
    isctest.check.noerror(response)

    return cached


def test_resolver_findnoqname_addnoqname_mismatch(ns9):
    # #5985: signed NSEC followed by unsigned NSEC3
    _check_cached_proof(
        ns9,
        ATTACK,
        FORGED_A,
        f"{INVALID_NSEC3_HASH}.{ZONE}",
        dns.rdatatype.NSEC,
        dns.rdatatype.NSEC3,
    )


def test_resolver_nsec3_then_unsigned_nsec(ns9):
    # #6369: signed NSEC3 followed by unsigned NSEC
    _check_cached_proof(
        ns9,
        ATTACK_NSEC3,
        FORGED_A,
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
        FORGED_A,
        f"{LOWEST_NSEC3_HASH}.{ZONE}",
        dns.rdatatype.NSEC3,
        dns.rdatatype.NSEC,
    )


def test_resolver_keeps_validated_proof(ns9):
    # secure zone: the validated answer is cached and served with the NSEC3
    # the validator accepted, not with the garbage-signed NSEC that comes
    # last in wire order
    cached = _check_cached_proof(
        ns9,
        ATTACK_SECURE,
        VALID_A,
        SECURE_PROOF_OWNER,
        dns.rdatatype.NSEC3,
        dns.rdatatype.NSEC,
    )
    isctest.check.adflag(cached)
