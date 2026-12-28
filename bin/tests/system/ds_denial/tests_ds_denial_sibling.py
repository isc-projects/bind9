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

import dns.name
import dns.rdatatype
import pytest

from ds_denial.common import check_no_downgrade, check_refusal_logged

import isctest

PARENT = "sibling-nsec3.test."
CHILD = f"child.{PARENT}"
# The attacker-controlled sibling zone.
SIBLING = f"attacker.{PARENT}"
# #6234 (sibling-zone NSEC3): an ordinary name in the child zone (see
# ans3/zones/child.sibling-nsec3.test.db.j2.manual) whose forged NSEC3
# insecure-delegation proof is owned by an unrelated but correctly delegated
# and signed sibling zone.
VICTIM = f"victim.{CHILD}"
ATTACK = f"spoofed.{VICTIM}"

IGNORED_NSEC3_LOG = (
    "is_insecure_referral: NSEC3 owner zone does not enclose the DS name; ignoring"
)

pytestmark = [
    isctest.mark.with_ecdsa_deterministic,
    pytest.mark.extra_artifacts(
        [
            "ans*/dsset-*",
            "ans*/zones/*.db",
            "ans*/zones/*.db.signed",
        ]
    ),
]


def bootstrap():
    child = isctest.zone.Zone(CHILD, isctest.template.ANS3, signed=True)
    child.configure(csk=True, nsec3=isctest.zone.Nsec3Params())

    # Salt for this zone is specifically chosen so that the NSEC3 hash for
    # "victim.child.sibling-nsec3.test." salted with this zone's salt sorts
    # before the NSEC3 hash for the same name salted with the
    # "child.sibling-nsec3.test." zone's salt;
    # test_auth_serves_sibling_nsec3_first() checks that it does.
    chosen_salt = "02"
    sibling = isctest.zone.Zone(SIBLING, isctest.template.ANS3, signed=True)
    sibling.configure(csk=True, nsec3=isctest.zone.Nsec3Params(salt=chosen_salt))

    parent = isctest.zone.Zone(PARENT, isctest.template.ANS3, signed=True)
    parent.delegations = [child, sibling]
    parent.configure(csk=True)

    return {"trust_anchors": parent.trust_anchors()}


@pytest.mark.asyncserver_test
def test_auth_serves_sibling_nsec3_first(ans3):
    """
    Check the attacker's server, not the resolver.

    The resolver keeps the NSEC3 records of a negative answer ordered by
    owner name, and a vulnerable one acts on the first record whose hash
    matches the queried name.  The reproducer below therefore relies on the
    sibling zone's forged NSEC3 record sorting before the child zone's
    genuine one, which is what the sibling zone's salt is chosen for.  If a
    change to the names or the salts ever breaks that, the reproducer no
    longer exercises the flaw: without the fix, the resolver then rejects the
    forged answer anyway.  This check says so plainly, while the reproducer
    would only report a missing log line, which tells nothing about the
    order.
    """
    response = isctest.query.tcp(isctest.query.create(VICTIM, "DS"), ans3.ip)
    isctest.check.noerror(response)

    hash_labels = {
        rrset.name.parent(): rrset.name.labels[0].upper()
        for rrset in response.authority
        if rrset.rdtype == dns.rdatatype.NSEC3
    }
    sibling_hash = hash_labels[dns.name.from_text(SIBLING)]
    child_hash = hash_labels[dns.name.from_text(CHILD)]
    assert sibling_hash < child_hash, response.to_text()


def test_resolver_rejects_sibling_zone_nsec3(ns2):
    """
    Reproducer for #6234 (sibling-zone NSEC3).

    The forged DS NODATA answer carries, ahead of the real child-signed proof,
    an NSEC3 owned by an unrelated but genuinely delegated and signed sibling
    zone, whose owner hash matches VICTIM under the sibling's own parameters
    and whose NS bit is set.  Every signature in the answer is valid.
    is_insecure_referral()'s trynsec3 arm sees this record first (the salts are
    chosen so its hash sorts first) and, before the fix, derived its signer as
    owner-minus-hash-label -> SIBLING, which is not on the path between PARENT
    and VICTIM, so the label-count check in closer_secure_ds_exists() was
    vacuous and the secure DS at CHILD was never consulted.

    Before the fix this fails: the resolver returns the forged answer.
    """
    check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK, "A"), ns2.ip),
        ATTACK,
    )
    check_refusal_logged(ns2, ATTACK, IGNORED_NSEC3_LOG)
