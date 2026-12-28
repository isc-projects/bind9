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

import pytest

from ds_denial.common import check_no_downgrade, check_refusal_logged

import isctest

PARENT = "p031.test."
CHILD = f"c.{PARENT}"
# The attacker-controlled sibling zone.
SIBLING = f"attacker.{PARENT}"
# #6234 (sibling-zone NSEC3): an ordinary name in the child zone (see
# ans1/zones/c.p031.test.db.j2.manual) whose forged NSEC3 insecure-delegation
# proof is owned by an unrelated but correctly delegated and signed sibling
# zone.
GRANDCHILD3_SIBLING = f"grandsib.{CHILD}"
ATTACK3_SIBLING = f"www-bind.{GRANDCHILD3_SIBLING}"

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
    child = isctest.zone.Zone(CHILD, isctest.template.ANS1, signed=True)
    child.configure(csk=True, nsec3=isctest.zone.Nsec3Params())

    # Salt for this zone is specifically chosen so that the NSEC3 hash for
    # "grandsib.c.p031.test." salted with this zone's salt sorts before the
    # NSEC3 hash for the same name salted with the "c.p031.test." zone's salt.
    chosen_salt = "37"
    sibling = isctest.zone.Zone(SIBLING, isctest.template.ANS1, signed=True)
    sibling.configure(csk=True, nsec3=isctest.zone.Nsec3Params(salt=chosen_salt))

    parent = isctest.zone.Zone(PARENT, isctest.template.ANS1, signed=True)
    parent.delegations = [child, sibling]
    parent.configure(csk=True)

    return {"trust_anchors": parent.trust_anchors()}


def test_resolver_rejects_sibling_zone_nsec3(ns2):
    """
    Reproducer for #6234 (sibling-zone NSEC3).

    The forged DS NODATA answer carries, ahead of the real child-signed proof,
    an NSEC3 owned by an unrelated but genuinely delegated and signed sibling
    zone, whose owner hash matches GRANDCHILD3_SIBLING under the sibling's own
    parameters and whose NS bit is set.  Every signature in the answer is
    valid.  is_insecure_referral()'s trynsec3 arm sees this record first (the
    salts are chosen so its hash sorts first) and, before the fix, derived its
    signer as owner-minus-hash-label -> SIBLING, which is not on the path
    between PARENT and GRANDCHILD3_SIBLING, so the label-count check in
    closer_secure_ds_exists() was vacuous and the secure DS at CHILD was never
    consulted.

    Before the fix this fails: the resolver returns the forged answer.
    """
    check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK3_SIBLING, "A"), ns2.ip),
        ATTACK3_SIBLING,
    )
    check_refusal_logged(ns2, ATTACK3_SIBLING, IGNORED_NSEC3_LOG)
