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
import dns.rdataclass
import dns.rdatatype
import pytest

import isctest

PARENT = "p031.test."
CHILD = f"c.{PARENT}"
# The attacker-controlled sibling zone.
SIBLING = f"attacker.{PARENT}"
# #5967 (grandparent-zone NSEC/NSEC3): a grandchild whose forged NSEC/NSEC3
# insecure-delegation proof is owned by its grandparent zone.
GRANDCHILD = f"grand.{CHILD}"
GRANDCHILD3 = f"grand3.{CHILD}"
# #6234 (sibling-zone NSEC3): an ordinary name in the child zone (see
# ans1/zones/c.p031.test.db.j2.manual) whose forged NSEC3 insecure-delegation
# proof is owned by an unrelated but correctly delegated and signed sibling
# zone.
GRANDCHILD3_SIBLING = f"grandsib.{CHILD}"
# #6321 (mixed-signer RRSIG): grandchildren whose grandparent-signed NSEC
# forgery also carries a dummy RRSIG naming the NSEC owner itself as signer,
# in either order relative to the genuine one.
GRANDCHILD_DUMMY_FIRST = f"grand-dummy-first.{CHILD}"
GRANDCHILD_DUMMY_LAST = f"grand-dummy-last.{CHILD}"
# RRSIG count cap: grandchildren whose grandparent-signed NSEC forgery carries
# as many same-signer RRSIGs as ns2 allows validations per fetch, or one fewer.
GRANDCHILD_TOO_MANY = f"grand-too-many.{CHILD}"
GRANDCHILD_ALMOST_TOO_MANY = f"grand-almost-too-many.{CHILD}"
# The names under attack.
ATTACK = f"www-bind.{GRANDCHILD}"
ATTACK3 = f"www-bind.{GRANDCHILD3}"
ATTACK3_SIBLING = f"www-bind.{GRANDCHILD3_SIBLING}"
ATTACK_CACHED = f"www2-bind.{GRANDCHILD}"
ATTACK_DUMMY_FIRST = f"www-bind.{GRANDCHILD_DUMMY_FIRST}"
ATTACK_DUMMY_FIRST_CACHED = f"www2-bind.{GRANDCHILD_DUMMY_FIRST}"
ATTACK_DUMMY_LAST = f"www-bind.{GRANDCHILD_DUMMY_LAST}"
ATTACK_TOO_MANY = f"www-bind.{GRANDCHILD_TOO_MANY}"
ATTACK_ALMOST_TOO_MANY = f"www-bind.{GRANDCHILD_ALMOST_TOO_MANY}"
FORGED_A = "6.6.6.60"
GENUINE_ALGORITHM = 13  # ECDSAP256SHA256, the parent key
DUMMY_ALGORITHM = 0  # keep in sync with ans1/ans.py
MAX_VALIDATIONS_PER_FETCH = 16  # keep in sync with ans1/ans.py

REFUSED_NSEC_LOG = (
    "is_insecure_referral: NSEC signer above known secure DS; "
    "refusing insecure-delegation proof"
)
REFUSED_NSEC3_LOG = (
    "is_insecure_referral: NSEC3 signer above known secure DS; "
    "refusing insecure-delegation proof"
)
IGNORED_NSEC3_LOG = (
    "is_insecure_referral: NSEC3 owner zone does not enclose the DS name; ignoring"
)
REFUSED_MIXED_LOG = (
    "is_insecure_referral: NSEC RRSIG signers differ; "
    "refusing insecure-delegation proof"
)
REFUSED_TOO_MANY_LOG = (
    "is_insecure_referral: NSEC RRSIG too many signatures; "
    "refusing insecure-delegation proof"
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
    grandchildren_nsec = []
    for grandchild in (
        GRANDCHILD,
        GRANDCHILD_DUMMY_FIRST,
        GRANDCHILD_DUMMY_LAST,
        GRANDCHILD_TOO_MANY,
        GRANDCHILD_ALMOST_TOO_MANY,
    ):
        zone = isctest.zone.Zone(grandchild, isctest.template.ANS1, signed=True)
        zone.configure(csk=True)
        grandchildren_nsec.append(zone)

    grandchild_nsec3 = isctest.zone.Zone(
        GRANDCHILD3, isctest.template.ANS1, signed=True
    )
    grandchild_nsec3.configure(csk=True, nsec3=isctest.zone.Nsec3Params())

    child = isctest.zone.Zone(CHILD, isctest.template.ANS1, signed=True)
    child.delegations = grandchildren_nsec + [grandchild_nsec3]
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

    return {
        "trust_anchors": parent.trust_anchors(),
        "MAX_VALIDATIONS": str(MAX_VALIDATIONS_PER_FETCH),
    }


def _has_a(response, section, owner, address):
    rrset = response.get_rrset(section, owner, dns.rdataclass.IN, dns.rdatatype.A)
    return rrset is not None and any(rdata.address == address for rdata in rrset)


def _rrsig_signers(response, section, owner, covered):
    """
    (signer, algorithm) of every RRSIG covering owner/covered, in wire order.
    """
    rrsig = response.get_rrset(
        section, owner, dns.rdataclass.IN, dns.rdatatype.RRSIG, covers=covered
    )
    assert rrsig, response.to_text()
    return [(rdata.signer.to_text(), int(rdata.algorithm)) for rdata in rrsig]


def _ans_query_count(server, qname, qtype):
    """
    Number of times the mock auth server received qname/qtype.
    """
    return len(server.log.grep(f"Received {qname.rstrip('.')}/IN/{qtype} (ID="))


def _check_no_downgrade(response, qname):
    """
    The forged proof must not downgrade the signed namespace.
    """
    isctest.check.servfail(response)
    isctest.check.noadflag(response)
    assert not _has_a(response, response.answer, qname, FORGED_A), response.to_text()


def _check_refusal_logged(server, qname, expected_log):
    """
    Check that the validator logged why it refused the forged proof.

    Call this after the query has returned, never around it:
    watch_log_from_start() rescans named.run from the beginning, so the
    line is already there, and an assertion that fails inside a WatchLog
    context manager is masked on the way out by the "wait_for_*() was not
    called" exception __exit__ raises.  Keeping _check_no_downgrade()
    outside the block lets a real regression report the forged answer
    rather than a missing log line.
    """
    with server.watch_log_from_start() as watcher:
        watcher.wait_for_line(f"validating {qname.rstrip('.')}/A: {expected_log}")


@pytest.mark.asyncserver_test
def test_auth_serves_forged_grandparent_nsec(ans1):
    """
    Check the attacker's server, not the resolver.

    This queries ans1 directly, so ns2's validator never sees it and the
    test passes whether or not BIND rejects the forgery -- it is not a
    reproducer for #5967.  It guards the premise the reproducers below
    rest on: that c.p031.test is a secure delegation, and that a DS query
    for grand.c.p031.test is answered with an NSEC signed by the
    grandparent p031.test rather than by the real parent c.p031.test.  If
    ans1/ans.py ever stops serving that forgery, this fails here instead
    of quietly turning every test_resolver_rejects_* below into a pass.
    """
    child_ds = isctest.query.tcp(isctest.query.create(CHILD, "DS"), ans1.ip)
    isctest.check.noerror(child_ds)
    assert child_ds.get_rrset(
        child_ds.answer, CHILD, dns.rdataclass.IN, dns.rdatatype.DS
    ), child_ds.to_text()
    assert _rrsig_signers(child_ds, child_ds.answer, CHILD, dns.rdatatype.DS) == [
        (PARENT, GENUINE_ALGORITHM)
    ], child_ds.to_text()

    grandchild_ds = isctest.query.tcp(isctest.query.create(GRANDCHILD, "DS"), ans1.ip)
    isctest.check.noerror(grandchild_ds)
    nsec = grandchild_ds.get_rrset(
        grandchild_ds.authority, GRANDCHILD, dns.rdataclass.IN, dns.rdatatype.NSEC
    )
    assert nsec, grandchild_ds.to_text()
    assert nsec[0].next == dns.name.from_text(
        f"grandz.{CHILD}"
    ), grandchild_ds.to_text()
    assert _rrsig_signers(
        grandchild_ds, grandchild_ds.authority, GRANDCHILD, dns.rdatatype.NSEC
    ) == [(PARENT, GENUINE_ALGORITHM)], grandchild_ds.to_text()


def test_resolver_rejects_grandparent_nsec_downgrade(ns2, ans1):
    """
    Reproducer for #5967: an NSEC signed by the grandparent must not
    downgrade a secure delegation to insecure.  Here the forged proof
    arrives in a fresh DS fetch, so the refusal runs in
    fetch_callback_ds().
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK, "A"), ns2.ip), ATTACK
    )
    _check_refusal_logged(ns2, ATTACK, REFUSED_NSEC_LOG)

    # The rejected proof must also stop the insecurity walk: without the
    # early stop, the validator descends and asks the (attacker-controlled)
    # server for a DS at the attack name.
    assert _ans_query_count(ans1, ATTACK, "DS") == 0


def test_resolver_rejects_grandparent_nsec3_downgrade(ns2, ans1):
    """
    The same downgrade as above, with the forgery expressed as an NSEC3,
    which reaches is_insecure_referral()'s trynsec3 arm instead.
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK3, "A"), ns2.ip), ATTACK3
    )
    _check_refusal_logged(ns2, ATTACK3, REFUSED_NSEC3_LOG)

    assert _ans_query_count(ans1, ATTACK3, "DS") == 0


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
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK3_SIBLING, "A"), ns2.ip),
        ATTACK3_SIBLING,
    )
    _check_refusal_logged(ns2, ATTACK3_SIBLING, IGNORED_NSEC3_LOG)


@pytest.mark.asyncserver_test
def test_auth_serves_mixed_signer_grandparent_nsec(ans1):
    """
    Premise check for the #6321 reproducers below, again against ans1
    directly rather than the resolver.

    The DS query for each mixed-signer grandchild must be answered with
    the same grandparent-signed NSEC forgery as above, plus a second,
    dummy RRSIG that names the NSEC owner itself as signer and uses an
    algorithm the validator does not support.  The order of the two
    RRSIGs on the wire is the whole point, so it is checked here for
    both names: if dnspython ever started shuffling them, the reproducer
    would flap instead of failing cleanly.
    """
    for grandchild, expected in [
        (
            GRANDCHILD_DUMMY_FIRST,
            [(GRANDCHILD_DUMMY_FIRST, DUMMY_ALGORITHM), (PARENT, GENUINE_ALGORITHM)],
        ),
        (
            GRANDCHILD_DUMMY_LAST,
            [(PARENT, GENUINE_ALGORITHM), (GRANDCHILD_DUMMY_LAST, DUMMY_ALGORITHM)],
        ),
    ]:
        grandchild_ds = isctest.query.tcp(
            isctest.query.create(grandchild, "DS"), ans1.ip
        )
        isctest.check.noerror(grandchild_ds)
        nsec = grandchild_ds.get_rrset(
            grandchild_ds.authority, grandchild, dns.rdataclass.IN, dns.rdatatype.NSEC
        )
        assert nsec, grandchild_ds.to_text()
        assert nsec[0].next == dns.name.from_text(
            f"grandz.{CHILD}"
        ), grandchild_ds.to_text()
        signers = _rrsig_signers(
            grandchild_ds, grandchild_ds.authority, grandchild, dns.rdatatype.NSEC
        )
        assert signers == expected, grandchild_ds.to_text()


def test_resolver_rejects_mixed_signer_nsec_dummy_first(ns2, ans1):
    """
    Reproducer for #6321: the NSEC is still the grandparent's forgery from
    test_resolver_rejects_grandparent_nsec_downgrade(), and it still
    authenticates only through the grandparent's RRSIG.  But the RRSIG
    rdataset now starts with a dummy signature (unsupported algorithm,
    skipped by the validator) whose signer is the NSEC owner itself.  If
    the signer used to bound the NSEC's authority is taken from the first
    RRSIG rather than from the one that verified, the bound collapses to
    the queried name, the secure DS at c.p031.test is never consulted,
    and the forged answer below the secure delegation is accepted.
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_DUMMY_FIRST, "A"), ns2.ip),
        ATTACK_DUMMY_FIRST,
    )
    _check_refusal_logged(ns2, ATTACK_DUMMY_FIRST, REFUSED_MIXED_LOG)

    # A mixed-signer set is forged outright, so the walk must stop there
    # just like the plain grandparent forgery does.
    assert _ans_query_count(ans1, ATTACK_DUMMY_FIRST, "DS") == 0


def test_resolver_rejects_mixed_signer_nsec_dummy_last(ns2, ans1):
    """
    Control for the test above with the RRSIGs in the other order: the
    genuine grandparent signature first, the dummy second.  Whatever the
    resolver does with the mixed-signer rdataset must not depend on the
    wire order the attacker chooses.
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_DUMMY_LAST, "A"), ns2.ip),
        ATTACK_DUMMY_LAST,
    )
    _check_refusal_logged(ns2, ATTACK_DUMMY_LAST, REFUSED_MIXED_LOG)

    assert _ans_query_count(ans1, ATTACK_DUMMY_LAST, "DS") == 0


def test_resolver_rejects_mixed_signer_nsec_from_cache(ns2, ans1):
    """
    The dummy-first forgery again, with a second name below the same
    grandchild so that whatever the first walk left in the cache (the
    negative DS proof, complete with its mixed RRSIG rdataset, if the
    resolver accepted it) is what the insecurity walk finds this time.
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_DUMMY_FIRST, "A"), ns2.ip),
        ATTACK_DUMMY_FIRST,
    )

    ds_fetches = _ans_query_count(ans1, GRANDCHILD_DUMMY_FIRST, "DS")
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_DUMMY_FIRST_CACHED, "A"), ns2.ip),
        ATTACK_DUMMY_FIRST_CACHED,
    )
    _check_refusal_logged(ns2, ATTACK_DUMMY_FIRST_CACHED, REFUSED_MIXED_LOG)

    # As in test_resolver_rejects_downgrade_from_cached_proof(): no new DS
    # fetch for the grandchild proves the mixed proof came from the cache,
    # none for the attack name proves the walk stopped there.
    assert _ans_query_count(ans1, GRANDCHILD_DUMMY_FIRST, "DS") == ds_fetches
    assert _ans_query_count(ans1, ATTACK_DUMMY_FIRST_CACHED, "DS") == 0


@pytest.mark.asyncserver_test
def test_auth_serves_many_rrsig_grandparent_nsec(ans1):
    """
    Premise check for the RRSIG-count tests below, against ans1 directly.

    Both grandchildren must get the grandparent NSEC forgery with the
    intended number of RRSIGs, every one of them naming the grandparent
    as signer, and the single genuine signature last.
    """
    for grandchild, count in [
        (GRANDCHILD_TOO_MANY, MAX_VALIDATIONS_PER_FETCH),
        (GRANDCHILD_ALMOST_TOO_MANY, MAX_VALIDATIONS_PER_FETCH - 1),
    ]:
        grandchild_ds = isctest.query.tcp(
            isctest.query.create(grandchild, "DS"), ans1.ip
        )
        isctest.check.noerror(grandchild_ds)
        assert grandchild_ds.get_rrset(
            grandchild_ds.authority, grandchild, dns.rdataclass.IN, dns.rdatatype.NSEC
        ), grandchild_ds.to_text()
        signers = _rrsig_signers(
            grandchild_ds, grandchild_ds.authority, grandchild, dns.rdatatype.NSEC
        )
        assert len(signers) == count, grandchild_ds.to_text()
        assert all(signer == PARENT for signer, _ in signers), grandchild_ds.to_text()
        assert [alg for _, alg in signers] == [DUMMY_ALGORITHM] * (count - 1) + [
            GENUINE_ALGORITHM
        ], grandchild_ds.to_text()


def test_resolver_rejects_nsec_with_too_many_rrsigs(ns2, ans1):
    """
    An NSEC proof carrying at least max-validations-per-fetch RRSIGs is
    refused outright, before any signer is looked at.  The signatures
    here are uniform (all the grandparent's), so without the cap this
    would be the plain #5967 forgery and be refused for that reason
    instead; the log line pins which rule fired.
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_TOO_MANY, "A"), ns2.ip),
        ATTACK_TOO_MANY,
    )
    _check_refusal_logged(ns2, ATTACK_TOO_MANY, REFUSED_TOO_MANY_LOG)

    assert _ans_query_count(ans1, ATTACK_TOO_MANY, "DS") == 0


def test_resolver_bounds_nsec_just_below_rrsig_cap(ns2, ans1):
    """
    Control for the test above with one RRSIG fewer: the cap must not
    fire, the validator must still authenticate the NSEC through the
    genuine signature after skipping every dummy, and the proof must then
    be refused by the ordinary grandparent-signer bound.
    """
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_ALMOST_TOO_MANY, "A"), ns2.ip),
        ATTACK_ALMOST_TOO_MANY,
    )
    _check_refusal_logged(ns2, ATTACK_ALMOST_TOO_MANY, REFUSED_NSEC_LOG)

    assert _ans_query_count(ans1, ATTACK_ALMOST_TOO_MANY, "DS") == 0


def test_resolver_rejects_downgrade_from_cached_proof(ns2, ans1):
    """
    The same downgrade as above, with the forged proof already in the
    cache when the insecurity walk reaches it, so the refusal runs in
    seek_ds() rather than in fetch_callback_ds().
    """
    # Prime the cache: walking the insecurity proof for ATTACK fetches the
    # forged NODATA proof for GRANDCHILD/DS, which is validated and cached
    # independently of the failed A validation.
    isctest.check.servfail(isctest.query.tcp(isctest.query.create(ATTACK, "A"), ns2.ip))

    ds_fetches = _ans_query_count(ans1, GRANDCHILD, "DS")
    _check_no_downgrade(
        isctest.query.tcp(isctest.query.create(ATTACK_CACHED, "A"), ns2.ip),
        ATTACK_CACHED,
    )
    _check_refusal_logged(ns2, ATTACK_CACHED, REFUSED_NSEC_LOG)

    # No new DS fetch for GRANDCHILD confirms the proof really did come from
    # the cache; none for ATTACK_CACHED confirms the walk stopped there.
    assert _ans_query_count(ans1, GRANDCHILD, "DS") == ds_fetches
    assert _ans_query_count(ans1, ATTACK_CACHED, "DS") == 0
