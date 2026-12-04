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
isctest.tools.digcomp self-test
Pin down the comparison rules legacy tests.sh scripts rely on.
"""

import pytest

from isctest.tools import digcomp

NOERROR = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
NXDOMAIN = ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n"
A = "a.example.\t300\tIN\tA\t10.0.0.1\n"
NS = "example.\t300\tIN\tNS\tns.example.\n"
SOA = "example.\t300\tIN\tSOA\tns. hostmaster. 1 0 0 0 0\n"


def compare(tmp_path, data1, data2, lowercase=False):
    (tmp_path / "file1").write_text(data1, encoding="utf-8")
    (tmp_path / "file2").write_text(data2, encoding="utf-8")
    same, report = digcomp.compare(
        str(tmp_path / "file1"), str(tmp_path / "file2"), lowercase
    )
    return same, report.replace(f"{tmp_path}/", "")


@pytest.mark.parametrize(
    "data1, data2",
    [
        pytest.param(NOERROR + A + NS, NOERROR + NS + A, id="order"),
        pytest.param(A, A.replace("300", "5"), id="ttl"),
        pytest.param(NOERROR + A, NOERROR.replace("id: 1", "id: 2") + A, id="id"),
        pytest.param(
            A + NS,
            ";; ANSWER SECTION:\n" + A + "\n" + NS,
            id="comment-and-blank-lines",
        ),
        pytest.param(A, ";a.example.\t\tIN\tA\n" + A, id="question"),
        pytest.param(A, A.replace("\t", "  "), id="field-separators"),
        pytest.param(SOA + A + NS + SOA, SOA + NS + A + SOA, id="axfr"),
        pytest.param("a 300 IN APL\n", "a 5 IN APL\t\n", id="no-value"),
        pytest.param(A, A + "a.example.\t300\tIN\n\t\t10.0.0.2 )\n", id="other-lines"),
    ],
)
def test_same(tmp_path, data1, data2):
    assert compare(tmp_path, data1, data2) == (True, "")


@pytest.mark.parametrize(
    "data1, data2, report",
    [
        pytest.param(
            A + NS,
            A,
            "Only in file1 (missing from file2):\n< " + NS,
            id="missing-from-file2",
        ),
        pytest.param(
            A,
            A + NS,
            "Only in file2 (missing from file1):\n> " + NS,
            id="missing-from-file1",
        ),
        pytest.param(
            A,
            A + A,
            "Only in file2 (missing from file1):\n> " + A,
            id="repeated-in-file2",
        ),
        pytest.param(
            A,
            A.upper(),
            "Only in file2 (missing from file1):\n> "
            + A.upper()
            + "Only in file1 (missing from file2):\n< "
            + A,
            id="case",
        ),
        pytest.param(
            'a 300 IN TXT "a "\n',
            'a 300 IN TXT "a  "\n',
            'Only in file2 (missing from file1):\n> a 300 IN TXT "a  "\n'
            'Only in file1 (missing from file2):\n< a 300 IN TXT "a "\n',
            id="whitespace-in-value",
        ),
        pytest.param(
            SOA + A + SOA,
            SOA + A,
            "Only in file1 (missing from file2):\n< " + SOA,
            id="axfr-one-soa-missing-from-file2",
        ),
        pytest.param(
            SOA + A,
            SOA + A + SOA,
            "Only in file2 (missing from file1):\n> " + SOA,
            id="axfr-one-soa-missing-from-file1",
        ),
        pytest.param(
            NOERROR + A,
            NXDOMAIN + A,
            "< status: NOERROR,\n> status: NXDOMAIN,\n",
            id="status",
        ),
        pytest.param(
            NOERROR + A,
            A,
            "< status: NOERROR,\n> status: none\n",
            id="status-missing",
        ),
    ],
)
def test_different(tmp_path, data1, data2, report):
    assert compare(tmp_path, data1, data2) == (False, report)


def test_repeated_in_file1(tmp_path):
    line = A.replace("300", "5")
    assert compare(tmp_path, A + line, A) == (
        True,
        "Duplicate entry in file1:\n> " + line + "< " + A,
    )


def test_lowercase(tmp_path):
    upper = "A.EXAMPLE.\t300\tIN\tCNAME\tB.EXAMPLE.\n"
    lower = "a.example.\t300\tIN\tCNAME\tb.example.\n"
    assert compare(tmp_path, upper, lower, lowercase=True) == (True, "")
    # The class and the type are compared as they are.
    assert compare(tmp_path, upper, upper.lower(), lowercase=True) == (
        False,
        "Only in file2 (missing from file1):\n> "
        + upper.lower()
        + "Only in file1 (missing from file2):\n< "
        + upper,
    )
