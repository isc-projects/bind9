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
Compare two files holding dig output, ignoring record order and TTLs.

This is a textual comparison, and a deliberately faithful port of the
Perl digcomp.pl that legacy tests.sh scripts were written against.  The
behaviour below is relied upon by its callers; do not "fix" it:

- Only two things are compared: the status of the response and the
  records.  All other lines starting with ';' are skipped, so the
  records of all sections are pooled and the question and the OPT
  pseudosection never take part.
- The status is the token following "status:", trailing comma
  included.  The last such line wins; a file without one has the
  status "none".
- A record is a line of five whitespace-separated fields: name, TTL,
  class, type and value.  The TTL is ignored, the rest is compared
  verbatim: names are case-sensitive and whitespace inside the value is
  significant.  A line with four fields is a record with an empty
  value.  Any other line is ignored.
- --lc lowercases the name and the value, not the class and the type.
- If a record occurs more than one time in the first file, the script
  reports it, but this is not a failure.  The script keeps only one copy
  of the record.
- If a record occurs more than one time in the second file, this is a
  failure.  Each record in the first file can match only one record in
  the second file.
- The two rules above do not apply to the SOA records at the zone apex.
  A zone transfer starts and ends with the same SOA record.  The script
  gives a number to each of these records, in the sequence in which
  they occur in each file.  Thus the two files must contain the same
  SOA records in the same sequence.  The zone apex is the owner name of
  the first SOA record in the first file.

Nothing is printed when the files match; legacy callers treat any
output as a failure report.
"""

import argparse
import re
import sys

STATUS = re.compile(r"^;.+status:\s+(\S+).+$", re.ASCII)
RECORD = re.compile(r"^(\S+)\s+\S+\s+(\S+)\s+(\S+)\s+(.+)$", re.ASCII)
RECORD_NO_VALUE = re.compile(r"^(\S+)\s+\S+\s+(\S+)\s+(\S+)\s*$", re.ASCII)

Record = tuple[str, str, str, str]


def _parse(path: str, lowercase: bool) -> tuple[str, list[tuple[Record, str]]]:
    """
    Return the status and the records of a file, each record paired
    with the line it comes from.
    """
    with open(path, encoding="utf-8") as f:
        data = f.read()

    status = "none"
    records = []
    for line in data.split("\n"):
        match = STATUS.match(line)
        if match:
            status = match.group(1)
        if line.startswith(";"):
            continue
        # The order matters: a four-field line with trailing whitespace
        # is a five-field record with a whitespace value.
        match = RECORD.match(line)
        if match:
            name, rdclass, rdtype, value = match.groups()
        else:
            match = RECORD_NO_VALUE.match(line)
            if not match:
                continue
            name, rdclass, rdtype = match.groups()
            value = ""
        if lowercase:
            name = name.lower()
            value = value.lower()
        records.append(((name, rdclass, rdtype, value), line))
    return status, records


def compare(file1: str, file2: str, lowercase: bool = False) -> tuple[bool, str]:
    """
    Compare two files with dig output.  Return whether they match and
    the report of the differences found.
    """
    same = True
    report = []
    soa_name = None

    status1, records = _parse(file1, lowercase)
    entries: dict[Record, str] = {}
    soa_count = 0
    for (name, rdclass, rdtype, value), line in records:
        if rdtype == "SOA":
            if soa_name is None:
                soa_name = name
            if name == soa_name:
                name += str(soa_count)
                soa_count += 1
        key = (name, rdclass, rdtype, value)
        if key in entries:
            report.append(f"Duplicate entry in {file1}:")
            report.append(f"> {line}")
            report.append(f"< {entries[key]}")
        else:
            entries[key] = line

    status2, records = _parse(file2, lowercase)
    only_in_file2 = []
    soa_count = 0
    for (name, rdclass, rdtype, value), line in records:
        if rdtype == "SOA" and name == soa_name:
            name += str(soa_count)
            soa_count += 1
        key = (name, rdclass, rdtype, value)
        if key in entries:
            del entries[key]
        else:
            only_in_file2.append(f"> {line}")
    if only_in_file2:
        same = False
        report.append(f"Only in {file2} (missing from {file1}):")
        report.extend(only_in_file2)

    only_in_file1 = [f"< {line}" for line in entries.values()]
    if only_in_file1:
        same = False
        report.append(f"Only in {file1} (missing from {file2}):")
        report.extend(only_in_file1)

    if status1 != status2:
        same = False
        report.append(f"< status: {status1}")
        report.append(f"> status: {status2}")

    return same, "".join(f"{line}\n" for line in report)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="digcomp",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--lc", action="store_true", help="lowercase names and values first"
    )
    parser.add_argument("file1")
    parser.add_argument("file2")
    args = parser.parse_args()

    try:
        same, report = compare(args.file1, args.file2, args.lc)
    except OSError as exc:
        print(f"open: {exc.filename}: {exc.strerror}", file=sys.stderr)
        sys.exit(exc.errno)
    sys.stdout.write(report)
    sys.exit(0 if same else 1)


if __name__ == "__main__":
    main()
