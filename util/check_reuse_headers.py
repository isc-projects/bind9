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
Read the output of reuse lint --json and report the files whose license
REUSE.toml declares but which also carry a license notice of their own
that names ISC as the only copyright holder.
"""

from typing import Any

import json
import sys

ISC = "Internet Systems Consortium"


def redundant_notice(entry: dict[str, Any]) -> bool:
    sources = {copyright["source_type"] for copyright in entry["copyrights"]}
    own = [
        copyright["value"]
        for copyright in entry["copyrights"]
        if copyright["source_type"] == "file-header"
    ]
    return "reuse-toml" in sources and bool(own) and all(ISC in value for value in own)


def main() -> int:
    found = sorted(
        entry["path"]
        for entry in json.load(sys.stdin)["files"]
        if redundant_notice(entry)
    )

    for path in found:
        print(
            f"{path}: its license is declared in REUSE.toml, remove the notice",
            file=sys.stderr,
        )

    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
