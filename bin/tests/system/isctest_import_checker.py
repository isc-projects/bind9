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

from pylint.checkers import BaseChecker

import isctest


class IsctestImportsChecker(BaseChecker):
    name = "isctest-imports"

    msgs = {
        "W9007": (
            "Redundant 'import %s'; 'import isctest' loads it on first use",
            "isctest-redundant-submodule-import",
            "Emitted when a test imports a submodule that the isctest package "
            "loads on first use.",
        ),
    }

    def visit_import(self, node):
        if self._in_isctest_library(node):
            return
        for name, _asname in node.names:
            package, submodule, *_ = name.split(".") + [""]
            if package == "isctest" and submodule in isctest.__all__:
                self.add_message(
                    "isctest-redundant-submodule-import", node=node, args=(name,)
                )

    @staticmethod
    def _in_isctest_library(node):
        """
        The modules of the package import each other explicitly; the tests
        the package carries follow the rule for tests.
        """
        parts = Path(node.root().file).parts
        if "isctest" not in parts:
            return False
        return "tests" not in parts[parts.index("isctest") :]


def register(linter):
    linter.register_checker(IsctestImportsChecker(linter))
