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

from types import ModuleType
from typing import TYPE_CHECKING

import importlib

if TYPE_CHECKING:
    from . import (  # pylint: disable=redefined-builtin
        algorithms,
        asyncserver,
        check,
        hypothesis,
        instance,
        kasp,
        log,
        mark,
        name,
        query,
        rndc,
        run,
        template,
        text,
        tools,
        transfer,
        util,
        vars,
        zone,
    )

__all__ = [
    "algorithms",
    "asyncserver",
    "check",
    "hypothesis",
    "instance",
    "kasp",
    "log",
    "mark",
    "name",
    "query",
    "rndc",
    "run",
    "template",
    "text",
    "tools",
    "transfer",
    "util",
    "vars",
    "zone",
]


def __dir__() -> list[str]:
    return __all__


def __getattr__(name: str) -> ModuleType:
    """
    Import a submodule from the list above when the caller uses it for
    the first time.  The import of all the submodules takes much time,
    and a standalone tool (python -m isctest.tools.<name>) does not use
    them.
    """
    if name in __all__:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
