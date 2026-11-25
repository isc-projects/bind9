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

import os
import subprocess


def test_number_of_cpus(ns1, templates):
    ns1.stop()

    templates.render(
        f"{ns1.identifier}/named.args",
        {"cpus": "-n 512"},
    )

    failed = False
    try:
        ns1.start(["--noclean", "--restart", "--port", os.environ["PORT"]])
    except subprocess.CalledProcessError:
        failed = True
    assert failed
    assert len(ns1.log.grep("number of cpus must be less than 512")) == 1
