############################################################################
# Copyright (C) Internet Systems Consortium, Inc. ("ISC")
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, you can obtain one at https://mozilla.org/MPL/2.0/.
#
# See the COPYRIGHT file distributed with this work for additional
# information regarding copyright ownership.
############################################################################

import os
import re

import gitlab

# Helper functions and variables

def added_lines(target_branch, paths):
    import subprocess
    subprocess.check_output(['/usr/bin/git', 'fetch', '--depth', '1', 'origin',
                             target_branch])
    diff = subprocess.check_output(['/usr/bin/git', 'diff', 'FETCH_HEAD..',
                                    '--'] + paths)
    added_lines = []
    for line in diff.splitlines():
        if line.startswith(b'+') and not line.startswith(b'+++'):
            added_lines.append(line)
    return added_lines

def lines_containing(lines, string):
    return [l for l in lines if bytes(string, 'utf-8') in l]

issue_or_mr_id_regex = re.compile(br'\[(GL [#!]|RT #)[0-9]+\]')
release_notes_regex = re.compile(r'doc/(arm|notes)/notes-.*\.(rst|xml)')

# Source: https://docs.gitlab.com/user/project/issues/managing_issues/#default-closing-pattern
ISSUE_CLOSING_REGEX = r"\b((?:[Cc]los(?:e[sd]?|ing)|\b[Ff]ix(?:e[sd]|ing)?|\b[Rr]esolv(?:e[sd]?|ing)|\b[Ii]mplement(?:s|ed|ing)?)(:?) +(?:(?:issues? +)?%{issue_ref}(?:(?: *,? +and +| *,? *)?)|([A-Z][A-Z0-9_]+-\d+))+)"
ISSUE_URL = r"https://gitlab\.isc\.org/isc-projects/bind9/-/(?:issues|work_items)/"
ISSUE_REF = rf"(?P<prefix>(isc-projects/bind9)?#|{ISSUE_URL})(?P<id>[0-9]+)"
full_regex = ISSUE_CLOSING_REGEX.replace("%{issue_ref}", ISSUE_REF)
mr_issue_link_regex = re.compile(full_regex, re.IGNORECASE | re.MULTILINE)
issue_ref_regex = re.compile(ISSUE_REF, re.IGNORECASE)

modified_files = danger.git.modified_files
affected_files = (
    danger.git.modified_files + danger.git.created_files + danger.git.deleted_files
)
mr_labels = danger.gitlab.mr.labels
target_branch = danger.gitlab.mr.target_branch
is_backport = "Backport" in mr_labels or "Backport::Partial" in mr_labels
is_full_backport = is_backport and "Backport::Partial" not in mr_labels

gl = gitlab.Gitlab(
    url=f"https://{os.environ['CI_SERVER_HOST']}",
    private_token=os.environ["DANGER_GITLAB_API_TOKEN"],
)
proj = gl.projects.get(os.environ["CI_PROJECT_ID"])
mr = proj.mergerequests.get(os.environ["CI_MERGE_REQUEST_IID"])

###############################################################################
# COMMIT MESSAGES
###############################################################################
#
# - FAIL if any of the following is true for any commit on the MR branch:
#
#     * The subject line starts with "fixup!" or "Apply suggestion".
#
#     * The subject line contains a trailing dot.
#
#     * There is no empty line between the subject line and the log message.
#
# - WARN if any of the following is true for any commit on the MR branch:
#
#     * The length of the subject line for a non-merge commit exceeds 72
#       characters.
#
#     * There is no log message present (i.e. commit only has a subject) and
#       the subject line does not contain any of the following strings:
#       "fixup!", " CHANGES ", " release note".
#
#     * Any line of the log message is longer than 72 characters.  This rule is
#       not evaluated for:
#
#         - lines starting with four spaces, which allows long lines to be
#           included in the commit log message by prefixing them with four
#           spaces (useful for pasting compiler warnings, static analyzer
#           messages, log lines, etc.),
#
#         - lines which contain references (i.e. those starting with "[1]",
#           "[2]", etc.) which allows e.g. long URLs to be included in the
#           commit log message.

fixup_error_logged = False
for commit in danger.git.commits:
    message_lines = commit.message.splitlines()
    subject = message_lines[0]
    if (not fixup_error_logged and
            (subject.startswith('fixup!') or
             subject.startswith('Apply suggestion'))):
        fail('Fixup commits are still present in this merge request. '
             'Please squash them before merging.')
        fixup_error_logged = True
    if len(subject) > 72 and not subject.startswith('Merge branch '):
        warn(
            f'Subject line for commit {commit.sha} is too long: '
            f'```{subject}``` ({len(subject)} > 72 characters).'
        )
    if subject[-1] == '.':
        fail(f'Trailing dot found in the subject of commit {commit.sha}.')
    if len(message_lines) > 1 and message_lines[1]:
        fail(f'No empty line after subject for commit {commit.sha}.')
    if (len(message_lines) < 3 and
            'fixup! ' not in subject and
            ' CHANGES ' not in subject and
            ' release note' not in subject):
        warn(f'Please write a log message for commit {commit.sha}.')
    for line in message_lines[2:]:
        if (len(line) > 72 and
                not line.startswith('    ') and
                not re.match(r'\[[0-9]+\]', line)):
            warn(
                f'Line too long in log message for commit {commit.sha}: '
                f'```{line}``` ({len(line)} > 72 characters).'
            )

###############################################################################
# BACKPORT & VERSION LABELS
###############################################################################
#
# FAIL if any of the following is true for the merge request:
#
# * The MR is marked as Backport and the number of version labels set is
#   different than 1.  (For backports, the version label is used for indicating
#   its target branch.  This is a rather ugly attempt to address a UI
#   deficiency - the target branch for each MR is not visible on milestone
#   dashboards.)
#
# * The MR is not marked as "Backport" nor any version label is set.  (If the
#   merge request is not a backport, version labels are used for indicating
#   backporting preferences.)
#
# * The Backport MR doesn't have target branch in the merge request title.
#
# * The Backport MR doesn't link to the original MR is its description.
#
# * The original MR linked to from Backport MR hasn't been merged.

BACKPORT_OF_RE = re.compile(
    r"Backport\s+of.*(merge_requests/|!)([0-9]+)", flags=re.IGNORECASE
)
backport_desc = BACKPORT_OF_RE.search(danger.gitlab.mr.description)
version_labels = [l for l in mr_labels if l.startswith("v9.")]
if is_backport:
    if len(version_labels) != 1:
        fail(
            "This MR was marked as *Backport*. "
            "Please also set exactly one version label (*v9.x*)."
        )
    else:
        mr_title_version = f"[{version_labels[0].replace('v9.', '9.').replace(' (EoL)', '')}]"
        if mr_title_version not in danger.gitlab.mr.title:
            fail(
                "Backport MRs must have their target branch in the "
                f"title. Please put `{mr_title_version}` in the MR title."
            )
    if backport_desc is None:
        fail(
            "Backport MRs must link to the original MR. Please put "
            "`Backport of MR !XXXX` in the MR description."
        )
    else:  # backport MR is linked to original MR
        original_mr_id = backport_desc.groups()[1]
        original_mr = proj.mergerequests.get(original_mr_id)
        if original_mr.state != "merged":
            fail(
                f"Original MR !{original_mr_id} has not been merged. "
                "Please re-run `danger` check once it's merged."
            )
        else:  # check for commit IDs once original MR is merged
            original_mr_commits = list(original_mr.commits(all=True))
            backport_mr_commits = list(mr.commits(all=True))
            missing_commits = []
            for orig_id in (o.id for o in original_mr_commits):
                if not any(b for b in backport_mr_commits if orig_id in b.message):
                    missing_commits.append(orig_id)
            if missing_commits:
                msg = (
                    f"The following commits from original MR !{original_mr_id} "
                    "are not referenced in any of the backport commits:"
                )
                msg += "<ul>"
                msg += "".join(f"<li>{orig_id}</li>" for orig_id in missing_commits)
                msg += "</ul>"
                if not is_full_backport:
                    message(msg)
                else:
                    msg += (
                        "Please use `-x` when cherry-picking to include "
                        "the full original commit ID. Alternatively, use the "
                        "`Backport::Partial` label if not all original "
                        "commits are meant to be backported."
                    )
                    fail(msg)
if not is_backport and not version_labels:
    fail(
        "If this merge request is a backport, set the *Backport* label and "
        "a single version label (*v9.x*) indicating the target branch. "
        "If not, set version labels for all targeted backport branches."
    )

###############################################################################
# OTHER LABELS
###############################################################################
#
# WARN if any of the following is true for the merge request:
#
# * The "Review" label is not set.  (It may be intentional, but rarely is.)
#
# * The "Review" label is set, but the "LGTM" label is not set.  (This aims to
#   remind developers about the need to set the latter on merge requests which
#   passed review.)

if 'Review' not in mr_labels:
    warn('This merge request does not have the *Review* label set. '
         'Please set it if you would like the merge request to be reviewed.')
elif 'LGTM (Merge OK)' not in mr_labels:
    warn('This merge request is currently in review. '
         'It should not be merged until it is marked with the *LGTM* label.')

###############################################################################
# SYSTEM TEST INFRASTRUCTURE
###############################################################################
#
# WARN if the merge request is not a backport, changes the system test
# infrastructure, and any of the following is true:
#
# * It targets main and is not labeled for backporting to all branches we
#   might backport tests to.
#
# * It targets one of those branches, its -sub edition, or a security-* branch
#   directly.  (Unless we do something non-standard, every such change should
#   come from main and reach the other branches by backport or rebase.)
#
# (System tests are only easy to backport while the infrastructure is in sync
# on all those branches.)

TEST_INFRA_BACKPORT_LABELS = ["v9.20", "v9.18", "v9.16", "v9.11"]
TEST_INFRA_MAX_LISTED_FILES = 10

test_infra_regex = re.compile(
    r"""
    bin/tests/system/
    (
        isctest/            # the isctest package
      | _common/            # shared configuration and zone templates
      | conftest\.py        # pytest runner
      | pytest\.ini
      | ans\.py             # zone-only ans.py server
      | \w+_checker\.py     # pylint plugins
    )
    """,
    re.VERBOSE,
)
test_infra_changes = sorted(filter(test_infra_regex.match, affected_files))
test_infra_oldest_label = f"~{TEST_INFRA_BACKPORT_LABELS[-1]}"
test_infra_missing_labels = [
    f"~{label}" for label in TEST_INFRA_BACKPORT_LABELS if label not in mr_labels
]

test_infra_advice = None
if target_branch == "main":
    if test_infra_missing_labels:
        test_infra_advice = (
            "Please consider backporting this merge request down to "
            f"{test_infra_oldest_label} (missing: "
            f"{', '.join(test_infra_missing_labels)}), or moving the test "
            "infrastructure changes into a separate merge request that will "
            "be backported to all of those branches."
        )
elif re.fullmatch(r"security-main|(security-)?bind-9\.\d+(-sub)?", target_branch):
    test_infra_advice = (
        "By default, every test infrastructure change should come from `main`: "
        "please consider moving this one into a separate merge request for "
        f"`main` that will be backported down to {test_infra_oldest_label}."
    )

if test_infra_changes and test_infra_advice and not is_backport:
    listed_files = [
        f"- `{path}`" for path in test_infra_changes[:TEST_INFRA_MAX_LISTED_FILES]
    ]
    if len(test_infra_changes) > TEST_INFRA_MAX_LISTED_FILES:
        more = len(test_infra_changes) - TEST_INFRA_MAX_LISTED_FILES
        listed_files.append(f"- ... and {more} more")
    warn(
        "This merge request changes the system test infrastructure.  System "
        "tests are only easy to backport while that code is in sync on all "
        f"branches we might backport tests to.  {test_infra_advice}  "
        "Contact QA if in doubt.  This message was triggered by changes to "
        "the following files:\n\n" + "\n".join(listed_files)
    )

###############################################################################
# ANS.PY SERVERS
###############################################################################

ans_py_regex = re.compile(
    r"""
    bin/tests/system/
    (
        [^/]+/ans\d+/ans\.py    # ans.py servers
      | [^/]+/\w+_ans\.py       # shared ans.py helpers
      | isctest/asyncserver/    # core AsyncDnsServer code
    )
    """,
    re.VERBOSE,
)
ans_py_changes = list(
    filter(ans_py_regex.match, danger.git.created_files + danger.git.modified_files)
)

try:
    ans_py_reviewers = re.split(r"[,\s]+", os.environ["DANGER_ANS_PY_REVIEWERS"])
except KeyError:
    ans_py_reviewers = []

needs_review = ans_py_changes and ans_py_reviewers and "ans.py OK" not in mr_labels

if needs_review and not is_backport:
    message(
        "This merge request modifies `ans.py` server code.  Please ensure "
        "it is approved by "
        f"{' or '.join('@' + username for username in ans_py_reviewers)} "
        "before merging."
    )

###############################################################################
# ISSUE IDENTIFIERS
###############################################################################
#
# WARN if the MR description links an issue with the `Closes` or `Fixes` keyword,
# but it does not follow the preferred `Closes #xxxx, #yyyy, ...` style in the
# public BIND 9 project. For MRs in any other project it becomes
# `Closes isc-projects/bind9#xxxx, isc-projects/bind9#yyyy, ...`.

proj_path = ""
if proj.path_with_namespace != "isc-projects/bind9":
    proj_path = "isc-projects/bind9"

for mr_issue_link in mr_issue_link_regex.finditer(danger.gitlab.mr.description or ""):
    text = mr_issue_link.group(0)
    if not re.fullmatch(rf"Closes {proj_path}#\d+(, {proj_path}#\d+)*", text):
        issue_ids = sorted(
            int(issue.group("id")) for issue in issue_ref_regex.finditer(text)
        )
        issue_ids_hint = ", ".join(f"{proj_path}#{issue_id}" for issue_id in issue_ids)
        warn(
            "The MR description does not follow the preferred format to link issues."
            f" Use `Closes {issue_ids_hint}` instead."
        )

###############################################################################
# PAIRWISE TESTING
###############################################################################
#
# FAIL if the merge request adds any new ./configure switch without an
# associated annotation used for pairwise testing.

configure_added_lines = added_lines(target_branch, ['configure.ac'])
switches_added = (lines_containing(configure_added_lines, 'AC_ARG_ENABLE') +
                  lines_containing(configure_added_lines, 'AC_ARG_WITH'))
annotations_added = lines_containing(configure_added_lines, '# [pairwise: ')
if len(switches_added) > len(annotations_added):
    fail('This merge request adds at least one new `./configure` switch that '
         'is not annotated for pairwise testing purposes.')

###############################################################################
# SYSTEM TESTS
###############################################################################
#
# FAIL if the merge request adds a tests_*.py module next to a shell test.  The
# pytest runner does not support those, and the legacy runner does not run
# pytest modules at all, so a test cherry-picked from a newer branch, where it
# can sit next to a shell test, would never run.

SYSTEM_TEST_MODULE_RE = re.compile(r"^bin/tests/system/([^/]+)/tests_[^/]*\.py$")

for path in danger.git.created_files:
    match = SYSTEM_TEST_MODULE_RE.match(path)
    if match is None:
        continue
    test = match.group(1)
    if os.path.exists(f"bin/tests/system/{test}/tests.sh"):
        fail(
            f"`{path}` is added next to the `{test}` shell test, which the "
            "pytest runner does not support on this branch. Please move it "
            "to a system test directory of its own."
        )
