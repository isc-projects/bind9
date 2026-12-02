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

import glob
import os
import re

import gitlab

# Helper functions and variables


def added_lines(target_branch, paths):
    import subprocess

    # Hazard fetches the target branch itself, so there is no need to fetch it
    # explicitly using `git fetch --depth 1000 origin <target_branch>`.  The
    # refs/remotes/origin/<target_branch> ref is also expected to be readily
    # usable by the time this file is executed.

    diff = subprocess.check_output(
        ["/usr/bin/git", "diff", f"origin/{target_branch}...", "--"] + paths
    )
    added_lines = []
    for line in diff.splitlines():
        if line.startswith(b"+") and not line.startswith(b"+++"):
            added_lines.append(line)
    return added_lines


def lines_containing(lines, string):
    return [l for l in lines if bytes(string, "utf-8") in l]


rdata_regex = re.compile(r"lib/dns/rdata/")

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
mr_title = re.sub(r"^Draft:\s*", r"", danger.gitlab.mr.title)
mr_labels = danger.gitlab.mr.labels
source_branch = danger.gitlab.mr.source_branch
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
# MERGE REQUEST INFORMATION
###############################################################################
#
# - FAIL if the MR title doesn't have the expected format
#
# - FAIL if the MR title doesn't contain changelog action
#
# - FAIL if the MR title doesn't contain changelog audience

MR_TITLE_RE = re.compile(
    r"^(\[9\.[0-9]{2}(-S)?\])?\s*(\[[^]]*\]\s*)?((chg|fix|new|rem|sec):)?\s*((dev|usr|pkg|doc|test|ci|nil)\s*:)?\s*([^\n]*)$",
)
mr_title_match = MR_TITLE_RE.match(mr_title)
mr_title_cve = mr_title_match.group(3) if mr_title_match else None
mr_title_action = mr_title_match.group(5) if mr_title_match else None
mr_title_audience = mr_title_match.group(7) if mr_title_match else None

if not mr_title_match:
    fail("Merge request's title is invalid. Fix it or contact QA for assistance.")
else:
    if mr_title_action is None:
        fail(
            "Add one of `chg:`|`fix:`|`new:`|`rem:`|`sec:` to the MR title to [categorize this change](https://gitlab.isc.org/isc-projects/bind9/-/wikis/BIND-development-workflow#mr-title)."
        )
    if mr_title_audience is None:
        fail(
            "Add one of `dev:`|`usr:`|`pkg:`|`doc:`|`test:`|`ci:`|`nil:` to the MR title as [intended audience](https://gitlab.isc.org/isc-projects/bind9/-/wikis/BIND-development-workflow#mr-title)."
        )

###############################################################################
# BRANCH NAME
###############################################################################
#
# - FAIL if the source branch of the merge request includes an old-style
#   "-v9_x" or "-v9.x" suffix.

branch_name_regex = r"^(?P<base>.*?)(?P<suffix>-v9[_.](?P<version>[0-9]+))$"
match = re.match(branch_name_regex, source_branch)
if match:
    fail(
        f"Source branch name `{source_branch}` includes an old-style version "
        f"suffix (`{match.group('suffix')}`). Using such suffixes is now "
        "deprecated. Please resubmit the merge request with the branch name "
        f"set to `{match.group('base')}-bind-9.{match.group('version')}`."
    )

###############################################################################
# COMMIT MESSAGES
###############################################################################
#
# - FAIL if any of the following is true for any commit on the MR branch:
#
#     * The subject line starts with "fixup!", "amend!" or "Apply suggestion".
#
#     * The subject line starts with a prohibited word indicating a work in
#       progress commit (e.g. "WIP").
#
#     * The subject line contains a changelog action.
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

PROHIBITED_WORDS_RE = re.compile(
    "^(WIP|wip|DROP|drop|DROPME|checkpoint|experiment|TODO|todo)[^a-zA-Z]"
)
# Names of well-known AI coding assistants.  CONTRIBUTING.md forbids
# them from being listed in `Co-Authored-By` or `Signed-off-by`
# trailers.
LLM_AGENT_NAMES_RE = (
    r"\b("
    r"claude|anthropic|"
    r"codex|openai|chatgpt|gpt-[0-9]|"
    r"mistral|"
    r"copilot|"
    r"gemini|bard|"
    r"cursor|"
    r"devin|cognition|"
    r"aider|"
    r"sourcegraph|"
    r"codewhisperer"
    r")\b"
)
LLM_COAUTHORED_BY_RE = re.compile(
    r"^Co-Authored-By:.*" + LLM_AGENT_NAMES_RE,
    re.IGNORECASE | re.MULTILINE,
)
LLM_SIGNED_OFF_BY_RE = re.compile(
    r"^Signed-off-by:.*" + LLM_AGENT_NAMES_RE,
    re.IGNORECASE | re.MULTILINE,
)
# The `Claude-Session` trailer added by Claude Code is not allowed in
# BIND 9 commit messages.
CLAUDE_SESSION_TRAILER_RE = re.compile(
    r"^Claude-Session:", re.IGNORECASE | re.MULTILINE
)
COAUTHORED_BY_RE = re.compile(r"^Co-Authored-By:.*$", re.IGNORECASE | re.MULTILINE)
# A trailer pointing at an @isc.org address is a human co-author; there
# is no point in asking for confirmation.
HUMAN_COAUTHORED_BY_RE = re.compile(
    r"^Co-Authored-By:\s+.*<[^<>@\s]+@isc\.org>$", re.IGNORECASE
)
fixup_error_logged = False
for commit in danger.git.commits:
    message_lines = commit.message.splitlines()
    subject = message_lines[0]
    is_merge = len(commit.parents) >= 2
    is_fixup = (
        subject.startswith("fixup!")
        or subject.startswith("amend!")
        or subject.startswith("Apply suggestion")
    )
    if not fixup_error_logged and is_fixup:
        fail(
            "Fixup commits are still present in this merge request. "
            "Please squash them before merging."
        )
        fixup_error_logged = True
    match = PROHIBITED_WORDS_RE.search(subject)
    if match:
        fail(
            f"Prohibited keyword `{match.groups()[0]}` detected "
            f"at the start of a subject line in commit {commit.sha}."
        )
    match = LLM_COAUTHORED_BY_RE.search(commit.message)
    if match:
        fail(
            f"Commit {commit.sha} contains a `Co-Authored-By` trailer "
            f"naming an AI tool (`{match.group(1)}`). Per `CONTRIBUTING.md`, "
            "AI agents are not co-authors and must not be listed with "
            "`Co-Authored-By`. Remove it."
        )
    else:
        for coauthor_line in COAUTHORED_BY_RE.findall(commit.message):
            if HUMAN_COAUTHORED_BY_RE.match(coauthor_line.strip()):
                continue
            message(
                f"Commit {commit.sha} contains a `Co-Authored-By` trailer: "
                f"```{coauthor_line}```. Ensure the named co-author is a "
                "human contributor.  AI tools are not co-authors."
            )
    match = LLM_SIGNED_OFF_BY_RE.search(commit.message)
    if match:
        fail(
            f"Commit {commit.sha} contains a `Signed-off-by` trailer "
            f"naming an AI tool (`{match.group(1)}`). Per `CONTRIBUTING.md`, "
            "only humans can legally certify the Developer Certificate of "
            "Origin; AI agents must not add `Signed-off-by` tags. Remove it."
        )
    if CLAUDE_SESSION_TRAILER_RE.search(commit.message):
        fail(
            f"Commit {commit.sha} contains a `Claude-Session` trailer, "
            "which is not allowed. Remove it."
        )
    match = MR_TITLE_RE.match(subject)
    if match and match.group(5) is not None and not is_merge:
        fail(
            f"Changelog action `{match.group(5)}` detected in non-merge"
            f"commit {commit.sha}. Use MR title instead."
        )
    if len(subject) > 72 and not is_merge and not is_fixup:
        warn(
            f"Subject line for commit {commit.sha} is too long: "
            f"```{subject}``` ({len(subject)} > 72 characters)."
        )
    if subject[-1] == ".":
        fail(f"Trailing dot found in the subject of commit {commit.sha}.")
    if len(message_lines) > 1 and message_lines[1]:
        fail(f"No empty line after subject for commit {commit.sha}.")
    if (
        len(message_lines) < 3
        and "fixup! " not in subject
        and "CHANGES " not in subject
        and "release note" not in subject.lower()
        and "GL #" not in subject
    ):
        warn(f"Please write a log message for commit {commit.sha}.")
    for line in message_lines[2:]:
        if (
            len(line) > 72
            and not line.startswith("    ")
            and not re.match(r"\[[0-9]+\]", line)
        ):
            warn(
                f"Line too long in log message for commit {commit.sha}: "
                f"```{line}``` ({len(line)} > 72 characters)."
            )

###############################################################################
# BACKPORT & VERSION LABELS
###############################################################################
#
# FAIL if any of the following is true for the merge request:
#
# * The MR has any "Affects v9.x" label(s) set.  These should only be used for
#   issues.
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
VERSION_LABEL_RE = re.compile(r"v9.([0-9]+)(-S)?")
version_labels = [l for l in mr_labels if l.startswith("v9.")]
affects_labels = [l for l in mr_labels if l.startswith("Affects v9.")]
if affects_labels:
    fail(
        "This MR is marked with at least one *Affects v9.x* label. "
        "Please remove them as they should only be used for issues."
    )
if is_backport:
    if len(version_labels) != 1:
        fail(
            "This MR was marked as *Backport*. "
            "Please also set exactly one version label (*v9.x*)."
        )
    else:
        minor_ver, edition = VERSION_LABEL_RE.search(version_labels[0]).groups()
        edition = "" if edition is None else edition
        title_re = f"^\\[9.{minor_ver}{edition}\\]"
        match = re.search(title_re, mr_title)
        if match is None:
            fail(
                "Backport MRs must have their target version in the title. "
                f"Please put `[9.{minor_ver}{edition}]` at the start of the MR title."
            )
    backport_desc = BACKPORT_OF_RE.search(danger.gitlab.mr.description or "")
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
else:
    if not version_labels:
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

approvals = mr.approvals.get()
if "Review" not in mr_labels:
    warn(
        "This merge request does not have the *Review* label set. "
        "Please set it if you would like the merge request to be reviewed."
    )
elif not approvals.approved:
    warn(
        "This merge request is currently in review. "
        "It should not be merged until it is approved."
    )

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
# RELEASE NOTES
###############################################################################
#
# - FAIL if any of the following is true:
#
#     * The merge request does not update release notes and has the "Release
#       Notes" label set.  (This attempts to point out missing release notes.)
#
#     * The merge request updates release notes but does not have the "Release
#       Notes" label set.  (This ensures that merge requests updating release
#       notes can be easily found using the "Release Notes" label.)
#
#     * A file was added to or deleted from the lib/dns/rdata/ subdirectory but
#       release notes were not modified. This is probably a mistake because new
#       RR types are a user-visible change (and so is removing support for
#       existing ones).
#
#     * "Release notes" and "No CHANGES" labels are both set at the same time.
#       (If something is worth a release note, it should surely show up in
#       CHANGES.) MRs with certain labels set ("Documentation", "Release") are
#       exempt because these are typically used during release process.
#
# - WARN if any of the following is true:
#
#     * This merge request does not update release notes and has the "Customer"
#       label set.  (Except for trivial changes, all merge requests which may
#       be of interest to customers should include a release note.)
#
#     * This merge request updates release notes, but no GitLab issue was
#       linked with the `Closes` or `Fixes` keyword in the MR description.
#
#     * The MR description links an issue with the `Closes` or `Fixes` keyword,
#       but it does not follow the preferred `Closes #xxxx, #yyyy, ...` style
#       in the public BIND 9 project. For MRs in any other project it becomes
#       `Closes isc-projects/bind9#xxxx, isc-projects/bind9#yyyy, ...`.

release_notes_changed = mr_title_audience in ["usr", "pkg"]
if not release_notes_changed:
    if "Customer" in mr_labels and not release_notes_changed:
        warn(
            "This merge request has the *Customer* label set. "
            "Update the MR title to include `usr:`|`pkg:` audience "
            "unless the changes introduced are trivial."
        )
    rdata_types_add_rm = list(
        filter(rdata_regex.match, danger.git.created_files + danger.git.deleted_files)
    )
    if rdata_types_add_rm:
        fail(
            "This merge request adds new files to `lib/dns/rdata/` and/or "
            "deletes existing files from that directory, which almost certainly "
            "means that it adds support for a new RR type or removes support "
            "for an existing one. Update the MR title to include `usr:` audience."
        )

if release_notes_changed and not mr_issue_link_regex.search(
    danger.gitlab.mr.description or ""
):
    warn("No issue was linked via `Closes`|`Fixes` in the MR description.")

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
# CVE IDENTIFIERS
###############################################################################
#
# WARN if the merge request title indicates a security issue, but there is no
# CVE identifier in the MR title.

if mr_title_action == "sec" and (mr_title_cve is None or "CVE-20" not in mr_title_cve):
    warn(
        "This merge request fixes a security issue. "
        "Please add `[CVE-XXXX-YYYY]` to the MR title if a CVE was issued."
    )

###############################################################################
# PAIRWISE TESTING
###############################################################################
#
# FAIL if the merge request adds any new ./configure switch without an
# associated annotation used for pairwise testing.

configure_added_lines = added_lines(target_branch, ["configure.ac"])
switches_added = lines_containing(
    configure_added_lines, "AC_ARG_ENABLE"
) + lines_containing(configure_added_lines, "AC_ARG_WITH")
annotations_added = lines_containing(configure_added_lines, "# [pairwise: ")
if switches_added:
    if len(switches_added) > len(annotations_added):
        fail(
            "This merge request adds at least one new `./configure` switch that "
            "is not annotated for pairwise testing purposes."
        )
    else:
        message(
            "**Before merging**, please start a full CI pipeline for this "
            "branch with the `PAIRWISE_TESTING` variable set to any "
            "non-empty value (e.g. `1`). This will cause the `pairwise` "
            "job to exercise the new `./configure` switches."
        )

###############################################################################
# USER-VISIBLE LOG LEVELS
###############################################################################
#
# WARN if the merge request adds new user-visible log messages (INFO or above)

user_visible_log_levels = [
    "ISC_LOG_INFO",
    "ISC_LOG_NOTICE",
    "ISC_LOG_WARNING",
    "ISC_LOG_ERROR",
    "ISC_LOG_CRITICAL",
]
source_added_lines = added_lines(target_branch, ["*.[ch]"])
for log_level in user_visible_log_levels:
    if lines_containing(source_added_lines, log_level):
        warn(
            "This merge request adds new user-visible log messages with "
            "level INFO or above. Please double-check log levels and make "
            "sure none of the messages added is a leftover debug message."
        )
        break

###############################################################################
# SYSTEM TEST FILES
###############################################################################
#
# FAIL if newly added system test directory contains a hyphen (invalid char)
# FAIL if there are no pytest files in the system test directory
# FAIL if the pytest glue file for tests.sh is missing

TESTNAME_CANDIDATE_RE = re.compile(r"bin/tests/system/([^/]+)")
testnames = set()
for path in affected_files:
    match = TESTNAME_CANDIDATE_RE.search(path)
    if match is not None:
        testnames.add(match.groups()[0])

for testname in testnames:
    dirpath = f"bin/tests/system/{testname}"
    if (
        not os.path.isdir(dirpath)
        or testname.startswith(".")
        or testname.startswith("_")
        or testname == "isctest"
    ):
        continue
    if "-" in testname:
        fail(
            f"System test directory `{testname}` may not contain a hyphen, "
            "use underscore instead."
        )
    if not glob.glob(f"{dirpath}/**/tests_*.py", recursive=True):
        fail(
            f"System test directory `{testname}` doesn't contain any "
            "`tests_*.py` pytest file."
        )
    tests_sh_exists = os.path.exists(f"{dirpath}/tests.sh")
    glue_file_name = f"tests_sh_{testname}.py"
    tests_sh_py_exists = os.path.exists(f"{dirpath}/{glue_file_name}")
    if tests_sh_exists and not tests_sh_py_exists:
        fail(
            f"System test directory `{testname}` is missing the "
            f"`{glue_file_name}` pytest glue file."
        )
