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

from collections.abc import Callable, Iterator
from typing import TypeVar

import abc

import dns.flags
import dns.name
import dns.rdatatype

from .context import DnsProtocol, QueryContext

M = TypeVar("M", bound="Matcher")


class Matcher(abc.ABC):
    """
    A predicate over queries, deciding which ones a response handler handles.

    Matchers are combined with `&`, `|` and `~`; a handler declares the result
    in its `matcher` attribute.
    """

    @abc.abstractmethod
    def match(self, qctx: QueryContext) -> bool:
        """
        Whether the query in `qctx` matches.
        """
        raise NotImplementedError

    def __and__(self, other: "Matcher") -> "Matcher":
        return AllOf(self, other)

    def __or__(self, other: "Matcher") -> "Matcher":
        return AnyOf(self, other)

    def __invert__(self) -> "Matcher":
        return Not(self)

    def of(self, cls: type[M]) -> M:
        """
        The one matcher of class `cls` this matcher is built from, for a
        handler to read what it was declared with: `matcher.of(Qname).qnames`.
        """
        found = [m for m in self.leaves() if isinstance(m, cls)]
        assert len(found) == 1, f"{self} has {len(found)} {cls.__name__} matchers"
        return found[0]

    def leaves(self) -> Iterator["Matcher"]:
        """
        The matchers this one is built from; a matcher built from nothing
        yields itself.
        """
        yield self

    def __str__(self) -> str:
        return f"{self.__class__.__name__}()"


class _Combinator(Matcher, abc.ABC):
    """
    Base class for matchers combining other matchers.
    """

    _SEPARATOR = ", "

    def __init__(self, *matchers: Matcher) -> None:
        self._matchers = matchers

    def leaves(self) -> Iterator[Matcher]:
        for matcher in self._matchers:
            yield from matcher.leaves()

    def __str__(self) -> str:
        return f"({self._SEPARATOR.join(str(m) for m in self._matchers)})"


class AllOf(_Combinator):
    """
    Match queries matched by every one of the given matchers (`a & b`).
    """

    _SEPARATOR = " and "

    def __and__(self, other: Matcher) -> Matcher:
        return AllOf(*self._matchers, other)

    def match(self, qctx: QueryContext) -> bool:
        return all(matcher.match(qctx) for matcher in self._matchers)


class AnyOf(_Combinator):
    """
    Match queries matched by at least one of the given matchers (`a | b`).
    """

    _SEPARATOR = " or "

    def __or__(self, other: Matcher) -> Matcher:
        return AnyOf(*self._matchers, other)

    def match(self, qctx: QueryContext) -> bool:
        return any(matcher.match(qctx) for matcher in self._matchers)


class Not(Matcher):
    """
    Match queries which the given matcher does not match (`~a`).
    """

    def __init__(self, matcher: Matcher) -> None:
        self._matcher = matcher

    def leaves(self) -> Iterator[Matcher]:
        yield from self._matcher.leaves()

    def match(self, qctx: QueryContext) -> bool:
        return not self._matcher.match(qctx)

    def __str__(self) -> str:
        return f"not {self._matcher}"


class Always(Matcher):
    """
    Match every query; the default for handlers which do not set a matcher.
    """

    def match(self, qctx: QueryContext) -> bool:
        return True


class Qname(Matcher):
    """
    Match queries whose QNAME is one of the given names.
    """

    def __init__(self, *qnames: str | dns.name.Name) -> None:
        self.qnames = [
            name if isinstance(name, dns.name.Name) else dns.name.from_text(name)
            for name in qnames
        ]

    @property
    def qname(self) -> dns.name.Name:
        """
        The one name this matcher holds; a matcher of several names is read
        through `qnames`.
        """
        assert len(self.qnames) == 1, f"{self} holds more than one name"
        return self.qnames[0]

    def match(self, qctx: QueryContext) -> bool:
        return qctx.qname in self.qnames

    def __str__(self) -> str:
        return f"QNAME in [{', '.join(str(name) for name in self.qnames)}]"


class Qtype(Matcher):
    """
    Match queries whose QTYPE is one of the given types.
    """

    def __init__(self, *qtypes: dns.rdatatype.RdataType) -> None:
        self.qtypes = qtypes

    @property
    def qtype(self) -> dns.rdatatype.RdataType:
        """
        The one type this matcher holds; a matcher of several types is read
        through `qtypes`.
        """
        assert len(self.qtypes) == 1, f"{self} holds more than one type"
        return self.qtypes[0]

    def match(self, qctx: QueryContext) -> bool:
        return qctx.qtype in self.qtypes

    def __str__(self) -> str:
        return f"QTYPE in [{', '.join(map(dns.rdatatype.to_text, self.qtypes))}]"


class Domain(Matcher):
    """
    Match queries for one of the given domains or any of their subdomains.

    The most specific domain matched is kept in `matched_domain` for the
    handler to read.
    """

    def __init__(self, *domains: str | dns.name.Name) -> None:
        self.domains = [
            name if isinstance(name, dns.name.Name) else dns.name.from_text(name)
            for name in domains
        ]
        self._sorted_domains = sorted(self.domains, reverse=True)
        self._matched_domain: dns.name.Name | None = None

    @property
    def domain(self) -> dns.name.Name:
        """
        The one domain this matcher holds; the domain a query matched is
        `matched_domain`.
        """
        assert len(self.domains) == 1, f"{self} holds more than one domain"
        return self.domains[0]

    @property
    def matched_domain(self) -> dns.name.Name:
        assert self._matched_domain is not None, f"{self} has not matched yet"
        return self._matched_domain

    def match(self, qctx: QueryContext) -> bool:
        for domain in self._sorted_domains:
            if qctx.qname.is_subdomain(domain):
                self._matched_domain = domain
                return True
        return False

    def __str__(self) -> str:
        return f"QNAME under [{', '.join(str(name) for name in self.domains)}]"


class Protocol(Matcher):
    """
    Match queries received over the given transport protocol.
    """

    def __init__(self, protocol: DnsProtocol) -> None:
        self._protocol = protocol

    def match(self, qctx: QueryContext) -> bool:
        return qctx.protocol == self._protocol

    def __str__(self) -> str:
        return f"over {self._protocol.name}"


class Edns(Matcher):
    """
    Match queries carrying an OPT record.
    """

    def match(self, qctx: QueryContext) -> bool:
        return qctx.query.edns > -1

    def __str__(self) -> str:
        return "with EDNS"


class EdnsOptions(Matcher):
    """
    Match queries carrying EDNS options.
    """

    def match(self, qctx: QueryContext) -> bool:
        return bool(qctx.query.options)

    def __str__(self) -> str:
        return "with EDNS options"


class Flags(Matcher):
    """
    Match queries with all the given header and/or EDNS flags set.
    """

    def __init__(self, *flags: dns.flags.Flag | dns.flags.EDNSFlag) -> None:
        self._flags = dns.flags.Flag(0)
        self._edns_flags = dns.flags.EDNSFlag(0)
        for flag in flags:
            if isinstance(flag, dns.flags.EDNSFlag):
                self._edns_flags |= flag
            else:
                self._flags |= flag

    def match(self, qctx: QueryContext) -> bool:
        header_match = self._flags in dns.flags.Flag(qctx.query.flags)
        edns_match = self._edns_flags in dns.flags.EDNSFlag(qctx.query.ednsflags)
        return header_match and edns_match

    def __str__(self) -> str:
        flags = [
            dns.flags.to_text(self._flags),
            dns.flags.edns_to_text(self._edns_flags),
        ]
        return f"with flags {' '.join(text for text in flags if text)}"


class LabelPredicate(Matcher):
    """
    Match queries whose QNAME label at the given index passes the given test,
    described for the log; a QNAME without such a label does not match.

    The label the last match passed is kept in `matched_label` for the
    handler to read.
    """

    def __init__(
        self, index: int, test: Callable[[bytes], bool], description: str
    ) -> None:
        self._index = index
        self._test = test
        self._description = description
        self._matched_label: bytes | None = None

    @property
    def matched_label(self) -> bytes:
        assert self._matched_label is not None, f"{self} has not matched yet"
        return self._matched_label

    def match(self, qctx: QueryContext) -> bool:
        try:
            label = qctx.qname.labels[self._index]
        except IndexError:
            return False
        if not self._test(label):
            return False
        self._matched_label = label
        return True

    def __str__(self) -> str:
        return f"label {self._index} {self._description}"


class LeftmostLabel(LabelPredicate):
    """
    Match queries whose leftmost label is one of the given labels.
    """

    def __init__(self, *labels: bytes) -> None:
        super().__init__(
            0,
            lambda label: label in labels,
            f"in [{', '.join(label.decode() for label in labels)}]",
        )


class LeftmostLabelPrefix(LabelPredicate):
    """
    Match queries whose leftmost label starts with the given prefix.
    """

    def __init__(self, prefix: bytes) -> None:
        super().__init__(
            0,
            lambda label: label.startswith(prefix),
            f"starting with {prefix.decode()}",
        )


class LabelCount(Matcher):
    """
    Match queries whose QNAME has the given number of labels, the root label
    included.
    """

    def __init__(self, count: int) -> None:
        self._count = count

    def match(self, qctx: QueryContext) -> bool:
        return len(qctx.qname.labels) == self._count

    def __str__(self) -> str:
        return f"QNAME of {self._count} labels"


class FirstN(Matcher):
    """
    Match the first `count` queries the given matcher matches, and only those.
    """

    def __init__(self, count: int, matcher: Matcher) -> None:
        self._count = count
        self._matcher = matcher
        self._matched = 0

    def match(self, qctx: QueryContext) -> bool:
        if self._matched >= self._count or not self._matcher.match(qctx):
            return False
        self._matched += 1
        return True

    def __str__(self) -> str:
        return f"first {self._count}, {self._matcher}"


class Once(FirstN):
    """
    Match the first query the given matcher matches, and only that one.
    """

    def __init__(self, matcher: Matcher) -> None:
        super().__init__(1, matcher)

    def __str__(self) -> str:
        return f"once, {self._matcher}"
