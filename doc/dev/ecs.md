<!--
Copyright (C) Internet Systems Consortium, Inc. ("ISC")

SPDX-License-Identifier: MPL-2.0

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0.  If a copy of the MPL was not distributed with this
file, you can obtain one at https://mozilla.org/MPL/2.0/.

See the COPYRIGHT file distributed with this work for additional
information regarding copyright ownership.
-->

# EDNS Client Subnet in the Resolver

This document describes how `named` implements the EDNS Client Subnet
option (ECS, RFC 7871) as a recursive resolver: which queries carry the
option, how the option of a response is checked, and how the cache keeps
answers that are valid for one network only.  The configuration
statements are described in the Administrator Reference Manual; this
document is about the code and the reasons for its rules.

Section numbers without an RFC number refer to RFC 7871.

## Terms

The **client subnet** of a query is an address prefix, kept in a
`dns_ecs_t`.  Its **source prefix length** is the number of address bits
that the query carries.  The **scope prefix length** of a response is
the number of address bits for which the server says its answer is
valid; a scope of 0 marks an answer for every network.

A **request for no subnet** is an option with a source prefix length of
0: the client asks the resolver not to use its address (section 7.1.2).
That is not the same as a query without the option, and the code keeps
the two apart: `dns_ecs_setnoaddress()` gives the first, `dns_ecs_init()`
the second.

## The path of a query

1. `lib/ns` decides if the option of the client is used, and refuses a
   recursive query with an option that it does not accept.
2. `dns_view_clientsubnet()` computes the client subnet of the query.
3. The cache lookup gets the subnet in its `dns_clientinfo_t` and returns
   the answer that fits it best, with the scope of that answer.
4. On a miss, `dns_resolver_createfetch()` gets the same subnet.  The
   resolver sends it to the servers that may see it, checks the option
   of the response, and adds the answer to the cache for the subnet and
   scope that the server gave.
5. The response to a client that sent an option has that option with the
   scope of the answer.

| Code | Role |
| --- | --- |
| `lib/dns/iptree.c` | binary trie of address prefixes with the source and scope rules |
| `lib/dns/ecs.c` | `dns_ecs_t` helpers, the `ecs-zones` table, the type rule |
| `lib/dns/view.c` | `dns_view_clientsubnet()` |
| `lib/dns/resolver.c` | the option in queries and responses |
| `lib/dns/qpcache.c` | answers for client subnets in the cache |
| `lib/ns/client.c`, `lib/ns/query.c` | the option of the client, lookups, fetches, the scope of the reply |

## Configuration

| Statement | Kept in | Effect |
| --- | --- | --- |
| `ecs-zones` | `view->ecszones` | domains whose servers get the option; a domain can have shorter prefix lengths, and `!` excludes a subtree |
| `ecs-types` | `view->ecstypes` | query types that are resolved for a subnet |
| `ecs-bits` | `view->ecsbits4`, `view->ecsbits6` | default source prefix lengths, at most 24 and 56 |
| `ecs-forward` | `view->ecsforward` | clients whose own option is used |
| `ecs-privacy` | `view->ecsprivacy` | a client without an option is resolved for no subnet |
| `ecs` (server) | `dns_peer_t` | `no`: the server never gets the option |
| `ignore-ecs-opt` (server) | `dns_peer_t` | accept an option in a response to a query that had none |

`ecs-zones` is a QP trie (`dns_ecszones_t`); the longest match counts,
and a domain cannot get a longer prefix than a listed domain above it.

`view->ecsconf` is true when `ecs-zones` has an entry or `ecs-forward`
is set.  A view where it is false does not look at the option at all: it
neither refuses a query with an option nor rejects a response with one.
That keeps a resolver that does not use ECS as it was.  `ecs-forward`
has no built-in default for this reason: the code must see that the
operator wrote it.

## The client subnet of a query

`dns_view_clientsubnet()` is the one place that computes the subnet.
The cache lookup and the fetch of a query must agree on it, so both take
it from there; `lib/ns` keeps the result in `ns_query_t` for the fetches
that follow a lookup.

Its `option` argument is the option of the client when the view accepts
it, else NULL.  In a view that does not use ECS the function returns at
once, with no subnet.

| Name and type | Client | Result |
| --- | --- | --- |
| in `ecs-zones` and `ecs-types` | option with an address | the prefix of the option, cut to the permitted length |
| | option without an address | request for no subnet |
| | no option, `ecs-privacy yes` | request for no subnet |
| | no option | the address of the client, cut to the permitted length |
| any other | option without an address | request for no subnet |
| | anything else | no subnet |

The permitted length comes from `ecs-zones` or `ecs-bits`.  A prefix
that is cut to 0 bits is a request for no subnet.

Meta types and signatures never have a subnet.  For the other types
`dns_ecs_type_allowed()` decides: NS, SOA, DS, DNSKEY, NSEC, NSEC3 and
NSEC3PARAM never have one, because they are the same for each client;
CNAME and DNAME always have one, because such a record can be the answer
to a query for another type; `ecs-types` decides the rest.

## Resolver

### The fetch

`dns_resolver_createfetch()` has an `ecs` argument.  It sets one of two
option bits from it, which a caller never sets itself:

- `DNS_FETCHOPT_SENDECS` when the name is in `ecs-zones` and the type in
  `ecs-types`;
- `DNS_FETCHOPT_ECSPRIVATE` when it is not, and `ecs` is a request for
  no subnet.

In every other case the subnet has no effect.  The fetches that the
resolver starts for itself, such as those for the addresses of name
servers or for DNSSEC keys, have no subnet.

The subnet is a part of the key of a fetch context, with the name, the
type and the options.  Clients in different subnets can get different
answers, so they must not share a fetch; clients in the same subnet
still do.  `dns_ecs_hash()` and `dns_ecs_equals()` use the family, the
source prefix length and that many address bits, not the scope.

### Which servers get the option

`fctx_query()` decides for each query:

- An authoritative server gets the option only when the zone whose
  servers are asked (`fctx->domain`) is in `ecs-zones`.  The servers of
  the root and of the parent domains, which the resolver asks on the way
  down, thus never see the client subnet.
- A forwarder gets the option for each name in `ecs-zones`.  It also
  gets a request for no subnet for every other name (`ECSPRIVATE`): a
  forwarder that gets no option can take the address of this resolver
  for that of the client.
- A server with `ecs no` never gets it.
- A server that answers REFUSED gets the query once more without the
  option.

An option without an address goes out with the address family of the
transport (section 7.1.2).

### The option of a response

`rctx_badserver()` handles a response with an error code first, so
`rctx_ecs()` sees the responses with the codes NOERROR, NXDOMAIN and
YXDOMAIN:

- The query had no option and the response has one: in a view that uses
  ECS this is an error and the next server is tried, unless the server
  has `ignore-ecs-opt yes`.
- Both have one: family, source prefix length and address must be those
  of the query, else the next server is tried.  This ties a response to
  the subnet of its query.  The response to a request for no subnet has
  no address to compare, and its family is not compared.
- The response has no option: the answer is taken as one for all
  clients.  A fetch for a client subnet is one of many for the same
  question, one for each subnet, and that many queries are open for a
  forged response at one time (section 11.2).  Such a fetch thus does
  not accept a UDP response without a valid server cookie or signature;
  the query is sent again over TCP.  It makes no difference whether the
  server got the option: the rule is the same for a server with
  `ecs no`, a server without EDNS, a server of a parent domain and the
  query after a REFUSED.  A fetch for no subnet is the only one for its
  question and takes the response as it is.

The scope of an answer (`query_scope()`) is the scope of the option of
the response.  It is 0 when the server got no option or returned none.

### What the cache gets

`rctx_subnet()` and `rdataset_subnet()` choose the subnet for each
rdataset of a response:

- Only the answer section is tied to a subnet, never the authority and
  additional sections (sections 7.3.1 and 7.4).
- The owner name must be in `ecs-zones`, and the type must pass
  `dns_ecs_type_allowed()`; a signature goes with the type that it
  covers.  A record at another owner name is thus an answer for all
  clients.  The response of a forwarder can have one: a DNAME above a
  listed domain.
- From a response with a CNAME for the query name, only that CNAME and
  its signature are cached.  When the query was for another type,
  `lib/ns` then looks up the target, and `dns_view_clientsubnet()` runs
  again for that name: a target outside `ecs-zones` is resolved without
  a subnet.
- An rdataset that passes gets the subnet of the fetch and the scope of
  the response.
- For a fetch for no subnet, each rdataset of the answer section is
  added as the answer to such a request, but only when the query really
  carried the option.

When an answer needs DNSSEC validation, the subnet travels with the
validator so that the validated answer goes to the cache for the same
subnet.  Negative answers are for all clients.

The response of a fetch returns the subnet with the scope in its `ecs`
member.  The scope of a negative answer is 0, as it is when the answer
comes from the cache.

## Cache

### Layout

A cache node (`qpcnode_t`) keeps its rdatasets by type first:

- `headers` is the list of slab headers, as before.  It holds the
  answers that are not bound to one subnet.
- `ecstrees` is a list with one address prefix tree (`dns_iptree`) for
  each RR type that has answers for subnets.  A node of the tree holds
  the header of the type or of its signatures, and the two are linked
  through `related`.

A name without answers for subnets pays one pointer.  A type without
them is looked up as before.  What is the same for each client, such as
a negative answer, a DNSSEC record or an answer with scope 0, is stored
once.

A tree keeps an IPv4 prefix as an IPv4-mapped IPv6 prefix, so one tree
serves both address families.  A header in a tree has the
`DNS_SLABHEADERATTR_SUBNET` attribute and points back to its tree and
tree node; when the header goes, an empty tree node and an empty tree go
with it.

### Answers in the header list

Three kinds of positive answers share the header list.  A header
attribute tells them apart:

| Attribute | The answer came for | Lookups that take it |
| --- | --- | --- |
| `ANYSUBNET` | a query with a subnet; the server gave scope 0 or returned no option | all |
| none | a query without the option | those without a subnet, and requests for no subnet |
| `NOADDRESS` | a request for no subnet | requests for no subnet |

A negative answer is for each lookup.

The rules follow section 7.3.1: an answer that is cached without an
address because the query had none must be kept apart from one that the
server gave for all networks.  A lookup for a subnet takes no answer to
a query without the option either, because the server possibly chose
that answer by the address of the resolver.

An `ANYSUBNET` answer serves the clients of both address families.
Section 7.2.1 speaks of all addresses of one family, sections 7.3 and
7.3.1 of all networks; the cache keeps one answer.

`header_fits()` has the rules, and the two lookup functions apply them.
Two other paths return a header without that check: an add that does
not replace a more trusted header returns that header, and the rdataset
iterator returns each header of the list.  The iterator serves the cache
dump and an ANY query without recursion.  Neither path gives a client
more than a query for no subnet does: that lookup takes each header of
the list.

### Lookup

`qpcache_find()` and `qpcache_findrdatasetext()` first search the header
list as before, without the headers that do not fit the lookup.  When
the lookup has a subnet and the node has trees, `find_subnet()` then
searches the tree of the type, and that of CNAME where a CNAME can be
the answer, for the longest matching prefix:

- An answer whose scope is not longer than its source prefix is stored
  at the scope length and matches each longer prefix.
- An answer whose scope is longer than its source prefix means that the
  server needs more address bits.  It is stored at the source length and
  matches only a lookup with exactly that prefix (section 7.3.1).

The answer for the subnet replaces the one from the header list, with
two exceptions: a stale answer does not win over a fresh one, and a
negative answer with more trust wins (`negative_wins()`).  A CNAME for
the subnet is left out when a negative answer for CNAME has more trust
(`subnet_blocked()`); the lookup then goes on with the type itself.

The lookup returns the scope in `clientinfo->ecs.scope`: that of the
tree entry, 0 for an answer from the header list, and 0xff when there is
no answer.

A node with a tree exists, so a lookup that finds no answer there is a
miss and not a nonexistent name.  The check for a DNAME at an ancestor
reads the header list only.  A DNAME that is cached for a subnet does
not hide older data below it until that data expires, which RFC 6672,
section 3.4, permits.

### Add

`qpcache_addrdatasetext()` chooses the place of a new rdataset:

| Rdataset | Place |
| --- | --- |
| negative | header list |
| no client information | header list |
| request for no subnet | header list, `NOADDRESS` |
| subnet, scope 0 or not known | header list, `ANYSUBNET` |
| subnet, scope above 0 | tree of the type (`add_subnet()`) |

In the header list the usual rules of `add()` decide if the new header
replaces the one of the same type.  The attribute belongs to the header,
so the newer answer brings its own.

In a tree the same rules decide between the new header and the one at
the same prefix.  A negative answer with more trust, for the type or for
the name, stops the add.  A negative answer with less trust stays beside
the new answer, because it is still the answer for the other subnets.

### Limits and removal

For `max-types-per-name` a header in the list counts as one type and a
tree as two, the type and its signatures, however many prefixes it has.
At a full name a new header removes the last header of the list, or the
oldest tree when the list has no other header.  A new tree removes
headers from the end of the list, then the oldest trees.

The headers in a tree are ordinary slab headers.  The TTL and LRU
cleaning, the handling of stale answers and the memory accounting are
those of the header list.

`dns_db_deleterdatasetext()` with a subnet removes the answer for that
subnet.  `dns_db_flushnode()` removes all rdatasets of a node with all
trees; `rndc flushname` and `rndc flushtree` use it.

`dns_db_allrdatasets()` returns the headers of the list.  With
`DNS_DB_ECSOK` it returns those of the trees too, and
`dns_rdatasetiter_current_ecs()` tells the subnet of each.
`rndc dumpdb -ecscache` uses that in a view that uses ECS: an answer for
a subnet is a comment line that ends with `;; address prefix = ` and the
prefix, followed by the scope when it is longer.  Its data is on that
one line, also for a type that has more lines in the rest of the dump.

### What bounds the cache

- Only the names in `ecs-zones` and the types in `ecs-types` get answers
  for subnets.
- A source prefix has at most 24 bits for IPv4 and 56 bits for IPv6.
- Only a client in `ecs-forward` can name a subnet other than its own.
- The trees count for `max-types-per-name`.
- `max-cache-size` and the cache cleaning cover the answers for subnets.

## Server

`lib/ns` parses the option of a query into `client->inner.ecs`.  In a
view that uses ECS, `client->inner.ecsforward` is set when the option is
a request for no subnet, which each client can make, or when the client
matches `ecs-forward`.  A query with any other option gets REFUSED, with
the extended error Prohibited, when the server is not authoritative for
the answer, with and without recursion (section 7.5): the cache has no
answer that the server can label with the subnet of that option.

`ns_query_setecs()` puts the subnet into the `dns_clientinfo_t` of a
database lookup.  A cache gets the subnet from
`dns_view_clientsubnet()`.  A zone database gets the option of the
client as it came, for the database drivers that choose their answer by
it.

The fetch for a query, a prefetch and the refresh of a stale answer use
the subnet of the cache lookup that started them.  The RPZ lookups of
name server names and addresses and the lookups for the additional
section have no subnet: their result is not the answer to the client.

`ns_query_setscope()` collects the scope of the reply.  An answer can
have more than one part, as a CNAME chain has; the reply then gets the
longest scope of the parts, so that the client does not use it for a
larger network than one part permits.  Only a client that sent an option
gets one back (section 7.2.2).

The reply to a query that was resolved for no subnet has the scope 0,
whatever the server returned.  The cache keeps no scope for such an
answer, and a reply after a fetch must not differ from the reply from
the cache.

`ns_query_setecs()` and `ns_query_setscope()` are exported for plugins
that make their own cache lookups, as `filter-a` and `filter-aaaa` do.

## Differences from RFC 7871

- A lookup uses the prefix that the fetch sends.  Section 7.3.2 first
  looks with the full address of a client whose option covers that
  address, and only then for an answer for exactly the prefix of the
  option.  Here such a client gets the answer for its own prefix, from
  the cache or from a fetch, also when the cache has an answer for a
  longer prefix that covers its address.
- An answer whose scope is longer than its source prefix matches the
  exact prefix only, also when the source prefix has the longest
  permitted length (section 7.3.1).  The lookups for a name are cut to
  that length, so the result is the same.
- Section 7.3.1 ties each record of the answer section to the network
  of the response.  Here a record whose owner name is outside
  `ecs-zones` is an answer for all clients, because the lookups for
  that name have no subnet.
- An answer with scope 0 serves both address families.
- The family of the option in the response to a request for no subnet
  is not compared with the query (section 7.3).
- A REFUSED response starts the retry without the option before its own
  option is compared, while section 7.3 drops each response whose
  option does not match the query.  A REFUSED response without an
  option starts the same retry.
- The address prefix of a client goes out as it is, also from a private
  or other unroutable range.  Section 11.3 recommends to handle such a
  client as the resolver itself.

## Database API

- `dns_db_findrdatasetext()`, `dns_db_addrdatasetext()` and
  `dns_db_deleterdatasetext()` take the client information, as
  `dns_db_findext()` already did.  A database without these methods
  gets the plain calls.
- `DNS_DB_ECSOK` and `dns_rdatasetiter_current_ecs()` for the iterator.
- `dns_db_flushnode()`.

The method tables of a database and of an rdataset iterator, and
`ns_query_t` and `ns_client_t`, have new members.  `DNS_DYNDB_VERSION`
and `NS_PLUGIN_VERSION` changed with them.

## Tests

- `tests/dns/iptree_test.c`: the address prefix tree.
- `tests/dns/ecs_test.c`: the helpers, the `ecs-zones` table and
  `dns_view_clientsubnet()`.
- `tests/dns/ecscache_test.c`: the cache.
- `bin/tests/system/ecs`: a resolver against an authoritative server
  whose answer tells the option that it got.  The leftmost label of the
  query name selects what that server does with the option.
