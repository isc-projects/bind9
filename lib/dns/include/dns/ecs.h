/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * See the COPYRIGHT file distributed with this work for additional
 * information regarding copyright ownership.
 */

#pragma once

#include <inttypes.h>

#include <isc/hash.h>
#include <isc/netaddr.h>
#include <isc/types.h>

#include <dns/rdatatype.h>
#include <dns/types.h>

/*%
 * Maximum scope values for IPv4 and IPv6.
 */
#ifndef ECS_MAX_V4_SCOPE
#define ECS_MAX_V4_SCOPE 24
#endif

#ifndef ECS_MAX_V6_SCOPE
#define ECS_MAX_V6_SCOPE 56
#endif

/*
 * Any updates to this structure should also be applied in
 * https://gitlab.isc.org/isc-projects/dlz-modules/-/raw/main/modules/include/dlz_minimal.h
 */
struct dns_ecs {
	isc_netaddr_t addr;
	uint8_t	      source;
	uint8_t	      scope;
};

/* <address>/NNN/NNN */
#define DNS_ECS_FORMATSIZE (ISC_NETADDR_FORMATSIZE + 9)

void
dns_ecs_init(dns_ecs_t *ecs);
/*%<
 * Initialize a DNS ECS structure.
 *
 * Requires:
 * \li 'ecs' is not NULL and points to a valid dns_ecs structure.
 */

void
dns_ecs_setnoaddress(dns_ecs_t *ecs);
/*%<
 * Make 'ecs' the client subnet of a query that asks for an answer for no
 * subnet: the client subnet option of such a query has a source
 * prefix-length of 0 (RFC 7871, section 7.1.2).  That is not the subnet
 * that dns_ecs_init() gives, which is the one of a query without the
 * option.
 *
 * Requires:
 * \li 'ecs' is not NULL.
 */

bool
dns_ecs_noaddress(const dns_ecs_t *ecs);
/*%<
 * Return true if 'ecs' is the client subnet of a query that asks for an
 * answer for no subnet.
 */

bool
dns_ecs_equals(const dns_ecs_t *ecs1, const dns_ecs_t *ecs2);
/*%<
 * Determine whether two ECS address prefixes are equal (except the
 * scope prefix-length field).
 *
 * 'ecs1->source' must exactly match 'ecs2->source'; the address families
 * must match; and the first 'ecs1->source' bits of the addresses must
 * match. Subsequent address bits and the 'scope' values are ignored.
 */

void
dns_ecs_hash(const dns_ecs_t *ecs, isc_hash32_t *hash);
/*%<
 * Add to 'hash' the parts of 'ecs' that dns_ecs_equals() compares, so that
 * equal ECS address prefixes get the same hash value.
 */

bool
dns_ecs_type_allowed(isc_buffer_t *ecstypes, dns_rdatatype_t type);
/*%<
 * Returns true if a given rdatatype is set in the
 * type bitmap referenced in the buffer 'ecstypes', otherwise
 * returns false.
 *
 * Note: regardless of 'ecstypes', CNAME and DNAME are *always* allowed,
 * and DNS infrastructure types such as SOA, NS, DS, and DNSKEY
 * are never allowed.
 */

void
dns_ecszones_create(isc_mem_t *mctx, dns_ecszones_t **edp);
void
dns_ecszones_free(dns_ecszones_t **ecszonesp);
/*%<
 * Create and free an "ecs-zones" tree. This stores data indicating
 * what domains should be sent ECS-tagged queries by a recursive resolver,
 * and what the source prefix lengths should be for IPv4 and IPv6 queries.
 */

isc_result_t
dns_ecszones_setdomain(dns_ecszones_t *ecszones, const dns_name_t *name,
		       bool negated, uint8_t bits4, uint8_t bits6);
/*%<
 * Mark domains under 'name' as supporting (or, if 'negated' is true,
 * not supporting) the ECS option.  If supporting, then the prefix length
 * for IPv4 queries is set to 'bits4' and IPv6 queries to 'bits6'.
 *
 * A domain does not get a longer prefix length than a supporting domain
 * above it has, in whichever order the two are set.
 *
 * Requires:
 * \li  'ecszones' is not NULL.
 * \li  'name' is not NULL.
 * \li  'bits4' is no higher than ECS_MAX_V4_SCOPE (24)
 * \li  'bits6' is no higher than ECS_MAX_V6_SCOPE (56)
 */

bool
dns_ecszones_name_allowed(dns_ecszones_t *ecszones, const dns_name_t *name,
			  uint8_t *bits4, uint8_t *bits6);
/*%<
 * Find out whether 'name' is in a zone which is marked as supporting
 * the ECS option. If so, update '*bits4' and '*bits6' with the
 * corresponding values from the 'ecszones' tree.
 *
 * Requires:
 * \li  'name' is not NULL.
 */

void
dns_ecs_format(const dns_ecs_t *ecs, char *buf, size_t size);
/*%<
 * Format an ECS record as text. Result is guaranteed to be null-terminated.
 *
 * Requires:
 * \li  'ecs' is not NULL.
 * \li  'buf' is not NULL.
 * \li  'size' is at least DNS_ECS_FORMATSIZE
 */

void
dns_ecs_formatfordump(const dns_ecs_t *ecs, char *buf, size_t size);
/*%<
 * Format an ECS record as text for dumping cache entries to a
 * file. Result is guaranteed to be null-terminated.
 *
 * Requires:
 * \li  'ecs' is not NULL.
 * \li  'buf' is not NULL.
 * \li  'size' is at least DNS_ECS_FORMATSIZE
 */

bool
dns_ecs_isv4mappedprefix(const dns_ecs_t *ecs);
/*%<
 * Returns if the address prefix upto source bits long is a v4mapped
 * IPv6 address prefix. This normally cannot be true as IPv6 address
 * prefixes are capped to /56 by the RFC.
 *
 * Requires:
 * \li  'ecs' is not NULL.
 */
