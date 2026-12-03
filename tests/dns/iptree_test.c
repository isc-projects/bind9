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

#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/buffer.h>
#include <isc/lib.h>
#include <isc/mem.h>
#include <isc/netaddr.h>
#include <isc/string.h>
#include <isc/util.h>

#include <dns/ecs.h>
#include <dns/iptree.h>
#include <dns/lib.h>

#include <tests/dns.h>

static isc_result_t
destroy_cb(dns_iptree_node_t *node, void **data,
	   const isc_netaddr_t *search_addr, uint8_t address_prefix_length,
	   uint8_t scope_prefix_length, void *destroy_arg) {
	size_t *count = (size_t *)destroy_arg;

	REQUIRE(data != NULL && *data != NULL);
	UNUSED(node);
	UNUSED(search_addr);
	UNUSED(address_prefix_length);
	UNUSED(scope_prefix_length);

	if (count != NULL) {
		(*count)++;
	}

	*data = NULL;

	return ISC_R_SUCCESS;
}

static void
fulltree_fn(void **data, void *callback_arg) {
	size_t *count = (size_t *)callback_arg;

	REQUIRE(data != NULL && *data != NULL);

	(*count)++;
}

/* destroy iptree with root=NULL */
ISC_RUN_TEST_IMPL(iptree_destroy_foreach__null) {
	dns_iptree_node_t *root = NULL;

	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* iptree_common_prefix */
ISC_RUN_TEST_IMPL(iptree_common_prefix) {
	int diff;

	{
		const uint32_t addr_a[4] = { 0, 0, 0, 0 };
		const uint32_t addr_b[4] = { 0, 0, 0, 0 };

		/* addresses are equal */
		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 128);
	}

	{
		const uint32_t addr_a[4] = { 0, 0, 0, 0 };
		const uint32_t addr_b[4] = { 0, 0, 0, 0 };

		/* addresses are equal */
		diff = dns_iptree_common_prefix(addr_a, 32, addr_b, 32);
		assert_int_equal(diff, 32);
	}

	{
		const uint32_t addr_a[4] = { 0x42000000, 0, 0, 0 };
		const uint32_t addr_b[4] = { 0x42000000, 0, 0, 0 };

		/* addresses are equal */
		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 128);
	}

	{
		const uint32_t addr_a[4] = { 0x9a8f023e, 0xf898f882, 0x47809813,
					     0x9908abcd };
		const uint32_t addr_b[4] = { 0x9a8f023e, 0xf898f882, 0x47809813,
					     0x9908abcd };

		/* addresses are equal */
		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 128);
	}

	{
		const uint32_t addr_a[4] = { 0x9a8f023e, 0xf898f882, 0x47809813,
					     0x9908abcd };
		const uint32_t addr_b[4] = { 0x9a8f023e, 0xf898f882, 0x47809813,
					     0x9908abcd };

		/* addresses are equal */
		diff = dns_iptree_common_prefix(addr_a, 32, addr_b, 32);
		assert_int_equal(diff, 32);
	}

	{
		const uint32_t addr_a[4] = { 0x80000000, 0, 0, 0 };
		const uint32_t addr_b[4] = { 0x40000000, 0, 0, 0 };

		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 0);
	}

	{
		const uint32_t addr_a[4] = { 0xc0000000, 0, 0, 0 };
		const uint32_t addr_b[4] = { 0x40000000, 0, 0, 0 };

		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 0);
	}

	{
		const uint32_t addr_a[4] = { 0xc0000000, 0, 0, 0 };
		const uint32_t addr_b[4] = { 0x80000000, 0, 0, 0 };

		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 1);
	}

	{
		const uint32_t addr_a[4] = { 0xc0000000, 0, 0, 0x000000ff };
		const uint32_t addr_b[4] = { 0x80000000, 0, 0, 0x000000ff };

		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 1);
	}

	{
		const uint32_t addr_a[4] = { 0x00000000, 0, 0x0000ffff,
					     0x01020304 };
		const uint32_t addr_b[4] = { 0x00000000, 0, 0x0000ffff,
					     0x01020300 };

		diff = dns_iptree_common_prefix(addr_a, 128, addr_b, 128);
		assert_int_equal(diff, 125);
	}

	{
		const uint32_t addr_a[4] = { 0x00000000, 0, 0x0000ffff,
					     0x01020304 };
		const uint32_t addr_b[4] = { 0x00000000, 0, 0x0000ffff,
					     0x01020300 };

		/* addresses are equal up to first 32 bits */
		diff = dns_iptree_common_prefix(addr_a, 32, addr_b, 32);
		assert_int_equal(diff, 32);
	}
}

/* search iptree with root=NULL, create=false */
ISC_RUN_TEST_IMPL(iptree_search__null_root_no_create) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;

	in_addr.s_addr = inet_addr("1.2.3.4");
	isc_netaddr_fromin(&netaddr, &in_addr);

	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_NOTFOUND);
	assert_null(root);
	assert_null(found_node);
}

/* search IPv4 iptree with root=NULL, create=true */
ISC_RUN_TEST_IMPL(iptree_search_v4) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL, *root_copy = NULL;
	struct in_addr in_addr, in_addr2;
	isc_netaddr_t netaddr, netaddr2;
	dns_iptree_node_t *found_node = NULL;
	void **found_data = NULL;
	uint8_t found_address_prefix_length;
	uint8_t found_scope_prefix_length;
	size_t count, dcount;

	inet_pton(AF_INET, "1.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_address_prefix_length = 255;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 0);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 32, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Set some dummy data */
	*found_data = (void *)0x809ffbc1;

	/* Now look for the inserted data */
	found_data = NULL;
	found_address_prefix_length = 255;

	root_copy = root;
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 32, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_EXISTS);
	assert_ptr_equal(root, root_copy);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0x809ffbc1);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Repeat with create=false */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(root, root_copy);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0x809ffbc1);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Create 0/0 - a node corresponding to the global answer */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 16, 0, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Set some dummy data */
	*found_data = (void *)0xf0173712;

	/* Look for the inserted 0/0 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 1, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/*
	 * Look for the inserted old 1.2.3.4/32. It should still be
	 * present.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0x809ffbc1);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/*
	 * Look for 1.2.3.4/24 - should get a PARTIALMATCH against 0/0.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 24, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	inet_pton(AF_INET, "1.2.3.1", &in_addr2);
	isc_netaddr_fromin(&netaddr2, &in_addr2);

	/*
	 * Look for 1.2.3.1/24 - should get a PARTIALMATCH against 0/0.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 24, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Create 1.2.3.1/32. */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr2, 32, 32, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/* Set some dummy data */
	*found_data = (void *)0xabcdabcd;

	/* Now look for the inserted data */
	found_data = NULL;
	found_address_prefix_length = 255;

	root_copy = root;
	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 32, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(root, root_copy);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xabcdabcd);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/*
	 * Create 1.2.3.1/24/26.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr2, 24, 26, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 26);

	/* Set some dummy data */
	*found_data = (void *)0xf000f000;

	/*
	 * Search for 1.2.3.1/24. It should be found (exact match).
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 24, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf000f000);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 26);

	/*
	 * Search for 1.2.3.1/25. The longer 1.2.3.1/24 should not be
	 * found as it is an exact-match address prefix; instead
	 * 0/0 should be found.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 25, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	/*
	 * Search for 1.2.3.1/24 again. It should be found (exact
	 * match).
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 24, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf000f000);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 26);

	/*
	 * Clear the node data, effectively deleting that address
	 * prefix.
	 */
	*found_data = NULL;

	/*
	 * Create 1.2.3.1/24 with exact_match=false.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr2, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 24);

	/* Set some dummy data */
	*found_data = (void *)0xb000b000;

	/*
	 * Search for 1.2.3.1/24. It should be found.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 24, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xb000b000);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 24);

	/*
	 * Search for 1.2.3.1/25. The longer 1.2.3.1/24 should be found
	 * as it is not an exact-match address prefix.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 25, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xb000b000);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 24);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
	/* dcount should be 4 (count - 1, where 1 is the fork node). */
	assert_int_equal(dcount, 4);
}

/* search IPv6 iptree with root=NULL, create=true */
ISC_RUN_TEST_IMPL(iptree_search_v6) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL, *root_copy = NULL;
	struct in6_addr in_addr, in_addr2;
	struct in_addr in_addr3;
	isc_netaddr_t netaddr, netaddr2, netaddr3;
	dns_iptree_node_t *found_node = NULL;
	void **found_data = NULL;
	uint8_t found_address_prefix_length;
	uint8_t found_scope_prefix_length;
	size_t count, dcount;

	inet_pton(AF_INET6, "1:2:3:4::1", &in_addr);
	isc_netaddr_fromin6(&netaddr, &in_addr);
	found_address_prefix_length = 255;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 0);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128, 128, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Set some dummy data */
	*found_data = (void *)0x809ffbc1;

	/* Now look for the inserted data */
	found_data = NULL;
	found_address_prefix_length = 255;

	root_copy = root;
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128, 128, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_EXISTS);
	assert_ptr_equal(root, root_copy);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0x809ffbc1);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Repeat with create=false */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 128, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(root, root_copy);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0x809ffbc1);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Create 0/0 - a node corresponding to the global answer */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 1, 0, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Set some dummy data */
	*found_data = (void *)0xf0173712;

	/* Look for the inserted 0/0 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 1, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/*
	 * Look for the inserted old 1:2:3:4::1/128. It should still be
	 * present.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 128, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0x809ffbc1);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/*
	 * Look for 1:2:3:4::1/120 - should get a PARTIALMATCH against
	 * 0/0.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 120, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	inet_pton(AF_INET6, "1:2:3:1::1", &in_addr2);
	isc_netaddr_fromin6(&netaddr2, &in_addr2);

	/*
	 * Look for 1:2:3:1::1/120 - should get a PARTIALMATCH against 0/0.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 120, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xf0173712);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Create 1:2:3:1::1/128. */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr2, 128, 128, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/* Set some dummy data */
	*found_data = (void *)0xabcdabcd;

	/* Now look for the inserted data */
	found_data = NULL;
	found_address_prefix_length = 255;
	root_copy = root;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr2, 128, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(root, root_copy);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xabcdabcd);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/*
	 * IPv4 lookup for 0.0.0.0/1 should not PARTIALMATCH anything,
	 * even though there is a /0 node in the tree, because there is
	 * no ::ffff:0.0.0.0/96 node in the tree.
	 */
	inet_pton(AF_INET, "1.2.3.1", &in_addr3);
	isc_netaddr_fromin(&netaddr3, &in_addr3);

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr3, 1, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_NOTFOUND);
	assert_null(found_node);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
	/* dcount should be 3 (count - 1, where 1 is the fork node). */
	assert_int_equal(dcount, 3);
}

/* test dns_iptree_foreach() */
ISC_RUN_TEST_IMPL(iptree_foreach) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in6_addr in_addr, in_addr2;
	isc_netaddr_t netaddr, netaddr2;
	dns_iptree_node_t *found_node = NULL;
	void **found_data = NULL;
	uint8_t found_address_prefix_length;
	uint8_t found_scope_prefix_length;
	size_t count, cbcount;

	/* Create 1:2:3:4::1/128 */
	inet_pton(AF_INET6, "1:2:3:4::1", &in_addr);
	isc_netaddr_fromin6(&netaddr, &in_addr);

	found_address_prefix_length = 255;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 0);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128, 128, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	/* Set some dummy data */
	*found_data = (void *)0xf0173712;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Create 0/0 - a node corresponding to the global answer */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 1, 0, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	/* Set some dummy data */
	*found_data = (void *)0xf0173712;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Create 1:2:3:1::1/128. */
	inet_pton(AF_INET6, "1:2:3:1::1", &in_addr2);
	isc_netaddr_fromin6(&netaddr2, &in_addr2);

	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr2, 128, 128, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 128);
	assert_int_equal(found_scope_prefix_length, 128);

	/* Set some dummy data */
	*found_data = (void *)0xf0173712;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/* Test the callback */
	cbcount = 0;
	dns_iptree_foreach(root, fulltree_fn, &cbcount);
	/* cbcount should be 3 (count - 1, where 1 is the fork node). */
	assert_int_equal(cbcount, 3);

	/* The tree should still exist. */
	assert_non_null(root);
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/* Destroy the tree */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
	assert_null(root);
}

static bool
match_cb(void **data, void *match_arg) {
	UNUSED(match_arg);

	REQUIRE(data != NULL && *data != NULL);

	if (*data == (void *)0xdd) {
		return false;
	}

	return true;
}

/*
 * search IPv4 iptree where the node of the exact prefix is a fork without
 * data: a search with a match callback returns the shorter prefix
 */
ISC_RUN_TEST_IMPL(iptree_search_v4_exact_is_fork) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	void **found_data = NULL;
	uint8_t found_address_prefix_length = 255;
	size_t i;
	struct {
		const char *address;
		uint8_t length;
		void *data;
	} prefixes[] = {
		{ "10.0.0.0", 8, (void *)0x08 },
		{ "10.1.0.0", 24, (void *)0x18 },
		{ "10.1.1.0", 24, (void *)0x19 },
	};

	for (i = 0; i < ARRAY_SIZE(prefixes); i++) {
		inet_pton(AF_INET, prefixes[i].address, &in_addr);
		isc_netaddr_fromin(&netaddr, &in_addr);
		found_node = NULL;
		result = dns_iptree_search(
			&root, isc_g_mctx, &netaddr, prefixes[i].length,
			prefixes[i].length, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		dns_iptree_set_data(found_node, prefixes[i].data);
	}

	/* 10.0.0.0/8, 10.1.0.0/24, 10.1.1.0/24 and the fork 10.1.0.0/23. */
	assert_int_equal(dns_iptree_get_nodecount(root), 4);

	inet_pton(AF_INET, "10.1.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	/* Without a match callback the search returns the fork itself. */
	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 23, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length, NULL);
	assert_int_equal(found_address_prefix_length, 23);
	assert_null(*found_data);

	/* With a match callback it returns the data of 10.0.0.0/8. */
	found_node = NULL;
	found_data = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 23, 0, false,
				   match_cb, NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length, NULL);
	assert_int_equal(found_address_prefix_length, 8);
	assert_ptr_equal(*found_data, (void *)0x08);

	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
	assert_null(root);
}

/* search IPv4 iptree where an exact match node is ignored by match callback */
ISC_RUN_TEST_IMPL(iptree_search_v4_exact_is_non_matching) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	void **found_data = NULL;
	uint8_t found_address_prefix_length;
	uint8_t found_scope_prefix_length;
	size_t count, dcount;

	inet_pton(AF_INET, "1.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_address_prefix_length = 255;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 0);

	/* Insert 1.2.3.4/32. */
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 32, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Set some dummy data */
	*found_data = (void *)0xdd;

	/* Create 0/0 - a node corresponding to the global answer */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 16, 0, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Set some dummy data */
	*found_data = (void *)0xcc;

	/*
	 * Look for 1.2.3.4/32 without match callback. The inserted
	 * 1.2.3.4/32 should be found as an exact match result.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xdd);
	assert_int_equal(found_address_prefix_length, 32);
	assert_int_equal(found_scope_prefix_length, 32);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/*
	 * Look for 1.2.3.4/32 with match callback which ignores 0xdd
	 * data. The 0/0 should be found in this case.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false,
				   match_cb, NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xcc);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);

	assert_int_equal(dcount, 2);
}

/* search IPv4 iptree where a partialmatch node is ignored by match callback */
ISC_RUN_TEST_IMPL(iptree_search_v4_partial_is_non_matching) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	void **found_data = NULL;
	uint8_t found_address_prefix_length;
	uint8_t found_scope_prefix_length;
	size_t count, dcount;

	inet_pton(AF_INET, "1.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_address_prefix_length = 255;

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 0);

	/* Insert 1.2.3.0/24. */
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 24);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Set some dummy data */
	*found_data = (void *)0xdd;

	/* Create 0/0 - a node corresponding to the global answer */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 16, 0, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_non_null(found_data);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Set some dummy data */
	*found_data = (void *)0xcc;

	/*
	 * Look for 1.2.3.4/32 without match callback. The inserted
	 * 1.2.3.0/24 should be found as a partialmatch result.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false, NULL,
				   NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xdd);
	assert_int_equal(found_address_prefix_length, 24);
	assert_int_equal(found_scope_prefix_length, 24);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/*
	 * Look for 1.2.3.4/32 with match callback which ignores 0xdd
	 * data. The 0/0 should be found in this case.
	 */
	found_data = NULL;
	found_address_prefix_length = 255;

	found_node = NULL;
	result = dns_iptree_search(&root, NULL, &netaddr, 32, 0, false,
				   match_cb, NULL, &found_node);
	assert_int_equal(result, DNS_R_PARTIALMATCH);
	assert_non_null(found_node);

	dns_iptree_get_data(found_node, (void **)&found_data,
			    &found_address_prefix_length,
			    &found_scope_prefix_length);
	assert_ptr_equal(*found_data, (void *)0xcc);
	assert_int_equal(found_address_prefix_length, 0);
	assert_int_equal(found_scope_prefix_length, 0);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);

	assert_int_equal(dcount, 2);
}

/* check that v6 byte ordering of address prefixes is correctly implemented */
ISC_RUN_TEST_IMPL(iptree_search_v6_byteorder) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in6_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	inet_pton(AF_INET6, "7fff::1", &in_addr);
	isc_netaddr_fromin6(&netaddr, &in_addr);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 8, 8, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Now, ffff::1/8 should not be found. */
	inet_pton(AF_INET6, "ffff::1", &in_addr);
	isc_netaddr_fromin6(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 8, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_NOTFOUND);
	assert_non_null(root);
	assert_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

typedef struct {
	unsigned int nodes_to_delete[7];
	unsigned int expected_nodecount;
	unsigned int quota;
	unsigned int count;
} destroy_testcase_t;

static isc_result_t
destroy_testcase_cb(dns_iptree_node_t *node, void **data,
		    const isc_netaddr_t *search_addr,
		    uint8_t address_prefix_length, uint8_t scope_prefix_length,
		    void *destroy_arg) {
	destroy_testcase_t *test = (destroy_testcase_t *)destroy_arg;
	size_t value;
	int i;

	REQUIRE(data != NULL && *data != NULL);

	UNUSED(node);
	UNUSED(search_addr);
	UNUSED(address_prefix_length);
	UNUSED(scope_prefix_length);

	value = (size_t)*data;

	for (i = 0; i < 7; i++) {
		if (test->nodes_to_delete[i] == 0) {
			break;
		}
		if (test->nodes_to_delete[i] == value) {
			test->count++;
			*data = NULL;
			break;
		}
		if (test->quota > 0 && test->count >= test->quota) {
			return ISC_R_QUOTA;
		}
	}

	return ISC_R_SUCCESS;
}

/* iptree destroy tests */
ISC_RUN_TEST_IMPL(iptree_destroy_foreach) {
	isc_result_t result;
	unsigned int i;
	destroy_testcase_t tests[] = { { { 1, 0, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 2, 0, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 3, 0, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 4, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 5, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 6, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 7, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },

				       { { 1, 2, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 1, 3, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 2, 4, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 2, 5, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 3, 6, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 3, 7, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 2, 6, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 3, 5, 0, 0, 0, 0, 0 }, 6, 0, 0 },

				       { { 1, 2, 3, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 2, 4, 5, 0, 0, 0, 0 }, 4, 0, 0 },
				       { { 3, 6, 7, 0, 0, 0, 0 }, 4, 0, 0 },
				       { { 1, 2, 4, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 1, 2, 5, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 1, 3, 6, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 1, 3, 7, 0, 0, 0, 0 }, 5, 0, 0 },

				       { { 1, 2, 3, 4, 5, 6, 7 }, 0, 0, 0 },

				       { { 1, 2, 3, 4, 5, 6, 0 }, 1, 0, 0 },
				       { { 2, 3, 4, 5, 6, 7, 0 }, 1, 0, 0 },
				       { { 3, 4, 5, 6, 7, 1, 0 }, 1, 0, 0 },
				       { { 4, 5, 6, 7, 1, 2, 0 }, 1, 0, 0 },
				       { { 5, 6, 7, 1, 2, 3, 0 }, 1, 0, 0 },
				       { { 6, 7, 1, 2, 3, 4, 0 }, 1, 0, 0 },
				       { { 7, 1, 2, 3, 4, 5, 0 }, 1, 0, 0 },

				       { { 1, 2, 3, 4, 5, 0, 0 }, 3, 0, 0 },
				       { { 2, 3, 4, 5, 6, 0, 0 }, 2, 0, 0 },
				       { { 3, 4, 5, 6, 7, 0, 0 }, 2, 0, 0 },
				       { { 4, 5, 6, 7, 1, 0, 0 }, 3, 0, 0 },
				       { { 5, 6, 7, 1, 2, 0, 0 }, 3, 0, 0 },
				       { { 6, 7, 1, 2, 3, 0, 0 }, 3, 0, 0 },
				       { { 7, 1, 2, 3, 4, 0, 0 }, 3, 0, 0 } };

	for (i = 0; i < sizeof(tests) / sizeof(destroy_testcase_t); i++) {
		dns_iptree_node_t *root = NULL;
		struct in6_addr in_addr;
		isc_netaddr_t netaddr;
		dns_iptree_node_t *found_node = NULL;

		/*
		 * Build this tree (values shown are node data values):
		 *
		 *           1
		 *         /   \
		 *       2       3
		 *     /  \     /  \
		 *   4     5   6    7
		 */

		inet_pton(AF_INET6, "::0", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)4);

		inet_pton(AF_INET6, "::1", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)5);

		inet_pton(AF_INET6, "::2", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)6);

		inet_pton(AF_INET6, "::3", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)7);

		/*
		 * Now set values 0, 1, 2, 3 in implicitly created
		 * parent nodes.
		 */
		inet_pton(AF_INET6, "::0", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 127,
					   127, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)2);

		inet_pton(AF_INET6, "::2", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 127,
					   127, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)3);

		dns_iptree_set_data(root, (void *)1);

		/*
		 * Destroy the tree selectively and check if appropriate
		 * numbers of unused nodes had been freed.
		 */
		dns_iptree_destroy_foreach(&root, isc_g_mctx,
					   destroy_testcase_cb, &tests[i]);

		assert_int_equal(dns_iptree_get_nodecount(root),
				 tests[i].expected_nodecount);

		/* Destroy the tree completely */
		dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
		assert_null(root);
	}
}

/* iptree iterator with root=NULL */
ISC_RUN_TEST_IMPL(iptree_iter__null) {
	isc_result_t result;
	dns_iptree_iter_t *iter = NULL;
	void *data = NULL;
	dns_ecs_t ecs;

	dns_iptree_iter_create(isc_g_mctx, NULL, &iter);

	dns_ecs_init(&ecs);
	result = dns_iptree_iter_next(iter, &data, &ecs);
	assert_int_equal(result, ISC_R_NOMORE);
	assert_null(data);
	assert_int_equal(ecs.addr.family, AF_UNSPEC);

	result = dns_iptree_iter_next(iter, &data, &ecs);
	assert_int_equal(result, ISC_R_NOMORE);

	dns_iptree_iter_destroy(&iter);
}

/* iptree iterator test */
ISC_RUN_TEST_IMPL(iptree_iter) {
	isc_result_t result;
	unsigned int i;
	destroy_testcase_t tests[] = { { { 1, 0, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 2, 0, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 3, 0, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 4, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 5, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 6, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 7, 0, 0, 0, 0, 0, 0 }, 6, 0, 0 },

				       { { 1, 2, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 1, 3, 0, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 2, 4, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 2, 5, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 3, 6, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 3, 7, 0, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 2, 6, 0, 0, 0, 0, 0 }, 6, 0, 0 },
				       { { 3, 5, 0, 0, 0, 0, 0 }, 6, 0, 0 },

				       { { 1, 2, 3, 0, 0, 0, 0 }, 7, 0, 0 },
				       { { 2, 4, 5, 0, 0, 0, 0 }, 4, 0, 0 },
				       { { 3, 6, 7, 0, 0, 0, 0 }, 4, 0, 0 },
				       { { 1, 2, 4, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 1, 2, 5, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 1, 3, 6, 0, 0, 0, 0 }, 5, 0, 0 },
				       { { 1, 3, 7, 0, 0, 0, 0 }, 5, 0, 0 },

				       { { 1, 2, 3, 4, 5, 6, 7 }, 0, 0, 0 },

				       { { 1, 2, 3, 4, 5, 6, 0 }, 1, 0, 0 },
				       { { 2, 3, 4, 5, 6, 7, 0 }, 1, 0, 0 },
				       { { 3, 4, 5, 6, 7, 1, 0 }, 1, 0, 0 },
				       { { 4, 5, 6, 7, 1, 2, 0 }, 1, 0, 0 },
				       { { 5, 6, 7, 1, 2, 3, 0 }, 1, 0, 0 },
				       { { 6, 7, 1, 2, 3, 4, 0 }, 1, 0, 0 },
				       { { 7, 1, 2, 3, 4, 5, 0 }, 1, 0, 0 },

				       { { 1, 2, 3, 4, 5, 0, 0 }, 3, 0, 0 },
				       { { 2, 3, 4, 5, 6, 0, 0 }, 2, 0, 0 },
				       { { 3, 4, 5, 6, 7, 0, 0 }, 2, 0, 0 },
				       { { 4, 5, 6, 7, 1, 0, 0 }, 3, 0, 0 },
				       { { 5, 6, 7, 1, 2, 0, 0 }, 3, 0, 0 },
				       { { 6, 7, 1, 2, 3, 0, 0 }, 3, 0, 0 },
				       { { 7, 1, 2, 3, 4, 0, 0 }, 3, 0, 0 },

				       /* tests with partial tree traversal */
				       { { 1, 2, 3, 4, 5, 0, 0 }, 5, 2, 0 },
				       { { 2, 3, 4, 5, 6, 0, 0 }, 4, 2, 0 },
				       { { 3, 4, 5, 6, 7, 0, 0 }, 5, 2, 0 },
				       { { 4, 5, 6, 7, 1, 0, 0 }, 5, 2, 0 },
				       { { 5, 6, 7, 1, 2, 0, 0 }, 5, 2, 0 },
				       { { 6, 7, 1, 2, 3, 0, 0 }, 6, 2, 0 },
				       { { 7, 1, 2, 3, 4, 0, 0 }, 5, 2, 0 } };
	size_t node_order[7] = { 1, 2, 4, 5, 3, 6, 7 };

	for (i = 0; i < sizeof(tests) / sizeof(destroy_testcase_t); i++) {
		dns_iptree_node_t *root = NULL;
		struct in6_addr in_addr;
		isc_netaddr_t netaddr;
		dns_iptree_node_t *found_node = NULL;
		dns_iptree_iter_t *iter = NULL;
		size_t value;
		int last_found;
		int j;
		unsigned int count, expected_count;

		/*
		 * Build this tree (values shown are node data values):
		 *
		 *           1
		 *         /   \
		 *       2       3
		 *     /  \     /  \
		 *   4     5   6    7
		 */

		inet_pton(AF_INET6, "::0", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)4);

		inet_pton(AF_INET6, "::1", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)5);

		inet_pton(AF_INET6, "::2", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)6);

		inet_pton(AF_INET6, "::3", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128,
					   128, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)7);

		/*
		 * Now set values 0, 1, 2, 3 in implicitly created
		 * parent nodes.
		 */
		inet_pton(AF_INET6, "::0", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 127,
					   127, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)2);

		inet_pton(AF_INET6, "::2", &in_addr);
		isc_netaddr_fromin6(&netaddr, &in_addr);

		found_node = NULL;
		result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 127,
					   127, true, NULL, NULL, &found_node);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_non_null(root);
		assert_non_null(found_node);

		dns_iptree_set_data(found_node, (void *)3);

		dns_iptree_set_data(root, (void *)1);

		/*
		 * Destroy the tree selectively and check if appropriate
		 * numbers of unused nodes had been freed.
		 */
		result = dns_iptree_destroy_foreach(
			&root, isc_g_mctx, destroy_testcase_cb, &tests[i]);

		assert_int_equal(dns_iptree_get_nodecount(root),
				 tests[i].expected_nodecount);

		if (tests[i].quota != 0) {
			assert_int_equal(result, ISC_R_QUOTA);
			dns_iptree_destroy_foreach(&root, isc_g_mctx,
						   destroy_cb, NULL);
			assert_null(root);
			continue;
		}

		/*
		 * Iterate over the remaining nodes and check that they
		 * are in order and that none of the deleted nodes are
		 * found.
		 */
		dns_iptree_iter_create(isc_g_mctx, root, &iter);

		last_found = -1;
		count = 0;
		while (result == ISC_R_SUCCESS) {
			void *data = NULL;
			dns_ecs_t ecs;

			dns_ecs_init(&ecs);

			result = dns_iptree_iter_next(iter, &data, &ecs);
			if (result == ISC_R_SUCCESS) {
				count++;

				/*
				 * Check the data returned.
				 */

				assert_non_null(data);

				value = (size_t)data;
				for (j = 0; j < 7; j++) {
					assert_ptr_not_equal(
						value,
						tests[i].nodes_to_delete[j]);
					if (node_order[j] == value) {
						break;
					}
				}
				assert_true(j < 7);
				assert_true(last_found < j);
				last_found = j;

				/*
				 * Check the ECS struct returned.
				 */
				assert_int_equal(ecs.addr.family, AF_INET6);
			} else {
				assert_null(data);
				assert_int_equal(ecs.addr.family, AF_UNSPEC);
			}
		}

		assert_int_equal(result, ISC_R_NOMORE);

		expected_count = 7;
		for (j = 0; j < 7; j++) {
			if (tests[i].nodes_to_delete[j] != 0) {
				expected_count--;
			}
		}

		assert_int_equal(count, expected_count);

		dns_iptree_iter_destroy(&iter);

		/* Destroy the tree completely */
		dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
		assert_null(root);
	}
}

/* Check that inserting to a left parent of an existing node works */
ISC_RUN_TEST_IMPL(iptree_search_insert_left_parent) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	inet_pton(AF_INET, "10.2.2.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	/* Insert 10.2.2.4/24. */
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Insert 10.2.2.4/23/24. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x5678);

	/* Now, 10.2.2.4/24 should be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* 10.2.3.4/23 should also be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

/* Check that inserting to a right parent of an existing node works */
ISC_RUN_TEST_IMPL(iptree_search_insert_right_parent) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	inet_pton(AF_INET, "10.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	/* Insert 10.2.3.4/24. */
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Insert 10.2.3.4/23/24. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x5678);

	/* Now, 10.2.3.4/24 should be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* 10.2.3.4/23 should also be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

/* Check that inserting to a left child of an existing node works */
ISC_RUN_TEST_IMPL(iptree_search_insert_left_child) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	inet_pton(AF_INET, "10.2.2.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	/* Insert 10.2.2.4/23/24. */
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x5678);

	/* Insert 10.2.2.4/24. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Now, 10.2.2.4/24 should be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* 10.2.3.4/23 should also be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

/* Check that inserting to a right child of an existing node works */
ISC_RUN_TEST_IMPL(iptree_search_insert_right_child) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	inet_pton(AF_INET, "10.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	/* Insert 10.2.3.4/23/24. */
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x5678);

	/* Insert 10.2.3.4/24. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Now, 10.2.3.4/24 should be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* 10.2.3.4/23 should also be found. */
	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 23, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

/* Check that inserting to a left sibling of an existing node works */
ISC_RUN_TEST_IMPL(iptree_search_insert_left_sibling) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	/* Insert 10.2.3.4/24. */
	inet_pton(AF_INET, "10.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x5678);

	/* Insert 10.2.2.4/24. */
	inet_pton(AF_INET, "10.2.2.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Now, 10.2.2.4/24 should be found. */
	inet_pton(AF_INET, "10.2.2.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* 10.2.3.4/24 should also be found. */
	inet_pton(AF_INET, "10.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

/* Check that inserting to a right sibling of an existing node works */
ISC_RUN_TEST_IMPL(iptree_search_insert_right_sibling) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t dcount;

	/* Insert 10.2.2.4/24. */
	inet_pton(AF_INET, "10.2.2.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x5678);

	/* Insert 10.2.3.4/24. */
	inet_pton(AF_INET, "10.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Set some dummy data */
	dns_iptree_set_data(found_node, (void *)0x1234);

	/* Now, 10.2.3.4/24 should be found. */
	inet_pton(AF_INET, "10.2.3.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* 10.2.2.4/24 should also be found. */
	inet_pton(AF_INET, "10.2.2.4", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	found_node = NULL;
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 0, false,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(root);
	assert_non_null(found_node);

	/* Destroy the tree */
	dcount = 0;
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, &dcount);
	assert_null(root);
}

/* Helper function to build a simple tree for testing */
static void
build_test_tree(dns_iptree_node_t **root, isc_mem_t *mem) {
	isc_result_t result;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;

	/*
	 * Build this tree (values shown are node data values):
	 *
	 *           1
	 *         /   \
	 *       2       3
	 *     /  \     /  \
	 *   4     5   6    7
	 */

	/* Insert 10.0.0.0/32 (will be node 4) */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(root, mem, &netaddr, 32, 32, true, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)4);

	/* Insert 10.0.0.1/32 (will be node 5) */
	inet_pton(AF_INET, "10.0.0.1", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_node = NULL;
	result = dns_iptree_search(root, mem, &netaddr, 32, 32, true, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)5);

	/* Insert 10.0.0.2/32 (will be node 6) */
	inet_pton(AF_INET, "10.0.0.2", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_node = NULL;
	result = dns_iptree_search(root, mem, &netaddr, 32, 32, true, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)6);

	/* Insert 10.0.0.3/32 (will be node 7) */
	inet_pton(AF_INET, "10.0.0.3", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_node = NULL;
	result = dns_iptree_search(root, mem, &netaddr, 32, 32, true, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)7);

	/* Set data on intermediate nodes */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_node = NULL;
	result = dns_iptree_search(root, mem, &netaddr, 31, 31, true, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)2);

	inet_pton(AF_INET, "10.0.0.2", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	found_node = NULL;
	result = dns_iptree_search(root, mem, &netaddr, 31, 31, true, NULL,
				   NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)3);

	/* Set data on root */
	dns_iptree_set_data(*root, (void *)1);
}

/* Clean up a leaf node with no siblings */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_leaf_no_sibling) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;
	size_t count;

	/* Create single node tree */
	inet_pton(AF_INET, "192.168.1.1", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);

	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 32, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)0xdead);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Clear data and cleanup */
	dns_iptree_set_data(found_node, NULL);
	dns_iptree_cleanupnode(&root, found_node, isc_g_mctx);

	/* Tree should be empty */
	assert_null(root);
}

/* Clean up a leaf node with a sibling */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_leaf_with_sibling) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *node1 = NULL, *node2 = NULL;
	void **found_data = NULL;
	size_t count;

	/* Create two sibling nodes */
	inet_pton(AF_INET, "192.168.1.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 32, true,
				   NULL, NULL, &node1);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node1, (void *)0x1111);

	inet_pton(AF_INET, "192.168.1.1", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 32, true,
				   NULL, NULL, &node2);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node2, (void *)0x2222);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 3); /* Two leaves + one parent */

	/* Clear node1 and cleanup - this should cascade */
	dns_iptree_set_data(node1, NULL);
	dns_iptree_cleanupnode(&root, node1, isc_g_mctx);

	/*
	 * After cleanup:
	 * - node1 is freed (no data, no children)
	 * - parent now has only one child (node2) and no data
	 * - parent should be freed and node2 promoted to root
	 * Expected: 1 node remaining
	 */
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Verify root now points to node2 */
	dns_iptree_get_data(root, (void **)&found_data, NULL, NULL);
	assert_non_null(found_data);
	assert_ptr_equal(*found_data, (void *)0x2222);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* Clean up intermediate node without data but with children */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_intermediate_with_children) {
	dns_iptree_node_t *root = NULL;
	size_t count;

	build_test_tree(&root, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 7);

	/* Clear node 2's data (intermediate node with two children) */
	isc_result_t result;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *node2 = NULL;

	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 31, 0, false,
				   NULL, NULL, &node2);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_iptree_set_data(node2, NULL);
	dns_iptree_cleanupnode(&root, node2, isc_g_mctx);

	/* Node should still exist because it has two children */
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 7);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* Clean up cascading nodes */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_cascade) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *node2 = NULL, *node4 = NULL, *node5 = NULL;
	size_t count;

	build_test_tree(&root, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 7);

	/* For this test, clear node 2's data so it can cascade */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 31, 0, false,
				   NULL, NULL, &node2);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node2, NULL);

	/* Find and clear node 4 */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false,
				   NULL, NULL, &node4);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node4, NULL);
	dns_iptree_cleanupnode(&root, node4, isc_g_mctx);

	/*
	 * Node 4 removed. Node 2 (parent) had no data and now has only
	 * one child, so it gets removed too and node 5 is promoted.
	 * Result: 7 - 2 = 5 nodes
	 */
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 5);

	/* Find and clear node 5 */
	inet_pton(AF_INET, "10.0.0.1", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false,
				   NULL, NULL, &node5);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node5, NULL);
	dns_iptree_cleanupnode(&root, node5, isc_g_mctx);

	/* Node 5 removed, leaving 4 nodes on the right side of the tree */
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 4);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* Clean up root node (single node tree) */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_root_single) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *found_node = NULL;

	/* Create single root node */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &found_node);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(found_node, (void *)0xbeef);

	/* Clear and cleanup root */
	dns_iptree_set_data(found_node, NULL);
	dns_iptree_cleanupnode(&root, found_node, isc_g_mctx);

	/* Tree should be empty */
	assert_null(root);
}

/* Clean up root node with children */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_root_with_children) {
	dns_iptree_node_t *root = NULL;
	size_t count;

	build_test_tree(&root, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 7);

	/* Clear root's data */
	dns_iptree_set_data(root, NULL);
	dns_iptree_cleanupnode(&root, root, isc_g_mctx);

	/* Root should still exist because it has children */
	assert_non_null(root);
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 7);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* Clean up node with only left child */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_only_left_child) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *parent = NULL, *child = NULL;
	size_t count;

	/* Create parent at /24 */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &parent);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(parent, (void *)0x1000);

	/* Create left child at /25 (10.0.0.0/25) */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 25, 25, true,
				   NULL, NULL, &child);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(child, (void *)0x2000);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Clear parent and cleanup */
	dns_iptree_set_data(parent, NULL);
	dns_iptree_cleanupnode(&root, parent, isc_g_mctx);

	/* Child should now be root */
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);
	assert_ptr_equal(root, child);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* Clean up node with only right child */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_only_right_child) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *parent = NULL, *child = NULL;
	size_t count;

	/* Create parent at /24 */
	inet_pton(AF_INET, "10.0.0.128", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 24, 24, true,
				   NULL, NULL, &parent);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(parent, (void *)0x1000);

	/* Create right child at /25 (10.0.0.128/25) */
	inet_pton(AF_INET, "10.0.0.128", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 25, 25, true,
				   NULL, NULL, &child);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(child, (void *)0x2000);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 2);

	/* Clear parent and cleanup */
	dns_iptree_set_data(parent, NULL);
	dns_iptree_cleanupnode(&root, parent, isc_g_mctx);

	/* Child should now be root */
	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);
	assert_ptr_equal(root, child);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

/* Clean up complex cascade to root */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_cascade_to_root) {
	dns_iptree_node_t *root = NULL;
	struct in_addr in_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *node = NULL;
	size_t count;

	build_test_tree(&root, isc_g_mctx);

	/* Clear all intermediate nodes' data, keep only leaf nodes 6 and 7 */
	dns_iptree_set_data(root, NULL);

	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 31, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);

	inet_pton(AF_INET, "10.0.0.2", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 31, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);

	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);

	inet_pton(AF_INET, "10.0.0.1", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);

	/* Now only leaf nodes 6 (10.0.0.2/32) and 7 (10.0.0.3/32) have data */

	/* Clean up node 7 */
	inet_pton(AF_INET, "10.0.0.3", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);
	dns_iptree_cleanupnode(&root, node, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	/* After removing node 7, parent /31 is removed, root has one child */
	assert_int_equal(count, 5);

	/*
	 * Clean up node 6 - cascades to remove right subtree, root promoted to
	 * left subtree
	 */
	inet_pton(AF_INET, "10.0.0.2", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);
	dns_iptree_cleanupnode(&root, node, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	/*
	 * After removing node 6, right subtree removed, left subtree promoted
	 * to root
	 */
	assert_int_equal(count, 3);

	/*
	 * The remaining 3 nodes (all without data) are kept - cleanup is
	 * conservative.
	 * To fully clean up, we'd need to explicitly remove the leaf nodes
	 */

	/* Clean up remaining nodes by removing leaves */
	inet_pton(AF_INET, "10.0.0.0", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);
	dns_iptree_cleanupnode(&root, node, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	/*
	 * After removing 10.0.0.0/32, parent /31 is removed and 10.0.0.1/32
	 * promoted
	 */
	assert_int_equal(count, 1);

	inet_pton(AF_INET, "10.0.0.1", &in_addr);
	isc_netaddr_fromin(&netaddr, &in_addr);
	node = NULL;
	(void)dns_iptree_search(&root, isc_g_mctx, &netaddr, 32, 0, false, NULL,
				NULL, &node);
	dns_iptree_set_data(node, NULL);
	dns_iptree_cleanupnode(&root, node, isc_g_mctx);

	/* Now all nodes should be removed */
	assert_null(root);
}

/* IPv6 cleanup test */
ISC_RUN_TEST_IMPL(iptree_cleanupnode_ipv6) {
	isc_result_t result;
	dns_iptree_node_t *root = NULL;
	struct in6_addr in6_addr;
	isc_netaddr_t netaddr;
	dns_iptree_node_t *node1 = NULL, *node2 = NULL;
	size_t count;

	/* Create two IPv6 nodes */
	inet_pton(AF_INET6, "2001:db8::1", &in6_addr);
	isc_netaddr_fromin6(&netaddr, &in6_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128, 128, true,
				   NULL, NULL, &node1);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node1, (void *)0xaaaa);

	inet_pton(AF_INET6, "2001:db8::2", &in6_addr);
	isc_netaddr_fromin6(&netaddr, &in6_addr);
	result = dns_iptree_search(&root, isc_g_mctx, &netaddr, 128, 128, true,
				   NULL, NULL, &node2);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_iptree_set_data(node2, (void *)0xbbbb);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 3);

	/* Clear and cleanup node1 */
	dns_iptree_set_data(node1, NULL);
	dns_iptree_cleanupnode(&root, node1, isc_g_mctx);

	count = dns_iptree_get_nodecount(root);
	assert_int_equal(count, 1);

	/* Cleanup */
	dns_iptree_destroy_foreach(&root, isc_g_mctx, destroy_cb, NULL);
}

ISC_TEST_LIST_START

ISC_TEST_ENTRY(iptree_destroy_foreach__null)
ISC_TEST_ENTRY(iptree_common_prefix)
ISC_TEST_ENTRY(iptree_search__null_root_no_create)
ISC_TEST_ENTRY(iptree_search_v4)
ISC_TEST_ENTRY(iptree_search_v6)
ISC_TEST_ENTRY(iptree_search_v4_exact_is_fork)
ISC_TEST_ENTRY(iptree_search_v4_exact_is_non_matching)
ISC_TEST_ENTRY(iptree_search_v4_partial_is_non_matching)
ISC_TEST_ENTRY(iptree_foreach)
ISC_TEST_ENTRY(iptree_search_v6_byteorder)
ISC_TEST_ENTRY(iptree_destroy_foreach)
ISC_TEST_ENTRY(iptree_iter__null)
ISC_TEST_ENTRY(iptree_iter)
ISC_TEST_ENTRY(iptree_search_insert_left_parent)
ISC_TEST_ENTRY(iptree_search_insert_right_parent)
ISC_TEST_ENTRY(iptree_search_insert_left_child)
ISC_TEST_ENTRY(iptree_search_insert_right_child)
ISC_TEST_ENTRY(iptree_search_insert_left_sibling)
ISC_TEST_ENTRY(iptree_search_insert_right_sibling)
ISC_TEST_ENTRY(iptree_cleanupnode_leaf_no_sibling)
ISC_TEST_ENTRY(iptree_cleanupnode_leaf_with_sibling)
ISC_TEST_ENTRY(iptree_cleanupnode_intermediate_with_children)
ISC_TEST_ENTRY(iptree_cleanupnode_cascade)
ISC_TEST_ENTRY(iptree_cleanupnode_root_single)
ISC_TEST_ENTRY(iptree_cleanupnode_root_with_children)
ISC_TEST_ENTRY(iptree_cleanupnode_only_left_child)
ISC_TEST_ENTRY(iptree_cleanupnode_only_right_child)
ISC_TEST_ENTRY(iptree_cleanupnode_cascade_to_root)
ISC_TEST_ENTRY(iptree_cleanupnode_ipv6)
ISC_TEST_LIST_END

ISC_TEST_MAIN
