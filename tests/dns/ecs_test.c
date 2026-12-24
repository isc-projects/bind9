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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/buffer.h>
#include <isc/hash.h>
#include <isc/lib.h>
#include <isc/netaddr.h>
#include <isc/string.h>
#include <isc/util.h>

#include <dns/ecs.h>
#include <dns/fixedname.h>
#include <dns/lib.h>
#include <dns/name.h>
#include <dns/nsec.h>
#include <dns/view.h>

#include <tests/dns.h>

/*
 * test dns_ecs_type_allowed
 */
ISC_RUN_TEST_IMPL(dns_ecs_type_allowed_test) {
	isc_buffer_t buf;
	unsigned char raw[256], testmap[256];
	bool answers[256];
	unsigned int len;
	int i;

	/*
	 * 'testmap' is initialized to include the following types:
	 * A, AAAA, MX, TXT, NS, SOA, DNAME, DNSKEY, DS, NSEC, NSEC3,
	 * NSEC3PARAM.
	 *
	 * All but the first four and DNAME are infrastructure types, so
	 * they should never be allowed by dns_ecs_type_allowed() even
	 * though they are set.
	 *
	 * CNAME should always be allowed, even though it isn't set, and
	 * so should DNAME.
	 */
	memset(raw, 0, sizeof(raw));
	dns_nsec_setbit(raw, dns_rdatatype_a, 1);
	dns_nsec_setbit(raw, dns_rdatatype_aaaa, 1);
	dns_nsec_setbit(raw, dns_rdatatype_mx, 1);
	dns_nsec_setbit(raw, dns_rdatatype_txt, 1);
	dns_nsec_setbit(raw, dns_rdatatype_ns, 1);
	dns_nsec_setbit(raw, dns_rdatatype_soa, 1);
	dns_nsec_setbit(raw, dns_rdatatype_dname, 1);
	dns_nsec_setbit(raw, dns_rdatatype_dnskey, 1);
	dns_nsec_setbit(raw, dns_rdatatype_ds, 1);
	dns_nsec_setbit(raw, dns_rdatatype_nsec, 1);
	dns_nsec_setbit(raw, dns_rdatatype_nsec3, 1);
	dns_nsec_setbit(raw, dns_rdatatype_nsec3param, 1);
	len = dns_nsec_compressbitmap(testmap, raw, dns_rdatatype_any);

	/* Initialize expected answers */
	for (i = 0; i < 256; i++) {
		answers[i] = 0;

		switch (i) {
		case dns_rdatatype_a:
		case dns_rdatatype_aaaa:
		case dns_rdatatype_cname:
		case dns_rdatatype_dname:
		case dns_rdatatype_mx:
		case dns_rdatatype_txt:
			answers[i] = true;
		}
	}

	isc_buffer_init(&buf, testmap, len);
	isc_buffer_add(&buf, len);
	for (i = 0; i < 256; i++) {
		if (answers[i] != dns_ecs_type_allowed(&buf, i)) {
			fail_msg("type %d should be %s", i,
				 answers[i] ? "set" : "clear");
		}
	}
}

/*
 * Test data for the dns_ecs_domain test
 */
typedef struct {
	const char *name;
	bool value;
	uint8_t bits4;
	uint8_t bits6;
} domain_testdata_t;

domain_testdata_t domain_testdata[] = {
	{ "example.com.", true, 22, 48 },
	{ "subdomain.example.com.", false, 0, 0 }, /* negated */
	{ "deeper.subdomain.example.com.", true, 24, 56 },
	{ "example.org.", true, 20, 52 },
	{ "subdomain.example.org.", true, 24, 56 },
	{ "example.net.", true, 24, 56 },
	/* The domain above comes after the domain that it limits. */
	{ "deeper.subdomain.example.info.", true, 24, 56 },
	{ "subdomain.example.info.", false, 0, 0 }, /* negated */
	{ "www.example.info.", true, 24, 40 },
	{ "example.info.", true, 20, 52 },
	{ NULL, false, 0, 0 }
};

domain_testdata_t domain_testcases[] = {
	{ "example.com.", true, 22, 48 },
	{ "www.example.com.", true, 22, 48 },
	{ "subdomain.example.com.", false, 0, 0 },
	{ "www.subdomain.example.com.", false, 0, 0 },
	{ "deeper.subdomain.example.com.", true, 22, 48 },
	{ "even.deeper.subdomain.example.com.", true, 22, 48 },
	{ "example.org.", true, 20, 52 },
	{ "subdomain.example.org.", true, 20, 52 },
	{ "deeper.subdomain.example.org.", true, 20, 52 },
	{ "www.example.org.", true, 20, 52 },
	{ "example.net.", true, 24, 56 },
	{ "www.example.net.", true, 24, 56 },
	{ "example.info.", true, 20, 52 },
	{ "www.example.info.", true, 20, 40 },
	{ "a.www.example.info.", true, 20, 40 },
	{ "subdomain.example.info.", false, 0, 0 },
	{ "deeper.subdomain.example.info.", true, 20, 52 },
	{ NULL, false, 0, 0 }
};

/* test dns_ecszones_name_allowed */
ISC_RUN_TEST_IMPL(dns_ecszones_name_allowed_test) {
	isc_result_t result;
	dns_ecszones_t *ecszones = NULL;
	dns_fixedname_t fn;
	dns_name_t *name;
	int i;

	dns_ecszones_create(isc_g_mctx, &ecszones);

	dns_fixedname_init(&fn);
	name = dns_fixedname_name(&fn);
	for (i = 0; domain_testdata[i].name != NULL; i++) {
		if (domain_testdata[i].name[0] == 0) {
			dns_fixedname_init(&fn);
		} else {
			result = dns_name_fromstring(
				name, domain_testdata[i].name, NULL, 0, NULL);
			assert_int_equal(result, ISC_R_SUCCESS);
		}

		result = dns_ecszones_setdomain(
			ecszones, name, !domain_testdata[i].value,
			domain_testdata[i].bits4, domain_testdata[i].bits6);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	for (i = 0; domain_testcases[i].name != NULL; i++) {
		uint8_t bits4 = 0, bits6 = 0;
		bool active;

		result = dns_name_fromstring(name, domain_testcases[i].name,
					     NULL, 0, NULL);
		assert_int_equal(result, ISC_R_SUCCESS);
		if (result != ISC_R_SUCCESS) {
			continue;
		}

		active = dns_ecszones_name_allowed(ecszones, name, &bits4,
						   &bits6);
		assert_int_equal(active, domain_testcases[i].value);

		if (active) {
			assert_int_equal(bits4, domain_testcases[i].bits4);
			assert_int_equal(bits6, domain_testcases[i].bits6);
		}
	}

	dns_ecszones_free(&ecszones);
	assert_null(ecszones);
}

typedef struct {
	int family;
	const char *addr1;
	uint8_t bits1;
	const char *addr2;
	uint8_t bits2;
	bool match;
} match_test_t;

match_test_t match_testcases[] = {
	{ AF_INET, "1.2.3.4", 8, "1.2.3.4", 8, true }, /* 0 */
	{ AF_INET, "1.2.3.4", 8, "1.2.3.4", 9, false },
	{ AF_INET, "1.2.3.4", 0, "1.2.3.4", 0, true },
	{ AF_INET, "170.0.0.0", 1, "85.0.0.0", 1, false },
	{ AF_INET, "170.0.0.0", 2, "85.0.0.0", 2, false },
	{ AF_INET, "170.0.0.0", 3, "85.0.0.0", 3, false },
	{ AF_INET, "170.0.0.0", 4, "85.0.0.0", 4, false },
	{ AF_INET, "170.0.0.0", 5, "85.0.0.0", 5, false },
	{ AF_INET, "170.0.0.0", 6, "85.0.0.0", 6, false },
	{ AF_INET, "170.0.0.0", 7, "85.0.0.0", 7, false },
	{ AF_INET, "170.0.0.0", 8, "85.0.0.0", 8, false }, /* 10 */
	{ AF_INET, "10.29.44.5", 8, "10.9.8.7", 8, true },
	{ AF_INET, "10.29.31.100", 9, "10.29.31.44", 9, true },
	{ AF_INET, "10.170.31.6", 9, "10.85.0.7", 9, false },
	{ AF_INET, "10.170.31.6", 9, "10.129.0.7", 9, true },
	{ AF_INET, "10.170.31.6", 10, "10.150.0.7", 10, true },
	{ AF_INET, "10.170.31.6", 10, "10.244.0.7", 10, false },
	{ AF_INET, "10.170.31.6", 15, "10.171.31.44", 15, true },
	{ AF_INET, "10.170.31.6", 16, "10.29.31.44", 16, false },
	{ AF_INET, "10.170.31.6", 16, "10.170.31.44", 16, true },
	{ AF_INET, "10.170.31.6", 19, "10.29.31.44", 19, false }, /* 20 */
	{ AF_INET, "10.170.31.6", 23, "10.29.31.44", 23, false },
	{ AF_INET, "10.140.72.0", 9, "10.29.31.44", 9, false },
	{ 0, NULL, 0, NULL, 0, 0 }
};

/* test dns_ecs_equals and dns_ecs_hash */
ISC_RUN_TEST_IMPL(dns_ecs_equals_test) {
	struct in_addr in4a, in4b;
	struct in6_addr in6a, in6b;
	isc_netaddr_t net1, net2;
	dns_ecs_t ecs1, ecs2;
	isc_hash32_t hash1, hash2;
	int i;

	for (i = 0; match_testcases[i].addr1 != NULL; i++) {
		bool match;

		if (match_testcases[i].family == AF_INET) {
			inet_pton(AF_INET, match_testcases[i].addr1, &in4a);
			inet_pton(AF_INET, match_testcases[i].addr2, &in4b);
			isc_netaddr_fromin(&net1, &in4a);
			isc_netaddr_fromin(&net2, &in4b);
		} else {
			inet_pton(AF_INET6, match_testcases[i].addr1, &in6a);
			inet_pton(AF_INET6, match_testcases[i].addr2, &in6b);
			isc_netaddr_fromin6(&net1, &in6a);
			isc_netaddr_fromin6(&net2, &in6b);
		}

		ecs1.addr = net1;
		ecs2.addr = net2;
		ecs1.source = match_testcases[i].bits1;
		ecs2.source = match_testcases[i].bits2;

		match = dns_ecs_equals(&ecs1, &ecs2);
		assert_int_equal(match, match_testcases[i].match);

		/* Equal prefixes must have equal hash values. */
		isc_hash32_init(&hash1);
		isc_hash32_init(&hash2);
		dns_ecs_hash(&ecs1, &hash1);
		dns_ecs_hash(&ecs2, &hash2);
		if (match) {
			assert_int_equal(isc_hash32_finalize(&hash1),
					 isc_hash32_finalize(&hash2));
		}
	}
}

/*
 * If the "value" field is true, we expect ISC_R_RANGE because
 * either the bits4 or bits6 value is too high. Otherwise we expect
 * success.
 */
domain_testdata_t range_testcases[] = { { "one.example.com.", false, 23, 55 },
					{ "two.example.com.", false, 24, 56 },
					{ "three.example.com.", true, 25, 56 },
					{ "four.example.com.", true, 24, 57 },
					{ NULL, false, 0, 0 } };

/* test dns_ecszones_name_allowed */
ISC_RUN_TEST_IMPL(dns_ecszones_range_test) {
	isc_result_t result;
	dns_ecszones_t *ecszones = NULL;
	dns_fixedname_t fn;
	dns_name_t *name;
	int i;

	dns_ecszones_create(isc_g_mctx, &ecszones);

	dns_fixedname_init(&fn);
	name = dns_fixedname_name(&fn);
	for (i = 0; range_testcases[i].name != NULL; i++) {
		result = dns_name_fromstring(name, range_testcases[i].name,
					     NULL, 0, NULL);

		assert_int_equal(result, ISC_R_SUCCESS);

		result = dns_ecszones_setdomain(ecszones, name, true,
						range_testcases[i].bits4,
						range_testcases[i].bits6);
		if (range_testcases[i].value) {
			/* range error expected */
			assert_int_equal(result, ISC_R_RANGE);
		} else {
			assert_int_equal(result, ISC_R_SUCCESS);
		}
	}

	dns_ecszones_free(&ecszones);
	assert_null(ecszones);
}

/*
 * A client subnet from text: "192.0.2.0/24", or NULL for no address.
 */
static dns_ecs_t
subnet_fromtext(const char *text) {
	dns_ecs_t ecs;
	char buf[64];
	char *slash = NULL;

	dns_ecs_init(&ecs);
	if (text == NULL) {
		return ecs;
	}

	strlcpy(buf, text, sizeof(buf));
	slash = strchr(buf, '/');
	assert_non_null(slash);
	*slash = '\0';

	if (strchr(buf, ':') != NULL) {
		struct in6_addr in6;
		assert_int_equal(inet_pton(AF_INET6, buf, &in6), 1);
		isc_netaddr_fromin6(&ecs.addr, &in6);
	} else {
		struct in_addr in;
		assert_int_equal(inet_pton(AF_INET, buf, &in), 1);
		isc_netaddr_fromin(&ecs.addr, &in);
	}
	ecs.source = atoi(slash + 1);

	return ecs;
}

typedef struct {
	const char *name;
	dns_rdatatype_t type;
	const char *client; /* address of the client, as a full prefix */
	const char *option; /* option of the query, "" for no address */
	bool privacy;	    /* 'ecs-privacy' */
	bool found;
	const char *subnet; /* NULL for no address */
	bool alltypes;	    /* 'ecs-types ANY' */
} clientsubnet_test_t;

/* test dns_view_clientsubnet */
ISC_RUN_TEST_IMPL(dns_view_clientsubnet_test) {
	const clientsubnet_test_t tests[] = {
		/* The prefix of the client address, cut to 'ecs-bits'. */
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32", NULL,
		  false, true, "192.0.2.0/24", false },
		{ "www.example.com.", dns_rdatatype_aaaa,
		  "2001:db8:1:2ff:3::4/128", NULL, false, true,
		  "2001:db8:1:200::/56", false },
		/* A domain with its own prefix lengths. */
		{ "www.short.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  NULL, false, true, "192.0.0.0/20", false },
		{ "www.short.example.com.", dns_rdatatype_a,
		  "2001:db8:1:2ff:3::4/128", NULL, false, true, "2001:db8::/44",
		  false },
		/* The option of the client replaces its address. */
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  "198.51.100.0/22", false, true, "198.51.100.0/22", false },
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  "198.51.100.129/32", false, true, "198.51.100.0/24", false },
		{ "www.short.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  "198.51.100.129/23", false, true, "198.51.96.0/20", false },
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  "2001:db8:1:2ff::/64", false, true, "2001:db8:1:200::/56",
		  false },
		/* An option without an address: no address goes out. */
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32", "",
		  false, true, NULL, false },
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  "198.51.100.0/0", false, true, NULL, false },
		/* 'ecs-privacy' is for a client without an option only. */
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32", NULL,
		  true, true, NULL, false },
		{ "www.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  "198.51.100.0/24", true, true, "198.51.100.0/24", false },
		/* A domain with a prefix length of 0. */
		{ "www.zero.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  NULL, false, true, NULL, false },
		/* A name or a type that is not in the lists. */
		{ "www.example.org.", dns_rdatatype_a, "192.0.2.77/32", NULL,
		  false, false, NULL, false },
		{ "www.off.example.com.", dns_rdatatype_a, "192.0.2.77/32",
		  NULL, false, false, NULL, false },
		{ "www.example.com.", dns_rdatatype_mx, "192.0.2.77/32", NULL,
		  false, false, NULL, false },
		{ "www.example.com.", dns_rdatatype_ns, "192.0.2.77/32", NULL,
		  false, false, NULL, false },
		{ "www.example.org.", dns_rdatatype_a, "192.0.2.77/32",
		  "198.51.100.0/24", false, false, NULL, false },
		{ "www.example.org.", dns_rdatatype_a, "192.0.2.77/32", NULL,
		  true, false, NULL, false },
		/* ... but an option without an address still counts. */
		{ "www.example.org.", dns_rdatatype_a, "192.0.2.77/32", "",
		  false, true, NULL, false },
		{ "www.example.com.", dns_rdatatype_mx, "192.0.2.77/32", "",
		  false, true, NULL, false },
		/*
		 * 'ecs-types ANY' is for each type that can have a subnet;
		 * a meta type and a signature have none.
		 */
		{ "www.example.com.", dns_rdatatype_mx, "192.0.2.77/32", NULL,
		  false, true, "192.0.2.0/24", true },
		{ "www.example.com.", dns_rdatatype_any, "192.0.2.77/32", NULL,
		  false, false, NULL, true },
		{ "www.example.com.", dns_rdatatype_rrsig, "192.0.2.77/32",
		  NULL, false, false, NULL, true },
		{ "www.example.com.", dns_rdatatype_ns, "192.0.2.77/32", NULL,
		  false, false, NULL, true },
	};
	const struct {
		const char *name;
		bool negated;
		uint8_t bits4, bits6;
	} zones[] = {
		{ "example.com.", false, 24, 56 },
		{ "short.example.com.", false, 20, 44 },
		{ "zero.example.com.", false, 0, 0 },
		{ "off.example.com.", true, 24, 56 },
	};
	unsigned char raw[32] = { 0 }, rawall[32] = { 0 };
	unsigned char map[34], mapall[34];
	dns_view_t *view = NULL;
	dns_fixedname_t fn;
	dns_name_t *name = dns_fixedname_initname(&fn);
	isc_result_t result;
	unsigned int len, lenall;

	result = dns_test_makeview("view", false, false, &view);
	assert_int_equal(result, ISC_R_SUCCESS);

	for (size_t i = 0; i < ARRAY_SIZE(zones); i++) {
		result = dns_name_fromstring(name, zones[i].name, NULL, 0,
					     NULL);
		assert_int_equal(result, ISC_R_SUCCESS);
		result = dns_ecszones_setdomain(view->ecszones, name,
						zones[i].negated,
						zones[i].bits4, zones[i].bits6);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	dns_nsec_setbit(raw, dns_rdatatype_a, 1);
	dns_nsec_setbit(raw, dns_rdatatype_aaaa, 1);
	dns_nsec_setbit(raw, dns_rdatatype_ns, 1);
	len = dns_nsec_compressbitmap(map, raw, dns_rdatatype_aaaa);
	dns_nsec_setbit(rawall, dns_rdatatype_any, 1);
	lenall = dns_nsec_compressbitmap(mapall, rawall, dns_rdatatype_any);

	/*
	 * No query has a subnet before the view is set to use client
	 * subnets, as named does it for 'ecs-zones' and 'ecs-forward'.
	 */
	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		const clientsubnet_test_t *t = &tests[i];
		dns_ecs_t client = subnet_fromtext(t->client);
		dns_ecs_t subnet;

		result = dns_name_fromstring(name, t->name, NULL, 0, NULL);
		assert_int_equal(result, ISC_R_SUCCESS);

		isc_buffer_clear(view->ecstypes);
		isc_buffer_putmem(view->ecstypes, mapall, lenall);
		assert_false(dns_view_clientsubnet(
			view, name, t->type, &client.addr, NULL, &subnet));
		assert_int_equal(subnet.source, 0);
		assert_false(dns_ecs_noaddress(&subnet));
	}
	view->ecsconf = true;

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		const clientsubnet_test_t *t = &tests[i];
		dns_ecs_t client = subnet_fromtext(t->client);
		dns_ecs_t option, expected = subnet_fromtext(t->subnet);
		dns_ecs_t subnet;
		bool found;

		result = dns_name_fromstring(name, t->name, NULL, 0, NULL);
		assert_int_equal(result, ISC_R_SUCCESS);

		if (t->option != NULL) {
			option = subnet_fromtext(
				t->option[0] != '\0' ? t->option : NULL);
		}

		/* A subnet without address is a request for no subnet. */
		if (t->found && t->subnet == NULL) {
			dns_ecs_setnoaddress(&expected);
		}

		/* Bits after the prefix must not go into the result. */
		memset(&subnet, 0xff, sizeof(subnet));

		isc_buffer_clear(view->ecstypes);
		if (t->alltypes) {
			isc_buffer_putmem(view->ecstypes, mapall, lenall);
		} else {
			isc_buffer_putmem(view->ecstypes, map, len);
		}
		view->ecsprivacy = t->privacy;
		found = dns_view_clientsubnet(
			view, name, t->type, &client.addr,
			t->option != NULL ? &option : NULL, &subnet);
		if (found != t->found) {
			fail_msg("test %zu: found is %d", i, found);
		}
		if (subnet.source != expected.source || subnet.scope != 0xff ||
		    subnet.addr.family != expected.addr.family ||
		    memcmp(&subnet.addr.type, &expected.addr.type,
			   sizeof(subnet.addr.type)) != 0)
		{
			char buf[DNS_ECS_FORMATSIZE];
			dns_ecs_format(&subnet, buf, sizeof(buf));
			fail_msg("test %zu: subnet is %s", i, buf);
		}
		assert_int_equal(dns_ecs_noaddress(&subnet),
				 t->found && t->subnet == NULL);
	}

	dns_view_detach(&view);
}

ISC_TEST_LIST_START

ISC_TEST_ENTRY(dns_ecs_type_allowed_test)
ISC_TEST_ENTRY(dns_ecszones_name_allowed_test)
ISC_TEST_ENTRY(dns_ecs_equals_test)
ISC_TEST_ENTRY(dns_ecszones_range_test)
ISC_TEST_ENTRY(dns_view_clientsubnet_test)

ISC_TEST_LIST_END

ISC_TEST_MAIN
