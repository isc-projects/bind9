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

#include <arpa/inet.h>
#include <inttypes.h>
#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/lib.h>
#include <isc/mem.h>
#include <isc/netaddr.h>
#include <isc/stdtime.h>
#include <isc/util.h>

#include <dns/clientinfo.h>
#include <dns/db.h>
#include <dns/ecs.h>
#include <dns/lib.h>
#include <dns/masterdump.h>
#include <dns/message.h>
#include <dns/name.h>
#include <dns/ncache.h>
#include <dns/rdata.h>
#include <dns/rdatalist.h>
#include <dns/rdataset.h>
#include <dns/rdatasetiter.h>
#include <dns/result.h>

#include <tests/dns.h>

/*
 * The cache keeps the answers that a server gave for one client subnet
 * (EDNS Client Subnet, RFC 7871) apart from the other answers for the
 * same name and type.  These tests add answers for the name below with
 * dns_db_addrdatasetext() and check which of them each client gets.
 *
 * Each A record in the tests has its own last octet, and find() returns
 * that octet, so one number tells which answer a lookup found.
 */
#define OWNER	"www.example."
#define NOSCOPE 0xff

#define RRSIG_A "A 8 2 3600 20300101000000 20200101000000 12345 example. AAAA"

typedef struct fixture {
	isc_mem_t *mctx;
	dns_db_t *db;
	dns_dbnode_t *node;
	dns_fixedname_t fname;
	dns_name_t *name;
	isc_stdtime_t now;
} fixture_t;

static void
fixture_init(fixture_t *f) {
	isc_result_t result;

	*f = (fixture_t){ .now = isc_stdtime_now() };

	isc_mem_create("test", &f->mctx);

	result = dns_db_create(f->mctx, CACHEDB_DEFAULT, dns_rootname,
			       dns_dbtype_cache, dns_rdataclass_in, 0, NULL,
			       &f->db);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_test_namefromstring(OWNER, &f->fname);
	f->name = dns_name(&f->fname);

	/* The tests hold the node, so the cache cannot remove it. */
	result = dns_db_findnode(f->db, f->name, true, &f->node);
	assert_int_equal(result, ISC_R_SUCCESS);
}

static void
fixture_destroy(fixture_t *f) {
	dns_db_detachnode(&f->node);
	dns_db_detach(&f->db);
	isc_mem_detach(&f->mctx);
}

/*
 * Set 'ci' to the client subnet 'address'/'source'.  For an add, 'scope'
 * is the scope prefix length of the response; for a lookup it is NOSCOPE
 * and the cache sets it.
 */
static dns_clientinfo_t *
subnet(dns_clientinfo_t *ci, const char *address, uint8_t source,
       uint8_t scope) {
	dns_clientinfo_init(ci, NULL, NULL, NULL);

	if (strchr(address, ':') != NULL) {
		struct in6_addr in6;

		assert_int_equal(inet_pton(AF_INET6, address, &in6), 1);
		isc_netaddr_fromin6(&ci->ecs.addr, &in6);
	} else {
		struct in_addr in;

		assert_int_equal(inet_pton(AF_INET, address, &in), 1);
		isc_netaddr_fromin(&ci->ecs.addr, &in);
	}

	ci->ecs.source = source;
	ci->ecs.scope = scope;

	return ci;
}

/*
 * Set 'ci' to the client subnet of a query that asked for an answer for
 * no subnet.
 */
static dns_clientinfo_t *
noaddress(dns_clientinfo_t *ci) {
	dns_clientinfo_init(ci, NULL, NULL, NULL);
	dns_ecs_setnoaddress(&ci->ecs);

	return ci;
}

/*
 * Add one record of 'type' at time 'when'.  'ci' is NULL for the answer
 * to a query that had no client subnet.
 */
static isc_result_t
add_at(fixture_t *f, isc_stdtime_t when, dns_rdatatype_t type, const char *text,
       dns_trust_t trust, dns_clientinfo_t *ci, dns_rdataset_t *added) {
	unsigned char buf[1024];
	dns_rdata_t rdata = DNS_RDATA_INIT;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	isc_result_t result;

	result = dns_test_rdatafromstring(&rdata, dns_rdataclass_in, type, buf,
					  sizeof(buf), text, false);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdatalist_init(&rdatalist);
	rdatalist.rdclass = dns_rdataclass_in;
	rdatalist.type = type;
	if (type == dns_rdatatype_rrsig) {
		rdatalist.covers = dns_rdata_covers(&rdata);
	}
	rdatalist.ttl = 3600;
	ISC_LIST_APPEND(rdatalist.rdata, &rdata, link);

	dns_rdatalist_tordataset(&rdatalist, &rdataset);
	rdataset.trust = trust;

	return dns_db_addrdatasetext(f->db, f->node, NULL, when, &rdataset, 0,
				     NULL, ci, added);
}

static isc_result_t
add(fixture_t *f, dns_rdatatype_t type, const char *text, dns_trust_t trust,
    dns_clientinfo_t *ci) {
	return add_at(f, f->now, type, text, trust, ci, NULL);
}

/*
 * Add a negative answer: NODATA for 'type', or NXDOMAIN if 'type' is
 * ANY.  The trust of the SOA record gives the trust of the entry;
 * without DNSSEC it is not more than dns_trust_answer.
 */
static isc_result_t
add_negative(fixture_t *f, dns_rdatatype_t type, dns_trust_t trust) {
	static unsigned char soa[22];
	dns_message_t *msg = NULL;
	dns_linkedname_t *name = NULL;
	dns_rdatalist_t *rdatalist = NULL;
	dns_rdataset_t *rdataset = NULL;
	dns_rdata_t *rdata = NULL;
	isc_result_t result;

	dns_message_create(f->mctx, NULL, NULL, DNS_MESSAGE_INTENTRENDER, &msg);
	msg->flags = DNS_MESSAGEFLAG_QR | DNS_MESSAGEFLAG_AA;
	if (type == dns_rdatatype_any) {
		msg->rcode = dns_rcode_nxdomain;
	}

	dns_message_gettempname(msg, &name);
	result = dns_name_fromstring(dns_name(name), "example.", dns_rootname,
				     0, f->mctx);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_linkedname_attrs(name)->ncache = true;

	dns_message_gettemprdata(msg, &rdata);
	rdata->rdclass = dns_rdataclass_in;
	rdata->type = dns_rdatatype_soa;
	rdata->data = soa;
	rdata->length = sizeof(soa);

	dns_message_gettemprdatalist(msg, &rdatalist);
	rdatalist->rdclass = dns_rdataclass_in;
	rdatalist->type = dns_rdatatype_soa;
	rdatalist->ttl = 3600;
	ISC_LIST_APPEND(rdatalist->rdata, rdata, link);

	dns_message_gettemprdataset(msg, &rdataset);
	dns_rdatalist_tordataset(rdatalist, rdataset);
	rdataset->trust = trust;
	rdataset->attributes.ncache = true;
	ISC_LIST_APPEND(name->list, rdataset, link);

	dns_message_addname(msg, name, DNS_SECTION_AUTHORITY);

	result = dns_ncache_add(msg, f->db, f->node, type, f->now, 0, 3600,
				false, trust == dns_trust_secure, NULL);

	dns_message_detach(&msg);

	return result;
}

/*
 * Look up 'type' for the client in 'ci' with dns_db_find().  '*octetp'
 * gets the last octet of the A record in the answer, or 0 if the answer
 * is not an A record.
 */
static isc_result_t
find_at(fixture_t *f, isc_stdtime_t when, dns_rdatatype_t type,
	unsigned int options, dns_clientinfo_t *ci, uint8_t *octetp,
	bool *signedp) {
	dns_fixedname_t ffound;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	dns_rdataset_t sigrdataset = DNS_RDATASET_INIT;
	isc_result_t result;

	result = dns_db_findext(f->db, f->name, NULL, type, options, when,
				dns_fixedname_initname(&ffound), NULL, ci,
				&rdataset, &sigrdataset);

	*octetp = 0;
	if (dns_rdataset_isassociated(&rdataset) &&
	    rdataset.type == dns_rdatatype_a && !rdataset.attributes.negative)
	{
		dns_rdata_t rdata = DNS_RDATA_INIT;

		assert_int_equal(dns_rdataset_first(&rdataset), ISC_R_SUCCESS);
		dns_rdataset_current(&rdataset, &rdata);
		*octetp = rdata.data[3];
	}
	SET_IF_NOT_NULL(signedp, dns_rdataset_isassociated(&sigrdataset));

	dns_rdataset_cleanup(&rdataset);
	dns_rdataset_cleanup(&sigrdataset);

	return result;
}

static isc_result_t
find(fixture_t *f, dns_clientinfo_t *ci, uint8_t *octetp) {
	return find_at(f, f->now, dns_rdatatype_a, 0, ci, octetp, NULL);
}

/*
 * Look up 'type' for the client in 'ci', or without a client subnet if
 * 'ci' is NULL.
 */
static isc_result_t
find_type(fixture_t *f, dns_rdatatype_t type, dns_clientinfo_t *ci) {
	uint8_t octet;

	return find_at(f, f->now, type, 0, ci, &octet, NULL);
}

/*
 * Check what a client in 'address'/'source' gets for the A record: the
 * result, the answer and the scope prefix length that the cache reports.
 */
#define assert_find(f, address, source, expected, expected_octet,            \
		    expected_scope)                                          \
	{                                                                    \
		dns_clientinfo_t _ci;                                        \
		uint8_t _octet;                                              \
		isc_result_t _result = find(                                 \
			f, subnet(&_ci, address, source, NOSCOPE), &_octet); \
		assert_int_equal(_result, expected);                         \
		assert_int_equal(_octet, expected_octet);                    \
		assert_int_equal(_ci.ecs.scope, expected_scope);             \
	}

/*
 * The same for a lookup without a client subnet.
 */
#define assert_find_nosubnet(f, expected, expected_octet)      \
	{                                                      \
		uint8_t _octet;                                \
		isc_result_t _result = find(f, NULL, &_octet); \
		assert_int_equal(_result, expected);           \
		assert_int_equal(_octet, expected_octet);      \
	}

/*
 * The answer for the longest prefix that covers the client wins.  The
 * answer to a query without a client subnet is for such queries only.
 */
ISC_LOOP_TEST_IMPL(longest_prefix) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	uint8_t octet;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.8", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 8));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.16", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.24", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);
	assert_find(&f, "10.1.2.128", 25, ISC_R_SUCCESS, 24, 24);
	assert_find(&f, "10.1.3.0", 24, ISC_R_SUCCESS, 16, 16);
	assert_find(&f, "10.1.0.0", 16, ISC_R_SUCCESS, 16, 16);
	assert_find(&f, "10.2.0.0", 24, ISC_R_SUCCESS, 8, 8);
	assert_find(&f, "10.0.0.0", 8, ISC_R_SUCCESS, 8, 8);

	/* No answer covers these clients. */
	assert_find(&f, "11.0.0.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);
	assert_find(&f, "2001:db8::", 56, ISC_R_NOTFOUND, 0, NOSCOPE);

	/* A source prefix length of 0 means that there is no subnet. */
	assert_find_nosubnet(&f, ISC_R_SUCCESS, 1);
	result = find(&f, subnet(&ci, "10.1.2.0", 0, NOSCOPE), &octet);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 1);
	assert_int_equal(ci.ecs.scope, NOSCOPE);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * An answer with a scope prefix length of 0, or from a server that sent
 * no client subnet option, is valid for all subnets.  It shares its
 * place with the answer to a query without a client subnet, and the
 * newer one of the two replaces the other.
 */
ISC_LOOP_TEST_IMPL(all_subnets) {
	uint8_t scopes[] = { 0, NOSCOPE };

	for (size_t i = 0; i < ARRAY_SIZE(scopes); i++) {
		fixture_t f;
		dns_clientinfo_t ci;
		isc_result_t result;

		fixture_init(&f);

		result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer,
			     subnet(&ci, "10.1.2.0", 24, scopes[i]));
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 1, 0);
		assert_find(&f, "172.16.0.0", 12, ISC_R_SUCCESS, 1, 0);
		assert_find(&f, "2001:db8::", 56, ISC_R_SUCCESS, 1, 0);
		assert_find_nosubnet(&f, ISC_R_SUCCESS, 1);

		result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer,
			     NULL);
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_find(&f, "10.1.2.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);
		assert_find_nosubnet(&f, ISC_R_SUCCESS, 2);

		result = add(&f, dns_rdatatype_a, "192.0.2.3", dns_trust_answer,
			     subnet(&ci, "10.1.2.0", 24, scopes[i]));
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 3, 0);
		assert_find_nosubnet(&f, ISC_R_SUCCESS, 3);

		fixture_destroy(&f);
	}

	isc_loopmgr_shutdown();
}

/*
 * The answer to a query that asked for an answer for no subnet is for
 * such queries only.  Such a query also takes the answer to a query
 * without the client subnet option.
 */
ISC_LOOP_TEST_IMPL(no_address) {
	fixture_t f;
	dns_clientinfo_t ci;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	isc_result_t result;
	uint8_t octet;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer,
		     noaddress(&ci));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = find(&f, noaddress(&ci), &octet);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 1);
	assert_int_equal(ci.ecs.scope, NOSCOPE);
	assert_find_nosubnet(&f, ISC_R_NOTFOUND, 0);
	assert_find(&f, "10.1.2.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);

	result = dns_db_findrdatasetext(f.db, f.node, NULL, dns_rdatatype_a, 0,
					f.now, NULL, noaddress(&ci), &rdataset,
					NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_rdataset_disassociate(&rdataset);
	result = dns_db_findrdatasetext(f.db, f.node, NULL, dns_rdatatype_a, 0,
					f.now, NULL, NULL, &rdataset, NULL);
	assert_int_equal(result, ISC_R_NOTFOUND);

	/* The answer to a query without the option takes its place. */
	result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find_nosubnet(&f, ISC_R_SUCCESS, 2);
	result = find(&f, noaddress(&ci), &octet);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 2);
	assert_find(&f, "10.1.2.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);

	/* A negative answer is for each query. */
	result = add_negative(&f, dns_rdatatype_a, dns_trust_answer);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find_nosubnet(&f, DNS_R_NCACHENXRRSET, 0);
	result = find(&f, noaddress(&ci), &octet);
	assert_int_equal(result, DNS_R_NCACHENXRRSET);
	assert_find(&f, "10.1.2.0", 24, DNS_R_NCACHENXRRSET, 0, 0);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * An answer with a scope prefix longer than the source prefix is for
 * the source prefix of the query only.
 */
ISC_LOOP_TEST_IMPL(scope_longer_than_source) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.32", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 32));
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 32, 32);
	assert_find(&f, "10.1.2.0", 25, ISC_R_NOTFOUND, 0, NOSCOPE);
	assert_find(&f, "10.1.2.1", 32, ISC_R_NOTFOUND, 0, NOSCOPE);
	assert_find(&f, "10.1.0.0", 16, ISC_R_NOTFOUND, 0, NOSCOPE);

	/* A new answer for the same source prefix replaces it. */
	result = add(&f, dns_rdatatype_a, "192.0.2.24", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);
	assert_find(&f, "10.1.2.1", 32, ISC_R_SUCCESS, 24, 24);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * A negative answer is valid for all subnets.  It stays beside the
 * answers for single subnets, and a client gets it when no such answer
 * covers the client.  The order of the adds makes no difference.
 */
ISC_LOOP_TEST_IMPL(negative_beside_subnets) {
	dns_rdatatype_t types[] = { dns_rdatatype_a, dns_rdatatype_any };
	isc_result_t expected[] = { DNS_R_NCACHENXRRSET, DNS_R_NCACHENXDOMAIN };

	for (size_t i = 0; i < ARRAY_SIZE(types) * 2; i++) {
		dns_rdatatype_t type = types[i / 2];
		isc_result_t negative = expected[i / 2];
		bool negative_first = (i % 2 == 0);
		fixture_t f;
		dns_clientinfo_t ci;
		isc_result_t result;

		fixture_init(&f);

		if (negative_first) {
			result = add_negative(&f, type, dns_trust_answer);
			assert_int_equal(result, ISC_R_SUCCESS);
		}

		result = add(&f, dns_rdatatype_a, "192.0.2.16",
			     dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 16));
		assert_int_equal(result, ISC_R_SUCCESS);
		result = add(&f, dns_rdatatype_a, "192.0.2.24",
			     dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);

		if (!negative_first) {
			result = add_negative(&f, type, dns_trust_answer);
			assert_int_equal(result, ISC_R_SUCCESS);
		}

		assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);
		assert_find(&f, "10.1.3.0", 24, ISC_R_SUCCESS, 16, 16);
		assert_find(&f, "10.2.0.0", 24, negative, 0, 0);
		assert_find(&f, "2001:db8::", 56, negative, 0, 0);
		assert_find_nosubnet(&f, negative, 0);

		fixture_destroy(&f);
	}

	isc_loopmgr_shutdown();
}

/*
 * A negative answer with more trust than an older answer for a subnet
 * wins in a lookup for that subnet, as it blocks a newer one.
 */
ISC_LOOP_TEST_IMPL(negative_after_less_trusted) {
	dns_rdatatype_t types[] = { dns_rdatatype_a, dns_rdatatype_any };
	isc_result_t expected[] = { DNS_R_NCACHENXRRSET, DNS_R_NCACHENXDOMAIN };

	for (size_t i = 0; i < ARRAY_SIZE(types); i++) {
		fixture_t f;
		dns_clientinfo_t ci;
		dns_rdataset_t rdataset = DNS_RDATASET_INIT;
		isc_result_t result;

		fixture_init(&f);

		result = add(&f, dns_rdatatype_a, "192.0.2.24",
			     dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);
		result = add_negative(&f, types[i], dns_trust_secure);
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_find(&f, "10.1.2.0", 24, expected[i], 0, 0);

		result = dns_db_findrdatasetext(
			f.db, f.node, NULL, dns_rdatatype_a, 0, f.now, NULL,
			subnet(&ci, "10.1.2.0", 24, NOSCOPE), &rdataset, NULL);
		assert_int_equal(result, expected[i]);
		assert_int_equal(ci.ecs.scope, 0);
		dns_rdataset_disassociate(&rdataset);

		fixture_destroy(&f);
	}

	isc_loopmgr_shutdown();
}

/*
 * A negative answer for CNAME with more trust than a CNAME for a subnet
 * takes that CNAME out of the lookups for the other types.  The order of
 * the adds makes no difference.
 */
ISC_LOOP_TEST_IMPL(negative_cname_and_less_trusted) {
	for (size_t i = 0; i < 2; i++) {
		bool negative_first = (i == 0);
		fixture_t f;
		dns_clientinfo_t ci;
		dns_rdataset_t added = DNS_RDATASET_INIT;
		isc_result_t result;

		fixture_init(&f);

		if (negative_first) {
			result = add_negative(&f, dns_rdatatype_cname,
					      dns_trust_secure);
			assert_int_equal(result, ISC_R_SUCCESS);
		}

		result = add_at(&f, f.now, dns_rdatatype_cname,
				"target.example.", dns_trust_answer,
				subnet(&ci, "10.1.2.0", 24, 24), &added);
		assert_int_equal(result, negative_first ? DNS_R_UNCHANGED
							: ISC_R_SUCCESS);
		dns_rdataset_disassociate(&added);

		if (!negative_first) {
			result = add_negative(&f, dns_rdatatype_cname,
					      dns_trust_secure);
			assert_int_equal(result, ISC_R_SUCCESS);
		}

		assert_find(&f, "10.1.2.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);

		/* An address for a shorter prefix is the answer then. */
		result = add(&f, dns_rdatatype_a, "192.0.2.16",
			     dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 16));
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 16, 16);

		fixture_destroy(&f);
	}

	isc_loopmgr_shutdown();
}

/*
 * A negative answer and an answer for all subnets have the same place:
 * one replaces the other.
 */
ISC_LOOP_TEST_IMPL(negative_replaces_all_subnets) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 0));
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_find(&f, "10.9.9.0", 24, ISC_R_SUCCESS, 1, 0);

	result = add_negative(&f, dns_rdatatype_a, dns_trust_answer);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_find(&f, "10.1.2.0", 24, DNS_R_NCACHENXRRSET, 0, 0);
	assert_find_nosubnet(&f, DNS_R_NCACHENXRRSET, 0);

	result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 0));
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_find(&f, "10.9.9.0", 24, ISC_R_SUCCESS, 2, 0);
	assert_find_nosubnet(&f, ISC_R_SUCCESS, 2);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * A negative answer with more trust than a new answer for a subnet
 * blocks the new answer, and the rejected add leaves nothing behind.
 */
ISC_LOOP_TEST_IMPL(negative_blocks_less_trusted) {
	dns_rdatatype_t types[] = { dns_rdatatype_a, dns_rdatatype_any };
	isc_result_t expected[] = { DNS_R_NCACHENXRRSET, DNS_R_NCACHENXDOMAIN };

	for (size_t i = 0; i < ARRAY_SIZE(types); i++) {
		fixture_t f;
		dns_clientinfo_t ci;
		dns_rdataset_t added = DNS_RDATASET_INIT;
		isc_result_t result;
		size_t inuse;

		fixture_init(&f);

		result = add_negative(&f, types[i], dns_trust_secure);
		assert_int_equal(result, ISC_R_SUCCESS);

		inuse = isc_mem_inuse(f.mctx);

		result = add_at(&f, f.now, dns_rdatatype_a, "192.0.2.24",
				dns_trust_answer,
				subnet(&ci, "10.1.2.0", 24, 24), &added);
		assert_int_equal(result, DNS_R_UNCHANGED);
		assert_true(added.attributes.negative);
		dns_rdataset_disassociate(&added);

		assert_int_equal(isc_mem_inuse(f.mctx), inuse);
		assert_find(&f, "10.1.2.0", 24, expected[i], 0, 0);

		result = add(&f, dns_rdatatype_a, "192.0.2.24",
			     dns_trust_secure, subnet(&ci, "10.1.2.0", 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);
		assert_find(&f, "10.1.3.0", 24, expected[i], 0, 0);

		fixture_destroy(&f);
	}

	isc_loopmgr_shutdown();
}

/*
 * A less trusted answer does not replace the answer for the same prefix,
 * an answer with the same trust does.
 */
ISC_LOOP_TEST_IMPL(replace_same_prefix) {
	fixture_t f;
	dns_clientinfo_t ci;
	dns_rdataset_t added = DNS_RDATASET_INIT;
	isc_result_t result;
	size_t inuse;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_secure,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);

	inuse = isc_mem_inuse(f.mctx);

	result = add_at(&f, f.now, dns_rdatatype_a, "192.0.2.2",
			dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 24),
			&added);
	assert_int_equal(result, DNS_R_UNCHANGED);
	assert_int_equal(added.trust, dns_trust_secure);
	dns_rdataset_disassociate(&added);

	assert_int_equal(isc_mem_inuse(f.mctx), inuse);
	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 1, 24);

	result = add(&f, dns_rdatatype_a, "192.0.2.3", dns_trust_secure,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_int_equal(isc_mem_inuse(f.mctx), inuse);
	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 3, 24);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * An answer that has expired does not hide the answer for a shorter
 * prefix that also covers the client (RFC 7871, section 7.3.2).
 */
ISC_LOOP_TEST_IMPL(expired_longer_prefix) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	uint8_t octet;

	fixture_init(&f);
	dns_db_setservestalettl(f.db, 86400);

	result = add(&f, dns_rdatatype_a, "192.0.2.16", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);

	/* This answer expired an hour ago. */
	result = add_at(&f, f.now - 7200, dns_rdatatype_a, "192.0.2.24",
			dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 24),
			NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 16, 16);

	/* A lookup that takes stale answers still prefers the fresh one. */
	result = find_at(&f, f.now, dns_rdatatype_a, DNS_DBFIND_STALEOK,
			 subnet(&ci, "10.1.2.0", 24, NOSCOPE), &octet, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 16);
	assert_int_equal(ci.ecs.scope, 16);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * The signatures of an answer for a subnet come with that answer, and
 * not with the answer for another subnet.
 */
ISC_LOOP_TEST_IMPL(signatures) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	uint8_t octet;
	bool sig;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.16", dns_trust_secure,
		     subnet(&ci, "10.1.0.0", 16, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_secure,
		     subnet(&ci, "10.1.0.0", 16, 16));
	assert_int_equal(result, ISC_R_SUCCESS);

	/* The signatures can arrive before the records. */
	result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_secure,
		     subnet(&ci, "10.2.0.0", 16, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.17", dns_trust_secure,
		     subnet(&ci, "10.2.0.0", 16, 16));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = add(&f, dns_rdatatype_a, "192.0.2.24", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = find_at(&f, f.now, dns_rdatatype_a, 0,
			 subnet(&ci, "10.1.3.0", 24, NOSCOPE), &octet, &sig);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 16);
	assert_true(sig);

	result = find_at(&f, f.now, dns_rdatatype_a, 0,
			 subnet(&ci, "10.2.3.0", 24, NOSCOPE), &octet, &sig);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 17);
	assert_true(sig);

	result = find_at(&f, f.now, dns_rdatatype_a, 0,
			 subnet(&ci, "10.1.2.0", 24, NOSCOPE), &octet, &sig);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 24);
	assert_false(sig);

	/* New records keep the signatures that are there for the prefix. */
	result = add(&f, dns_rdatatype_a, "192.0.2.18", dns_trust_secure,
		     subnet(&ci, "10.1.0.0", 16, 16));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = find_at(&f, f.now, dns_rdatatype_a, 0,
			 subnet(&ci, "10.1.3.0", 24, NOSCOPE), &octet, &sig);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 18);
	assert_true(sig);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * A CNAME for a subnet answers a lookup of another type, and the longer
 * prefix decides between a CNAME and a record of the type.
 */
ISC_LOOP_TEST_IMPL(cname) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_cname, "target.example.",
		     dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.24", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.8", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 8));
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);
	assert_find(&f, "10.1.3.0", 24, DNS_R_CNAME, 0, 16);
	assert_find(&f, "10.2.0.0", 24, ISC_R_SUCCESS, 8, 8);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * A stale answer for a longer prefix does not win over a fresh answer
 * for a shorter prefix.
 */
ISC_LOOP_TEST_IMPL(stale) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	uint8_t octet;

	fixture_init(&f);
	dns_db_setservestalettl(f.db, 86400);

	/* This answer expired an hour ago. */
	result = add_at(&f, f.now - 7200, dns_rdatatype_a, "192.0.2.24",
			dns_trust_answer, subnet(&ci, "10.1.2.0", 24, 24),
			NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = find_at(&f, f.now, dns_rdatatype_a, 0,
			 subnet(&ci, "10.1.2.0", 24, NOSCOPE), &octet, NULL);
	assert_int_equal(result, ISC_R_NOTFOUND);
	assert_int_equal(ci.ecs.scope, NOSCOPE);

	result = find_at(&f, f.now, dns_rdatatype_a, DNS_DBFIND_STALEOK,
			 subnet(&ci, "10.1.2.0", 24, NOSCOPE), &octet, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 24);
	assert_int_equal(ci.ecs.scope, 24);

	result = add(&f, dns_rdatatype_a, "192.0.2.16", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = find_at(&f, f.now, dns_rdatatype_a, DNS_DBFIND_STALEOK,
			 subnet(&ci, "10.1.2.0", 24, NOSCOPE), &octet, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 16);
	assert_int_equal(ci.ecs.scope, 16);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * dns_db_findrdatasetext() finds the answer for the subnet, also when
 * the answer waits for validation, and dns_db_deleterdatasetext()
 * deletes the answer that an add for the same subnet wrote.  When all
 * the answers are gone, nothing of them stays in memory.
 */
ISC_LOOP_TEST_IMPL(findrdataset_and_delete) {
	fixture_t f;
	dns_clientinfo_t ci;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	dns_rdataset_t sigrdataset = DNS_RDATASET_INIT;
	isc_result_t result;
	uint8_t octet;
	size_t inuse;

	fixture_init(&f);

	inuse = isc_mem_inuse(f.mctx);

	result = add(&f, dns_rdatatype_a, "192.0.2.16",
		     dns_trust_pending_answer, subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_pending_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "2001:db8::", 56, 48));
	assert_int_equal(result, ISC_R_SUCCESS);

	/* dns_db_find() does not return data that waits for validation. */
	result = find(&f, subnet(&ci, "10.1.3.0", 24, NOSCOPE), &octet);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = dns_db_findrdatasetext(f.db, f.node, NULL, dns_rdatatype_a,
					dns_rdatatype_none, f.now, NULL,
					subnet(&ci, "10.1.3.0", 24, NOSCOPE),
					&rdataset, &sigrdataset);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(rdataset.type, dns_rdatatype_a);
	assert_true(dns_rdataset_isassociated(&sigrdataset));
	assert_int_equal(ci.ecs.scope, 16);
	dns_rdataset_disassociate(&rdataset);
	dns_rdataset_disassociate(&sigrdataset);

	result = dns_db_findrdatasetext(f.db, f.node, NULL, dns_rdatatype_a,
					dns_rdatatype_none, f.now, NULL,
					subnet(&ci, "10.2.0.0", 24, NOSCOPE),
					&rdataset, &sigrdataset);
	assert_int_equal(result, ISC_R_NOTFOUND);
	assert_int_equal(ci.ecs.scope, NOSCOPE);

	result = dns_db_findrdatasetext(f.db, f.node, NULL, dns_rdatatype_a,
					dns_rdatatype_none, f.now, NULL, NULL,
					&rdataset, &sigrdataset);
	assert_int_equal(result, ISC_R_NOTFOUND);

	/* There is no answer for this source and scope. */
	result = dns_db_deleterdatasetext(f.db, f.node, NULL, dns_rdatatype_a,
					  dns_rdatatype_none, NULL,
					  subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, DNS_R_UNCHANGED);
	result = dns_db_deleterdatasetext(f.db, f.node, NULL, dns_rdatatype_a,
					  dns_rdatatype_none, NULL, NULL);
	assert_int_equal(result, DNS_R_UNCHANGED);

	result = dns_db_deleterdatasetext(f.db, f.node, NULL, dns_rdatatype_a,
					  dns_rdatatype_none, NULL,
					  subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = dns_db_deleterdatasetext(
		f.db, f.node, NULL, dns_rdatatype_rrsig, dns_rdatatype_a, NULL,
		subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = dns_db_deleterdatasetext(f.db, f.node, NULL, dns_rdatatype_txt,
					  dns_rdatatype_none, NULL,
					  subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = dns_db_deleterdatasetext(f.db, f.node, NULL, dns_rdatatype_txt,
					  dns_rdatatype_none, NULL,
					  subnet(&ci, "2001:db8::", 56, 48));
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_int_equal(isc_mem_inuse(f.mctx), inuse);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * dns_db_flushnode() removes all the answers at a name.
 */
ISC_LOOP_TEST_IMPL(flushnode) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	size_t inuse;

	fixture_init(&f);

	inuse = isc_mem_inuse(f.mctx);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 0));
	assert_int_equal(result, ISC_R_SUCCESS);
	for (unsigned int i = 0; i < 64; i++) {
		char address[sizeof("10.255.255.0")];

		snprintf(address, sizeof(address), "10.%u.%u.0", i, 255 - i);
		result = add(&f, dns_rdatatype_a, "192.0.2.24",
			     dns_trust_answer, subnet(&ci, address, 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);
		result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_answer,
			     subnet(&ci, address, 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);
		result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
			     subnet(&ci, address, 24, 20));
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	assert_find(&f, "10.3.252.0", 24, ISC_R_SUCCESS, 24, 24);

	result = dns_db_flushnode(f.db, f.node);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_find(&f, "10.3.252.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);
	assert_find_nosubnet(&f, ISC_R_NOTFOUND, 0);
	assert_int_equal(isc_mem_inuse(f.mctx), inuse);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * max-types-per-name is one limit for all the answers at a name.  The
 * answers for the client subnets of one type count as two types, the
 * type and its signatures.  A new type takes the place of answers
 * without a subnet first, then of the answers for the subnets of the
 * type that came first.
 */
ISC_LOOP_TEST_IMPL(type_limit) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	int kept = 0;

	fixture_init(&f);
	dns_db_setmaxtypepername(f.db, 4);

	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_aaaa, "2001:db8::1", dns_trust_answer,
		     NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.24", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);

	/* The limit is not on the number of subnets. */
	result = add(&f, dns_rdatatype_a, "192.0.2.25", dns_trust_answer,
		     subnet(&ci, "10.1.3.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_find(&f, "10.1.3.0", 24, ISC_R_SUCCESS, 25, 24);
	assert_int_equal(find_type(&f, dns_rdatatype_txt, NULL), ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_aaaa, NULL),
			 ISC_R_SUCCESS);

	/* The name is full: one more type removes an older one. */
	result = add(&f, dns_rdatatype_mx, "10 mail.example.", dns_trust_answer,
		     NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_mx, NULL), ISC_R_SUCCESS);
	if (find_type(&f, dns_rdatatype_txt, NULL) == ISC_R_SUCCESS) {
		kept++;
	}
	if (find_type(&f, dns_rdatatype_aaaa, NULL) == ISC_R_SUCCESS) {
		kept++;
	}
	assert_int_equal(kept, 1);
	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);

	/* The subnets of a second type need the place of both. */
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_txt,
				   subnet(&ci, "10.1.2.0", 24, NOSCOPE)),
			 ISC_R_SUCCESS);
	assert_find(&f, "10.1.2.0", 24, ISC_R_SUCCESS, 24, 24);
	assert_int_equal(find_type(&f, dns_rdatatype_mx, NULL), ISC_R_NOTFOUND);
	assert_int_equal(find_type(&f, dns_rdatatype_txt, NULL),
			 ISC_R_NOTFOUND);
	assert_int_equal(find_type(&f, dns_rdatatype_aaaa, NULL),
			 ISC_R_NOTFOUND);

	/* The subnets of a third type take the place of the first. */
	result = add(&f, dns_rdatatype_aaaa, "2001:db8::1", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_aaaa,
				   subnet(&ci, "10.1.2.0", 24, NOSCOPE)),
			 ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_txt,
				   subnet(&ci, "10.1.2.0", 24, NOSCOPE)),
			 ISC_R_SUCCESS);
	assert_find(&f, "10.1.2.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);

	/* So does a type without a subnet when no other one is there. */
	result = add(&f, dns_rdatatype_mx, "10 mail.example.", dns_trust_answer,
		     NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_mx, NULL), ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_aaaa,
				   subnet(&ci, "10.1.2.0", 24, NOSCOPE)),
			 ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_txt,
				   subnet(&ci, "10.1.2.0", 24, NOSCOPE)),
			 ISC_R_NOTFOUND);

	fixture_destroy(&f);

	/* The subnets of one type are kept under each limit. */
	fixture_init(&f);
	dns_db_setmaxtypepername(f.db, 1);

	result = add(&f, dns_rdatatype_a, "192.0.2.24", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 24));
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(find_type(&f, dns_rdatatype_txt,
				   subnet(&ci, "10.1.2.0", 24, NOSCOPE)),
			 ISC_R_SUCCESS);
	assert_find(&f, "10.1.2.0", 24, ISC_R_NOTFOUND, 0, NOSCOPE);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * The cache refuses a subnet that it cannot keep.  A lookup for such a
 * subnet is a lookup without a subnet.
 */
ISC_LOOP_TEST_IMPL(bad_subnet) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	uint8_t octet;
	size_t inuse;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	inuse = isc_mem_inuse(f.mctx);

	/* An IPv4-mapped IPv6 prefix. */
	result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer,
		     subnet(&ci, "::ffff:10.1.2.0", 120, 120));
	assert_int_equal(result, ISC_R_RANGE);

	/* Prefix lengths that the address family does not have. */
	result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 33, 24));
	assert_int_equal(result, ISC_R_RANGE);
	result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 33));
	assert_int_equal(result, ISC_R_RANGE);
	result = add(&f, dns_rdatatype_a, "192.0.2.2", dns_trust_answer,
		     subnet(&ci, "2001:db8::", 56, 129));
	assert_int_equal(result, ISC_R_RANGE);

	assert_int_equal(isc_mem_inuse(f.mctx), inuse);

	result = find(&f, subnet(&ci, "::ffff:10.1.2.0", 120, NOSCOPE), &octet);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 1);
	assert_int_equal(ci.ecs.scope, 0);

	result = find(&f, subnet(&ci, "10.1.2.0", 33, NOSCOPE), &octet);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(octet, 1);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * The rdataset iterator returns the answers for single subnets on
 * request only, and tells the subnet of each.
 */
ISC_LOOP_TEST_IMPL(iterator) {
	fixture_t f;
	dns_clientinfo_t ci;
	dns_rdatasetiter_t *iter = NULL;
	isc_result_t result;
	unsigned int count = 0, nosubnet = 0, allsubnets = 0, subnets = 0;

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 0));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.16", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.48", dns_trust_answer,
		     subnet(&ci, "2001:db8::", 56, 48));
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns_db_allrdatasets(f.db, f.node, NULL, 0, f.now, &iter);
	assert_int_equal(result, ISC_R_SUCCESS);
	DNS_RDATASETITER_FOREACH(iter) {
		count++;
	}
	dns_rdatasetiter_destroy(&iter);
	assert_int_equal(count, 2);

	result = dns_db_allrdatasets(f.db, f.node, NULL, DNS_DB_ECSOK, f.now,
				     &iter);
	assert_int_equal(result, ISC_R_SUCCESS);
	DNS_RDATASETITER_FOREACH(iter) {
		dns_rdataset_t rdataset = DNS_RDATASET_INIT;
		dns_ecs_t ecs;

		dns_rdatasetiter_current_ecs(iter, &rdataset, &ecs);

		if (ecs.source == 0 && ecs.scope == NOSCOPE) {
			assert_int_equal(rdataset.type, dns_rdatatype_a);
			nosubnet++;
		} else if (ecs.source == 0) {
			assert_int_equal(ecs.scope, 0);
			assert_int_equal(rdataset.type, dns_rdatatype_txt);
			allsubnets++;
		} else if (ecs.addr.family == AF_INET) {
			char address[ISC_NETADDR_FORMATSIZE];

			isc_netaddr_format(&ecs.addr, address, sizeof(address));
			assert_string_equal(address, "10.1.0.0");
			assert_int_equal(ecs.source, 16);
			assert_int_equal(ecs.scope, 16);
			subnets++;
		} else {
			char address[ISC_NETADDR_FORMATSIZE];

			isc_netaddr_format(&ecs.addr, address, sizeof(address));
			assert_string_equal(address, "2001:db8::");
			assert_int_equal(ecs.source, 48);
			assert_int_equal(ecs.scope, 48);
			assert_int_equal(rdataset.type, dns_rdatatype_a);
			subnets++;
		}

		dns_rdataset_disassociate(&rdataset);
	}
	dns_rdatasetiter_destroy(&iter);

	assert_int_equal(nosubnet, 1);
	assert_int_equal(allsubnets, 1);
	assert_int_equal(subnets, 3);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * Dump the cache in 'style' and return the text.
 */
static char *
dump(fixture_t *f, const dns_master_style_t *style, char *text, size_t size) {
	FILE *stream = tmpfile();
	isc_result_t result;
	size_t len;

	assert_non_null(stream);

	result = dns_master_dumptostream(f->mctx, f->db, NULL, style,
					 dns_masterformat_text, NULL, stream);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_int_equal(fseek(stream, 0, SEEK_SET), 0);
	len = fread(text, 1, size - 1, stream);
	assert_true(feof(stream));
	text[len] = '\0';
	fclose(stream);

	return text;
}

/*
 * The cache dump for client subnets shows the answers for single
 * subnets as comments with the address prefix, and marks the answers
 * that are valid for all subnets.
 */
ISC_LOOP_TEST_IMPL(dump) {
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	char text[8192];

	fixture_init(&f);

	result = add(&f, dns_rdatatype_a, "192.0.2.1", dns_trust_answer, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_txt, "text", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 0));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.16", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 16));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_a, "192.0.2.32", dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 32));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_aaaa, "2001:db8::48", dns_trust_answer,
		     subnet(&ci, "2001:db8::", 56, 48));
	assert_int_equal(result, ISC_R_SUCCESS);
	result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_answer,
		     subnet(&ci, "10.1.2.0", 24, 32));
	assert_int_equal(result, ISC_R_SUCCESS);

	dump(&f, &dns_master_style_cache, text, sizeof(text));
	assert_non_null(strstr(text, "A\t192.0.2.1\n"));
	assert_non_null(strstr(text, "\"text\"\n"));
	assert_null(strstr(text, "192.0.2.16"));
	assert_null(strstr(text, "address prefix"));
	assert_null(strstr(text, "client subnets"));

	dump(&f, &dns_master_style_ecscache, text, sizeof(text));
	assert_non_null(strstr(text, "A\t192.0.2.1\n"));
	assert_non_null(strstr(text, "; valid for all client subnets\n"
				     "www.example."));
	assert_non_null(strstr(text, "\"text\"\n"));
	assert_non_null(strstr(text, ";www.example."));
	assert_non_null(strstr(text, "\tA\t192.0.2.16 ;; address prefix = "
				     "10.1.0.0/16\n"));
	assert_non_null(strstr(text, "\tA\t192.0.2.32 ;; address prefix = "
				     "10.1.2.0/24/32\n"));
	assert_non_null(strstr(text, "\tAAAA\t2001:db8::48 ;; address prefix "
				     "= 2001:db8::/48\n"));

	/* A signature has more than one line in the rest of the dump. */
	assert_non_null(strstr(text, "\tRRSIG\t" RRSIG_A " ;; address prefix "
				     "= 10.1.2.0/24/32\n"));

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

/*
 * When the cache is full, it removes answers for single subnets like
 * all other data, and it stays in a consistent state.
 */
ISC_LOOP_TEST_IMPL(overmem) {
	size_t maxcache = 2097152U; /* 2MB - same as DNS_CACHE_MINSIZE */
	size_t hiwater = maxcache - (maxcache >> 3);
	size_t lowater = maxcache - (maxcache >> 2);
	fixture_t f;
	dns_clientinfo_t ci;
	isc_result_t result;
	uint8_t octet;

	fixture_init(&f);
	isc_mem_setwater(f.mctx, hiwater, lowater);

	for (unsigned int i = 0; i < 65536; i++) {
		char address[sizeof("10.255.255.0")];

		snprintf(address, sizeof(address), "10.%u.%u.0",
			 (i >> 8) & 0xff, i & 0xff);
		result = add(&f, dns_rdatatype_a, "192.0.2.24",
			     dns_trust_answer, subnet(&ci, address, 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);
		result = add(&f, dns_rdatatype_rrsig, RRSIG_A, dns_trust_answer,
			     subnet(&ci, address, 24, 24));
		assert_int_equal(result, ISC_R_SUCCESS);

		assert_true(isc_mem_inuse(f.mctx) < maxcache);
	}

	/* The last answer is still there, the first one is not. */
	result = find(&f, subnet(&ci, "10.255.255.0", 24, NOSCOPE), &octet);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = find(&f, subnet(&ci, "10.0.0.0", 24, NOSCOPE), &octet);
	assert_int_equal(result, ISC_R_NOTFOUND);

	fixture_destroy(&f);
	isc_loopmgr_shutdown();
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY_CUSTOM(longest_prefix, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(all_subnets, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(no_address, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(scope_longer_than_source, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(negative_beside_subnets, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(negative_replaces_all_subnets, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(negative_blocks_less_trusted, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(negative_after_less_trusted, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(negative_cname_and_less_trusted, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(replace_same_prefix, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(expired_longer_prefix, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(signatures, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(cname, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(stale, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(findrdataset_and_delete, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(flushnode, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(type_limit, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(bad_subnet, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(iterator, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(dump, setup_managers, teardown_managers)
ISC_TEST_ENTRY_CUSTOM(overmem, setup_managers, teardown_managers)
ISC_TEST_LIST_END

ISC_TEST_MAIN
