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

#include <inttypes.h>
#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/lib.h>
#include <isc/util.h>

#include <dns/callbacks.h>
#include <dns/diff.h>
#include <dns/lib.h>
#include <dns/qp.h>
#include <dns/rdatalist.h>
#include <dns/rdataset.h>
#include <dns/rdatastruct.h>
#include <dns/rdatavec.h>
#define KEEP_BEFORE

#include "rdatavec_p.h"

/* Include the main file */

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wshadow"
#include "qpzone.c"
#pragma GCC diagnostic pop

#include <tests/dns.h>

/*
 * Macro that uses a for loop to execute a cleanup at the end of scope.
 */
#define WITH_NEWVERSION(db, version_var, should_commit)                      \
	for (dns_dbversion_t *version_var = NULL, *_tmp = ({                 \
		     isc_result_t _result = dns_db_newversion(db,            \
							      &version_var); \
		     assert_int_equal(_result, ISC_R_SUCCESS);               \
		     (dns_dbversion_t *)1;                                   \
	     });                                                             \
	     _tmp != NULL;                                                   \
	     _tmp = ({                                                       \
		     dns_db_closeversion(db, &version_var, should_commit);   \
		     (dns_dbversion_t *)NULL;                                \
	     }))

const char *ownercase_vectors[12][2] = {
	{
		"AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz",
		"aabbccddeeffgghhiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz",
	},
	{
		"aabbccddeeffgghhiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz",
		"AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQRRSSTTUUVVWWXXYYZZ",
	},
	{
		"AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQRRSSTTUUVVWWXXYYZZ",
		"aabbccddeeffgghhiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz",
	},
	{
		"aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ",
		"aabbccddeeffgghhiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz",
	},
	{
		"aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVxXyYzZ",
		"aabbccddeeffgghhiijjkkllmmnnooppqqrrssttuuvvxxyyzz",
	},
	{
		"WwW.ExAmPlE.OrG",
		"wWw.eXaMpLe.oRg",
	},
	{
		"_SIP.tcp.example.org",
		"_sip.TCP.example.org",
	},
	{
		"bind-USERS.lists.example.org",
		"bind-users.lists.example.org",
	},
	{
		"a0123456789.example.org",
		"A0123456789.example.org",
	},
	{
		"\\000.example.org",
		"\\000.example.org",
	},
	{
		"wWw.\\000.isc.org",
		"www.\\000.isc.org",
	},
	{
		"\255.example.org",
		"\255.example.ORG",
	}
};

static unsigned char example_org_data[] = { 7,	 'e', 'x', 'a', 'm', 'p', 'l',
					    'e', 3,   'o', 'r', 'g', 0 };
static dns_name_t example_org_name = DNS_NAME_INITABSOLUTE(example_org_data);

/* IPv6 test addresses */
static unsigned char aaaa_test_data[][16] = {
	{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, /* ::1 */
	{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	  2 } /* 2001:db8::2
	       */
};

/* RRSIG test signatures */
static unsigned char rrsig_signature1[64] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
	0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
	0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21,
	0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
	0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
	0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
};

static unsigned char rrsig_signature2[64] = {
	0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
	0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56,
	0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61,
	0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c,
	0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
	0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80
};

/* RRSIG test structures */
static dns_rdata_rrsig_t rrsig_test_data1 = {
	.common = { .rdtype = dns_rdatatype_rrsig,
		    .rdclass = dns_rdataclass_in },
	.covered = dns_rdatatype_a,
	.algorithm = DST_ALG_RSASHA256,
	.labels = 2,
	.originalttl = 300,
	.timeexpire = 1695820800,
	.timesigned = 1695744000,
	.keyid = 0x1234,
	.signer = DNS_LINKEDNAME_INITABSOLUTE(example_org_data),
	.siglen = 64,
	.signature = rrsig_signature1,
};

static dns_rdata_rrsig_t rrsig_test_data2 = {
	.common = { .rdtype = dns_rdatatype_rrsig,
		    .rdclass = dns_rdataclass_in },
	.covered = dns_rdatatype_a,
	.algorithm = DST_ALG_RSASHA256,
	.labels = 2,
	.originalttl = 300,
	.timeexpire = 1695820800,
	.timesigned = 1695744000,
	.keyid = 0x5678,
	.signer = DNS_LINKEDNAME_INITABSOLUTE(example_org_data),
	.siglen = 64,
	.signature = rrsig_signature2,
};

static bool
ownercase_test_one(const char *str1, const char *str2) {
	isc_result_t result;
	alignas(qpzonedb_t)
		uint8_t qpdb_s[sizeof(qpzonedb_t) + sizeof(qpzone_bucket_t)];
	qpzonedb_t *qpdb = (qpzonedb_t *)&qpdb_s;
	*qpdb = (qpzonedb_t){
		.common.methods = &qpdb_zonemethods,
		.common.mctx = isc_g_mctx,
	};
	dns_vecheader_t header = { 0 };
	dns_rdataset_t rdataset = {
		.magic = DNS_RDATASET_MAGIC,
		.vec = { .header = &header },
		.methods = &dns_rdatavec_rdatasetmethods,
	};
	isc_buffer_t b;
	dns_fixedname_t fname1, fname2;
	dns_name_t *name1 = dns_fixedname_initname(&fname1);
	dns_name_t *name2 = dns_fixedname_initname(&fname2);

	/* Minimal initialization of the mock objects */
	isc_buffer_constinit(&b, str1, strlen(str1));
	isc_buffer_add(&b, strlen(str1));
	result = dns_name_fromtext(name1, &b, dns_rootname, 0);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_buffer_constinit(&b, str2, strlen(str2));
	isc_buffer_add(&b, strlen(str2));
	result = dns_name_fromtext(name2, &b, dns_rootname, 0);
	assert_int_equal(result, ISC_R_SUCCESS);

	/* Store the case from name1 */
	dns_vecheader_setownercase(&header, name1);

	assert_true(CASESET(&header));

	/* Retrieve the case to name2 */
	dns_rdataset_getownercase(&rdataset, name2);

	return dns_name_caseequal(name1, name2);
}

ISC_RUN_TEST_IMPL(ownercase) {
	UNUSED(state);

	for (size_t n = 0; n < ARRAY_SIZE(ownercase_vectors); n++) {
		assert_true(ownercase_test_one(ownercase_vectors[n][0],
					       ownercase_vectors[n][1]));
	}

	assert_false(ownercase_test_one("W.example.org", "\\000.example.org"));

	/* Ö and ö in ISO Latin 1 */
	assert_false(ownercase_test_one("\\216", "\\246"));
}

static ssize_t
find_ip_index(const unsigned char *target_ip, unsigned char (*ips)[16],
	      ssize_t count) {
	for (ssize_t i = 0; i < count; i++) {
		if (memcmp(target_ip, ips[i], 16) == 0) {
			return i;
		}
	}
	return -1;
}

static isc_result_t
apply_dns_update(dns_db_t *db, dns_dbversion_t *version, const dns_name_t *name,
		 dns_rdatatype_t rdtype, dns_rdataclass_t rdclass, uint32_t ttl,
		 const unsigned char *data, size_t data_len, dns_diffop_t op) {
	isc_result_t result;
	dns_rdatacallbacks_t callbacks;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset;
	dns_rdata_t rdata = DNS_RDATA_INIT;

	dns_rdatacallbacks_init(&callbacks);

	result = dns_db_beginupdate(db, version, &callbacks);
	assert_int_equal(result, ISC_R_SUCCESS);

	/* Set rdata fields directly without reinitializing */
	rdata.data = (unsigned char *)data;
	rdata.length = data_len;
	rdata.rdclass = rdclass;
	rdata.type = rdtype;

	dns_rdatalist_init(&rdatalist);
	rdatalist.ttl = ttl;
	rdatalist.type = rdtype;
	rdatalist.rdclass = rdclass;
	ISC_LIST_APPEND(rdatalist.rdata, &rdata, link);

	dns_rdataset_init(&rdataset);
	dns_rdatalist_tordataset(&rdatalist, &rdataset);

	isc_result_t callback_result = callbacks.update(callbacks.add_private,
							name, &rdataset, op);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_disassociate(&rdataset);

	result = dns_db_commitupdate(db, &callbacks);
	assert_int_equal(result, ISC_R_SUCCESS);

	return callback_result;
}

static void
verify_aaaa_records(dns_db_t *db, dns_dbversion_t *version,
		    const dns_name_t *name, unsigned char (*ips)[16],
		    ssize_t expected_count, uint32_t expected_ttl) {
	isc_result_t result;
	dns_rdataset_t rdataset;
	bool *found_ips = NULL;
	dns_fixedname_t found_fname;
	dns_name_t *found_name = dns_fixedname_initname(&found_fname);

	/* Allocate zero-initialized found flags array */
	found_ips = isc_mem_cget(isc_g_mctx, (size_t)expected_count,
				 sizeof(bool));

	dns_rdataset_init(&rdataset);

	result = dns_db_find(db, name, version, dns_rdatatype_aaaa, 0, 0,
			     found_name, &rdataset, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	/* Check rdataset metadata */
	assert_int_equal(rdataset.type, dns_rdatatype_aaaa);
	assert_int_equal(rdataset.rdclass, dns_rdataclass_in);
	assert_int_equal(rdataset.ttl, expected_ttl);

	/* Iterate through all AAAA records */
	DNS_RDATASET_FOREACH(&rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(&rdataset, &rdata);

		/* Verify this is a valid IPv6 address */
		assert_int_equal(rdata.length, 16);

		/*
		 * Find whether the IP is in our expected list, and detect
		 * duplicates. Index will be -1 if the IP is not found.
		 */
		ssize_t index = find_ip_index(rdata.data, ips, expected_count);
		assert_true(index >= 0);
		assert_false(found_ips[index]);
		found_ips[index] = true;
	}

	/* Count found IPs by summing overt the boolean array */
	ssize_t found_count = 0;
	for (ssize_t i = 0; i < expected_count; i++) {
		found_count += found_ips[i];
	}

	/* Verify we found exactly the expected number of records */
	assert_int_equal(found_count, expected_count);

	dns_rdataset_disassociate(&rdataset);
	isc_mem_cput(isc_g_mctx, found_ips, (size_t)expected_count,
		     sizeof(bool));
}

ISC_RUN_TEST_IMPL(setownercase) {
	isc_result_t result;
	alignas(qpzonedb_t)
		uint8_t qpdb_s[sizeof(qpzonedb_t) + sizeof(qpzone_bucket_t)];
	qpzonedb_t *qpdb = (qpzonedb_t *)&qpdb_s;
	*qpdb = (qpzonedb_t){
		.common.methods = &qpdb_zonemethods,
		.common.mctx = isc_g_mctx,
	};
	dns_vecheader_t header = { 0 };
	dns_rdataset_t rdataset = {
		.magic = DNS_RDATASET_MAGIC,
		.vec = { .header = &header },
		.methods = &dns_rdatavec_rdatasetmethods,
	};
	const char *str1 =
		"AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz";
	isc_buffer_t b;
	dns_fixedname_t fname1, fname2;
	dns_name_t *name1 = dns_fixedname_initname(&fname1);
	dns_name_t *name2 = dns_fixedname_initname(&fname2);

	UNUSED(state);

	/* Minimal initialization of the mock objects */
	isc_buffer_constinit(&b, str1, strlen(str1));
	isc_buffer_add(&b, strlen(str1));
	result = dns_name_fromtext(name1, &b, dns_rootname, 0);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_buffer_constinit(&b, str1, strlen(str1));
	isc_buffer_add(&b, strlen(str1));
	result = dns_name_fromtext(name2, &b, dns_rootname, 0);
	assert_int_equal(result, ISC_R_SUCCESS);

	assert_false(CASESET(&header));

	/* Retrieve the case to name2 */
	dns_rdataset_getownercase(&rdataset, name2);

	assert_true(dns_name_caseequal(name1, name2));
}

ISC_RUN_TEST_IMPL(resign_sooner_values) {
	dns_typepair_t soa = DNS_SIGTYPEPAIR(dns_rdatatype_soa);
	dns_typepair_t other = DNS_SIGTYPEPAIR(dns_rdatatype_a);
	dns_vecheader_t scheduled = {
		.attributes = DNS_VECHEADERATTR_RESIGN,
		.typepair = other,
		.resign = 20,
	};
	dns_vecheader_t unscheduled = {
		.typepair = other,
		.resign = 0,
	};
	qpz_resign_t scheduled_elem = { .header = &scheduled };
	qpz_resign_t unscheduled_elem = { .header = &unscheduled };

	UNUSED(state);

	assert_true(resign_sooner_values(10, other, 20, other));
	assert_false(resign_sooner_values(20, other, 10, other));

	assert_true(resign_sooner_values(10, other, 10, soa));
	assert_false(resign_sooner_values(10, soa, 10, other));

	assert_false(resign_sooner_values(10, soa, 10, soa));
	assert_false(resign_sooner_values(10, other, 10, other));

	assert_true(resign_sooner(&scheduled_elem, &unscheduled_elem));
	assert_false(resign_sooner(&unscheduled_elem, &scheduled_elem));
}

ISC_RUN_TEST_IMPL(unscheduled_resign) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbnode_t *node = NULL;
	dns_fixedname_t fixed;
	dns_rdataset_t rdataset;
	dns_typepair_t typepair;
	isc_stdtime_t resign;

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	/*
	 * Deliberately insert an ordinary header into the resigning heap to
	 * verify that the defensive checks do not expose it as scheduled.
	 */
	result = dns_db_findnode(db, &example_org_name, false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_init(&rdataset);
	result = dns_db_findrdataset(db, node, NULL, dns_rdatatype_aaaa, 0, 0,
				     &rdataset, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	qpzonedb_t *qpdb = (qpzonedb_t *)db;
	dns_vecheader_t *header = dns_vecheader_getheader(&rdataset);
	LOCK(&qpdb->heap->lock);
	resign_register(qpdb->heap, (qpznode_t *)node, header);
	UNLOCK(&qpdb->heap->lock);

	dns_fixedname_init(&fixed);
	result = dns_db_getsigningtime(db, &resign, dns_fixedname_name(&fixed),
				       &typepair);
	assert_int_equal(result, ISC_R_NOTFOUND);

	LOCK(&qpdb->heap->lock);
	result = resign_unregister(qpdb->heap, (qpznode_t *)node, header);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = resign_unregister(qpdb->heap, (qpznode_t *)node, header);
	assert_int_equal(result, ISC_R_NOTFOUND);
	UNLOCK(&qpdb->heap->lock);

	dns_rdataset_disassociate(&rdataset);
	dns_db_detachnode(&node);

	/*
	 * A rolled-back subtraction must not register an ordinary header that
	 * was not in the resigning heap before the transaction.
	 */
	WITH_NEWVERSION(db, version, false) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	LOCK(&qpdb->heap->lock);
	assert_null(isc_heap_element(qpdb->heap->heap, 1));
	UNLOCK(&qpdb->heap->lock);

	result = dns_db_getsigningtime(db, &resign, dns_fixedname_name(&fixed),
				       &typepair);
	assert_int_equal(result, ISC_R_NOTFOUND);

	dns_db_detach(&db);
}

ISC_RUN_TEST_IMPL(diffop_add_sub) {
	isc_result_t result;
	dns_db_t *db = NULL;

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	WITH_NEWVERSION(db, version, true) {
		apply_dns_update(db, version, &example_org_name,
				 dns_rdatatype_aaaa, dns_rdataclass_in, 300,
				 aaaa_test_data[0], 16, DNS_DIFFOP_ADD);
	}

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);

		verify_aaaa_records(db, version, &example_org_name,
				    aaaa_test_data, 2, 300);
	}

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, ISC_R_SUCCESS);

		verify_aaaa_records(db, version, &example_org_name,
				    &aaaa_test_data[1], 1, 300);
	}

	WITH_NEWVERSION(db, version, false) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  600, aaaa_test_data[0], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, DNS_R_NOTEXACT);
	}

	dns_db_detach(&db);
	assert_null(db);
}

ISC_RUN_TEST_IMPL(wildcard_foundname) {
	static const unsigned char address[] = { 192, 0, 2, 1 };
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbversion_t *version = NULL;
	dns_fixedname_t fqname, fwild, ffound;
	dns_name_t *qname = NULL, *wild = NULL, *found = NULL;
	dns_rdataset_t rdataset;

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	dns_test_namefromstring("host.example.org.", &fqname);
	dns_test_namefromstring("*.example.org.", &fwild);
	qname = dns_fixedname_name(&fqname);
	wild = dns_fixedname_name(&fwild);
	found = dns_fixedname_initname(&ffound);

	WITH_NEWVERSION(db, newversion, true) {
		apply_dns_update(db, newversion, wild, dns_rdatatype_a,
				 dns_rdataclass_in, 300, address,
				 sizeof(address), DNS_DIFFOP_ADD);
	}

	dns_rdataset_init(&rdataset);
	dns_db_currentversion(db, &version);
	result = dns_db_find(db, qname, version, dns_rdatatype_a, 0, 0, found,
			     &rdataset, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_true(dns_name_equal(found, wild));
	assert_true(found->attributes.wildcard);

	dns_rdataset_disassociate(&rdataset);
	dns_db_closeversion(db, &version, false);
	dns_db_detach(&db);
	assert_null(db);
}

ISC_RUN_TEST_IMPL(wildcard_no_delegation) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbversion_t *version = NULL;
	dns_fixedname_t fqname, fwild, ffound;
	dns_name_t *qname = NULL, *wild = NULL, *found = NULL;
	dns_rdata_t ns = DNS_RDATA_INIT;
	dns_rdataset_t rdataset;
	unsigned char ns_data[256];

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	/*
	 * Create an NS record at a wildcard node, *.example.org, then
	 * query for host.example.org/A. It should *not* return
	 * DNS_R_DELEGATION. Delegation types at wildcard nodes
	 * were previously undefined, but are now outright forbidden.
	 */
	dns_test_namefromstring("host.example.org.", &fqname);
	dns_test_namefromstring("*.example.org.", &fwild);
	qname = dns_fixedname_name(&fqname);
	wild = dns_fixedname_name(&fwild);
	found = dns_fixedname_initname(&ffound);

	result = dns_test_rdatafromstring(
		&ns, dns_rdataclass_in, dns_rdatatype_ns, ns_data,
		sizeof(ns_data), "ns.child.example.org.", false);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, newversion, true) {
		result = apply_dns_update(db, newversion, wild,
					  dns_rdatatype_ns, dns_rdataclass_in,
					  300, ns.data, ns.length,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	dns_rdataset_init(&rdataset);
	dns_db_currentversion(db, &version);
	result = dns_db_find(db, qname, version, dns_rdatatype_a, 0, 0, found,
			     &rdataset, NULL);
	assert_int_equal(result, DNS_R_NXRRSET);

	dns_db_closeversion(db, &version, false);
	dns_db_detach(&db);
	assert_null(db);
}

ISC_RUN_TEST_IMPL(diffop_addresign) {
	isc_result_t result;
	dns_db_t *db = NULL;

	/* Create RRSIG structures and convert to wire format */
	dns_rdata_t rdata1 = DNS_RDATA_INIT, rdata2 = DNS_RDATA_INIT;
	isc_buffer_t buffer1, buffer2;
	unsigned char rrsig_data1[512], rrsig_data2[512];

	isc_buffer_init(&buffer1, rrsig_data1, sizeof(rrsig_data1));
	result = dns_rdata_fromstruct(&rdata1, dns_rdataclass_in,
				      dns_rdatatype_rrsig, &rrsig_test_data1,
				      &buffer1);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_buffer_init(&buffer2, rrsig_data2, sizeof(rrsig_data2));
	result = dns_rdata_fromstruct(&rdata2, dns_rdataclass_in,
				      dns_rdatatype_rrsig, &rrsig_test_data2,
				      &buffer2);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata1.data,
					  rdata1.length, DNS_DIFFOP_ADDRESIGN);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata2.data,
					  rdata2.length, DNS_DIFFOP_ADDRESIGN);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata1.data,
					  rdata1.length, DNS_DIFFOP_DELRESIGN);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata2.data,
					  rdata2.length, DNS_DIFFOP_DELRESIGN);
		assert_int_equal(result, DNS_R_NXRRSET);
	}

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * Count the headers, of all versions, that 'name' holds for 'type'.
 */
static size_t
count_headers(dns_db_t *db, const dns_name_t *name, dns_rdatatype_t type) {
	isc_result_t result;
	dns_dbnode_t *dbnode = NULL;
	isc_rwlocktype_t nlocktype = isc_rwlocktype_none;
	size_t count = 0;

	result = dns_db_findnode(db, name, false, &dbnode);
	assert_int_equal(result, ISC_R_SUCCESS);

	qpznode_t *node = (qpznode_t *)dbnode;
	isc_rwlock_t *nlock = qpzone_get_lock(node);

	NODE_RDLOCK(nlock, &nlocktype);
	ISC_SLIST_FOREACH(top, node->next_type, next_type) {
		if (top->typepair != DNS_TYPEPAIR_VALUE(type, 0)) {
			continue;
		}
		ISC_SLIST_FOREACH(header, top->headers, next_header) {
			count++;
		}
	}
	NODE_UNLOCK(nlock, &nlocktype);

	dns_db_detachnode(&dbnode);

	return count;
}

/*
 * Add the RRSIG 'src' at 'node' with a re-signing time, so that add()
 * itself schedules the new header.
 */
static void
add_rrsig_resign(dns_db_t *db, dns_dbnode_t *node, dns_dbversion_t *version,
		 const dns_rdata_t *src, dns_ttl_t ttl) {
	isc_result_t result;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset;
	dns_rdata_t rdata = DNS_RDATA_INIT;

	dns_rdata_clone(src, &rdata);

	dns_rdatalist_init(&rdatalist);
	rdatalist.ttl = ttl;
	rdatalist.type = dns_rdatatype_rrsig;
	rdatalist.rdclass = dns_rdataclass_in;
	ISC_LIST_APPEND(rdatalist.rdata, &rdata, link);

	dns_rdataset_init(&rdataset);
	dns_rdatalist_tordataset(&rdatalist, &rdataset);
	rdataset.attributes.resign = true;
	rdataset.resign = rrsig_test_data1.timeexpire - 300;

	result = dns_db_addrdataset(db, node, version, 0, &rdataset,
				    DNS_DBADD_MERGE, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_disassociate(&rdataset);
}

/*
 * The RRSIG header that the current version has at 'name' is scheduled
 * for re-signing, and no other header is.
 */
static void
check_scheduled(dns_db_t *db, const dns_name_t *name) {
	isc_result_t result;
	qpzonedb_t *qpdb = (qpzonedb_t *)db;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t rdataset;
	qpz_resign_t *elem = NULL;

	result = dns_db_findnode(db, name, false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_init(&rdataset);
	result = dns_db_findrdataset(db, node, NULL, dns_rdatatype_rrsig, 0, 0,
				     &rdataset, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_true(rdataset.attributes.resign);

	LOCK(&qpdb->heap->lock);
	elem = isc_heap_element(qpdb->heap->heap, 1);
	assert_non_null(elem);
	assert_ptr_equal(elem->header, dns_vecheader_getheader(&rdataset));
	assert_null(isc_heap_element(qpdb->heap->heap, 2));
	UNLOCK(&qpdb->heap->lock);

	dns_rdataset_disassociate(&rdataset);
	dns_db_detachnode(&node);
}

/*
 * An open version that changes an RRset again and again keeps one
 * header of its own for it, not one for each change.  Neither the commit
 * nor the rollback of the version needs the headers that were replaced
 * on the way.
 */
ISC_RUN_TEST_IMPL(superseded_in_version) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbnode_t *node = NULL;
	dns_rdata_t rdata1 = DNS_RDATA_INIT, rdata2 = DNS_RDATA_INIT;
	isc_buffer_t buffer1, buffer2;
	unsigned char rrsig_data1[512], rrsig_data2[512];

	isc_buffer_init(&buffer1, rrsig_data1, sizeof(rrsig_data1));
	result = dns_rdata_fromstruct(&rdata1, dns_rdataclass_in,
				      dns_rdatatype_rrsig, &rrsig_test_data1,
				      &buffer1);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_buffer_init(&buffer2, rrsig_data2, sizeof(rrsig_data2));
	result = dns_rdata_fromstruct(&rdata2, dns_rdataclass_in,
				      dns_rdatatype_rrsig, &rrsig_test_data2,
				      &buffer2);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
	}
	assert_int_equal(
		count_headers(db, &example_org_name, dns_rdatatype_aaaa), 1);

	/*
	 * Three changes, committed: the header of the open version and
	 * the one of the current version, at every step.
	 */
	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_aaaa),
				 2);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_aaaa),
				 2);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_aaaa),
				 2);

		verify_aaaa_records(db, version, &example_org_name,
				    aaaa_test_data, 2, 300);
	}
	assert_int_equal(
		count_headers(db, &example_org_name, dns_rdatatype_aaaa), 1);
	verify_aaaa_records(db, NULL, &example_org_name, aaaa_test_data, 2,
			    300);

	/*
	 * The RRset removed and added again, rolled back: the current
	 * version keeps its data.
	 */
	WITH_NEWVERSION(db, version, false) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, ISC_R_SUCCESS);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, DNS_R_NXRRSET);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_aaaa),
				 2);

		verify_aaaa_records(db, version, &example_org_name,
				    &aaaa_test_data[1], 1, 300);
	}
	assert_int_equal(
		count_headers(db, &example_org_name, dns_rdatatype_aaaa), 1);
	verify_aaaa_records(db, NULL, &example_org_name, aaaa_test_data, 2,
			    300);

	/*
	 * A header that is scheduled for re-signing, then replaced twice
	 * in a version that is rolled back, is the only scheduled header
	 * afterwards.
	 */
	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata1.data,
					  rdata1.length, DNS_DIFFOP_ADDRESIGN);
		assert_int_equal(result, ISC_R_SUCCESS);
	}
	check_scheduled(db, &example_org_name);

	WITH_NEWVERSION(db, version, false) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata2.data,
					  rdata2.length, DNS_DIFFOP_ADDRESIGN);
		assert_int_equal(result, ISC_R_SUCCESS);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_rrsig,
					  dns_rdataclass_in, 300, rdata1.data,
					  rdata1.length, DNS_DIFFOP_DELRESIGN);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_rrsig),
				 2);
	}
	assert_int_equal(
		count_headers(db, &example_org_name, dns_rdatatype_rrsig), 1);
	check_scheduled(db, &example_org_name);

	/*
	 * The same with rdatasets that carry their re-signing time.  The
	 * second one changes the TTL only.
	 */
	result = dns_db_findnode(db, &example_org_name, false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, version, false) {
		add_rrsig_resign(db, node, version, &rdata2, 300);
		add_rrsig_resign(db, node, version, &rdata2, 600);
		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_rrsig),
				 2);
		dns_db_detachnode(&node);
	}
	assert_int_equal(
		count_headers(db, &example_org_name, dns_rdatatype_rrsig), 1);
	check_scheduled(db, &example_org_name);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * Add a single record to the database in a new version.
 */
static void
add_record(dns_db_t *db, const char *owner, dns_rdatatype_t rdtype,
	   const char *text) {
	isc_result_t result;
	dns_fixedname_t fowner;
	dns_rdata_t rdata = DNS_RDATA_INIT;
	unsigned char rdata_data[256];

	dns_test_namefromstring(owner, &fowner);
	result = dns_test_rdatafromstring(&rdata, dns_rdataclass_in, rdtype,
					  rdata_data, sizeof(rdata_data), text,
					  false);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, newversion, true) {
		result = apply_dns_update(db, newversion,
					  dns_fixedname_name(&fowner), rdtype,
					  dns_rdataclass_in, 300, rdata.data,
					  rdata.length, DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
	}
}

/*
 * Create 'name' in the database's tree the way findnodeintree() does,
 * except for its origin check, so the test can reproduce a database that
 * was populated before out-of-zone data was rejected (for example a
 * secondary zone file or journal written by an older version).
 */
static void
create_node_unchecked(dns_db_t *db, const dns_name_t *name,
		      dns_dbnode_t **nodep) {
	qpzonedb_t *qpdb = (qpzonedb_t *)db;
	qpznode_t *node = NULL;
	dns_qpread_t qpr = { 0 };
	dns_qp_t *qp = begin_transaction(qpdb, &qpr, true);
	isc_result_t result;

	result = dns_qp_getname(qp, name, DNS_DBNAMESPACE_NORMAL,
				(void **)&node, NULL);
	if (result == ISC_R_SUCCESS) {
		qpznode_acquire(node DNS__DB_FILELINE);
	} else {
		node = new_qpznode(qpdb, name, DNS_DBNAMESPACE_NORMAL);
		result = dns_qp_insert(qp, node, 0);
		assert_int_equal(result, ISC_R_SUCCESS);
		qpznode_erefs_increment(node DNS__DB_FILELINE);

		addwildcards(qpdb, qp, name, DNS_DBNAMESPACE_NORMAL);
		if (dns_name_iswildcard(name)) {
			wildcardmagic(qpdb, qp, name, DNS_DBNAMESPACE_NORMAL);
		}
	}

	end_transaction(qpdb, qp, true);

	*nodep = (dns_dbnode_t *)node;
}

/*
 * Add a single record whose owner is not below the zone origin, bypassing
 * the out-of-zone check on node creation.
 */
static void
add_record_unchecked(dns_db_t *db, const char *owner, dns_rdatatype_t rdtype,
		     const char *text) {
	isc_result_t result;
	dns_fixedname_t fowner;
	dns_dbnode_t *node = NULL;
	dns_rdata_t rdata = DNS_RDATA_INIT;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset;
	unsigned char rdata_data[256];

	dns_test_namefromstring(owner, &fowner);
	result = dns_test_rdatafromstring(&rdata, dns_rdataclass_in, rdtype,
					  rdata_data, sizeof(rdata_data), text,
					  false);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdatalist_init(&rdatalist);
	rdatalist.ttl = 300;
	rdatalist.type = rdtype;
	rdatalist.rdclass = dns_rdataclass_in;
	ISC_LIST_APPEND(rdatalist.rdata, &rdata, link);

	dns_rdataset_init(&rdataset);
	dns_rdatalist_tordataset(&rdatalist, &rdataset);

	create_node_unchecked(db, dns_fixedname_name(&fowner), &node);

	WITH_NEWVERSION(db, newversion, true) {
		result = dns_db_addrdataset(db, node, newversion, 0, &rdataset,
					    0, NULL);
		assert_int_equal(result, ISC_R_SUCCESS);
	}

	dns_db_detachnode(&node);
	dns_rdataset_disassociate(&rdataset);
}

/*
 * Look up 'qname'/'rdtype' in the current version of the database and
 * return the result, with the found name in 'found'.
 */
static isc_result_t
find_record(dns_db_t *db, const char *qname, dns_rdatatype_t rdtype,
	    unsigned int options, dns_name_t *found) {
	isc_result_t result;
	dns_dbversion_t *version = NULL;
	dns_fixedname_t fqname;
	dns_rdataset_t rdataset;

	dns_test_namefromstring(qname, &fqname);
	dns_rdataset_init(&rdataset);
	dns_db_currentversion(db, &version);
	result = dns_db_find(db, dns_fixedname_name(&fqname), version, rdtype,
			     options, 0, found, &rdataset, NULL);
	dns_rdataset_cleanup(&rdataset);
	dns_db_closeversion(db, &version, false);

	return result;
}

/*
 * Nodes that are not below the zone origin could end up in the database
 * before out-of-zone data was rejected on load (e.g. from a secondary
 * zone file carrying such data).  They must not be visible through
 * lookups: not as zone cuts, DNAMEs or wildcards above the apex, nor as
 * answers for names outside the zone.
 */
ISC_RUN_TEST_IMPL(nodes_outside_zone) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_fixedname_t ffound, fexpected;
	dns_name_t *found = dns_fixedname_initname(&ffound);
	dns_name_t *expected = NULL;

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	add_record(db, "example.org.", dns_rdatatype_soa,
		   "ns.example.org. root.example.org. 1 300 300 300 300");
	add_record(db, "example.org.", dns_rdatatype_ns, "ns.example.org.");
	add_record(db, "ns.example.org.", dns_rdatatype_a, "10.0.0.2");
	add_record(db, "www.example.org.", dns_rdatatype_a, "10.0.0.1");

	/* Above the origin. */
	add_record_unchecked(db, "org.", dns_rdatatype_ns, "ns.attacker.");
	add_record_unchecked(db, "org.", dns_rdatatype_dname, "attacker.");
	add_record_unchecked(db, "*.org.", dns_rdatatype_a, "192.0.2.1");

	/* Outside the zone altogether. */
	add_record_unchecked(db, "mail.attacker.", dns_rdatatype_a,
			     "192.0.2.2");
	add_record_unchecked(db, "*.attacker.", dns_rdatatype_a, "192.0.2.3");

	/* Names in the zone are answered from the zone. */
	result = find_record(db, "www.example.org.", dns_rdatatype_a, 0, found);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_test_namefromstring("www.example.org.", &fexpected);
	expected = dns_fixedname_name(&fexpected);
	assert_true(dns_name_equal(found, expected));

	result = find_record(db, "example.org.", dns_rdatatype_soa, 0, found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_true(dns_name_equal(found, &example_org_name));

	/* The closest encloser of a nonexistent name is in the zone. */
	result = find_record(db, "nx.example.org.", dns_rdatatype_a, 0, found);
	assert_int_equal(result, DNS_R_NXDOMAIN);
	assert_true(dns_name_equal(found, &example_org_name));
	assert_false(found->attributes.wildcard);

	/* Names outside the zone are not found, with or without glue. */
	result = find_record(db, "mail.attacker.", dns_rdatatype_a, 0, found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = find_record(db, "attacker.", dns_rdatatype_a,
			     DNS_DBFIND_GLUEOK, found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = find_record(db, "org.", dns_rdatatype_ns, 0, found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * A header that an open version replaced stays valid for the rdataset
 * iterator that stands on it.
 */
ISC_RUN_TEST_IMPL(superseded_iterator) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbnode_t *node = NULL;
	dns_rdatasetiter_t *iter = NULL;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);

		result = dns_db_findnode(db, &example_org_name, false, &node);
		assert_int_equal(result, ISC_R_SUCCESS);
		result = dns_db_allrdatasets(db, node, version, 0, 0, &iter);
		assert_int_equal(result, ISC_R_SUCCESS);
		result = dns_rdatasetiter_first(iter);
		assert_int_equal(result, ISC_R_SUCCESS);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);

		/* The iterator still has the RRset as it found it. */
		dns_rdatasetiter_current(iter, &rdataset);
		assert_int_equal(dns_rdataset_count(&rdataset), 1);
		dns_rdataset_disassociate(&rdataset);

		result = dns_rdatasetiter_next(iter);
		assert_int_equal(result, ISC_R_NOMORE);

		dns_rdatasetiter_destroy(&iter);
		dns_db_detachnode(&node);
	}

	verify_aaaa_records(db, NULL, &example_org_name, aaaa_test_data, 2,
			    300);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * A re-signing time that is set through an rdataset whose header the open
 * version has replaced does not put that header back into the heap.
 */
ISC_RUN_TEST_IMPL(superseded_setsigningtime) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	dns_rdata_t rdata1 = DNS_RDATA_INIT, rdata2 = DNS_RDATA_INIT;
	isc_buffer_t buffer1, buffer2;
	unsigned char rrsig_data1[512], rrsig_data2[512];

	isc_buffer_init(&buffer1, rrsig_data1, sizeof(rrsig_data1));
	result = dns_rdata_fromstruct(&rdata1, dns_rdataclass_in,
				      dns_rdatatype_rrsig, &rrsig_test_data1,
				      &buffer1);
	assert_int_equal(result, ISC_R_SUCCESS);

	isc_buffer_init(&buffer2, rrsig_data2, sizeof(rrsig_data2));
	result = dns_rdata_fromstruct(&rdata2, dns_rdataclass_in,
				      dns_rdatatype_rrsig, &rrsig_test_data2,
				      &buffer2);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, version, true) {
		result = dns_db_findnode(db, &example_org_name, true, &node);
		assert_int_equal(result, ISC_R_SUCCESS);

		add_rrsig_resign(db, node, version, &rdata1, 300);

		result = dns_db_findrdataset(db, node, version,
					     dns_rdatatype_rrsig, 0, 0,
					     &rdataset, NULL);
		assert_int_equal(result, ISC_R_SUCCESS);

		add_rrsig_resign(db, node, version, &rdata2, 300);

		result = dns_db_setsigningtime(
			db, node, &rdataset, rrsig_test_data1.timeexpire - 600);
		assert_int_equal(result, ISC_R_SUCCESS);

		dns_rdataset_disassociate(&rdataset);
		dns_db_detachnode(&node);

		assert_int_equal(count_headers(db, &example_org_name,
					       dns_rdatatype_rrsig),
				 1);
	}
	check_scheduled(db, &example_org_name);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * Count the entries on a version's changed list.
 */
static size_t
changed_count(dns_dbversion_t *dbversion) {
	qpz_version_t *version = (qpz_version_t *)dbversion;
	size_t count = 0;

	ISC_LIST_FOREACH(version->changed_list, changed, link) {
		UNUSED(changed);
		count++;
	}
	return count;
}

/*
 * Add one RRset and replace another at the same name. Only the replacement
 * needs a change entry while an old reader is open. Release that reader
 * while the next writer is changing both RRsets, then roll back.
 */
ISC_RUN_TEST_IMPL(changed_list_overlapping_versions) {
	static const unsigned char address[] = { 192, 0, 2, 1 };
	dns_db_t *db = NULL;
	dns_dbversion_t *oldversion = NULL, *current = NULL;
	dns_fixedname_t found;
	isc_result_t result;

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
	}
	dns_db_currentversion(db, &oldversion);
	WITH_NEWVERSION(db, version, true) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_a, dns_rdataclass_in,
					  300, address, sizeof(address),
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[1], 16,
					  DNS_DIFFOP_ADD);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(changed_count(version), 2);
	}

	dns_db_currentversion(db, &current);
	assert_int_equal(changed_count(current), 1);
	verify_aaaa_records(db, oldversion, &example_org_name, aaaa_test_data,
			    1, 300);
	verify_aaaa_records(db, current, &example_org_name, aaaa_test_data, 2,
			    300);

	WITH_NEWVERSION(db, version, false) {
		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_aaaa, dns_rdataclass_in,
					  300, aaaa_test_data[0], 16,
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, ISC_R_SUCCESS);
		assert_int_equal(changed_count(version), 1);

		/* Clean the older entry while this writer's entry is live. */
		dns_db_closeversion(db, &oldversion, false);
		assert_int_equal(changed_count(current), 0);
		dns_db_closeversion(db, &current, false);
		verify_aaaa_records(db, version, &example_org_name,
				    &aaaa_test_data[1], 1, 300);

		result = apply_dns_update(db, version, &example_org_name,
					  dns_rdatatype_a, dns_rdataclass_in,
					  300, address, sizeof(address),
					  DNS_DIFFOP_DEL);
		assert_int_equal(result, DNS_R_NXRRSET);
		assert_int_equal(changed_count(version), 2);
	}

	/* A later serial must not reveal either rolled-back deletion. */
	dns_dbversion_t *version = NULL;
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_db_closeversion(db, &version, true);
	verify_aaaa_records(db, NULL, &example_org_name, aaaa_test_data, 2,
			    300);
	result = find_record(db, "example.org.", dns_rdatatype_a, 0,
			     dns_fixedname_initname(&found));
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_db_detach(&db);
	assert_null(db);
}

/*
 * Many changes to an RRset in one version must add its node to the changed
 * list only once, otherwise rolling back the version is quadratic in the
 * number of changes.
 */
ISC_RUN_TEST_IMPL(changed_list_coalesced) {
	dns_fixedname_t www_fixed;
	const dns_name_t *names[2];
	dns_dbversion_t *oldversion = NULL, *current = NULL;
	enum { NRR = 1000 };
	/* Deleting the last record of an RRset reports that it is now empty. */
#define del_result(i) ((i) == NRR - 1 ? DNS_R_NXRRSET : ISC_R_SUCCESS)
	unsigned char (*ips)[16] = isc_mem_cget(isc_g_mctx, NRR, sizeof(*ips));
	dns_fixedname_t fixed;
	dns_db_t *db = NULL;
	isc_result_t result;

	dns_test_namefromstring("www.example.org.", &www_fixed);
	names[0] = &example_org_name;
	names[1] = dns_fixedname_name(&www_fixed);

	for (int i = 0; i < NRR; i++) {
		ips[i][0] = 0x20;
		ips[i][1] = 0x01;
		ips[i][2] = 0x0d;
		ips[i][3] = 0xb8;
		ips[i][14] = i >> 8;
		ips[i][15] = i & 0xff;
	}

	result = dns__qpzone_create(isc_g_mctx, &example_org_name,
				    dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
				    NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	/* Add the records to two nodes, interleaved. */
	dns_db_currentversion(db, &oldversion);
	WITH_NEWVERSION(db, version, true) {
		for (int i = 0; i < NRR; i++) {
			for (int n = 0; n < 2; n++) {
				result = apply_dns_update(
					db, version, names[n],
					dns_rdatatype_aaaa, dns_rdataclass_in,
					300, ips[i], 16, DNS_DIFFOP_ADD);
				assert_int_equal(result, ISC_R_SUCCESS);
			}
		}
		assert_int_equal(changed_count(version), 2);
	}

	/* Both RRsets are new. No old headers need deferred cleanup. */
	dns_db_currentversion(db, &current);
	assert_int_equal(changed_count(current), 0);
	dns_db_closeversion(db, &current, false);
	dns_db_closeversion(db, &oldversion, false);

	/* Delete them all and roll back: nothing must change. */
	WITH_NEWVERSION(db, version, false) {
		for (int i = 0; i < NRR; i++) {
			for (int n = 0; n < 2; n++) {
				result = apply_dns_update(
					db, version, names[n],
					dns_rdatatype_aaaa, dns_rdataclass_in,
					300, ips[i], 16, DNS_DIFFOP_DEL);
				assert_int_equal(result, del_result(i));
			}
		}
		assert_int_equal(changed_count(version), 2);
	}
	for (int n = 0; n < 2; n++) {
		verify_aaaa_records(db, NULL, names[n], ips, NRR, 300);
	}

	/* Delete everything at one node and commit. */
	WITH_NEWVERSION(db, version, true) {
		for (int i = 0; i < NRR; i++) {
			result = apply_dns_update(db, version, names[0],
						  dns_rdatatype_aaaa,
						  dns_rdataclass_in, 300,
						  ips[i], 16, DNS_DIFFOP_DEL);
			assert_int_equal(result, del_result(i));
		}
		assert_int_equal(changed_count(version), 1);
	}
	dns_rdataset_t rdataset;
	dns_rdataset_init(&rdataset);
	result = dns_db_find(db, names[0], NULL, dns_rdatatype_aaaa, 0, 0,
			     dns_fixedname_initname(&fixed), &rdataset, NULL);
	assert_int_equal(result, DNS_R_NXRRSET);
	verify_aaaa_records(db, NULL, names[1], ips, NRR, 300);

	dns_db_detach(&db);
	assert_null(db);
	isc_mem_cput(isc_g_mctx, ips, NRR, sizeof(*ips));
#undef del_result
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(ownercase)
ISC_TEST_ENTRY(setownercase)
ISC_TEST_ENTRY(resign_sooner_values)
ISC_TEST_ENTRY(unscheduled_resign)
ISC_TEST_ENTRY(diffop_add_sub)
ISC_TEST_ENTRY(wildcard_foundname)
ISC_TEST_ENTRY(wildcard_no_delegation)
ISC_TEST_ENTRY(nodes_outside_zone)
ISC_TEST_ENTRY(diffop_addresign)
ISC_TEST_ENTRY(superseded_in_version)
ISC_TEST_ENTRY(superseded_iterator)
ISC_TEST_ENTRY(superseded_setsigningtime)
ISC_TEST_ENTRY(changed_list_overlapping_versions)
ISC_TEST_ENTRY(changed_list_coalesced)
ISC_TEST_LIST_END

ISC_TEST_MAIN
