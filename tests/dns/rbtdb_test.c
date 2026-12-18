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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/util.h>

#include <dns/callbacks.h>
#include <dns/diff.h>
#include <dns/rbt.h>
#include <dns/rdata.h>
#include <dns/rdatalist.h>
#include <dns/rdataset.h>
#include <dns/rdatasetiter.h>
#include <dns/rdataslab.h>
#include <dns/rdatastruct.h>

#include "rbtdb_p.h"

#define ANCIENT(header)                                \
	((atomic_load_acquire(&(header)->attributes) & \
	  DNS_SLABHEADERATTR_ANCIENT) != 0)

#include <tests/dns.h>
#include <tests/isc.h>

static void
make_rdatalist(dns_rdatalist_t *rdatalist, dns_rdataset_t *rdataset,
	       dns_rdata_t *rdata, dns_rdatatype_t type, dns_rdatatype_t covers,
	       unsigned char *data, size_t length) {
	dns_rdata_init(rdata);
	rdata->data = data;
	rdata->length = length;
	rdata->rdclass = dns_rdataclass_in;
	rdata->type = type;

	dns_rdatalist_init(rdatalist);
	rdatalist->rdclass = dns_rdataclass_in;
	rdatalist->type = type;
	rdatalist->covers = covers;
	rdatalist->ttl = 60;
	ISC_LIST_APPEND(rdatalist->rdata, rdata, link);

	dns_rdataset_init(rdataset);
	dns_rdatalist_tordataset(rdatalist, rdataset);
	rdataset->trust = dns_trust_answer;
}

/*
 * Add to cache DB 'db' an rdataset of type 'rtype' at 'name', with the single
 * rdata parsed from the text 'rdatastr', TTL 'ttl' relative to 'now' and
 * trust 'trust'.
 */
static void
cache_addrdataset(dns_db_t *db, const dns_name_t *name, isc_stdtime_t now,
		  dns_rdatatype_t rtype, const char *rdatastr, dns_ttl_t ttl,
		  dns_trust_t trust) {
	isc_result_t result;
	dns_rdata_t rdata;
	dns_dbnode_t *node = NULL;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset, added;
	unsigned char rdatabuf[1024];

	dns_rdata_init(&rdata);
	result = dns_test_rdatafromstring(&rdata, dns_rdataclass_in, rtype,
					  rdatabuf, sizeof(rdatabuf), rdatastr,
					  false);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdatalist_init(&rdatalist);
	rdatalist.rdclass = dns_rdataclass_in;
	rdatalist.type = rtype;
	rdatalist.ttl = ttl;
	ISC_LIST_APPEND(rdatalist.rdata, &rdata, link);

	dns_rdataset_init(&rdataset);
	dns_rdatalist_tordataset(&rdatalist, &rdataset);
	rdataset.trust = trust;

	result = dns_db_findnode(db, name, true, &node);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(node);

	dns_rdataset_init(&added);
	result = dns_db_addrdataset(db, node, NULL, now, &rdataset, 0, &added);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_disassociate(&added);
	dns_db_detachnode(db, &node);
}

/*
 * Regression test for the secure-data check in dns__rbtdb_add() binding an
 * ancient header. A validated RRset whose TTL passed more than RBTDB_VIRTUAL
 * seconds ago is marked ancient during a lookup: its reference count drops
 * to zero, but it stays linked in the node as long as the node itself is
 * referenced. Caching an unvalidated negative entry covering all types at
 * that node then walks the node's headers looking for secure data to
 * protect; binding the ancient header would trip the reference counting
 * INSIST in dns__rbtdb_bindrdataset(). The ancient header must be skipped
 * and the negative entry cached.
 */
ISC_LOOP_TEST_IMPL(ncache_add_over_ancient_secure) {
	isc_result_t result;
	dns_db_t *db = NULL;
	isc_mem_t *dbmctx = NULL;
	isc_stdtime_t now = isc_stdtime_now();
	isc_stdtime_t future = now + 3600 + RBTDB_VIRTUAL + 2;
	dns_fixedname_t fname;
	dns_name_t *name = NULL;
	dns_dbnode_t *node = NULL;
	dns_slabheader_t *header = NULL;
	dns_rdatalist_t ncrdatalist;
	dns_rdataset_t ncrdataset, rdataset, added;

	isc_mem_create(&dbmctx);

	result = dns_db_create(dbmctx, "rbt", dns_rootname, dns_dbtype_cache,
			       dns_rdataclass_in, 0, NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_test_namefromstring("example.com.", &fname);
	name = dns_fixedname_name(&fname);

	cache_addrdataset(db, name, now, dns_rdatatype_a, "10.53.0.1", 3600,
			  dns_trust_secure);

	/*
	 * Hold the node and look the type up again after both the TTL and
	 * the RBTDB_VIRTUAL grace period have passed: the expired RRset can
	 * no longer be found, and the node reference keeps its dead header
	 * linked.
	 */
	result = dns_db_findnode(db, name, false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_init(&rdataset);
	result = dns_db_findrdataset(db, node, NULL, dns_rdatatype_a, 0, future,
				     &rdataset, NULL);
	assert_int_equal(result, ISC_R_NOTFOUND);

	header = ((dns_rbtnode_t *)node)->data;
	assert_non_null(header);
	assert_true(header->trust >= dns_trust_secure);

	/*
	 * The lookup marks the expired header ancient only when it can
	 * upgrade the node lock; with the pthread rwlock implementation
	 * the upgrade never succeeds, so mark the header directly (a
	 * no-op when the lookup already did it).
	 */
	dns__rbtdb_mark_ancient(header);
	assert_true(ANCIENT(header));
	assert_int_equal(isc_refcount_current(&header->references), 0);

	/*
	 * Cache an unvalidated NXDOMAIN covering all types, shaped the way
	 * dns_ncache_add() builds it.
	 */
	dns_rdatalist_init(&ncrdatalist);
	ncrdatalist.rdclass = dns_rdataclass_in;
	ncrdatalist.covers = dns_rdatatype_any;
	ncrdatalist.ttl = 60;

	dns_rdataset_init(&ncrdataset);
	dns_rdatalist_tordataset(&ncrdatalist, &ncrdataset);
	ncrdataset.trust = dns_trust_pending_answer;
	ncrdataset.attributes |= DNS_RDATASETATTR_NEGATIVE |
				 DNS_RDATASETATTR_NXDOMAIN;

	dns_rdataset_init(&added);
	result = dns_db_addrdataset(db, node, NULL, future, &ncrdataset, 0,
				    &added);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_true((added.attributes & DNS_RDATASETATTR_NEGATIVE) != 0);
	assert_true((added.attributes & DNS_RDATASETATTR_NXDOMAIN) != 0);

	dns_rdataset_disassociate(&added);
	dns_db_detachnode(db, &node);
	dns_db_detach(&db);
	isc_mem_detach(&dbmctx);
	isc_loopmgr_shutdown(loopmgr);
}

/*
 * A noqname or closest-encloser proof rdataset is a view into memory owned by
 * the slabheader of its parent rdataset.  Expiring the replacement must not
 * reclaim the stale parent while a proof view or one of its clones remains
 * associated.
 */
ISC_LOOP_TEST_IMPL(proof_rdataset_survives_expiration_cleanup) {
	isc_result_t result;
	dns_db_t *db = NULL;
	isc_mem_t *dbmctx = NULL;
	isc_stdtime_t now = isc_stdtime_now();
	dns_fixedname_t fname, fproof, ffound;
	dns_name_t *name = NULL, *proofname = NULL;
	dns_dbnode_t *node = NULL;
	dns_slabheader_t *oldheader = NULL, *newheader = NULL;
	dns_rdatalist_t oldlist, newlist, nseclist, siglist;
	dns_rdataset_t oldset, newset, nsecset, sigset;
	dns_rdataset_t oldbound, newbound;
	dns_rdataset_t noqname, noqnamesig, noqnameclone;
	dns_rdata_t oldrdata, newrdata, nsecrdata, sigrdata;
	unsigned char olddata[] = { 192, 0, 2, 1 };
	unsigned char newdata[] = { 192, 0, 2, 2 };
	unsigned char nsecdata[] = { 0 };
	unsigned char sigdata[] = { 0 };

	isc_mem_create(&dbmctx);
	result = dns_db_create(dbmctx, "rbt", dns_rootname, dns_dbtype_cache,
			       dns_rdataclass_in, 0, NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_test_namefromstring("proof.example.", &fname);
	name = dns_fixedname_name(&fname);
	dns_test_namefromstring("nsec.example.", &fproof);
	proofname = dns_fixedname_name(&fproof);

	make_rdatalist(&oldlist, &oldset, &oldrdata, dns_rdatatype_a, 0,
		       olddata, sizeof(olddata));
	make_rdatalist(&newlist, &newset, &newrdata, dns_rdatatype_a, 0,
		       newdata, sizeof(newdata));
	make_rdatalist(&nseclist, &nsecset, &nsecrdata, dns_rdatatype_nsec, 0,
		       nsecdata, sizeof(nsecdata));
	make_rdatalist(&siglist, &sigset, &sigrdata, dns_rdatatype_rrsig,
		       dns_rdatatype_nsec, sigdata, sizeof(sigdata));

	ISC_LIST_APPEND(proofname->list, &nsecset, link);
	ISC_LIST_APPEND(proofname->list, &sigset, link);
	result = dns_rdataset_addnoqname(&oldset, proofname,
					 dns_rdatatype_nsec);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns_db_findnode(db, name, true, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_init(&oldbound);
	result = dns_db_addrdataset(db, node, NULL, now, &oldset, 0, &oldbound);
	assert_int_equal(result, ISC_R_SUCCESS);
	oldheader = dns_slabheader_fromrdataset(&oldbound);

	dns_rdataset_init(&noqname);
	dns_rdataset_init(&noqnamesig);
	result = dns_rdataset_getnoqname(&oldbound,
					 dns_fixedname_initname(&ffound),
					 &noqname, &noqnamesig);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_ptr_equal(noqname.proof.header, oldheader);
	assert_ptr_equal(noqnamesig.proof.header, oldheader);

	dns_rdataset_init(&noqnameclone);
	dns_rdataset_clone(&noqname, &noqnameclone);
	assert_ptr_equal(noqnameclone.proof.header, oldheader);

	/* Leave only the cache and proof views holding the old header. */
	dns_rdataset_disassociate(&oldbound);
	assert_int_equal(isc_refcount_current(&oldheader->references), 4);

	dns_rdataset_init(&newbound);
	result = dns_db_addrdataset(db, node, NULL, now, &newset, 0, &newbound);
	assert_int_equal(result, ISC_R_SUCCESS);
	newheader = dns_slabheader_fromrdataset(&newbound);
	assert_ptr_equal(newheader->down, oldheader);
	assert_int_equal(isc_refcount_current(&oldheader->references), 3);

	/* RBTDB reclaims stale headers immediately when the top is expired. */
	dns_db_expiredata(db, node, newheader);
	assert_ptr_equal(newheader->down, oldheader);
	assert_int_equal(dns_rdataset_count(&noqname), 1);
	assert_int_equal(dns_rdataset_count(&noqnamesig), 1);
	assert_int_equal(dns_rdataset_count(&noqnameclone), 1);

	dns_rdataset_disassociate(&noqnameclone);
	dns_rdataset_disassociate(&noqname);
	dns_rdataset_disassociate(&noqnamesig);
	assert_int_equal(isc_refcount_current(&oldheader->references), 0);

	dns_db_locknode(db, node, isc_rwlocktype_write);
	dns__rbtdb_clean_stale_headers(newheader);
	assert_null(newheader->down);
	dns_db_unlocknode(db, node, isc_rwlocktype_write);

	dns_rdataset_disassociate(&newbound);
	dns_db_detachnode(db, &node);
	dns_db_detach(&db);
	isc_mem_detach(&dbmctx);
	isc_loopmgr_shutdown(loopmgr);
}

/*
 * Add a single record to the zone database 'db' in a new version.
 */
static void
zone_addrecord(dns_db_t *db, const char *owner, dns_rdatatype_t rtype,
	       const char *rdatastr) {
	isc_result_t result;
	dns_fixedname_t fowner;
	dns_rdata_t rdata = DNS_RDATA_INIT;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset;
	dns_dbnode_t *node = NULL;
	dns_dbversion_t *version = NULL;
	unsigned char rdatabuf[256];

	dns_test_namefromstring(owner, &fowner);
	result = dns_test_rdatafromstring(&rdata, dns_rdataclass_in, rtype,
					  rdatabuf, sizeof(rdatabuf), rdatastr,
					  false);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdatalist_init(&rdatalist);
	rdatalist.rdclass = dns_rdataclass_in;
	rdatalist.type = rtype;
	rdatalist.ttl = 300;
	ISC_LIST_APPEND(rdatalist.rdata, &rdata, link);

	dns_rdataset_init(&rdataset);
	dns_rdatalist_tordataset(&rdatalist, &rdataset);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns_db_findnode(db, dns_fixedname_name(&fowner), true, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns_db_addrdataset(db, node, version, 0, &rdataset, 0, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_db_detachnode(db, &node);
	dns_db_closeversion(db, &version, true);
}

/*
 * Look up 'qname'/'rtype' in the current version of the zone database
 * 'db' and return the result, with the found name in 'found'.
 */
static isc_result_t
zone_findrecord(dns_db_t *db, const char *qname, dns_rdatatype_t rtype,
		unsigned int options, dns_name_t *found) {
	isc_result_t result;
	dns_fixedname_t fqname;
	dns_rdataset_t rdataset;

	dns_test_namefromstring(qname, &fqname);
	dns_rdataset_init(&rdataset);
	result = dns_db_find(db, dns_fixedname_name(&fqname), NULL, rtype,
			     options, 0, NULL, found, &rdataset, NULL);
	if (dns_rdataset_isassociated(&rdataset)) {
		dns_rdataset_disassociate(&rdataset);
	}

	return result;
}

/*
 * Nodes that are not below the zone origin can end up in the database
 * (e.g. from a secondary zone file carrying out-of-zone data).  They
 * must not be visible through lookups: not as zone cuts, DNAMEs or
 * wildcards above the apex, nor as answers for names outside the zone.
 */
ISC_RUN_TEST_IMPL(zone_nodes_outside_zone) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_fixedname_t forigin, ffound, fexpected;
	dns_name_t *origin = NULL;
	dns_name_t *found = dns_fixedname_initname(&ffound);
	dns_name_t *expected = NULL;

	dns_test_namefromstring("example.org.", &forigin);
	origin = dns_fixedname_name(&forigin);

	result = dns_db_create(mctx, "rbt", origin, dns_dbtype_zone,
			       dns_rdataclass_in, 0, NULL, &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	zone_addrecord(db, "example.org.", dns_rdatatype_soa,
		       "ns.example.org. root.example.org. 1 300 300 300 300");
	zone_addrecord(db, "example.org.", dns_rdatatype_ns, "ns.example.org.");
	zone_addrecord(db, "ns.example.org.", dns_rdatatype_a, "10.0.0.2");
	zone_addrecord(db, "www.example.org.", dns_rdatatype_a, "10.0.0.1");
	zone_addrecord(db, "sub.example.org.", dns_rdatatype_ns,
		       "ns.sub.example.org.");
	zone_addrecord(db, "ns.sub.example.org.", dns_rdatatype_a, "10.0.0.3");

	/* Above the origin. */
	zone_addrecord(db, "org.", dns_rdatatype_ns, "ns.attacker.");
	zone_addrecord(db, "org.", dns_rdatatype_dname, "attacker.");
	zone_addrecord(db, "*.org.", dns_rdatatype_a, "192.0.2.1");

	/* Outside the zone altogether. */
	zone_addrecord(db, "mail.attacker.", dns_rdatatype_a, "192.0.2.2");
	zone_addrecord(db, "*.attacker.", dns_rdatatype_a, "192.0.2.3");

	/* Names in the zone are answered from the zone. */
	result = zone_findrecord(db, "www.example.org.", dns_rdatatype_a, 0,
				 found);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_test_namefromstring("www.example.org.", &fexpected);
	expected = dns_fixedname_name(&fexpected);
	assert_true(dns_name_equal(found, expected));

	result = zone_findrecord(db, "example.org.", dns_rdatatype_soa, 0,
				 found);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_true(dns_name_equal(found, origin));

	/* Zone cuts inside the zone still work. */
	result = zone_findrecord(db, "www.sub.example.org.", dns_rdatatype_a, 0,
				 found);
	assert_int_equal(result, DNS_R_DELEGATION);
	dns_test_namefromstring("sub.example.org.", &fexpected);
	expected = dns_fixedname_name(&fexpected);
	assert_true(dns_name_equal(found, expected));

	result = zone_findrecord(db, "ns.sub.example.org.", dns_rdatatype_a,
				 DNS_DBFIND_GLUEOK, found);
	assert_int_equal(result, DNS_R_GLUE);

	/* The closest encloser of a nonexistent name is in the zone. */
	result = zone_findrecord(db, "nx.example.org.", dns_rdatatype_a, 0,
				 found);
	assert_int_equal(result, DNS_R_NXDOMAIN);
	assert_true(dns_name_equal(found, origin));
	assert_false(found->attributes.wildcard);

	/* Names outside the zone are not found, with or without glue. */
	result = zone_findrecord(db, "mail.attacker.", dns_rdatatype_a, 0,
				 found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = zone_findrecord(db, "attacker.", dns_rdatatype_a,
				 DNS_DBFIND_GLUEOK, found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	result = zone_findrecord(db, "org.", dns_rdatatype_ns, 0, found);
	assert_int_equal(result, ISC_R_NOTFOUND);

	dns_db_detach(&db);
	assert_null(db);
}

#define ZONE_RRSIG1                                                  \
	"A 8 2 300 20300101000000 20200101000000 4660 example.org. " \
	"c2lnbmF0dXJlMQ=="
#define ZONE_RRSIG2                                                   \
	"A 8 2 300 20300101000000 20200101000000 22136 example.org. " \
	"c2lnbmF0dXJlMg=="

/*
 * Make 'rdataset' from the single rdata 'rdatastr' of type 'rtype'.
 */
static void
zone_makerdataset(dns_rdatatype_t rtype, const char *rdatastr, dns_ttl_t ttl,
		  unsigned char *rdatabuf, size_t rdatabuflen,
		  dns_rdata_t *rdata, dns_rdatalist_t *rdatalist,
		  dns_rdataset_t *rdataset) {
	isc_result_t result;

	dns_rdata_init(rdata);
	result = dns_test_rdatafromstring(rdata, dns_rdataclass_in, rtype,
					  rdatabuf, rdatabuflen, rdatastr,
					  false);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdatalist_init(rdatalist);
	rdatalist->rdclass = dns_rdataclass_in;
	rdatalist->type = rtype;
	if (rtype == dns_rdatatype_rrsig) {
		rdatalist->covers = dns_rdata_covers(rdata);
	}
	rdatalist->ttl = ttl;
	ISC_LIST_APPEND(rdatalist->rdata, rdata, link);

	dns_rdataset_init(rdataset);
	dns_rdatalist_tordataset(rdatalist, rdataset);
}

/*
 * Apply 'op' with the single rdata 'rdatastr' to the RRset of 'rtype' at
 * 'owner' in 'version', the way a dynamic update does.
 */
static isc_result_t
zone_update(dns_db_t *db, dns_dbversion_t *version, const char *owner,
	    dns_rdatatype_t rtype, const char *rdatastr, dns_diffop_t op) {
	isc_result_t result, update_result;
	dns_fixedname_t fowner;
	dns_rdata_t rdata;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset;
	dns_rdatacallbacks_t callbacks;
	unsigned char rdatabuf[256];

	dns_test_namefromstring(owner, &fowner);
	zone_makerdataset(rtype, rdatastr, 300, rdatabuf, sizeof(rdatabuf),
			  &rdata, &rdatalist, &rdataset);

	dns_rdatacallbacks_init(&callbacks);
	result = dns_db_beginupdate(db, version, &callbacks);
	assert_int_equal(result, ISC_R_SUCCESS);

	update_result = callbacks.update(callbacks.add_private,
					 dns_fixedname_name(&fowner), &rdataset,
					 op);

	result = dns_db_commitupdate(db, &callbacks);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_disassociate(&rdataset);

	return update_result;
}

/*
 * Replace the RRSIG RRset at 'node' with 'rdatastr' and a re-signing time,
 * so that dns__rbtdb_add() itself schedules the new header.
 */
static void
zone_addresign(dns_db_t *db, dns_dbnode_t *node, dns_dbversion_t *version,
	       const char *rdatastr, dns_ttl_t ttl) {
	isc_result_t result;
	dns_rdata_t rdata;
	dns_rdatalist_t rdatalist;
	dns_rdataset_t rdataset;
	unsigned char rdatabuf[256];

	zone_makerdataset(dns_rdatatype_rrsig, rdatastr, ttl, rdatabuf,
			  sizeof(rdatabuf), &rdata, &rdatalist, &rdataset);
	rdataset.attributes |= DNS_RDATASETATTR_RESIGN;
	rdataset.resign = 1893455700;

	result = dns_db_addrdataset(db, node, version, 0, &rdataset, 0, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_disassociate(&rdataset);
}

/*
 * Count the headers, of all versions, that 'owner' holds for
 * 'rtype'/'covers'.
 */
static size_t
zone_countheaders(dns_db_t *db, const char *owner, dns_rdatatype_t rtype,
		  dns_rdatatype_t covers) {
	isc_result_t result;
	dns_rbtdb_t *rbtdb = (dns_rbtdb_t *)db;
	dns_fixedname_t fowner;
	dns_dbnode_t *node = NULL;
	isc_rwlocktype_t nlocktype = isc_rwlocktype_none;
	size_t count = 0;

	dns_test_namefromstring(owner, &fowner);
	result = dns_db_findnode(db, dns_fixedname_name(&fowner), false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rbtnode_t *rbtnode = (dns_rbtnode_t *)node;
	isc_rwlock_t *nlock = &rbtdb->node_locks[rbtnode->locknum].lock;

	NODE_RDLOCK(nlock, &nlocktype);
	for (dns_slabheader_t *top = rbtnode->data; top != NULL;
	     top = top->next)
	{
		if (top->type != DNS_TYPEPAIR_VALUE(rtype, covers)) {
			continue;
		}
		for (dns_slabheader_t *header = top; header != NULL;
		     header = header->down)
		{
			count++;
		}
	}
	NODE_UNLOCK(nlock, &nlocktype);

	dns_db_detachnode(db, &node);

	return count;
}

/*
 * Count the records that 'version' has in the RRset of 'rtype' at 'owner'.
 */
static unsigned int
zone_countrecords(dns_db_t *db, dns_dbversion_t *version, const char *owner,
		  dns_rdatatype_t rtype) {
	isc_result_t result;
	dns_fixedname_t fowner;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t rdataset;
	unsigned int count;

	dns_test_namefromstring(owner, &fowner);
	result = dns_db_findnode(db, dns_fixedname_name(&fowner), false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_init(&rdataset);
	result = dns_db_findrdataset(db, node, version, rtype, 0, 0, &rdataset,
				     NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	count = dns_rdataset_count(&rdataset);

	dns_rdataset_disassociate(&rdataset);
	dns_db_detachnode(db, &node);

	return count;
}

/*
 * The RRSIG header that the current version has at 'owner' is scheduled
 * for re-signing, and no other header is.
 */
static void
zone_checkscheduled(dns_db_t *db, const char *owner) {
	isc_result_t result;
	dns_rbtdb_t *rbtdb = (dns_rbtdb_t *)db;
	dns_fixedname_t fowner;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t rdataset;
	isc_rwlocktype_t nlocktype = isc_rwlocktype_none;

	dns_test_namefromstring(owner, &fowner);
	result = dns_db_findnode(db, dns_fixedname_name(&fowner), false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_rdataset_init(&rdataset);
	result = dns_db_findrdataset(db, node, NULL, dns_rdatatype_rrsig,
				     dns_rdatatype_a, 0, &rdataset, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_true((rdataset.attributes & DNS_RDATASETATTR_RESIGN) != 0);

	unsigned int locknum = ((dns_rbtnode_t *)node)->locknum;
	isc_rwlock_t *nlock = &rbtdb->node_locks[locknum].lock;

	NODE_RDLOCK(nlock, &nlocktype);
	assert_ptr_equal(isc_heap_element(rbtdb->heaps[locknum], 1),
			 dns_slabheader_fromrdataset(&rdataset));
	assert_null(isc_heap_element(rbtdb->heaps[locknum], 2));
	NODE_UNLOCK(nlock, &nlocktype);

	dns_rdataset_disassociate(&rdataset);
	dns_db_detachnode(db, &node);
}

/*
 * An open version that changes an RRset again and again keeps one
 * header of its own for it, not one for each change.  Neither the commit
 * nor the rollback of the version needs the headers that were replaced
 * on the way.
 */
ISC_RUN_TEST_IMPL(zone_superseded_in_version) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbnode_t *node = NULL;
	dns_dbversion_t *version = NULL;
	dns_fixedname_t forigin, fowner;
	const char *owner = "www.example.org.";

	dns_test_namefromstring("example.org.", &forigin);
	dns_test_namefromstring(owner, &fowner);

	result = dns_db_create(mctx, "rbt", dns_fixedname_name(&forigin),
			       dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
			       &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	zone_addrecord(db, owner, dns_rdatatype_a, "10.0.0.1");
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 1);

	/*
	 * Three changes, committed: the header of the open version and
	 * the one of the current version, at every step.
	 */
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.2",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_DEL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);

	assert_int_equal(zone_countrecords(db, version, owner, dns_rdatatype_a),
			 2);
	dns_db_closeversion(db, &version, true);

	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 1);
	assert_int_equal(zone_countrecords(db, NULL, owner, dns_rdatatype_a),
			 2);

	/*
	 * The RRset removed and added again, rolled back: the current
	 * version keeps its data.
	 */
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.2",
			     DNS_DIFFOP_DEL);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_DEL);
	assert_int_equal(result, DNS_R_NXRRSET);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.2",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);

	assert_int_equal(zone_countrecords(db, version, owner, dns_rdatatype_a),
			 1);
	dns_db_closeversion(db, &version, false);

	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 1);
	assert_int_equal(zone_countrecords(db, NULL, owner, dns_rdatatype_a),
			 2);

	/*
	 * A header that is scheduled for re-signing, then replaced twice
	 * in a version that is rolled back, is the only scheduled header
	 * afterwards.
	 */
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = zone_update(db, version, owner, dns_rdatatype_rrsig,
			     ZONE_RRSIG1, DNS_DIFFOP_ADDRESIGN);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_db_closeversion(db, &version, true);
	zone_checkscheduled(db, owner);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = zone_update(db, version, owner, dns_rdatatype_rrsig,
			     ZONE_RRSIG2, DNS_DIFFOP_ADDRESIGN);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = zone_update(db, version, owner, dns_rdatatype_rrsig,
			     ZONE_RRSIG1, DNS_DIFFOP_DELRESIGN);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_rrsig,
					   dns_rdatatype_a),
			 2);
	dns_db_closeversion(db, &version, false);

	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_rrsig,
					   dns_rdatatype_a),
			 1);
	zone_checkscheduled(db, owner);

	/*
	 * The same with rdatasets that carry their re-signing time.  The
	 * second one changes the TTL only.
	 */
	result = dns_db_findnode(db, dns_fixedname_name(&fowner), false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	zone_addresign(db, node, version, ZONE_RRSIG2, 300);
	zone_addresign(db, node, version, ZONE_RRSIG2, 600);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_rrsig,
					   dns_rdatatype_a),
			 2);
	dns_db_detachnode(db, &node);
	dns_db_closeversion(db, &version, false);

	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_rrsig,
					   dns_rdatatype_a),
			 1);
	zone_checkscheduled(db, owner);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * A header that an open version replaced stays valid for the rdataset
 * iterator that stands on it and for the rdataset that is bound to it.
 * The iterator finds its way on from it after the version has replaced
 * the header above it too, and only the header that replaced it is
 * scheduled for re-signing.
 */
ISC_RUN_TEST_IMPL(zone_superseded_in_use) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbnode_t *node = NULL;
	dns_dbversion_t *version = NULL;
	dns_rdatasetiter_t *iter = NULL;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;
	dns_fixedname_t forigin, fowner;
	const char *owner = "www.example.org.";

	dns_test_namefromstring("example.org.", &forigin);
	dns_test_namefromstring(owner, &fowner);

	result = dns_db_create(mctx, "rbt", dns_fixedname_name(&forigin),
			       dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
			       &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = dns_db_findnode(db, dns_fixedname_name(&fowner), false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = dns_db_allrdatasets(db, node, version, 0, 0, &iter);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = dns_rdatasetiter_first(iter);
	assert_int_equal(result, ISC_R_SUCCESS);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.2",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_DEL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);

	/* The iterator still has the RRset as it found it. */
	dns_rdatasetiter_current(iter, &rdataset);
	assert_int_equal(dns_rdataset_count(&rdataset), 1);

	result = dns_rdatasetiter_next(iter);
	assert_int_equal(result, ISC_R_NOMORE);
	dns_rdatasetiter_destroy(&iter);

	/* And so has the rdataset, after one more change. */
	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 2);
	assert_int_equal(dns_rdataset_count(&rdataset), 1);

	dns_rdataset_disassociate(&rdataset);
	dns_db_detachnode(db, &node);
	dns_db_closeversion(db, &version, true);

	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_a, 0), 1);
	assert_int_equal(zone_countrecords(db, NULL, owner, dns_rdatatype_a),
			 2);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = dns_db_findnode(db, dns_fixedname_name(&fowner), false, &node);
	assert_int_equal(result, ISC_R_SUCCESS);

	zone_addresign(db, node, version, ZONE_RRSIG1, 300);

	result = dns_db_findrdataset(db, node, version, dns_rdatatype_rrsig,
				     dns_rdatatype_a, 0, &rdataset, NULL);
	assert_int_equal(result, ISC_R_SUCCESS);

	zone_addresign(db, node, version, ZONE_RRSIG2, 300);
	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_rrsig,
					   dns_rdatatype_a),
			 2);
	assert_int_equal(dns_rdataset_count(&rdataset), 1);

	dns_rdataset_disassociate(&rdataset);
	dns_db_detachnode(db, &node);
	dns_db_closeversion(db, &version, true);

	assert_int_equal(zone_countheaders(db, owner, dns_rdatatype_rrsig,
					   dns_rdatatype_a),
			 1);
	zone_checkscheduled(db, owner);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * Count the entries on a version's changed list.
 */
static size_t
zone_countchanged(dns_dbversion_t *dbversion) {
	dns_rbtdb_version_t *version = dbversion;
	rbtdb_changed_t *changed = NULL;
	size_t count = 0;

	ISC_LIST_FOREACH(version->changed_list, changed, link) {
		count++;
	}

	return count;
}

/*
 * Add one RRset and replace another at the same name.  Only the replacement
 * needs a change entry while an old reader is open.  Release that reader
 * while the next writer is changing both RRsets, then roll back.
 */
ISC_RUN_TEST_IMPL(zone_changed_list_overlapping_versions) {
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbversion_t *version = NULL, *oldversion = NULL, *current = NULL;
	dns_fixedname_t forigin, ffound;
	const char *owner = "www.example.org.";

	dns_test_namefromstring("example.org.", &forigin);

	result = dns_db_create(mctx, "rbt", dns_fixedname_name(&forigin),
			       dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
			       &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	zone_addrecord(db, owner, dns_rdatatype_aaaa, "2001:db8::1");
	dns_db_currentversion(db, &oldversion);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = zone_update(db, version, owner, dns_rdatatype_aaaa,
			     "2001:db8::2", DNS_DIFFOP_ADD);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countchanged(version), 2);
	dns_db_closeversion(db, &version, true);

	dns_db_currentversion(db, &current);
	assert_int_equal(zone_countchanged(current), 1);
	assert_int_equal(
		zone_countrecords(db, oldversion, owner, dns_rdatatype_aaaa),
		1);
	assert_int_equal(
		zone_countrecords(db, current, owner, dns_rdatatype_aaaa), 2);

	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	result = zone_update(db, version, owner, dns_rdatatype_aaaa,
			     "2001:db8::1", DNS_DIFFOP_DEL);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_int_equal(zone_countchanged(version), 1);

	/* Clean the older entry while this writer's entry is live. */
	dns_db_closeversion(db, &oldversion, false);
	assert_int_equal(zone_countchanged(current), 0);
	dns_db_closeversion(db, &current, false);
	assert_int_equal(
		zone_countrecords(db, version, owner, dns_rdatatype_aaaa), 1);

	result = zone_update(db, version, owner, dns_rdatatype_a, "10.0.0.1",
			     DNS_DIFFOP_DEL);
	assert_int_equal(result, DNS_R_NXRRSET);
	assert_int_equal(zone_countchanged(version), 2);
	dns_db_closeversion(db, &version, false);

	/* A later serial must not reveal either rolled-back deletion. */
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	dns_db_closeversion(db, &version, true);
	assert_int_equal(zone_countrecords(db, NULL, owner, dns_rdatatype_aaaa),
			 2);
	result = zone_findrecord(db, owner, dns_rdatatype_a, 0,
				 dns_fixedname_initname(&ffound));
	assert_int_equal(result, ISC_R_SUCCESS);

	dns_db_detach(&db);
	assert_null(db);
}

/*
 * Many changes to an RRset in one version must add its node to the changed
 * list only once, otherwise rolling back the version is quadratic in the
 * number of changes.
 */
ISC_RUN_TEST_IMPL(zone_changed_list_coalesced) {
	enum { NRR = 1000 };
	/* Deleting the last record of an RRset reports that it is now empty. */
#define del_result(i) ((i) == NRR - 1 ? DNS_R_NXRRSET : ISC_R_SUCCESS)
	isc_result_t result;
	dns_db_t *db = NULL;
	dns_dbversion_t *version = NULL, *oldversion = NULL, *current = NULL;
	dns_fixedname_t forigin, ffound;
	const char *owners[2] = { "example.org.", "www.example.org." };
	char address[sizeof("2001:db8::ffff")];

	dns_test_namefromstring("example.org.", &forigin);

	result = dns_db_create(mctx, "rbt", dns_fixedname_name(&forigin),
			       dns_dbtype_zone, dns_rdataclass_in, 0, NULL,
			       &db);
	assert_int_equal(result, ISC_R_SUCCESS);
	assert_non_null(db);

	/* Add the records to two nodes, interleaved. */
	dns_db_currentversion(db, &oldversion);
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	for (int i = 0; i < NRR; i++) {
		snprintf(address, sizeof(address), "2001:db8::%x", i + 1);
		for (int n = 0; n < 2; n++) {
			result = zone_update(db, version, owners[n],
					     dns_rdatatype_aaaa, address,
					     DNS_DIFFOP_ADD);
			assert_int_equal(result, ISC_R_SUCCESS);
		}
	}
	assert_int_equal(zone_countchanged(version), 2);
	dns_db_closeversion(db, &version, true);

	/* Both RRsets are new.  No old headers need deferred cleanup. */
	dns_db_currentversion(db, &current);
	assert_int_equal(zone_countchanged(current), 0);
	dns_db_closeversion(db, &current, false);
	dns_db_closeversion(db, &oldversion, false);

	/* Delete them all and roll back: nothing must change. */
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	for (int i = 0; i < NRR; i++) {
		snprintf(address, sizeof(address), "2001:db8::%x", i + 1);
		for (int n = 0; n < 2; n++) {
			result = zone_update(db, version, owners[n],
					     dns_rdatatype_aaaa, address,
					     DNS_DIFFOP_DEL);
			assert_int_equal(result, del_result(i));
		}
	}
	assert_int_equal(zone_countchanged(version), 2);
	dns_db_closeversion(db, &version, false);
	for (int n = 0; n < 2; n++) {
		assert_int_equal(zone_countrecords(db, NULL, owners[n],
						   dns_rdatatype_aaaa),
				 NRR);
	}

	/* Delete everything at one node and commit. */
	result = dns_db_newversion(db, &version);
	assert_int_equal(result, ISC_R_SUCCESS);
	for (int i = 0; i < NRR; i++) {
		snprintf(address, sizeof(address), "2001:db8::%x", i + 1);
		result = zone_update(db, version, owners[0], dns_rdatatype_aaaa,
				     address, DNS_DIFFOP_DEL);
		assert_int_equal(result, del_result(i));
	}
	assert_int_equal(zone_countchanged(version), 1);
	dns_db_closeversion(db, &version, true);

	result = zone_findrecord(db, owners[0], dns_rdatatype_aaaa, 0,
				 dns_fixedname_initname(&ffound));
	assert_int_equal(result, DNS_R_EMPTYNAME);
	assert_int_equal(
		zone_countrecords(db, NULL, owners[1], dns_rdatatype_aaaa),
		NRR);

	dns_db_detach(&db);
	assert_null(db);
#undef del_result
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY_CUSTOM(ncache_add_over_ancient_secure, setup_managers,
		      teardown_managers)
ISC_TEST_ENTRY_CUSTOM(proof_rdataset_survives_expiration_cleanup,
		      setup_managers, teardown_managers)
ISC_TEST_ENTRY(zone_nodes_outside_zone)
ISC_TEST_ENTRY(zone_superseded_in_version)
ISC_TEST_ENTRY(zone_superseded_in_use)
ISC_TEST_ENTRY(zone_changed_list_overlapping_versions)
ISC_TEST_ENTRY(zone_changed_list_coalesced)
ISC_TEST_LIST_END

ISC_TEST_MAIN
