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

/*! \file */

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>

#include <isc/buffer.h>
#include <isc/file.h>
#include <isc/hash.h>
#include <isc/hashmap.h>
#include <isc/mem.h>
#include <isc/result.h>
#include <isc/string.h>
#include <isc/util.h>

#include <dns/callbacks.h>
#include <dns/db.h>
#include <dns/diff.h>
#include <dns/log.h>
#include <dns/rdataclass.h>
#include <dns/rdatalist.h>
#include <dns/rdataset.h>
#include <dns/rdatastruct.h>
#include <dns/rdatatype.h>
#include <dns/time.h>

#define DIFF_COMMON_LOGARGS \
	dns_lctx, DNS_LOGCATEGORY_GENERAL, DNS_LOGMODULE_DIFF

static dns_rdatatype_t
rdata_covers(dns_rdata_t *rdata) {
	if (rdata->type == dns_rdatatype_rrsig) {
		return dns_rdata_covers(rdata);
	}

	return 0;
}

isc_result_t
dns_difftuple_create(isc_mem_t *mctx, dns_diffop_t op, const dns_name_t *name,
		     dns_ttl_t ttl, dns_rdata_t *rdata, dns_difftuple_t **tp) {
	dns_difftuple_t *t;
	unsigned int size;
	unsigned char *datap;

	REQUIRE(tp != NULL && *tp == NULL);

	/*
	 * Create a new tuple.  The variable-size wire-format name data and
	 * rdata immediately follow the dns_difftuple_t structure
	 * in memory.
	 */
	size = sizeof(*t) + name->length + rdata->length;
	t = isc_mem_allocate(mctx, size);
	t->mctx = NULL;
	isc_mem_attach(mctx, &t->mctx);
	t->op = op;

	datap = (unsigned char *)(t + 1);

	memmove(datap, name->ndata, name->length);
	dns_name_init(&t->name, NULL);
	dns_name_clone(name, &t->name);
	t->name.ndata = datap;
	datap += name->length;

	t->ttl = ttl;

	dns_rdata_init(&t->rdata);
	dns_rdata_clone(rdata, &t->rdata);
	if (rdata->data != NULL) {
		memmove(datap, rdata->data, rdata->length);
		t->rdata.data = datap;
		datap += rdata->length;
	} else {
		t->rdata.data = NULL;
		INSIST(rdata->length == 0);
	}

	ISC_LINK_INIT(&t->rdata, link);
	ISC_LINK_INIT(t, link);
	t->magic = DNS_DIFFTUPLE_MAGIC;

	INSIST(datap == (unsigned char *)t + size);

	*tp = t;
	return ISC_R_SUCCESS;
}

void
dns_difftuple_free(dns_difftuple_t **tp) {
	isc_mem_t *mctx;

	REQUIRE(tp != NULL && DNS_DIFFTUPLE_VALID(*tp));

	dns_difftuple_t *t = MOVE_OWNERSHIP(*tp);

	dns_name_invalidate(&t->name);
	t->magic = 0;
	mctx = t->mctx;
	isc_mem_free(mctx, t);
	isc_mem_detach(&mctx);
}

isc_result_t
dns_difftuple_copy(dns_difftuple_t *orig, dns_difftuple_t **copyp) {
	REQUIRE(DNS_DIFFTUPLE_VALID(orig));
	REQUIRE(copyp != NULL && *copyp == NULL);

	return dns_difftuple_create(orig->mctx, orig->op, &orig->name,
				    orig->ttl, &orig->rdata, copyp);
}

static bool
minimal_match(void *node, const void *key) {
	const dns_difftuple_t *a = node;
	const dns_difftuple_t *b = key;

	return dns_name_caseequal(&a->name, &b->name) &&
	       dns_rdata_compare(&a->rdata, &b->rdata) == 0 && a->ttl == b->ttl;
}

static uint8_t
minimal_hashbits(size_t count) {
	uint8_t bits = 4;

	/* Leave room for the hash map's 90% load threshold. */
	while (bits < 24 && count > (((size_t)9 << bits) / 10)) {
		bits++;
	}

	return bits;
}

static isc_result_t
minimal_digest(void *arg, isc_region_t *region) {
	isc_hash32_hash(arg, region->base, region->length, true);
	return ISC_R_SUCCESS;
}

static uint32_t
minimal_hash(dns_difftuple_t *tuple) {
	isc_hash32_t hash;
	isc_result_t result;

	isc_hash32_init(&hash);
	isc_hash32_hash(&hash, tuple->name.ndata, tuple->name.length, true);
	isc_hash32_hash(&hash, &tuple->rdata.rdclass,
			sizeof(tuple->rdata.rdclass), true);
	isc_hash32_hash(&hash, &tuple->rdata.type, sizeof(tuple->rdata.type),
			true);
	if (tuple->rdata.length != 0) {
		result = dns_rdata_digest(&tuple->rdata, minimal_digest, &hash);
		switch (result) {
		case ISC_R_SUCCESS:
			break;
		case ISC_R_NOTIMPLEMENTED:
			/*
			 * Meta types without a digest may contain names that
			 * compare case-insensitively. Keep the conservative
			 * hash for those types.
			 */
			isc_hash32_hash(&hash, tuple->rdata.data,
					tuple->rdata.length, false);
			break;
		default:
			UNREACHABLE();
		}
	}
	isc_hash32_hash(&hash, &tuple->ttl, sizeof(tuple->ttl), true);

	return isc_hash32_finalize(&hash);
}

/*
 * A diff has an index only while it is known to be minimal: every
 * tuple of the diff is in the index, under a key no other tuple has.
 * The minimal append functions build it; a plain append, prepend or
 * appendlist drops it, because it can add a tuple under a key that is
 * already there.
 */

static bool
index_sametuple(void *node, const void *key) {
	return node == key;
}

static void
index_drop(dns_diff_t *diff) {
	if (diff->index != NULL) {
		isc_hashmap_destroy(&diff->index);
	}
}

static void
index_delete(dns_diff_t *diff, dns_difftuple_t *tuple) {
	if (diff->index == NULL) {
		return;
	}

	isc_result_t result = isc_hashmap_delete(
		diff->index, minimal_hash(tuple), index_sametuple, tuple);
	INSIST(result == ISC_R_SUCCESS);
}

static void
dns__diff_append(dns_diff_t *diff, dns_difftuple_t **tuplep);

static void
index_add(dns_diff_t *diff, dns_difftuple_t **tuplep, bool minimize) {
	REQUIRE(diff->index != NULL);

	isc_result_t result;
	dns_difftuple_t *found = NULL;
	uint32_t hashval = minimal_hash(*tuplep);

again:
	result = isc_hashmap_add(diff->index, hashval, minimal_match, *tuplep,
				 *tuplep, (void **)&found);
	INSIST(minimize || result == ISC_R_SUCCESS);
	switch (result) {
	case ISC_R_SUCCESS:
		dns__diff_append(diff, tuplep);
		break;
	case ISC_R_EXISTS:
		dns_diff_unlink(diff, found);

		if (found->op == (*tuplep)->op) {
			UNEXPECTED_ERROR("unexpected non-minimal diff");
			dns_difftuple_free(&found);
			minimize = false; /* add again, but abort on failure */
			goto again;
		} else {
			/* adding both add and del operation results in no-op */
			dns_difftuple_free(&found);
			dns_difftuple_free(tuplep);
		}
		break;
	default:
		UNREACHABLE();
	}
}

static void
index_build(dns_diff_t *diff, bool minimize) {
	if (diff->index != NULL) {
		return;
	}

	dns_difftuplelist_t tuples = ISC_LIST_INITIALIZER;
	dns_difftuple_t *tuple = NULL, *next = NULL;

	isc_hashmap_create(diff->mctx, minimal_hashbits(diff->size),
			   &diff->index);

	ISC_LIST_MOVE(tuples, diff->tuples);
	diff->size = 0;

	ISC_LIST_FOREACH_SAFE(tuples, tuple, link, next) {
		ISC_LIST_UNLINK(tuples, tuple, link);
		index_add(diff, &tuple, minimize);
	}
}

void
dns_diff_init(isc_mem_t *mctx, dns_diff_t *diff) {
	diff->mctx = mctx;
	ISC_LIST_INIT(diff->tuples);
	diff->magic = DNS_DIFF_MAGIC;
	diff->size = 0;
	diff->index = NULL;
}

void
dns_diff_clear(dns_diff_t *diff) {
	REQUIRE(DNS_DIFF_VALID(diff));

	dns_difftuple_t *t = NULL;

	index_drop(diff);

	while ((t = ISC_LIST_HEAD(diff->tuples)) != NULL) {
		ISC_LIST_UNLINK(diff->tuples, t, link);
		dns_difftuple_free(&t);
	}
	diff->size = 0;
	ENSURE(ISC_LIST_EMPTY(diff->tuples));
}

static void
dns__diff_append(dns_diff_t *diff, dns_difftuple_t **tuplep) {
	dns_difftuple_t *tuple = MOVE_OWNERSHIP(*tuplep);
	ISC_LIST_APPEND(diff->tuples, tuple, link);
	diff->size += 1;
}

void
dns_diff_append(dns_diff_t *diff, dns_difftuple_t **tuplep) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(tuplep != NULL && DNS_DIFFTUPLE_VALID(*tuplep));

	/* This is non-minimal append, drop the hashmap */
	index_drop(diff);

	dns__diff_append(diff, tuplep);
}

static void
dns__diff_prepend(dns_diff_t *diff, dns_difftuple_t **tuplep) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(tuplep != NULL && DNS_DIFFTUPLE_VALID(*tuplep));

	dns_difftuple_t *tuple = MOVE_OWNERSHIP(*tuplep);
	ISC_LIST_PREPEND(diff->tuples, tuple, link);
	diff->size += 1;
}

void
dns_diff_prepend(dns_diff_t *diff, dns_difftuple_t **tuplep) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(tuplep != NULL && DNS_DIFFTUPLE_VALID(*tuplep));

	/* This is non-minimal prepend, drop the hashmap */
	index_drop(diff);

	dns__diff_prepend(diff, tuplep);
}

static void
dns__diff_appendlist(dns_diff_t *dst, dns_diff_t *src) {
	ISC_LIST_APPENDLIST(dst->tuples, src->tuples, link);
	dst->size += src->size;
	src->size = 0;
	ENSURE(ISC_LIST_EMPTY(src->tuples));
}

void
dns_diff_appendlist(dns_diff_t *dst, dns_diff_t *src) {
	REQUIRE(DNS_DIFF_VALID(dst));
	REQUIRE(DNS_DIFF_VALID(src));
	REQUIRE(dst != src);

	/* This is non-minimal appendlist, drop the hashmap */
	index_drop(src);
	index_drop(dst);

	dns__diff_appendlist(dst, src);
}

void
dns_diff_unlink(dns_diff_t *diff, dns_difftuple_t *tuple) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(DNS_DIFFTUPLE_VALID(tuple));
	REQUIRE(diff->size > 0);

	ISC_LIST_UNLINK(diff->tuples, tuple, link);
	diff->size -= 1;

	index_delete(diff, tuple);
}

size_t
dns_diff_size(const dns_diff_t *diff) {
	REQUIRE(DNS_DIFF_VALID(diff));
	return diff->size;
}

void
dns_diff_appendminimal(dns_diff_t *diff, dns_difftuple_t **tuplep) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(tuplep != NULL && DNS_DIFFTUPLE_VALID(*tuplep));

	/*
	 * Look for an existing tuple with the same owner name,
	 * rdata, and TTL.   If we are doing an addition and find a
	 * deletion or vice versa, remove both the old and the
	 * new tuple since they cancel each other out (assuming
	 * that we never delete nonexistent data or add existing
	 * data).
	 *
	 * If we find an old update of the same kind as
	 * the one we are doing, there must be a programming
	 * error.  We report it but try to continue anyway.
	 */
	index_build(diff, false);
	index_add(diff, tuplep, true);
}

void
dns_diff_appendlistminimal(dns_diff_t *diff, dns_diff_t *source) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(DNS_DIFF_VALID(source));
	REQUIRE(diff != source);

	dns_difftuple_t *tuple = NULL, *next = NULL;

	index_drop(source);
	index_build(diff, true);

	ISC_LIST_FOREACH_SAFE(source->tuples, tuple, link, next) {
		ISC_LIST_UNLINK(source->tuples, tuple, link);

		dns_diff_appendminimal(diff, &tuple);
	}
	source->size = 0;
	ENSURE(ISC_LIST_EMPTY(source->tuples));
}

static void
getownercase(dns_rdataset_t *rdataset, dns_name_t *name) {
	if (dns_rdataset_isassociated(rdataset)) {
		dns_rdataset_getownercase(rdataset, name);
	}
}

static void
setownercase(dns_rdataset_t *rdataset, const dns_name_t *name) {
	if (dns_rdataset_isassociated(rdataset)) {
		dns_rdataset_setownercase(rdataset, name);
	}
}

static isc_result_t
update_rdataset(dns_db_t *db, dns_dbversion_t *ver, dns_name_t *name,
		dns_rdataset_t *rds, dns_diffop_t op) {
	isc_result_t result;
	unsigned int options;
	dns_rdataset_t ardataset;
	dns_dbnode_t *node = NULL;
	bool is_resign;

	dns_rdataset_init(&ardataset);

	is_resign = rds->type == dns_rdatatype_rrsig &&
		    (op == DNS_DIFFOP_DELRESIGN || op == DNS_DIFFOP_ADDRESIGN);

	if (rds->type != dns_rdatatype_nsec3 &&
	    rds->covers != dns_rdatatype_nsec3)
	{
		CHECK(dns_db_findnode(db, name, true, &node));
	} else {
		CHECK(dns_db_findnsec3node(db, name, true, &node));
	}

	switch (op) {
	case DNS_DIFFOP_ADD:
	case DNS_DIFFOP_ADDRESIGN:
		options = DNS_DBADD_MERGE | DNS_DBADD_EXACT |
			  DNS_DBADD_EXACTTTL;
		CHECK(dns_db_addrdataset(db, node, ver, 0, rds, options,
					 &ardataset));
		switch (result) {
		case ISC_R_SUCCESS:
		case DNS_R_UNCHANGED:
		case DNS_R_NXRRSET:
			setownercase(&ardataset, name);
			CHECK(result);
			break;
		default:
			CHECK(result);
			break;
		}
		break;
	case DNS_DIFFOP_DEL:
	case DNS_DIFFOP_DELRESIGN:
		options = DNS_DBSUB_EXACT | DNS_DBSUB_WANTOLD;
		result = dns_db_subtractrdataset(db, node, ver, rds, options,
						 &ardataset);
		switch (result) {
		case ISC_R_SUCCESS:
		case DNS_R_UNCHANGED:
		case DNS_R_NXRRSET:
			getownercase(&ardataset, name);
			CHECK(result);
			break;
		default:
			CHECK(result);
			break;
		}
		break;
	default:
		UNREACHABLE();
	}

	if (is_resign) {
		isc_stdtime_t resign;
		resign = dns_rdataset_minresign(&ardataset);
		dns_db_setsigningtime(db, &ardataset, resign);
	}

cleanup:
	if (node != NULL) {
		dns_db_detachnode(db, &node);
	}
	if (dns_rdataset_isassociated(&ardataset)) {
		dns_rdataset_disassociate(&ardataset);
	}
	return result;
}

isc_result_t
update_callback(void *arg, const dns_name_t *name, dns_rdataset_t *rds,
		dns_diffop_t op DNS__DB_FLARG) {
	dns_updatectx_t *ctx = arg;
	return update_rdataset(ctx->db, ctx->ver, (dns_name_t *)name, rds, op);
}

static const char *
optotext(dns_diffop_t op) {
	switch (op) {
	case DNS_DIFFOP_ADD:
		return "add";
	case DNS_DIFFOP_ADDRESIGN:
		return "add-resign";
	case DNS_DIFFOP_DEL:
		return "del";
	case DNS_DIFFOP_DELRESIGN:
		return "del-resign";
	default:
		return "unknown";
	}
}

static isc_result_t
diff_apply(const dns_diff_t *diff, dns_rdatacallbacks_t *callbacks) {
	dns_difftuple_t *t;
	isc_result_t result;
	char namebuf[DNS_NAME_FORMATSIZE];
	char typebuf[DNS_RDATATYPE_FORMATSIZE];
	char classbuf[DNS_RDATACLASS_FORMATSIZE];
	dns_updatectx_t *ctx;

	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(callbacks != NULL);
	REQUIRE(callbacks->update != NULL);

	ctx = callbacks->add_private;

	t = ISC_LIST_HEAD(diff->tuples);
	while (t != NULL) {
		dns_name_t *name;

		name = &t->name;
		/*
		 * Find the node.
		 * We create the node if it does not exist.
		 * This will cause an empty node to be created if the diff
		 * contains a deletion of an RR at a nonexistent name,
		 * but such diffs should never be created in the first
		 * place.
		 */

		while (t != NULL && dns_name_equal(&t->name, name)) {
			dns_rdatatype_t type, covers;
			dns_rdataclass_t rdclass;
			dns_diffop_t op;
			dns_rdatalist_t rdl;
			dns_rdataset_t rds;

			op = t->op;
			type = t->rdata.type;
			rdclass = t->rdata.rdclass;
			covers = rdata_covers(&t->rdata);

			/*
			 * Collect a contiguous set of updates with
			 * the same operation (add/delete) and RR type
			 * into a single rdatalist so that the
			 * database rrset merging/subtraction code
			 * can work more efficiently than if each
			 * RR were merged into / subtracted from
			 * the database separately.
			 *
			 * This is done by linking rdata structures from the
			 * diff into "rdatalist".  This uses the rdata link
			 * field, not the diff link field, so the structure
			 * of the diff itself is not affected.
			 */

			dns_rdatalist_init(&rdl);
			rdl.type = type;
			rdl.covers = covers;
			rdl.rdclass = t->rdata.rdclass;
			rdl.ttl = t->ttl;

			while (t != NULL && dns_name_equal(&t->name, name) &&
			       t->op == op && t->rdata.type == type &&
			       rdata_covers(&t->rdata) == covers)
			{
				/*
				 * Remember the add name for
				 * dns_rdataset_setownercase.
				 */
				name = &t->name;
				if (t->ttl != rdl.ttl && ctx->warn) {
					dns_name_format(name, namebuf,
							sizeof(namebuf));
					dns_rdatatype_format(t->rdata.type,
							     typebuf,
							     sizeof(typebuf));
					dns_rdataclass_format(t->rdata.rdclass,
							      classbuf,
							      sizeof(classbuf));
					isc_log_write(DIFF_COMMON_LOGARGS,
						      ISC_LOG_WARNING,
						      "'%s/%s/%s': TTL differs "
						      "in "
						      "rdataset, adjusting "
						      "%lu -> %lu",
						      namebuf, typebuf,
						      classbuf,
						      (unsigned long)t->ttl,
						      (unsigned long)rdl.ttl);
				}
				ISC_LIST_APPEND(rdl.rdata, &t->rdata, link);
				t = ISC_LIST_NEXT(t, link);
			}

			/*
			 * Convert the rdatalist into a rdataset.
			 */
			dns_rdataset_init(&rds);
			dns_rdatalist_tordataset(&rdl, &rds);
			rds.trust = dns_trust_ultimate;

			/*
			 * Merge the rdataset into the database.
			 */
			result = callbacks->update(callbacks->add_private, name,
						   &rds, op DNS__DB_FILELINE);

			switch (result) {
			case ISC_R_SUCCESS:
				/*
				 * OK.
				 */
				break;
			case DNS_R_UNCHANGED:
				/*
				 * This will not happen when executing a
				 * dynamic update, because that code will
				 * generate strictly minimal diffs.
				 * It may happen when receiving an IXFR
				 * from a server that is not as careful.
				 * Issue a warning and continue.
				 */
				if (ctx->warn) {
					dns_name_format(dns_db_origin(ctx->db),
							namebuf,
							sizeof(namebuf));
					dns_rdataclass_format(
						dns_db_class(ctx->db), classbuf,
						sizeof(classbuf));
					isc_log_write(DIFF_COMMON_LOGARGS,
						      ISC_LOG_WARNING,
						      "%s/%s: dns_diff_apply: "
						      "update with no effect",
						      namebuf, classbuf);
				}
				result = ISC_R_SUCCESS;
				break;
			case DNS_R_NXRRSET:
				/*
				 * OK.
				 */
				result = ISC_R_SUCCESS;
				break;
			case DNS_R_NOTEXACT:
				dns_name_format(name, namebuf, sizeof(namebuf));
				dns_rdatatype_format(type, typebuf,
						     sizeof(typebuf));
				dns_rdataclass_format(rdclass, classbuf,
						      sizeof(classbuf));
				isc_log_write(DIFF_COMMON_LOGARGS,
					      ISC_LOG_ERROR,
					      "dns_diff_apply: %s/%s/%s: %s "
					      "%s",
					      namebuf, typebuf, classbuf,
					      optotext(op),
					      isc_result_totext(result));
				break;
			default:
				break;
			}

			CHECK(result);
		}
	}
	return ISC_R_SUCCESS;

cleanup:
	return result;
}

isc_result_t
dns_diff_apply(const dns_diff_t *diff, dns_db_t *db, dns_dbversion_t *ver) {
	dns_updatectx_t ctx = { .db = db, .ver = ver, .warn = true };
	dns_rdatacallbacks_t callbacks;
	dns_rdatacallbacks_init(&callbacks);
	callbacks.update = update_callback;
	callbacks.add_private = &ctx;
	return diff_apply(diff, &callbacks);
}

isc_result_t
dns_diff_applysilently(const dns_diff_t *diff, dns_db_t *db,
		       dns_dbversion_t *ver) {
	dns_updatectx_t ctx = { .db = db, .ver = ver, .warn = false };
	dns_rdatacallbacks_t callbacks;
	dns_rdatacallbacks_init(&callbacks);
	callbacks.update = update_callback;
	callbacks.add_private = &ctx;
	return diff_apply(diff, &callbacks);
}

isc_result_t
dns_diff_apply_with_callbacks(const dns_diff_t *diff,
			      dns_rdatacallbacks_t *callbacks) {
	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(callbacks != NULL);
	REQUIRE(callbacks->update != NULL);

	return diff_apply(diff, callbacks);
}

/* XXX this duplicates lots of code in diff_apply(). */

isc_result_t
dns_diff_load(const dns_diff_t *diff, dns_rdatacallbacks_t *callbacks) {
	dns_difftuple_t *t;
	isc_result_t result;

	REQUIRE(DNS_DIFF_VALID(diff));

	if (callbacks->setup != NULL) {
		callbacks->setup(callbacks->add_private);
	}

	t = ISC_LIST_HEAD(diff->tuples);
	while (t != NULL) {
		dns_name_t *name;

		name = &t->name;
		while (t != NULL && dns_name_caseequal(&t->name, name)) {
			dns_rdatatype_t type, covers;
			dns_diffop_t op;
			dns_rdatalist_t rdl;
			dns_rdataset_t rds;

			op = t->op;
			type = t->rdata.type;
			covers = rdata_covers(&t->rdata);

			dns_rdatalist_init(&rdl);
			rdl.type = type;
			rdl.covers = covers;
			rdl.rdclass = t->rdata.rdclass;
			rdl.ttl = t->ttl;

			while (t != NULL &&
			       dns_name_caseequal(&t->name, name) &&
			       t->op == op && t->rdata.type == type &&
			       rdata_covers(&t->rdata) == covers)
			{
				ISC_LIST_APPEND(rdl.rdata, &t->rdata, link);
				t = ISC_LIST_NEXT(t, link);
			}

			/*
			 * Convert the rdatalist into a rdataset.
			 */
			dns_rdataset_init(&rds);
			dns_rdatalist_tordataset(&rdl, &rds);
			rds.trust = dns_trust_ultimate;

			INSIST(op == DNS_DIFFOP_ADD);
			result = callbacks->update(
				callbacks->add_private, name, &rds,
				DNS_DIFFOP_ADD DNS__DB_FILELINE);
			if (result == DNS_R_UNCHANGED) {
				isc_log_write(DIFF_COMMON_LOGARGS,
					      ISC_LOG_WARNING,
					      "dns_diff_load: "
					      "update with no effect");
			} else if (result == ISC_R_SUCCESS ||
				   result == DNS_R_NXRRSET)
			{
				/*
				 * OK.
				 */
			} else {
				CHECK(result);
			}
		}
	}
	result = ISC_R_SUCCESS;

cleanup:
	if (callbacks->commit != NULL) {
		callbacks->commit(callbacks->add_private);
	}
	return result;
}

/*
 * XXX uses qsort(); a merge sort would be more natural for lists,
 * and perhaps safer wrt thread stack overflow.
 */
isc_result_t
dns_diff_sort(dns_diff_t *diff, dns_diff_compare_func *compare) {
	unsigned int length = 0;
	unsigned int i;
	dns_difftuple_t **v;
	dns_difftuple_t *p;
	REQUIRE(DNS_DIFF_VALID(diff));

	for (p = ISC_LIST_HEAD(diff->tuples); p != NULL;
	     p = ISC_LIST_NEXT(p, link))
	{
		length++;
	}
	if (length == 0) {
		return ISC_R_SUCCESS;
	}
	v = isc_mem_cget(diff->mctx, length, sizeof(dns_difftuple_t *));
	for (i = 0; i < length; i++) {
		p = ISC_LIST_HEAD(diff->tuples);
		v[i] = p;
		ISC_LIST_UNLINK(diff->tuples, p, link);
	}
	INSIST(ISC_LIST_HEAD(diff->tuples) == NULL);
	qsort(v, length, sizeof(v[0]), compare);
	for (i = 0; i < length; i++) {
		ISC_LIST_APPEND(diff->tuples, v[i], link);
	}
	isc_mem_cput(diff->mctx, v, length, sizeof(dns_difftuple_t *));
	return ISC_R_SUCCESS;
}

/*
 * Create an rdataset containing the single RR of the given
 * tuple.  The caller must allocate the rdata, rdataset and
 * an rdatalist structure for it to refer to.
 */

static void
diff_tuple_tordataset(dns_difftuple_t *t, dns_rdata_t *rdata,
		      dns_rdatalist_t *rdl, dns_rdataset_t *rds) {
	REQUIRE(DNS_DIFFTUPLE_VALID(t));
	REQUIRE(rdl != NULL);
	REQUIRE(rds != NULL);

	dns_rdatalist_init(rdl);
	rdl->type = t->rdata.type;
	rdl->rdclass = t->rdata.rdclass;
	rdl->ttl = t->ttl;
	dns_rdataset_init(rds);
	ISC_LINK_INIT(rdata, link);
	dns_rdata_clone(&t->rdata, rdata);
	ISC_LIST_APPEND(rdl->rdata, rdata, link);
	dns_rdatalist_tordataset(rdl, rds);
}

isc_result_t
dns_diff_print(const dns_diff_t *diff, FILE *file) {
	isc_result_t result;
	dns_difftuple_t *t;
	char *mem = NULL;
	unsigned int size = 2048;
	const char *op = NULL;

	REQUIRE(DNS_DIFF_VALID(diff));

	int required_log_level = ISC_LOG_DEBUG(7);

	/*
	 * Logging requires allocating a buffer and some costly translation to
	 * text. Avoid it if possible.
	 */
	if (isc_log_wouldlog(dns_lctx, required_log_level) || file != NULL) {
		mem = isc_mem_get(diff->mctx, size);

		for (t = ISC_LIST_HEAD(diff->tuples); t != NULL;
		     t = ISC_LIST_NEXT(t, link))
		{
			isc_buffer_t buf;
			isc_region_t r;

			dns_rdatalist_t rdl;
			dns_rdataset_t rds;
			dns_rdata_t rd = DNS_RDATA_INIT;

			diff_tuple_tordataset(t, &rd, &rdl, &rds);
		again:
			isc_buffer_init(&buf, mem, size);
			result = dns_rdataset_totext(&rds, &t->name, false,
						     false, &buf);

			if (result == ISC_R_NOSPACE) {
				isc_mem_put(diff->mctx, mem, size);
				size += 1024;
				mem = isc_mem_get(diff->mctx, size);
				goto again;
			}

			if (result != ISC_R_SUCCESS) {
				goto cleanup;
			}
			/*
			 * Get rid of final newline.
			 */
			INSIST(buf.used >= 1 &&
			       ((char *)buf.base)[buf.used - 1] == '\n');
			buf.used--;

			isc_buffer_usedregion(&buf, &r);
			switch (t->op) {
			case DNS_DIFFOP_EXISTS:
				op = "exists";
				break;
			case DNS_DIFFOP_ADD:
				op = "add";
				break;
			case DNS_DIFFOP_DEL:
				op = "del";
				break;
			case DNS_DIFFOP_ADDRESIGN:
				op = "add re-sign";
				break;
			case DNS_DIFFOP_DELRESIGN:
				op = "del re-sign";
				break;
			}
			if (file != NULL) {
				fprintf(file, "%s %.*s\n", op, (int)r.length,
					(char *)r.base);
			} else {
				isc_log_write(DIFF_COMMON_LOGARGS,
					      required_log_level, "%s %.*s", op,
					      (int)r.length, (char *)r.base);
			}
		}
	}
	result = ISC_R_SUCCESS;
cleanup:
	if (mem != NULL) {
		isc_mem_put(diff->mctx, mem, size);
	}
	return result;
}

isc_result_t
dns_diff_applytuple(dns_difftuple_t **tuplep, dns_db_t *db,
		    dns_dbversion_t *ver, dns_diff_t *diff) {
	dns_diff_t temp_diff;
	isc_result_t result;

	REQUIRE(DNS_DIFF_VALID(diff));
	REQUIRE(tuplep != NULL && DNS_DIFFTUPLE_VALID(*tuplep));
	dns_difftuple_t *tuple = MOVE_OWNERSHIP(*tuplep);

	/*
	 * Create a singleton diff.
	 */
	dns_diff_init(diff->mctx, &temp_diff);
	dns_diff_append(&temp_diff, &tuple);

	/*
	 * Apply it to the database.
	 */
	result = dns_diff_apply(&temp_diff, db, ver);

	/*
	 * Retrieve the tuple from the 'temp_diff' so we can
	 * add it to 'diff' on success or free it.
	 */
	tuple = ISC_LIST_HEAD(temp_diff.tuples);
	dns_diff_unlink(&temp_diff, tuple);

	/*
	 * This should be a no-op.
	 */
	dns_diff_clear(&temp_diff);

	if (result != ISC_R_SUCCESS) {
		dns_difftuple_free(&tuple);
		return result;
	}

	/*
	 * Merge it into the current pending journal entry.
	 */
	dns_diff_appendminimal(diff, &tuple);

	return ISC_R_SUCCESS;
}
