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

/*! \file */

#include <stdbool.h>
#include <stdint.h>

#include <isc/buffer.h>
#include <isc/netaddr.h>
#include <isc/types.h>

#include <dns/ecs.h>
#include <dns/rdataset.h>
#include <dns/resolver.h>
#include <dns/rpz.h>
#include <dns/types.h>

#include <ns/types.h>

/*% nameserver database version structure */
typedef struct ns_dbversion {
	dns_db_t	*db;
	dns_dbversion_t *version;
	bool		 acl_checked;
	bool		 queryok;
	ISC_LINK(struct ns_dbversion) link;
} ns_dbversion_t;

/* DB lookup options */
typedef struct dns_getdb_options {
	bool noexact	: 1;
	bool nolog	: 1;
	bool partial	: 1;
	bool ignoreacl	: 1;
	bool stalefirst : 1;
} dns_getdb_options_t;

#define NS_QUERY_AUTHDB_UNSET ((uintptr_t)0)
#define NS_QUERY_AUTHDB_NONE  UINTPTR_MAX

/*%
 * recursion type; various features can initiate recursion and this enum value
 * allows common code paths to differentiate between them
 */
typedef enum {
	RECTYPE_NORMAL,
	RECTYPE_PREFETCH,
	RECTYPE_RPZ,
	RECTYPE_STALE_REFRESH,
	RECTYPE_HOOK,
	RECTYPE_COUNT,
} ns_query_rectype_t;

/*%
 * Helper macros for accessing isc_nmhandle_t pointers for a specific recursion
 * a given client is associated with.
 */
#define HANDLE_RECTYPE_NORMAL(client) \
	((client)->query.recursions[RECTYPE_NORMAL].handle)
#define HANDLE_RECTYPE_PREFETCH(client) \
	((client)->query.recursions[RECTYPE_PREFETCH].handle)
#define HANDLE_RECTYPE_RPZ(client) \
	((client)->query.recursions[RECTYPE_RPZ].handle)
#define HANDLE_RECTYPE_STALE_REFRESH(client) \
	((client)->query.recursions[RECTYPE_STALE_REFRESH].handle)
#define HANDLE_RECTYPE_HOOK(client) \
	((client)->query.recursions[RECTYPE_HOOK].handle)

/*%
 * Helper macros for accessing dns_fetch_t pointers for a specific recursion a
 * given client is associated with.
 */
#define FETCH_RECTYPE_NORMAL(client) \
	((client)->query.recursions[RECTYPE_NORMAL].fetch)
#define FETCH_RECTYPE_PREFETCH(client) \
	((client)->query.recursions[RECTYPE_PREFETCH].fetch)
#define FETCH_RECTYPE_RPZ(client) \
	((client)->query.recursions[RECTYPE_RPZ].fetch)
#define FETCH_RECTYPE_STALE_REFRESH(client) \
	((client)->query.recursions[RECTYPE_STALE_REFRESH].fetch)
#define FETCH_RECTYPE_HOOK(client) \
	((client)->query.recursions[RECTYPE_HOOK].fetch)

/*% nameserver query structure */
struct ns_query {
	union {
		uint8_t attrs[4];
		struct {
			bool recursionok     : 1;
			bool cacheok	     : 1;
			bool partialanswer   : 1;
			bool namebufused     : 1;
			bool recursing	     : 1;
			bool queryokvalid    : 1;
			bool queryok	     : 1;
			bool wantrecursion   : 1;
			bool secure	     : 1;
			bool noauthority     : 1;
			bool noadditional    : 1;
			bool cacheaclokvalid : 1;
			bool cacheaclok	     : 1;
			bool dns64	     : 1;
			bool dns64exclude    : 1;
			bool rrl_checked     : 1;
			bool is_redirect     : 1;
			bool answered	     : 1;
			bool havesubnet	     : 1;
		};
	};

	unsigned int	  restarts;
	isc_counter_t	 *qc;
	bool		  timerset;
	dns_linkedname_t *qname;
	dns_linkedname_t *origqname;
	dns_rdatatype_t	  qtype;
	unsigned int	  dboptions;
	unsigned int	  fetchoptions;
	dns_ecs_t subnet; /* Of the last cache lookup, if 'havesubnet' */
	dns_db_t *gluedb;
	uintptr_t authdb_id; /* Database identity; not an attached reference. */
	dns_zone_t	*authzone;
	bool		 isreferral;
	isc_mutex_t	 fetchlock;
	ns_hookasync_t	*hookasyncctx;
	dns_rpz_st_t	*rpz_st;
	isc_bufferlist_t namebufs;
	ISC_LIST(ns_dbversion_t) activeversions;
	ISC_LIST(ns_dbversion_t) freeversions;
	dns_rdataset_t *dns64_aaaa;
	dns_rdataset_t *dns64_sigaaaa;
	bool	       *dns64_aaaaok;
	unsigned int	dns64_aaaaoklen;
	unsigned int	dns64_options;
	unsigned int	dns64_ttl;

	struct {
		dns_db_t       *db;
		dns_zone_t     *zone;
		dns_rdatatype_t qtype;
		dns_name_t     *fname;
		dns_fixedname_t fixed;
		dns_fixedname_t foundname;
		isc_result_t	result;
		dns_rdataset_t *rdataset;
		dns_rdataset_t *sigrdataset;
		bool		authoritative;
		bool		is_zone;
	} redirect;

	struct {
		isc_nmhandle_t *handle;
		dns_fetch_t    *fetch;
	} recursions[RECTYPE_COUNT];

	dns_keytag_t root_key_sentinel_keyid;
	bool	     root_key_sentinel_is_ta;
	bool	     root_key_sentinel_not_ta;
};

STATIC_ASSERT(offsetof(ns_query_t, attrs) +
			      sizeof(((struct ns_query *)0)->attrs) ==
		      offsetof(struct ns_query, restarts),
	      "ns_query.attrs[] must cover the flags bitfield");

typedef struct query_ctx query_ctx_t;

/* query context structure */
struct query_ctx {
	isc_buffer_t	 *dbuf;	     /* name buffer */
	dns_linkedname_t *fname;     /* found name from DB lookup */
	dns_linkedname_t *tname;     /* temporary name, used
				      * when processing ANY
				      * queries */
	dns_rdataset_t *rdataset;    /* found rdataset */
	dns_rdataset_t *sigrdataset; /* found sigrdataset */
	dns_rdataset_t *noqname;     /* rdataset needing
				      * NOQNAME proof */
	dns_rdatatype_t qtype;
	dns_rdatatype_t type;

	dns_getdb_options_t options; /* DB lookup options */

	bool redirected; /* nxdomain redirected? */
	bool is_zone;	 /* is DB a zone DB? */
	bool is_staticstub_zone;
	bool resuming; /* resumed from recursion? */
	bool dns64, dns64_exclude, rpz;
	bool authoritative;		  /* authoritative query? */
	bool want_restart;		  /* CNAME chain or other
					   * restart needed */
	bool		nxrewrite;	  /* negative answer from RPZ */
	bool		findcoveringnsec; /* lookup covering NSEC */
	bool		answer_has_ns;	  /* NS is in answer */
	dns_fixedname_t dsname;		  /* name needing DS */
	dns_fixedname_t foundname;	  /* DB owner from lookup */

	ns_client_t *client; /* client object */
	bool	     async;  /* asynchronous hook running */

	dns_fetchresponse_t *fresp; /* recursion response */

	dns_db_t	*db;	  /* zone or cache database */
	dns_dbversion_t *version; /* DB version */

	dns_db_t	 *zdb;	  /* zone DB values, saved */
	dns_linkedname_t *zfname; /* for a better answer */
	dns_fixedname_t	  zfoundname;
	dns_dbversion_t	 *zversion;
	dns_rdataset_t	 *zrdataset;
	dns_rdataset_t	 *zsigrdataset;

	dns_rpz_st_t *rpz_st; /* RPZ state */
	dns_zone_t   *zone;   /* zone to search */

	dns_view_t *view; /* client view */

	void *zhooks; /* zone hook table */

	isc_result_t result; /* query result */
	int	     line;   /* line to report error */
};

typedef isc_result_t (*ns_query_starthookasync_t)(query_ctx_t *qctx,
						  isc_mem_t *mctx, void *arg,
						  isc_loop_t *loop,
						  isc_job_cb cb, void *evarg,
						  ns_hookasync_t **ctxp);

/*
 * The following functions are expected to be used only within query.c
 * and query modules.
 */

isc_result_t
ns_query_done(query_ctx_t *qctx);
/*%<
 * Finalize this phase of the query process:
 *
 * - Clean up.
 * - If we have an answer ready (positive or negative), send it.
 * - If we need to restart for a chaining query, call ns__query_start() again.
 * - If we've started recursion, then just clean up; things will be
 *   restarted via fetch_callback()/query_resume().
 */

isc_result_t
ns_query_recurse(ns_client_t *client, dns_rdatatype_t qtype, dns_name_t *qname,
		 bool resuming);
/*%<
 * Prepare client for recursion, then create a resolver fetch, with
 * the event callback set to fetch_callback(). Afterward we terminate
 * this phase of the query, and resume with a new query context when
 * recursion completes.
 */

void
ns_query_setecs(ns_client_t *client, dns_db_t *db, const dns_name_t *name,
		dns_rdatatype_t type, dns_clientinfo_t *ci);
/*%<
 * Give 'ci' the client subnet (RFC 7871) for a lookup of 'name' and
 * 'type' in 'db' for 'client'.
 *
 * A zone database can choose its answer by the client subnet option of
 * the query.  The cache keeps answers for the subnets that the resolver
 * sent to the authoritative servers, so it gets the subnet that a fetch
 * for this client, 'name' and 'type' uses.
 */

void
ns_query_setscope(ns_client_t *client, uint8_t scope);
/*%<
 * Tell a client that gave its subnet for which prefix of that subnet the
 * answer is valid.  'scope' is the scope prefix length that a cache
 * lookup or a fetch for this client returned; 0xff is that of a lookup
 * that found no answer for a client subnet, and changes nothing.
 *
 * An answer of more than one part, as a CNAME chain is, is valid for the
 * longest prefix of its parts, so call this for each part.
 */

isc_result_t
ns_query_hookasync(query_ctx_t *qctx, ns_query_starthookasync_t runasync,
		   void *arg);
/*%<
 * Prepare the client for an asynchronous hook action, then call the
 * specified 'runasync' function to start an asynchronous process running
 * in the background.  This function works similarly to ns_query_recurse(),
 * but is expected to be called from a query hook action to support
 * asynchronous event handling in a hook. A typical use case would be for
 * a plugin to initiate recursion, but it may also be used to carry out
 * other time-consuming tasks without blocking the caller or the worker
 * thread.
 *
 * The calling plugin action must pass 'qctx' as passed from the query
 * module.
 *
 * Once a plugin action calls this function, the ownership of 'qctx' is
 * essentially transferred to the query module. Regardless of the return
 * value of this function, the hook must not use 'qctx' anymore.
 *
 * This function must not be called after ns_query_recurse() is called,
 * until the fetch is completed, as it needs resources that
 * ns_query_recurse() would also use.
 *
 * See hooks.h for details about how 'runasync' is supposed to work, and
 * other aspects of hook-triggered asynchronous event handling.
 */

void
ns_query_init(ns_client_t *client);

void
ns_query_free(ns_client_t *client);

void
ns_query_start(ns_client_t *client, isc_nmhandle_t *handle);

void
ns_query_cancel(ns_client_t *client);

/*
 * The following functions are expected to be used only within query.c
 * and query modules.
 */

isc_result_t
ns__query_sfcache(query_ctx_t *qctx);
/*%<
 * (Must not be used outside this module and its associated unit tests.)
 */

isc_result_t
ns__query_start(query_ctx_t *qctx);
/*%<
 * (Must not be used outside this module and its associated unit tests.)
 */
