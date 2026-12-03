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

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>

#include <isc/ascii.h>
#include <isc/async.h>
#include <isc/atomic.h>
#include <isc/counter.h>
#include <isc/hash.h>
#include <isc/hashmap.h>
#include <isc/hex.h>
#include <isc/histo.h>
#include <isc/list.h>
#include <isc/log.h>
#include <isc/loop.h>
#include <isc/mutex.h>
#include <isc/random.h>
#include <isc/refcount.h>
#include <isc/result.h>
#include <isc/rwlock.h>
#include <isc/siphash.h>
#include <isc/stats.h>
#include <isc/string.h>
#include <isc/tid.h>
#include <isc/time.h>
#include <isc/timer.h>
#include <isc/urcu.h>
#include <isc/util.h>

#include <dns/acl.h>
#include <dns/adb.h>
#include <dns/cache.h>
#include <dns/db.h>
#include <dns/deleg.h>
#include <dns/dispatch.h>
#include <dns/dns64.h>
#include <dns/dnstap.h>
#include <dns/ds.h>
#include <dns/ecs.h>
#include <dns/ede.h>
#include <dns/edns.h>
#include <dns/forward.h>
#include <dns/keytable.h>
#include <dns/message.h>
#include <dns/name.h>
#include <dns/nametree.h>
#include <dns/ncache.h>
#include <dns/nsec.h>
#include <dns/nsec3.h>
#include <dns/opcode.h>
#include <dns/peer.h>
#include <dns/rcode.h>
#include <dns/rdata.h>
#include <dns/rdataclass.h>
#include <dns/rdatalist.h>
#include <dns/rdataset.h>
#include <dns/rdatastruct.h>
#include <dns/rdatatype.h>
#include <dns/resolver.h>
#include <dns/rootns.h>
#include <dns/stats.h>
#include <dns/tsig.h>
#include <dns/types.h>
#include <dns/validator.h>
#include <dns/view.h>
#include <dns/zone.h>
#include <dns/zoneproperties.h>

#include "probes-dns.h"

#ifdef WANT_QUERYTRACE
#define RTRACE(m)                                                       \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, \
		      ISC_LOG_DEBUG(3), "res %p: %s", res, (m))
#define RRTRACE(r, m)                                                   \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, \
		      ISC_LOG_DEBUG(3), "res %p: %s", (r), (m))
#define FCTXTRACE(m)                                                         \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,      \
		      ISC_LOG_DEBUG(3), "fctx %p(%s): %s", fctx, fctx->info, \
		      (m))
#define FCTXTRACE2(m1, m2)                                              \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, \
		      ISC_LOG_DEBUG(3), "fctx %p(%s): %s %s", fctx,     \
		      fctx->info, (m1), (m2))
#define FCTXTRACE3(m, res)                                                    \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,       \
		      ISC_LOG_DEBUG(3), "fctx %p(%s): [result: %s] %s", fctx, \
		      fctx->info, isc_result_totext(res), (m))
#define FCTXTRACE4(m1, m2, res)                                            \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,    \
		      ISC_LOG_DEBUG(3), "fctx %p(%s): [result: %s] %s %s", \
		      fctx, fctx->info, isc_result_totext(res), (m1), (m2))
#define FCTXTRACE5(m1, m2, v)                                           \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, \
		      ISC_LOG_DEBUG(3), "fctx %p(%s): %s %s%zu", fctx,  \
		      fctx->info, (m1), (m2), (v))
#define FCTXTRACEN(m1, name, res)                                    \
	do {                                                         \
		if (isc_log_wouldlog(ISC_LOG_DEBUG(3))) {            \
			char dbuf[DNS_NAME_FORMATSIZE];              \
			dns_name_format((name), dbuf, sizeof(dbuf)); \
			FCTXTRACE4((m1), dbuf, (res));               \
		}                                                    \
	} while (0)
#define FTRACE(m)                                                            \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,      \
		      ISC_LOG_DEBUG(3), "fetch %p (fctx %p(%s)): %s", fetch, \
		      fetch->private, fetch->private->info, (m))
#define QTRACE(m)                                                        \
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,  \
		      ISC_LOG_DEBUG(3), "resquery %p (fctx %p(%s)): %s", \
		      query, query->fctx, query->fctx->info, (m))
#else /* ifdef WANT_QUERYTRACE */
#define RTRACE(m)          \
	do {               \
		UNUSED(m); \
	} while (0)
#define RRTRACE(r, m)      \
	do {               \
		UNUSED(r); \
		UNUSED(m); \
	} while (0)
#define FCTXTRACE(m)          \
	do {                  \
		UNUSED(fctx); \
		UNUSED(m);    \
	} while (0)
#define FCTXTRACE2(m1, m2)    \
	do {                  \
		UNUSED(fctx); \
		UNUSED(m1);   \
		UNUSED(m2);   \
	} while (0)
#define FCTXTRACE3(m1, res)   \
	do {                  \
		UNUSED(fctx); \
		UNUSED(m1);   \
		UNUSED(res);  \
	} while (0)
#define FCTXTRACE4(m1, m2, res) \
	do {                    \
		UNUSED(fctx);   \
		UNUSED(m1);     \
		UNUSED(m2);     \
		UNUSED(res);    \
	} while (0)
#define FCTXTRACE5(m1, m2, v) \
	do {                  \
		UNUSED(fctx); \
		UNUSED(m1);   \
		UNUSED(m2);   \
		UNUSED(v);    \
	} while (0)
#define FCTXTRACEN(m1, name, res) FCTXTRACE4(m1, name, res)
#define FTRACE(m)          \
	do {               \
		UNUSED(m); \
	} while (0)
#define QTRACE(m)          \
	do {               \
		UNUSED(m); \
	} while (0)
#endif /* WANT_QUERYTRACE */

/*
 * The maximum time we will wait for a single query.
 */
#define MAX_SINGLE_QUERY_TIMEOUT    9000U
#define MAX_SINGLE_QUERY_TIMEOUT_US (MAX_SINGLE_QUERY_TIMEOUT * US_PER_MS)

/*
 * The default maximum number of validations and validation failures per-fetch
 */
#ifndef DEFAULT_MAX_VALIDATIONS
#define DEFAULT_MAX_VALIDATIONS 16
#endif
#ifndef DEFAULT_MAX_VALIDATION_FAILURES
#define DEFAULT_MAX_VALIDATION_FAILURES 1
#endif

/*
 * A minimum sane timeout value for the whole query to live when e.g. talking to
 * a backend server and a quick timeout is preferred by the user.
 *
 * IMPORTANT: if changing this value, note there is a documented behavior when
 * values of 'resolver-query-timeout' less than or equal to 300 are treated as
 * seconds and converted to milliseconds before applying the limits, that's
 * why the value of 301 was chosen as the absolute minimum in order to not break
 * backward compatibility.
 */
#define MINIMUM_QUERY_TIMEOUT 301U

/*
 * The default time in seconds for the whole query to live.
 * We want to allow an individual query time to complete / timeout.
 */
#ifndef DEFAULT_QUERY_TIMEOUT
#define DEFAULT_QUERY_TIMEOUT (MAX_SINGLE_QUERY_TIMEOUT + 1000U)
#endif /* ifndef DEFAULT_QUERY_TIMEOUT */

/*
 * The maximum time in seconds for the whole query to live.
 *
 * Note: if increased, DNS_RTTHISTO_MAX should also be updated.
 */
#ifndef MAXIMUM_QUERY_TIMEOUT
#define MAXIMUM_QUERY_TIMEOUT 30000
#endif /* ifndef MAXIMUM_QUERY_TIMEOUT */

/* The default maximum number of recursions to follow before giving up. */
#ifndef DEFAULT_RECURSION_DEPTH
#define DEFAULT_RECURSION_DEPTH 7
#endif /* ifndef DEFAULT_RECURSION_DEPTH */

/* The default maximum number of iterative queries to allow before giving up. */
#ifndef DEFAULT_MAX_QUERIES
#define DEFAULT_MAX_QUERIES 50
#endif /* ifndef DEFAULT_MAX_QUERIES */

/*
 * Cap on the number of glue addresses cached per NS owner in a referral
 * delegation set.  The resolver itself will only ever try a handful of
 * addresses per NS, so accepting more from a referral is wasted memory.
 */
#define DELEG_MAX_GLUES_PER_NS 20

/* Hash table for zone counters */
#ifndef RES_DOMAIN_HASH_BITS
#define RES_DOMAIN_HASH_BITS 12
#endif /* ifndef RES_DOMAIN_HASH_BITS */

#define RES_DOMAIN_HASH_SIZE (1 << RES_DOMAIN_HASH_BITS)

/*%
 * Maximum EDNS0 input packet size.
 */
#define RECV_BUFFER_SIZE 4096 /* XXXRTH  Constant. */

/*%
 * This defines the maximum number of timeouts we will permit before we
 * disable EDNS0 on the query.
 */
#define MAX_EDNS0_TIMEOUTS 3

typedef struct fetchctx fetchctx_t;

typedef struct query {
	/* Locked by loop event serialization. */
	unsigned int magic;
	isc_refcount_t references;
	fetchctx_t *fctx;
	dns_message_t *rmessage;
	dns_dispatch_t *dispatch;
	dns_adbaddrinfo_t *addrinfo;
	isc_time_t start;
	dns_messageid_t id;
	dns_dispentry_t *dispentry;
	ISC_LINK(struct query) link;
	isc_buffer_t buffer;
	isc_buffer_t *tsig;
	dns_tsigkey_t *tsigkey;
	int ednsversion;
	unsigned int options;
	unsigned int attributes;
	unsigned int udpsize;
	bool ignoreecs;	    /* 'ignore-ecs-opt' is set for the server */
	bool haveecs;	    /* the response has a client subnet option */
	dns_ecs_t replyecs; /* the option of the response */
	unsigned char data[512];
} resquery_t;

#if DNS_RESOLVER_TRACE
#define resquery_ref(ptr)   resquery__ref(ptr, __func__, __FILE__, __LINE__)
#define resquery_unref(ptr) resquery__unref(ptr, __func__, __FILE__, __LINE__)
#define resquery_attach(ptr, ptrp) \
	resquery__attach(ptr, ptrp, __func__, __FILE__, __LINE__)
#define resquery_detach(ptrp) \
	resquery__detach(ptrp, __func__, __FILE__, __LINE__)
ISC_REFCOUNT_TRACE_DECL(resquery);
#else
ISC_REFCOUNT_DECL(resquery);
#endif

struct tried {
	isc_sockaddr_t addr;
	unsigned int count;
	ISC_LINK(struct tried) link;
};

#define QUERY_MAGIC	   ISC_MAGIC('Q', '!', '!', '!')
#define VALID_QUERY(query) ISC_MAGIC_VALID(query, QUERY_MAGIC)

#define RESQUERY_ATTR_CANCELED 0x02

#define RESQUERY_CONNECTING(q) ((q)->connects > 0)
#define RESQUERY_CANCELED(q)   (((q)->attributes & RESQUERY_ATTR_CANCELED) != 0)
#define RESQUERY_SENDING(q)    ((q)->sends > 0)

typedef enum {
	fetchstate_active,
	fetchstate_done /*%< Fetch completion events posted. */
} fetchstate_t;

typedef enum {
	badns_unreachable = 0,
	badns_response,
	badns_validation,
	badns_forwarder,
} badnstype_t;

#define FCTXCOUNT_MAGIC		 ISC_MAGIC('F', 'C', 'n', 't')
#define VALID_FCTXCOUNT(counter) ISC_MAGIC_VALID(counter, FCTXCOUNT_MAGIC)

typedef struct fctxcount fctxcount_t;
struct fctxcount {
	unsigned int magic;
	isc_mem_t *mctx;
	isc_mutex_t lock;
	dns_fixedname_t dfname;
	dns_name_t *domain;
	uint_fast32_t count;
	uint_fast32_t allowed;
	uint_fast32_t dropped;
	isc_stdtime_t logged;
};

struct fetchctx {
	/*% Not locked. */
	unsigned int magic;
	dns_resolver_t *res;
	dns_fixedname_t fname;
	dns_name_t *name;
	dns_rdatatype_t type;
	unsigned int options;
	dns_ecs_t ecs; /* client subnet; the scope is that of the answer */
	fctxcount_t *counter;
	char *info;
	isc_mem_t *mctx;
	isc_stdtime_t now;

	isc_loop_t *loop;
	isc_tid_t tid;

	dns_edectx_t edectx;

	/* Atomic */
	struct urcu_ref ref;

	/*% Locked by lock. */
	isc_mutex_t lock;
	fetchstate_t state;
	bool spilled;
	uint_fast32_t allowed;
	uint_fast32_t dropped;
	ISC_LIST(dns_fetchresponse_t) resps;

	/*% Locked by loop event serialization. */
	dns_fixedname_t dfname;
	dns_name_t *domain;
	dns_delegset_t *delegset;
	atomic_uint_fast32_t attributes;
	isc_timer_t *timer;
	isc_time_t expires;
	isc_interval_t interval;
	dns_message_t *qmessage;
	ISC_LIST(resquery_t) queries;
	dns_adbfindlist_t finds;
	/*
	 * This is a state to keep track of the latest upstream server which is
	 * being queried. See `nextaddress()`.
	 *
	 * `addrinfo` is basically a copy of `foundaddrinfo` but came from the
	 * response of the query, so fields like the SRTT/timing might have been
	 * altered. So it might be possible (?) to wrap those two in an union
	 * for clarity (and memory saving).
	 */
	dns_adbaddrinfo_t *foundaddrinfo;
	/*
	 * altfinds are names and/or addresses of dual stack servers that
	 * should be used when iterative resolution to a server is not
	 * possible because the address family of that server is not usable.
	 */
	dns_adbfindlist_t altfinds;
	dns_adbfind_t *altfind;
	dns_adbaddrinfolist_t forwaddrs;
	dns_adbaddrinfolist_t altaddrs;
	dns_forwarderlist_t forwarders;
	dns_fwdpolicy_t fwdpolicy;
	isc_sockaddrlist_t bad;
	ISC_LIST(struct tried) edns;
	ISC_LIST(dns_validator_t) validators;
	dns_db_t *cache;
	dns_adb_t *adb;
	dns_dispatchmgr_t *dispatchmgr;
	bool ns_ttl_ok;
	uint32_t ns_ttl;
	isc_counter_t *qc;
	isc_counter_t *gqc;
	bool minimized;
	dns_fixedname_t fwdfname;
	dns_name_t *fwdname;
	bool forwarding;

	/*%
	 * These hold state information regarding QNAME minimization.
	 */
	unsigned int qmin_labels;
	isc_result_t qmin_warning;
	bool force_qmin_warning;
	bool ip6arpaskip;
	dns_rdatatype_t qmintype;
	dns_fetch_t *qminfetch;

	/*%
	 * These are results from the query that need to be copied to the
	 * response objects (dns_fetchresponse_t).
	 */
	isc_result_t resp_result;
	dns_dbnode_t *resp_node;

	/*%
	 * These are used both during the QNAME minimization process, and
	 * also to store final query results to be copied into the fetch
	 * response.  These uses never occur at the same time, so we can
	 * save space in the fetchctx object by making them a union.
	 */
	union {
		struct {
			dns_rdataset_t rdataset;
			dns_rdataset_t sigrdataset;
			dns_fixedname_t fname;
			dns_name_t *name;
			dns_fixedname_t dcfname;
			dns_name_t *dcname;
		} qmin;
		struct {
			dns_rdataset_t rdataset;
			dns_rdataset_t sigrdataset;
			dns_fixedname_t fname;
			dns_name_t *foundname;
		} resp;
	};

	/*%
	 * Used to track started ADB finds with event.
	 */
	size_t pending_running;
	dns_adbfindlist_t pending_finds;

	/*%
	 * The number of times we've "restarted" the current
	 * nameserver set.  This acts as a failsafe to prevent
	 * us from pounding constantly on a particular set of
	 * servers that, for whatever reason, are not giving
	 * us useful responses, but are responding in such a
	 * way that they are not marked "bad".
	 */
	unsigned int restarts;

	/*%
	 * The number of timeouts that have occurred since we
	 * last successfully received a response packet.  This
	 * is used for EDNS0 black hole detection.
	 */
	unsigned int timeouts;

	/*%
	 * Look aside state for DS lookups.
	 */
	dns_fixedname_t nsfname;
	dns_name_t *nsname;

	dns_fetch_t *nsfetch;
	dns_rdataset_t nsrrset;

	/*%
	 * Number of queries that reference this context.
	 */
	atomic_uint_fast32_t nqueries; /* Bucket lock. */

	/*%
	 * Random numbers to use for mixing up server addresses.
	 */
	uint32_t rand_buf;
	uint32_t rand_bits;

	/*%
	 * Fetch-local statistics for detailed logging.
	 */
	isc_result_t result;  /*%< fetch result */
	isc_result_t vresult; /*%< validation result */
	isc_time_t start;
	uint64_t duration;
	bool logged;
	unsigned int querysent;
	unsigned int referrals;
	unsigned int lamecount;
	unsigned int quotacount;
	unsigned int neterr;
	unsigned int badresp;
	unsigned int adberr;
	unsigned int findfail;
	unsigned int valfail;
	bool timeout;
	dns_adbaddrinfo_t *addrinfo;
	unsigned int depth;
	char clientstr[ISC_SOCKADDR_FORMATSIZE];

	isc_counter_t *nvalidations;
	isc_counter_t *nfails;
	fetchctx_t *parent;

	struct cds_lfht_node ht_node;
	struct rcu_head rcu_head;
};

#define FCTX_MAGIC	 ISC_MAGIC('F', '!', '!', '!')
#define VALID_FCTX(fctx) ISC_MAGIC_VALID(fctx, FCTX_MAGIC)

enum {
	FCTX_ATTR_HAVEANSWER = 1 << 0,
	FCTX_ATTR_ADDRWAIT = 1 << 1,
	FCTX_ATTR_WANTCACHE = 1 << 2,
	FCTX_ATTR_WANTNCACHE = 1 << 3,
	FCTX_ATTR_TRIEDFIND = 1 << 4,
	FCTX_ATTR_TRIEDALT = 1 << 5,
};

#define HAVE_ANSWER(f) \
	((atomic_load_acquire(&(f)->attributes) & FCTX_ATTR_HAVEANSWER) != 0)
#define ADDRWAIT(f) \
	((atomic_load_acquire(&(f)->attributes) & FCTX_ATTR_ADDRWAIT) != 0)
#define SHUTTINGDOWN(f) ((f)->state == fetchstate_done)
#define WANTCACHE(f) \
	((atomic_load_acquire(&(f)->attributes) & FCTX_ATTR_WANTCACHE) != 0)
#define WANTNCACHE(f) \
	((atomic_load_acquire(&(f)->attributes) & FCTX_ATTR_WANTNCACHE) != 0)
#define TRIEDFIND(f) \
	((atomic_load_acquire(&(f)->attributes) & FCTX_ATTR_TRIEDFIND) != 0)
#define TRIEDALT(f) \
	((atomic_load_acquire(&(f)->attributes) & FCTX_ATTR_TRIEDALT) != 0)

#define FCTX_ATTR_SET(f, a) atomic_fetch_or_release(&(f)->attributes, (a))
#define FCTX_ATTR_CLR(f, a) atomic_fetch_and_release(&(f)->attributes, ~(a))

#define CHECKNTA(f) (((f)->options & DNS_FETCHOPT_NONTA) == 0)

/*% The fetch has a client subnet. */
#define USEECS(f) \
	(((f)->options & (DNS_FETCHOPT_SENDECS | DNS_FETCHOPT_ECSPRIVATE)) != 0)

typedef struct {
	dns_adbaddrinfo_t *addrinfo;
	fetchctx_t *fctx;
	bool havesubnet;
	dns_ecs_t subnet;
} dns_valarg_t;

struct dns_fetch {
	unsigned int magic;
	isc_mem_t *mctx;
	dns_resolver_t *res;
	fetchctx_t *private;
};

#define DNS_FETCH_MAGIC	       ISC_MAGIC('F', 't', 'c', 'h')
#define DNS_FETCH_VALID(fetch) ISC_MAGIC_VALID(fetch, DNS_FETCH_MAGIC)

typedef struct alternate {
	bool isaddress;
	union {
		isc_sockaddr_t addr;
		struct {
			dns_name_t name;
			in_port_t port;
		} _n;
	} _u;
	ISC_LINK(struct alternate) link;
} alternate_t;

struct dns_resolver {
	/* Unlocked. */
	unsigned int magic;
	isc_mem_t *mctx;
	isc_mutex_t lock;
	isc_mutex_t primelock;
	dns_rdataclass_t rdclass;
	dns_view_t *view;
	bool frozen;
	unsigned int options;
	isc_tlsctx_cache_t *tlsctx_cache;
	dns_dispatchset_t *dispatches4;
	dns_dispatchset_t *dispatches6;

	struct cds_lfht *fctxs_ht;

	isc_hashmap_t *counters;
	isc_rwlock_t counters_lock;

	uint32_t lame_ttl;
	ISC_LIST(alternate_t) alternates;
	dns_nametree_t *algorithms;
	dns_nametree_t *digests;
	unsigned int spillatmax;
	unsigned int spillatmin;
	isc_timer_t *spillattimer;
	bool zero_no_soa_ttl;
	unsigned int query_timeout;
	unsigned int maxdepth;
	unsigned int maxqueries;
	isc_result_t quotaresp[2];
	isc_stats_t *stats;
	isc_statsmulti_t *querystats;
	isc_histomulti_t *queryinrttstats;
	isc_histomulti_t *queryoutrttstats;

	/* Additions for serve-stale feature. */
	unsigned int retryinterval; /* in milliseconds */
	unsigned int nonbackofftries;

	/* Atomic */
	isc_refcount_t references;
	atomic_uint_fast32_t zspill; /* fetches-per-zone */
	atomic_bool exiting;
	atomic_bool priming;

	atomic_uint_fast32_t maxvalidations;
	atomic_uint_fast32_t maxvalidationfails;

	/* Locked by lock. */
	unsigned int spillat; /* clients-per-query */

	/* Locked by primelock. */
	dns_fetch_t *primefetch;

	uint32_t nloops;

	isc_mempool_t **namepools;
	isc_mempool_t **rdspools;
};

#define RES_MAGIC	    ISC_MAGIC('R', 'e', 's', '!')
#define VALID_RESOLVER(res) ISC_MAGIC_VALID(res, RES_MAGIC)

/*%
 * Private addrinfo flags.
 */
enum {
	FCTX_ADDRINFO_MARK = 1 << 0,
	FCTX_ADDRINFO_FORWARDER = 1 << 1,
	FCTX_ADDRINFO_EDNSOK = 1 << 2,
	FCTX_ADDRINFO_NOCOOKIE = 1 << 3,
	FCTX_ADDRINFO_BADCOOKIE = 1 << 4,
	FCTX_ADDRINFO_DUALSTACK = 1 << 5,
	FCTX_ADDRINFO_NOEDNS0 = 1 << 6,
};

#define UNMARKED(a)    (((a)->flags & FCTX_ADDRINFO_MARK) == 0)
#define ISFORWARDER(a) (((a)->flags & FCTX_ADDRINFO_FORWARDER) != 0)
#define NOCOOKIE(a)    (((a)->flags & FCTX_ADDRINFO_NOCOOKIE) != 0)
#define EDNSOK(a)      (((a)->flags & FCTX_ADDRINFO_EDNSOK) != 0)
#define BADCOOKIE(a)   (((a)->flags & FCTX_ADDRINFO_BADCOOKIE) != 0)
#define ISDUALSTACK(a) (((a)->flags & FCTX_ADDRINFO_DUALSTACK) != 0)

#define NXDOMAIN(r) (((r)->attributes.nxdomain))
#define NEGATIVE(r) (((r)->attributes.negative))

#ifdef ENABLE_AFL
bool dns_fuzzing_resolver = false;
void
dns_resolver_setfuzzing(void) {
	dns_fuzzing_resolver = true;
}
#endif /* ifdef ENABLE_AFL */

static unsigned char ip6_arpa_data[] = "\003IP6\004ARPA";
static const dns_name_t ip6_arpa = DNS_NAME_INITABSOLUTE(ip6_arpa_data);

static void
dns_resolver__destroy(dns_resolver_t *res);
static isc_result_t
resquery_send(resquery_t *query);
static void
resquery_response(isc_result_t eresult, isc_region_t *region, void *arg);
static void
resquery_response_continue(void *arg, isc_result_t result);
static void
resquery_connected(isc_result_t eresult, isc_region_t *region, void *arg);
static void
fctx_try(fetchctx_t *fctx, bool retrying);
static void
fctx_shutdown(void *arg);
static void
fctx_minimize_qname(fetchctx_t *fctx);
#define fctx_destroy(fctx) fctx__destroy(fctx, __func__, __FILE__, __LINE__)
static void
fctx__destroy(fetchctx_t *fctx, const char *func, const char *file,
	      const unsigned int line);
static isc_result_t
negcache(dns_message_t *message, fetchctx_t *fctx, const dns_name_t *name,
	 isc_stdtime_t now, bool optout, bool secure, dns_rdataset_t *added,
	 dns_dbnode_t **nodep);
static void
validated(void *arg);
static void
add_bad(fetchctx_t *fctx, dns_message_t *rmessage, dns_adbaddrinfo_t *addrinfo,
	isc_result_t reason, badnstype_t badtype);
static void
findnoqname(fetchctx_t *fctx, dns_message_t *message, dns_linkedname_t *name,
	    dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset);

#define fctx_failure_detach(fctxp, result)                              \
	REQUIRE(result != ISC_R_SUCCESS);                               \
	rcu_read_lock();                                                \
	if (fctx__done(*fctxp, result, __func__, __FILE__, __LINE__)) { \
		fetchctx_detach(fctxp);                                 \
	}                                                               \
	rcu_read_unlock()

#define fctx_failure_unref(fctx, result)                              \
	REQUIRE(result != ISC_R_SUCCESS);                             \
	rcu_read_lock();                                              \
	if (fctx__done(fctx, result, __func__, __FILE__, __LINE__)) { \
		fetchctx_unref(fctx);                                 \
	}                                                             \
	rcu_read_unlock()

#define fctx_success_detach(fctxp)                                             \
	rcu_read_lock();                                                       \
	if (fctx__done(*fctxp, ISC_R_SUCCESS, __func__, __FILE__, __LINE__)) { \
		fetchctx_detach(fctxp);                                        \
	}                                                                      \
	rcu_read_unlock()

#define fctx_success_unref(fctx)                                             \
	rcu_read_lock();                                                     \
	if (fctx__done(fctx, ISC_R_SUCCESS, __func__, __FILE__, __LINE__)) { \
		fetchctx_unref(fctx);                                        \
	}                                                                    \
	rcu_read_unlock()

#define fetchctx_ref_unless_zero(fctx) \
	fetchctx__ref_unless_zero(fctx, __func__, __FILE__, __LINE__)
static bool
fetchctx__ref_unless_zero(fetchctx_t *fctx, const char *func, const char *file,
			  const unsigned int line) {
	bool ref = urcu_ref_get_unless_zero(&fctx->ref);
#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif
	return ref;
}

#define fetchctx_attach(source, targetp) \
	fetchctx__attach(source, targetp, __func__, __FILE__, __LINE__)
static void
fetchctx__attach(fetchctx_t *fctx, fetchctx_t **fctxp, const char *func,
		 const char *file, const unsigned int line) {
	bool ref = fetchctx_ref_unless_zero(fctx);
	INSIST(ref == true);
	*fctxp = fctx;
#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif
}

#define fetchctx_ref(fctx) fetchctx__ref(fctx, __func__, __FILE__, __LINE__)
static fetchctx_t *
fetchctx__ref(fetchctx_t *fctx, const char *func, const char *file,
	      const unsigned int line) {
	bool ref = fetchctx_ref_unless_zero(fctx);
	INSIST(ref == true);
#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif
	return fctx;
}

static void
fetchctx_destroy(struct urcu_ref *ref) {
	fetchctx_t *fctx = caa_container_of(ref, fetchctx_t, ref);
	fctx_destroy(fctx);
}
#define fetchctx_detach(fctxp) \
	fetchctx__detach(fctxp, __func__, __FILE__, __LINE__)
static void
fetchctx__detach(fetchctx_t **fctxp, const char *func, const char *file,
		 const unsigned int line) {
	fetchctx_t *fctx = *fctxp;
	*fctxp = NULL;

	urcu_ref_put(&fctx->ref, fetchctx_destroy);
#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif
}

#define fetchctx_unref(fctx) fetchctx__unref(fctx, __func__, __FILE__, __LINE__)
static void
fetchctx__unref(fetchctx_t *fctx, const char *func, const char *file,
		const unsigned int line) {
	urcu_ref_put(&fctx->ref, fetchctx_destroy);
#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif
}

static bool
fctx__done(fetchctx_t *fctx, isc_result_t result, const char *func,
	   const char *file, unsigned int line);

static void
resume_qmin(void *arg);

static isc_result_t
get_attached_fctx(dns_resolver_t *res, isc_loop_t *loop, const dns_name_t *name,
		  dns_rdatatype_t type, const dns_name_t *domain,
		  dns_delegset_t *delegset, const isc_sockaddr_t *client,
		  const dns_ecs_t *ecs, unsigned int options,
		  unsigned int depth, isc_counter_t *qc, isc_counter_t *gqc,
		  fetchctx_t *parent, fetchctx_t **fctxp, bool *new_fctx);

/*%
 * The structure and functions defined below implement the resolver
 * query (resquery) response handling logic.
 *
 * When a resolver query is sent and a response is received, the
 * resquery_response() event handler is run, which calls the rctx_*()
 * functions.  The respctx_t structure maintains state from function
 * to function.
 *
 * The call flow is described below:
 *
 * 1. resquery_response():
 *    - Initialize a respctx_t structure (rctx_respinit()).
 *    - Check for dispatcher failure (rctx_dispfail()).
 *    - Parse the response (rctx_parse()).
 *    - Log the response (rctx_logpacket()).
 *    - Check the parsed response for an OPT record and handle
 *      EDNS (rctx_opt(), rctx_edns()).
 *    - Check for a bad or lame server (rctx_badserver(), rctx_lameserver()).
 *    - If RCODE and ANCOUNT suggest this is a positive answer, and
 *      if so, call rctx_answer(): go to step 2.
 *    - If RCODE and NSCOUNT suggest this is a negative answer or a
 *      referral, call rctx_answer_none(): go to step 4.
 *    - Check the additional section for data that should be cached
 *      (rctx_additional()).
 *    - Clean up and finish by calling rctx_done(): go to step 5.
 *
 * 2. rctx_answer():
 *    - If the answer appears to be positive, call rctx_answer_positive():
 *      go to step 3.
 *    - If the response is a malformed delegation (with glue or NS records
 *      in the answer section), call rctx_answer_none(): go to step 4.
 *
 * 3. rctx_answer_positive():
 *    - Initialize the portions of respctx_t needed for processing an answer
 *      (rctx_answer_init()).
 *    - Scan the answer section to find records that are responsive to the
 *      query (rctx_answer_scan()).
 *    - For whichever type of response was found, call a separate routine
 *      to handle it: matching QNAME/QTYPE (rctx_answer_match()),
 *      CNAME (rctx_answer_cname()), or covering DNAME (rctx_answer_dname()).
 *    - Scan the authority section for NS or other records that may be
 *      included with a positive answer (rctx_authority_positive()).
 *
 * 4. rctx_answer_none():
 *    - Determine whether this is an NXDOMAIN, NXRRSET, or referral.
 *    - If referral, set up the resolver to follow the delegation
 *      (rctx_referral()).
 *    - If NXDOMAIN/NXRRSET, scan the authority section for NS and SOA
 *      records included with a negative response (rctx_authority_negative()),
 *      then for DNSSEC proof of nonexistence (rctx_authority_dnssec()).
 *
 * 5. rctx_done():
 *    - Set up chasing of DS records if needed (rctx_chaseds()).
 *    - If the response wasn't intended for us, wait for another response
 *      from the dispatcher (rctx_next()).
 *    - If there is a problem with the responding server, set up another
 *      query to a different server (rctx_nextserver()).
 *    - If there is a problem that might be temporary or dependent on
 *      EDNS options, set up another query to the same server with changed
 *      options (rctx_resend()).
 *    - Shut down the fetch context.
 */

typedef struct respctx {
	resquery_t *query;
	fetchctx_t *fctx;
	isc_mem_t *mctx;
	isc_result_t result;
	isc_buffer_t buffer;
	unsigned int retryopts; /* updated options to pass to
				 * fctx_query() when resending */

	bool aa;	   /* authoritative answer? */
	dns_trust_t trust; /* answer trust level */
	bool chaining;	   /* CNAME/DNAME processing? */
	bool next_server;  /* give up, try the next server
			    * */

	badnstype_t broken_type; /* type of name server problem
				  * */
	isc_result_t broken_server;

	bool get_nameservers; /* get a new NS rrset at
			       * zone cut? */
	bool resend;	      /* resend this query? */
	bool secured;	      /* message was signed or had a valid cookie */
	bool nextitem;	      /* invalid response; keep
			       * listening for the correct one */
	bool truncated;	      /* response was truncated */
	bool no_response;     /* no response was received */
	bool negative;	      /* is this a negative response? */

	isc_stdtime_t now; /* time info */
	isc_time_t tnow;
	isc_time_t *finish;

	unsigned int dname_labels;
	unsigned int domain_labels; /* range of permissible number
				     * of
				     * labels in a DNAME */

	dns_linkedname_t *aname;   /* answer name */
	dns_rdataset_t *ardataset; /* answer rdataset */

	dns_linkedname_t *cname;   /* CNAME name */
	dns_rdataset_t *crdataset; /* CNAME rdataset */

	dns_linkedname_t *dname;   /* DNAME name */
	dns_rdataset_t *drdataset; /* DNAME rdataset */

	dns_name_t *ns_name;	     /* NS name */
	dns_rdataset_t *ns_rdataset; /* NS rdataset */

	dns_name_t *soa_name; /* SOA name in a negative answer */

	dns_name_t *found_name;	    /* invalid name in negative
				     * response */
	dns_rdatatype_t found_type; /* invalid type in negative
				     * response */

	dns_rdataset_t *opt; /* OPT rdataset */

	dns_rdataset_t *vrdataset;
	dns_rdataset_t *vsigrdataset;
} respctx_t;

static void
rctx_respinit(resquery_t *query, fetchctx_t *fctx, isc_result_t result,
	      isc_region_t *region, respctx_t *rctx);

static void
rctx_answer_init(respctx_t *rctx);

static void
rctx_answer_scan(respctx_t *rctx);

static void
rctx_authority_positive(respctx_t *rctx);

static isc_result_t
rctx_answer_match(respctx_t *rctx);

static isc_result_t
rctx_answer_cname(respctx_t *rctx);

static isc_result_t
rctx_answer_dname(respctx_t *rctx);

static isc_result_t
rctx_answer_positive(respctx_t *rctx);

static isc_result_t
rctx_authority_negative(respctx_t *rctx);

static isc_result_t
rctx_authority_dnssec(respctx_t *rctx);

static void
rctx_additional(respctx_t *rctx);

static isc_result_t
rctx_referral(respctx_t *rctx);

static isc_result_t
rctx_answer_none(respctx_t *rctx);

static void
rctx_nextserver(respctx_t *rctx, dns_message_t *message,
		dns_adbaddrinfo_t *addrinfo, isc_result_t result);

static void
rctx_resend(respctx_t *rctx, dns_adbaddrinfo_t *addrinfo);

static isc_result_t
rctx_next(respctx_t *rctx);

static void
rctx_chaseds(respctx_t *rctx, dns_message_t *message,
	     dns_adbaddrinfo_t *addrinfo, isc_result_t result);

static void
rctx_done(respctx_t *rctx, isc_result_t result);

static void
rctx_logpacket(respctx_t *rctx);

static void
rctx_opt(respctx_t *rctx);

static void
rctx_edns(respctx_t *rctx);

static isc_result_t
rctx_parse(respctx_t *rctx);

static isc_result_t
rctx_badserver(respctx_t *rctx, isc_result_t result);

static isc_result_t
rctx_answer(respctx_t *rctx);

static isc_result_t
rctx_lameserver(respctx_t *rctx);

static isc_result_t
rctx_ecs(respctx_t *rctx);

static isc_result_t
rctx_dispfail(respctx_t *rctx);

static isc_result_t
rctx_timedout(respctx_t *rctx);

static isc_result_t
rctx_ncache(respctx_t *rctx);

/*%
 * Increment resolver-related statistics counters.
 */
static void
inc_stats(dns_resolver_t *res, isc_statscounter_t counter) {
	if (res->stats != NULL) {
		isc_stats_increment(res->stats, counter);
	}
}

static void
dec_stats(dns_resolver_t *res, isc_statscounter_t counter) {
	if (res->stats != NULL) {
		isc_stats_decrement(res->stats, counter);
	}
}

static void
set_stats(dns_resolver_t *res, isc_statscounter_t counter, uint64_t val) {
	if (res->stats != NULL) {
		isc_stats_set(res->stats, val, counter);
	}
}

static void
valcreate(fetchctx_t *fctx, dns_message_t *message, dns_adbaddrinfo_t *addrinfo,
	  dns_linkedname_t *name, dns_rdatatype_t type,
	  dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset,
	  const dns_ecs_t *subnet) {
	dns_validator_t *validator = NULL;
	dns_valarg_t *valarg = NULL;
	unsigned int valoptions = 0;
	isc_result_t result;

	valarg = isc_mem_get(fctx->mctx, sizeof(*valarg));
	*valarg = (dns_valarg_t){
		.addrinfo = addrinfo,
	};
	if (subnet != NULL) {
		valarg->havesubnet = true;
		valarg->subnet = *subnet;
	}

	fetchctx_attach(fctx, &valarg->fctx);

	/* Set up validator options */
	if ((fctx->options & DNS_FETCHOPT_NOCDFLAG) != 0) {
		valoptions |= DNS_VALIDATOR_NOCDFLAG;
	}

	if ((fctx->options & DNS_FETCHOPT_NONTA) != 0) {
		valoptions |= DNS_VALIDATOR_NONTA;
	}

	if (!ISC_LIST_EMPTY(fctx->validators)) {
		valoptions |= DNS_VALIDATOR_DEFER;
	}

	result = dns_validator_create(
		fctx->res->view, name, type, rdataset, sigrdataset, message,
		valoptions, fctx->loop, validated, valarg, fctx->nvalidations,
		fctx->nfails, fctx->qc, fctx->gqc, fctx, &fctx->edectx,
		&validator);
	RUNTIME_CHECK(result == ISC_R_SUCCESS);
	inc_stats(fctx->res, dns_resstatscounter_val);
	ISC_LIST_APPEND(fctx->validators, validator, link);
}

static void
resquery_destroy(resquery_t *query) {
	fetchctx_t *fctx = query->fctx;

	query->magic = 0;

	if (ISC_LINK_LINKED(query, link)) {
		ISC_LIST_UNLINK(fctx->queries, query, link);
	}

	if (query->tsig != NULL) {
		isc_buffer_free(&query->tsig);
	}

	if (query->tsigkey != NULL) {
		dns_tsigkey_detach(&query->tsigkey);
	}

	if (query->dispentry != NULL) {
		dns_dispatch_done(&query->dispentry);
	}

	if (query->dispatch != NULL) {
		dns_dispatch_detach(&query->dispatch);
	}

	LOCK(&fctx->lock);
	atomic_fetch_sub_release(&fctx->nqueries, 1);
	UNLOCK(&fctx->lock);

	if (query->rmessage != NULL) {
		dns_message_detach(&query->rmessage);
	}

	isc_mem_put(fctx->mctx, query, sizeof(*query));

	fetchctx_detach(&fctx);
}

#if DNS_RESOLVER_TRACE
ISC_REFCOUNT_TRACE_IMPL(resquery, resquery_destroy);
#else
ISC_REFCOUNT_IMPL(resquery, resquery_destroy);
#endif

/*%
 * Update EDNS statistics for a server after not getting a response to a UDP
 * query sent to it.
 */
static void
update_edns_stats(resquery_t *query) {
	fetchctx_t *fctx = query->fctx;

	if ((query->options & DNS_FETCHOPT_TCP) != 0) {
		return;
	}

	if ((query->options & DNS_FETCHOPT_NOEDNS0) == 0) {
		dns_adb_ednsto(fctx->adb, query->addrinfo);
	} else {
		dns_adb_timeout(fctx->adb, query->addrinfo);
	}
}

static void
fctx_expired(void *arg);

/*
 * Start the maximum lifetime timer for the fetch. This will
 * trigger if, for example, some ADB or validator dependency
 * loop occurs and causes a fetch to hang.
 */
static void
fctx_starttimer(fetchctx_t *fctx) {
	isc_interval_t interval;
	isc_time_t now;
	isc_time_t expires;

	isc_interval_set(&interval, 2, 0);
	isc_time_add(&fctx->expires, &interval, &expires);

	now = isc_time_now();
	if (isc_time_compare(&expires, &now) <= 0) {
		isc_interval_set(&interval, 0, 1);
	} else {
		isc_time_subtract(&expires, &now, &interval);
	}

	isc_timer_start(fctx->timer, isc_timertype_once, &interval);
}

static void
fctx_stoptimer(fetchctx_t *fctx) {
	isc_timer_stop(fctx->timer);
}

static void
fctx_cancelquery(resquery_t **queryp, isc_time_t *finish, bool no_response,
		 bool age_untried) {
	resquery_t *query = NULL;
	fetchctx_t *fctx = NULL;
	isc_stdtime_t now = isc_stdtime_now();

	REQUIRE(queryp != NULL);

	query = *queryp;
	fctx = query->fctx;

	if (RESQUERY_CANCELED(query)) {
		return;
	}

	FCTXTRACE("cancelquery");

	query->attributes |= RESQUERY_ATTR_CANCELED;

	/*
	 * Should we update the RTT?
	 */
	if (finish != NULL || no_response) {
		unsigned int rtt, factor;
		if (finish != NULL) {
			/*
			 * We have both the start and finish times for this
			 * packet, so we can compute a real RTT.
			 */
			rtt = (unsigned int)isc_time_microdiff(finish,
							       &query->start);
			factor = DNS_ADB_RTTADJDEFAULT;

			if (fctx->res->queryoutrttstats != NULL) {
				const unsigned int rttms = rtt / US_PER_MS;
				isc_histomulti_inc(
					fctx->res->queryoutrttstats,
					rttms < MAXIMUM_QUERY_TIMEOUT
						? rttms
						: MAXIMUM_QUERY_TIMEOUT);
			}
		} else {
			uint32_t value;
			uint32_t mask;

			update_edns_stats(query);

			/*
			 * If "forward first;" is used and a forwarder timed
			 * out, do not attempt to query it again in this fetch
			 * context.
			 */
			if (fctx->fwdpolicy == dns_fwdpolicy_first &&
			    ISFORWARDER(query->addrinfo))
			{
				add_bad(fctx, query->rmessage, query->addrinfo,
					ISC_R_TIMEDOUT, badns_forwarder);
			}

			/*
			 * We don't have an RTT for this query.  Maybe the
			 * packet was lost, or maybe this server is very
			 * slow.  We don't know.  Increase the RTT.
			 */
			INSIST(no_response);
			value = isc_random32();
			if (query->addrinfo->srtt > 800000) {
				mask = 0x3fff;
			} else if (query->addrinfo->srtt > 400000) {
				mask = 0x7fff;
			} else if (query->addrinfo->srtt > 200000) {
				mask = 0xffff;
			} else if (query->addrinfo->srtt > 100000) {
				mask = 0x1ffff;
			} else if (query->addrinfo->srtt > 50000) {
				mask = 0x3ffff;
			} else if (query->addrinfo->srtt > 25000) {
				mask = 0x7ffff;
			} else {
				mask = 0xfffff;
			}

			/*
			 * Don't adjust timeout on EDNS queries unless we have
			 * seen a EDNS response.
			 */
			if ((query->options & DNS_FETCHOPT_NOEDNS0) == 0 &&
			    !EDNSOK(query->addrinfo))
			{
				mask >>= 2;
			}

			rtt = query->addrinfo->srtt + (value & mask);
			if (rtt > MAX_SINGLE_QUERY_TIMEOUT_US) {
				rtt = MAX_SINGLE_QUERY_TIMEOUT_US;
			}
			if (rtt > fctx->res->query_timeout * US_PER_MS) {
				rtt = fctx->res->query_timeout * US_PER_MS;
			}

			/*
			 * Replace the current RTT with our value.
			 */
			factor = DNS_ADB_RTTADJREPLACE;
		}

		dns_adb_adjustsrtt(fctx->adb, query->addrinfo, rtt, factor);
	}

	if ((query->options & DNS_FETCHOPT_TCP) == 0) {
		/* Inform the ADB that we're ending a UDP fetch */
		dns_adb_endudpfetch(fctx->adb, query->addrinfo);
	}

	/*
	 * Age RTTs of servers not tried.
	 */
	if (finish != NULL || age_untried) {
		ISC_LIST_FOREACH(fctx->forwaddrs, addrinfo, publink) {
			if (UNMARKED(addrinfo)) {
				dns_adb_agesrtt(fctx->adb, addrinfo, now);
			}
		}
	}

	if ((finish != NULL || age_untried) && TRIEDFIND(fctx)) {
		ISC_LIST_FOREACH(fctx->finds, find, publink) {
			ISC_LIST_FOREACH(find->list, addrinfo, publink) {
				if (UNMARKED(addrinfo)) {
					dns_adb_agesrtt(fctx->adb, addrinfo,
							now);
				}
			}
		}
	}

	if ((finish != NULL || age_untried) && TRIEDALT(fctx)) {
		ISC_LIST_FOREACH(fctx->altaddrs, addrinfo, publink) {
			if (UNMARKED(addrinfo)) {
				dns_adb_agesrtt(fctx->adb, addrinfo, now);
			}
		}
		ISC_LIST_FOREACH(fctx->altfinds, find, publink) {
			ISC_LIST_FOREACH(find->list, addrinfo, publink) {
				if (UNMARKED(addrinfo)) {
					dns_adb_agesrtt(fctx->adb, addrinfo,
							now);
				}
			}
		}
	}

	/*
	 * Check for any outstanding dispatch responses and if they
	 * exist, cancel them.
	 */
	if (query->dispentry != NULL) {
		dns_dispatch_done(&query->dispentry);
	}

	LOCK(&fctx->lock);
	if (ISC_LINK_LINKED(query, link)) {
		ISC_LIST_UNLINK(fctx->queries, query, link);
	}
	UNLOCK(&fctx->lock);

	resquery_detach(queryp);
}

static void
fctx_cleanup(fetchctx_t *fctx) {
	REQUIRE(ISC_LIST_EMPTY(fctx->queries));

	ISC_LIST_FOREACH(fctx->finds, find, publink) {
		ISC_LIST_UNLINK(fctx->finds, find, publink);
		dns_adb_destroyfind(&find);
		fetchctx_unref(fctx);
	}
	fctx->foundaddrinfo = NULL;

	ISC_LIST_FOREACH(fctx->altfinds, find, publink) {
		ISC_LIST_UNLINK(fctx->altfinds, find, publink);
		dns_adb_destroyfind(&find);
		fetchctx_unref(fctx);
	}
	fctx->altfind = NULL;

	ISC_LIST_FOREACH(fctx->forwaddrs, addr, publink) {
		ISC_LIST_UNLINK(fctx->forwaddrs, addr, publink);
		dns_adb_freeaddrinfo(fctx->adb, &addr);
	}

	ISC_LIST_FOREACH(fctx->altaddrs, addr, publink) {
		ISC_LIST_UNLINK(fctx->altaddrs, addr, publink);
		dns_adb_freeaddrinfo(fctx->adb, &addr);
	}
}

static void
fctx_cancelqueries(fetchctx_t *fctx, bool no_response, bool age_untried) {
	ISC_LIST(resquery_t) queries;

	FCTXTRACE("cancelqueries");

	ISC_LIST_INIT(queries);

	/*
	 * Move the queries to a local list so we can cancel
	 * them without holding the lock.
	 */
	LOCK(&fctx->lock);
	ISC_LIST_MOVE(queries, fctx->queries);
	UNLOCK(&fctx->lock);

	ISC_LIST_FOREACH(queries, query, link) {
		/*
		 * Note that we have to unlink the query here,
		 * because if it's still linked in fctx_cancelquery(),
		 * then it will try to unlink it from fctx->queries.
		 */
		ISC_LIST_UNLINK(queries, query, link);
		fctx_cancelquery(&query, NULL, no_response, age_untried);
	}
}

static void
fcount_logspill(fetchctx_t *fctx, fctxcount_t *counter, bool final) {
	char dbuf[DNS_NAME_FORMATSIZE];
	isc_stdtime_t now;

	if (!isc_log_wouldlog(ISC_LOG_INFO)) {
		return;
	}

	/* Do not log a message if there were no dropped fetches. */
	if (counter->dropped == 0) {
		return;
	}

	/* Do not log the cumulative message if the previous log is recent. */
	now = isc_stdtime_now();
	if (!final && counter->logged > now - 60) {
		return;
	}

	dns_name_format(fctx->domain, dbuf, sizeof(dbuf));

	if (!final) {
		isc_log_write(DNS_LOGCATEGORY_SPILL, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_INFO,
			      "too many simultaneous fetches for %s "
			      "(allowed %" PRIuFAST32 " spilled %" PRIuFAST32
			      "; %s)",
			      dbuf, counter->allowed, counter->dropped,
			      counter->dropped == 1 ? "initial trigger event"
						    : "cumulative since "
						      "initial trigger event");
	} else {
		isc_log_write(DNS_LOGCATEGORY_SPILL, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_INFO,
			      "fetch counters for %s now being discarded "
			      "(allowed %" PRIuFAST32 " spilled %" PRIuFAST32
			      "; cumulative since initial trigger event)",
			      dbuf, counter->allowed, counter->dropped);
	}

	counter->logged = now;
}

static bool
fcount_match(void *node, const void *key) {
	const fctxcount_t *counter = node;
	const dns_name_t *domain = key;

	return dns_name_equal(counter->domain, domain);
}

static isc_result_t
fcount_incr(fetchctx_t *fctx, bool force) {
	isc_result_t result = ISC_R_SUCCESS;
	dns_resolver_t *res = NULL;
	fctxcount_t *counter = NULL;
	uint32_t hashval;
	uint_fast32_t spill;
	isc_rwlocktype_t locktype = isc_rwlocktype_read;

	REQUIRE(fctx != NULL);
	res = fctx->res;
	REQUIRE(res != NULL);
	INSIST(fctx->counter == NULL);

	/* Skip any counting if fetches-per-zone is disabled */
	spill = atomic_load_acquire(&res->zspill);
	if (spill == 0) {
		return ISC_R_SUCCESS;
	}

	hashval = dns_name_hash(fctx->domain);

	RWLOCK(&res->counters_lock, locktype);
	result = isc_hashmap_find(res->counters, hashval, fcount_match,
				  fctx->domain, (void **)&counter);
	switch (result) {
	case ISC_R_SUCCESS:
		break;
	case ISC_R_NOTFOUND:
		counter = isc_mem_get(fctx->mctx, sizeof(*counter));
		*counter = (fctxcount_t){
			.magic = FCTXCOUNT_MAGIC,
		};
		isc_mem_attach(fctx->mctx, &counter->mctx);
		isc_mutex_init(&counter->lock);
		counter->domain = dns_fixedname_initname(&counter->dfname);
		dns_name_copy(fctx->domain, counter->domain);

		UPGRADELOCK(&res->counters_lock, locktype);

		void *found = NULL;
		result = isc_hashmap_add(res->counters, hashval, fcount_match,
					 counter->domain, counter, &found);
		if (result == ISC_R_EXISTS) {
			isc_mutex_destroy(&counter->lock);
			isc_mem_putanddetach(&counter->mctx, counter,
					     sizeof(*counter));
			counter = found;
			result = ISC_R_SUCCESS;
		}

		INSIST(result == ISC_R_SUCCESS);
		break;
	default:
		UNREACHABLE();
	}
	INSIST(VALID_FCTXCOUNT(counter));

	INSIST(spill > 0);
	LOCK(&counter->lock);
	if (++counter->count > spill && !force) {
		counter->count--;
		INSIST(counter->count > 0);
		counter->dropped++;
		fcount_logspill(fctx, counter, false);
		result = ISC_R_QUOTA;
	} else {
		counter->allowed++;
		fctx->counter = counter;
	}
	UNLOCK(&counter->lock);
	RWUNLOCK(&res->counters_lock, locktype);

	return result;
}

static bool
match_ptr(void *node, const void *key) {
	return node == key;
}

static void
fcount_decr(fetchctx_t *fctx) {
	REQUIRE(fctx != NULL);

	fctxcount_t *counter = fctx->counter;
	if (counter == NULL) {
		return;
	}
	fctx->counter = NULL;

	/*
	 * FIXME: This should not require a write lock, but should be
	 * implemented using reference counting later, otherwise we would could
	 * encounter ABA problem here - the count could go up and down when we
	 * switch from read to write lock.
	 */
	RWLOCK(&fctx->res->counters_lock, isc_rwlocktype_write);

	LOCK(&counter->lock);
	INSIST(VALID_FCTXCOUNT(counter));
	INSIST(counter->count > 0);
	if (--counter->count > 0) {
		UNLOCK(&counter->lock);
		RWUNLOCK(&fctx->res->counters_lock, isc_rwlocktype_write);
		return;
	}

	isc_result_t result = isc_hashmap_delete(fctx->res->counters,
						 dns_name_hash(counter->domain),
						 match_ptr, counter);
	INSIST(result == ISC_R_SUCCESS);

	fcount_logspill(fctx, counter, true);
	UNLOCK(&counter->lock);

	isc_mutex_destroy(&counter->lock);
	isc_mem_putanddetach(&counter->mctx, counter, sizeof(*counter));

	RWUNLOCK(&fctx->res->counters_lock, isc_rwlocktype_write);
}

static void
spillattimer_countdown(void *arg);

static void
copy_to_resp(fetchctx_t *fctx, dns_fetchresponse_t *resp) {
	resp->result = fctx->resp_result;

	dns_name_copy(fctx->resp.foundname, resp->foundname);

	dns_db_attach(fctx->cache, &resp->cache);
	dns_db_attachnode(fctx->resp_node, &resp->node);

	if (dns_rdataset_isassociated(&fctx->resp.rdataset)) {
		dns_rdataset_clone(&fctx->resp.rdataset, resp->rdataset);
	}
	if (resp->sigrdataset != NULL &&
	    dns_rdataset_isassociated(&fctx->resp.sigrdataset))
	{
		dns_rdataset_clone(&fctx->resp.sigrdataset, resp->sigrdataset);
	}
}

static void
pull_from_resp(dns_fetchresponse_t *resp, fetchctx_t *fctx) {
	if (dns_rdataset_isassociated(resp->rdataset)) {
		dns_rdataset_clone(resp->rdataset, &fctx->resp.rdataset);
	}
	if (dns_rdataset_isassociated(resp->sigrdataset)) {
		dns_rdataset_clone(resp->sigrdataset, &fctx->resp.sigrdataset);
	}
	if (resp->cache != NULL) {
		INSIST(resp->cache == fctx->cache);
	}
	if (resp->node != NULL) {
		dns_db_attachnode(resp->node, &fctx->resp_node);
	}
	dns_name_copy(resp->foundname, fctx->resp.foundname);
}

static void
fctx_sendevents(fetchctx_t *fctx, isc_result_t result) {
	unsigned int count = 0;
	bool logit = false;
	isc_time_t now;
	unsigned int old_spillat;
	unsigned int new_spillat = 0; /* initialized to silence
				       * compiler warnings */

	LOCK(&fctx->lock);

	REQUIRE(fctx->state == fetchstate_done);

	FCTXTRACE("sendevents");

	/*
	 * Keep some record of fetch result for logging later (if required).
	 */
	fctx->result = result;
	now = isc_time_now();
	fctx->duration = isc_time_microdiff(&now, &fctx->start);

	ISC_LIST_FOREACH(fctx->resps, resp, link) {
		ISC_LIST_UNLINK(fctx->resps, resp, link);

		if (result == ISC_R_SUCCESS) {
			copy_to_resp(fctx, resp);
		}
		count++;

		resp->vresult = fctx->vresult;
		if (!HAVE_ANSWER(fctx)) {
			resp->result = result;
		}

		INSIST(resp->result != ISC_R_SUCCESS ||
		       dns_rdataset_isassociated(resp->rdataset) ||
		       dns_rdatatype_ismulti(fctx->type));

		/*
		 * Negative results must be indicated in resp->result.
		 */
		if (dns_rdataset_isassociated(resp->rdataset) &&
		    NEGATIVE(resp->rdataset))
		{
			INSIST(resp->result == DNS_R_NCACHENXDOMAIN ||
			       resp->result == DNS_R_NCACHENXRRSET);
		}

		/*
		 * Finalize the EDE context so it becomes "constant", and
		 * assign it to all clients.
		 */
		if (resp->edectx != NULL) {
			dns_ede_copy(resp->edectx, &fctx->edectx);
		}

		/*
		 * A negative answer is in the cache for the clients of
		 * all subnets, whatever scope the server gave it.
		 */
		if (USEECS(fctx)) {
			resp->ecs = fctx->ecs;
			if (resp->result == DNS_R_NCACHENXDOMAIN ||
			    resp->result == DNS_R_NCACHENXRRSET)
			{
				resp->ecs.scope = 0;
			}
		}

		FCTXTRACE("post response event");
		isc_async_run(resp->loop, resp->cb, resp);
	}
	UNLOCK(&fctx->lock);

	if (HAVE_ANSWER(fctx) && fctx->spilled &&
	    (count < fctx->res->spillatmax || fctx->res->spillatmax == 0))
	{
		LOCK(&fctx->res->lock);
		if (count == fctx->res->spillat &&
		    !atomic_load_acquire(&fctx->res->exiting))
		{
			old_spillat = fctx->res->spillat;
			fctx->res->spillat += 5;
			if (fctx->res->spillat > fctx->res->spillatmax &&
			    fctx->res->spillatmax != 0)
			{
				fctx->res->spillat = fctx->res->spillatmax;
			}
			new_spillat = fctx->res->spillat;
			if (new_spillat != old_spillat) {
				logit = true;
			}

			/* Timer not running */
			if (fctx->res->spillattimer == NULL) {
				isc_interval_t i;

				isc_timer_create(
					isc_loop(), spillattimer_countdown,
					fctx->res, &fctx->res->spillattimer);

				isc_interval_set(&i, 20 * 60, 0);
				isc_timer_start(fctx->res->spillattimer,
						isc_timertype_ticker, &i);
			}
		}
		UNLOCK(&fctx->res->lock);
		if (logit) {
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_NOTICE,
				      "clients-per-query increased to %u",
				      new_spillat);
		}
	}
}

static bool
ecs_valid(const dns_ecs_t *ecs) {
	if (ecs->addr.family == AF_INET) {
		return ecs->source <= 32;
	}
	if (ecs->addr.family == AF_INET6) {
		return ecs->source <= 128;
	}
	return ecs->addr.family == AF_UNSPEC && ecs->source == 0;
}

/*
 * Write the client subnet option of a query (RFC 7871, section 6) to
 * 'buf', which has room for 20 octets.  Return the length of the option.
 */
static uint16_t
ecs_towire(const dns_ecs_t *ecs, unsigned int transport, unsigned char *buf) {
	size_t addrlen = (ecs->source + 7) / 8;
	unsigned int af = ecs->addr.family;
	uint16_t family = 0;

	/*
	 * An option without address bits takes the family of the
	 * transport, because some servers ignore an option that has
	 * family 0 (RFC 7871, section 7.1.2).
	 */
	if (ecs->source == 0) {
		af = transport;
	}
	if (af == AF_INET) {
		family = 1;
	} else if (af == AF_INET6) {
		family = 2;
	}

	buf[0] = family >> 8;
	buf[1] = family & 0xff;
	buf[2] = ecs->source;
	buf[3] = 0; /* scope prefix length */
	if (addrlen > 0) {
		memmove(buf + 4, &ecs->addr.type, addrlen);
		if ((ecs->source % 8) != 0) {
			buf[4 + addrlen - 1] &= ~0U << (8 - (ecs->source % 8));
		}
	}

	return 4 + addrlen;
}

/*
 * Read the client subnet option of a response.  The parser of the OPT
 * record checked the form of the option before.
 */
static bool
ecs_fromwire(const unsigned char *data, size_t len, dns_ecs_t *ecs) {
	uint16_t family;
	uint8_t source, scope;
	size_t addrlen;

	if (len < 4) {
		return false;
	}

	family = (data[0] << 8) | data[1];
	source = data[2];
	scope = data[3];
	addrlen = (source + 7) / 8;
	if (len != 4 + addrlen) {
		return false;
	}

	dns_ecs_init(ecs);
	if (family == 1 && source <= 32 && scope <= 32) {
		ecs->addr.family = AF_INET;
	} else if (family == 2 && source <= 128 && scope <= 128) {
		ecs->addr.family = AF_INET6;
	} else if (family != 0 || source != 0 || scope != 0) {
		return false;
	}

	memmove(&ecs->addr.type, data + 4, addrlen);
	ecs->source = source;
	ecs->scope = scope;

	return true;
}

/*
 * The scope prefix length of the answer in the response to 'query'.  It
 * is 0, an answer for each subnet, when the server got no client subnet
 * option or sent none back (RFC 7871, section 7.3).
 */
static uint8_t
query_scope(resquery_t *query) {
	if ((query->options & DNS_FETCHOPT_SENDECS) != 0 && query->haveecs) {
		return query->replyecs.scope;
	}
	return 0;
}

static uint32_t
fctx_hash(fetchctx_t *fctx) {
	isc_hash32_t hash32;
	isc_hash32_init(&hash32);
	isc_hash32_hash(&hash32, fctx->name->ndata, fctx->name->length, false);
	isc_hash32_hash(&hash32, &fctx->options, sizeof(fctx->options), true);
	isc_hash32_hash(&hash32, &fctx->type, sizeof(fctx->type), true);
	dns_ecs_hash(&fctx->ecs, &hash32);
	return isc_hash32_finalize(&hash32);
}

static int
fctx_match(struct cds_lfht_node *ht_node, const void *key) {
	const fetchctx_t *fctx0 = caa_container_of(ht_node, fetchctx_t,
						   ht_node);
	const fetchctx_t *fctx1 = key;

	return fctx0->options == fctx1->options && fctx0->type == fctx1->type &&
	       dns_ecs_equals(&fctx0->ecs, &fctx1->ecs) &&
	       dns_name_equal(fctx0->name, fctx1->name);
}

static bool
fctx__done(fetchctx_t *fctx, isc_result_t result, const char *func,
	   const char *file, unsigned int line) {
	bool no_response = false;
	bool age_untried = false;

	REQUIRE(fctx != NULL);
	REQUIRE(fctx->tid == isc_tid());

	FCTXTRACE("done");

#ifdef DNS_RESOLVER_TRACE
	fprintf(stderr, "%s:%s:%s:%u:(%p): %s\n", __func__, func, file, line,
		fctx, isc_result_totext(result));
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif

	if (result != ISC_R_SUCCESS) {
		LOCK(&fctx->lock);
	}
	/* We need to do this under the lock for intra-thread synchronization */
	if (fctx->state == fetchstate_done) {
		UNLOCK(&fctx->lock);
		return false;
	}
	fctx->state = fetchstate_done;
	FCTX_ATTR_CLR(fctx, FCTX_ATTR_ADDRWAIT);

	/* The fctx will get deleted either here or in get_attached_fctx() */
	cds_lfht_del(fctx->res->fctxs_ht, &fctx->ht_node);

	UNLOCK(&fctx->lock);

	if (result == ISC_R_SUCCESS) {
		if (fctx->qmin_warning != ISC_R_SUCCESS) {
			isc_log_write(DNS_LOGCATEGORY_LAME_SERVERS,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_INFO,
				      "success resolving '%s' after disabling "
				      "qname minimization due to '%s'",
				      fctx->info,
				      isc_result_totext(fctx->qmin_warning));
		}

		/*
		 * A success result indicates we got a response to a
		 * query. That query should be canceled already. If
		 * there still are any outstanding queries attached to the
		 * same fctx, then those have *not* gotten a response,
		 * so we set 'no_response' to true here: that way, when
		 * we run fctx_cancelqueries() below, the SRTTs will
		 * be adjusted.
		 */
		no_response = true;
	} else if (result == ISC_R_TIMEDOUT) {
		age_untried = true;
	}

	fctx->qmin_warning = ISC_R_SUCCESS;

	/*
	 * Cancel all pending ADB finds if we have not been successful
	 * or we are shutting down.
	 */
	if (result != ISC_R_SUCCESS) {
		ISC_LIST_FOREACH(fctx->pending_finds, find, publink) {
			dns_adb_cancelfind(find);
		}
	}

	fctx_cancelqueries(fctx, no_response, age_untried);
	fctx_stoptimer(fctx);

	/*
	 * Cancel all pending validators.
	 */
	ISC_LIST_FOREACH(fctx->validators, validator, link) {
		dns_validator_cancel(validator);
	}

	if (fctx->nsfetch != NULL) {
		dns_resolver_cancelfetch(fctx->nsfetch);
	}

	if (fctx->qminfetch != NULL) {
		dns_resolver_cancelfetch(fctx->qminfetch);
	}

	/*
	 * Shut down anything still running on behalf of this
	 * fetch, and clean up finds and addresses.
	 */
	fctx_sendevents(fctx, result);
	fctx_cleanup(fctx);

	isc_timer_destroy(&fctx->timer);

	return true;
}

static void
resquery_senddone(isc_result_t eresult, isc_region_t *region, void *arg) {
	resquery_t *query = (resquery_t *)arg;
	resquery_t *copy = query;
	fetchctx_t *fctx = NULL;

	QTRACE("senddone");

	UNUSED(region);

	REQUIRE(VALID_QUERY(query));
	fctx = query->fctx;
	REQUIRE(VALID_FCTX(fctx));
	REQUIRE(fctx->tid == isc_tid());

	if (RESQUERY_CANCELED(query)) {
		goto detach;
	}

	/*
	 * See the note in resquery_connected() about reference
	 * counting on error conditions.
	 */
	switch (eresult) {
	case ISC_R_SUCCESS:
	case ISC_R_CANCELED:
	case ISC_R_SHUTTINGDOWN:
		break;

	case ISC_R_HOSTDOWN:
	case ISC_R_HOSTUNREACH:
	case ISC_R_NETDOWN:
	case ISC_R_NETUNREACH:
	case ISC_R_NOPERM:
	case ISC_R_ADDRNOTAVAIL:
	case ISC_R_CONNREFUSED:
	case ISC_R_CONNECTIONRESET:
	case ISC_R_TIMEDOUT:
		/* No route to remote. */
		FCTXTRACE3("query canceled in resquery_senddone(): "
			   "no route to host; no response",
			   eresult);
		add_bad(fctx, query->rmessage, query->addrinfo, eresult,
			badns_unreachable);
		fctx_cancelquery(&copy, NULL, true, false);
		FCTX_ATTR_CLR(fctx, FCTX_ATTR_ADDRWAIT);
		fctx_try(fctx, true);
		break;

	default:
		FCTXTRACE3("query canceled in resquery_senddone() "
			   "due to unexpected result; responding",
			   eresult);
		fctx_cancelquery(&copy, NULL, false, false);
		fctx_failure_detach(&fctx, eresult);
		break;
	}

detach:
	resquery_detach(&query);
}

static void
fctx_setretryinterval(fetchctx_t *fctx, unsigned int rtt) {
	unsigned int seconds, us;
	uint64_t limit;
	isc_time_t now;

	/*
	 * Has this fetch already expired?
	 */
	now = isc_time_now();
	limit = isc_time_microdiff(&fctx->expires, &now);
	if (limit < US_PER_MS) {
		FCTXTRACE("fetch already expired");
		isc_interval_set(&fctx->interval, 0, 0);
		return;
	}

	us = fctx->res->retryinterval * US_PER_MS;

	/*
	 * Exponential backoff after the first few tries.
	 */
	if (fctx->restarts > fctx->res->nonbackofftries) {
		int shift = fctx->restarts - fctx->res->nonbackofftries;
		if (shift > 6) {
			shift = 6;
		}
		us <<= shift;
	}

	/*
	 * Add a fudge factor to the expected rtt based on the current
	 * estimate.
	 */
	if (rtt < 50000) {
		rtt += 50000;
	} else if (rtt < 100000) {
		rtt += 100000;
	} else {
		rtt += 200000;
	}

	/*
	 * Always wait for at least the expected rtt.
	 */
	if (us < rtt) {
		us = rtt;
	}

	/*
	 * But don't wait past the final expiration of the fetch,
	 * or for more than 10 seconds total.
	 */
	if (us > limit) {
		us = limit;
	}
	if (us > MAX_SINGLE_QUERY_TIMEOUT_US) {
		us = MAX_SINGLE_QUERY_TIMEOUT_US;
	}
	if (us > fctx->res->query_timeout * US_PER_MS) {
		us = fctx->res->query_timeout * US_PER_MS;
	}

	seconds = us / US_PER_SEC;
	us -= seconds * US_PER_SEC;
	isc_interval_set(&fctx->interval, seconds, us * NS_PER_US);
}

static struct tried *
triededns(fetchctx_t *fctx, isc_sockaddr_t *address);

static isc_result_t
fctx_query(fetchctx_t *fctx, dns_adbaddrinfo_t *addrinfo,
	   unsigned int options) {
	isc_result_t result;
	dns_resolver_t *res = NULL;
	dns_dns64_t *dns64 = NULL;
	resquery_t *query = NULL;
	isc_sockaddr_t addr, sockaddr;
	bool have_addr = false;
	unsigned int srtt;
	isc_tlsctx_cache_t *tlsctx_cache = NULL;

	FCTXTRACE("query");

	if (LIBDNS_RESOLVER_QUERY_ENABLED()) {
		char addrstr[ISC_SOCKADDR_FORMATSIZE];
		isc_sockaddr_format(&addrinfo->sockaddr, addrstr,
				    sizeof(addrstr));
		LIBDNS_RESOLVER_QUERY(fctx, addrstr, addrinfo->srtt);
	}

	res = fctx->res;

	srtt = addrinfo->srtt;

	if (addrinfo->transport != NULL) {
		switch (dns_transport_get_type(addrinfo->transport)) {
		case DNS_TRANSPORT_TLS:
			options |= DNS_FETCHOPT_TCP;
			tlsctx_cache = res->tlsctx_cache;
			break;
		case DNS_TRANSPORT_TCP:
		case DNS_TRANSPORT_HTTP:
			options |= DNS_FETCHOPT_TCP;
			break;
		default:
			break;
		}
	}

	/*
	 * Maybe apply DNS64 mappings to IPv4 addresses.
	 */
	sockaddr = addrinfo->sockaddr;
	dns64 = ISC_LIST_HEAD(fctx->res->view->dns64);
	if (isc_sockaddr_pf(&sockaddr) == AF_INET &&
	    fctx->res->view->usedns64 && dns64 != NULL)
	{
		struct in6_addr aaaa;

		result = dns_dns64_aaaafroma(
			dns64, NULL, NULL, fctx->res->view->aclenv, 0,
			(unsigned char *)&sockaddr.type.sin.sin_addr.s_addr,
			aaaa.s6_addr);
		if (result == ISC_R_SUCCESS) {
			char sockaddrbuf1[ISC_SOCKADDR_FORMATSIZE];
			char sockaddrbuf2[ISC_SOCKADDR_FORMATSIZE];

			/* format old address */
			isc_sockaddr_format(&sockaddr, sockaddrbuf1,
					    sizeof(sockaddrbuf1));

			/* replace address */
			isc_sockaddr_fromin6(&sockaddr, &aaaa,
					     ntohs(sockaddr.type.sin.sin_port));
			addrinfo->sockaddr = sockaddr;

			/* format new address */
			isc_sockaddr_format(&sockaddr, sockaddrbuf2,
					    sizeof(sockaddrbuf2));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_DEBUG(3),
				      "Using DNS64 address %s to talk to %s\n",
				      sockaddrbuf2, sockaddrbuf1);
		}
	}

	/*
	 * Check if the address is in the peers list and has a special
	 * confguration.
	 */
	if (res->view->peers != NULL) {
		dns_peer_t *peer = NULL;
		isc_netaddr_t dstip;
		bool usetcp = false;
		isc_netaddr_fromsockaddr(&dstip, &sockaddr);
		result = dns_peerlist_peerbyaddr(res->view->peers, &dstip,
						 &peer);
		if (result == ISC_R_SUCCESS) {
			result = dns_peer_getquerysource(peer, &addr);
			if (result == ISC_R_SUCCESS) {
				have_addr = true;
			}
			result = dns_peer_getforcetcp(peer, &usetcp);
			if (result == ISC_R_SUCCESS && usetcp) {
				options |= DNS_FETCHOPT_TCP;
			}
		}
	}

	/*
	 * If this server has already been tried at least twice in this
	 * fetch context after the previous attempt timed out, force TCP
	 * for this attempt.  The decision must be made here, before the
	 * dispatch type is chosen below, so that the dispatch and the
	 * DNS_FETCHOPT_TCP flag agree.
	 */
	if (fctx->timeout && fctx->timeouts >= 2U &&
	    (options & DNS_FETCHOPT_NOEDNS0) == 0 &&
	    (options & DNS_FETCHOPT_TCP) == 0)
	{
		struct tried *tried = triededns(fctx, &sockaddr);
		if (tried != NULL && tried->count >= 2U) {
			options |= DNS_FETCHOPT_TCP;
		}
	}

	/*
	 * Allow an additional second for the kernel to resend the SYN
	 * (or SYN without ECN in the case of stupid firewalls blocking
	 * ECN negotiation) over the current RTT estimate.
	 */
	if ((options & DNS_FETCHOPT_TCP) != 0) {
		srtt += US_PER_SEC;
	}

	/*
	 * A forwarder needs to make multiple queries. Give it at least
	 * a second to do these in.
	 */
	if (ISFORWARDER(addrinfo) && srtt < US_PER_SEC) {
		srtt = US_PER_SEC;
	}

	fctx_setretryinterval(fctx, srtt);
	if (isc_interval_iszero(&fctx->interval)) {
		FCTXTRACE("fetch expired");
		dns_ede_add(&fctx->edectx, DNS_EDE_NOREACHABLEAUTH, NULL);
		return ISC_R_TIMEDOUT;
	}

	INSIST(ISC_LIST_EMPTY(fctx->validators));

	query = isc_mem_get(fctx->mctx, sizeof(*query));
	*query = (resquery_t){
		.options = options,
		.addrinfo = addrinfo,
		.link = ISC_LINK_INITIALIZER,
	};

#if DNS_RESOLVER_TRACE
	fprintf(stderr, "rctx_init:%s:%s:%d:%p->references = 1\n", __func__,
		__FILE__, __LINE__, query);
#endif
	isc_refcount_init(&query->references, 1);

	/*
	 * Note that the caller MUST guarantee that 'addrinfo' will
	 * remain valid until this query is canceled.
	 */

	dns_message_create(fctx->mctx, fctx->res->namepools[fctx->tid],
			   fctx->res->rdspools[fctx->tid],
			   DNS_MESSAGE_INTENTPARSE, &query->rmessage);
	query->start = isc_time_now();

	/*
	 * If this is a TCP query, then we need to make a socket and
	 * a dispatch for it here.  Otherwise we use the resolver's
	 * shared dispatch.
	 */
	if ((query->options & DNS_FETCHOPT_TCP) != 0) {
		int pf;

		pf = isc_sockaddr_pf(&sockaddr);
		if (!have_addr) {
			switch (pf) {
			case PF_INET:
				result = dns_dispatch_getlocaladdress(
					res->dispatches4->dispatches[0], &addr);
				break;
			case PF_INET6:
				result = dns_dispatch_getlocaladdress(
					res->dispatches6->dispatches[0], &addr);
				break;
			default:
				result = ISC_R_NOTIMPLEMENTED;
				break;
			}
			if (result != ISC_R_SUCCESS) {
				goto cleanup_query;
			}
		}
		isc_sockaddr_setport(&addr, 0);

		result = dns_dispatch_createtcp(fctx->dispatchmgr, &addr,
						&sockaddr, addrinfo->transport,
						DNS_DISPATCHTYPE_RESOLVER, 0,
						&query->dispatch);
		if (result != ISC_R_SUCCESS) {
			goto cleanup_query;
		}

		FCTXTRACE("connecting via TCP");
	} else {
		if (have_addr) {
			result = dns_dispatch_createudp(
				fctx->dispatchmgr, &addr, &query->dispatch);
			if (result != ISC_R_SUCCESS) {
				goto cleanup_query;
			}
		} else {
			switch (isc_sockaddr_pf(&sockaddr)) {
			case PF_INET:
				dns_dispatch_attach(
					dns_resolver_dispatchv4(res),
					&query->dispatch);
				break;
			case PF_INET6:
				dns_dispatch_attach(
					dns_resolver_dispatchv6(res),
					&query->dispatch);
				break;
			default:
				result = ISC_R_NOTIMPLEMENTED;
				goto cleanup_query;
			}
		}

		/*
		 * We should always have a valid dispatcher here.  If we
		 * don't support a protocol family, then its dispatcher
		 * will be NULL, but we shouldn't be finding addresses
		 * for protocol types we don't support, so the
		 * dispatcher we found should never be NULL.
		 */
		INSIST(query->dispatch != NULL);
	}

	LOCK(&fctx->lock);
	INSIST(!SHUTTINGDOWN(fctx));
	fetchctx_attach(fctx, &query->fctx);
	query->magic = QUERY_MAGIC;

	/*
	 * A forwarder gets the client subnet option for each name in
	 * 'ecs-zones'.  An authoritative server gets it only when its
	 * domain is in 'ecs-zones': the servers of the root and of the
	 * parent domains must not see the client subnet.
	 */
	if (ISFORWARDER(addrinfo)) {
		if ((query->options & DNS_FETCHOPT_ECSPRIVATE) != 0) {
			query->options |= DNS_FETCHOPT_SENDECS;
		}
	} else if ((query->options & DNS_FETCHOPT_SENDECS) != 0 &&
		   !dns_ecszones_name_allowed(res->view->ecszones, fctx->domain,
					      NULL, NULL))
	{
		query->options &= ~DNS_FETCHOPT_SENDECS;
	}

	if ((query->options & DNS_FETCHOPT_TCP) == 0) {
		if (dns_adb_overquota(fctx->adb, addrinfo)) {
			UNLOCK(&fctx->lock);
			result = ISC_R_QUOTA;
			goto cleanup_dispatch;
		}

		/* Inform the ADB that we're starting a UDP fetch */
		dns_adb_beginudpfetch(fctx->adb, addrinfo);
	}

	ISC_LIST_APPEND(fctx->queries, query, link);
	atomic_fetch_add_relaxed(&fctx->nqueries, 1);
	UNLOCK(&fctx->lock);

	/* Set up the dispatch and set the query ID */
	const unsigned int timeout_ms = isc_interval_ms(&fctx->interval);
	result = dns_dispatch_add(query->dispatch, fctx->loop, 0, timeout_ms,
				  timeout_ms, &sockaddr, addrinfo->transport,
				  tlsctx_cache, resquery_connected,
				  resquery_senddone, resquery_response, query,
				  &query->id, &query->dispentry);
	if (result != ISC_R_SUCCESS) {
		goto cleanup_udpfetch;
	}

	/* Connect the socket */
	resquery_ref(query);
	result = dns_dispatch_connect(query->dispentry);

	if (result != ISC_R_SUCCESS && (query->options & DNS_FETCHOPT_TCP) != 0)
	{
		int log_level = ISC_LOG_NOTICE;
		if (isc_log_wouldlog(log_level)) {
			char peerbuf[ISC_SOCKADDR_FORMATSIZE];

			isc_sockaddr_format(&sockaddr, peerbuf,
					    ISC_SOCKADDR_FORMATSIZE);

			isc_log_write(
				DNS_LOGCATEGORY_RESOLVER,
				DNS_LOGMODULE_RESOLVER, log_level,
				"Unable to establish a connection to %s: %s",
				peerbuf, isc_result_totext(result));
		}
		dns_dispatch_done(&query->dispentry);
		resquery_unref(query);
		goto cleanup_fetch;
	} else {
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
	}

	return result;

cleanup_udpfetch:
	if (!RESQUERY_CANCELED(query)) {
		if ((query->options & DNS_FETCHOPT_TCP) == 0) {
			/* Inform the ADB that we're ending a UDP fetch */
			dns_adb_endudpfetch(fctx->adb, addrinfo);
		}
	}

cleanup_fetch:
	LOCK(&fctx->lock);
	if (ISC_LINK_LINKED(query, link)) {
		atomic_fetch_sub_release(&fctx->nqueries, 1);
		ISC_LIST_UNLINK(fctx->queries, query, link);
	}
	UNLOCK(&fctx->lock);

cleanup_dispatch:
	fetchctx_detach(&query->fctx);

	if (query->dispatch != NULL) {
		dns_dispatch_detach(&query->dispatch);
	}

cleanup_query:
	query->magic = 0;
	dns_message_detach(&query->rmessage);
	isc_mem_put(fctx->mctx, query, sizeof(*query));

	return result;
}

static struct tried *
triededns(fetchctx_t *fctx, isc_sockaddr_t *address) {
	ISC_LIST_FOREACH(fctx->edns, tried, link) {
		if (isc_sockaddr_equal(&tried->addr, address)) {
			return tried;
		}
	}

	return NULL;
}

static void
add_triededns(fetchctx_t *fctx, isc_sockaddr_t *address) {
	struct tried *tried = triededns(fctx, address);
	if (tried != NULL) {
		tried->count++;
		return;
	}

	tried = isc_mem_get(fctx->mctx, sizeof(*tried));
	tried->addr = *address;
	tried->count = 1;
	ISC_LIST_INITANDAPPEND(fctx->edns, tried, link);
}

static size_t
addr2buf(void *buf, const size_t bufsize, const isc_sockaddr_t *sockaddr) {
	isc_netaddr_t netaddr;
	isc_netaddr_fromsockaddr(&netaddr, sockaddr);
	switch (netaddr.family) {
	case AF_INET:
		INSIST(bufsize >= 4);
		memmove(buf, &netaddr.type.in, 4);
		return 4;
	case AF_INET6:
		INSIST(bufsize >= 16);
		memmove(buf, &netaddr.type.in6, 16);
		return 16;
	default:
		UNREACHABLE();
	}
	return 0;
}

static size_t
add_serveraddr(uint8_t *buf, const size_t bufsize, const resquery_t *query) {
	return addr2buf(buf, bufsize, &query->addrinfo->sockaddr);
}

/*
 * Client cookie is 8 octets.
 * Server cookie is [8..32] octets.
 */
#define CLIENT_COOKIE_SIZE 8U
#define COOKIE_BUFFER_SIZE (8U + 32U)

static void
compute_cc(const resquery_t *query, uint8_t *cookie, const size_t len) {
	INSIST(len >= CLIENT_COOKIE_SIZE);
	STATIC_ASSERT(sizeof(query->fctx->res->view->secret) >=
			      ISC_SIPHASH24_KEY_LENGTH,
		      "The view->secret size can't fit SipHash 2-4 key "
		      "length");

	uint8_t buf[16] ISC_NONSTRING = { 0 };
	size_t buflen = add_serveraddr(buf, sizeof(buf), query);

	uint8_t digest[ISC_SIPHASH24_TAG_LENGTH] ISC_NONSTRING = { 0 };
	isc_siphash24(query->fctx->res->view->secret, buf, buflen, true,
		      digest);
	memmove(cookie, digest, CLIENT_COOKIE_SIZE);
}

static bool
issecuredomain(fetchctx_t *fctx, const dns_name_t *name, dns_rdatatype_t type,
	       isc_stdtime_t now) {
	dns_name_t suffix;
	unsigned int labels;
	bool secure_domain, nta = false;

	/*
	 * For DS variants we need to check fom the parent domain,
	 * since there may be a negative trust anchor for the name,
	 * while the enclosing domain where the DS record lives is
	 * under a secure entry point.
	 */
	labels = dns_name_countlabels(name);
	if (dns_rdatatype_atparent(type) && labels > 1) {
		dns_name_init(&suffix);
		dns_name_getlabelsequence(name, 1, labels - 1, &suffix);
		name = &suffix;
	}

	secure_domain = dns_view_issecuredomain(fctx->res->view, name, now,
						CHECKNTA(fctx), &nta);

	/*
	 * A covering negative trust anchor suppressed DNSSEC validation for
	 * an otherwise secure name (RFC 7646). Disclose that to the client
	 * via an Extended DNS Error (draft-farrokhi-dnsop-ede-nta). Duplicate
	 * codes are coalesced by dns_ede_add(), so this is emitted at most
	 * once per fetch.
	 */
	if (nta) {
		dns_ede_add(&fctx->edectx, DNS_EDE_NTA, NULL);
	}

	return secure_domain;
}

static isc_result_t
resquery_send(resquery_t *query) {
	isc_result_t result;
	fetchctx_t *fctx = query->fctx;
	dns_resolver_t *res = fctx->res;
	isc_buffer_t buffer;
	dns_linkedname_t *qname = NULL;
	dns_rdataset_t *qrdataset = NULL;
	isc_region_t r;
	isc_netaddr_t ipaddr;
	dns_tsigkey_t *tsigkey = NULL;
	dns_peer_t *peer = NULL;
	dns_compress_t cctx;
	bool useedns;
	bool tcp = ((query->options & DNS_FETCHOPT_TCP) != 0);
	uint16_t hint = 0, udpsize = 0; /* No EDNS */
	isc_sockaddr_t localaddr, *la = NULL;
#ifdef HAVE_DNSTAP
	unsigned char zone[DNS_NAME_MAXWIRE];
	dns_transport_type_t transport_type;
	dns_dtmsgtype_t dtmsgtype;
	isc_region_t zr;
	isc_buffer_t zb;
#endif /* HAVE_DNSTAP */

	QTRACE("send");

	if (atomic_load_acquire(&res->exiting)) {
		FCTXTRACE("resquery_send: resolver shutting down");
		return ISC_R_SHUTTINGDOWN;
	}

	dns_message_gettempname(fctx->qmessage, &qname);
	dns_message_gettemprdataset(fctx->qmessage, &qrdataset);

	fctx->qmessage->opcode = dns_opcode_query;

	/*
	 * Set up question.
	 */
	dns_name_clone(fctx->name, dns_name(qname));
	dns_rdataset_makequestion(qrdataset, res->rdclass, fctx->type);
	ISC_LIST_APPEND(qname->list, qrdataset, link);
	dns_message_addname(fctx->qmessage, qname, DNS_SECTION_QUESTION);

	/*
	 * Set RD if the client has requested that we do a recursive
	 * query, or if we're sending to a forwarder.
	 */
	if ((query->options & DNS_FETCHOPT_RECURSIVE) != 0 ||
	    ISFORWARDER(query->addrinfo))
	{
		fctx->qmessage->flags |= DNS_MESSAGEFLAG_RD;
	}

	/*
	 * Set CD if the client says not to validate, or if the
	 * question is under a secure entry point and this is a
	 * recursive/forward query -- unless the client said not to.
	 */
	if ((query->options & DNS_FETCHOPT_NOCDFLAG) != 0) {
		/* Do nothing */
	} else if ((query->options & DNS_FETCHOPT_NOVALIDATE) != 0 ||
		   (query->options & DNS_FETCHOPT_TRYCD) != 0)
	{
		/*
		 * `DNS_FETCHOPT_TRYCD` has been set by the code processing a
		 * SERVFAIL response from a forwarder with CD=0. This is a
		 * second (and last) attempt to resend the query with CD=1 to
		 * the same server.
		 */
		fctx->qmessage->flags |= DNS_MESSAGEFLAG_CD;
	} else if (res->view->enablevalidation &&
		   ((fctx->qmessage->flags & DNS_MESSAGEFLAG_RD) != 0))
	{
		/*
		 * RD flag is set, meaning either that the client requests
		 * recursion or (non exclusive) we are asking a forwarder. The
		 * logic about CD doesn't matter in the non-forwarder case, but
		 * doesn't harm either (as an authoritative server will ignore
		 * this). However, for the forwarder case, it means the
		 * forwarder will attempt the validation.
		 *
		 * The query is sent with CD=0, and `DNS_FETCHOPT_TRYNOCD`
		 * enables the code processing the response to know (if this is
		 * a forwarder, which is re-checked in the code processing the
		 * response) that we can re-send the query again, one more time,
		 * with CD=1 (leaving the resolver doing the validation itself).
		 */
		query->options |= DNS_FETCHOPT_TRYNOCD;
	}

	/*
	 * We don't have to set opcode because it defaults to query.
	 */
	fctx->qmessage->id = query->id;

	/*
	 * Convert the question to wire format.
	 */
	dns_compress_init(&cctx, fctx->mctx, 0);

	isc_buffer_init(&buffer, query->data, sizeof(query->data));
	result = dns_message_renderbegin(fctx->qmessage, &cctx, &buffer);
	if (result != ISC_R_SUCCESS) {
		goto cleanup_message;
	}

	result = dns_message_rendersection(fctx->qmessage, DNS_SECTION_QUESTION,
					   0);
	if (result != ISC_R_SUCCESS) {
		goto cleanup_message;
	}

	isc_netaddr_fromsockaddr(&ipaddr, &query->addrinfo->sockaddr);
	(void)dns_peerlist_peerbyaddr(fctx->res->view->peers, &ipaddr, &peer);

	if (peer != NULL) {
		bool supportecs = true;

		(void)dns_peer_getsupportecs(peer, &supportecs);
		if (!supportecs) {
			query->options &= ~DNS_FETCHOPT_SENDECS;
		}
		(void)dns_peer_getignoreecs(peer, &query->ignoreecs);
	}

	/*
	 * The ADB does not know about servers with "edns no".  Check
	 * this, and then inform the ADB for future use.
	 */
	if ((query->addrinfo->flags & FCTX_ADDRINFO_NOEDNS0) == 0 &&
	    peer != NULL &&
	    dns_peer_getsupportedns(peer, &useedns) == ISC_R_SUCCESS &&
	    !useedns)
	{
		query->options |= DNS_FETCHOPT_NOEDNS0;
		dns_adb_changeflags(fctx->adb, query->addrinfo,
				    FCTX_ADDRINFO_NOEDNS0,
				    FCTX_ADDRINFO_NOEDNS0);
	}

	/* Sync NOEDNS0 flag in addrinfo->flags and options now. */
	if ((query->addrinfo->flags & FCTX_ADDRINFO_NOEDNS0) != 0) {
		query->options |= DNS_FETCHOPT_NOEDNS0;
	}

	if (fctx->timeout && (query->options & DNS_FETCHOPT_NOEDNS0) == 0 &&
	    (query->options & DNS_FETCHOPT_TCP) == 0)
	{
		isc_sockaddr_t *sockaddr = &query->addrinfo->sockaddr;
		struct tried *tried = triededns(fctx, sockaddr);

		/*
		 * If this is the first timeout for this server in this
		 * fetch context, try setting EDNS UDP buffer size to
		 * the largest UDP response size we have seen from this
		 * server so far.
		 */
		if (tried != NULL && tried->count == 1U) {
			hint = dns_adb_getudpsize(fctx->adb, query->addrinfo);
		}
	}
	fctx->timeout = false;

	/*
	 * Use EDNS0, unless the caller doesn't want it, or we know that
	 * the remote server doesn't like it.
	 */
	if ((query->options & DNS_FETCHOPT_NOEDNS0) == 0) {
		if ((query->addrinfo->flags & FCTX_ADDRINFO_NOEDNS0) == 0) {
			uint16_t peerudpsize = 0;
			unsigned int version = DNS_EDNS_VERSION;
			unsigned int flags = query->addrinfo->flags;
			bool reqnsid = res->view->requestnsid;
			bool sendcookie = res->view->sendcookie;
			bool reqzoneversion = res->view->requestzoneversion;
			bool tcpkeepalive = false;
			unsigned char cookie[COOKIE_BUFFER_SIZE];
			uint16_t padding = 0;

			/*
			 * Set the default UDP size to what was
			 * configured as 'edns-buffer-size'
			 */
			udpsize = res->view->udpsize;

			/*
			 * This server timed out for the first time in
			 * this fetch context and we received a response
			 * from it before (either in this fetch context
			 * or in a different one).  Set 'udpsize' to the
			 * size of the largest UDP response we have
			 * received from this server so far.
			 */
			if (hint != 0U) {
				udpsize = hint;
			}

			/*
			 * If a fixed EDNS UDP buffer size is configured
			 * for this server, make sure we obey that.
			 */
			if (peer != NULL) {
				(void)dns_peer_getudpsize(peer, &peerudpsize);
				if (peerudpsize != 0) {
					udpsize = peerudpsize;
				}
			}

			if ((flags & DNS_FETCHOPT_EDNSVERSIONSET) != 0) {
				version = flags & DNS_FETCHOPT_EDNSVERSIONMASK;
				version >>= DNS_FETCHOPT_EDNSVERSIONSHIFT;
			}

			/* Request NSID/COOKIE/VERSION for current peer?
			 */
			if (peer != NULL) {
				uint8_t ednsversion;
				result = dns_peer_getednsversion(peer,
								 &ednsversion);
				if (result == ISC_R_SUCCESS &&
				    ednsversion < version)
				{
					version = ednsversion;
				}
				(void)dns_peer_getrequestnsid(peer, &reqnsid);
				(void)dns_peer_getrequestzoneversion(
					peer, &reqzoneversion);
				(void)dns_peer_getsendcookie(peer, &sendcookie);
			}
			if (NOCOOKIE(query->addrinfo)) {
				sendcookie = false;
			}

			query->ednsversion = version;
			dns_message_ednsinit(fctx->qmessage, version, udpsize,
					     DNS_MESSAGEEXTFLAG_DO, 0);

			if (reqnsid) {
				dns_ednsopt_t option = {
					.code = DNS_OPT_NSID,
				};
				result = dns_message_ednsaddopt(fctx->qmessage,
								&option);
				if (result != ISC_R_SUCCESS) {
					goto cleanup_message;
				}
			}
			if (reqzoneversion) {
				dns_ednsopt_t option = {
					.code = DNS_OPT_ZONEVERSION,
				};
				result = dns_message_ednsaddopt(fctx->qmessage,
								&option);
				if (result != ISC_R_SUCCESS) {
					goto cleanup_message;
				}
			}
			if (sendcookie) {
				dns_ednsopt_t option = {
					.code = DNS_OPT_COOKIE,
				};
				option.length = (uint16_t)dns_adb_getcookie(
					query->addrinfo, cookie,
					sizeof(cookie));
				if (option.length != 0) {
					option.value = cookie;
					inc_stats(
						fctx->res,
						dns_resstatscounter_cookieout);
				} else {
					compute_cc(query, cookie,
						   CLIENT_COOKIE_SIZE);
					option.value = cookie;
					option.length = CLIENT_COOKIE_SIZE;
					inc_stats(
						fctx->res,
						dns_resstatscounter_cookienew);
				}
				result = dns_message_ednsaddopt(fctx->qmessage,
								&option);
				if (result != ISC_R_SUCCESS) {
					goto cleanup_message;
				}
			}

			/* Add TCP keepalive option if appropriate */
			if ((peer != NULL) && tcp) {
				(void)dns_peer_gettcpkeepalive(peer,
							       &tcpkeepalive);
			}
			if (tcpkeepalive) {
				dns_ednsopt_t option = {
					.code = DNS_OPT_TCP_KEEPALIVE,
				};
				result = dns_message_ednsaddopt(fctx->qmessage,
								&option);
				if (result != ISC_R_SUCCESS) {
					goto cleanup_message;
				}
			}

			/* Add PAD for current peer? Require TCP for now
			 */
			if ((peer != NULL) && tcp) {
				(void)dns_peer_getpadding(peer, &padding);
			}
			if (padding != 0) {
				dns_ednsopt_t option = {
					.code = DNS_OPT_PAD,
				};
				result = dns_message_ednsaddopt(fctx->qmessage,
								&option);
				if (result != ISC_R_SUCCESS) {
					goto cleanup_message;
				}
				dns_message_setpadding(fctx->qmessage, padding);
			}

			if ((query->options & DNS_FETCHOPT_SENDECS) != 0) {
				unsigned char ecsbuf[4 + 16];
				dns_ednsopt_t option = {
					.code = DNS_OPT_CLIENT_SUBNET,
					.value = ecsbuf,
				};

				option.length = ecs_towire(
					&fctx->ecs, ipaddr.family, ecsbuf);
				result = dns_message_ednsaddopt(fctx->qmessage,
								&option);
				if (result != ISC_R_SUCCESS) {
					goto cleanup_message;
				}
				inc_stats(res, dns_resstatscounter_ecsout);
			}

			result = dns_message_setopt(fctx->qmessage);
			if (result == ISC_R_SUCCESS) {
				if (reqnsid) {
					query->options |= DNS_FETCHOPT_WANTNSID;
				}
				if (reqzoneversion) {
					query->options |=
						DNS_FETCHOPT_WANTZONEVERSION;
				}
			} else {
				/*
				 * We couldn't add the OPT, but we'll
				 * press on. We're not using EDNS0, so
				 * set the NOEDNS0 bit.
				 */
				query->options |= DNS_FETCHOPT_NOEDNS0;
				query->ednsversion = -1;
				udpsize = 0;
			}
		} else {
			/*
			 * We know this server doesn't like EDNS0, so we
			 * won't use it.  Set the NOEDNS0 bit since
			 * we're not using EDNS0.
			 */
			query->options |= DNS_FETCHOPT_NOEDNS0;
			query->ednsversion = -1;
		}
	} else {
		query->ednsversion = -1;
	}

	/*
	 * Record the UDP EDNS size chosen.
	 */
	query->udpsize = udpsize;

	add_triededns(fctx, &query->addrinfo->sockaddr);

	/*
	 * Clear CD if EDNS is not in use.  The query has no client subnet
	 * option then.
	 */
	if ((query->options & DNS_FETCHOPT_NOEDNS0) != 0) {
		fctx->qmessage->flags &= ~DNS_MESSAGEFLAG_CD;
		query->options &= ~DNS_FETCHOPT_SENDECS;
	}

	/*
	 * Add TSIG record tailored to the current recipient.
	 */
	result = dns_view_getpeertsig(fctx->res->view, &ipaddr, &tsigkey);
	if (result != ISC_R_SUCCESS && result != ISC_R_NOTFOUND) {
		goto cleanup_message;
	}

	if (tsigkey != NULL) {
		result = dns_message_settsigkey(fctx->qmessage, tsigkey);
		dns_tsigkey_detach(&tsigkey);
		if (result != ISC_R_SUCCESS) {
			goto cleanup_message;
		}
	}

	result = dns_message_rendersection(fctx->qmessage,
					   DNS_SECTION_ADDITIONAL, 0);
	if (result != ISC_R_SUCCESS) {
		goto cleanup_message;
	}

	result = dns_message_renderend(fctx->qmessage);
	if (result != ISC_R_SUCCESS) {
		goto cleanup_message;
	}

#ifdef HAVE_DNSTAP
	memset(&zr, 0, sizeof(zr));
	isc_buffer_init(&zb, zone, sizeof(zone));
	dns_compress_setpermitted(&cctx, false);
	result = dns_name_towire(fctx->domain, &cctx, &zb);
	if (result == ISC_R_SUCCESS) {
		isc_buffer_usedregion(&zb, &zr);
	}
#endif /* HAVE_DNSTAP */

	if (dns_message_gettsigkey(fctx->qmessage) != NULL) {
		dns_tsigkey_attach(dns_message_gettsigkey(fctx->qmessage),
				   &query->tsigkey);
		result = dns_message_getquerytsig(fctx->qmessage, fctx->mctx,
						  &query->tsig);
		if (result != ISC_R_SUCCESS) {
			goto cleanup_message;
		}
	}

	/*
	 * Log the outgoing packet.
	 */
	result = dns_dispentry_getlocaladdress(query->dispentry, &localaddr);
	if (result == ISC_R_SUCCESS) {
		la = &localaddr;
	}

	dns_message_logpacketfromto(
		fctx->qmessage, "sending packet", la,
		&query->addrinfo->sockaddr, DNS_LOGCATEGORY_RESOLVER,
		DNS_LOGMODULE_PACKETS, ISC_LOG_DEBUG(11), fctx->mctx);

	/*
	 * We're now done with the query message.
	 */
	dns_compress_invalidate(&cctx);
	dns_message_reset(fctx->qmessage, DNS_MESSAGE_INTENTRENDER);

	isc_buffer_usedregion(&buffer, &r);

	resquery_ref(query);
	dns_dispatch_send(query->dispentry, &r);

	QTRACE("sent");

#ifdef HAVE_DNSTAP
	/*
	 * Log the outgoing query via dnstap.
	 */
	if (ISFORWARDER(query->addrinfo)) {
		dtmsgtype = DNS_DTTYPE_FQ;
	} else {
		dtmsgtype = DNS_DTTYPE_RQ;
	}

	if (query->addrinfo->transport != NULL) {
		transport_type =
			dns_transport_get_type(query->addrinfo->transport);
	} else if ((query->options & DNS_FETCHOPT_TCP) != 0) {
		transport_type = DNS_TRANSPORT_TCP;
	} else {
		transport_type = DNS_TRANSPORT_UDP;
	}

	dns_dt_send(fctx->res->view, dtmsgtype, la, &query->addrinfo->sockaddr,
		    transport_type, &zr, &query->start, NULL, &buffer);
#endif /* HAVE_DNSTAP */

	return ISC_R_SUCCESS;

cleanup_message:
	dns_compress_invalidate(&cctx);

	dns_message_reset(fctx->qmessage, DNS_MESSAGE_INTENTRENDER);

	/*
	 * Stop the dispatcher from listening.
	 */
	dns_dispatch_done(&query->dispentry);

	return result;
}

static void
resquery_connected(isc_result_t eresult, isc_region_t *region, void *arg) {
	resquery_t *query = (resquery_t *)arg;
	resquery_t *copy = query;
	isc_result_t result;
	fetchctx_t *fctx = NULL;
	dns_resolver_t *res = NULL;
	int pf;

	REQUIRE(VALID_QUERY(query));

	QTRACE("connected");

	UNUSED(region);

	fctx = query->fctx;

	REQUIRE(VALID_FCTX(fctx));
	REQUIRE(fctx->tid == isc_tid());

	res = fctx->res;

	if (RESQUERY_CANCELED(query)) {
		goto detach;
	}

	if (atomic_load_acquire(&fctx->res->exiting)) {
		eresult = ISC_R_SHUTTINGDOWN;
	}

	/*
	 * The reference counting of resquery objects is complex:
	 *
	 * 1. attached in fctx_query()
	 * 2. attached prior to dns_dispatch_connect(), detached in
	 *    resquery_connected()
	 * 3. attached prior to dns_dispatch_send(), detached in
	 *    resquery_senddone()
	 * 4. finally detached in fctx_cancelquery()
	 *
	 * On error conditions, it's necessary to call fctx_cancelquery()
	 * from resquery_connected() or _senddone(), detaching twice
	 * within the same function. To make it clear that's what's
	 * happening, we cancel-and-detach 'copy' and detach 'query',
	 * which are both pointing to the same object.
	 */
	switch (eresult) {
	case ISC_R_SUCCESS:
		/*
		 * We are connected. Send the query.
		 */

		result = resquery_send(query);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE("query canceled: resquery_send() failed; "
				  "responding");

			fctx_cancelquery(&copy, NULL, false, false);
			fctx_failure_detach(&fctx, result);
			break;
		}

		fctx->querysent++;

		pf = isc_sockaddr_pf(&query->addrinfo->sockaddr);
		if (pf == PF_INET) {
			inc_stats(res, dns_resstatscounter_queryv4);
		} else {
			inc_stats(res, dns_resstatscounter_queryv6);
		}
		if (res->querystats != NULL) {
			dns_rdatatypestats_increment(res->querystats,
						     fctx->type);
		}
		break;

	case ISC_R_CANCELED:
	case ISC_R_SHUTTINGDOWN:
		FCTXTRACE3("shutdown in resquery_connected()", eresult);
		fctx_cancelquery(&copy, NULL, true, false);
		fctx_failure_detach(&fctx, eresult);
		break;

	case ISC_R_HOSTDOWN:
	case ISC_R_HOSTUNREACH:
	case ISC_R_NETDOWN:
	case ISC_R_NETUNREACH:
	case ISC_R_CONNREFUSED:
	case ISC_R_NOPERM:
	case ISC_R_ADDRNOTAVAIL:
	case ISC_R_CONNECTIONRESET:
	case ISC_R_TIMEDOUT:
		/*
		 * Do not query this server again in this fetch context.
		 */
		FCTXTRACE3("query failed in resquery_connected(): "
			   "no response",
			   eresult);
		add_bad(fctx, query->rmessage, query->addrinfo, eresult,
			badns_unreachable);
		fctx_cancelquery(&copy, NULL, true, false);

		FCTX_ATTR_CLR(fctx, FCTX_ATTR_ADDRWAIT);
		fctx_try(fctx, true);
		break;

	default:
		FCTXTRACE3("query canceled in resquery_connected() "
			   "due to unexpected result; responding",
			   eresult);

		fctx_cancelquery(&copy, NULL, false, false);
		fctx_failure_detach(&fctx, eresult);
		break;
	}

detach:
	resquery_detach(&query);
}

static isc_result_t
fctx_finddone_fail(fetchctx_t *fctx) {
	fctx->findfail++;

	/*
	 * There are still running ADB finds and these can be more successful.
	 */
	if (!ISC_LIST_EMPTY(fctx->pending_finds)) {
		return DNS_R_WAIT;
	}

	FCTX_ATTR_CLR(fctx, FCTX_ATTR_ADDRWAIT);

	/*
	 * There's something on the alternate list.  Try that.
	 */
	if (!ISC_LIST_EMPTY(fctx->res->alternates)) {
		return DNS_R_CONTINUE;
	}

	/*
	 * We've got nothing else to wait for and don't know the answer.
	 * There's nothing to do but fail the fctx.
	 */
	return ISC_R_FAILURE;
}

static void
fctx_finddone(void *arg) {
	dns_adbfind_t *find = (dns_adbfind_t *)arg;
	fetchctx_t *fctx = (fetchctx_t *)find->cbarg;
	isc_result_t result = ISC_R_SUCCESS;

	REQUIRE(VALID_FCTX(fctx));

	FCTXTRACE("finddone");

	REQUIRE(fctx->tid == isc_tid());

	LOCK(&fctx->lock);
	if (ISC_LINK_LINKED(find, publink)) {
		/*
		 * If we canceled the find directly in findname(),
		 * it won't be linked here as dns_adb_cancelfind()
		 * is not idempotent.
		 */
		fctx->pending_running--;
		ISC_LIST_UNLINK(fctx->pending_finds, find, publink);
	}

	if (ADDRWAIT(fctx)) {
		/*
		 * The fetch is waiting for a name to be found.
		 */
		INSIST(!SHUTTINGDOWN(fctx));
		if (dns_adb_findstatus(find) == DNS_ADB_MOREADDRESSES) {
			FCTX_ATTR_CLR(fctx, FCTX_ATTR_ADDRWAIT);
			result = DNS_R_CONTINUE;
		} else {
			result = fctx_finddone_fail(fctx);
		}
	}
	UNLOCK(&fctx->lock);

	switch (result) {
	case ISC_R_SUCCESS:
	case DNS_R_WAIT:
		break;
	case DNS_R_CONTINUE:
		fctx_try(fctx, true);
		break;
	default:
		FCTXTRACE2("fetch failed in finddone()",
			   isc_result_totext(result));
		fctx_failure_unref(fctx, result);
		break;
	}

	dns_adb_destroyfind(&find);

	fetchctx_detach(&fctx);
}

static bool
bad_server(fetchctx_t *fctx, isc_sockaddr_t *address) {
	ISC_LIST_FOREACH(fctx->bad, sa, link) {
		if (isc_sockaddr_equal(sa, address)) {
			return true;
		}
	}

	return false;
}

static bool
mark_bad(fetchctx_t *fctx) {
	bool all_bad = true;

#ifdef ENABLE_AFL
	if (dns_fuzzing_resolver) {
		return false;
	}
#endif /* ifdef ENABLE_AFL */

	/*
	 * Mark all known bad servers, so we don't try to talk to them
	 * again.
	 */

	/*
	 * Mark any bad nameservers.
	 */
	ISC_LIST_FOREACH(fctx->finds, curr, publink) {
		ISC_LIST_FOREACH(curr->list, addrinfo, publink) {
			if (bad_server(fctx, &addrinfo->sockaddr)) {
				addrinfo->flags |= FCTX_ADDRINFO_MARK;
			} else {
				all_bad = false;
			}
		}
	}

	/*
	 * Mark any bad forwarders.
	 */
	ISC_LIST_FOREACH(fctx->forwaddrs, addrinfo, publink) {
		if (bad_server(fctx, &addrinfo->sockaddr)) {
			addrinfo->flags |= FCTX_ADDRINFO_MARK;
		} else {
			all_bad = false;
		}
	}

	/*
	 * Mark any bad alternates.
	 */
	ISC_LIST_FOREACH(fctx->altfinds, curr, publink) {
		ISC_LIST_FOREACH(curr->list, addrinfo, publink) {
			if (bad_server(fctx, &addrinfo->sockaddr)) {
				addrinfo->flags |= FCTX_ADDRINFO_MARK;
			} else {
				all_bad = false;
			}
		}
	}

	ISC_LIST_FOREACH(fctx->altaddrs, addrinfo, publink) {
		if (bad_server(fctx, &addrinfo->sockaddr)) {
			addrinfo->flags |= FCTX_ADDRINFO_MARK;
		} else {
			all_bad = false;
		}
	}

	return all_bad;
}

static void
add_bad(fetchctx_t *fctx, dns_message_t *rmessage, dns_adbaddrinfo_t *addrinfo,
	isc_result_t reason, badnstype_t badtype) {
	char namebuf[DNS_NAME_FORMATSIZE];
	char addrbuf[ISC_SOCKADDR_FORMATSIZE];
	char classbuf[64];
	char typebuf[64];
	char code[64];
	isc_buffer_t b;
	isc_sockaddr_t *sa;
	const char *spc = "";
	isc_sockaddr_t *address = &addrinfo->sockaddr;

#ifdef ENABLE_AFL
	if (dns_fuzzing_resolver) {
		return;
	}
#endif /* ifdef ENABLE_AFL */

	if (reason == DNS_R_LAME) {
		fctx->lamecount++;
	} else {
		switch (badtype) {
		case badns_unreachable:
			fctx->neterr++;
			break;
		case badns_response:
			fctx->badresp++;
			break;
		case badns_validation:
			break; /* counted as 'valfail' */
		case badns_forwarder:
			/*
			 * We were called to prevent the given forwarder
			 * from being used again for this fetch context.
			 */
			break;
		}
	}

	if (bad_server(fctx, address)) {
		/*
		 * We already know this server is bad.
		 */
		return;
	}

	FCTXTRACE("add_bad");

	sa = isc_mem_get(fctx->mctx, sizeof(*sa));
	*sa = *address;
	ISC_LIST_INITANDAPPEND(fctx->bad, sa, link);

	if (reason == DNS_R_LAME) { /* already logged */
		return;
	}

	if (reason == DNS_R_UNEXPECTEDRCODE &&
	    rmessage->rcode == dns_rcode_servfail && ISFORWARDER(addrinfo))
	{
		return;
	}

	if (reason == DNS_R_UNEXPECTEDRCODE) {
		isc_buffer_init(&b, code, sizeof(code) - 1);
		dns_rcode_totext(rmessage->rcode, &b);
		code[isc_buffer_usedlength(&b)] = '\0';
		spc = " ";
	} else if (reason == DNS_R_UNEXPECTEDOPCODE) {
		isc_buffer_init(&b, code, sizeof(code) - 1);
		dns_opcode_totext((dns_opcode_t)rmessage->opcode, &b);
		code[isc_buffer_usedlength(&b)] = '\0';
		spc = " ";
	} else {
		code[0] = '\0';
	}
	dns_name_format(fctx->name, namebuf, sizeof(namebuf));
	dns_rdatatype_format(fctx->type, typebuf, sizeof(typebuf));
	dns_rdataclass_format(fctx->res->rdclass, classbuf, sizeof(classbuf));
	isc_sockaddr_format(address, addrbuf, sizeof(addrbuf));
	isc_log_write(DNS_LOGCATEGORY_LAME_SERVERS, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_INFO, "%s%s%s resolving '%s/%s/%s': %s", code,
		      spc, isc_result_totext(reason), namebuf, typebuf,
		      classbuf, addrbuf);
}

/*
 * Return true iff the ADB find has an already pending fetch for 'type'.  This
 * is used to find out whether we're in a loop, where a fetch is waiting for a
 * find which is waiting for that same fetch. So if the current find actually
 * started the fetch, we know it can't be a loop, so we returns false.
 *
 * Note: This could be done with either an equivalence check (e.g.,
 * query_pending == DNS_ADBFIND_INET) or with a bit check, as below.  If
 * we checked for equivalence, that would mean we could only detect a loop
 * when there is exactly one pending fetch, and we're it. If there were
 * pending fetches for *both* address families, then a loop would be
 * undetected.
 *
 * However, using a bit check means that in theory, an ADB find might be
 * aborted that could have succeeded, if the other fetch had returned an
 * answer.
 *
 * Since there's a good chance the server is broken and won't answer either
 * query, and since an ADB find with two pending fetches is a very rare
 * occurrence anyway, we regard this theoretical SERVFAIL as the lesser
 * evil.
 */
static bool
already_waiting_for(dns_adbfind_t *find, dns_rdatatype_t type) {
	if ((find->options & DNS_ADBFIND_STARTEDFETCH) != 0) {
		return false;
	}

	switch (type) {
	case dns_rdatatype_a:
		return (find->query_pending & DNS_ADBFIND_INET) != 0;
	case dns_rdatatype_aaaa:
		return (find->query_pending & DNS_ADBFIND_INET6) != 0;
	default:
		return false;
	}
}

static void
findname(fetchctx_t *fctx, const dns_name_t *name, in_port_t port,
	 unsigned int options, unsigned int flags, isc_stdtime_t now,
	 bool *overquota, bool *need_alternate, bool *have_address,
	 size_t maxfindlen, size_t *findlen) {
	dns_adbfind_t *find = NULL;
	dns_resolver_t *res = fctx->res;
	bool unshared = ((fctx->options & DNS_FETCHOPT_UNSHARED) != 0);
	isc_result_t result;

	FCTXTRACE("FINDNAME");

	/*
	 * If this name is a subdomain of the query domain, tell
	 * the ADB to start looking using zone/hint data. This keeps us
	 * from getting stuck if the nameserver is beneath the zone cut
	 * and we don't know its address (e.g. because the A record has
	 * expired).
	 */
	if (dns_name_issubdomain(name, fctx->domain)) {
		options |= DNS_ADBFIND_STARTATZONE;
	}

	/*
	 * Exempt prefetches from ADB quota.
	 */
	if ((fctx->options & DNS_FETCHOPT_PREFETCH) != 0) {
		options |= DNS_ADBFIND_QUOTAEXEMPT;
	}

	/*
	 * Pass through NOVALIDATE to any lookups ADB makes.
	 */
	if ((fctx->options & DNS_FETCHOPT_NOVALIDATE) != 0) {
		options |= DNS_ADBFIND_NOVALIDATE;
	}

	/*
	 * See what we know about this address.
	 */
	INSIST(!SHUTTINGDOWN(fctx));
	fetchctx_ref(fctx);
	result = dns_adb_createfind(fctx->adb, fctx->loop, fctx_finddone, fctx,
				    name, options, now, res->view->dstport,
				    fctx->depth + 1, fctx->qc, fctx->gqc, fctx,
				    maxfindlen, &find, findlen);

	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_DEBUG(3), "fctx %p(%s): createfind for %s - %s",
		      fctx, fctx->info, fctx->clientstr,
		      isc_result_totext(result));

	if (result != ISC_R_SUCCESS) {
		if (result == DNS_R_ALIAS) {
			char namebuf[DNS_NAME_FORMATSIZE];

			/*
			 * XXXRTH  Follow the CNAME/DNAME chain?
			 */
			dns_adb_destroyfind(&find);
			fctx->adberr++;
			dns_name_format(name, namebuf, sizeof(namebuf));
			isc_log_write(DNS_LOGCATEGORY_CNAME,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_INFO,
				      "skipping nameserver '%s' because it "
				      "is a CNAME, while resolving '%s'",
				      namebuf, fctx->info);
		}
		fetchctx_detach(&fctx);
		return;
	}

	if (!ISC_LIST_EMPTY(find->list)) {
		/*
		 * We have at least some of the addresses for the
		 * name.
		 */
		INSIST((find->options & DNS_ADBFIND_WANTEVENT) == 0);
		if (flags != 0 || port != 0) {
			ISC_LIST_FOREACH(find->list, ai, publink) {
				ai->flags |= flags;
				if (port != 0) {
					isc_sockaddr_setport(&ai->sockaddr,
							     port);
				}
			}
		}

		if ((flags & FCTX_ADDRINFO_DUALSTACK) != 0) {
			ISC_LIST_APPEND(fctx->altfinds, find, publink);
		} else {
			ISC_LIST_APPEND(fctx->finds, find, publink);
		}
		SET_IF_NOT_NULL(have_address, true);
		return;
	}

	/*
	 * We don't know any of the addresses for this name.
	 *
	 * The find may be waiting on a resolver fetch for a server
	 * address. We need to make sure it isn't waiting before *this*
	 * fetch, because if it is, we won't be answering it and it
	 * won't be answering us.
	 */
	if (already_waiting_for(find, fctx->type) &&
	    dns_name_equal(name, fctx->name))
	{
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_INFO, "loop detected resolving '%s'",
			      fctx->info);

		fctx->adberr++;
		if ((find->options & DNS_ADBFIND_WANTEVENT) != 0) {
			dns_adb_cancelfind(find);
		} else {
			dns_adb_destroyfind(&find);
			fetchctx_detach(&fctx);
		}

		return;
	}

	/*
	 * We may be waiting for another fetch to complete, and
	 * we'll get an event later when the find has what it needs.
	 */
	if ((find->options & DNS_ADBFIND_WANTEVENT) != 0) {
		fctx->pending_running++;
		ISC_LIST_APPEND(fctx->pending_finds, find, publink);

		/*
		 * Bootstrap.
		 */
		if (need_alternate != NULL && !*need_alternate && unshared &&
		    ((res->dispatches4 == NULL &&
		      find->result_v6 != DNS_R_NXDOMAIN) ||
		     (res->dispatches6 == NULL &&
		      find->result_v4 != DNS_R_NXDOMAIN)))
		{
			*need_alternate = true;
		}
		return;
	}

	/*
	 * No addresses and no pending events: the find failed.
	 */
	if ((find->options & DNS_ADBFIND_OVERQUOTA) != 0) {
		SET_IF_NOT_NULL(overquota, true);
		fctx->quotacount++; /* quota exceeded */
	} else {
		fctx->adberr++; /* unreachable server, etc. */
	}

	/*
	 * If we know there are no addresses for the family we are using then
	 * try to add an alternative server.
	 */
	if (need_alternate != NULL && !*need_alternate &&
	    ((res->dispatches4 == NULL && find->result_v6 == DNS_R_NXRRSET) ||
	     (res->dispatches6 == NULL && find->result_v4 == DNS_R_NXRRSET)))
	{
		*need_alternate = true;
	}
	dns_adb_destroyfind(&find);
	fetchctx_detach(&fctx);
}

static bool
isstrictsubdomain(const dns_name_t *name1, const dns_name_t *name2) {
	int order;
	unsigned int nlabels;
	dns_namereln_t namereln;

	namereln = dns_name_fullcompare(name1, name2, &order, &nlabels);
	return namereln == dns_namereln_subdomain;
}

static size_t
fctx_getaddresses_allowed(fetchctx_t *fctx) {
	switch (fctx->depth) {
	case 0:
		return 3;
	case 1:
		return 2;
	case 2:
		return 1;
	default:
		return 0;
	}
}

static isc_result_t
fctx_getaddresses_forwarders(fetchctx_t *fctx) {
	dns_resolver_t *res = fctx->res;
	/*
	 * If this fctx has forwarders, use them; otherwise use any
	 * selective forwarders specified in the view; otherwise use the
	 * resolver's forwarders (if any).
	 */
	dns_forwarder_t *fwd = ISC_LIST_HEAD(fctx->forwarders);
	if (fwd == NULL) {
		dns_forwarders_t *forwarders = NULL;
		dns_name_t *name = fctx->name;
		dns_name_t suffix;
		isc_result_t result;

		/*
		 * DS records are found in the parent server.
		 * Strip label to get the correct forwarder (if any).
		 */
		if (dns_rdatatype_atparent(fctx->type) &&
		    dns_name_belowroot(name))
		{
			unsigned int labels;
			dns_name_init(&suffix);
			labels = dns_name_countlabels(name);
			dns_name_getlabelsequence(name, 1, labels - 1, &suffix);
			name = &suffix;
		}

		result = dns_fwdtable_find(res->view->fwdtable, name,
					   &forwarders);
		if (result == ISC_R_SUCCESS || result == DNS_R_PARTIALMATCH) {
			fwd = ISC_LIST_HEAD(forwarders->fwdrs);
			fctx->fwdpolicy = forwarders->fwdpolicy;
			dns_name_copy(&forwarders->name, fctx->fwdname);
			if (fctx->fwdpolicy == dns_fwdpolicy_only &&
			    isstrictsubdomain(&forwarders->name, fctx->domain))
			{
				fcount_decr(fctx);
				dns_name_copy(&forwarders->name, fctx->domain);
				result = fcount_incr(fctx, true);
				if (result != ISC_R_SUCCESS) {
					dns_forwarders_detach(&forwarders);
					return result;
				}
			}
			dns_forwarders_detach(&forwarders);
		}
	}

	while (fwd != NULL) {
		isc_result_t result;
		dns_adbaddrinfo_t *ai;
		if ((isc_sockaddr_pf(&fwd->addr) == AF_INET &&
		     res->dispatches4 == NULL) ||

		    (isc_sockaddr_pf(&fwd->addr) == AF_INET6 &&
		     res->dispatches6 == NULL))
		{
			fwd = ISC_LIST_NEXT(fwd, link);
			continue;
		}
		ai = NULL;
		result = dns_adb_findaddrinfo(fctx->adb, &fwd->addr, &ai, 0);
		if (result == ISC_R_SUCCESS) {
			dns_adbaddrinfo_t *cur;
			ai->flags |= FCTX_ADDRINFO_FORWARDER;
			if (fwd->tlsname != NULL) {
				result = dns_view_gettransport(
					res->view, DNS_TRANSPORT_TLS,
					fwd->tlsname, &ai->transport);
				if (result != ISC_R_SUCCESS) {
					dns_adb_freeaddrinfo(fctx->adb, &ai);
					goto next;
				}
			}
			cur = ISC_LIST_HEAD(fctx->forwaddrs);
			while (cur != NULL && cur->srtt < ai->srtt) {
				cur = ISC_LIST_NEXT(cur, publink);
			}
			if (cur != NULL) {
				ISC_LIST_INSERTBEFORE(fctx->forwaddrs, cur, ai,
						      publink);
			} else {
				ISC_LIST_APPEND(fctx->forwaddrs, ai, publink);
			}
		}
	next:
		fwd = ISC_LIST_NEXT(fwd, link);
	}

	return DNS_R_CONTINUE;
}

static void
fctx_getaddresses_addresses(fetchctx_t *fctx, isc_stdtime_t now,
			    unsigned int options, bool *allspilledp,
			    size_t *ns_processed) {
	dns_adbfindlist_t finds = ISC_LIST_INITIALIZER;
	size_t max_delegation_servers = fctx->res->view->max_delegation_servers;

	if ((fctx->options & DNS_FETCHOPT_PREFETCH) != 0) {
		options |= DNS_ADBFIND_QUOTAEXEMPT;
	}

	ISC_LIST_FOREACH(fctx->delegset->delegs, deleg, link) {
		dns_adbfind_t *find = NULL;
		size_t maxfindlen = max_delegation_servers - *ns_processed;
		size_t findlen = 0;

		if (*ns_processed >= max_delegation_servers) {
			break;
		}

		if (deleg->type != DNS_DELEGTYPE_DELEG_ADDRESSES &&
		    deleg->type != DNS_DELEGTYPE_NS_GLUES)
		{
			continue;
		}

		if (ISC_LIST_EMPTY(deleg->addresses)) {
			continue;
		}

		fetchctx_ref(fctx);
		dns_adb_createaddrinfosfind(fctx->adb, &deleg->addresses,
					    fctx->res->view->dstport, options,
					    now, maxfindlen, &find, &findlen);

		if (find == NULL) {
			fetchctx_unref(fctx);
			break;
		}

		if ((find->options & DNS_ADBFIND_OVERQUOTA) != 0) {
			*allspilledp = true;
			fctx->quotacount++;
		}

		if (ISC_LIST_EMPTY(find->list)) {
			fetchctx_unref(fctx);
			dns_adb_destroyfind(&find);
			break;
		}

		*ns_processed += findlen;
		INSIST(*ns_processed <= max_delegation_servers);
		ISC_LIST_APPEND(finds, find, publink);
	}

	if (!ISC_LIST_EMPTY(finds)) {
		ISC_LIST_APPENDLIST(fctx->finds, finds, publink);
	}
}

static isc_result_t
fctx_getaddresses_nameservers(fetchctx_t *fctx, isc_stdtime_t now,
			      unsigned int stdoptions, size_t fetches_allowed,
			      bool *need_alternatep, bool *all_spilledp,
			      size_t *ns_processed) {
	bool have_address = false;
	unsigned int name_processed = 0;
	static thread_local dns_linkedname_t
		*nameservers[MAX_DELEGATION_SERVERS];
	size_t max_delegation_servers = fctx->res->view->max_delegation_servers;

	/*
	 * Lookup through each delegation for this zonecut (represented by
	 * `delegset`).
	 *
	 * If this is an NS-based delegation, each `deleg` represents an NS RR
	 * and will have a single server name.
	 *
	 * If this is a DELEG-based delegation, each `deleg` represents a DELEG
	 * RR and might have multiple server names.
	 */
	ISC_LIST_FOREACH(fctx->delegset->delegs, deleg, link) {
		if (deleg->type != DNS_DELEGTYPE_DELEG_NAMES &&
		    deleg->type != DNS_DELEGTYPE_NS_NAMES)
		{
			continue;
		}

		if (ISC_LIST_EMPTY(deleg->names)) {
			continue;
		}

		ISC_LIST_FOREACH(deleg->names, ns, link) {
			nameservers[name_processed++] = ns;

			if (name_processed >= max_delegation_servers) {
				goto shufflens;
			}
		}
	}

shufflens:
	if (name_processed > 1 && name_processed > fetches_allowed) {
		/*
		 * Skip the shuffle if:
		 * - there's nothing to shuffle (no or one nameserver)
		 * - there are less nameserver than allowed fetches as
		 *   we are going to start fetches for all of them.
		 */
		for (size_t i = 0; i < name_processed - 1; i++) {
			size_t j = i + isc_random_uniform(name_processed - i);

			ISC_SWAP(nameservers[i], nameservers[j]);
		}
	}

	for (size_t i = 0; i < name_processed; i++) {
		bool overquota = false;
		unsigned int static_stub = 0;
		unsigned int no_fetch = 0;
		dns_name_t *ns = dns_name(nameservers[i]);
		size_t maxfindlen = max_delegation_servers - *ns_processed;
		size_t findlen = 0;

		if (*ns_processed >= max_delegation_servers) {
			break;
		}

		if (fctx->delegset->staticstub &&
		    dns_name_equal(ns, fctx->domain))
		{
			static_stub = DNS_ADBFIND_STATICSTUB;
		}

		/*
		 * Make sure we only launch a limited number of
		 * outgoing fetches.
		 */
		if (fctx->pending_running >= fetches_allowed) {
			no_fetch = DNS_ADBFIND_NOFETCH;
		}

		findname(fctx, ns, 0, stdoptions | static_stub | no_fetch, 0,
			 now, &overquota, need_alternatep, &have_address,
			 maxfindlen, &findlen);

		if (!overquota) {
			*all_spilledp = false;
		}
		*ns_processed += findlen;

		INSIST(*ns_processed <= max_delegation_servers);
	}

	if (fctx->pending_running == 0 && !have_address) {
		/*
		 * We don't have any address and there are no
		 * pending fetches running, indicate that we
		 * need to continue looking.
		 */
		return DNS_R_CONTINUE;
	}

	return ISC_R_SUCCESS;
}

static void
fctx_getaddresses_alternate(fetchctx_t *fctx, isc_stdtime_t now,
			    unsigned int stdoptions) {
	dns_resolver_t *res = fctx->res;
	int family = (res->dispatches6 != NULL) ? AF_INET6 : AF_INET;
	ISC_LIST_FOREACH(res->alternates, a, link) {
		dns_adbaddrinfo_t *ai;
		isc_result_t result;
		if (!a->isaddress) {
			findname(fctx, &a->_u._n.name, a->_u._n.port,
				 stdoptions, FCTX_ADDRINFO_DUALSTACK, now, NULL,
				 NULL, NULL,
				 fctx->res->view->max_delegation_servers, NULL);
			continue;
		}
		if (isc_sockaddr_pf(&a->_u.addr) != family) {
			continue;
		}
		ai = NULL;
		result = dns_adb_findaddrinfo(fctx->adb, &a->_u.addr, &ai, 0);
		if (result != ISC_R_SUCCESS) {
			continue;
		}

		dns_adbaddrinfo_t *cur;
		ai->flags |= FCTX_ADDRINFO_FORWARDER;
		ai->flags |= FCTX_ADDRINFO_DUALSTACK;
		cur = ISC_LIST_HEAD(fctx->altaddrs);
		while (cur != NULL && cur->srtt < ai->srtt) {
			cur = ISC_LIST_NEXT(cur, publink);
		}
		if (cur != NULL) {
			ISC_LIST_INSERTBEFORE(fctx->altaddrs, cur, ai, publink);
		} else {
			ISC_LIST_APPEND(fctx->altaddrs, ai, publink);
		}
	}
}

static isc_result_t
fctx_getaddresses(fetchctx_t *fctx) {
	isc_result_t result;
	dns_resolver_t *res;
	isc_stdtime_t now;
	unsigned int stdoptions = 0;
	bool all_bad;
	bool need_alternate = false;
	bool all_spilled = false;
	size_t fetches_allowed = 0;
	size_t ns_processed = 0;

	FCTXTRACE5("getaddresses", "fctx->depth=", (size_t)fctx->depth);

	/*
	 * Don't pound on remote servers.  (Failsafe!)
	 */
	fctx->restarts++;
	if (fctx->restarts > 100) {
		FCTXTRACE("too many restarts");
		return DNS_R_SERVFAIL;
	}

	res = fctx->res;

	if (fctx->depth > res->maxdepth) {
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(3),
			      "too much NS indirection resolving '%s' "
			      "(depth=%u, maxdepth=%u)",
			      fctx->info, fctx->depth, res->maxdepth);
		return DNS_R_SERVFAIL;
	}

	/*
	 * Forwarders.
	 */

	INSIST(ISC_LIST_EMPTY(fctx->forwaddrs));
	INSIST(ISC_LIST_EMPTY(fctx->altaddrs));

	/*
	 * Skip forwarders only if DNS_FETCHOPT_NOFORWARD is not set or if the
	 * forwarding policy doesn't allow us to not forward.
	 *
	 * This is currently used to make sure that priming query gets root
	 * servers' IP addresses in ADDITIONAL section.
	 */
	if ((fctx->options & DNS_FETCHOPT_NOFORWARD) == 0 ||
	    (fctx->fwdpolicy == dns_fwdpolicy_only))
	{
		result = fctx_getaddresses_forwarders(fctx);
		if (result != DNS_R_CONTINUE) {
			return result;
		}

		/*
		 * If the forwarding policy is "only", we don't need the
		 * addresses of the nameservers.
		 */
		if (fctx->fwdpolicy == dns_fwdpolicy_only) {
			goto out;
		}
	}

	/*
	 * Normal nameservers.
	 */
	stdoptions = DNS_ADBFIND_WANTEVENT | DNS_ADBFIND_EMPTYEVENT;
	if (fctx->restarts == 1) {
		/*
		 * To avoid sending out a flood of queries likely to
		 * result in NXRRSET, we suppress fetches for address
		 * families we don't have the first time through,
		 * provided that we have addresses in some family we
		 * can use.
		 *
		 * We don't want to set this option all the time, since
		 * if fctx->restarts > 1, we've clearly been having
		 * trouble with the addresses we had, so getting more
		 * could help.
		 */
		stdoptions |= DNS_ADBFIND_AVOIDFETCHES;
	}
	if (res->dispatches4 != NULL) {
		stdoptions |= DNS_ADBFIND_INET;
	}
	if (res->dispatches6 != NULL) {
		stdoptions |= DNS_ADBFIND_INET6;
	}

	if ((stdoptions & DNS_ADBFIND_ADDRESSMASK) == 0) {
		return DNS_R_SERVFAIL;
	}

	now = isc_stdtime_now();

	INSIST(ISC_LIST_EMPTY(fctx->finds));
	INSIST(ISC_LIST_EMPTY(fctx->altfinds));

	/*
	 * A dns_delegset_t can only have either
	 *
	 * - addresses (either from DELEG-based delegation with only addresses,
	 *   or NS-based delegation with glues)
	 * - name servers to lookup (either from DELEG-based delegation with
	 *   only name servers, or NS-based delegation without glues)
	 * - include-delegparam (from DELEG-based delegation only -- NYI).
	 *
	 * So let's try in this order. If nothing's found, then we can attempt
	 * alternates.
	 *
	 * Either way, the maximum number of nameserver names and addresses used
	 * for this resolution is at most `max_delegation_servers`. This is why
	 * `ns_processed` is shared with `fctx_getaddresses_addresses` and
	 * `fctx_getaddresses_nameservers`.
	 * */

	if (fctx->delegset != NULL) {
		fctx_getaddresses_addresses(fctx, now, stdoptions, &all_spilled,
					    &ns_processed);

		fetches_allowed = fctx_getaddresses_allowed(fctx);

		result = fctx_getaddresses_nameservers(
			fctx, now, stdoptions, fetches_allowed, &need_alternate,
			&all_spilled, &ns_processed);
		if (result == DNS_R_CONTINUE && fetches_allowed == 0) {
			/*
			 * We have no addresses and we haven't allowed any
			 * fetches to be started.  Allow one extra fetch and try
			 * again.
			 */
			(void)fctx_getaddresses_nameservers(
				fctx, now, stdoptions, 1, &need_alternate,
				&all_spilled, &ns_processed);
		}
	}

	/*
	 * Don't start alternate fetch if we just started one above.
	 */
	if (fctx->pending_running > 0) {
		stdoptions |= DNS_ADBFIND_NOFETCH;
	}

	/*
	 * Do we need to use 6 to 4?
	 */
	if (need_alternate) {
		fctx_getaddresses_alternate(fctx, now, stdoptions);
	}
out:
	/*
	 * Mark all known bad servers.
	 */
	all_bad = mark_bad(fctx);

	/*
	 * How are we doing?
	 */
	if (!all_bad) {
		/*
		 * We've found some addresses.  We might still be
		 * looking for more addresses.
		 */
		return ISC_R_SUCCESS;
	}

	/*
	 * We've got no addresses.
	 */
	if (fctx->pending_running > 0) {
		/*
		 * We're fetching the addresses, but don't have
		 * any yet.   Tell the caller to wait for an
		 * answer.
		 */
		return DNS_R_WAIT;
	}

	/*
	 * We've lost completely.  We don't know any
	 * addresses, and the ADB has told us it can't
	 * get them.
	 */
	FCTXTRACE("no addresses");

	result = ISC_R_FAILURE;

	/*
	 * If all of the addresses found were over the
	 * fetches-per-server quota, increase the ServerQuota
	 * counter and return the configured response.
	 */
	if (all_spilled) {
		result = res->quotaresp[dns_quotatype_server];
		inc_stats(res, dns_resstatscounter_serverquota);
	}

	/*
	 * If we are using a 'forward only' policy, and all
	 * the forwarders are bad, increase the ForwardOnlyFail
	 * counter.
	 */
	if (fctx->fwdpolicy == dns_fwdpolicy_only) {
		inc_stats(res, dns_resstatscounter_forwardonlyfail);
	}

	return result;
}

static void
possibly_mark(fetchctx_t *fctx, dns_adbaddrinfo_t *addr) {
	isc_netaddr_t na;
	isc_sockaddr_t *sa = &addr->sockaddr;
	bool aborted = false;
	bool bogus;
	dns_acl_t *blackhole;
	isc_netaddr_t ipaddr;
	dns_peer_t *peer = NULL;
	dns_resolver_t *res = fctx->res;
	const char *msg = NULL;

	isc_netaddr_fromsockaddr(&ipaddr, sa);
	blackhole = dns_dispatchmgr_getblackhole(fctx->dispatchmgr);
	(void)dns_peerlist_peerbyaddr(res->view->peers, &ipaddr, &peer);

	if (blackhole != NULL) {
		int match;

		if ((dns_acl_match(&ipaddr, NULL, blackhole, res->view->aclenv,
				   &match, NULL) == ISC_R_SUCCESS) &&
		    match > 0)
		{
			aborted = true;
		}
	}

	if (peer != NULL && dns_peer_getbogus(peer, &bogus) == ISC_R_SUCCESS &&
	    bogus)
	{
		aborted = true;
	}

	if (aborted) {
		addr->flags |= FCTX_ADDRINFO_MARK;
		msg = "ignoring blackholed / bogus server: ";
	} else if (isc_sockaddr_isnetzero(sa)) {
		addr->flags |= FCTX_ADDRINFO_MARK;
		msg = "ignoring net zero address: ";
	} else if (isc_sockaddr_ismulticast(sa)) {
		addr->flags |= FCTX_ADDRINFO_MARK;
		msg = "ignoring multicast address: ";
	} else if (isc_sockaddr_isexperimental(sa)) {
		addr->flags |= FCTX_ADDRINFO_MARK;
		msg = "ignoring experimental address: ";
	} else if (sa->type.sa.sa_family != AF_INET6) {
		return;
	} else if (IN6_IS_ADDR_V4MAPPED(&sa->type.sin6.sin6_addr)) {
		addr->flags |= FCTX_ADDRINFO_MARK;
		msg = "ignoring IPv6 mapped IPV4 address: ";
	} else if (IN6_IS_ADDR_V4COMPAT(&sa->type.sin6.sin6_addr)) {
		addr->flags |= FCTX_ADDRINFO_MARK;
		msg = "ignoring IPv6 compatibility IPV4 address: ";
	} else {
		return;
	}

	if (isc_log_wouldlog(ISC_LOG_DEBUG(3))) {
		char buf[ISC_NETADDR_FORMATSIZE];
		isc_netaddr_fromsockaddr(&na, sa);
		isc_netaddr_format(&na, buf, sizeof(buf));
		FCTXTRACE2(msg, buf);
	}
}

static dns_adbaddrinfo_t *
nextaddress(fetchctx_t *fctx) {
	dns_adbaddrinfo_t *prevai = fctx->foundaddrinfo, *lowestsrttai = NULL;
	unsigned int v6bias = fctx->res->view->v6bias, lowestsrtt = 0;

	/*
	 * Let's walk through the list of dns_adbaddrinfo_t to find the best
	 * next server address to query. This is linear on the number of
	 * dns_adbaddrinfo_t which are grouped in find list (for each ADB find).
	 */
	ISC_LIST_FOREACH(fctx->finds, find, publink) {
		ISC_LIST_FOREACH(find->list, ai, publink) {
			/*
			 * This address has been marked already, skip it.
			 */
			if (!UNMARKED(ai)) {
				continue;
			}

			/*
			 * This address is the same as the previously used
			 * address, it's a duplicate, mark it and skip it!
			 */
			if (prevai != NULL) {
				if (prevai->entry == ai->entry) {
					ai->flags |= FCTX_ADDRINFO_MARK;
					continue;
				}
			}

			/*
			 * Mark and skip this address if incompatible (i.e. IPv6
			 * address on a v4 only server, or for ACL reason, etc.)
			 */
			possibly_mark(fctx, ai);
			if (!UNMARKED(ai)) {
				continue;
			}

			/*
			 * This address hasn't been tried yet and is a
			 * good candidate. Let's keep track of it if it
			 * has the lowest SRTT so far (or if there is no
			 * address with lowest SRTT found yet).
			 */
			unsigned int aisrtt = ai->srtt;

			if (isc_sockaddr_pf(&ai->sockaddr) != AF_INET6) {
				aisrtt += v6bias;
			}

			if (lowestsrttai == NULL || aisrtt < lowestsrtt) {
				lowestsrttai = ai;
				lowestsrtt = aisrtt;
				continue;
			}
		}
	}

	/*
	 * This is the next address to query. If this is NULL, we're done.
	 */
	if (lowestsrttai != NULL) {
		lowestsrttai->flags |= FCTX_ADDRINFO_MARK;
	}
	fctx->foundaddrinfo = lowestsrttai;

	return lowestsrttai;
}

static dns_adbaddrinfo_t *
fctx_nextaddress(fetchctx_t *fctx) {
	dns_adbfind_t *find = NULL, *start = NULL;
	dns_adbaddrinfo_t *addrinfo = NULL, *faddrinfo = NULL;

	/*
	 * Return the next untried address, if any.
	 */

	/*
	 * Find the first unmarked forwarder (if any).
	 */
	ISC_LIST_FOREACH(fctx->forwaddrs, ai, publink) {
		if (!UNMARKED(ai)) {
			continue;
		}
		possibly_mark(fctx, ai);
		if (UNMARKED(ai)) {
			ai->flags |= FCTX_ADDRINFO_MARK;
			fctx->forwarding = true;

			/*
			 * QNAME minimization is disabled when
			 * forwarding, and has to remain disabled if
			 * we switch back to normal recursion; otherwise
			 * forwarding could leave us in an inconsistent
			 * state.
			 */
			fctx->minimized = false;
			return ai;
		}
	}

	/*
	 * No forwarders.  Move to the next find.
	 */
	fctx->forwarding = false;
	FCTX_ATTR_SET(fctx, FCTX_ATTR_TRIEDFIND);

	faddrinfo = nextaddress(fctx);
	if (faddrinfo != NULL) {
		return faddrinfo;
	}

	/*
	 * No nameservers left.  Try alternates.
	 */

	FCTX_ATTR_SET(fctx, FCTX_ATTR_TRIEDALT);

	find = fctx->altfind;
	if (find == NULL) {
		find = ISC_LIST_HEAD(fctx->altfinds);
	} else {
		find = ISC_LIST_NEXT(find, publink);
		if (find == NULL) {
			find = ISC_LIST_HEAD(fctx->altfinds);
		}
	}

	/*
	 * Find the first unmarked addrinfo.
	 */
	if (find != NULL) {
		start = find;
		do {
			ISC_LIST_FOREACH(find->list, ai, publink) {
				if (!UNMARKED(ai)) {
					continue;
				}
				possibly_mark(fctx, ai);
				if (UNMARKED(ai)) {
					ai->flags |= FCTX_ADDRINFO_MARK;
					faddrinfo = ai;
					break;
				}
			}
			if (faddrinfo != NULL) {
				break;
			}
			find = ISC_LIST_NEXT(find, publink);
			if (find == NULL) {
				find = ISC_LIST_HEAD(fctx->altfinds);
			}
		} while (find != start);
	}

	/*
	 * See if we have a better alternate server by address.
	 */
	ISC_LIST_FOREACH(fctx->altaddrs, ai, publink) {
		if (!UNMARKED(ai)) {
			continue;
		}
		possibly_mark(fctx, ai);
		if (UNMARKED(ai) &&
		    (faddrinfo == NULL || ai->srtt < faddrinfo->srtt))
		{
			if (faddrinfo != NULL) {
				faddrinfo->flags &= ~FCTX_ADDRINFO_MARK;
			}
			ai->flags |= FCTX_ADDRINFO_MARK;
			addrinfo = ai;
			break;
		}
	}

	if (addrinfo == NULL) {
		addrinfo = faddrinfo;
		fctx->altfind = find;
	}

	return addrinfo;
}

static isc_result_t
incr_query_counters(fetchctx_t *fctx) {
	isc_result_t result;

	result = isc_counter_increment(fctx->qc);
#if WANT_QUERYTRACE
	FCTXTRACE5("query", "max-recursion-queries, querycount=",
		   isc_counter_used(fctx->qc));
#endif
	if (result != ISC_R_SUCCESS) {
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(3),
			      "exceeded max queries resolving '%s' "
			      "(max-recursion-queries, querycount=%zu)",
			      fctx->info, isc_counter_used(fctx->qc));
	} else if (fctx->gqc != NULL) {
		result = isc_counter_increment(fctx->gqc);
#if WANT_QUERYTRACE
		FCTXTRACE5("query", "max-query-count, querycount=",
			   isc_counter_used(fctx->gqc));
#endif
		if (result != ISC_R_SUCCESS) {
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_DEBUG(3),
				      "exceeded global max queries resolving "
				      "'%s' (max-query-count, querycount=%zu)",
				      fctx->info, isc_counter_used(fctx->gqc));
		}
	}

	return result;
}

static void
fctx_try(fetchctx_t *fctx, bool retrying) {
	isc_result_t result;
	dns_adbaddrinfo_t *addrinfo = NULL;
	dns_resolver_t *res = NULL;

	REQUIRE(!ADDRWAIT(fctx));
	REQUIRE(fctx->tid == isc_tid());

	res = fctx->res;

	/* We've already exceeded maximum query count */
	if (isc_counter_used(fctx->qc) > isc_counter_getlimit(fctx->qc)) {
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(3),
			      "exceeded max queries resolving '%s' "
			      "(max-recursion-queries, querycount=%zu, "
			      "maxqueries=%zu)",
			      fctx->info, isc_counter_used(fctx->qc),
			      isc_counter_getlimit(fctx->qc));
		result = DNS_R_SERVFAIL;
		goto done;
	}

	if (fctx->gqc != NULL &&
	    isc_counter_used(fctx->gqc) > isc_counter_getlimit(fctx->gqc))
	{
		isc_log_write(
			DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			ISC_LOG_DEBUG(3),
			"exceeded global max queries resolving '%s' "
			"(max-query-count, querycount=%zu, maxqueries=%zu)",
			fctx->info, isc_counter_used(fctx->gqc),
			isc_counter_getlimit(fctx->gqc));
		result = DNS_R_SERVFAIL;
		goto done;
	}

	addrinfo = fctx_nextaddress(fctx);

	/* Try to find an address that isn't over quota */
	while (addrinfo != NULL && dns_adb_overquota(fctx->adb, addrinfo)) {
		addrinfo = fctx_nextaddress(fctx);
	}

	if (addrinfo == NULL) {
		/* We have no more addresses.  Start over. */
		fctx_cancelqueries(fctx, true, false);
		fctx_cleanup(fctx);
		result = fctx_getaddresses(fctx);
		switch (result) {
		case ISC_R_SUCCESS:
			break;
		case DNS_R_WAIT:
			/* Sleep waiting for addresses. */
			FCTXTRACE("addrwait");
			FCTX_ATTR_SET(fctx, FCTX_ATTR_ADDRWAIT);
			return;
		default:
			dns_ede_add(&fctx->edectx, DNS_EDE_NOREACHABLEAUTH,
				    NULL);
			goto done;
		}

		addrinfo = fctx_nextaddress(fctx);

		while (addrinfo != NULL &&
		       dns_adb_overquota(fctx->adb, addrinfo))
		{
			addrinfo = fctx_nextaddress(fctx);
		}

		/*
		 * While we may have addresses from the ADB, they
		 * might be bad ones.  In this case, return SERVFAIL.
		 */
		if (addrinfo == NULL) {
			result = DNS_R_SERVFAIL;
			dns_ede_add(&fctx->edectx, DNS_EDE_NOREACHABLEAUTH,
				    NULL);
			goto done;
		}
	}
	/*
	 * We're minimizing and we're not yet at the final NS -
	 * we need to launch a query for NS for 'upper' domain
	 */
	if (fctx->minimized && !fctx->forwarding) {
		unsigned int options = fctx->options;

		options &= ~DNS_FETCHOPT_QMINIMIZE;

		/*
		 * Is another QNAME minimization fetch still running?
		 */
		if (fctx->qminfetch != NULL) {
			bool validfctx = (DNS_FETCH_VALID(fctx->qminfetch) &&
					  VALID_FCTX(fctx->qminfetch->private));
			char namebuf[DNS_NAME_FORMATSIZE];
			char typebuf[DNS_RDATATYPE_FORMATSIZE];

			dns_name_format(fctx->qmin.name, namebuf,
					sizeof(namebuf));
			dns_rdatatype_format(fctx->qmintype, typebuf,
					     sizeof(typebuf));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_ERROR,
				      "fctx %p(%s): attempting QNAME "
				      "minimization fetch for %s/%s but "
				      "fetch %p(%s) still running",
				      fctx, fctx->info, namebuf, typebuf,
				      fctx->qminfetch,
				      validfctx ? fctx->qminfetch->private->info
						: "<invalid>");
			result = DNS_R_SERVFAIL;
			goto done;
		}

		/*
		 * Turn on NOFOLLOW in relaxed mode so that QNAME minimization
		 * doesn't cause additional queries to resolve the target of the
		 * QNAME minimization request when a referral is returned.  This
		 * will also reduce the impact of mis-matched NS RRsets where
		 * the child's NS RRset is garbage.  If a delegation is
		 * discovered DNS_R_DELEGATION will be returned to resume_qmin.
		 */
		if ((options & DNS_FETCHOPT_QMIN_STRICT) == 0) {
			options |= DNS_FETCHOPT_NOFOLLOW;
		}

		fetchctx_ref(fctx);
		result = dns_resolver_createfetch(
			fctx->res, fctx->qmin.name, fctx->qmintype,
			fctx->domain, fctx->delegset, NULL, NULL, 0, NULL,
			options | DNS_FETCHOPT_QMINFETCH, 0, fctx->qc,
			fctx->gqc, fctx, fctx->loop, resume_qmin, fctx,
			&fctx->edectx, &fctx->qmin.rdataset,
			&fctx->qmin.sigrdataset, &fctx->qminfetch);
		if (result != ISC_R_SUCCESS) {
			fetchctx_unref(fctx);
			goto done;
		}
		return;
	}

	result = incr_query_counters(fctx);
	if (result != ISC_R_SUCCESS) {
		goto done;
	}

	result = fctx_query(fctx, addrinfo, fctx->options);
	if (result != ISC_R_SUCCESS) {
		goto done;
	}
	if (retrying) {
		inc_stats(res, dns_resstatscounter_retry);
	}

done:
	if (result != ISC_R_SUCCESS) {
		fctx_failure_detach(&fctx, result);
	}
}

static void
clear_resp(dns_fetchresponse_t **respp) {
	dns_fetchresponse_t *resp = *respp;

	if (resp == NULL) {
		return;
	}

	if (resp->node != NULL) {
		dns_db_detachnode(&resp->node);
	}
	if (resp->cache != NULL) {
		dns_db_detach(&resp->cache);
	}
	dns_rdataset_cleanup(resp->rdataset);
	dns_rdataset_cleanup(resp->sigrdataset);

	dns_resolver_freefresp(respp);
}

static void
resume_qmin(void *arg) {
	dns_fetchresponse_t *resp = (dns_fetchresponse_t *)arg;
	fetchctx_t *fctx = resp->arg;
	dns_resolver_t *res = NULL;
	isc_result_t result;
	unsigned int findoptions = 0;
	dns_name_t *fname = NULL, *dcname = NULL;
	dns_fixedname_t ffixed, dcfixed;

	REQUIRE(VALID_FCTX(fctx));

	res = fctx->res;

	REQUIRE(fctx->tid == isc_tid());

	FCTXTRACE("resume_qmin");

	fname = dns_fixedname_initname(&ffixed);
	dcname = dns_fixedname_initname(&dcfixed);

	result = resp->result;

	LOCK(&fctx->lock);
	if (SHUTTINGDOWN(fctx)) {
		result = ISC_R_SHUTTINGDOWN;
	}
	UNLOCK(&fctx->lock);

	dns_resolver_destroyfetch(&fctx->qminfetch);

	/*
	 * Beware, the switch() below is little bit tricky - the order of the
	 * branches is important.
	 */
	switch (result) {
	case ISC_R_SHUTTINGDOWN:
	case ISC_R_CANCELED:
		goto cleanup;

	case DNS_R_NXDOMAIN:
	case DNS_R_NCACHENXDOMAIN:
	case DNS_R_FORMERR:
	case DNS_R_REMOTEFORMERR:
	case ISC_R_FAILURE:
	case ISC_R_TIMEDOUT:
		if ((fctx->options & DNS_FETCHOPT_QMIN_STRICT) != 0) {
			/* These results cause a hard fail in strict mode */
			goto cleanup;
		}

		if (result == DNS_R_NXDOMAIN &&
		    fctx->qmin_labels == dns_name_countlabels(fctx->name))
		{
			pull_from_resp(resp, fctx);
			goto cleanup;
		}

		/* ...or disable minimization in relaxed mode */
		fctx->qmin_labels = DNS_NAME_MAXLABELS;

		/*
		 * We store the result. If we succeed in the end
		 * we'll issue a warning that the server is
		 * broken.
		 */
		fctx->qmin_warning = result;
		break;

	case ISC_R_SUCCESS:
	case DNS_R_DELEGATION:
	case DNS_R_NXRRSET:
	case DNS_R_NCACHENXRRSET:
	case DNS_R_CNAME:
	case DNS_R_DNAME:
		/*
		 * We have previously detected a possible error of an
		 * incorrect NXDOMAIN and now have a response that
		 * indicates that it was an actual error.
		 */
		if (fctx->qmin_warning == DNS_R_NCACHENXDOMAIN ||
		    fctx->qmin_warning == DNS_R_NXDOMAIN)
		{
			fctx->force_qmin_warning = true;
		}

		/*
		 * We have got a CNAME or DNAME response to the NS query
		 * so we are done in almost all cases.
		 */
		if ((result == DNS_R_CNAME || result == DNS_R_DNAME) &&
		    fctx->qmin_labels == dns_name_countlabels(fctx->name) &&
		    fctx->type != dns_rdatatype_nsec)
		{
			pull_from_resp(resp, fctx);

			if (result == DNS_R_CNAME &&
			    dns_rdataset_isassociated(resp->rdataset) &&
			    fctx->type == dns_rdatatype_cname)
			{
				LOCK(&fctx->lock);
				fctx_success_unref(fctx);
				result = ISC_R_SUCCESS;
				/*
				 * `fctx_success_unref()` directly goes into the
				 * `fctx__done()` flow which expect fctx to be
				 * locked in case of success.
				 */
			}

			goto cleanup;
		}

		/*
		 * Any other result will *not* cause a failure in strict
		 * mode, or cause minimization to be disabled in relaxed
		 * mode.
		 *
		 * If DNS_R_DELEGATION is set here, it implies that
		 * DNS_FETCHOPT_NOFOLLOW was set, and a delegation was
		 * discovered but not followed; we will do so now.
		 */
		break;

	default:
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(5),
			      "QNAME minimization: unexpected result %s",
			      isc_result_totext(result));
		break;
	}

	clear_resp(&resp);
	dns_delegset_detach(&fctx->delegset);

	if (dns_rdatatype_atparent(fctx->type)) {
		findoptions |= DNS_DBFIND_ABOVE;
	}
	result = dns_view_bestzonecut(res->view, fctx->name, fname, dcname,
				      fctx->now, findoptions, true, true,
				      &fctx->delegset);
	FCTXTRACEN("resume_qmin findzonecut", fname, result);

	if (result != ISC_R_SUCCESS) {
		result = DNS_R_SERVFAIL;
		goto cleanup;
	}
	fcount_decr(fctx);
	dns_name_copy(fname, fctx->domain);

	CHECK(fcount_incr(fctx, false));

	dns_name_copy(dcname, fctx->qmin.dcname);
	fctx->ns_ttl = fctx->delegset->expires - fctx->now;
	fctx->ns_ttl_ok = true;

	fctx_minimize_qname(fctx);

	if (!fctx->minimized) {
		/*
		 * We have finished minimizing, but fctx->finds was
		 * filled at the beginning of the run - now we need to
		 * clear it before sending the final query to use proper
		 * nameservers.
		 */
		fctx_cancelqueries(fctx, false, false);
		fctx_cleanup(fctx);
	}

	fctx_try(fctx, true);

cleanup:
	clear_resp(&resp);

	if (result != ISC_R_SUCCESS) {
		/* An error occurred, tear down whole fctx */
		fctx_failure_unref(fctx, result);
	}
	fetchctx_detach(&fctx);
}

static void
fctx_destroy_rcu(struct rcu_head *rcu_head) {
	fetchctx_t *fctx = caa_container_of(rcu_head, fetchctx_t, rcu_head);

	isc_mutex_destroy(&fctx->lock);

	isc_mem_putanddetach(&fctx->mctx, fctx, sizeof(*fctx));
}

static void
fctx__destroy(fetchctx_t *fctx, const char *func, const char *file,
	      const unsigned int line) {
	dns_resolver_t *res = NULL;

	REQUIRE(VALID_FCTX(fctx));
	REQUIRE(ISC_LIST_EMPTY(fctx->resps));
	REQUIRE(ISC_LIST_EMPTY(fctx->queries));
	REQUIRE(ISC_LIST_EMPTY(fctx->finds));
	REQUIRE(ISC_LIST_EMPTY(fctx->altfinds));
	REQUIRE(ISC_LIST_EMPTY(fctx->pending_finds));
	REQUIRE(ISC_LIST_EMPTY(fctx->validators));
	REQUIRE(fctx->state != fetchstate_active);
	REQUIRE(fctx->timer == NULL);

	FCTXTRACE("destroy");

#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(func);
	UNUSED(file);
	UNUSED(line);
#endif

	fctx->magic = 0;

	res = fctx->res;

	dec_stats(res, dns_resstatscounter_nfetch);

	/* Free bad */
	ISC_LIST_FOREACH(fctx->bad, sa, link) {
		ISC_LIST_UNLINK(fctx->bad, sa, link);
		isc_mem_put(fctx->mctx, sa, sizeof(*sa));
	}

	ISC_LIST_FOREACH(fctx->edns, tried, link) {
		ISC_LIST_UNLINK(fctx->edns, tried, link);
		isc_mem_put(fctx->mctx, tried, sizeof(*tried));
	}

	if (fctx->nfails != NULL) {
		isc_counter_detach(&fctx->nfails);
	}
	if (fctx->nvalidations != NULL) {
		isc_counter_detach(&fctx->nvalidations);
	}
	isc_counter_detach(&fctx->qc);
	if (fctx->gqc != NULL) {
		isc_counter_detach(&fctx->gqc);
	}
	if (fctx->parent != NULL) {
		fetchctx_detach(&fctx->parent);
	}
	fcount_decr(fctx);
	dns_message_detach(&fctx->qmessage);
	if (fctx->delegset != NULL) {
		dns_delegset_detach(&fctx->delegset);
	}
	dns_db_detach(&fctx->cache);
	dns_adb_detach(&fctx->adb);
	dns_dispatchmgr_detach(&fctx->dispatchmgr);

	dns_resolver_detach(&fctx->res);

	dns_ede_invalidate(&fctx->edectx);

	if (fctx->resp_node != NULL) {
		dns_db_detachnode(&fctx->resp_node);
	}
	dns_rdataset_cleanup(&fctx->resp.rdataset);
	dns_rdataset_cleanup(&fctx->resp.sigrdataset);

	isc_mem_free(fctx->mctx, fctx->info);

	call_rcu(&fctx->rcu_head, fctx_destroy_rcu);
}

static void
fctx_expired(void *arg) {
	fetchctx_t *fctx = (fetchctx_t *)arg;

	REQUIRE(VALID_FCTX(fctx));
	REQUIRE(fctx->tid == isc_tid());

	FCTXTRACE(isc_result_totext(ISC_R_TIMEDOUT));
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_INFO, "gave up on resolving '%s'", fctx->info);

	dns_ede_add(&fctx->edectx, DNS_EDE_NOREACHABLEAUTH, NULL);

	fctx_failure_detach(&fctx, DNS_R_SERVFAIL);
}

static void
fctx_shutdown(void *arg) {
	fetchctx_t *fctx = arg;

	REQUIRE(VALID_FCTX(fctx));

	fctx_failure_unref(fctx, ISC_R_SHUTTINGDOWN);
	fetchctx_detach(&fctx);
}

static void
fctx_start(void *arg) {
	fetchctx_t *fctx = (fetchctx_t *)arg;

	REQUIRE(VALID_FCTX(fctx));

	FCTXTRACE("start");

	LOCK(&fctx->lock);
	if (SHUTTINGDOWN(fctx)) {
		UNLOCK(&fctx->lock);
		goto detach;
	}

	/*
	 * Normal fctx startup.
	 */
	fctx->state = fetchstate_active;
	UNLOCK(&fctx->lock);

	/*
	 * As a backstop, we also set a timer to stop the fetch
	 * if in-band netmgr timeouts don't work. It will fire two
	 * seconds after the fetch should have finished. (This
	 * should be enough of a gap to avoid the timer firing
	 * while a response is being processed normally.)
	 */
	fctx_starttimer(fctx);
	fctx_try(fctx, false);

detach:
	fetchctx_detach(&fctx);
}

/*
 * Fetch Creation, Joining, and Cancellation.
 */

static void
fctx_add_event(fetchctx_t *fctx, isc_loop_t *loop, const isc_sockaddr_t *client,
	       dns_messageid_t id, isc_job_cb cb, void *arg,
	       dns_edectx_t *edectx, dns_rdataset_t *rdataset,
	       dns_rdataset_t *sigrdataset, dns_fetch_t *fetch) {
	dns_fetchresponse_t *resp = NULL;

	FCTXTRACE("addevent");

	resp = isc_mem_get(fctx->mctx, sizeof(*resp));
	*resp = (dns_fetchresponse_t){
		.result = DNS_R_SERVFAIL,
		.qtype = fctx->type,
		.rdataset = rdataset,
		.sigrdataset = sigrdataset,
		.fetch = fetch,
		.client = client,
		.id = id,
		.loop = loop,
		.cb = cb,
		.arg = arg,
		.link = ISC_LINK_INITIALIZER,
		.edectx = edectx,
	};
	isc_mem_attach(fctx->mctx, &resp->mctx);

	resp->foundname = dns_fixedname_initname(&resp->fname);
	dns_ecs_init(&resp->ecs);
	ISC_LIST_APPEND(fctx->resps, resp, link);
}

static void
fctx_join(fetchctx_t *fctx, isc_loop_t *loop, const isc_sockaddr_t *client,
	  dns_messageid_t id, isc_job_cb cb, void *arg, dns_edectx_t *edectx,
	  dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset,
	  dns_fetch_t *fetch) {
	FCTXTRACE("join");

	REQUIRE(!SHUTTINGDOWN(fctx));

	fctx_add_event(fctx, loop, client, id, cb, arg, edectx, rdataset,
		       sigrdataset, fetch);

	fetch->magic = DNS_FETCH_MAGIC;
	fetchctx_attach(fctx, &fetch->private);
}

static void
log_ns_ttl(fetchctx_t *fctx, const char *where) {
	char namebuf[DNS_NAME_FORMATSIZE];
	char domainbuf[DNS_NAME_FORMATSIZE];

	dns_name_format(fctx->name, namebuf, sizeof(namebuf));
	dns_name_format(fctx->domain, domainbuf, sizeof(domainbuf));
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_DEBUG(10),
		      "log_ns_ttl: fctx %p: %s: %s (in '%s'?): %u %u", fctx,
		      where, namebuf, domainbuf, fctx->ns_ttl_ok, fctx->ns_ttl);
}

#define fctx_create(res, loop, name, type, domain, nameservers, client, ecs,  \
		    options, depth, qc, gqp, parent, fctxp)                   \
	fctx__create(res, loop, name, type, domain, nameservers, client, ecs, \
		     options, depth, qc, gqp, parent, fctxp, __func__,        \
		     __FILE__, __LINE__)
static isc_result_t
fctx__create(dns_resolver_t *res, isc_loop_t *loop, const dns_name_t *name,
	     dns_rdatatype_t type, const dns_name_t *domain,
	     dns_delegset_t *delegset, const isc_sockaddr_t *client,
	     const dns_ecs_t *ecs, unsigned int options, unsigned int depth,
	     isc_counter_t *qc, isc_counter_t *gqc, fetchctx_t *parent,
	     fetchctx_t **fctxp, const char *func, const char *file,
	     const unsigned int line) {
	fetchctx_t *fctx = NULL;
	isc_result_t result;
	isc_result_t iresult;
	isc_interval_t interval;
	unsigned int findoptions = 0;
	char buf[DNS_NAME_FORMATSIZE + DNS_RDATATYPE_FORMATSIZE + 1];
	isc_mem_t *mctx = isc_loop_getmctx(loop);
	size_t p;
	uint32_t nvalidations = atomic_load_relaxed(&res->maxvalidations);
	uint32_t nfails = atomic_load_relaxed(&res->maxvalidationfails);

	/*
	 * Caller must be holding the lock for 'bucket'
	 */
	REQUIRE(fctxp != NULL && *fctxp == NULL);
	REQUIRE(!dns_rdatatype_issig(type));
	REQUIRE(!dns_rdatatype_ismeta(type));

	fctx = isc_mem_get(mctx, sizeof(*fctx));
	*fctx = (fetchctx_t){ .type = type,
			      .qmintype = type,
			      .options = options,
			      .ecs = *ecs,
			      .tid = isc_tid(),
			      .state = fetchstate_active,
			      .depth = depth,
			      .qmin_labels = 1,
			      .fwdpolicy = dns_fwdpolicy_none,
			      .result = ISC_R_FAILURE,
			      .loop = loop,
			      .queries = ISC_LIST_INITIALIZER,
			      .finds = ISC_LIST_INITIALIZER,
			      .altfinds = ISC_LIST_INITIALIZER,
			      .forwaddrs = ISC_LIST_INITIALIZER,
			      .altaddrs = ISC_LIST_INITIALIZER,
			      .forwarders = ISC_LIST_INITIALIZER,
			      .bad = ISC_LIST_INITIALIZER,
			      .edns = ISC_LIST_INITIALIZER,
			      .validators = ISC_LIST_INITIALIZER,
			      .nsrrset = DNS_RDATASET_INIT,
			      .resp_result = DNS_R_SERVFAIL,
			      .qmin.rdataset = DNS_RDATASET_INIT,
			      .qmin.sigrdataset = DNS_RDATASET_INIT };

	isc_mem_attach(mctx, &fctx->mctx);
	dns_resolver_attach(res, &fctx->res);

	isc_mutex_init(&fctx->lock);

	dns_ede_init(fctx->mctx, &fctx->edectx);

	fctx->name = dns_fixedname_initname(&fctx->fname);
	fctx->nsname = dns_fixedname_initname(&fctx->nsfname);
	fctx->domain = dns_fixedname_initname(&fctx->dfname);
	fctx->qmin.name = dns_fixedname_initname(&fctx->qmin.fname);
	fctx->qmin.dcname = dns_fixedname_initname(&fctx->qmin.dcfname);
	fctx->fwdname = dns_fixedname_initname(&fctx->fwdfname);

	dns_name_copy(name, fctx->name);
	dns_name_copy(name, fctx->qmin.name);

	fctx->start = isc_time_now();
	fctx->now = (isc_stdtime_t)fctx->start.seconds;

	/*
	 * Make fctx->info point to a copy of a formatted string
	 * "name/type". FCTXTRACE won't work until this is done.
	 */
	dns_name_format(name, buf, sizeof(buf));
	p = strlcat(buf, "/", sizeof(buf));
	INSIST(p + DNS_RDATATYPE_FORMATSIZE < sizeof(buf));
	dns_rdatatype_format(type, buf + p, sizeof(buf) - p);
	fctx->info = isc_mem_strdup(fctx->mctx, buf);

	FCTXTRACE("create");

	if (nfails > 0) {
		isc_counter_create(mctx, nfails, &fctx->nfails);
	}

	if (nvalidations > 0) {
		isc_counter_create(mctx, nvalidations, &fctx->nvalidations);
	}

	if (qc != NULL) {
		isc_counter_attach(qc, &fctx->qc);
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(9),
			      "fctx %p(%s): attached to counter %p (%zu)", fctx,
			      fctx->info, fctx->qc, isc_counter_used(fctx->qc));
	} else {
		isc_counter_create(fctx->mctx, res->maxqueries, &fctx->qc);
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(9),
			      "fctx %p(%s): created counter %p", fctx,
			      fctx->info, fctx->qc);
	}

	if (gqc != NULL) {
		isc_counter_attach(gqc, &fctx->gqc);
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(9),
			      "fctx %p(%s): attached to counter %p (%zu)", fctx,
			      fctx->info, fctx->gqc,
			      isc_counter_used(fctx->gqc));
	}

	if (parent != NULL) {
		fetchctx_attach(parent, &fctx->parent);
	}

	urcu_ref_set(&fctx->ref, 1);

	if (client != NULL) {
		isc_sockaddr_format(client, fctx->clientstr,
				    sizeof(fctx->clientstr));
	} else {
		strlcpy(fctx->clientstr, "<unknown>", sizeof(fctx->clientstr));
	}

	if (domain == NULL) {
		dns_forwarders_t *forwarders = NULL;
		unsigned int labels;
		const dns_name_t *fwdname = name;
		dns_name_t suffix;

		/*
		 * DS records are found in the parent server. Strip one
		 * leading label from the name (to be used in finding
		 * the forwarder).
		 */
		if (dns_rdatatype_atparent(fctx->type) &&
		    dns_name_belowroot(name))
		{
			dns_name_init(&suffix);
			labels = dns_name_countlabels(name);
			dns_name_getlabelsequence(name, 1, labels - 1, &suffix);
			fwdname = &suffix;
		}

		/* Find the forwarder for this name. */
		result = dns_fwdtable_find(fctx->res->view->fwdtable, fwdname,
					   &forwarders);
		if (result == ISC_R_SUCCESS || result == DNS_R_PARTIALMATCH) {
			fctx->fwdpolicy = forwarders->fwdpolicy;
			dns_name_copy(&forwarders->name, fctx->fwdname);
			dns_forwarders_detach(&forwarders);
		}

		if (fctx->fwdpolicy == dns_fwdpolicy_only) {
			/*
			 * We're in forward-only mode.  Set the query
			 * domain.
			 */
			dns_name_copy(fctx->fwdname, fctx->domain);
			dns_name_copy(fctx->fwdname, fctx->qmin.dcname);
			/*
			 * Disable query minimization
			 */
			options &= ~DNS_FETCHOPT_QMINIMIZE;
		} else {
			dns_fixedname_t dcfixed;
			dns_name_t *dcname = dns_fixedname_initname(&dcfixed);

			/*
			 * The caller didn't supply a query domain and
			 * nameservers, and we're not in forward-only
			 * mode, so find the best nameservers to use.
			 */
			if (dns_rdatatype_atparent(fctx->type)) {
				findoptions |= DNS_DBFIND_ABOVE;
			}
			result = dns_view_bestzonecut(
				res->view, name, fctx->fwdname, dcname,
				fctx->now, findoptions, true, true,
				&fctx->delegset);
			if (result != ISC_R_SUCCESS) {
				/*
				 * No usable zone cut was found. This
				 * can occur when the resolver is also
				 * authoritative for a zone, and the zone
				 * is not loaded or doesn't have a
				 * delegation for qname.
				 */
				result = DNS_R_SERVFAIL;
				goto cleanup_nameservers;
			}

			dns_name_copy(fctx->fwdname, fctx->domain);
			dns_name_copy(dcname, fctx->qmin.dcname);
			fctx->ns_ttl = fctx->delegset->expires - fctx->now;
			fctx->ns_ttl_ok = true;
		}
	} else {
		dns_delegset_attach(delegset, &fctx->delegset);
		dns_name_copy(domain, fctx->domain);
		dns_name_copy(domain, fctx->qmin.dcname);
		fctx->ns_ttl = fctx->delegset->expires - fctx->now;
		fctx->ns_ttl_ok = true;
	}

	/*
	 * Exempt prefetch queries from the fetches-per-zone quota check
	 * also exempt QMIN fetches as the calling fetch has already
	 * successfully called fcount_incr for this zone.
	 */
	if ((fctx->options & DNS_FETCHOPT_PREFETCH) == 0 &&
	    (fctx->options & DNS_FETCHOPT_QMINFETCH) == 0)
	{
		/*
		 * Are there too many simultaneous queries for this domain?
		 */
		result = fcount_incr(fctx, false);
		if (result != ISC_R_SUCCESS) {
			result = fctx->res->quotaresp[dns_quotatype_zone];
			inc_stats(res, dns_resstatscounter_zonequota);
			goto cleanup_nameservers;
		}
	}

	log_ns_ttl(fctx, "fctx_create");

	if (!dns_name_issubdomain(fctx->name, fctx->domain)) {
		dns_name_format(fctx->domain, buf, sizeof(buf));
		UNEXPECTED_ERROR("'%s' is not subdomain of '%s'", fctx->info,
				 buf);
		result = ISC_R_UNEXPECTED;
		goto cleanup_fcount;
	}

	dns_message_create(fctx->mctx, fctx->res->namepools[fctx->tid],
			   fctx->res->rdspools[fctx->tid],
			   DNS_MESSAGE_INTENTRENDER, &fctx->qmessage);

	/*
	 * Compute an expiration time for the entire fetch.
	 */
	isc_interval_set(&interval, res->query_timeout / 1000,
			 res->query_timeout % 1000 * 1000000);
	iresult = isc_time_nowplusinterval(&fctx->expires, &interval);
	if (iresult != ISC_R_SUCCESS) {
		UNEXPECTED_ERROR("isc_time_nowplusinterval: %s",
				 isc_result_totext(iresult));
		result = ISC_R_UNEXPECTED;
		goto cleanup_qmessage;
	}

	/*
	 * Default retry interval initialization.  We set the interval
	 * now mostly so it won't be uninitialized.  It will be set to
	 * the correct value before a query is issued.
	 */
	isc_interval_set(&fctx->interval, 2, 0);

	/*
	 * Attach to the view's adb, dispatchmgr and cache adb.
	 */
	dns_view_getadb(res->view, &fctx->adb);
	if (fctx->adb == NULL) {
		result = ISC_R_SHUTTINGDOWN;
		goto cleanup_qmessage;
	}
	fctx->dispatchmgr = dns_view_getdispatchmgr(res->view);
	if (fctx->dispatchmgr == NULL) {
		result = ISC_R_SHUTTINGDOWN;
		goto cleanup_adb;
	}
	dns_db_attach(res->view->cachedb, &fctx->cache);

	ISC_LIST_INIT(fctx->resps);
	fctx->magic = FCTX_MAGIC;

	/*
	 * If qname minimization is enabled we need to trim
	 * the name in fctx to proper length.
	 */
	if ((options & DNS_FETCHOPT_QMINIMIZE) != 0) {
		fctx->ip6arpaskip = (options & DNS_FETCHOPT_QMIN_SKIP_IP6A) !=
					    0 &&
				    dns_name_issubdomain(fctx->name, &ip6_arpa);
		fctx_minimize_qname(fctx);
	}

	inc_stats(res, dns_resstatscounter_nfetch);

	isc_timer_create(fctx->loop, fctx_expired, fctx, &fctx->timer);

	*fctxp = fctx;

#if DNS_RESOLVER_TRACE
	fprintf(stderr,
		"%s:%s:%s:%u:t%" PRItid ":%p->references = %" PRIuFAST32 "\n",
		__func__, func, file, line, isc_tid(), &fctx->ref,
		fctx->ref.refcount);
#else
	UNUSED(file);
	UNUSED(line);
	UNUSED(func);
#endif

	return ISC_R_SUCCESS;

cleanup_adb:
	dns_adb_detach(&fctx->adb);

cleanup_qmessage:
	dns_message_detach(&fctx->qmessage);

cleanup_fcount:
	fcount_decr(fctx);

cleanup_nameservers:
	if (fctx->delegset != NULL) {
		dns_delegset_detach(&fctx->delegset);
	}
	isc_mem_free(fctx->mctx, fctx->info);
	if (fctx->nfails != NULL) {
		isc_counter_detach(&fctx->nfails);
	}
	if (fctx->nvalidations != NULL) {
		isc_counter_detach(&fctx->nvalidations);
	}
	isc_counter_detach(&fctx->qc);
	if (fctx->gqc != NULL) {
		isc_counter_detach(&fctx->gqc);
	}
	if (fctx->parent != NULL) {
		fetchctx_detach(&fctx->parent);
	}

	dns_ede_invalidate(&fctx->edectx);
	isc_mutex_destroy(&fctx->lock);
	dns_resolver_detach(&fctx->res);
	isc_mem_putanddetach(&fctx->mctx, fctx, sizeof(*fctx));

	return result;
}

/*
 * Handle Responses
 */
static bool
is_lame(fetchctx_t *fctx, dns_message_t *message) {
	if (message->rcode != dns_rcode_noerror &&
	    message->rcode != dns_rcode_yxdomain &&
	    message->rcode != dns_rcode_nxdomain)
	{
		return false;
	}

	if (message->counts[DNS_SECTION_ANSWER] != 0) {
		return false;
	}

	if (message->counts[DNS_SECTION_AUTHORITY] == 0) {
		return false;
	}

	MSG_SECTION_FOREACH(message, DNS_SECTION_AUTHORITY, name) {
		ISC_LIST_FOREACH(name->list, rdataset, link) {
			dns_namereln_t namereln;
			int order;
			unsigned int labels;
			if (rdataset->type != dns_rdatatype_ns) {
				continue;
			}
			namereln = dns_name_fullcompare(name, fctx->domain,
							&order, &labels);
			if (namereln == dns_namereln_equal &&
			    (message->flags & DNS_MESSAGEFLAG_AA) != 0)
			{
				return false;
			}
			if (namereln == dns_namereln_subdomain) {
				return false;
			}
			return true;
		}
	}

	return false;
}

static void
log_lame(fetchctx_t *fctx, dns_adbaddrinfo_t *addrinfo) {
	char namebuf[DNS_NAME_FORMATSIZE];
	char domainbuf[DNS_NAME_FORMATSIZE];
	char addrbuf[ISC_SOCKADDR_FORMATSIZE];

	dns_name_format(fctx->name, namebuf, sizeof(namebuf));
	dns_name_format(fctx->domain, domainbuf, sizeof(domainbuf));
	isc_sockaddr_format(&addrinfo->sockaddr, addrbuf, sizeof(addrbuf));
	isc_log_write(DNS_LOGCATEGORY_LAME_SERVERS, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_INFO, "lame server resolving '%s' (in '%s'?): %s",
		      namebuf, domainbuf, addrbuf);
}

static void
log_formerr(fetchctx_t *fctx, const char *format, ...) {
	char nsbuf[ISC_SOCKADDR_FORMATSIZE];
	char msgbuf[2048];
	va_list args;

	va_start(args, format);
	vsnprintf(msgbuf, sizeof(msgbuf), format, args);
	va_end(args);

	isc_sockaddr_format(&fctx->addrinfo->sockaddr, nsbuf, sizeof(nsbuf));

	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_NOTICE,
		      "DNS format error from %s resolving %s for %s: %s", nsbuf,
		      fctx->info, fctx->clientstr, msgbuf);
}

static isc_result_t
same_question(fetchctx_t *fctx, dns_message_t *message) {
	dns_linkedname_t *name = NULL;
	dns_rdataset_t *rdataset = NULL;

	/*
	 * Caller must be holding the fctx lock.
	 */

	/*
	 * XXXRTH  Currently we support only one question.
	 */
	if (message->counts[DNS_SECTION_QUESTION] == 0) {
		if ((message->flags & DNS_MESSAGEFLAG_TC) != 0) {
			/*
			 * If TC=1 and the question section is empty, we
			 * accept the reply message as a truncated
			 * answer, to be retried over TCP.
			 *
			 * It is really a FORMERR condition, but this is
			 * a workaround to accept replies from some
			 * implementations.
			 *
			 * Because the question section matching is not
			 * performed, the worst that could happen is
			 * that an attacker who gets past the ID and
			 * source port checks can force the use of
			 * TCP. This is considered an acceptable risk.
			 */
			log_formerr(fctx, "empty question section, "
					  "accepting it anyway as TC=1");
			return ISC_R_SUCCESS;
		} else {
			log_formerr(fctx, "empty question section");
			return DNS_R_FORMERR;
		}
	} else if (message->counts[DNS_SECTION_QUESTION] > 1) {
		log_formerr(fctx, "too many questions");
		return DNS_R_FORMERR;
	}

	if (ISC_LIST_EMPTY(message->sections[DNS_SECTION_QUESTION])) {
		return ISC_R_NOMORE;
	}
	name = ISC_LIST_HEAD(message->sections[DNS_SECTION_QUESTION]);
	rdataset = ISC_LIST_HEAD(name->list);
	INSIST(rdataset != NULL);
	INSIST(ISC_LIST_NEXT(rdataset, link) == NULL);

	if (fctx->type != rdataset->type ||
	    fctx->res->rdclass != rdataset->rdclass ||
	    !dns_name_equal(fctx->name, name))
	{
		char namebuf[DNS_NAME_FORMATSIZE];
		char classbuf[DNS_RDATACLASS_FORMATSIZE];
		char typebuf[DNS_RDATATYPE_FORMATSIZE];

		dns_name_format(name, namebuf, sizeof(namebuf));
		dns_rdataclass_format(rdataset->rdclass, classbuf,
				      sizeof(classbuf));
		dns_rdatatype_format(rdataset->type, typebuf, sizeof(typebuf));
		log_formerr(fctx, "question section mismatch: got %s/%s/%s",
			    namebuf, classbuf, typebuf);
		return DNS_R_FORMERR;
	}

	return ISC_R_SUCCESS;
}

#define CACHE(r)      (((r)->attributes.cache))
#define ANSWER(r)     (((r)->attributes.answer))
#define ANSWERSIG(r)  (((r)->attributes.answersig))
#define EXTERNAL(r)   (((r)->attributes.external))
#define CHAINING(r)   (((r)->attributes.chaining))
#define CHASE(r)      (((r)->attributes.chase))
#define CHECKNAMES(r) (((r)->attributes.checknames))

/*
 * typemap with just RRSIG(46) and NSEC(47) bits set.
 *
 * Bitmap calculation from dns_nsec_setbit:
 *
 *					46	47
 *	shift = 7 - (type % 8);		0	1
 *	mask = 1 << shift;		0x02	0x01
 *	array[type / 8] |= mask;
 *
 * Window (0), bitmap length (6), and bitmap.
 */
static const unsigned char minimal_typemap[] = { 0, 6, 0, 0, 0, 0, 0, 0x03 };

static bool
is_minimal_nsec(dns_rdataset_t *nsecset) {
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;

	dns_rdataset_clone(nsecset, &rdataset);

	DNS_RDATASET_FOREACH(&rdataset) {
		isc_result_t result;
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_nsec_t nsec;

		dns_rdataset_current(&rdataset, &rdata);
		result = dns_rdata_tostruct(&rdata, &nsec);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);

		if (nsec.len == sizeof(minimal_typemap) &&
		    memcmp(nsec.typebits, minimal_typemap, nsec.len) == 0)
		{
			dns_rdataset_disassociate(&rdataset);
			return true;
		}
	}
	dns_rdataset_disassociate(&rdataset);
	return false;
}

/*
 * If there is a SOA record in the type map then there must be a DNSKEY.
 */
static bool
check_soa_and_dnskey(dns_rdataset_t *nsecset) {
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;

	dns_rdataset_clone(nsecset, &rdataset);

	DNS_RDATASET_FOREACH(&rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(&rdataset, &rdata);
		if (dns_nsec_typepresent(&rdata, dns_rdatatype_soa) &&
		    (!dns_nsec_typepresent(&rdata, dns_rdatatype_dnskey) ||
		     !dns_nsec_typepresent(&rdata, dns_rdatatype_ns)))
		{
			dns_rdataset_disassociate(&rdataset);
			return false;
		}
	}
	dns_rdataset_disassociate(&rdataset);
	return true;
}

/*
 * Look for NSEC next name that starts with the label '\000'.
 */
static bool
has_000_label(dns_rdataset_t *nsecset) {
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;

	dns_rdataset_clone(nsecset, &rdataset);

	DNS_RDATASET_FOREACH(&rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(&rdataset, &rdata);
		if (rdata.length > 1 && rdata.data[0] == 1 &&
		    rdata.data[1] == 0)
		{
			dns_rdataset_disassociate(&rdataset);
			return true;
		}
	}
	dns_rdataset_disassociate(&rdataset);
	return false;
}

/*
 * After a (non-error) negative-cache add, 'rdataset' is bound to whatever
 * rdataset the cache authoritatively holds for the queried name and type.
 * Map that to the result code the fetch should report:
 *
 *   - A negative cache entry (the one we just added, or a pre-existing one):
 *     DNS_R_NCACHENXDOMAIN or DNS_R_NCACHENXRRSET, depending on NXDOMAIN vs
 *     NODATA.
 *
 *   - A positive rdataset that was already cached at higher trust, which
 *     caused our negative entry to be discarded (e.g. a CNAME or DNAME cached
 *     by a concurrent query): ISC_R_SUCCESS, because that cached positive
 *     answer is what gets returned.  Note the specific case for CNAME and
 *     DNAME *if* the query type is not the same as the rdataset type. There
 *     is a chain to follow *only* if the query type doesn't ask for the CNAME
 *     or the DNAME.
 */
static void
fctx_setresult(fetchctx_t *fctx) {
	isc_result_t result = ISC_R_SUCCESS;
	dns_rdataset_t *rdataset = &fctx->resp.rdataset;

	if (NEGATIVE(rdataset)) {
		result = NXDOMAIN(rdataset) ? DNS_R_NCACHENXDOMAIN
					    : DNS_R_NCACHENXRRSET;
	} else if (result == ISC_R_SUCCESS && rdataset->type != fctx->type) {
		switch (rdataset->type) {
		case dns_rdatatype_cname:
			result = DNS_R_CNAME;
			break;
		case dns_rdatatype_dname:
			result = DNS_R_DNAME;
			break;
		default:
			break;
		}
	}

	fctx->resp_result = result;
}

static inline dns_trust_t
gettrust(dns_rdataset_t *rdataset) {
	if (rdataset == NULL || !dns_rdataset_isassociated(rdataset)) {
		return dns_trust_none;
	}

	return rdataset->trust;
}

static inline dns_rdataset_t *
getrrsig(dns_linkedname_t *name, dns_rdatatype_t type) {
	for (dns_rdataset_t *sig = ISC_LIST_HEAD(name->list); sig != NULL;
	     sig = ISC_LIST_NEXT(sig, link))
	{
		if (dns_rdataset_issigtype(sig, type)) {
			return sig;
		}
	}

	return NULL;
}

/*
 * Give the cache the client subnet that an rdataset is valid for.
 * Without 'subnet' the rdataset is valid for a client of each subnet.
 */
static dns_clientinfo_t *
subnet_clientinfo(const dns_ecs_t *subnet, dns_clientinfomethods_t *cm,
		  dns_clientinfo_t *ci) {
	dns_clientinfomethods_init(cm, NULL);
	dns_clientinfo_init(ci, NULL, NULL, NULL);
	if (subnet == NULL) {
		return NULL;
	}
	ci->ecs = *subnet;
	return ci;
}

static void
delete_rrset(fetchctx_t *fctx, dns_name_t *name, dns_rdatatype_t type,
	     const dns_ecs_t *subnet) {
	isc_result_t result;
	dns_dbnode_t *node = NULL;
	dns_clientinfomethods_t cm;
	dns_clientinfo_t ci, *clientinfo = subnet_clientinfo(subnet, &cm, &ci);

	result = dns_db_findnode(fctx->cache, name, false, &node);
	if (result != ISC_R_SUCCESS) {
		return;
	}

	dns_db_deleterdatasetext(fctx->cache, node, NULL, type, 0, &cm,
				 clientinfo);
	dns_db_deleterdatasetext(fctx->cache, node, NULL, dns_rdatatype_rrsig,
				 type, &cm, clientinfo);
	dns_db_detachnode(&node);
}

/*
 * A negative cache entry for CNAME or DNAME says only that a query for
 * that type got no data. It is not an answer for any other type, and
 * cache lookups for other types ignore it. Return true if the cache kept
 * such an entry (now bound to 'added') in preference to the less trusted
 * CNAME or DNAME in 'rdataset' that answers this fetch.
 */
static bool
alias_blocked_by_ncache(fetchctx_t *fctx, dns_rdataset_t *rdataset,
			dns_rdataset_t *added) {
	return dns_rdatatype_isalias(rdataset->type) &&
	       rdataset->type != fctx->type && added != NULL &&
	       dns_rdataset_isassociated(added) && NEGATIVE(added) &&
	       added->type == rdataset->type;
}

static isc_result_t
cache_rrset(fetchctx_t *fctx, isc_stdtime_t now, dns_name_t *name,
	    dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset,
	    const dns_ecs_t *subnet, dns_dbnode_t **nodep,
	    dns_rdataset_t *added, dns_rdataset_t *addedsig,
	    bool need_validation) {
	isc_result_t result = ISC_R_SUCCESS;
	unsigned int options = 0, equalok = 0;
	dns_dbnode_t *node = NULL;
	dns_clientinfomethods_t cm;
	dns_clientinfo_t ci, *clientinfo = subnet_clientinfo(subnet, &cm, &ci);

	if (rdataset == NULL) {
		return ISC_R_NOTFOUND;
	}

	/*
	 * If the trust level is glue, we must be caching a referral.
	 * New referral data always takes precedence over the existing
	 * cache contents. We also force a cache update if the fctx
	 * has the _NOCACHED option.
	 */
	if ((gettrust(rdataset) == dns_trust_glue &&
	     dns_rdataset_matchestype(rdataset, dns_rdatatype_ns)) ||
	    (fctx->options & DNS_FETCHOPT_NOCACHED) != 0)
	{
		options = DNS_DBADD_FORCE;
	} else if ((fctx->options & DNS_FETCHOPT_PREFETCH) != 0) {
		options = DNS_DBADD_PREFETCH;
	}

	/*
	 * If we're validating and passing the added rdataset back to the
	 * caller, then we ask dns_db_addrdataset() to compare the old and
	 * new rdatasets whenever the result would normally have been
	 * DNS_R_UNCHANGED, and to return ISC_R_SUCCESS if they compare
	 * equal. This allows us to continue and cache RRSIGs in that case.
	 */
	if (!need_validation && added != NULL) {
		equalok = DNS_DBADD_EQUALOK;
	}

	/*
	 * If the node pointer points to a node, attach to it.
	 *
	 * If it points to NULL, find or create the node and pass
	 * it back to the caller.
	 *
	 * If there's no node pointer at all, find the node, but
	 * detach it before returning.
	 */
	if (nodep != NULL && *nodep != NULL) {
		dns_db_attachnode(*nodep, &node);
	} else {
		result = dns_db_findnode(fctx->cache, name, true, &node);
	}

	if (result == ISC_R_SUCCESS) {
		result = dns_db_addrdatasetext(fctx->cache, node, NULL, now,
					       rdataset, options | equalok, &cm,
					       clientinfo, added);
	}

	/*
	 * Without the alias, the fetch would report the negative entry as
	 * NODATA for a type it does not cover. Replace the entry instead,
	 * unless DNSSEC validated it as secure: less trusted data never
	 * replaces a validated denial.
	 */
	if (result == DNS_R_UNCHANGED &&
	    alias_blocked_by_ncache(fctx, rdataset, added) &&
	    gettrust(added) < dns_trust_secure)
	{
		dns_rdataset_disassociate(added);
		result = dns_db_addrdataset(
			fctx->cache, node, NULL, now, rdataset,
			options | equalok | DNS_DBADD_FORCE, added);
	}

	if (equalok == 0 && result == DNS_R_UNCHANGED) {
		result = ISC_R_SUCCESS;
	}

	if (result == ISC_R_SUCCESS && sigrdataset != NULL) {
		result = dns_db_addrdatasetext(fctx->cache, node, NULL, now,
					       sigrdataset, options, &cm,
					       clientinfo, addedsig);
		if (result != ISC_R_SUCCESS && result != DNS_R_UNCHANGED) {
			if (added != NULL) {
				dns__rdataset_disassociate(added);
			}
		}
	}

	if (result == DNS_R_UNCHANGED) {
		result = ISC_R_SUCCESS;
	}

	/*
	 * If we're passing a node that we looked up back to the
	 * caller, then we don't detach it.
	 */
	if (nodep != NULL && *nodep == NULL) {
		*nodep = node;
	} else if (node != NULL) {
		dns_db_detachnode(&node);
	}

	return result;
}

static bool
get_and_check_signer_name(dns_name_t *signer, dns_rdataset_t *sigrdataset) {
	dns_rdata_rrsig_t rrsig;
	isc_result_t result;
	dns_rdata_t rdata;

	if (dns_rdataset_first(sigrdataset) != ISC_R_SUCCESS) {
		return false;
	}

	rdata = (dns_rdata_t)DNS_RDATA_INIT;
	dns_rdataset_current(sigrdataset, &rdata);
	result = dns_rdata_tostruct(&rdata, &rrsig);
	INSIST(result == ISC_R_SUCCESS);
	dns_name_copy(dns_name(&rrsig.signer), signer);

	while (dns_rdataset_next(sigrdataset) == ISC_R_SUCCESS) {
		rdata = (dns_rdata_t)DNS_RDATA_INIT;
		dns_rdataset_current(sigrdataset, &rdata);
		result = dns_rdata_tostruct(&rdata, &rrsig);
		INSIST(result == ISC_R_SUCCESS);

		if (!dns_name_equal(signer, dns_name(&rrsig.signer))) {
			return false;
		}
	}

	return true;
}

static void
fctx_cacheauthority(fetchctx_t *fctx, dns_message_t *message,
		    isc_stdtime_t now) {
	dns_fixedname_t fsigner;
	isc_result_t result;
	dns_name_t *signer;

	/*
	 * Cache any SOA/NS/NSEC records that happened to be validated.
	 */
	MSG_SECTION_FOREACH(message, DNS_SECTION_AUTHORITY, name) {
		ISC_LIST_FOREACH(name->list, rdataset, link) {
			dns_rdataset_t *sigrdataset = NULL;

			if ((rdataset->type != dns_rdatatype_ns &&
			     rdataset->type != dns_rdatatype_soa &&
			     rdataset->type != dns_rdatatype_nsec) ||
			    gettrust(rdataset) != dns_trust_secure)
			{
				continue;
			}

			sigrdataset = getrrsig(name, rdataset->type);
			if (gettrust(sigrdataset) != dns_trust_secure) {
				continue;
			}

			/*
			 * Don't cache if all the RRSIGs don't have the same
			 * signer.
			 */
			signer = dns_fixedname_initname(&fsigner);
			if (!get_and_check_signer_name(signer, sigrdataset)) {
				continue;
			}

			/*
			 * Don't cache NSEC if missing NSEC or RRSIG
			 * types.
			 */
			if (rdataset->type == dns_rdatatype_nsec &&
			    !dns_nsec_is_legal(rdataset, signer))
			{
				continue;
			}

			/*
			 * Don't cache "white lies" but do cache
			 * "black lies".
			 */
			if (rdataset->type == dns_rdatatype_nsec &&
			    !dns_name_equal(fctx->name, name) &&
			    is_minimal_nsec(rdataset))
			{
				continue;
			}

			/*
			 * Check SOA and DNSKEY consistency.
			 */
			if (rdataset->type == dns_rdatatype_nsec &&
			    !check_soa_and_dnskey(rdataset))
			{
				continue;
			}

			/*
			 * Look for \000 label in next name.
			 */
			if (rdataset->type == dns_rdatatype_nsec &&
			    has_000_label(rdataset))
			{
				continue;
			}

			result = cache_rrset(fctx, now, dns_name(name),
					     rdataset, sigrdataset, NULL, NULL,
					     NULL, NULL, false);
			if (result != ISC_R_SUCCESS) {
				continue;
			}
		}
	}
}

/*
 * The validator has finished.
 */
static void
validated(void *arg) {
	isc_result_t result = ISC_R_SUCCESS;
	dns_validator_t *val = (dns_validator_t *)arg;
	dns_valarg_t *valarg = val->arg;
	dns_validator_t *nextval = NULL;
	dns_adbaddrinfo_t *addrinfo = NULL;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t *ardataset = NULL, *asigrdataset = NULL;
	dns_message_t *message = NULL;
	fetchctx_t *fctx = NULL;
	dns_resolver_t *res = NULL;
	isc_stdtime_t now;
	bool done = false;
	bool negative = (val->rdataset == NULL);
	bool chaining = (val->result == ISC_R_SUCCESS) && !negative &&
			CHAINING(val->rdataset);
	dns_ecs_t ecs, *subnet = NULL;

	fctx = valarg->fctx;
	valarg->fctx = NULL;

	if (valarg->havesubnet) {
		ecs = valarg->subnet;
		subnet = &ecs;
	}

	REQUIRE(VALID_FCTX(fctx));
	REQUIRE(fctx->tid == isc_tid());

	res = fctx->res;
	addrinfo = valarg->addrinfo;

	message = val->message;

	FCTXTRACE("received validation completion event");

	isc_mem_put(fctx->mctx, valarg, sizeof(*valarg));

	LOCK(&fctx->lock);

	fctx->vresult = val->result;

	ISC_LIST_UNLINK(fctx->validators, val, link);

	if (SHUTTINGDOWN(fctx)) {
		goto cleanup;
	}

	now = isc_stdtime_now();

	/* Validation failed. */
	if (val->result != ISC_R_SUCCESS) {
		FCTXTRACE("validation failed");
		inc_stats(res, dns_resstatscounter_valfail);
		fctx->valfail++;
		result = fctx->vresult = val->result;
		switch (result) {
		case DNS_R_BROKENCHAIN:
		case ISC_R_CANCELED:
		case ISC_R_SHUTTINGDOWN:
		case ISC_R_QUOTA:
			if (!negative) {
				/*
				 * Cache the data as pending for later
				 * validation.
				 */
				cache_rrset(fctx, now, dns_name(val->name),
					    val->rdataset, val->sigrdataset,
					    subnet, NULL, NULL, NULL, false);
			}
			break;
		default:
			delete_rrset(fctx, dns_name(val->name), val->type,
				     subnet);
		}

		add_bad(fctx, message, addrinfo, result, badns_validation);

		/* Start the next validator if there is one. */
		nextval = ISC_LIST_HEAD(fctx->validators);
		if (nextval != NULL) {
			goto cleanup;
		}

		/*
		 * A broken trust chain isn't recoverable, and neither is an
		 * exhausted DNSSEC validation budget: retrying would only do
		 * more validation work against the same quota.
		 */
		switch (result) {
		case DNS_R_BROKENCHAIN:
		case ISC_R_CANCELED:
		case ISC_R_SHUTTINGDOWN:
		case ISC_R_QUOTA:
			done = true;
			goto cleanup;
		default:
			break;
		}

		/*
		 * Some other error, we can try again. We have to
		 * unlock the fctx before calling fctx_try().
		 */
		UNLOCK(&fctx->lock);
		fctx_try(fctx, true);
		goto cleanup_unlocked;
	}

	/*
	 * For non-ANY responses, and all negative and chaining responses,
	 * we pass an rdataset back to the caller. Otherwise the caller
	 * iterates the node.
	 */
	if (negative || chaining || !dns_rdatatype_ismulti(fctx->type)) {
		ardataset = &fctx->resp.rdataset;
		asigrdataset = &fctx->resp.sigrdataset;
	}

	/*
	 * Validator proved nonexistence.
	 */
	if (negative) {
		FCTXTRACE("nonexistence validation OK");
		inc_stats(res, dns_resstatscounter_valnegsuccess);

		result = negcache(message, fctx, dns_name(val->name), now,
				  val->optout, val->secure, ardataset, &node);
		if (result != ISC_R_SUCCESS) {
			done = true;
			goto cleanup;
		}
		goto answer_response;
	}

	/*
	 * Validator proved a positive answer.
	 */
	FCTXTRACE("validation OK");
	inc_stats(res, dns_resstatscounter_valsuccess);

	if (val->proofs[DNS_VALIDATOR_NOQNAMEPROOF] != NULL) {
		CHECK(dns_rdataset_addnoqname(
			val->rdataset, val->proofs[DNS_VALIDATOR_NOQNAMEPROOF],
			val->noqnametype));
		INSIST(val->sigrdataset != NULL);
		val->sigrdataset->ttl = val->rdataset->ttl;
	} else if (gettrust(val->rdataset) == dns_trust_answer) {
		findnoqname(fctx, message, val->name, val->rdataset,
			    val->sigrdataset);
	}

	/*
	 * The data was already cached as pending. Re-cache it as secure.
	 */
	result = cache_rrset(fctx, now, dns_name(val->name), val->rdataset,
			     val->sigrdataset, subnet, &node, ardataset,
			     asigrdataset, true);
	if (result != ISC_R_SUCCESS) {
		done = true;
		goto cleanup;
	}

	/*
	 * If this was an ANY query, we might have more rdatasets
	 * needing to be validated before we can respond.
	 */
	if (!ISC_LIST_EMPTY(fctx->validators)) {
		INSIST(!negative);
		INSIST(dns_rdatatype_ismulti(fctx->type));

		nextval = ISC_LIST_HEAD(fctx->validators);
		goto cleanup;
	}

answer_response:
	fctx_cacheauthority(fctx, message, now);

	/*
	 * Cache the wild card entry.
	 */
	if (val->proofs[DNS_VALIDATOR_NOQNAMEPROOF] != NULL &&
	    gettrust(val->rdataset) == dns_trust_secure &&
	    gettrust(val->sigrdataset) == dns_trust_secure)
	{
		cache_rrset(fctx, now, dns_name(&val->wild), val->rdataset,
			    val->sigrdataset, subnet, NULL, NULL, NULL, true);
	}

	/*
	 * We're responding with an answer, positive or negative,
	 * not an error.
	 */
	FCTX_ATTR_SET(fctx, FCTX_ATTR_HAVEANSWER);

	fctx_setresult(fctx);
	dns_name_copy(val->name, fctx->resp.foundname);
	dns_db_transfernode(fctx->cache, &node, &fctx->resp_node);

	done = true;

cleanup:
	if (!done || result != ISC_R_SUCCESS) {
		UNLOCK(&fctx->lock);
	}

	if (done) {
		if (result == ISC_R_SUCCESS) {
			fctx_success_unref(fctx);
		} else {
			fctx_failure_unref(fctx, result);
		}
	}

cleanup_unlocked:
	if (node != NULL) {
		dns_db_detachnode(&node);
	}

	if (nextval != NULL) {
		dns_validator_send(nextval);
	}

	/*
	 * val->name points to name on a message on one of the
	 * queries on the fetch context so the name has to be
	 * released first with a dns_validator_shutdown() call.
	 */
	dns_validator_shutdown(val);
	dns_validator_detach(&val);
	fetchctx_detach(&fctx);
}

static void
fctx_log(void *arg, int level, const char *fmt, ...) {
	char msgbuf[2048];
	va_list args;
	fetchctx_t *fctx = arg;

	va_start(args, fmt);
	vsnprintf(msgbuf, sizeof(msgbuf), fmt, args);
	va_end(args);

	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, level,
		      "fctx %p(%s): %s", fctx, fctx->info, msgbuf);
}

static void
findnoqname(fetchctx_t *fctx, dns_message_t *message, dns_linkedname_t *name,
	    dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset) {
	isc_result_t result;
	dns_rdata_rrsig_t rrsig;
	unsigned int labels;
	dns_name_t *zonename = NULL;
	dns_fixedname_t fzonename;
	dns_name_t *closest = NULL;
	dns_fixedname_t fclosest;
	dns_name_t *nearest = NULL;
	dns_fixedname_t fnearest;
	dns_rdatatype_t found = dns_rdatatype_none;
	dns_linkedname_t *noqname = NULL;
	dns_rdatatype_t type = rdataset->type;

	FCTXTRACE("findnoqname");

	if (dns_rdatatype_issig(rdataset->type) || sigrdataset == NULL) {
		return;
	}

	labels = dns_name_countlabels(dns_name(name));

	result = ISC_R_NOTFOUND;
	DNS_RDATASET_FOREACH(sigrdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdataset_current(sigrdataset, &rdata);
		result = dns_rdata_tostruct(&rdata, &rrsig);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		/* Wildcard has rrsig.labels < labels - 1. */
		if (rrsig.labels + 1U >= labels) {
			continue;
		}
		result = ISC_R_SUCCESS;
		break;
	}

	if (result != ISC_R_SUCCESS) {
		return;
	}

	zonename = dns_fixedname_initname(&fzonename);
	closest = dns_fixedname_initname(&fclosest);
	nearest = dns_fixedname_initname(&fnearest);

#define NXND(x) ((x) == ISC_R_SUCCESS)

	MSG_SECTION_FOREACH(message, DNS_SECTION_AUTHORITY, nsec) {
		ISC_LIST_FOREACH(nsec->list, nrdataset, link) {
			bool data = false, exists = false;
			bool optout = false, unknown = false;
			bool setnearest = false;

			if (!dns_rdatatype_isnsec(nrdataset->type)) {
				continue;
			}

			if (nrdataset->type == dns_rdatatype_nsec &&
			    NXND(dns_nsec_noexistnodata(
				    type, name, nsec, nrdataset, &exists, &data,
				    NULL, fctx_log, fctx)))
			{
				if (!exists) {
					noqname = nsec;
					found = dns_rdatatype_nsec;
				}
			}

			if (nrdataset->type == dns_rdatatype_nsec3 &&
			    NXND(dns_nsec3_noexistnodata(
				    type, name, nsec, nrdataset, zonename,
				    &exists, &data, &optout, &unknown,
				    &setnearest, closest, nearest, fctx_log,
				    fctx)))
			{
				if (!exists && setnearest) {
					noqname = nsec;
					found = dns_rdatatype_nsec3;
				}
			}
		}
	}

	if (noqname != NULL) {
		sigrdataset = getrrsig(noqname, found);
		if (sigrdataset == NULL) {
			noqname = NULL;
		}
	}

	if (result == ISC_R_SUCCESS && noqname != NULL) {
		(void)dns_rdataset_addnoqname(rdataset, noqname, found);
	}

	return;
}

static isc_result_t
check_cacheable(dns_linkedname_t *name, dns_rdataset_t *rdataset, bool fail) {
	/* This rdataset isn't marked for caching */
	if (!CACHE(rdataset)) {
		return DNS_R_CONTINUE;
	}

	/* See if there are any name errors */
	if (CHECKNAMES(rdataset)) {
		char namebuf[DNS_NAME_FORMATSIZE];
		char typebuf[DNS_RDATATYPE_FORMATSIZE];
		char classbuf[DNS_RDATATYPE_FORMATSIZE];

		dns_name_format(dns_name(name), namebuf, sizeof(namebuf));
		dns_rdatatype_format(rdataset->type, typebuf, sizeof(typebuf));
		dns_rdataclass_format(rdataset->rdclass, classbuf,
				      sizeof(classbuf));
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_NOTICE, "check-names %s %s/%s/%s",
			      fail ? "failure" : "warning", namebuf, typebuf,
			      classbuf);
		if (fail) {
			if (ANSWER(rdataset)) {
				return DNS_R_BADNAME;
			}

			return DNS_R_CONTINUE;
		}
	}

	/*
	 * We do not attempt to cache or validate glue or out-of-bailiwick
	 * data - even if there might be some performance benefit to doing
	 * so - because it makes it simpler and safer.
	 */
	if (EXTERNAL(rdataset)) {
		return DNS_R_CONTINUE;
	}

	return ISC_R_SUCCESS;
}

static void
fixttls(dns_view_t *view, dns_rdataset_t *rdataset,
	dns_rdataset_t *sigrdataset) {
	/*
	 * Enforce the configured maximum and minimum cache TTL.
	 */
	if (rdataset->ttl > view->maxcachettl) {
		rdataset->ttl = view->maxcachettl;
	}

	if (rdataset->ttl < view->mincachettl) {
		rdataset->ttl = view->mincachettl;
	}

	/*
	 * Mark the rdataset as being prefetch eligible.
	 */
	if (rdataset->ttl >= view->prefetch_eligible) {
		rdataset->attributes.prefetch = true;
	}

	/* Normalize the rdataset and sigrdataset TTLs */
	if (sigrdataset != NULL) {
		rdataset->ttl = ISC_MIN(rdataset->ttl, sigrdataset->ttl);
		sigrdataset->ttl = rdataset->ttl;
	}
}

static isc_result_t
rctx_cache_secure(respctx_t *rctx, dns_message_t *message,
		  dns_linkedname_t *name, dns_dbnode_t *node,
		  dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset,
		  const dns_ecs_t *subnet, bool need_validation) {
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;
	dns_rdataset_t *ardataset = NULL, *asigset = NULL;

	/*
	 * RRSIGs are validated as part of validating the type they cover.
	 */
	if (dns_rdatatype_issig(rdataset->type)) {
		return ISC_R_SUCCESS;
	}

	/*
	 * Ignore unrelated non-answer rdatasets that are missing
	 * signatures.
	 */
	if (sigrdataset == NULL && need_validation && !ANSWER(rdataset)) {
		return ISC_R_SUCCESS;
	}

	/*
	 * Mark this rdataset/sigrdataset pair as "pending".
	 */
	if (rdataset->trust == dns_trust_additional) {
		rdataset->trust = dns_trust_pending_additional;
	} else {
		rdataset->trust = dns_trust_pending_answer;
	}

	if (sigrdataset != NULL) {
		sigrdataset->trust = rdataset->trust;
	}

	if (ANSWER(rdataset) && need_validation) {
		if (!dns_rdatatype_ismulti(fctx->type)) {
			/*
			 * This is The Answer.  We will validate it,
			 * but first we finish caching the rest of the
			 * response; it may contain useful keys.
			 */
			INSIST(rctx->vrdataset == NULL &&
			       rctx->vsigrdataset == NULL);
			rctx->vrdataset = rdataset;
			rctx->vsigrdataset = sigrdataset;
		} else {
			/*
			 * This is one of (potentially) multiple answers to
			 * an ANY query.  To keep things simple, we just
			 * start the validator right away rather than
			 * caching first and having to remember which
			 * rdatasets needed validation.
			 */
			valcreate(fctx, message, query->addrinfo, name,
				  rdataset->type, rdataset, sigrdataset,
				  subnet);
		}
	} else {
		if (ANSWER(rdataset)) {
			/*
			 * We're not validating, but the client might
			 * be, so look for the NOQNAME proof.
			 */
			findnoqname(fctx, message, name, rdataset, sigrdataset);

			/*
			 * If this was not an ANY query - or if it was,
			 * but we got a CNAME/DNAME - then we need to
			 * set up rdatasets to send back to the caller.
			 */
			if (!dns_rdatatype_ismulti(fctx->type) ||
			    CHAINING(rdataset))
			{
				ardataset = &fctx->resp.rdataset;
				asigset = &fctx->resp.sigrdataset;
			}
		}

		/*
		 * In this case we cache the rdataset and sigrdataset
		 * (if any) in two steps, so we can do an extra check
		 * in-between.
		 */

		RETERR(cache_rrset(fctx, rctx->now, dns_name(name), rdataset,
				   sigrdataset, subnet, &node, ardataset,
				   asigset, need_validation));
	}

	return ISC_R_SUCCESS;
}

static isc_result_t
rctx_cache_insecure(respctx_t *rctx, dns_message_t *message,
		    dns_linkedname_t *name, dns_dbnode_t *node,
		    dns_rdataset_t *rdataset, dns_rdataset_t *sigrdataset,
		    const dns_ecs_t *subnet) {
	isc_result_t result;
	fetchctx_t *fctx = rctx->fctx;
	dns_rdataset_t *added = NULL;

	/*
	 * If this was not an ANY query - or if it was, but we got a
	 * CNAME/DNAME - then we need to set up an rdataset to send
	 * back to the caller.
	 */
	if (!dns_rdatatype_ismulti(fctx->type) || CHAINING(rdataset)) {
		if (ANSWER(rdataset)) {
			added = &fctx->resp.rdataset;
		} else if (ANSWERSIG(rdataset)) {
			added = &fctx->resp.sigrdataset;
		}
	}

	/*
	 * Look for the NOQNAME proof.
	 */
	if (ANSWER(rdataset)) {
		findnoqname(fctx, message, name, rdataset, sigrdataset);
	}

	/*
	 * Cache the rdataset.
	 */
	result = cache_rrset(fctx, rctx->now, dns_name(name), rdataset, NULL,
			     subnet, &node, added, NULL, false);

	return result;
}

/*
 * The client subnet for which the cache keeps 'rdataset' of this
 * response: NULL when the rdataset is not an answer for a client subnet.
 * 'answer' is the client subnet for the answers of the owner name, as
 * rctx_subnet() gave it.
 */
static const dns_ecs_t *
rdataset_subnet(dns_view_t *view, const dns_ecs_t *answer,
		dns_rdataset_t *rdataset) {
	dns_rdatatype_t type = rdataset->type;

	if (answer == NULL) {
		return NULL;
	}

	/*
	 * The answer to a query that asked for an answer for no subnet
	 * is for such queries only, whatever its type is.
	 */
	if (dns_ecs_noaddress(answer)) {
		return answer;
	}

	/* A signature goes with the rdataset that it covers. */
	if (dns_rdatatype_issig(type)) {
		type = rdataset->covers;
	}

	return dns_ecs_type_allowed(view->ecstypes, type) ? answer : NULL;
}

/*
 * The client subnet for which the cache keeps the answers at 'name' of
 * this response, in 'ecs'.  Return false when they are for all clients.
 *
 * A server that got no client subnet option, or that sent none back,
 * gave an answer for each subnet (RFC 7871, section 7.3).  A server that
 * got an option without address gave an answer for the queries that ask
 * for an answer for no subnet (section 7.3.1).
 */
static bool
rctx_subnet(respctx_t *rctx, dns_section_t section, const dns_name_t *name,
	    dns_ecs_t *ecs) {
	fetchctx_t *fctx = rctx->fctx;

	if (section != DNS_SECTION_ANSWER || !USEECS(fctx)) {
		return false;
	}

	*ecs = fctx->ecs;
	if (ecs->source == 0) {
		return (rctx->query->options & DNS_FETCHOPT_SENDECS) != 0;
	}

	if (!dns_ecszones_name_allowed(fctx->res->view->ecszones, name, NULL,
				       NULL))
	{
		return false;
	}

	ecs->scope = query_scope(rctx->query);

	return true;
}

static isc_result_t
rctx_cachename(respctx_t *rctx, dns_message_t *message, dns_section_t section,
	       dns_linkedname_t *name) {
	isc_result_t result = ISC_R_SUCCESS;
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;
	dns_resolver_t *res = fctx->res;
	dns_rdataset_t *sigrdataset = NULL;
	dns_dbnode_t *node = NULL;
	dns_ecs_t ecs, *answer = NULL;

	FCTXTRACE("rctx_cachename");

	if (rctx_subnet(rctx, section, dns_name(name), &ecs)) {
		answer = &ecs;
	}

	/*
	 * The appropriate bucket lock must be held.
	 */

	/*
	 * Is DNSSEC validation required for this name?
	 */
	bool secure_domain = issecuredomain(fctx, dns_name(name), fctx->type,
					    rctx->now);
	bool need_validation = secure_domain &&
			       ((fctx->options & DNS_FETCHOPT_NOVALIDATE) == 0);

	/*
	 * Find or create the cache node.
	 */
	RETERR(dns_db_findnode(fctx->cache, name, true, &node));

	/*
	 * Cache or validate each cacheable rdataset.
	 */
	bool fail = ((res->options & DNS_RESOLVER_CHECKNAMESFAIL) != 0);
	ISC_LIST_FOREACH(name->list, rdataset, link) {
		result = check_cacheable(name, rdataset, fail);
		if (result == DNS_R_CONTINUE) {
			result = ISC_R_SUCCESS;
			continue;
		} else if (result != ISC_R_SUCCESS) {
			goto cleanup;
		}

		const dns_ecs_t *subnet = rdataset_subnet(res->view, answer,
							  rdataset);

		/* Find the signature for this rdataset */
		sigrdataset = getrrsig(name, rdataset->type);

		/*
		 * Make the TTL consistent with the configured
		 * maximum and minimum
		 */
		fixttls(res->view, rdataset, sigrdataset);

		if (secure_domain && gettrust(rdataset) != dns_trust_glue) {
			/*
			 * If this is a secure domain and the rdataset
			 * isn't glue, start a validator. The data will
			 * be cached when the validator finishes.
			 */
			result = rctx_cache_secure(rctx, message, name, node,
						   rdataset, sigrdataset,
						   subnet, need_validation);
		} else {
			/* Insecure domain or glue: cache the data now. */
			result = rctx_cache_insecure(rctx, message, name, node,
						     rdataset, sigrdataset,
						     subnet);
		}
		CHECK(result);
	}

	/*
	 * If there was a delayed validation set up in
	 * rctx_cache_secure(), run it now.
	 */
	if (rctx->vrdataset != NULL) {
		dns_rdatatype_t vtype = fctx->type;
		if (CHAINING(rctx->vrdataset)) {
			vtype = rctx->vrdataset->type;
			INSIST(dns_rdatatype_isalias(vtype));
		}

		valcreate(fctx, message, query->addrinfo, name, vtype,
			  rctx->vrdataset, rctx->vsigrdataset,
			  rdataset_subnet(res->view, answer, rctx->vrdataset));
		rctx->vrdataset = NULL;
		rctx->vsigrdataset = NULL;
		goto cleanup;
	}

	/*
	 * We're not validating and have an answer ready; pass
	 * it back to the caller.
	 */
	if (!need_validation && dns_linkedname_attrs(name)->answer &&
	    !HAVE_ANSWER(fctx))
	{
		fctx->resp_result = ISC_R_SUCCESS;

		if (dns_rdataset_isassociated(&fctx->resp.rdataset)) {
			fctx_setresult(fctx);
		}
		dns_name_copy(name, fctx->resp.foundname);
		dns_db_transfernode(fctx->cache, &node, &fctx->resp_node);
		FCTX_ATTR_SET(fctx, FCTX_ATTR_HAVEANSWER);
	}

cleanup:
	if (node != NULL) {
		dns_db_detachnode(&node);
	}

	return result;
}

static isc_result_t
rctx_cachemessage(respctx_t *rctx) {
	isc_result_t result = ISC_R_SUCCESS;
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;
	dns_message_t *message = query->rmessage;

	FCTXTRACE("rctx_cachemessage");

	LOCK(&fctx->lock);

	for (dns_section_t section = DNS_SECTION_ANSWER;
	     section <= DNS_SECTION_ADDITIONAL; section++)
	{
		MSG_SECTION_FOREACH(message, section, name) {
			if (dns_linkedname_attrs(name)->cache) {
				CHECK(rctx_cachename(rctx, message, section,
						     name));
			}
		}
	}

	FCTX_ATTR_CLR(fctx, FCTX_ATTR_WANTCACHE);

cleanup:
	UNLOCK(&fctx->lock);
	return result;
}

/*
 * Call dns_ncache_add() and then compute an appropriate eresult.
 */
static isc_result_t
negcache(dns_message_t *message, fetchctx_t *fctx, const dns_name_t *name,
	 isc_stdtime_t now, bool optout, bool secure, dns_rdataset_t *added,
	 dns_dbnode_t **nodep) {
	isc_result_t result;
	dns_ttl_t minttl = fctx->res->view->minncachettl;
	dns_ttl_t maxttl = fctx->res->view->maxncachettl;
	dns_rdatatype_t rdtype = fctx->type;
	dns_db_t *cache = fctx->cache;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t rdataset = DNS_RDATASET_INIT;

	/* Set up a placeholder in case added was NULL */
	if (added == NULL) {
		added = &rdataset;
	}

	/*
	 * Cache DS NXDOMAIN separately to other types.
	 */
	if (message->rcode == dns_rcode_nxdomain &&
	    fctx->type != dns_rdatatype_ds)
	{
		rdtype = dns_rdatatype_any;
	}

	/*
	 * If the request was for an SOA record, set the cache time
	 * to zero to facilitate locating the containing zone of
	 * an arbitrary zone.
	 */
	if (fctx->type == dns_rdatatype_soa && rdtype == dns_rdatatype_any &&
	    fctx->res->zero_no_soa_ttl)
	{
		maxttl = 0;
	}

	/*
	 * Don't warn about QNAME minimization NXDOMAIN errors
	 * if the final result is NXDOMAIN anyway.
	 */
	if (!fctx->force_qmin_warning && message->rcode == dns_rcode_nxdomain &&
	    (fctx->qmin_warning == DNS_R_NXDOMAIN ||
	     fctx->qmin_warning == DNS_R_NCACHENXDOMAIN))
	{
		fctx->qmin_warning = ISC_R_SUCCESS;
	}

	/*
	 * Cache the negative entry.
	 */
	RETERR(dns_db_findnode(fctx->cache, name, true, &node));

	result = dns_ncache_add(message, cache, node, rdtype, now, minttl,
				maxttl, optout, secure, added);

	/*
	 * We failed to add the negative cache entry and some rdataset was
	 * returned.  If we were adding dns_rdatatype_any, this could be of a
	 * different type than was originally requested.
	 */
	if (result == DNS_R_UNCHANGED) {
		/*
		 * We got the same negative type that we were adding, everything
		 * is fine, continue.
		 */
		if (NEGATIVE(added) && added->type == rdtype) {
			result = ISC_R_SUCCESS;
		} else {
			dns_rdataset_disassociate(added);
			dns_db_detachnode(&node);
			return DNS_R_SERVFAIL;
		}
	}

	if (added == &rdataset) {
		dns_rdataset_cleanup(added);
	}

	if (result != ISC_R_SUCCESS) {
		dns_db_detachnode(&node);
		return result;
	}

	*nodep = node;
	return result;
}

/*
 * rctx_ncache():
 * Cache the negatively cacheable parts of the message.  This may
 * also cause work to be queued to the DNSSEC validator.
 */
static isc_result_t
rctx_ncache(respctx_t *rctx) {
	isc_result_t result = ISC_R_SUCCESS;
	fetchctx_t *fctx = rctx->fctx;
	dns_name_t *name = fctx->name;
	dns_message_t *message = rctx->query->rmessage;
	dns_adbaddrinfo_t *addrinfo = rctx->query->addrinfo;
	dns_dbnode_t *node = NULL;
	dns_rdataset_t *added = NULL;

	FCTXTRACE("rctx_ncache");

	if (!WANTNCACHE(fctx)) {
		goto done;
	}

	FCTX_ATTR_CLR(fctx, FCTX_ATTR_WANTNCACHE);

	/*
	 * XXXMPA remove when we follow cnames and adjust the setting
	 * of FCTX_ATTR_WANTNCACHE in rctx_answer_none().
	 */
	INSIST(message->counts[DNS_SECTION_ANSWER] == 0);

	/*
	 * Is DNSSEC validation required for this name?
	 */
	bool secure_domain = issecuredomain(fctx, name, fctx->type, rctx->now);
	bool need_validation = secure_domain &&
			       ((fctx->options & DNS_FETCHOPT_NOVALIDATE) == 0);

	if (secure_domain) {
		/*
		 * Mark all rdatasets as pending. (We do this for
		 * any domain under a trust anchor, regardless
		 * of whether we're actually validating.)
		 */
		MSG_SECTION_FOREACH(message, DNS_SECTION_AUTHORITY, tname) {
			ISC_LIST_FOREACH(tname->list, trdataset, link) {
				trdataset->trust = dns_trust_pending_answer;
			}
		}
	}

	if (need_validation) {
		/*
		 * Start the validator for the negative response. It
		 * will call validated() on completion; the caching of
		 * negative answers will be done then.
		 */
		valcreate(fctx, message, addrinfo, &fctx->fname.name_wl,
			  fctx->type, NULL, NULL, NULL);
		goto done;
	}

	/*
	 * Cache the negative answer, and copy it into the fetch response.
	 */
	LOCK(&fctx->lock);
	if (!HAVE_ANSWER(fctx)) {
		added = &fctx->resp.rdataset;
	}

	result = negcache(message, fctx, name, rctx->now, false, false, added,
			  &node);
	if (result != ISC_R_SUCCESS || HAVE_ANSWER(fctx)) {
		goto unlock;
	}

	FCTX_ATTR_SET(fctx, FCTX_ATTR_HAVEANSWER);
	fctx_setresult(fctx);
	dns_name_copy(name, fctx->resp.foundname);
	dns_db_transfernode(fctx->cache, &node, &fctx->resp_node);

unlock:
	UNLOCK(&fctx->lock);

	if (node != NULL) {
		dns_db_detachnode(&node);
	}

done:
	if (result != ISC_R_SUCCESS) {
		FCTXTRACE3("rctx_ncache complete", result);
	}
	return result;
}

static void
mark_related(dns_name_t *name, dns_rdataset_t *rdataset, bool external) {
	name->attributes.cache = true;
	rdataset->trust = dns_trust_additional;

	/*
	 * Avoid infinite loops by only marking new rdatasets.
	 */
	if (!CACHE(rdataset)) {
		name->attributes.chase = true;
		rdataset->attributes.chase = true;
	}
	rdataset->attributes.cache = true;
	if (external) {
		rdataset->attributes.external = true;
	}
}

/*
 * Returns true if 'name' is external to the namespace for which
 * the server being queried can answer, either because it's not a
 * subdomain or because it's below a forward declaration or a
 * locally served zone.
 */
static inline bool
name_external(const dns_name_t *name, dns_rdatatype_t type, respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	isc_result_t result;
	dns_forwarders_t *forwarders = NULL;
	dns_name_t *apex = NULL;
	dns_name_t suffix;
	dns_zone_t *zone = NULL;
	unsigned int labels;
	dns_namereln_t rel;

	apex = (ISDUALSTACK(fctx->addrinfo) || !ISFORWARDER(fctx->addrinfo))
		       ? rctx->ns_name != NULL ? rctx->ns_name : fctx->domain
		       : fctx->fwdname;

	/*
	 * The name is outside the queried namespace.
	 */
	rel = dns_name_fullcompare(name, apex, &(int){ 0 },
				   &(unsigned int){ 0U });
	if (rel != dns_namereln_subdomain && rel != dns_namereln_equal) {
		return true;
	}

	/*
	 * If the record lives in the parent zone, adjust the name so we
	 * look for the correct zone or forward clause.
	 */
	labels = dns_name_countlabels(name);
	if (dns_rdatatype_atparent(type) && labels > 1U) {
		dns_name_init(&suffix);
		dns_name_getlabelsequence(name, 1, labels - 1, &suffix);
		name = &suffix;
	} else if (rel == dns_namereln_equal) {
		/* If 'name' is 'apex', no further checking is needed. */
		return false;
	}

	/*
	 * If there is a locally served zone between 'apex' and 'name'
	 * then don't cache.
	 */
	dns_ztfind_t options = DNS_ZTFIND_NOEXACT | DNS_ZTFIND_MIRROR;
	result = dns_view_findzone(fctx->res->view, name, options, &zone);
	if (result == ISC_R_SUCCESS || result == DNS_R_PARTIALMATCH) {
		dns_name_t *zname = dns_zone_getorigin(zone);
		dns_namereln_t reln = dns_name_fullcompare(
			zname, apex, &(int){ 0 }, &(unsigned int){ 0U });
		dns_zone_detach(&zone);
		if (reln == dns_namereln_subdomain) {
			return true;
		}
	}

	/*
	 * Look for a forward declaration below 'name'.
	 */
	result = dns_fwdtable_find(fctx->res->view->fwdtable, name,
				   &forwarders);

	if (ISFORWARDER(fctx->addrinfo)) {
		/*
		 * See if the forwarder declaration is better.
		 */
		if (result == ISC_R_SUCCESS || result == DNS_R_PARTIALMATCH) {
			bool better = !dns_name_equal(&forwarders->name,
						      fctx->fwdname);
			dns_forwarders_detach(&forwarders);
			return better;
		}

		/*
		 * If the lookup failed, the configuration must have
		 * changed: play it safe and don't cache.
		 */
		return true;
	} else if (result == ISC_R_SUCCESS || result == DNS_R_PARTIALMATCH) {
		/*
		 * If 'name' is covered by a 'forward only' clause then we
		 * can't cache this response.
		 */
		bool nocache = (forwarders->fwdpolicy == dns_fwdpolicy_only &&
				!ISC_LIST_EMPTY(forwarders->fwdrs));
		dns_forwarders_detach(&forwarders);
		return nocache;
	}

	return false;
}

static size_t
cache_delegglue(fetchctx_t *fctx, dns_message_t *message,
		dns_delegset_t *delegset, dns_deleg_t *deleg, dns_ttl_t *ttl,
		const dns_name_t *nsname) {
	dns_rdataset_t *rdataset = NULL;
	size_t naddrs = 0;
	isc_result_t result;
	dns_resolver_t *res = fctx->res;
	bool hasv4 = res->dispatches4 != NULL;
	bool dns64 = !ISC_LIST_EMPTY(res->view->dns64) && res->view->usedns64;

	if (!hasv4 && !dns64) {
		return 0;
	}

	result = dns_message_findname(message, DNS_SECTION_ADDITIONAL, nsname,
				      dns_rdatatype_a, 0, NULL, &rdataset);
	if (result != ISC_R_SUCCESS) {
		return 0;
	}

	if (rdataset->ttl < *ttl) {
		*ttl = rdataset->ttl;
	}

	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_in_a_t a;
		isc_netaddr_t addr = { .family = AF_INET };

		dns_rdataset_current(rdataset, &rdata);
		dns_rdata_tostruct(&rdata, &a);
		addr.type.in = a.in_addr;
		dns_delegset_addaddr(delegset, deleg, &addr);
		naddrs++;

		if (naddrs >= DELEG_MAX_GLUES_PER_NS) {
			break;
		}
	}
	return naddrs;
}

static size_t
cache_delegglue6(fetchctx_t *fctx, dns_message_t *message,
		 dns_delegset_t *delegset, dns_deleg_t *deleg, dns_ttl_t *ttl,
		 const dns_name_t *nsname) {
	dns_rdataset_t *rdataset = NULL;
	size_t naddrs = 0;
	isc_result_t result;

	if (fctx->res->dispatches6 == NULL) {
		return 0;
	}

	result = dns_message_findname(message, DNS_SECTION_ADDITIONAL, nsname,
				      dns_rdatatype_aaaa, 0, NULL, &rdataset);
	if (result != ISC_R_SUCCESS) {
		return 0;
	}

	if (rdataset->ttl < *ttl) {
		*ttl = rdataset->ttl;
	}

	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_in_aaaa_t aaaa;
		isc_netaddr_t addr = { .family = AF_INET6 };

		dns_rdataset_current(rdataset, &rdata);
		dns_rdata_tostruct(&rdata, &aaaa);
		addr.type.in6 = aaaa.in6_addr;
		dns_delegset_addaddr(delegset, deleg, &addr);
		naddrs++;

		if (naddrs >= DELEG_MAX_GLUES_PER_NS) {
			break;
		}
	}
	return naddrs;
}

/*
 * Cache the parent-side NS RRset in a delegation.
 *
 * Currently the resolver doesn't support DELEG, but when it does, this
 * code will need to bail out if there is already a delegset from DELEG
 * RRset in this zonecut. (See DELEG draft 5.1.3.)
 *
 * Maybe the simplest way to enforce it could be to pass a boolean flag
 * `nooverride` to `dns_deleg_writeset()` so it simply detaches the
 * `delegset` if there is already a `delegset` at this zonecut in the DB.
 * And the flag would be true only from `cache_delegns()`.
 */
static isc_result_t
cache_delegns(fetchctx_t *fctx, const dns_name_t *name, dns_rdataset_t *nsset,
	      dns_message_t *message) {
	dns_delegdb_t *delegdb = fctx->res->view->deleg;
	dns_delegset_t *delegset = NULL;
	dns_ttl_t ttl = nsset->ttl;
	size_t labels;
	size_t ns_count = 0;
	size_t max_servers = fctx->res->view->max_delegation_servers;
	isc_result_t result;

	FCTXTRACE("cache_delegns");

	dns_delegset_allocset(delegdb, &delegset);

	DNS_RDATASET_FOREACH(nsset) {
		dns_rdata_t rdata = DNS_RDATA_INIT;
		dns_rdata_ns_t ns;
		dns_deleg_t *deleg = NULL;
		size_t naddrs = 0;

		if (ns_count >= max_servers) {
			break;
		}
		ns_count++;

		/*
		 * We can't "group" all NS-based delegations into a single
		 * `dns_deleg_t` because some of them might have glues, some
		 * other might not, and a `dns_deleg_t` can't have both
		 * addresses and NS names. Let's assume this is a GLUE-based
		 * deleg first.
		 */
		dns_delegset_allocdeleg(delegset, DNS_DELEGTYPE_NS_GLUES,
					&deleg);

		dns_rdataset_current(nsset, &rdata);
		INSIST(rdata.type == dns_rdatatype_ns);
		dns_rdata_tostruct(&rdata, &ns);

		/* in-domain GLUE */
		if (dns_name_issubdomain(&ns.name, name)) {
			naddrs += cache_delegglue(fctx, message, delegset,
						  deleg, &ttl, &ns.name);
			naddrs += cache_delegglue6(fctx, message, delegset,
						   deleg, &ttl, &ns.name);
			if (naddrs == 0) {
				INSIST(ISC_LIST_EMPTY(deleg->addresses));
				char namebuf[DNS_NAME_FORMATSIZE];
				dns_name_format(&ns.name, namebuf,
						sizeof(namebuf));

				isc_log_write(DNS_LOGCATEGORY_RESOLVER,
					      DNS_LOGMODULE_RESOLVER,
					      ISC_LOG_NOTICE,
					      "missing mandatory glue for %s",
					      namebuf);
				dns_delegset_freedeleg(delegset, &deleg);
			}
			continue;
		}

		/*
		 * in-bailiwick/sibling GLUE
		 *
		 * The top of the delegated zone is `rctx->ns_name`. So
		 * truncating the first label gives the common parent domain
		 * allowed to get glues (this allows in-domain and sibling, but
		 * not different parents).
		 */
		labels = dns_name_countlabels(name);
		if (labels > 1) {
			dns_fixedname_t fparent;
			dns_name_t *parent = dns_fixedname_initname(&fparent);

			dns_name_getlabelsequence(name, 1, labels - 1, parent);

			if (dns_name_issubdomain(&ns.name, parent)) {
				naddrs += cache_delegglue(fctx, message,
							  delegset, deleg, &ttl,
							  &ns.name);
				naddrs += cache_delegglue6(fctx, message,
							   delegset, deleg,
							   &ttl, &ns.name);
			}
		}

		if (naddrs == 0) {
			INSIST(ISC_LIST_EMPTY(deleg->addresses));
			/*
			 * There are actually no glues for this NSRRset,
			 * so this is actually a DNS_DELEGTYPE_NS_NAMES.
			 */
			deleg->type = DNS_DELEGTYPE_NS_NAMES;
			dns_delegset_addns(delegset, deleg, &ns.name);
		}
	}

	if (ISC_LIST_EMPTY(delegset->delegs)) {
		result = ISC_R_FAILURE;
	} else {
		result = dns_delegset_insert(delegdb, name, ttl, delegset);
	}
	dns_delegset_detach(&delegset);

	return result;
}

static isc_result_t
check_section(void *arg, const dns_name_t *addname, dns_rdatatype_t type,
	      dns_rdataset_t *found, dns_section_t section) {
	respctx_t *rctx = arg;
	fetchctx_t *fctx = rctx->fctx;
	isc_result_t result;
	dns_linkedname_t *name = NULL;
	bool external;
	dns_rdatatype_t rtype;

	REQUIRE(VALID_FCTX(fctx));

	result = dns_message_findname(rctx->query->rmessage, section, addname,
				      dns_rdatatype_any, 0, &name, NULL);
	if (result == ISC_R_SUCCESS) {
		external = name_external(dns_name(name), type, rctx);
		if (type == dns_rdatatype_a) {
			ISC_LIST_FOREACH(name->list, rdataset, link) {
				if (dns_rdatatype_issig(rdataset->type)) {
					rtype = rdataset->covers;
				} else {
					rtype = rdataset->type;
				}
				if (dns_rdatatype_isaddr(rtype)) {
					mark_related(dns_name(name), rdataset,
						     external);
				}
			}
		} else {
			dns_rdataset_t *rdataset = NULL;
			result = dns_message_findtype(name, type, 0, &rdataset);
			if (result == ISC_R_SUCCESS) {
				mark_related(dns_name(name), rdataset,
					     external);
				if (found != NULL) {
					dns_rdataset_clone(rdataset, found);
				}
				/*
				 * Do we have its SIG too?
				 */
				rdataset = NULL;
				result = dns_message_findtype(
					name, dns_rdatatype_rrsig, type,
					&rdataset);
				if (result == ISC_R_SUCCESS) {
					mark_related(dns_name(name), rdataset,
						     external);
				}
			}
		}
	}

	return ISC_R_SUCCESS;
}

static isc_result_t
check_related(void *arg, const dns_name_t *addname, dns_rdatatype_t type,
	      dns_rdataset_t *found DNS__DB_FLARG) {
	return check_section(arg, addname, type, found, DNS_SECTION_ADDITIONAL);
}

static bool
is_answeraddress_allowed(dns_view_t *view, dns_linkedname_t *name,
			 dns_rdataset_t *rdataset) {
	isc_result_t result;
	dns_rdata_t rdata = DNS_RDATA_INIT;
	struct in_addr ina;
	struct in6_addr in6a;
	isc_netaddr_t netaddr;
	char addrbuf[ISC_NETADDR_FORMATSIZE];
	char namebuf[DNS_NAME_FORMATSIZE];
	char classbuf[64];
	char typebuf[64];
	int match;

	/* By default, we allow any addresses. */
	if (view->denyansweracl == NULL) {
		return true;
	}

	/*
	 * If the owner name matches one in the exclusion list, either
	 * exactly or partially, allow it.
	 */
	if (dns_nametree_covered(view->answeracl_exclude, dns_name(name), NULL,
				 0))
	{
		return true;
	}

	/*
	 * deny-answer-address doesn't apply to non-IN classes.
	 */
	if (rdataset->rdclass != dns_rdataclass_in) {
		return true;
	}

	/*
	 * Otherwise, search the filter list for a match for each
	 * address record.  If a match is found, the address should be
	 * filtered, so should the entire answer.
	 */
	DNS_RDATASET_FOREACH(rdataset) {
		dns_rdata_reset(&rdata);
		dns_rdataset_current(rdataset, &rdata);
		if (rdataset->type == dns_rdatatype_a) {
			INSIST(rdata.length == sizeof(ina.s_addr));
			memmove(&ina.s_addr, rdata.data, sizeof(ina.s_addr));
			isc_netaddr_fromin(&netaddr, &ina);
		} else {
			INSIST(rdata.length == sizeof(in6a.s6_addr));
			memmove(in6a.s6_addr, rdata.data, sizeof(in6a.s6_addr));
			isc_netaddr_fromin6(&netaddr, &in6a);
		}

		result = dns_acl_match(&netaddr, NULL, view->denyansweracl,
				       view->aclenv, &match, NULL);
		if (result == ISC_R_SUCCESS && match > 0) {
			isc_netaddr_format(&netaddr, addrbuf, sizeof(addrbuf));
			dns_name_format(dns_name(name), namebuf,
					sizeof(namebuf));
			dns_rdatatype_format(rdataset->type, typebuf,
					     sizeof(typebuf));
			dns_rdataclass_format(rdataset->rdclass, classbuf,
					      sizeof(classbuf));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_NOTICE,
				      "answer address %s denied for %s/%s/%s",
				      addrbuf, namebuf, typebuf, classbuf);
			return false;
		}
	}

	return true;
}

static bool
is_answertarget_allowed(fetchctx_t *fctx, dns_name_t *qname,
			dns_linkedname_t *rname, dns_rdataset_t *rdataset,
			bool *chainingp) {
	isc_result_t result;
	dns_name_t *tname = NULL;
	dns_rdata_cname_t cname;
	dns_rdata_dname_t dname;
	dns_view_t *view = fctx->res->view;
	dns_rdata_t rdata = DNS_RDATA_INIT;
	unsigned int nlabels;
	dns_fixedname_t fixed;
	dns_name_t prefix;
	int order;

	REQUIRE(rdataset != NULL);
	REQUIRE(dns_rdatatype_isalias(rdataset->type));

	/*
	 * By default, we allow any target name.
	 * If newqname != NULL we also need to extract the newqname.
	 */
	if (chainingp == NULL && view->denyanswernames == NULL) {
		return true;
	}

	result = dns_rdataset_first(rdataset);
	RUNTIME_CHECK(result == ISC_R_SUCCESS);
	dns_rdataset_current(rdataset, &rdata);
	switch (rdataset->type) {
	case dns_rdatatype_cname:
		result = dns_rdata_tostruct(&rdata, &cname);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		tname = &cname.cname;
		break;
	case dns_rdatatype_dname:
		if (dns_name_fullcompare(qname, dns_name(rname), &order,
					 &nlabels) != dns_namereln_subdomain)
		{
			return true;
		}
		result = dns_rdata_tostruct(&rdata, &dname);
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		dns_name_init(&prefix);
		tname = dns_fixedname_initname(&fixed);
		nlabels = dns_name_countlabels(dns_name(rname));
		dns_name_split(qname, nlabels, &prefix, NULL);
		result = dns_name_concatenate(&prefix, &dname.dname, tname);
		if (result == DNS_R_NAMETOOLONG) {
			SET_IF_NOT_NULL(chainingp, true);
			return true;
		}
		RUNTIME_CHECK(result == ISC_R_SUCCESS);
		break;
	default:
		UNREACHABLE();
	}

	SET_IF_NOT_NULL(chainingp, true);

	if (view->denyanswernames == NULL) {
		return true;
	}

	/*
	 * If the owner name matches one in the exclusion list, either
	 * exactly or partially, allow it.
	 */
	if (dns_nametree_covered(view->answernames_exclude, qname, NULL, 0)) {
		return true;
	}

	/*
	 * If the target name is a subdomain of the search domain, allow
	 * it.
	 *
	 * Note that if BIND is configured as a forwarding DNS server,
	 * the search domain will always match the root domain ("."), so
	 * we must also check whether forwarding is enabled so that
	 * filters can be applied; see GL #1574.
	 */
	if (!fctx->forwarding && dns_name_issubdomain(tname, fctx->domain)) {
		return true;
	}

	/*
	 * Otherwise, apply filters.
	 */
	if (dns_nametree_covered(view->denyanswernames, tname, NULL, 0)) {
		char qnamebuf[DNS_NAME_FORMATSIZE];
		char tnamebuf[DNS_NAME_FORMATSIZE];
		char classbuf[64];
		char typebuf[64];
		dns_name_format(qname, qnamebuf, sizeof(qnamebuf));
		dns_name_format(tname, tnamebuf, sizeof(tnamebuf));
		dns_rdatatype_format(rdataset->type, typebuf, sizeof(typebuf));
		dns_rdataclass_format(view->rdclass, classbuf,
				      sizeof(classbuf));
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_NOTICE, "%s target %s denied for %s/%s",
			      typebuf, tnamebuf, qnamebuf, classbuf);
		return false;
	}

	return true;
}

static void
trim_ns_ttl(fetchctx_t *fctx, dns_name_t *name, dns_rdataset_t *rdataset) {
	if (fctx->ns_ttl_ok && rdataset->ttl > fctx->ns_ttl) {
		char ns_namebuf[DNS_NAME_FORMATSIZE];
		char namebuf[DNS_NAME_FORMATSIZE];
		char tbuf[DNS_RDATATYPE_FORMATSIZE];

		dns_name_format(name, ns_namebuf, sizeof(ns_namebuf));
		dns_name_format(fctx->name, namebuf, sizeof(namebuf));
		dns_rdatatype_format(fctx->type, tbuf, sizeof(tbuf));

		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_DEBUG(10),
			      "fctx %p: trimming ttl of %s/NS for %s/%s: "
			      "%u -> %u",
			      fctx, ns_namebuf, namebuf, tbuf, rdataset->ttl,
			      fctx->ns_ttl);
		rdataset->ttl = fctx->ns_ttl;
	}
}

static bool
validinanswer(dns_rdataset_t *rdataset, fetchctx_t *fctx) {
	if (rdataset->type == dns_rdatatype_nsec3) {
		/*
		 * NSEC3 records are not allowed to
		 * appear in the answer section.
		 */
		log_formerr(fctx, "NSEC3 in answer");
		return false;
	}
	if (rdataset->type == dns_rdatatype_tkey) {
		/*
		 * TKEY is not a valid record in a
		 * response to any query we can make.
		 */
		log_formerr(fctx, "TKEY in answer");
		return false;
	}
	if (rdataset->rdclass != fctx->res->rdclass) {
		log_formerr(fctx, "Mismatched class in answer");
		return false;
	}
	return true;
}

static void
resume_dslookup(void *arg) {
	dns_fetchresponse_t *resp = (dns_fetchresponse_t *)arg;
	fetchctx_t *fctx = resp->arg;
	isc_loop_t *loop = resp->loop;
	isc_result_t result;
	dns_resolver_t *res = NULL;
	dns_rdataset_t *frdataset = NULL;
	dns_delegset_t *delegset = NULL;
	dns_fixedname_t fixed;
	dns_name_t *domain = NULL;
	unsigned int n;
	dns_fetch_t *fetch = NULL;

	REQUIRE(VALID_FCTX(fctx));

	res = fctx->res;

	REQUIRE(fctx->tid == isc_tid());

	FCTXTRACE("resume_dslookup");

	if (resp->node != NULL) {
		dns_db_detachnode(&resp->node);
	}
	if (resp->cache != NULL) {
		dns_db_detach(&resp->cache);
	}

	/* Preserve data from resp before freeing it. */
	frdataset = resp->rdataset;
	result = resp->result;
	dns_resolver_freefresp(&resp);

	LOCK(&fctx->lock);
	if (SHUTTINGDOWN(fctx)) {
		result = ISC_R_SHUTTINGDOWN;
	}
	UNLOCK(&fctx->lock);

	fetch = fctx->nsfetch;
	fctx->nsfetch = NULL;

	FTRACE("resume_dslookup");

	switch (result) {
	case ISC_R_SUCCESS:
		FCTXTRACE("resuming DS lookup");

		dns_delegset_fromnsrdataset(fctx->mctx, frdataset, &delegset);
		dns_rdataset_cleanup(frdataset);

		if (delegset == NULL) {
			result = DNS_R_SERVFAIL;
			break;
		}

		if (fctx->delegset != NULL) {
			dns_delegset_detach(&fctx->delegset);
		}

		dns_delegset_attach(delegset, &fctx->delegset);

		fctx->ns_ttl = fctx->delegset->expires - fctx->now;
		fctx->ns_ttl_ok = true;
		log_ns_ttl(fctx, "resume_dslookup");

		fcount_decr(fctx);
		dns_name_copy(fctx->nsname, fctx->domain);
		CHECK(fcount_incr(fctx, false));

		/* Try again. */
		fctx_try(fctx, true);
		break;

	case ISC_R_SHUTTINGDOWN:
	case ISC_R_CANCELED:
		dns_rdataset_cleanup(frdataset);
		goto cleanup;

	default:
		/*
		 * Disassociate for the next dns_resolver_createfetch call.
		 */
		dns_rdataset_cleanup(frdataset);

		/*
		 * If the chain of resume_dslookup() invocations managed to
		 * chop off enough labels from the original DS owner name to
		 * reach the top of the namespace, no further progress can be
		 * made.  Interrupt the DS chasing process, returning SERVFAIL.
		 */
		if (dns_name_equal(fctx->nsname, fetch->private->domain)) {
			CLEANUP(DNS_R_SERVFAIL);
		}

		/* Get nameservers from fetch before we destroy it. */
		if (fetch->private->delegset != NULL) {
			dns_delegset_attach(fetch->private->delegset,
					    &delegset);

			/* Get domain from fetch before we destroy it. */
			domain = dns_fixedname_initname(&fixed);
			dns_name_copy(fetch->private->domain, domain);
		}

		n = dns_name_countlabels(fctx->nsname);
		dns_name_getlabelsequence(fctx->nsname, 1, n - 1, fctx->nsname);

		FCTXTRACE("continuing to look for parent's NS records");

		fetchctx_ref(fctx);
		result = dns_resolver_createfetch(
			res, fctx->nsname, dns_rdatatype_ns, domain, delegset,
			NULL, NULL, 0, NULL, fctx->options, 0, fctx->qc,
			fctx->gqc, fctx, loop, resume_dslookup, fctx,
			&fctx->edectx, &fctx->nsrrset, NULL, &fctx->nsfetch);
		if (result != ISC_R_SUCCESS) {
			fetchctx_unref(fctx);
			if (result == DNS_R_DUPLICATE) {
				result = DNS_R_SERVFAIL;
			}
		}
	}

cleanup:
	if (delegset != NULL) {
		dns_delegset_detach(&delegset);
	}
	dns_resolver_destroyfetch(&fetch);

	if (result != ISC_R_SUCCESS) {
		/* An error occurred, tear down whole fctx */
		fctx_failure_unref(fctx, result);
	}

	fetchctx_detach(&fctx);
}

static void
checknamessection(dns_message_t *message, dns_section_t section) {
	MSG_SECTION_FOREACH(message, section, name) {
		ISC_LIST_FOREACH(name->list, rdataset, link) {
			DNS_RDATASET_FOREACH(rdataset) {
				dns_rdata_t rdata = DNS_RDATA_INIT;
				dns_rdataset_current(rdataset, &rdata);
				if (!dns_rdata_checkowner(name, rdata.rdclass,
							  rdata.type, false) ||
				    !dns_rdata_checknames(&rdata, name, NULL))
				{
					rdataset->attributes.checknames = true;
				}
			}
		}
	}
}

static void
checknames(dns_message_t *message) {
	checknamessection(message, DNS_SECTION_ANSWER);
	checknamessection(message, DNS_SECTION_AUTHORITY);
	checknamessection(message, DNS_SECTION_ADDITIONAL);
}

static void
make_hex(unsigned char *src, size_t srclen, char *buf, size_t buflen) {
	isc_buffer_t b;
	isc_region_t r;
	isc_result_t result;

	r.base = src;
	r.length = srclen;
	isc_buffer_init(&b, buf, buflen);
	result = isc_hex_totext(&r, 0, "", &b);
	RUNTIME_CHECK(result == ISC_R_SUCCESS);
	isc_buffer_putuint8(&b, '\0');
}

static void
make_printable(unsigned char *src, size_t srclen, char *buf, size_t buflen) {
	INSIST(buflen > srclen);
	while (srclen-- > 0) {
		unsigned char c = *src++;
		*buf++ = isprint(c) ? c : '.';
	}
	*buf = '\0';
}

/*
 * Log server NSID at log level 'level'
 */
static void
log_nsid(isc_buffer_t *opt, size_t nsid_len, resquery_t *query, int level,
	 isc_mem_t *mctx) {
	char addrbuf[ISC_SOCKADDR_FORMATSIZE], *buf = NULL, *pbuf = NULL;
	size_t buflen;

	REQUIRE(nsid_len <= UINT16_MAX);

	/* Allocate buffer for storing hex version of the NSID */
	buflen = nsid_len * 2 + 1;
	buf = isc_mem_get(mctx, buflen);
	pbuf = isc_mem_get(mctx, nsid_len + 1);

	/* Convert to hex */
	make_hex(isc_buffer_current(opt), nsid_len, buf, buflen);

	/* Make printable version */
	make_printable(isc_buffer_current(opt), nsid_len, pbuf, nsid_len + 1);

	isc_sockaddr_format(&query->addrinfo->sockaddr, addrbuf,
			    sizeof(addrbuf));
	isc_log_write(DNS_LOGCATEGORY_NSID, DNS_LOGMODULE_RESOLVER, level,
		      "received NSID %s (\"%s\") from %s", buf, pbuf, addrbuf);

	isc_mem_put(mctx, pbuf, nsid_len + 1);
	isc_mem_put(mctx, buf, buflen);
}

static void
log_zoneversion(unsigned char *version, size_t version_len, unsigned char *nsid,
		size_t nsid_len, resquery_t *query, int level,
		isc_mem_t *mctx) {
	char addrbuf[ISC_SOCKADDR_FORMATSIZE];
	char namebuf[DNS_NAME_FORMATSIZE];
	size_t nsid_buflen = 0;
	char *nsid_buf = NULL;
	char *nsid_pbuf = NULL;
	const char *nsid_hex = "";
	const char *nsid_print = "";
	const char *sep_1 = "";
	const char *sep_2 = "";
	const char *sep_3 = "";
	dns_name_t suffix = DNS_NAME_INITEMPTY;
	unsigned int labels;

	REQUIRE(version_len <= UINT16_MAX);

	/*
	 * Don't log reflected ZONEVERSION option.
	 */
	if (version_len == 0) {
		return;
	}

	/* Enforced by dns_rdata_fromwire. */
	INSIST(version_len >= 2);

	/*
	 * Sanity check on label count.
	 */
	labels = version[0] + 1;
	if (dns_name_countlabels(query->fctx->name) < labels) {
		return;
	}

	/*
	 * Get zone name.
	 */
	dns_name_split(query->fctx->name, labels, NULL, &suffix);
	dns_name_format(&suffix, namebuf, sizeof(namebuf));

	if (nsid != NULL) {
		nsid_buflen = nsid_len * 2 + 1;
		nsid_hex = nsid_buf = isc_mem_get(mctx, nsid_buflen);
		nsid_print = nsid_pbuf = isc_mem_get(mctx, nsid_len + 1);

		/* Convert to hex */
		make_hex(nsid, nsid_len, nsid_buf, nsid_buflen);

		/* Convert to printable */
		make_printable(nsid, nsid_len, nsid_pbuf, nsid_len + 1);

		sep_1 = " (NSID ";
		sep_2 = " (";
		sep_3 = "))";
	}

	isc_sockaddr_format(&query->addrinfo->sockaddr, addrbuf,
			    sizeof(addrbuf));
	if (version[1] == 0 && version_len == 6) {
		uint32_t serial = version[2] << 24 | version[3] << 16 |
				  version[4] << 8 | version[5];
		isc_log_write(DNS_LOGCATEGORY_ZONEVERSION,
			      DNS_LOGMODULE_RESOLVER, level,
			      "received ZONEVERSION serial %u from %s for %s "
			      "zone %s%s%s%s%s%s",
			      serial, addrbuf, query->fctx->info, namebuf,
			      sep_1, nsid_hex, sep_2, nsid_print, sep_3);
	} else {
		size_t version_buflen = version_len * 2 + 1;
		char *version_hex = isc_mem_get(mctx, version_buflen);
		char *version_pbuf = isc_mem_get(mctx, version_len - 1);

		/* Convert to hex */
		make_hex(version + 2, version_len - 2, version_hex,
			 version_buflen);

		/* Convert to printable */
		make_printable(version + 2, version_len - 2, version_pbuf,
			       version_len - 1);

		isc_log_write(DNS_LOGCATEGORY_ZONEVERSION,
			      DNS_LOGMODULE_RESOLVER, level,
			      "received ZONEVERSION type %u value %s (%s) from "
			      "%s for %s zone %s%s%s%s%s%s",
			      version[1], version_hex, version_pbuf, addrbuf,
			      query->fctx->info, namebuf, sep_1, nsid_hex,
			      sep_2, nsid_print, sep_3);
		isc_mem_put(mctx, version_hex, version_buflen);
		isc_mem_put(mctx, version_pbuf, version_len - 1);
	}

	if (nsid_pbuf != NULL) {
		isc_mem_put(mctx, nsid_pbuf, nsid_len + 1);
	}
	if (nsid_buf != NULL) {
		isc_mem_put(mctx, nsid_buf, nsid_buflen);
	}
}

static bool
betterreferral(respctx_t *rctx) {
	dns_message_t *msg = rctx->query->rmessage;

	MSG_SECTION_FOREACH(msg, DNS_SECTION_AUTHORITY, name) {
		if (!isstrictsubdomain(dns_name(name), rctx->fctx->domain)) {
			continue;
		}

		ISC_LIST_FOREACH(name->list, rdataset, link) {
			if (rdataset->type == dns_rdatatype_ns) {
				return true;
			}
		}
	}
	return false;
}

/*
 * Handles responses received in response to iterative queries sent by
 * resquery_send(). Sets up a response context (respctx_t).
 */
static void
resquery_response(isc_result_t eresult, isc_region_t *region, void *arg) {
	isc_result_t result;
	resquery_t *query = (resquery_t *)arg;
	fetchctx_t *fctx = NULL;
	respctx_t *rctx = NULL;

	if (eresult == ISC_R_CANCELED) {
		return;
	}

	REQUIRE(VALID_QUERY(query));
	fctx = query->fctx;
	REQUIRE(VALID_FCTX(fctx));
	REQUIRE(fctx->tid == isc_tid());

	QTRACE("response");

	if (eresult == ISC_R_SUCCESS) {
		if (isc_sockaddr_pf(&query->addrinfo->sockaddr) == PF_INET) {
			inc_stats(fctx->res, dns_resstatscounter_responsev4);
		} else {
			inc_stats(fctx->res, dns_resstatscounter_responsev6);
		}
	}

	rctx = isc_mem_get(fctx->mctx, sizeof(*rctx));
	rctx_respinit(query, fctx, eresult, region, rctx);

	if (eresult == ISC_R_SHUTTINGDOWN ||
	    atomic_load_acquire(&fctx->res->exiting))
	{
		result = ISC_R_SHUTTINGDOWN;
		FCTXTRACE("resolver shutting down");
		rctx->finish = NULL;
		rctx_done(rctx, result);
		goto cleanup;
	}

	result = rctx_timedout(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	fctx->addrinfo = query->addrinfo;
	fctx->timeout = false;
	fctx->timeouts = 0;

	/*
	 * Check whether the dispatcher has failed; if so we're done
	 */
	result = rctx_dispfail(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	if (query->tsig != NULL) {
		dns_message_setquerytsig(query->rmessage, query->tsig);
	}

	if (query->tsigkey != NULL) {
		result = dns_message_settsigkey(query->rmessage,
						query->tsigkey);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE3("unable to set tsig key", result);
			rctx_done(rctx, result);
			goto cleanup;
		}
	}

	dns_message_setclass(query->rmessage, fctx->res->rdclass);

	if ((rctx->retryopts & DNS_FETCHOPT_TCP) == 0) {
		if ((rctx->retryopts & DNS_FETCHOPT_NOEDNS0) == 0) {
			dns_adb_setudpsize(
				fctx->adb, query->addrinfo,
				isc_buffer_usedlength(&rctx->buffer));
		} else {
			dns_adb_plainresponse(fctx->adb, query->addrinfo);
		}
	}

	/*
	 * Parse response message.
	 */
	result = rctx_parse(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	/*
	 * Log the incoming packet.
	 */
	rctx_logpacket(rctx);

	if (query->rmessage->rdclass != fctx->res->rdclass) {
		rctx->resend = true;
		FCTXTRACE("bad class");
		rctx_done(rctx, result);
		goto cleanup;
	}

	/*
	 * Process receive opt record.
	 */
	rctx->opt = dns_message_getopt(query->rmessage);
	if (rctx->opt != NULL) {
		rctx_opt(rctx);
	}

	if (query->rmessage->cc_bad &&
	    (rctx->retryopts & DNS_FETCHOPT_TCP) == 0)
	{
		/*
		 * If the COOKIE is bad, assume it is an attack and
		 * keep listening for a good answer.
		 */
		rctx->nextitem = true;
		if (isc_log_wouldlog(ISC_LOG_INFO)) {
			char addrbuf[ISC_SOCKADDR_FORMATSIZE];
			isc_sockaddr_format(&query->addrinfo->sockaddr, addrbuf,
					    sizeof(addrbuf));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_INFO,
				      "bad cookie from %s", addrbuf);
		}
		rctx_done(rctx, result);
		goto cleanup;
	}

	/*
	 * Is the question the same as the one we asked?
	 * NOERROR/NXDOMAIN/YXDOMAIN/REFUSED/SERVFAIL/BADCOOKIE must
	 * have the same question. FORMERR/NOTIMP if they have a
	 * question section then it must match.
	 */
	switch (query->rmessage->rcode) {
	case dns_rcode_notimp:
	case dns_rcode_formerr:
		if (query->rmessage->counts[DNS_SECTION_QUESTION] == 0) {
			break;
		}
		FALLTHROUGH;
	case dns_rcode_nxrrset: /* Not expected. */
	case dns_rcode_badcookie:
	case dns_rcode_noerror:
	case dns_rcode_nxdomain:
	case dns_rcode_yxdomain:
	case dns_rcode_refused:
	case dns_rcode_servfail:
	default:
		result = same_question(fctx, query->rmessage);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE3("question section invalid", result);
			rctx->nextitem = true;
			rctx_done(rctx, result);
			goto cleanup;
		}
		break;
	}

	if (query->rmessage->tsigkey == NULL && query->rmessage->tsig == NULL &&
	    query->rmessage->sig0 != NULL)
	{
		/*
		 * If the message is not TSIG-signed (which has priorty) and is
		 * SIG(0)-signed (which consumes more resources), then run an
		 * asynchronous check.
		 */
		result = dns_message_checksig_async(
			query->rmessage, fctx->res->view, fctx->loop,
			resquery_response_continue, rctx);
		INSIST(result == DNS_R_WAIT);
	} else {
		/*
		 * If the message is signed, check the signature.  If not, this
		 * returns success anyway.
		 */
		result = dns_message_checksig(query->rmessage, fctx->res->view);
		resquery_response_continue(rctx, result);
	}

	return;

cleanup:
	resquery_detach(&rctx->query);
	isc_mem_putanddetach(&rctx->mctx, rctx, sizeof(*rctx));
}

static isc_result_t
rctx_cookiecheck(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;

	/*
	 * If the message was secured or TCP is already in the
	 * retry flags, no need to continue.
	 */
	if (rctx->secured || (rctx->retryopts & DNS_FETCHOPT_TCP) != 0) {
		return ISC_R_SUCCESS;
	}

	/*
	 * If we've had a cookie from the same server previously,
	 * retry with TCP. This may be a misconfigured anycast server
	 * or an attempt to send a spoofed response.
	 */
	if (dns_adb_getcookie(query->addrinfo, NULL, 0) > CLIENT_COOKIE_SIZE) {
		if (isc_log_wouldlog(ISC_LOG_INFO)) {
			char addrbuf[ISC_SOCKADDR_FORMATSIZE];
			isc_sockaddr_format(&query->addrinfo->sockaddr, addrbuf,
					    sizeof(addrbuf));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_INFO,
				      "missing expected cookie from %s",
				      addrbuf);
		}
		rctx->retryopts |= DNS_FETCHOPT_TCP;
		rctx->resend = true;
		rctx_done(rctx, ISC_R_SUCCESS);
		return ISC_R_COMPLETE;
	}

	/*
	 * Retry over TCP if require-cookie is true.
	 */
	if (fctx->res->view->peers != NULL) {
		isc_result_t result;
		dns_peer_t *peer = NULL;
		bool required = false;
		isc_netaddr_t netaddr;

		isc_netaddr_fromsockaddr(&netaddr, &query->addrinfo->sockaddr);
		result = dns_peerlist_peerbyaddr(fctx->res->view->peers,
						 &netaddr, &peer);
		if (result == ISC_R_SUCCESS) {
			dns_peer_getrequirecookie(peer, &required);
		}
		if (!required) {
			return ISC_R_SUCCESS;
		}

		if (isc_log_wouldlog(ISC_LOG_INFO)) {
			char addrbuf[ISC_SOCKADDR_FORMATSIZE];
			isc_sockaddr_format(&query->addrinfo->sockaddr, addrbuf,
					    sizeof(addrbuf));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_INFO,
				      "missing required cookie from %s",
				      addrbuf);
		}

		rctx->retryopts |= DNS_FETCHOPT_TCP;
		rctx->resend = true;
		rctx_done(rctx, ISC_R_SUCCESS);
		return ISC_R_COMPLETE;
	}

	return ISC_R_SUCCESS;
}

static bool
rctx_need_tcpretry(respctx_t *rctx) {
	resquery_t *query = rctx->query;
	if ((rctx->retryopts & DNS_FETCHOPT_TCP) != 0) {
		/* TCP is already in the retry flags */
		return false;
	}

	/*
	 * If the message was secured, no need to continue.
	 */
	if (rctx->secured) {
		return false;
	}

	/*
	 * Currently the only extra reason why we might need to
	 * retry a UDP response over TCP is a DNAME in the message.
	 */
	if (dns_message_hasdname(query->rmessage)) {
		return true;
	}

	return false;
}

static isc_result_t
rctx_tcpretry(respctx_t *rctx) {
	/*
	 * Do we need to retry a UDP response over TCP?
	 */
	if (rctx_need_tcpretry(rctx)) {
		rctx->retryopts |= DNS_FETCHOPT_TCP;
		rctx->resend = true;
		rctx_done(rctx, ISC_R_SUCCESS);
		return ISC_R_COMPLETE;
	}

	return ISC_R_SUCCESS;
}

static void
resquery_response_continue(void *arg, isc_result_t result) {
	respctx_t *rctx = arg;
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;

	QTRACE("response_continue");

	if (result != ISC_R_SUCCESS) {
		FCTXTRACE3("signature check failed", result);
		rctx_done(rctx, result);
		goto cleanup;
	}

	/*
	 * Remember whether this message was signed or had a
	 * valid client cookie; if not, we may need to retry over
	 * TCP later.
	 */
	if (query->rmessage->cc_ok || query->rmessage->tsig != NULL ||
	    query->rmessage->sig0 != NULL)
	{
		rctx->secured = true;
	}

	/*
	 * The dispatcher should ensure we only get responses with QR
	 * set.
	 */
	INSIST((query->rmessage->flags & DNS_MESSAGEFLAG_QR) != 0);

	/*
	 * Check for cookie issues; if found, maybe retry over TCP.
	 */
	result = rctx_cookiecheck(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	/*
	 * Check whether we need to retry over TCP for some other reason.
	 */
	result = rctx_tcpretry(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	/*
	 * Check for EDNS issues.
	 */
	rctx_edns(rctx);

	/*
	 * Deal with truncated responses by retrying using TCP.
	 */
	if ((query->rmessage->flags & DNS_MESSAGEFLAG_TC) != 0) {
		rctx->truncated = true;
	}

	if (rctx->truncated) {
		inc_stats(fctx->res, dns_resstatscounter_truncated);
		if ((rctx->retryopts & DNS_FETCHOPT_TCP) != 0) {
			rctx->broken_server = DNS_R_TRUNCATEDTCP;
			rctx->next_server = true;
		} else {
			rctx->retryopts |= DNS_FETCHOPT_TCP;
			rctx->resend = true;
		}
		FCTXTRACE3("message truncated", result);
		rctx_done(rctx, result);
		goto cleanup;
	}

	/*
	 * Is it a query response?
	 */
	if (query->rmessage->opcode != dns_opcode_query) {
		rctx->broken_server = DNS_R_UNEXPECTEDOPCODE;
		rctx->next_server = true;
		FCTXTRACE("invalid message opcode");
		rctx_done(rctx, result);
		goto cleanup;
	}

	/*
	 * Update statistics about erroneous responses.
	 */
	switch (query->rmessage->rcode) {
	case dns_rcode_noerror:
		/* no error */
		break;
	case dns_rcode_nxdomain:
		inc_stats(fctx->res, dns_resstatscounter_nxdomain);
		break;
	case dns_rcode_servfail:
		inc_stats(fctx->res, dns_resstatscounter_servfail);
		break;
	case dns_rcode_formerr:
		inc_stats(fctx->res, dns_resstatscounter_formerr);
		break;
	case dns_rcode_refused:
		inc_stats(fctx->res, dns_resstatscounter_refused);
		break;
	case dns_rcode_badvers:
		inc_stats(fctx->res, dns_resstatscounter_badvers);
		break;
	case dns_rcode_badcookie:
		inc_stats(fctx->res, dns_resstatscounter_badcookie);
		break;
	default:
		inc_stats(fctx->res, dns_resstatscounter_othererror);
		break;
	}

	/*
	 * Bad server?
	 */
	result = rctx_badserver(rctx, result);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	/*
	 * Lame server?
	 */
	result = rctx_lameserver(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	/*
	 * Check the client subnet option of the response.
	 */
	result = rctx_ecs(rctx);
	if (result == ISC_R_COMPLETE) {
		goto cleanup;
	}

	/*
	 * Optionally call dns_rdata_checkowner() and
	 * dns_rdata_checknames() to validate the names in the response
	 * message.
	 */
	if ((fctx->res->options & DNS_RESOLVER_CHECKNAMES) != 0) {
		checknames(query->rmessage);
	}

	/*
	 * Clear cache bits.
	 */
	FCTX_ATTR_CLR(fctx, FCTX_ATTR_WANTNCACHE | FCTX_ATTR_WANTCACHE);

	/*
	 * Did we get any answers?
	 */
	if (query->rmessage->counts[DNS_SECTION_ANSWER] > 0 &&
	    (query->rmessage->rcode == dns_rcode_noerror ||
	     query->rmessage->rcode == dns_rcode_yxdomain ||
	     query->rmessage->rcode == dns_rcode_nxdomain))
	{
		result = rctx_answer(rctx);
		if (result == ISC_R_COMPLETE) {
			goto cleanup;
		}
	} else if (query->rmessage->counts[DNS_SECTION_AUTHORITY] > 0 ||
		   query->rmessage->rcode == dns_rcode_noerror ||
		   query->rmessage->rcode == dns_rcode_nxdomain)
	{
		/*
		 * This might be an NXDOMAIN, NXRRSET, or referral.
		 * Call rctx_answer_none() to determine which it is.
		 */
		result = rctx_answer_none(rctx);
		switch (result) {
		case ISC_R_SUCCESS:
		case DNS_R_CHASEPARENTSERVERS:
			break;
		case DNS_R_DELEGATION:
			/*
			 * With NOFOLLOW we want to pass return
			 * DNS_R_DELEGATION to resume_qmin.
			 */
			if ((fctx->options & DNS_FETCHOPT_NOFOLLOW) == 0) {
				result = ISC_R_SUCCESS;
			}
			break;
		default:
			/*
			 * Something has gone wrong.
			 */
			if (result == DNS_R_FORMERR) {
				rctx->next_server = true;
			}
			FCTXTRACE3("rctx_answer_none", result);
			rctx_done(rctx, result);
			goto cleanup;
		}
	} else {
		/*
		 * The server is insane.
		 */
		/* XXXRTH Log */
		rctx->broken_server = DNS_R_UNEXPECTEDRCODE;
		rctx->next_server = true;
		FCTXTRACE("broken server: unexpected rcode");
		rctx_done(rctx, result);
		goto cleanup;
	}

	/*
	 * Follow additional section data chains.
	 */
	rctx_additional(rctx);

	/*
	 * Cache the cacheable parts of the message.  This may also
	 * cause work to be queued to the DNSSEC validator.
	 */
	if (WANTCACHE(fctx)) {
		isc_result_t tresult;
		tresult = rctx_cachemessage(rctx);
		if (tresult != ISC_R_SUCCESS) {
			FCTXTRACE3("rctx_cachemessage complete", tresult);
			rctx_done(rctx, tresult);
			goto cleanup;
		}

		/*
		 * For a priming response, copy the '.' NS answer and
		 * root-server glue straight from the wire into the delegdb so
		 * bestzonecut and ADB see the refreshed set without a cache
		 * round trip.
		 */
		if ((fctx->options & DNS_FETCHOPT_PRIMING) != 0) {
			dns_rdataset_t *nsset = NULL;
			tresult = dns_message_findname(
				query->rmessage, DNS_SECTION_ANSWER,
				dns_rootname, dns_rdatatype_ns, 0, NULL,
				&nsset);
			if (tresult == ISC_R_SUCCESS) {
				result = cache_delegns(fctx, dns_rootname,
						       nsset, query->rmessage);

				if (result != ISC_R_SUCCESS) {
					FCTXTRACE3("failed to cache priming "
						   "response",
						   result);
				}
			}
		}
	}

	/*
	 * Negative caching
	 */
	isc_result_t nresult = rctx_ncache(rctx);
	if (nresult != ISC_R_SUCCESS) {
		result = nresult;
	}

	FCTXTRACE("resquery_response done");
	rctx_done(rctx, result);

cleanup:
	resquery_detach(&rctx->query);
	isc_mem_putanddetach(&rctx->mctx, rctx, sizeof(*rctx));
}

/*
 * rctx_respinit():
 * Initialize the response context structure 'rctx' to all zeroes, then
 * set the loop, event, query and fctx information from
 * resquery_response().
 */
static void
rctx_respinit(resquery_t *query, fetchctx_t *fctx, isc_result_t result,
	      isc_region_t *region, respctx_t *rctx) {
	*rctx = (respctx_t){ .result = result,
			     .query = resquery_ref(query),
			     .fctx = fctx,
			     .broken_type = badns_response,
			     .retryopts = query->options };
	if (result == ISC_R_SUCCESS) {
		REQUIRE(region != NULL);
		isc_buffer_init(&rctx->buffer, region->base, region->length);
		isc_buffer_add(&rctx->buffer, region->length);
	} else {
		isc_buffer_initnull(&rctx->buffer);
	}
	rctx->tnow = isc_time_now();
	rctx->finish = &rctx->tnow;
	rctx->now = (isc_stdtime_t)isc_time_seconds(&rctx->tnow);
	isc_mem_attach(fctx->mctx, &rctx->mctx);
}

/*
 * rctx_answer_init():
 * Clear and reinitialize those portions of 'rctx' that will be needed
 * when scanning the answer section of the response message. This can be
 * called more than once if scanning needs to be restarted (though
 * currently there are no cases in which this occurs).
 */
static void
rctx_answer_init(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	rctx->aa = ((rctx->query->rmessage->flags & DNS_MESSAGEFLAG_AA) != 0);
	if (rctx->aa) {
		rctx->trust = dns_trust_authanswer;
	} else {
		rctx->trust = dns_trust_answer;
	}

	/*
	 * Bigger than any valid DNAME label count.
	 */
	rctx->dname_labels = dns_name_countlabels(fctx->name);
	rctx->domain_labels = dns_name_countlabels(fctx->domain);

	rctx->found_type = dns_rdatatype_none;

	rctx->aname = NULL;
	rctx->ardataset = NULL;

	rctx->cname = NULL;
	rctx->crdataset = NULL;

	rctx->dname = NULL;
	rctx->drdataset = NULL;

	rctx->ns_name = NULL;
	rctx->ns_rdataset = NULL;

	rctx->soa_name = NULL;
	rctx->found_name = NULL;

	rctx->vrdataset = NULL;
	rctx->vsigrdataset = NULL;
}

/*
 * rctx_dispfail():
 * Handle the case where the dispatcher failed
 */
static isc_result_t
rctx_dispfail(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	if (rctx->result == ISC_R_SUCCESS) {
		return ISC_R_SUCCESS;
	}

	/*
	 * There's no hope for this response.
	 */
	rctx->next_server = true;

	/*
	 * If this is a network failure, the operation is cancelled,
	 * or the network manager is being shut down, we mark the server
	 * as bad so that we won't try it for this fetch again. Also
	 * adjust finish and no_response so that we penalize this
	 * address in SRTT adjustments later.
	 */
	switch (rctx->result) {
	case ISC_R_EOF:
	case ISC_R_HOSTDOWN:
	case ISC_R_HOSTUNREACH:
	case ISC_R_NETDOWN:
	case ISC_R_NETUNREACH:
	case ISC_R_CONNREFUSED:
	case ISC_R_CONNECTIONRESET:
	case ISC_R_INVALIDPROTO:
	case ISC_R_CANCELED:
	case ISC_R_SHUTTINGDOWN:
		rctx->broken_server = rctx->result;
		rctx->broken_type = badns_unreachable;
		rctx->finish = NULL;
		rctx->no_response = true;
		break;
	case DNS_R_MISMATCH:
		/*
		 * The dispatcher saw a UDP response from the expected peer with
		 * the wrong DNS message id.  Retry the same query over TCP.
		 */
		if ((rctx->retryopts & DNS_FETCHOPT_TCP) == 0) {
			rctx->retryopts |= DNS_FETCHOPT_TCP;
			rctx->resend = true;
			rctx->next_server = false;
			inc_stats(fctx->res, dns_resstatscounter_mismatchtcp);
			FCTXTRACE3("mismatched response; retrying over TCP",
				   rctx->result);
			rctx_done(rctx, ISC_R_SUCCESS);
			return ISC_R_COMPLETE;
		}
		break;
	default:
		break;
	}

	FCTXTRACE3("dispatcher failure", rctx->result);
	rctx_done(rctx, ISC_R_SUCCESS);
	return ISC_R_COMPLETE;
}

/*
 * rctx_timedout():
 * Handle the case where a dispatch read timed out.
 */
static isc_result_t
rctx_timedout(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	if (rctx->result == ISC_R_TIMEDOUT) {
		isc_time_t now;

		inc_stats(fctx->res, dns_resstatscounter_querytimeout);
		FCTX_ATTR_CLR(fctx, FCTX_ATTR_ADDRWAIT);
		fctx->timeout = true;
		fctx->timeouts++;

		rctx->no_response = true;
		rctx->finish = NULL;

		now = isc_time_now();
		/* netmgr timeouts are accurate to the millisecond */
		if (isc_time_microdiff(&fctx->expires, &now) < US_PER_MS) {
			FCTXTRACE("query timed out; stopped trying to make "
				  "fetch happen");
			dns_ede_add(&fctx->edectx, DNS_EDE_NOREACHABLEAUTH,
				    NULL);
		} else {
			FCTXTRACE("query timed out; trying next server");
			/* try next server */
			rctx->next_server = true;
		}

		rctx_done(rctx, rctx->result);
		return ISC_R_COMPLETE;
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_parse():
 * Parse the response message.
 */
static isc_result_t
rctx_parse(respctx_t *rctx) {
	isc_result_t result;
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;

	result = dns_message_parse(query->rmessage, &rctx->buffer, 0);
	if (result == ISC_R_SUCCESS) {
		return ISC_R_SUCCESS;
	}

	FCTXTRACE3("message failed to parse", result);

	switch (result) {
	case ISC_R_UNEXPECTEDEND:
		if (query->rmessage->question_ok &&
		    (query->rmessage->flags & DNS_MESSAGEFLAG_TC) != 0 &&
		    (rctx->retryopts & DNS_FETCHOPT_TCP) == 0)
		{
			/*
			 * We defer retrying via TCP for a bit so we can
			 * check out this message further.
			 */
			rctx->truncated = true;
			return ISC_R_SUCCESS;
		}

		/*
		 * Either the message ended prematurely,
		 * and/or wasn't marked as being truncated,
		 * and/or this is a response to a query we
		 * sent over TCP.  In all of these cases,
		 * something is wrong with the remote
		 * server and we don't want to retry using
		 * TCP.
		 */
		if ((rctx->retryopts & DNS_FETCHOPT_NOEDNS0) == 0) {
			/*
			 * The problem might be that they
			 * don't understand EDNS0.  Turn it
			 * off and try again.
			 */
			rctx->retryopts |= DNS_FETCHOPT_NOEDNS0;
			rctx->resend = true;
			inc_stats(fctx->res, dns_resstatscounter_edns0fail);
		} else {
			rctx->broken_server = result;
			rctx->next_server = true;
		}

		rctx_done(rctx, result);
		break;
	case DNS_R_FORMERR:
		if ((rctx->retryopts & DNS_FETCHOPT_NOEDNS0) == 0) {
			/*
			 * The problem might be that they
			 * don't understand EDNS0.  Turn it
			 * off and try again.
			 */
			rctx->retryopts |= DNS_FETCHOPT_NOEDNS0;
			rctx->resend = true;
			inc_stats(fctx->res, dns_resstatscounter_edns0fail);
		} else {
			rctx->broken_server = DNS_R_UNEXPECTEDRCODE;
			rctx->next_server = true;
		}

		rctx_done(rctx, result);
		break;
	default:
		/*
		 * Something bad has happened.
		 */
		rctx_done(rctx, result);
		break;
	}

	return ISC_R_COMPLETE;
}

/*
 * rctx_opt():
 * Process the OPT record in the response.
 */
static void
rctx_opt(respctx_t *rctx) {
	resquery_t *query = rctx->query;
	fetchctx_t *fctx = rctx->fctx;
	dns_rdata_t rdata;
	isc_buffer_t optbuf;
	isc_result_t result;
	bool seen_cookie = false;
	bool seen_nsid = false;
	bool seen_zoneversion = false;
	bool seen_ecs = false;
	unsigned char *nsid = NULL;
	uint16_t nsidlen = 0;
	unsigned char *zoneversion = NULL;
	uint16_t zoneversionlen = 0;

	result = dns_rdataset_first(rctx->opt);
	if (result != ISC_R_SUCCESS) {
		return;
	}

	dns_rdata_init(&rdata);
	dns_rdataset_current(rctx->opt, &rdata);
	isc_buffer_init(&optbuf, rdata.data, rdata.length);
	isc_buffer_add(&optbuf, rdata.length);

	while (isc_buffer_remaininglength(&optbuf) >= 4) {
		uint16_t optcode;
		uint16_t optlen;
		unsigned char *optvalue;
		unsigned char cookie[CLIENT_COOKIE_SIZE];
		optcode = isc_buffer_getuint16(&optbuf);
		optlen = isc_buffer_getuint16(&optbuf);
		INSIST(optlen <= isc_buffer_remaininglength(&optbuf));
		switch (optcode) {
		case DNS_OPT_NSID:
			if (seen_nsid) {
				break;
			}
			seen_nsid = true;
			nsid = isc_buffer_current(&optbuf);
			nsidlen = optlen;
			if ((query->options & DNS_FETCHOPT_WANTNSID) != 0) {
				log_nsid(&optbuf, optlen, query, ISC_LOG_INFO,
					 fctx->mctx);
			}
			break;
		case DNS_OPT_COOKIE:
			/* Only process the first cookie option. */
			if (seen_cookie) {
				break;
			}
			seen_cookie = true;

			optvalue = isc_buffer_current(&optbuf);
			compute_cc(query, cookie, sizeof(cookie));
			INSIST(query->rmessage->cc_bad == 0 &&
			       query->rmessage->cc_ok == 0);

			inc_stats(fctx->res, dns_resstatscounter_cookiein);

			if (optlen < CLIENT_COOKIE_SIZE ||
			    memcmp(cookie, optvalue, CLIENT_COOKIE_SIZE) != 0)
			{
				query->rmessage->cc_bad = 1;
				break;
			}

			/* Cookie OK */
			if (optlen == CLIENT_COOKIE_SIZE) {
				query->rmessage->cc_echoed = 1;
			} else {
				query->rmessage->cc_ok = 1;
				inc_stats(fctx->res,
					  dns_resstatscounter_cookieok);
				dns_adb_setcookie(fctx->adb, query->addrinfo,
						  optvalue, optlen);
			}
			break;
		case DNS_OPT_ZONEVERSION:
			if (seen_zoneversion) {
				break;
			}
			seen_zoneversion = true;
			zoneversion = isc_buffer_current(&optbuf);
			zoneversionlen = optlen;
			break;
		case DNS_OPT_CLIENT_SUBNET:
			/* Only process the first client subnet option. */
			if (seen_ecs) {
				break;
			}
			seen_ecs = true;

			if (ecs_fromwire(isc_buffer_current(&optbuf), optlen,
					 &query->replyecs))
			{
				query->haveecs = true;
				inc_stats(fctx->res, dns_resstatscounter_ecsin);
			}
			break;
		default:
			break;
		}
		isc_buffer_forward(&optbuf, optlen);
	}
	INSIST(isc_buffer_remaininglength(&optbuf) == 0U);

	if ((query->options & DNS_FETCHOPT_WANTZONEVERSION) != 0 &&
	    zoneversion != NULL)
	{
		log_zoneversion(zoneversion, zoneversionlen, nsid, nsidlen,
				query, ISC_LOG_INFO, fctx->mctx);
	}
}

/*
 * rctx_edns():
 * Determine whether the remote server is using EDNS correctly or
 * incorrectly and record that information if needed.
 */
static void
rctx_edns(respctx_t *rctx) {
	resquery_t *query = rctx->query;
	fetchctx_t *fctx = rctx->fctx;

	/*
	 * If we get a non error EDNS response record the fact so we
	 * won't fallback to plain DNS in the future for this server.
	 */
	if (rctx->opt != NULL && !EDNSOK(query->addrinfo) &&
	    (rctx->retryopts & DNS_FETCHOPT_NOEDNS0) == 0 &&
	    (query->rmessage->rcode == dns_rcode_noerror ||
	     query->rmessage->rcode == dns_rcode_nxdomain ||
	     query->rmessage->rcode == dns_rcode_refused ||
	     query->rmessage->rcode == dns_rcode_yxdomain))
	{
		dns_adb_changeflags(fctx->adb, query->addrinfo,
				    FCTX_ADDRINFO_EDNSOK, FCTX_ADDRINFO_EDNSOK);
	}
}

/*
 * rctx_answer():
 * We might have answers, or we might have a malformed delegation with
 * records in the answer section. Call rctx_answer_positive() or
 * rctx_answer_none() as appropriate.
 */
static isc_result_t
rctx_answer(respctx_t *rctx) {
	isc_result_t result;
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;

	if ((query->rmessage->flags & DNS_MESSAGEFLAG_AA) != 0 ||
	    ISFORWARDER(query->addrinfo))
	{
		result = rctx_answer_positive(rctx);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE3("rctx_answer_positive (AA/fwd)", result);
		}
	} else if (fctx->type != dns_rdatatype_ns && !betterreferral(rctx)) {
		result = rctx_answer_positive(rctx);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE3("rctx_answer_positive (!NS)", result);
		}
	} else {
		/*
		 * This may be a delegation.
		 */

		result = rctx_answer_none(rctx);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE3("rctx_answer_none", result);
		}

		if (result == DNS_R_DELEGATION) {
			/*
			 * With NOFOLLOW we want to return DNS_R_DELEGATION to
			 * resume_qmin.
			 */
			if ((rctx->fctx->options & DNS_FETCHOPT_NOFOLLOW) != 0)
			{
				return result;
			}
			result = ISC_R_SUCCESS;
		} else if (result == ISC_R_QUOTA) {
			/*
			 * This was a referral, but the zone it points
			 * to has reached its fetches-per-zone limit.
			 * rctx_referral() has already dropped the
			 * current delegation from the fetch context, so
			 * there is no other server to try; fail the
			 * fetch as resquery_response_continue() does.
			 */
			rctx_done(rctx, result);
			return ISC_R_COMPLETE;
		} else {
			/*
			 * At this point, AA is not set, the response
			 * is not a referral, and the server is not a
			 * forwarder.  It is technically lame and it's
			 * easier to treat it as such than to figure out
			 * some more elaborate course of action.
			 */
			rctx->broken_server = DNS_R_LAME;
			rctx->next_server = true;
			FCTXTRACE3("rctx_answer lame", result);
			rctx_done(rctx, result);
			return ISC_R_COMPLETE;
		}
	}

	if (result != ISC_R_SUCCESS) {
		if (result == DNS_R_FORMERR) {
			rctx->next_server = true;
		}
		FCTXTRACE3("rctx_answer failed", result);
		rctx_done(rctx, result);
		return ISC_R_COMPLETE;
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_answer_positive():
 * Handles positive responses. Depending which type of answer this is
 * (matching QNAME/QTYPE, CNAME, DNAME) calls the proper routine
 * to handle it (rctx_answer_match(), rctx_answer_cname(),
 * rctx_answer_dname()).
 */
static isc_result_t
rctx_answer_positive(respctx_t *rctx) {
	isc_result_t result;
	fetchctx_t *fctx = rctx->fctx;

	FCTXTRACE("rctx_answer_positive");

	rctx_answer_init(rctx);
	rctx_answer_scan(rctx);

	/*
	 * Determine which type of positive answer this is:
	 * CNAME, DNAME, or an answer matching QNAME/QTYPE.
	 * Call the appropriate routine to handle the answer type.
	 */
	if (rctx->aname != NULL) {
		result = rctx_answer_match(rctx);
		if (result == ISC_R_COMPLETE) {
			return rctx->result;
		}
	} else if (rctx->cname != NULL) {
		result = rctx_answer_cname(rctx);
		if (result == ISC_R_COMPLETE) {
			return rctx->result;
		}
	} else if (rctx->dname != NULL) {
		result = rctx_answer_dname(rctx);
		if (result == ISC_R_COMPLETE) {
			return rctx->result;
		}
	} else {
		log_formerr(fctx, "reply has no answer");
		return DNS_R_FORMERR;
	}

	/*
	 * This response is now potentially cacheable.
	 */
	FCTX_ATTR_SET(fctx, FCTX_ATTR_WANTCACHE);

	/*
	 * Did chaining end before we got the final answer?
	 */
	if (rctx->chaining) {
		return ISC_R_SUCCESS;
	}

	/*
	 * We didn't end with an incomplete chain, so the rcode should
	 * be "no error".
	 */
	if (rctx->query->rmessage->rcode != dns_rcode_noerror) {
		log_formerr(fctx, "CNAME/DNAME chain complete, but RCODE "
				  "indicates error");
		return DNS_R_FORMERR;
	}

	/*
	 * Cache records in the authority section, if there are
	 * any suitable for caching.
	 */
	rctx_authority_positive(rctx);

	log_ns_ttl(fctx, "rctx_answer");

	if (rctx->ns_rdataset != NULL &&
	    dns_name_equal(fctx->domain, rctx->ns_name) &&
	    !dns_name_isroot(rctx->ns_name))
	{
		trim_ns_ttl(fctx, rctx->ns_name, rctx->ns_rdataset);
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_answer_scan():
 * Perform a single pass over the answer section of a response, looking
 * for an answer that matches QNAME/QTYPE, or a CNAME matching QNAME, or
 * a covering DNAME. If more than one rdataset is found matching these
 * criteria, then only one is kept. Order of preference is 1) the
 * shortest DNAME, 2) the first matching answer, or 3) the first CNAME.
 */
static void
rctx_answer_scan(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	dns_message_t *msg = rctx->query->rmessage;

	MSG_SECTION_FOREACH(msg, DNS_SECTION_ANSWER, name) {
		int order;
		unsigned int nlabels;
		dns_namereln_t namereln;

		namereln = dns_name_fullcompare(fctx->name, name, &order,
						&nlabels);
		switch (namereln) {
		case dns_namereln_equal:
			ISC_LIST_FOREACH(name->list, rdataset, link) {
				if (rdataset->type == fctx->type) {
					rctx->aname = name;
					rctx->ardataset = rdataset;
					break;
				}
				if (rdataset->type == dns_rdatatype_cname) {
					rctx->cname = name;
					rctx->crdataset = rdataset;
					break;
				}
			}
			break;

		case dns_namereln_subdomain:
			/*
			 * Don't accept DNAME from parent namespace.
			 */
			if (name_external(dns_name(name), dns_rdatatype_dname,
					  rctx))
			{
				continue;
			}

			/*
			 * In-scope DNAME records must have at least
			 * as many labels as the domain being queried.
			 * They also must be less that qname's labels
			 * and any previously found dname.
			 */
			if (nlabels >= rctx->dname_labels ||
			    nlabels < rctx->domain_labels)
			{
				continue;
			}

			/*
			 * We are looking for the shortest DNAME if
			 * there are multiple ones (which there
			 * shouldn't be).
			 */
			ISC_LIST_FOREACH(name->list, rdataset, link) {
				if (rdataset->type != dns_rdatatype_dname) {
					continue;
				}
				rctx->dname = name;
				rctx->drdataset = rdataset;
				rctx->dname_labels = nlabels;
				break;
			}
			break;
		default:
			break;
		}
	}

	/*
	 * If a DNAME was found, then any CNAME or other answer matching
	 * QNAME that may also have been found must be ignored.
	 * Similarly, if a matching answer was found along with a CNAME,
	 * the CNAME must be ignored.
	 */
	if (rctx->dname != NULL) {
		rctx->aname = NULL;
		rctx->ardataset = NULL;
		rctx->cname = NULL;
		rctx->crdataset = NULL;
	} else if (rctx->aname != NULL) {
		rctx->cname = NULL;
		rctx->crdataset = NULL;
	}
}

/*
 * rctx_answer_match():
 * Handle responses that match the QNAME/QTYPE of the resolver query.
 * If QTYPE is valid in the answer section and the rdata isn't filtered,
 * the answer can be cached. If there is additional section data related
 * to the answer, it can be cached as well.
 */
static isc_result_t
rctx_answer_match(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	if (!validinanswer(rctx->ardataset, fctx)) {
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	if (dns_rdatatype_isaddr(rctx->ardataset->type) &&
	    !is_answeraddress_allowed(fctx->res->view, rctx->aname,
				      rctx->ardataset))
	{
		rctx->result = DNS_R_SERVFAIL;
		return ISC_R_COMPLETE;
	}
	if (dns_rdatatype_isalias(rctx->ardataset->type) &&
	    fctx->type != rctx->ardataset->type &&
	    !is_answertarget_allowed(fctx, fctx->name, rctx->aname,
				     rctx->ardataset, NULL))
	{
		rctx->result = DNS_R_SERVFAIL;
		return ISC_R_COMPLETE;
	}

	dns_linkedname_attrs(rctx->aname)->cache = true;
	dns_linkedname_attrs(rctx->aname)->answer = true;
	rctx->ardataset->attributes.answer = true;
	rctx->ardataset->attributes.cache = true;
	rctx->ardataset->trust = rctx->trust;
	(void)dns_rdataset_additionaldata(rctx->ardataset, rctx->aname,
					  check_related, rctx,
					  DNS_RDATASET_MAXADDITIONAL);

	ISC_LIST_FOREACH(rctx->aname->list, sigrdataset, link) {
		if (!validinanswer(sigrdataset, fctx)) {
			rctx->result = DNS_R_FORMERR;
			return ISC_R_COMPLETE;
		}

		if (!dns_rdataset_issigtype(sigrdataset, fctx->type)) {
			continue;
		}

		sigrdataset->attributes.answersig = true;
		sigrdataset->attributes.cache = true;
		sigrdataset->trust = rctx->trust;
		break;
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_answer_cname():
 * Handle answers containing a CNAME. Cache the CNAME, and flag that
 * there may be additional chain answers to find.
 */
static isc_result_t
rctx_answer_cname(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	if (!validinanswer(rctx->crdataset, fctx)) {
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	if (!is_answertarget_allowed(fctx, fctx->name, rctx->cname,
				     rctx->crdataset, NULL))
	{
		rctx->result = DNS_R_SERVFAIL;
		return ISC_R_COMPLETE;
	}

	dns_linkedname_attrs(rctx->cname)->cache = true;
	dns_linkedname_attrs(rctx->cname)->answer = true;
	dns_linkedname_attrs(rctx->cname)->chaining = true;
	rctx->crdataset->attributes.answer = true;
	rctx->crdataset->attributes.cache = true;
	rctx->crdataset->attributes.chaining = true;
	rctx->crdataset->trust = rctx->trust;

	ISC_LIST_FOREACH(rctx->cname->list, sigrdataset, link) {
		if (!validinanswer(sigrdataset, fctx)) {
			rctx->result = DNS_R_FORMERR;
			return ISC_R_COMPLETE;
		}

		if (sigrdataset->type != dns_rdatatype_rrsig ||
		    sigrdataset->covers != dns_rdatatype_cname)
		{
			continue;
		}

		sigrdataset->attributes.answersig = true;
		sigrdataset->attributes.cache = true;
		sigrdataset->trust = rctx->trust;
		break;
	}

	rctx->chaining = true;
	return ISC_R_SUCCESS;
}

/*
 * rctx_answer_dname():
 * Handle responses with covering DNAME records.
 */
static isc_result_t
rctx_answer_dname(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	if (!validinanswer(rctx->drdataset, fctx)) {
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	if (!is_answertarget_allowed(fctx, fctx->name, rctx->dname,
				     rctx->drdataset, &rctx->chaining))
	{
		rctx->result = DNS_R_SERVFAIL;
		return ISC_R_COMPLETE;
	}

	dns_linkedname_attrs(rctx->dname)->cache = true;
	dns_linkedname_attrs(rctx->dname)->answer = true;
	dns_linkedname_attrs(rctx->dname)->chaining = true;
	rctx->drdataset->attributes.answer = true;
	rctx->drdataset->attributes.cache = true;
	rctx->drdataset->attributes.chaining = true;
	rctx->drdataset->trust = rctx->trust;

	ISC_LIST_FOREACH(rctx->dname->list, sigrdataset, link) {
		if (!validinanswer(sigrdataset, fctx)) {
			rctx->result = DNS_R_FORMERR;
			return ISC_R_COMPLETE;
		}

		if (sigrdataset->type != dns_rdatatype_rrsig ||
		    sigrdataset->covers != dns_rdatatype_dname)
		{
			continue;
		}

		sigrdataset->attributes.answersig = true;
		sigrdataset->attributes.cache = true;
		sigrdataset->trust = rctx->trust;
		break;
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_authority_positive():
 * If a positive answer was received over TCP or secured with a cookie
 * or TSIG, examine the authority section.  We expect names for all
 * rdatasets in this section to be subdomains of the domain being queried;
 * any that are not are skipped.  We expect to find only *one* owner name;
 * any names after the first one processed are ignored. We expect to find
 * only rdatasets of type NS; all others are ignored. Whatever remains can
 * be cached at trust level authauthority or additional (depending on
 * whether the AA bit was set on the answer).
 */
static void
rctx_authority_positive(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	dns_message_t *msg = rctx->query->rmessage;

	/* If it's spoofable, don't cache it. */
	if (!rctx->secured && (rctx->query->options & DNS_FETCHOPT_TCP) == 0) {
		return;
	}

	MSG_SECTION_FOREACH(msg, DNS_SECTION_AUTHORITY, name) {
		if (!name_external(dns_name(name), dns_rdatatype_ns, rctx) &&
		    dns_name_issubdomain(fctx->name, name))
		{
			/*
			 * We expect to find NS or SIG NS rdatasets, and
			 * nothing else.
			 */
			ISC_LIST_FOREACH(name->list, rdataset, link) {
				if (dns_rdataset_matchestype(rdataset,
							     dns_rdatatype_ns))
				{
					dns_linkedname_attrs(name)->cache =
						true;
					rdataset->attributes.cache = true;

					if (rctx->aa) {
						rdataset->trust =
							dns_trust_authauthority;
					} else {
						rdataset->trust =
							dns_trust_additional;
					}

					if (rdataset->type == dns_rdatatype_ns)
					{
						rctx->ns_name = dns_name(name);
						rctx->ns_rdataset = rdataset;
					}
					/*
					 * Mark any additional data
					 * related to this rdataset.
					 */
					(void)dns_rdataset_additionaldata(
						rdataset, name, check_related,
						rctx,
						DNS_RDATASET_MAXADDITIONAL);
					return;
				}
			}
		}
	}
}

/*
 * rctx_answer_none():
 * Handles a response without an answer: this is either a negative
 * response (NXDOMAIN or NXRRSET) or a referral. Determine which it is,
 * then either scan the authority section for negative caching and
 * DNSSEC proof of nonexistence, or else call rctx_referral().
 */
static isc_result_t
rctx_answer_none(respctx_t *rctx) {
	isc_result_t result;
	fetchctx_t *fctx = rctx->fctx;

	FCTXTRACE("rctx_answer_none");

	rctx_answer_init(rctx);

	/*
	 * Sometimes we can tell if its a negative response by looking
	 * at the message header.
	 */
	if (rctx->query->rmessage->rcode == dns_rcode_nxdomain ||
	    (rctx->query->rmessage->counts[DNS_SECTION_ANSWER] == 0 &&
	     rctx->query->rmessage->counts[DNS_SECTION_AUTHORITY] == 0))
	{
		rctx->negative = true;
	}

	/*
	 * Process the authority section
	 */
	result = rctx_authority_negative(rctx);
	if (result == ISC_R_COMPLETE) {
		return rctx->result;
	}

	log_ns_ttl(fctx, "rctx_answer_none");

	if (rctx->ns_rdataset != NULL &&
	    dns_name_equal(fctx->domain, rctx->ns_name) &&
	    !dns_name_isroot(rctx->ns_name))
	{
		trim_ns_ttl(fctx, rctx->ns_name, rctx->ns_rdataset);
	}

	/*
	 * A negative response has a SOA record (Type 2)
	 * and a optional NS RRset (Type 1) or it has neither
	 * a SOA or a NS RRset (Type 3, handled above) or
	 * rcode is NXDOMAIN (handled above) in which case
	 * the NS RRset is allowed (Type 4).
	 */
	if (rctx->soa_name != NULL) {
		rctx->negative = true;
	}

	/*
	 * Process DNSSEC records in the authority section.
	 */
	result = rctx_authority_dnssec(rctx);
	if (result == ISC_R_COMPLETE) {
		return rctx->result;
	}

	/*
	 * Trigger lookups for DNS nameservers for types for
	 * which the parent zone is authoritative (DS, DELEG).
	 */
	if (rctx->negative &&
	    rctx->query->rmessage->rcode == dns_rcode_noerror &&
	    dns_rdatatype_atparent(fctx->type) && rctx->soa_name != NULL &&
	    dns_name_equal(rctx->soa_name, fctx->name) &&
	    !dns_name_isroot(fctx->name))
	{
		return DNS_R_CHASEPARENTSERVERS;
	}

	/*
	 * Did we find anything?
	 */
	if (!rctx->negative && rctx->ns_name == NULL) {
		/*
		 * The responder is insane.
		 */
		if (rctx->found_name == NULL) {
			log_formerr(fctx, "invalid response");
			return DNS_R_FORMERR;
		}
		if (!dns_name_issubdomain(rctx->found_name, fctx->domain)) {
			char nbuf[DNS_NAME_FORMATSIZE];
			char dbuf[DNS_NAME_FORMATSIZE];
			char tbuf[DNS_RDATATYPE_FORMATSIZE];

			dns_rdatatype_format(rctx->found_type, tbuf,
					     sizeof(tbuf));
			dns_name_format(rctx->found_name, nbuf, sizeof(nbuf));
			dns_name_format(fctx->domain, dbuf, sizeof(dbuf));

			log_formerr(fctx,
				    "Name %s (%s) not subdomain"
				    " of zone %s -- invalid response",
				    nbuf, tbuf, dbuf);
		} else {
			log_formerr(fctx, "invalid response");
		}
		return DNS_R_FORMERR;
	}

	/*
	 * If we found both NS and SOA, they should be the same name.
	 */
	if (rctx->ns_name != NULL && rctx->soa_name != NULL &&
	    rctx->ns_name != rctx->soa_name)
	{
		log_formerr(fctx, "NS/SOA mismatch");
		return DNS_R_FORMERR;
	}

	/*
	 * Handle a referral.
	 */
	result = rctx_referral(rctx);
	if (result == ISC_R_COMPLETE) {
		return rctx->result;
	}

	/*
	 * Since we're not doing a referral, we don't want to cache any
	 * NS RRs we may have found.
	 */
	if (rctx->ns_name != NULL) {
		rctx->ns_name->attributes.cache = false;
	}

	if (rctx->negative) {
		FCTX_ATTR_SET(fctx, FCTX_ATTR_WANTNCACHE);
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_authority_negative():
 * Scan the authority section of a negative answer, handling
 * NS and SOA records. (Note that this function does *not* handle
 * DNSSEC records; those are addressed separately in
 * rctx_authority_dnssec() below.)
 */
static isc_result_t
rctx_authority_negative(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	dns_section_t section;

	section = DNS_SECTION_AUTHORITY;

	dns_message_t *msg = rctx->query->rmessage;
	MSG_SECTION_FOREACH(msg, section, name) {
		if (!dns_name_issubdomain(name, fctx->domain)) {
			continue;
		}

		ISC_LIST_FOREACH(name->list, rdataset, link) {
			dns_rdatatype_t type = rdataset->type;
			if (dns_rdatatype_issig(rdataset->type)) {
				type = rdataset->covers;
			}
			if ((type == dns_rdatatype_ns ||
			     type == dns_rdatatype_soa) &&
			    !dns_name_issubdomain(fctx->name, name))
			{
				char qbuf[DNS_NAME_FORMATSIZE];
				char nbuf[DNS_NAME_FORMATSIZE];
				char tbuf[DNS_RDATATYPE_FORMATSIZE];
				dns_rdatatype_format(type, tbuf, sizeof(tbuf));
				dns_name_format(name, nbuf, sizeof(nbuf));
				dns_name_format(fctx->name, qbuf, sizeof(qbuf));
				log_formerr(fctx,
					    "unrelated %s %s in "
					    "%s authority section",
					    tbuf, nbuf, qbuf);
				break;
			}

			switch (type) {
			case dns_rdatatype_ns:
				if (name_external(dns_name(name),
						  dns_rdatatype_ns, rctx))
				{
					continue;
				}
				/*
				 * NS or RRSIG NS.
				 *
				 * Only one set of NS RRs is allowed.
				 */
				if (rdataset->type == dns_rdatatype_ns) {
					if (rctx->ns_name != NULL &&
					    dns_name(name) != rctx->ns_name)
					{
						log_formerr(
							fctx,
							"multiple NS RRsets in "
							"authority section");
						rctx->result = DNS_R_FORMERR;
						return ISC_R_COMPLETE;
					}
					rctx->ns_name = dns_name(name);
					rctx->ns_rdataset = rdataset;
				}
				break;
			case dns_rdatatype_soa:
				/*
				 * SOA, or RRSIG SOA.
				 *
				 * Only one SOA is allowed.
				 */
				if (rdataset->type == dns_rdatatype_soa) {
					if (rctx->soa_name != NULL &&
					    dns_name(name) != rctx->soa_name)
					{
						log_formerr(
							fctx,
							"multiple SOA RRs in "
							"authority section");
						rctx->result = DNS_R_FORMERR;
						return ISC_R_COMPLETE;
					}
					rctx->soa_name = dns_name(name);
				}
				dns_linkedname_attrs(name)->ncache = true;
				rdataset->attributes.ncache = true;
				if (rctx->aa) {
					rdataset->trust =
						dns_trust_authauthority;
				} else if (ISFORWARDER(fctx->addrinfo)) {
					rdataset->trust = dns_trust_answer;
				} else {
					rdataset->trust = dns_trust_additional;
				}
				break;
			default:
				continue;
			}
		}
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_authority_dnssec():
 *
 * Scan the authority section of a negative answer or referral,
 * handling DNSSEC records (i.e. NSEC, NSEC3, DS).
 */
static isc_result_t
rctx_authority_dnssec(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;

	dns_message_t *msg = rctx->query->rmessage;
	MSG_SECTION_FOREACH(msg, DNS_SECTION_AUTHORITY, name) {
		if (!dns_name_issubdomain(name, fctx->domain)) {
			/*
			 * Invalid name found; preserve it for logging
			 * later.
			 */
			rctx->found_name = dns_name(name);
			rctx->found_type = ISC_LIST_HEAD(name->list)->type;
			continue;
		}

		ISC_LIST_FOREACH(name->list, rdataset, link) {
			bool secure_domain = false;
			dns_rdatatype_t type = rdataset->type;

			if (dns_rdatatype_issig(type)) {
				type = rdataset->covers;
			}

			switch (type) {
			case dns_rdatatype_nsec:
			case dns_rdatatype_nsec3:
				if (rctx->negative) {
					dns_linkedname_attrs(name)->ncache =
						true;
					rdataset->attributes.ncache = true;
				} else if (type == dns_rdatatype_nsec) {
					dns_linkedname_attrs(name)->cache =
						true;
					rdataset->attributes.cache = true;
				}

				if (rctx->aa) {
					rdataset->trust =
						dns_trust_authauthority;
				} else if (ISFORWARDER(fctx->addrinfo)) {
					rdataset->trust = dns_trust_answer;
				} else {
					rdataset->trust = dns_trust_additional;
				}
				/*
				 * No additional data needs to be
				 * marked.
				 */
				break;
			case dns_rdatatype_ds:;
				/*
				 * DS or RRSIG(DS).
				 *
				 * These should only be here if this is
				 * a referral, and there should only be
				 * one DS RRset.
				 */
				const char *typestr = (rdataset->type ==
						       dns_rdatatype_ds)
							      ? "DS"
							      : "RRSIG(DS)";

				if (rctx->ns_name == NULL) {
					log_formerr(fctx, "%s with no referral",
						    typestr);
					rctx->result = DNS_R_FORMERR;
					return ISC_R_COMPLETE;
				}

				if (dns_name(name) != rctx->ns_name) {
					log_formerr(fctx,
						    "%s doesn't match the "
						    "delegation owner name",
						    typestr);
					rctx->result = DNS_R_FORMERR;
					return ISC_R_COMPLETE;
				}
				dns_linkedname_attrs(name)->cache = true;
				rdataset->attributes.cache = true;

				secure_domain = issecuredomain(
					fctx, dns_name(name), dns_rdatatype_ds,
					fctx->now);
				if (secure_domain) {
					rdataset->trust =
						dns_trust_pending_answer;
				} else if (rctx->aa) {
					rdataset->trust =
						dns_trust_authauthority;
				} else if (ISFORWARDER(fctx->addrinfo)) {
					rdataset->trust = dns_trust_answer;
				} else {
					rdataset->trust = dns_trust_additional;
				}
				break;
			default:
				continue;
			}
		}
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_referral():
 * Handles referral responses. Check for sanity, find glue as needed,
 * and update the fetch context to follow the delegation.
 */
static isc_result_t
rctx_referral(respctx_t *rctx) {
	isc_result_t result;
	fetchctx_t *fctx = rctx->fctx;

	if (rctx->negative || rctx->ns_name == NULL) {
		return ISC_R_SUCCESS;
	}

	if (name_external(rctx->ns_name, dns_rdatatype_ns, rctx)) {
		log_formerr(fctx, "external referral");
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	/*
	 * If a global forwarder is in use, we don't want to cache its
	 * referrals. Dual-stack alternates are not treated as forwarders for
	 * namespace checks, even if their address info uses the forwarder flag.
	 */
	if (ISFORWARDER(fctx->addrinfo) && !ISDUALSTACK(fctx->addrinfo) &&
	    dns_name_isroot(fctx->fwdname))
	{
		log_formerr(fctx, "referral from global forwarder");
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	/*
	 * We already know ns_name is a subdomain of fctx->domain.
	 * If ns_name is equal to fctx->domain, we're not making
	 * progress.  We return DNS_R_FORMERR so that we'll keep
	 * trying other servers.
	 */
	if (dns_name_equal(rctx->ns_name, fctx->domain)) {
		log_formerr(fctx, "non-improving referral");
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	/*
	 * If the referral name is not a parent of the query
	 * name, consider the responder insane.
	 */
	if (!dns_name_issubdomain(fctx->name, rctx->ns_name)) {
		/* Logged twice */
		log_formerr(fctx, "referral to non-parent");
		FCTXTRACE("referral to non-parent");
		rctx->result = DNS_R_FORMERR;
		return ISC_R_COMPLETE;
	}

	/*
	 * An NS-based delegation can be cached immediately (i.e. there is no
	 * DNSSEC validation).
	 *
	 * For now we don't do anything if the delegation already exists and is
	 * not expired in the DB. Might be worth a warning? This should never
	 * happen.
	 */
	INSIST(rctx->ns_rdataset != NULL);
	(void)cache_delegns(rctx->fctx, rctx->ns_name, rctx->ns_rdataset,
			    rctx->query->rmessage);

	/*
	 * Set the current query domain to the referral name.
	 *
	 * XXXRTH  We should check if we're in forward-only mode, and
	 *		if so we should bail out.
	 */
	INSIST(!dns_name_empty(fctx->domain));
	fcount_decr(fctx);

	/*
	 * A forward only forwarder doesn't have a delegset (since it's
	 * useless), however if the forwarder (oddly) returns us a referral, we
	 * could end up here.
	 */
	if (fctx->delegset != NULL) {
		dns_delegset_detach(&fctx->delegset);
	}

	dns_name_copy(rctx->ns_name, fctx->domain);

	if ((fctx->options & DNS_FETCHOPT_QMINIMIZE) != 0) {
		dns_name_copy(rctx->ns_name, fctx->qmin.dcname);

		fctx_minimize_qname(fctx);
	}

	if ((fctx->options & DNS_FETCHOPT_QMINFETCH) == 0) {
		result = fcount_incr(fctx, false);
		if (result != ISC_R_SUCCESS) {
			rctx->result = result;
			return ISC_R_COMPLETE;
		}
	}

	/*
	 * While NS and glue records in referral responses are stored in the
	 * delegation database and not the main cache, other records, such as
	 * DS, do still need to be stored in the main cache.
	 */
	FCTX_ATTR_SET(fctx, FCTX_ATTR_WANTCACHE);

	fctx->ns_ttl_ok = false;
	log_ns_ttl(fctx, "DELEGATION");
	rctx->result = DNS_R_DELEGATION;

	/*
	 * Reinitialize 'rctx' to prepare for following the delegation:
	 * set the get_nameservers and next_server flags appropriately
	 * and reset the fetch context counters.
	 *
	 */
	if ((rctx->fctx->options & DNS_FETCHOPT_NOFOLLOW) == 0) {
		rctx->get_nameservers = true;
		rctx->next_server = true;
		rctx->fctx->restarts = 0;
		rctx->fctx->referrals++;
		rctx->fctx->querysent = 0;
		rctx->fctx->lamecount = 0;
		rctx->fctx->quotacount = 0;
		rctx->fctx->neterr = 0;
		rctx->fctx->badresp = 0;
		rctx->fctx->adberr = 0;
	}

	return ISC_R_COMPLETE;
}

/*
 * rctx_additional():
 * Scan the additional section of a response to find records related
 * to answers we were interested in.
 */
static void
rctx_additional(respctx_t *rctx) {
	bool rescan;
	dns_section_t section = DNS_SECTION_ADDITIONAL;

again:
	rescan = false;

	dns_message_t *msg = rctx->query->rmessage;
	MSG_SECTION_FOREACH(msg, section, name) {
		if (!dns_linkedname_attrs(name)->chase) {
			continue;
		}
		dns_linkedname_attrs(name)->chase = false;
		ISC_LIST_FOREACH(name->list, rdataset, link) {
			if (CHASE(rdataset)) {
				rdataset->attributes.chase = false;
				(void)dns_rdataset_additionaldata(
					rdataset, name, check_related, rctx,
					DNS_RDATASET_MAXADDITIONAL);
				rescan = true;
			}
		}
	}
	if (rescan) {
		goto again;
	}
}

/*
 * rctx_nextserver():
 * We found something wrong with the remote server, but it may be
 * useful to try another one.
 * Or nothing is wrong, but the server returned a referral
 * (rctx->get_nameservers has been set by rctx_referral()) so we need to try
 * again with a new zonecut.
 */
static void
rctx_nextserver(respctx_t *rctx, dns_message_t *message,
		dns_adbaddrinfo_t *addrinfo, isc_result_t result) {
	fetchctx_t *fctx = rctx->fctx;
	bool retrying = true;

	if (result == DNS_R_FORMERR) {
		rctx->broken_server = DNS_R_FORMERR;
	}
	if (rctx->broken_server != ISC_R_SUCCESS) {
		/*
		 * Add this server to the list of bad servers for
		 * this fctx.
		 */
		add_bad(fctx, message, addrinfo, rctx->broken_server,
			rctx->broken_type);
	}

	if (rctx->get_nameservers) {
		dns_fixedname_t foundname, founddc;
		dns_name_t *name, *fname, *dcname;
		unsigned int findoptions = 0;

		fname = dns_fixedname_initname(&foundname);
		dcname = dns_fixedname_initname(&founddc);

		if (result != ISC_R_SUCCESS) {
			fctx_failure_detach(&rctx->fctx, DNS_R_SERVFAIL);
			return;
		}
		if (dns_rdatatype_atparent(fctx->type)) {
			findoptions |= DNS_DBFIND_ABOVE;
		}
		/* FIXME: Why??? */
		if ((rctx->retryopts & DNS_FETCHOPT_UNSHARED) == 0) {
			name = fctx->name;
		} else {
			name = fctx->domain;
		}
		INSIST(fctx->delegset == NULL);
		result = dns_view_bestzonecut(fctx->res->view, name, fname,
					      dcname, fctx->now, findoptions,
					      true, true, &fctx->delegset);
		if (result != ISC_R_SUCCESS) {
			FCTXTRACE("couldn't find a zonecut");
			fctx_failure_detach(&rctx->fctx, DNS_R_SERVFAIL);
			return;
		}
		if (!dns_name_issubdomain(fname, fctx->domain)) {
			/*
			 * The best nameservers are now above our
			 * QDOMAIN.
			 */
			FCTXTRACE("nameservers now above QDOMAIN");
			fctx_failure_detach(&rctx->fctx, DNS_R_SERVFAIL);
			return;
		}

		fcount_decr(fctx);

		dns_name_copy(fname, fctx->domain);
		dns_name_copy(dcname, fctx->qmin.dcname);

		result = fcount_incr(fctx, true);
		if (result != ISC_R_SUCCESS) {
			fctx_failure_detach(&rctx->fctx, DNS_R_SERVFAIL);
			return;
		}
		fctx->ns_ttl = fctx->delegset->expires - fctx->now;
		fctx->ns_ttl_ok = true;
		fctx_cancelqueries(fctx, true, false);
		fctx_cleanup(fctx);
		retrying = false;
	}

	/*
	 * Try again.
	 */
	fctx_try(fctx, retrying);
}

/*
 * rctx_resend():
 *
 * Resend the query, probably with the options changed. Calls
 * fctx_query(), unless query counter limits are hit, passing
 * rctx->retryopts (which is based on query->options, but may have
 * been updated since the last time fctx_query() was called).
 */
static void
rctx_resend(respctx_t *rctx, dns_adbaddrinfo_t *addrinfo) {
	fetchctx_t *fctx = rctx->fctx;
	isc_result_t result;

	FCTXTRACE("resend");

	CHECK(incr_query_counters(fctx));

	result = fctx_query(fctx, addrinfo, rctx->retryopts);
	if (result == ISC_R_SUCCESS) {
		inc_stats(fctx->res, dns_resstatscounter_retry);
	}

cleanup:
	if (result != ISC_R_SUCCESS) {
		fctx_failure_detach(&rctx->fctx, result);
	}
}

/*
 * rctx_next():
 * We got what appeared to be a response but it didn't match the
 * question or the cookie; it may have been meant for someone else, or
 * it may be a spoofing attack. Drop it and continue listening for the
 * response we wanted.
 */
static isc_result_t
rctx_next(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	isc_result_t result;

	FCTXTRACE("nextitem");
	inc_stats(rctx->fctx->res, dns_resstatscounter_nextitem);
	INSIST(rctx->query->dispentry != NULL);
	dns_message_reset(rctx->query->rmessage, DNS_MESSAGE_INTENTPARSE);
	rctx->query->haveecs = false;
	result = dns_dispatch_getnext(rctx->query->dispentry);
	return result;
}

/*
 * rctx_chaseds():
 * Look up the parent zone's NS records so that DS records can be
 * fetched.
 */
static void
rctx_chaseds(respctx_t *rctx, dns_message_t *message,
	     dns_adbaddrinfo_t *addrinfo, isc_result_t result) {
	fetchctx_t *fctx = rctx->fctx;
	unsigned int n;

	add_bad(fctx, message, addrinfo, result, rctx->broken_type);
	fctx_cancelqueries(fctx, true, false);
	fctx_cleanup(fctx);

	n = dns_name_countlabels(fctx->name);
	dns_name_getlabelsequence(fctx->name, 1, n - 1, fctx->nsname);

	FCTXTRACE("suspending DS lookup to find parent's NS records");

	fetchctx_ref(fctx);
	result = dns_resolver_createfetch(
		fctx->res, fctx->nsname, dns_rdatatype_ns, NULL, NULL, NULL,
		NULL, 0, NULL, fctx->options, 0, fctx->qc, fctx->gqc, fctx,
		fctx->loop, resume_dslookup, fctx, &fctx->edectx,
		&fctx->nsrrset, NULL, &fctx->nsfetch);
	if (result != ISC_R_SUCCESS) {
		if (result == DNS_R_DUPLICATE) {
			result = DNS_R_SERVFAIL;
		}
		fctx_failure_detach(&rctx->fctx, result);
		fetchctx_detach(&fctx);
		return;
	}
}

/*
 * rctx_done():
 * This resolver query response is finished, either because we
 * encountered a problem or because we've gotten all the information
 * from it that we can.  We either wait for another response, resend the
 * query to the same server, resend to a new server, or clean up and
 * shut down the fetch.
 */
static void
rctx_done(respctx_t *rctx, isc_result_t result) {
	resquery_t *query = rctx->query;
	fetchctx_t *fctx = rctx->fctx;
	dns_adbaddrinfo_t *addrinfo = query->addrinfo;
	dns_message_t *message = NULL;

	/*
	 * Need to attach to the message until the scope
	 * of this function ends, since there are many places
	 * where the message is used and/or may be destroyed
	 * before this function ends.
	 */
	dns_message_attach(query->rmessage, &message);

	FCTXTRACE4("query canceled in rctx_done();",
		   rctx->no_response ? "no response" : "responding", result);

#ifdef ENABLE_AFL
	if (dns_fuzzing_resolver &&
	    (rctx->next_server || rctx->resend || rctx->nextitem))
	{
		fctx_cancelquery(&query, rctx->finish, rctx->no_response,
				 false);
		fctx_failure_detach(&rctx->fctx, DNS_R_SERVFAIL);
		goto detach;
	}
#endif /* ifdef ENABLE_AFL */

	if (rctx->nextitem) {
		REQUIRE(!rctx->next_server);
		REQUIRE(!rctx->resend);

		result = rctx_next(rctx);
		if (result == ISC_R_SUCCESS) {
			goto detach;
		}
	}

	/* Cancel the query */
	fctx_cancelquery(&query, rctx->finish, rctx->no_response, false);

	/*
	 * If nobody's waiting for results, don't resend or try next server.
	 */
	LOCK(&fctx->lock);
	if (ISC_LIST_EMPTY(fctx->resps)) {
		rctx->next_server = false;
		rctx->resend = false;
	}

	if (rctx->next_server) {
		UNLOCK(&fctx->lock);
		FCTXTRACE("nextserver");
		rctx_nextserver(rctx, message, addrinfo, result);
	} else if (rctx->resend) {
		UNLOCK(&fctx->lock);
		rctx_resend(rctx, addrinfo);
	} else if (result == DNS_R_CHASEPARENTSERVERS) {
		UNLOCK(&fctx->lock);
		rctx_chaseds(rctx, message, addrinfo, result);
	} else if (result == ISC_R_SUCCESS && !HAVE_ANSWER(fctx)) {
		UNLOCK(&fctx->lock);
		/*
		 * All has gone well so far, but we are waiting for the DNSSEC
		 * validator to validate the answer.
		 */
		FCTXTRACE("wait for validator");
		fctx_cancelqueries(fctx, true, false);
	} else if (result == ISC_R_SUCCESS) {
		/* Ended successfully. */
		fctx_success_detach(&rctx->fctx);
	} else {
		UNLOCK(&fctx->lock);
		/* Ended with failure. */
		fctx_failure_detach(&rctx->fctx, result);
	}

detach:
	dns_message_detach(&message);
}

/*
 * rctx_logpacket():
 * Log the incoming packet; also log to DNSTAP if configured.
 */
static void
rctx_logpacket(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	isc_result_t result;
	isc_sockaddr_t localaddr, *la = NULL;
#ifdef HAVE_DNSTAP
	unsigned char zone[DNS_NAME_MAXWIRE];
	dns_transport_type_t transport_type;
	dns_dtmsgtype_t dtmsgtype;
	dns_compress_t cctx;
	isc_region_t zr;
	isc_buffer_t zb;
#endif /* HAVE_DNSTAP */

	result = dns_dispentry_getlocaladdress(rctx->query->dispentry,
					       &localaddr);
	if (result == ISC_R_SUCCESS) {
		la = &localaddr;
	}

	dns_message_logpacketfromto(
		rctx->query->rmessage, "received packet",
		&rctx->query->addrinfo->sockaddr, la, DNS_LOGCATEGORY_RESOLVER,
		DNS_LOGMODULE_PACKETS, ISC_LOG_DEBUG(10), fctx->mctx);

#ifdef HAVE_DNSTAP
	/*
	 * Log the response via dnstap.
	 */
	memset(&zr, 0, sizeof(zr));
	dns_compress_init(&cctx, fctx->mctx, 0);
	dns_compress_setpermitted(&cctx, false);
	isc_buffer_init(&zb, zone, sizeof(zone));
	result = dns_name_towire(fctx->domain, &cctx, &zb);
	if (result == ISC_R_SUCCESS) {
		isc_buffer_usedregion(&zb, &zr);
	}
	dns_compress_invalidate(&cctx);

	/*
	 * Check if the response came from a forwarder to correctly
	 * classify as Forward Response (FR) vs Recursive Response (RR)
	 * for DNSTAP logging. This is more accurate than using the RD
	 * flag which only indicates the original query intent.
	 */
	if (ISFORWARDER(rctx->query->addrinfo)) {
		dtmsgtype = DNS_DTTYPE_FR;
	} else {
		dtmsgtype = DNS_DTTYPE_RR;
	}

	if (rctx->query->addrinfo->transport != NULL) {
		transport_type = dns_transport_get_type(
			rctx->query->addrinfo->transport);
	} else if ((rctx->query->options & DNS_FETCHOPT_TCP) != 0) {
		transport_type = DNS_TRANSPORT_TCP;
	} else {
		transport_type = DNS_TRANSPORT_UDP;
	}

	dns_dt_send(fctx->res->view, dtmsgtype, la,
		    &rctx->query->addrinfo->sockaddr, transport_type, &zr,
		    &rctx->query->start, NULL, &rctx->buffer);
#endif /* HAVE_DNSTAP */
}

/*
 * rctx_badserver():
 * Is the remote server broken, or does it dislike us?
 */
static isc_result_t
rctx_badserver(respctx_t *rctx, isc_result_t result) {
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;
	isc_buffer_t b;
	char code[64];
	dns_rcode_t rcode = rctx->query->rmessage->rcode;

	QTRACE("rctx_badserver");

	if (rcode == dns_rcode_noerror || rcode == dns_rcode_yxdomain ||
	    rcode == dns_rcode_nxdomain)
	{
		return ISC_R_SUCCESS;
	}

	if ((rcode == dns_rcode_formerr) && rctx->opt == NULL &&
	    (rctx->retryopts & DNS_FETCHOPT_NOEDNS0) == 0)
	{
		/*
		 * It's very likely they don't like EDNS0.
		 */
		rctx->retryopts |= DNS_FETCHOPT_NOEDNS0;
		rctx->resend = true;
		/*
		 * Remember that they may not like EDNS0.
		 */
		inc_stats(fctx->res, dns_resstatscounter_edns0fail);
	} else if (rcode == dns_rcode_formerr) {
		if (query->rmessage->cc_echoed) {
			/*
			 * Retry without DNS COOKIE.
			 */
			query->addrinfo->flags |= FCTX_ADDRINFO_NOCOOKIE;
			rctx->resend = true;
			log_formerr(fctx, "server sent FORMERR with echoed DNS "
					  "COOKIE");
		} else {
			/*
			 * The server (or forwarder) doesn't understand us,
			 * but others might.
			 */
			rctx->next_server = true;
			rctx->broken_server = DNS_R_REMOTEFORMERR;
			log_formerr(fctx, "server sent FORMERR");
		}
	} else if (rcode == dns_rcode_badvers) {
		unsigned int version;
#if DNS_EDNS_VERSION > 0
		unsigned int flags, mask;
#endif /* if DNS_EDNS_VERSION > 0 */

		INSIST(rctx->opt != NULL);
		version = (rctx->opt->ttl >> 16) & 0xff;
#if DNS_EDNS_VERSION > 0
		flags = (version << DNS_FETCHOPT_EDNSVERSIONSHIFT) |
			DNS_FETCHOPT_EDNSVERSIONSET;
		mask = DNS_FETCHOPT_EDNSVERSIONMASK |
		       DNS_FETCHOPT_EDNSVERSIONSET;
#endif /* if DNS_EDNS_VERSION > 0 */

		/*
		 * Record that we got a good EDNS response.
		 */
		if (query->ednsversion > (int)version &&
		    !EDNSOK(query->addrinfo))
		{
			dns_adb_changeflags(fctx->adb, query->addrinfo,
					    FCTX_ADDRINFO_EDNSOK,
					    FCTX_ADDRINFO_EDNSOK);
		}

		/*
		 * RFC 2671 was not clear that unknown options should
		 * be ignored.  RFC 6891 is clear that that they
		 * should be ignored. If we are supporting the
		 * experimental EDNS > 0 then perform strict
		 * version checking of badvers responses.  We won't
		 * be sending COOKIE etc. in that case.
		 */
#if DNS_EDNS_VERSION > 0
		if ((int)version < query->ednsversion) {
			dns_adb_changeflags(fctx->adb, query->addrinfo, flags,
					    mask);
			rctx->resend = true;
		} else {
			rctx->broken_server = DNS_R_BADVERS;
			rctx->next_server = true;
		}
#else  /* if DNS_EDNS_VERSION > 0 */
		rctx->broken_server = DNS_R_BADVERS;
		rctx->next_server = true;
#endif /* if DNS_EDNS_VERSION > 0 */
	} else if (rcode == dns_rcode_badcookie &&
		   rctx->query->rmessage->cc_ok &&
		   (rctx->retryopts & DNS_FETCHOPT_TCP) == 0)
	{
		/*
		 * We have recorded the new cookie.
		 */
		if (BADCOOKIE(query->addrinfo)) {
			rctx->retryopts |= DNS_FETCHOPT_TCP;
		}
		query->addrinfo->flags |= FCTX_ADDRINFO_BADCOOKIE;
		rctx->resend = true;
	} else if (ISFORWARDER(query->addrinfo) &&
		   query->rmessage->rcode == dns_rcode_servfail &&
		   (query->options & DNS_FETCHOPT_TRYNOCD) != 0 &&
		   (query->options & DNS_FETCHOPT_TRYCD) == 0)
	{
		/*
		 * We got a SERVFAIL from a forwarder with
		 * CD=0; try again with CD=1.
		 */
		rctx->retryopts |= DNS_FETCHOPT_TRYCD;
		rctx->resend = true;
	} else if (rcode == dns_rcode_refused &&
		   (query->options & DNS_FETCHOPT_SENDECS) != 0)
	{
		/*
		 * The server possibly refuses the client subnet option;
		 * a retry without it tells (RFC 7871, section 7.3).
		 */
		rctx->retryopts &= ~(DNS_FETCHOPT_SENDECS |
				     DNS_FETCHOPT_ECSPRIVATE);
		rctx->resend = true;
	} else {
		rctx->broken_server = DNS_R_UNEXPECTEDRCODE;
		rctx->next_server = true;
	}

	isc_buffer_init(&b, code, sizeof(code) - 1);
	dns_rcode_totext(rcode, &b);
	code[isc_buffer_usedlength(&b)] = '\0';
	FCTXTRACE2("remote server broken: returned ", code);
	rctx_done(rctx, result);

	return ISC_R_COMPLETE;
}

/*
 * rctx_ecs():
 * Check the client subnet option of the response against the query.
 */
static isc_result_t
rctx_ecs(respctx_t *rctx) {
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;
	bool sent = (query->options & DNS_FETCHOPT_SENDECS) != 0;

	if (!sent) {
		/*
		 * The query had no option, thus the response must have
		 * none.  Only a view that uses client subnets is strict
		 * about that, and 'ignore-ecs-opt' is the exception for a
		 * server that is known to do it.
		 */
		if (query->haveecs && fctx->res->view->ecsconf &&
		    !query->ignoreecs)
		{
			rctx->next_server = true;
			FCTXTRACE("unexpected client subnet option");
			rctx_done(rctx, DNS_R_FORMERR);
			return ISC_R_COMPLETE;
		}
		query->haveecs = false;
	} else if (query->haveecs) {
		/*
		 * The option must be the one of the query (RFC 7871,
		 * section 7.3).  An option without address bits went out
		 * with the family of the transport.
		 */
		if (fctx->ecs.source == 0) {
			query->replyecs.addr.family = fctx->ecs.addr.family;
		}
		if (!dns_ecs_equals(&fctx->ecs, &query->replyecs)) {
			rctx->next_server = true;
			FCTXTRACE("client subnet option does not match "
				  "the query");
			rctx_done(rctx, DNS_R_FORMERR);
			return ISC_R_COMPLETE;
		}
	}

	/*
	 * The response has no option, so the cache keeps its answer for
	 * the clients of all subnets.  A fetch for a client subnet is one
	 * of many for the same question, one for each subnet, whether the
	 * server got the option or not.  That many queries are open for a
	 * forged response, so a response that came over UDP without a
	 * valid cookie or signature is not trusted that far: ask again
	 * over TCP (RFC 7871, section 11.2).  A fetch for no subnet is the
	 * only one for its question.
	 */
	if (!query->haveecs && fctx->ecs.source != 0 && !rctx->secured &&
	    (rctx->retryopts & DNS_FETCHOPT_TCP) == 0)
	{
		if (sent && isc_log_wouldlog(ISC_LOG_INFO)) {
			char addrbuf[ISC_SOCKADDR_FORMATSIZE];
			isc_sockaddr_format(&query->addrinfo->sockaddr, addrbuf,
					    sizeof(addrbuf));
			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_INFO,
				      "missing expected client subnet option "
				      "from %s",
				      addrbuf);
		}
		rctx->retryopts |= DNS_FETCHOPT_TCP;
		rctx->resend = true;
		rctx_done(rctx, ISC_R_SUCCESS);
		return ISC_R_COMPLETE;
	}

	if (USEECS(fctx)) {
		fctx->ecs.scope = query_scope(query);
	}

	return ISC_R_SUCCESS;
}

/*
 * rctx_lameserver():
 * Is the server lame?
 */
static isc_result_t
rctx_lameserver(respctx_t *rctx) {
	isc_result_t result = ISC_R_SUCCESS;
	fetchctx_t *fctx = rctx->fctx;
	resquery_t *query = rctx->query;

	if (ISFORWARDER(query->addrinfo) || !is_lame(fctx, query->rmessage)) {
		return ISC_R_SUCCESS;
	}

	inc_stats(fctx->res, dns_resstatscounter_lame);
	log_lame(fctx, query->addrinfo);
	rctx->broken_server = DNS_R_LAME;
	rctx->next_server = true;
	FCTXTRACE("lame server");
	rctx_done(rctx, result);

	return ISC_R_COMPLETE;
}

/***
 *** Resolver Methods
 ***/
static void
dns_resolver__destroy(dns_resolver_t *res) {
	alternate_t *a = NULL;

	REQUIRE(!atomic_load_acquire(&res->priming));
	REQUIRE(res->primefetch == NULL);

	RTRACE("destroy");

	res->magic = 0;

	dns_nametree_detach(&res->algorithms);
	dns_nametree_detach(&res->digests);

	if (res->queryoutrttstats != NULL) {
		isc_histomulti_detach(&res->queryoutrttstats);
	}
	if (res->queryinrttstats != NULL) {
		isc_histomulti_detach(&res->queryinrttstats);
	}
	if (res->querystats != NULL) {
		isc_statsmulti_detach(&res->querystats);
	}
	if (res->stats != NULL) {
		isc_stats_detach(&res->stats);
	}

	isc_mutex_destroy(&res->primelock);
	isc_mutex_destroy(&res->lock);

	RUNTIME_CHECK(cds_lfht_destroy(res->fctxs_ht, NULL) == 0);

	INSIST(isc_hashmap_count(res->counters) == 0);
	isc_hashmap_destroy(&res->counters);
	isc_rwlock_destroy(&res->counters_lock);

	isc_tlsctx_cache_detach(&res->tlsctx_cache);

	if (res->dispatches4 != NULL) {
		dns_dispatchset_destroy(&res->dispatches4);
	}
	if (res->dispatches6 != NULL) {
		dns_dispatchset_destroy(&res->dispatches6);
	}
	while ((a = ISC_LIST_HEAD(res->alternates)) != NULL) {
		ISC_LIST_UNLINK(res->alternates, a, link);
		if (!a->isaddress) {
			dns_name_free(&a->_u._n.name, res->mctx);
		}
		isc_mem_put(res->mctx, a, sizeof(*a));
	}

	dns_view_weakdetach(&res->view);

	for (size_t i = 0; i < res->nloops; i++) {
		dns_message_destroypools(&res->namepools[i], &res->rdspools[i]);
	}
	isc_mem_cput(res->mctx, res->rdspools, res->nloops,
		     sizeof(res->rdspools[0]));
	isc_mem_cput(res->mctx, res->namepools, res->nloops,
		     sizeof(res->namepools[0]));

	isc_mem_putanddetach(&res->mctx, res, sizeof(*res));
}

static void
spillattimer_countdown(void *arg) {
	dns_resolver_t *res = (dns_resolver_t *)arg;
	unsigned int spillat = 0;

	REQUIRE(VALID_RESOLVER(res));

	if (atomic_load(&res->exiting)) {
		isc_timer_destroy(&res->spillattimer);
		return;
	}

	LOCK(&res->lock);
	INSIST(!atomic_load_acquire(&res->exiting));
	if (res->spillat > res->spillatmin) {
		spillat = --res->spillat;
	}
	if (res->spillat <= res->spillatmin) {
		isc_timer_destroy(&res->spillattimer);
	}
	UNLOCK(&res->lock);
	if (spillat > 0) {
		isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
			      ISC_LOG_NOTICE,
			      "clients-per-query decreased to %u", spillat);
	}
}

isc_result_t
dns_resolver_create(dns_view_t *view, unsigned int options,
		    isc_tlsctx_cache_t *tlsctx_cache,
		    dns_dispatch_t *dispatchv4, dns_dispatch_t *dispatchv6,
		    dns_resolver_t **resp) {
	dns_resolver_t *res = NULL;

	/*
	 * Create a resolver.
	 */

	REQUIRE(DNS_VIEW_VALID(view));
	REQUIRE(resp != NULL && *resp == NULL);
	REQUIRE(tlsctx_cache != NULL);
	REQUIRE(dispatchv4 != NULL || dispatchv6 != NULL);

	res = isc_mem_get(view->mctx, sizeof(*res));
	*res = (dns_resolver_t){
		.rdclass = view->rdclass,
		.options = options,
		.spillatmin = 10,
		.spillat = 10,
		.spillatmax = 100,
		.retryinterval = 800,
		.nonbackofftries = 3,
		.query_timeout = DEFAULT_QUERY_TIMEOUT,
		.maxdepth = DEFAULT_RECURSION_DEPTH,
		.maxqueries = DEFAULT_MAX_QUERIES,
		.alternates = ISC_LIST_INITIALIZER,
		.nloops = isc_loopmgr_nloops(),
		.maxvalidations = DEFAULT_MAX_VALIDATIONS,
		.maxvalidationfails = DEFAULT_MAX_VALIDATION_FAILURES,
	};

	RTRACE("create");

	dns_view_weakattach(view, &res->view);
	isc_mem_attach(view->mctx, &res->mctx);

	res->quotaresp[dns_quotatype_zone] = DNS_R_DROP;
	res->quotaresp[dns_quotatype_server] = DNS_R_SERVFAIL;

#if DNS_RESOLVER_TRACE
	fprintf(stderr, "dns_resolver__init:%s:%s:%d:%p->references = 1\n",
		__func__, __FILE__, __LINE__, res);
#endif
	isc_refcount_init(&res->references, 1);

	res->fctxs_ht =
		cds_lfht_new(RES_DOMAIN_HASH_SIZE, RES_DOMAIN_HASH_SIZE, 0,
			     CDS_LFHT_AUTO_RESIZE | CDS_LFHT_ACCOUNTING, NULL);
	RUNTIME_CHECK(res->fctxs_ht != NULL);

	isc_hashmap_create(view->mctx, RES_DOMAIN_HASH_BITS, &res->counters);
	isc_rwlock_init(&res->counters_lock);

	if (dispatchv4 != NULL) {
		dns_dispatchset_create(res->mctx, dispatchv4, &res->dispatches4,
				       res->nloops);
	}

	if (dispatchv6 != NULL) {
		dns_dispatchset_create(res->mctx, dispatchv6, &res->dispatches6,
				       res->nloops);
	}

	isc_tlsctx_cache_attach(tlsctx_cache, &res->tlsctx_cache);

	isc_mutex_init(&res->lock);
	isc_mutex_init(&res->primelock);

	dns_nametree_create(res->mctx, DNS_NAMETREE_BITS, "algorithms",
			    &res->algorithms);
	dns_nametree_create(res->mctx, DNS_NAMETREE_BITS, "ds-digests",
			    &res->digests);

	res->namepools = isc_mem_cget(res->mctx, res->nloops,
				      sizeof(res->namepools[0]));
	res->rdspools = isc_mem_cget(res->mctx, res->nloops,
				     sizeof(res->rdspools[0]));
	for (size_t i = 0; i < res->nloops; i++) {
		isc_loop_t *loop = isc_loop_get(i);
		isc_mem_t *pool_mctx = isc_loop_getmctx(loop);

		dns_message_createpools(pool_mctx, &res->namepools[i],
					&res->rdspools[i]);
	}

	res->magic = RES_MAGIC;

	*resp = res;

	return ISC_R_SUCCESS;
}

static void
prime_done(void *arg) {
	dns_fetchresponse_t *resp = (dns_fetchresponse_t *)arg;
	dns_resolver_t *res = resp->arg;
	dns_fetch_t *fetch = NULL;

	REQUIRE(VALID_RESOLVER(res));

	int level = (resp->result == ISC_R_SUCCESS) ? ISC_LOG_DEBUG(1)
						    : ISC_LOG_NOTICE;
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, level,
		      "resolver priming query complete: %s",
		      isc_result_totext(resp->result));

	LOCK(&res->primelock);
	fetch = res->primefetch;
	res->primefetch = NULL;
	UNLOCK(&res->primelock);

	atomic_compare_exchange_enforced(&res->priming, &(bool){ true }, false);

	if (resp->node != NULL) {
		dns_db_detachnode(&resp->node);
	}
	if (resp->cache != NULL) {
		dns_db_detach(&resp->cache);
	}
	dns_rdataset_cleanup(resp->rdataset);
	INSIST(resp->sigrdataset == NULL);

	isc_mem_put(res->mctx, resp->rdataset, sizeof(*resp->rdataset));
	dns_resolver_freefresp(&resp);
	dns_resolver_destroyfetch(&fetch);
}

void
dns_resolver_prime(dns_resolver_t *res) {
	bool want_priming = false;
	isc_result_t result;

	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(res->frozen);

	RTRACE("dns_resolver_prime");

	if (!atomic_load_acquire(&res->exiting)) {
		want_priming = atomic_compare_exchange_strong_acq_rel(
			&res->priming, &(bool){ false }, true);
	}

	if (want_priming) {
		/*
		 * To avoid any possible recursive locking problems, we
		 * start the priming fetch like any other fetch, and
		 * holding no resolver locks.  No one else will try to
		 * start it because we're the ones who set res->priming
		 * to true. Any other callers of dns_resolver_prime()
		 * while we're running will see that res->priming is
		 * already true and do nothing.
		 */
		RTRACE("priming");

		dns_rdataset_t *rdataset = isc_mem_get(res->mctx,
						       sizeof(*rdataset));
		dns_rdataset_init(rdataset);

		LOCK(&res->primelock);
		result = dns_resolver_createfetch(
			res, dns_rootname, dns_rdatatype_ns, NULL, NULL, NULL,
			NULL, 0, NULL,
			DNS_FETCHOPT_NOFORWARD | DNS_FETCHOPT_PRIMING, 0, NULL,
			NULL, NULL, isc_loop(), prime_done, res, NULL, rdataset,
			NULL, &res->primefetch);
		UNLOCK(&res->primelock);

		if (result != ISC_R_SUCCESS) {
			isc_mem_put(res->mctx, rdataset, sizeof(*rdataset));
			atomic_compare_exchange_enforced(
				&res->priming, &(bool){ true }, false);
		}
		inc_stats(res, dns_resstatscounter_priming);
	}
}

void
dns_resolver_freeze(dns_resolver_t *res) {
	/*
	 * Freeze resolver.
	 */

	REQUIRE(VALID_RESOLVER(res));

	res->frozen = true;
}

void
dns_resolver_shutdown(dns_resolver_t *res) {
	bool is_false = false;

	REQUIRE(VALID_RESOLVER(res));

	RTRACE("shutdown");

	if (atomic_compare_exchange_strong(&res->exiting, &is_false, true)) {
		RTRACE("exiting");

		fetchctx_t *fctx = NULL;
		struct cds_lfht_iter iter;
		cds_lfht_for_each_entry(res->fctxs_ht, &iter, fctx, ht_node) {
			fetchctx_ref(fctx);
			isc_async_run(fctx->loop, fctx_shutdown, fctx);
		}

		LOCK(&res->lock);
		if (res->spillattimer != NULL) {
			isc_timer_async_destroy(&res->spillattimer);
		}
		UNLOCK(&res->lock);
	}
}

#if DNS_RESOLVER_TRACE
ISC_REFCOUNT_TRACE_IMPL(dns_resolver, dns_resolver__destroy);
#else
ISC_REFCOUNT_IMPL(dns_resolver, dns_resolver__destroy);
#endif

static void
log_fetch(const dns_name_t *name, dns_rdatatype_t type) {
	char namebuf[DNS_NAME_FORMATSIZE];
	char typebuf[DNS_RDATATYPE_FORMATSIZE];
	int level = ISC_LOG_DEBUG(1);

	/*
	 * If there's no chance of logging it, don't render (format) the
	 * name and RDATA type (further below), and return early.
	 */
	if (!isc_log_wouldlog(level)) {
		return;
	}

	dns_name_format(name, namebuf, sizeof(namebuf));
	dns_rdatatype_format(type, typebuf, sizeof(typebuf));

	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER, level,
		      "fetch: %s/%s", namebuf, typebuf);
}

/*
 * Apply the QNAME minimization limits to 'fctx->qmin_labels'.  This needs
 * to be done every time 'fctx->qmin_labels' is advanced, no matter whether
 * the previous name was queried for or skipped.
 */
static void
fctx_limit_qmin_labels(fetchctx_t *fctx, unsigned int nlabels) {
	if (fctx->ip6arpaskip) {
		/*
		 * For ip6.arpa we want to skip some of the labels, with
		 * boundaries at /16, /32, /48, /56, /64 and /128
		 * In 'label count' terms that's equal to
		 *    7    11   15   17   19      35
		 * We fix fctx->qmin_labels to point to the nearest
		 * boundary
		 */
		if (fctx->qmin_labels < 7) {
			fctx->qmin_labels = 7;
		} else if (fctx->qmin_labels < 11) {
			fctx->qmin_labels = 11;
		} else if (fctx->qmin_labels < 15) {
			fctx->qmin_labels = 15;
		} else if (fctx->qmin_labels < 17) {
			fctx->qmin_labels = 17;
		} else if (fctx->qmin_labels < 19) {
			fctx->qmin_labels = 19;
		} else if (fctx->qmin_labels < 35) {
			fctx->qmin_labels = 35;
		} else {
			fctx->qmin_labels = nlabels;
		}
	} else if (fctx->qmin_labels > DNS_QMIN_MAXLABELS) {
		/*
		 * This is too much and might use too much CPU cycles/DB
		 * lookups. Disable qminimization.
		 */
		fctx->qmin_labels = DNS_NAME_MAXLABELS;
	}
}

static void
fctx_minimize_qname(fetchctx_t *fctx) {
	isc_result_t result;
	unsigned int dlabels, nlabels;
	dns_name_t name;

	REQUIRE(VALID_FCTX(fctx));

	dns_name_init(&name);

	dlabels = dns_name_countlabels(fctx->qmin.dcname);
	nlabels = dns_name_countlabels(fctx->name);

	if (dlabels > fctx->qmin_labels) {
		fctx->qmin_labels = dlabels + 1;
	} else {
		fctx->qmin_labels++;
	}

	fctx_limit_qmin_labels(fctx, nlabels);

	if (fctx->qmin_labels <= nlabels) {
		dns_rdataset_t rdataset;
		dns_fixedname_t fixed;
		dns_name_t *fname = dns_fixedname_initname(&fixed);
		dns_rdataset_init(&rdataset);
		do {
			/*
			 * We want to query for qmin_labels from fctx->name.
			 */
			dns_name_split(fctx->name, fctx->qmin_labels, NULL,
				       &name);
			/*
			 * Look to see if we have anything cached about NS
			 * RRsets at this name and if so skip this name and
			 * try with an additional label prepended.
			 */
			result = dns_db_find(fctx->cache, &name, NULL,
					     dns_rdatatype_ns, 0, 0, fname,
					     &rdataset, NULL);
			dns_rdataset_cleanup(&rdataset);
			switch (result) {
			case ISC_R_SUCCESS:
			case DNS_R_CNAME:
			case DNS_R_DNAME:
			case DNS_R_NCACHENXDOMAIN:
			case DNS_R_NCACHENXRRSET:
				fctx->qmin_labels++;

				/*
				 * The QNAME minimization limit must be
				 * recalculated for every label, including after
				 * a database lookup response of cached
				 * empty non-terminals (and not only
				 * after network queries). Otherwise, an
				 * attacker could query very long names that
				 * trigger orders of magnitude more database
				 * lookups, consuming far more CPU.
				 */
				fctx_limit_qmin_labels(fctx, nlabels);
				continue;
			default:
				break;
			}
			break;
		} while (fctx->qmin_labels < nlabels);
	}

	if (fctx->qmin_labels < nlabels) {
		dns_name_copy(&name, fctx->qmin.name);
		fctx->qmintype = dns_rdatatype_ns;
		fctx->minimized = true;
	} else {
		/* Minimization is done, we'll ask for whole qname */
		dns_name_copy(fctx->name, fctx->qmin.name);
		fctx->qmintype = fctx->type;
		fctx->minimized = false;
	}

	char domainbuf[DNS_NAME_FORMATSIZE];
	dns_name_format(fctx->qmin.name, domainbuf, sizeof(domainbuf));
	isc_log_write(DNS_LOGCATEGORY_RESOLVER, DNS_LOGMODULE_RESOLVER,
		      ISC_LOG_DEBUG(5),
		      "QNAME minimization - %s minimized, qmintype %d "
		      "qminname %s - fctx->qmin_labels/nlabels=%u/%u",
		      fctx->minimized ? "" : "not", fctx->qmintype, domainbuf,
		      fctx->qmin_labels, nlabels);
}

static isc_result_t
get_attached_fctx(dns_resolver_t *res, isc_loop_t *loop, const dns_name_t *name,
		  dns_rdatatype_t type, const dns_name_t *domain,
		  dns_delegset_t *delegset, const isc_sockaddr_t *client,
		  const dns_ecs_t *ecs, unsigned int options,
		  unsigned int depth, isc_counter_t *qc, isc_counter_t *gqc,
		  fetchctx_t *parent, fetchctx_t **fctxp, bool *new_fctx) {
	isc_result_t result;
	fetchctx_t key = {
		.name = UNCONST(name),
		.options = options,
		.type = type,
		.ecs = *ecs,
	};
	fetchctx_t *fctx = NULL;
	uint32_t hashval = fctx_hash(&key);

	rcu_read_lock();

	struct cds_lfht_iter iter;
	cds_lfht_lookup(res->fctxs_ht, hashval, fctx_match, &key, &iter);

	fctx = cds_lfht_entry(cds_lfht_iter_get_node(&iter), fetchctx_t,
			      ht_node);

	if (fctx == NULL) {
	create:
		result = fctx_create(res, loop, name, type, domain, delegset,
				     client, ecs, options, depth, qc, gqc,
				     parent, &fctx);
		if (result != ISC_R_SUCCESS) {
			rcu_read_unlock();
			return result;
		}

		LOCK(&fctx->lock);

		struct cds_lfht_node *ht_node =
			cds_lfht_add_unique(res->fctxs_ht, hashval, fctx_match,
					    &key, &fctx->ht_node);

		if (ht_node == &fctx->ht_node) {
			/* Success */
			*new_fctx = true;
		} else {
			UNLOCK(&fctx->lock);
			/*
			 * The fctx_done() tries to acquire the fctxs_lock.
			 * Destroy the newly created fetchctx directly.
			 */
			fctx->state = fetchstate_done;
			isc_timer_destroy(&fctx->timer);

			fetchctx_detach(&fctx);
			fctx = caa_container_of(ht_node, fetchctx_t, ht_node);
			LOCK(&fctx->lock);
		}
	} else {
		LOCK(&fctx->lock);
	}

	if (!fetchctx_ref_unless_zero(fctx)) {
		UNLOCK(&fctx->lock);
		fctx = NULL;
		goto create;
	}

	if (cds_lfht_is_node_deleted(&fctx->ht_node)) {
		UNLOCK(&fctx->lock);
		fetchctx_detach(&fctx);
		goto create;
	}

	if (SHUTTINGDOWN(fctx)) {
		/* The fctx will get deleted either here or in fctx__done() */
		cds_lfht_del(res->fctxs_ht, &fctx->ht_node);

		/*
		 * This is the single place where fctx might get
		 * accesses from a different thread, so we need to
		 * double check whether fctxs is done (or cloned) and
		 * help with the release if the fctx has been cloned.
		 */
		UNLOCK(&fctx->lock);
		fetchctx_detach(&fctx);
		goto create;
	}

	/*
	 * The function returns a locked fetch context,
	 */
	*fctxp = fctx;

	rcu_read_unlock();

	return ISC_R_SUCCESS;
}

static bool
is_samedomain(const dns_name_t *domain1, const dns_name_t *domain2) {
	if (domain1 == NULL && domain2 == NULL) {
		return true;
	}

	if (domain1 == NULL || domain2 == NULL) {
		return false;
	}

	return !dns_name_compare(domain1, domain2);
}

static bool
waiting_for_fetch(const fetchctx_t *parent, const fetchctx_t *cur) {
	for (const fetchctx_t *fctx = parent; fctx != NULL; fctx = fctx->parent)
	{
		if (cur->type == fctx->type &&
		    !dns_name_compare(cur->name, fctx->name) &&
		    is_samedomain(cur->domain, fctx->domain))
		{
			return true;
		}
	}
	return false;
}

isc_result_t
dns_resolver_createfetch(dns_resolver_t *res, const dns_name_t *name,
			 dns_rdatatype_t type, const dns_name_t *domain,
			 dns_delegset_t *delegset, dns_forwarders_t *forwarders,
			 const isc_sockaddr_t *client, dns_messageid_t id,
			 const dns_ecs_t *client_ecs, unsigned int options,
			 unsigned int depth, isc_counter_t *qc,
			 isc_counter_t *gqc, fetchctx_t *parent,
			 isc_loop_t *loop, isc_job_cb cb, void *arg,
			 dns_edectx_t *edectx, dns_rdataset_t *rdataset,
			 dns_rdataset_t *sigrdataset, dns_fetch_t **fetchp) {
	dns_fetch_t *fetch = NULL;
	fetchctx_t *fctx = NULL;
	isc_result_t result = ISC_R_SUCCESS;
	bool new_fctx = false;
	unsigned int count = 0;
	unsigned int spillat;
	unsigned int spillatmin;
	isc_mem_t *mctx = isc_loop_getmctx(loop);
	dns_ecs_t ecs;

	UNUSED(forwarders);

	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(res->frozen);
	REQUIRE(client_ecs == NULL || ecs_valid(client_ecs));

	if (dns_rdatatype_issig(type)) {
		return DNS_R_FORMERR;
	}
	if (dns_rdatatype_ismeta(type)) {
		return DNS_R_REFUSED;
	}

	if (domain != NULL) {
		REQUIRE(DNS_DELEGSET_VALID(delegset));
	} else {
		REQUIRE(delegset == NULL);
	}
	REQUIRE(forwarders == NULL);
	REQUIRE(!dns_rdataset_isassociated(rdataset));
	REQUIRE(sigrdataset == NULL || !dns_rdataset_isassociated(sigrdataset));
	REQUIRE(fetchp != NULL && *fetchp == NULL);

	if (atomic_load_acquire(&res->exiting)) {
		return ISC_R_SHUTTINGDOWN;
	}

	log_fetch(name, type);

	/*
	 * A fetch for a child of another fetch gets the options of its
	 * parent; the client subnet comes from the argument only.
	 */
	options &= ~(DNS_FETCHOPT_SENDECS | DNS_FETCHOPT_ECSPRIVATE);
	dns_ecs_init(&ecs);
	if (client_ecs != NULL) {
		if (dns_ecszones_name_allowed(res->view->ecszones, name, NULL,
					      NULL) &&
		    dns_ecs_type_allowed(res->view->ecstypes, type))
		{
			options |= DNS_FETCHOPT_SENDECS;
		} else if (client_ecs->source == 0) {
			options |= DNS_FETCHOPT_ECSPRIVATE;
		}
		if ((options &
		     (DNS_FETCHOPT_SENDECS | DNS_FETCHOPT_ECSPRIVATE)) != 0)
		{
			ecs = *client_ecs;
			ecs.scope = 0xff;
			if (ecs.source == 0) {
				dns_ecs_setnoaddress(&ecs);
			}
		}
	}

	fetch = isc_mem_get(mctx, sizeof(*fetch));
	*fetch = (dns_fetch_t){ 0 };

	dns_resolver_attach(res, &fetch->res);
	isc_mem_attach(mctx, &fetch->mctx);

	if ((options & DNS_FETCHOPT_UNSHARED) == 0) {
		/*
		 * We don't save the unshared fetch context to a bucket because
		 * we also would never match it again.
		 */

		LOCK(&res->lock);
		spillat = res->spillat;
		spillatmin = res->spillatmin;
		UNLOCK(&res->lock);

		result = get_attached_fctx(
			res, loop, name, type, domain, delegset, client, &ecs,
			options, depth, qc, gqc, parent, &fctx, &new_fctx);
		if (result != ISC_R_SUCCESS) {
			goto fail;
		}

		/* On success, the fctx is locked in get_attached_fctx() */
		INSIST(!SHUTTINGDOWN(fctx));

		/* Is this a duplicate? */
		if (client != NULL) {
			ISC_LIST_FOREACH(fctx->resps, resp, link) {
				if (resp->client != NULL && resp->id == id &&
				    isc_sockaddr_equal(resp->client, client))
				{
					result = DNS_R_DUPLICATE;
					goto unlock;
				}

				count++;
			}
		}
		if (count >= spillatmin && spillatmin != 0) {
			if (count >= spillat) {
				fctx->spilled = true;
			}
			if (fctx->spilled) {
				inc_stats(res, dns_resstatscounter_clientquota);
				fctx->dropped++;
				result = DNS_R_DROP;
				goto unlock;
			}
		}
	} else {
		result = fctx_create(res, loop, name, type, domain, delegset,
				     client, &ecs, options, depth, qc, gqc,
				     parent, &fctx);
		if (result != ISC_R_SUCCESS) {
			goto fail;
		}
		new_fctx = true;
	}

	RUNTIME_CHECK(fctx != NULL);

	/*
	 * This fetch loop detection enable to guard against loop scenarios
	 * where the DNSSEC is involved. See
	 * `4d307ac67a0e3f9831c9a4e66ac481e2f9ceebb5`. This is a complementary
	 * detection with the ADB lookup loop detection (in `findname()`).
	 */
	if (!new_fctx && waiting_for_fetch(parent, fctx)) {
		if (isc_log_wouldlog(ISC_LOG_INFO)) {
			char namebuf[DNS_NAME_FORMATSIZE + 1];
			char typebuf[DNS_RDATATYPE_FORMATSIZE];
			char domainbuf[DNS_NAME_FORMATSIZE + 1] = { 0 };

			dns_name_format(name, namebuf, sizeof(namebuf));
			dns_rdatatype_format(type, typebuf, sizeof(typebuf));
			if (domain != NULL) {
				dns_name_format(domain, domainbuf,
						sizeof(domainbuf));
			}

			isc_log_write(DNS_LOGCATEGORY_RESOLVER,
				      DNS_LOGMODULE_RESOLVER, ISC_LOG_DEBUG(2),
				      "fetch loop detected resolving '%s/%s "
				      "(in '%s'?)",
				      namebuf, typebuf, domainbuf);
		}

		result = DNS_R_LOOPDETECTED;
		goto unlock;
	}

	if (fctx->depth > depth) {
		fctx->depth = depth;
	}

	fctx->allowed++;

	fctx_join(fctx, loop, client, id, cb, arg, edectx, rdataset,
		  sigrdataset, fetch);

	if (new_fctx) {
		fetchctx_ref(fctx);
		isc_async_run(fctx->loop, fctx_start, fctx);
	}

unlock:
	if ((options & DNS_FETCHOPT_UNSHARED) == 0) {
		UNLOCK(&fctx->lock);
		fetchctx_unref(fctx);
	}

fail:
	if (result != ISC_R_SUCCESS) {
		dns_resolver_detach(&fetch->res);
		isc_mem_putanddetach(&fetch->mctx, fetch, sizeof(*fetch));
		return result;
	}

	FTRACE("created");
	*fetchp = fetch;

	return ISC_R_SUCCESS;
}

void
dns_resolver_cancelfetch(dns_fetch_t *fetch) {
	fetchctx_t *fctx = NULL;
	bool last_fetch = false;

	REQUIRE(DNS_FETCH_VALID(fetch));
	fctx = fetch->private;
	REQUIRE(VALID_FCTX(fctx));

	FTRACE("cancelfetch");

	LOCK(&fctx->lock);

	/*
	 * Find the completion event associated with this fetch (as opposed
	 * to those for other fetches that have joined the same fctx) and run
	 * the callback asynchronously with a ISC_R_CANCELED result.
	 */
	if (fctx->state != fetchstate_done) {
		ISC_LIST_FOREACH(fctx->resps, resp, link) {
			if (resp->fetch == fetch) {
				resp->result = ISC_R_CANCELED;
				ISC_LIST_UNLINK(fctx->resps, resp, link);
				isc_async_run(resp->loop, resp->cb, resp);
				break;
			}
		}
	}

	if (ISC_LIST_EMPTY(fctx->resps)) {
		last_fetch = true;
	}
	UNLOCK(&fctx->lock);

	if (last_fetch) {
		fetchctx_ref(fctx);
		isc_async_run(fctx->loop, fctx_shutdown, fctx);
	}
}

void
dns_resolver_destroyfetch(dns_fetch_t **fetchp) {
	dns_fetch_t *fetch = NULL;
	dns_resolver_t *res = NULL;
	fetchctx_t *fctx = NULL;

	REQUIRE(fetchp != NULL);
	fetch = *fetchp;
	*fetchp = NULL;
	REQUIRE(DNS_FETCH_VALID(fetch));
	fctx = fetch->private;
	REQUIRE(VALID_FCTX(fctx));
	res = fetch->res;

	FTRACE("destroyfetch");

	fetch->magic = 0;

	LOCK(&fctx->lock);
	/*
	 * Sanity check: the caller should have gotten its event before
	 * trying to destroy the fetch.
	 */
	if (!SHUTTINGDOWN(fctx)) {
		ISC_LIST_FOREACH(fctx->resps, resp, link) {
			RUNTIME_CHECK(resp->fetch != fetch);
		}
	}
	UNLOCK(&fctx->lock);

	isc_mem_putanddetach(&fetch->mctx, fetch, sizeof(*fetch));

	fetchctx_detach(&fctx);
	dns_resolver_detach(&res);
}

void
dns_resolver_logfetch(dns_fetch_t *fetch, isc_logcategory_t category,
		      isc_logmodule_t module, int level, bool duplicateok) {
	fetchctx_t *fctx = NULL;

	REQUIRE(DNS_FETCH_VALID(fetch));
	fctx = fetch->private;
	REQUIRE(VALID_FCTX(fctx));

	LOCK(&fctx->lock);

	if (!fctx->logged || duplicateok) {
		char domainbuf[DNS_NAME_FORMATSIZE];
		dns_name_format(fctx->domain, domainbuf, sizeof(domainbuf));
		isc_log_write(category, module, level,
			      "fetch completed for %s in "
			      "%" PRIu64 "."
			      "%06" PRIu64 ": %s/%s "
			      "[domain:%s,referral:%u,restart:%u,qrysent:%u,"
			      "timeout:%u,lame:%u,quota:%u,neterr:%u,"
			      "badresp:%u,adberr:%u,findfail:%u,valfail:%u]",
			      fctx->info, fctx->duration / US_PER_SEC,
			      fctx->duration % US_PER_SEC,
			      isc_result_totext(fctx->result),
			      isc_result_totext(fctx->vresult), domainbuf,
			      fctx->referrals, fctx->restarts, fctx->querysent,
			      fctx->timeouts, fctx->lamecount, fctx->quotacount,
			      fctx->neterr, fctx->badresp, fctx->adberr,
			      fctx->findfail, fctx->valfail);
		fctx->logged = true;
	}

	UNLOCK(&fctx->lock);
}

dns_dispatch_t *
dns_resolver_dispatchv4(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));
	return dns_dispatchset_get(resolver->dispatches4);
}

dns_dispatch_t *
dns_resolver_dispatchv6(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));
	return dns_dispatchset_get(resolver->dispatches6);
}

void
dns_resolver_addalternate(dns_resolver_t *res, const isc_sockaddr_t *alt,
			  const dns_name_t *name, in_port_t port) {
	alternate_t *a;

	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(!res->frozen);
	REQUIRE((alt == NULL) ^ (name == NULL));

	a = isc_mem_get(res->mctx, sizeof(*a));
	if (alt != NULL) {
		a->isaddress = true;
		a->_u.addr = *alt;
	} else {
		a->isaddress = false;
		a->_u._n.port = port;
		dns_name_init(&a->_u._n.name);
		dns_name_dup(name, res->mctx, &a->_u._n.name);
	}
	ISC_LINK_INIT(a, link);
	ISC_LIST_APPEND(res->alternates, a, link);
}

isc_result_t
dns_resolver_disable_algorithm(dns_resolver_t *resolver, const dns_name_t *name,
			       unsigned int alg) {
	REQUIRE(VALID_RESOLVER(resolver));

	if (alg >= DST_MAX_ALGS) {
		return ISC_R_RANGE;
	}

	return dns_nametree_add(resolver->algorithms, name, alg);
}

isc_result_t
dns_resolver_disable_ds_digest(dns_resolver_t *resolver, const dns_name_t *name,
			       unsigned int digest_type) {
	REQUIRE(VALID_RESOLVER(resolver));

	if (digest_type > 255) {
		return ISC_R_RANGE;
	}

	return dns_nametree_add(resolver->digests, name, digest_type);
}

bool
dns_resolver_algorithm_supported(dns_resolver_t *resolver,
				 const dns_name_t *name, unsigned int alg,
				 unsigned char *private, size_t len) {
	REQUIRE(VALID_RESOLVER(resolver));

	/*
	 * Reject non DNSSEC code points (includes appropriated code points).
	 */
	if (!dst_dnssec_algorithm(alg)) {
		return false;
	}

	/*
	 * Look up the DST algorithm identifier for private-OID
	 * and private-DNS keys.
	 */
	if (private != NULL) {
		alg = dst_algorithm_fromdata(alg, private, len);
		if (alg == 0) {
			return false;
		}
	}

	if (dns_nametree_covered(resolver->algorithms, name, NULL, alg)) {
		return false;
	}

	return dst_algorithm_supported(alg);
}

bool
dns_resolver_ds_digest_supported(dns_resolver_t *resolver,
				 const dns_name_t *name,
				 unsigned int digest_type) {
	REQUIRE(VALID_RESOLVER(resolver));

	if (dns_nametree_covered(resolver->digests, name, NULL, digest_type)) {
		return false;
	}

	return dst_ds_digest_supported(digest_type);
}

void
dns_resolver_getclientsperquery(dns_resolver_t *resolver, uint32_t *cur,
				uint32_t *min, uint32_t *max) {
	REQUIRE(VALID_RESOLVER(resolver));

	LOCK(&resolver->lock);
	SET_IF_NOT_NULL(cur, resolver->spillat);
	SET_IF_NOT_NULL(min, resolver->spillatmin);
	SET_IF_NOT_NULL(max, resolver->spillatmax);
	UNLOCK(&resolver->lock);
}

void
dns_resolver_setclientsperquery(dns_resolver_t *resolver, uint32_t min,
				uint32_t max) {
	REQUIRE(VALID_RESOLVER(resolver));

	LOCK(&resolver->lock);
	resolver->spillatmin = resolver->spillat = min;
	resolver->spillatmax = max;
	UNLOCK(&resolver->lock);
}

void
dns_resolver_setfetchesperzone(dns_resolver_t *resolver, uint32_t clients) {
	REQUIRE(VALID_RESOLVER(resolver));

	atomic_store_release(&resolver->zspill, clients);
}

uint32_t
dns_resolver_getfetchesperzone(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));

	return atomic_load_relaxed(&resolver->zspill);
}

bool
dns_resolver_getzeronosoattl(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));

	return resolver->zero_no_soa_ttl;
}

void
dns_resolver_setzeronosoattl(dns_resolver_t *resolver, bool state) {
	REQUIRE(VALID_RESOLVER(resolver));

	resolver->zero_no_soa_ttl = state;
}

unsigned int
dns_resolver_getoptions(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));

	return resolver->options;
}

unsigned int
dns_resolver_gettimeout(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));

	return resolver->query_timeout;
}

void
dns_resolver_settimeout(dns_resolver_t *resolver, unsigned int timeout) {
	REQUIRE(VALID_RESOLVER(resolver));

	if (timeout < MINIMUM_QUERY_TIMEOUT) {
		timeout *= 1000;
	}

	if (timeout == 0) {
		timeout = DEFAULT_QUERY_TIMEOUT;
	}
	if (timeout > MAXIMUM_QUERY_TIMEOUT) {
		timeout = MAXIMUM_QUERY_TIMEOUT;
	}
	if (timeout < MINIMUM_QUERY_TIMEOUT) {
		timeout = MINIMUM_QUERY_TIMEOUT;
	}

	resolver->query_timeout = timeout;
}

void
dns_resolver_setmaxvalidations(dns_resolver_t *resolver, uint32_t max) {
	REQUIRE(VALID_RESOLVER(resolver));
	atomic_store(&resolver->maxvalidations, max);
}

void
dns_resolver_setmaxvalidationfails(dns_resolver_t *resolver, uint32_t max) {
	REQUIRE(VALID_RESOLVER(resolver));
	atomic_store(&resolver->maxvalidationfails, max);
}

void
dns_resolver_setmaxdepth(dns_resolver_t *resolver, unsigned int maxdepth) {
	REQUIRE(VALID_RESOLVER(resolver));
	resolver->maxdepth = maxdepth;
}

unsigned int
dns_resolver_getmaxdepth(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));
	return resolver->maxdepth;
}

void
dns_resolver_setmaxqueries(dns_resolver_t *resolver, unsigned int queries) {
	REQUIRE(VALID_RESOLVER(resolver));
	resolver->maxqueries = queries;
}

unsigned int
dns_resolver_getmaxqueries(dns_resolver_t *resolver) {
	REQUIRE(VALID_RESOLVER(resolver));
	return resolver->maxqueries;
}

void
dns_resolver_dumpfetches(dns_resolver_t *res, isc_statsformat_t format,
			 FILE *fp) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(fp != NULL);
	REQUIRE(format == isc_statsformat_file);

	LOCK(&res->lock);
	fprintf(fp, "clients-per-query: %u/%u/%u\n", res->spillatmin,
		res->spillat, res->spillatmax);
	UNLOCK(&res->lock);

	rcu_read_lock();

	fetchctx_t *fctx = NULL;
	struct cds_lfht_iter iter;
	cds_lfht_for_each_entry(res->fctxs_ht, &iter, fctx, ht_node) {
		char typebuf[DNS_RDATATYPE_FORMATSIZE];
		char timebuf[1024];
		unsigned int resp_count = 0, query_count = 0;

		LOCK(&fctx->lock);
		dns_name_print(fctx->name, fp);

		isc_time_formatISO8601ms(&fctx->start, timebuf,
					 sizeof(timebuf));

		dns_rdatatype_format(fctx->type, typebuf, sizeof(typebuf));

		fprintf(fp, "/%s (%s), 0x%x: started %s, ", typebuf,
			fctx->state == fetchstate_done ? "done" : "active",
			fctx->options, timebuf);

		ISC_LIST_FOREACH(fctx->resps, resp, link) {
			resp_count++;
		}

		ISC_LIST_FOREACH(fctx->queries, query, link) {
			query_count++;
		}

		if (isc_timer_running(fctx->timer)) {
			strlcpy(timebuf, "expires ", sizeof(timebuf));
			isc_time_formatISO8601ms(&fctx->expires, timebuf + 8,
						 sizeof(timebuf) - 8);
		} else {
			strlcpy(timebuf, "not running", sizeof(timebuf));
		}

		fprintf(fp,
			"fetches: %u active (%" PRIuFAST32
			" allowed, %" PRIuFAST32
			" dropped%s), queries: %u, timer %s\n",
			resp_count, fctx->allowed, fctx->dropped,
			fctx->spilled ? ", spilled" : "", query_count, timebuf);

		UNLOCK(&fctx->lock);
	}

	rcu_read_unlock();
}

isc_result_t
dns_resolver_dumpquota(dns_resolver_t *res, isc_buffer_t *buf) {
	isc_result_t result;
	isc_hashmap_iter_t *it = NULL;
	uint_fast32_t spill;

	REQUIRE(VALID_RESOLVER(res));

	spill = atomic_load_acquire(&res->zspill);
	if (spill == 0) {
		return ISC_R_SUCCESS;
	}

	RWLOCK(&res->counters_lock, isc_rwlocktype_read);
	isc_hashmap_iter_create(res->counters, &it);
	for (result = isc_hashmap_iter_first(it); result == ISC_R_SUCCESS;
	     result = isc_hashmap_iter_next(it))
	{
		fctxcount_t *counter = NULL;
		uint_fast32_t count, dropped, allowed;
		char nb[DNS_NAME_FORMATSIZE];
		char text[DNS_NAME_FORMATSIZE + BUFSIZ];

		isc_hashmap_iter_current(it, (void **)&counter);

		LOCK(&counter->lock);
		count = counter->count;
		dropped = counter->dropped;
		allowed = counter->allowed;
		UNLOCK(&counter->lock);

		if (count < spill) {
			continue;
		}

		dns_name_format(counter->domain, nb, sizeof(nb));
		snprintf(text, sizeof(text),
			 "\n- %s: %" PRIuFAST32 " active (allowed %" PRIuFAST32
			 " spilled %" PRIuFAST32 ")",
			 nb, count, allowed, dropped);

		CHECK(isc_buffer_reserve(buf, strlen(text)));
		isc_buffer_putstr(buf, text);
	}
	if (result == ISC_R_NOMORE) {
		result = ISC_R_SUCCESS;
	}

cleanup:
	isc_hashmap_iter_destroy(&it);
	RWUNLOCK(&res->counters_lock, isc_rwlocktype_read);
	return result;
}

void
dns_resolver_setquotaresponse(dns_resolver_t *resolver, dns_quotatype_t which,
			      isc_result_t resp) {
	REQUIRE(VALID_RESOLVER(resolver));
	REQUIRE(which == dns_quotatype_zone || which == dns_quotatype_server);
	REQUIRE(resp == DNS_R_DROP || resp == DNS_R_SERVFAIL);

	resolver->quotaresp[which] = resp;
}

isc_result_t
dns_resolver_getquotaresponse(dns_resolver_t *resolver, dns_quotatype_t which) {
	REQUIRE(VALID_RESOLVER(resolver));
	REQUIRE(which == dns_quotatype_zone || which == dns_quotatype_server);

	return resolver->quotaresp[which];
}

void
dns_resolver_setstats(dns_resolver_t *res, isc_stats_t *stats) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(res->stats == NULL);

	isc_stats_attach(stats, &res->stats);

	/* initialize the bucket "counter"; it's a static value */
	set_stats(res, dns_resstatscounter_buckets, isc_loopmgr_nloops());
}

void
dns_resolver_getstats(dns_resolver_t *res, isc_stats_t **statsp) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(statsp != NULL && *statsp == NULL);

	if (res->stats != NULL) {
		isc_stats_attach(res->stats, statsp);
	}
}

void
dns_resolver_incstats(dns_resolver_t *res, isc_statscounter_t counter) {
	REQUIRE(VALID_RESOLVER(res));

	isc_stats_increment(res->stats, counter);
}

void
dns_resolver_setquerystats(dns_resolver_t *res, isc_statsmulti_t *stats) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(res->querystats == NULL);

	isc_statsmulti_attach(stats, &res->querystats);
}

void
dns_resolver_getquerystats(dns_resolver_t *res, isc_statsmulti_t **statsp) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(statsp != NULL && *statsp == NULL);

	if (res->querystats != NULL) {
		isc_statsmulti_attach(res->querystats, statsp);
	}
}

void
dns_resolver_setqueryrttstats(dns_resolver_t *res, isc_histomulti_t *hmin,
			      isc_histomulti_t *hmout) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(res->queryinrttstats == NULL);
	REQUIRE(res->queryoutrttstats == NULL);

	isc_histomulti_attach(hmin, &res->queryinrttstats);
	isc_histomulti_attach(hmout, &res->queryoutrttstats);
}

void
dns_resolver_getqueryrttstats(dns_resolver_t *res, isc_histomulti_t **hmpin,
			      isc_histomulti_t **hmpout) {
	REQUIRE(VALID_RESOLVER(res));
	REQUIRE(hmpin == NULL || *hmpin == NULL);
	REQUIRE(hmpout == NULL || *hmpout == NULL);

	if (hmpin != NULL && res->queryinrttstats != NULL) {
		isc_histomulti_attach(res->queryinrttstats, hmpin);
	}
	if (hmpout != NULL && res->queryoutrttstats != NULL) {
		isc_histomulti_attach(res->queryoutrttstats, hmpout);
	}
}

void
dns_resolver_freefresp(dns_fetchresponse_t **frespp) {
	REQUIRE(frespp != NULL);

	if (*frespp == NULL) {
		return;
	}

	dns_fetchresponse_t *fresp = *frespp;
	*frespp = NULL;

	isc_mem_putanddetach(&fresp->mctx, fresp, sizeof(*fresp));
}
