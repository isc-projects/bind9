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

#include <string.h>

#include <isc/buffer.h>
#include <isc/hash.h>
#include <isc/mem.h>
#include <isc/netaddr.h>
#include <isc/util.h>

#include <dns/ecs.h>
#include <dns/nsec.h>
#include <dns/qp.h>
#include <dns/rdata.h>
#include <dns/rdatatype.h>
#include <dns/result.h>
#include <dns/types.h>

typedef struct {
	isc_mem_t *mctx;
	isc_refcount_t references;
	dns_name_t name;
	bool active;
	uint8_t bits4;
	uint8_t bits6;
} ecsset_t;

struct dns_ecszones {
	isc_mem_t *mctx;
	dns_qpmulti_t *table;
};

static void
qp_attach(void *uctx, void *pval, uint32_t ival);
static void
qp_detach(void *uctx, void *pval, uint32_t ival);
static size_t
qp_makekey(dns_qpkey_t key, void *uctx, void *pval, uint32_t ival);
static void
qp_triename(void *uctx, char *buf, size_t size);

ISC_REFCOUNT_DECL(ecsset);

static dns_qpmethods_t qpmethods = {
	qp_attach,
	qp_detach,
	qp_makekey,
	qp_triename,
};

void
dns_ecs_init(dns_ecs_t *ecs) {
	isc_netaddr_unspec(&ecs->addr);
	ecs->source = 0;
	ecs->scope = 0xff;
}

void
dns_ecs_setnoaddress(dns_ecs_t *ecs) {
	REQUIRE(ecs != NULL);

	isc_netaddr_any(&ecs->addr);
	ecs->source = 0;
	ecs->scope = 0xff;
}

bool
dns_ecs_noaddress(const dns_ecs_t *ecs) {
	REQUIRE(ecs != NULL);

	return ecs->source == 0 && ecs->addr.family != AF_UNSPEC;
}

bool
dns_ecs_equals(const dns_ecs_t *ecs1, const dns_ecs_t *ecs2) {
	const unsigned char *addr1, *addr2;
	uint8_t mask;
	size_t alen;

	REQUIRE(ecs1 != NULL && ecs2 != NULL);

	if (ecs1->source != ecs2->source ||
	    ecs1->addr.family != ecs2->addr.family)
	{
		return false;
	}

	alen = (ecs1->source + 7) / 8;
	if (alen == 0) {
		return true;
	}

	switch (ecs1->addr.family) {
	case AF_INET:
		INSIST(alen <= 4);
		addr1 = (const unsigned char *)&ecs1->addr.type.in;
		addr2 = (const unsigned char *)&ecs2->addr.type.in;
		break;
	case AF_INET6:
		INSIST(alen <= 16);
		addr1 = (const unsigned char *)&ecs1->addr.type.in6;
		addr2 = (const unsigned char *)&ecs2->addr.type.in6;
		break;
	default:
		UNREACHABLE();
	}

	/*
	 * Compare all octets except the final octet of the address
	 * prefix.
	 */
	if (alen > 1 && memcmp(addr1, addr2, alen - 1) != 0) {
		return false;
	}

	/*
	 * It should not be necessary to mask the final octet; all
	 * bits past the source prefix length are supposed to be 0.
	 * However, it seems prudent not to omit them from the
	 * comparison anyway.
	 */
	mask = (~0U << (8 - (ecs1->source % 8))) & 0xff;
	if (mask == 0) {
		mask = 0xff;
	}

	if ((addr1[alen - 1] & mask) != (addr2[alen - 1] & mask)) {
		return false;
	}

	return true;
}

void
dns_ecs_hash(const dns_ecs_t *ecs, isc_hash32_t *hash) {
	REQUIRE(ecs != NULL && hash != NULL);

	const unsigned char *addr = NULL;
	unsigned char prefix[16];
	uint8_t mask;
	size_t alen = (ecs->source + 7) / 8;

	isc_hash32_hash(hash, &ecs->source, sizeof(ecs->source), true);
	isc_hash32_hash(hash, &ecs->addr.family, sizeof(ecs->addr.family),
			true);

	if (alen == 0) {
		return;
	}

	switch (ecs->addr.family) {
	case AF_INET:
		INSIST(alen <= 4);
		addr = (const unsigned char *)&ecs->addr.type.in;
		break;
	case AF_INET6:
		INSIST(alen <= 16);
		addr = (const unsigned char *)&ecs->addr.type.in6;
		break;
	default:
		UNREACHABLE();
	}

	/*
	 * dns_ecs_equals() ignores the bits after the source prefix, so
	 * they must not change the hash value.
	 */
	memmove(prefix, addr, alen);
	mask = (~0U << (8 - (ecs->source % 8))) & 0xff;
	if (mask != 0) {
		prefix[alen - 1] &= mask;
	}

	isc_hash32_hash(hash, prefix, alen, true);
}

bool
dns_ecs_type_allowed(isc_buffer_t *ecstypes, dns_rdatatype_t type) {
	REQUIRE(ecstypes != NULL);

	unsigned char *typebits = isc_buffer_base(ecstypes);
	unsigned int buflen = isc_buffer_usedlength(ecstypes);

	switch (type) {
	/* These types should never be sent ECS-tagged queries. */
	case dns_rdatatype_ns:
		return false;

	/*
	 * Always allow CNAME and DNAME, since they may be returned along
	 * with other types which are allowed.
	 */
	case dns_rdatatype_cname:
	case dns_rdatatype_dname:
		return true;

	/* These types should never be sent ECS-tagged queries. */
	case dns_rdatatype_soa:
	case dns_rdatatype_ds:
	case dns_rdatatype_nsec:
	case dns_rdatatype_dnskey:
	case dns_rdatatype_nsec3:
	case dns_rdatatype_nsec3param:
		return false;

	default:
		break;
	}

	return dns_nsec_typeinmap(typebits, buflen, type, true);
}

static void
ecsset_destroy(ecsset_t *ecsset) {
	dns_name_free(&ecsset->name, ecsset->mctx);
	isc_mem_putanddetach(&ecsset->mctx, ecsset, sizeof(*ecsset));
}

ISC_REFCOUNT_IMPL(ecsset, ecsset_destroy);

void
dns_ecszones_create(isc_mem_t *mctx, dns_ecszones_t **edp) {
	REQUIRE(mctx != NULL);
	REQUIRE(edp != NULL && *edp == NULL);

	dns_ecszones_t *ed = isc_mem_get(mctx, sizeof(*ed));
	*ed = (dns_ecszones_t){
		.mctx = mctx,
	};

	dns_qpmulti_create(mctx, &qpmethods, ed, &ed->table);
	*edp = ed;
}

void
dns_ecszones_free(dns_ecszones_t **ecszonesp) {
	REQUIRE(ecszonesp != NULL && *ecszonesp != NULL);

	dns_ecszones_t *ed = *ecszonesp;
	isc_mem_t *mctx = ed->mctx;

	dns_qpmulti_destroy(&ed->table);
	isc_mem_put(mctx, ed, sizeof(*ed));
	*ecszonesp = NULL;
}

isc_result_t
dns_ecszones_setdomain(dns_ecszones_t *ecszones, const dns_name_t *name,
		       bool negated, uint8_t bits4, uint8_t bits6) {
	REQUIRE(ecszones != NULL);
	REQUIRE(name != NULL);

	isc_result_t result;
	ecsset_t *ecsset = NULL;
	dns_qp_t *qp = NULL;

	if (bits4 > ECS_MAX_V4_SCOPE || bits6 > ECS_MAX_V6_SCOPE) {
		return ISC_R_RANGE;
	}

	dns_qpmulti_write(ecszones->table, &qp);

	ecsset = isc_mem_get(ecszones->mctx, sizeof(ecsset_t));
	*ecsset = (ecsset_t){
		.references = ISC_REFCOUNT_INITIALIZER(1),
		.name = DNS_NAME_INITEMPTY,
		.active = !negated,
		.bits4 = bits4,
		.bits6 = bits6,
	};
	isc_mem_attach(ecszones->mctx, &ecsset->mctx);
	dns_name_dup(name, ecsset->mctx, &ecsset->name);
	result = dns_qp_insert(qp, ecsset, 0);
	ecsset_detach(&ecsset);

	dns_qp_compact(qp, DNS_QPGC_MAYBE);
	dns_qpmulti_commit(ecszones->table, &qp);
	return result;
}

bool
dns_ecszones_name_allowed(dns_ecszones_t *ecszones, const dns_name_t *name,
			  uint8_t *bits4, uint8_t *bits6) {
	isc_result_t result;
	ecsset_t *ecsset = NULL;
	dns_qpread_t qpr;
	dns_qpchain_t chain;
	bool active = false;

	if (ecszones == NULL) {
		return false;
	}

	dns_qpmulti_query(ecszones->table, &qpr);
	result = dns_qp_lookup(&qpr, name, DNS_DBNAMESPACE_NORMAL, NULL, &chain,
			       (void **)&ecsset, NULL);
	if (result != ISC_R_SUCCESS && result != DNS_R_PARTIALMATCH) {
		goto done;
	}

	active = ecsset->active;
	if (active) {
		uint8_t min4 = ecsset->bits4, min6 = ecsset->bits6;
		unsigned int len = dns_qpchain_length(&chain);

		/*
		 * A domain does not get a longer prefix than a domain
		 * above it.
		 */
		for (unsigned int i = 0; i < len; i++) {
			ecsset_t *above = NULL;

			dns_qpchain_node(&chain, i, (void **)&above, NULL);
			if (above->active) {
				min4 = ISC_MIN(min4, above->bits4);
				min6 = ISC_MIN(min6, above->bits6);
			}
		}

		SET_IF_NOT_NULL(bits4, min4);
		SET_IF_NOT_NULL(bits6, min6);
	}

done:
	dns_qpread_destroy(ecszones->table, &qpr);
	return active;
}

void
dns_ecs_format(const dns_ecs_t *ecs, char *buf, size_t size) {
	size_t len;
	char *p;

	REQUIRE(ecs != NULL);
	REQUIRE(buf != NULL);
	REQUIRE(size >= DNS_ECS_FORMATSIZE);

	isc_netaddr_format(&ecs->addr, buf, size);
	len = strlen(buf);
	p = buf + len;
	snprintf(p, size - len, "/%d/%d", ecs->source,
		 ecs->scope == 0xff ? 0 : ecs->scope);
}

void
dns_ecs_formatfordump(const dns_ecs_t *ecs, char *buf, size_t size) {
	REQUIRE(ecs != NULL);
	REQUIRE(buf != NULL);
	REQUIRE(size >= DNS_ECS_FORMATSIZE);

	size_t len;
	char *p;

	isc_netaddr_format(&ecs->addr, buf, size);
	len = strlen(buf);
	p = buf + len;

	if (ecs->scope > ecs->source) {
		snprintf(p, size - len, "/%d/%d", ecs->source, ecs->scope);
	} else {
		snprintf(p, size - len, "/%d", ecs->source);
	}
}

bool
dns_ecs_isv4mappedprefix(const dns_ecs_t *ecs) {
	if ((ecs->source >= 96) && isc_netaddr_isv4mapped(&ecs->addr)) {
		return true;
	}

	return false;
}

static void
qp_attach(void *uctx ISC_ATTR_UNUSED, void *pval,
	  uint32_t ival ISC_ATTR_UNUSED) {
	ecsset_t *ecsset = pval;
	ecsset_ref(ecsset);
}

static void
qp_detach(void *uctx ISC_ATTR_UNUSED, void *pval,
	  uint32_t ival ISC_ATTR_UNUSED) {
	ecsset_t *ecsset = pval;
	ecsset_detach(&ecsset);
}

static size_t
qp_makekey(dns_qpkey_t key, void *uctx ISC_ATTR_UNUSED, void *pval,
	   uint32_t ival ISC_ATTR_UNUSED) {
	ecsset_t *ecsset = pval;
	return dns_qpkey_fromname(key, &ecsset->name, DNS_DBNAMESPACE_NORMAL);
}

static void
qp_triename(void *uctx ISC_ATTR_UNUSED, char *buf, size_t size) {
	snprintf(buf, size, "ecs-zones");
}
