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
#include <stdio.h>
#include <stdlib.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/lib.h>
#include <isc/netaddr.h>

#include <dns/byaddr.h>
#include <dns/name.h>

#include <tests/isc.h>

ISC_RUN_TEST_IMPL(byaddr_parseptrname) {
	struct {
		const char *ptrname;
		const char *address;
	} tests[] = {
		{ "1.0.168.192.in-addr.arpa.", "192.168.0.1" },
		{ "ab.0.168.192.in-addr.arpa.", NULL },
		{ "abcd.0.168.192.in-addr.arpa.", NULL },
		{ "1111.0.168.192.in-addr.arpa.", NULL },
		{ "1.0.168.192.in-addr.arp.", NULL },
		{ "4.1.999.4.in-addr.arpa.", NULL },
		{ "e.f.a.c.3.2.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0."
		  "0.1.2.e.f.ip6.arpa.",
		  "fe21::1111:4567:cafe:123:cafe" },
		{ "e.f.a.c.3.g.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0."
		  "0.1.2.e.f.ip6.arpa.",
		  NULL },
		{ "e.f.a.c.3.ee.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0."
		  "0.1.2.e.f.ip6.arpa.",
		  NULL },
		{ "e.f.a.c.3.2.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0."
		  "0.1.2.e.f.ip6.arp.",
		  NULL },
		{ "a::z.ip6.arpa.", NULL },
		{ "ed.f.a.c.3.2.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0."
		  "0.1.2.e.f.ip6.arpa.",
		  NULL },
		{ "1.0. . "
		  ".0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."
		  "ip6.arpa.",
		  NULL },
	};

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		int result;
		char bdata[128];
		isc_buffer_t b;
		isc_netaddr_t addr;
		dns_name_t name;

		isc_buffer_init(&b, bdata, sizeof(bdata));
		dns_name_init(&name);
		dns_name_setbuffer(&name, &b);
		dns_name_fromstring(&name, tests[i].ptrname, NULL, 0, NULL);

		result = dns_byaddr_parseptrname(&name, &addr);

		if (tests[i].address) {
			assert_int_equal(result, ISC_R_SUCCESS);
		} else {
			assert_int_not_equal(result, ISC_R_SUCCESS);
		}

		dns_name_invalidate(&name);
		isc_buffer_clear(&b);
		isc_netaddr_totext(&addr, &b);
		isc_buffer_putuint8(&b, 0);

		if (tests[i].address) {
			result = strcmp(tests[i].address, b.base);
			assert_int_equal(result, 0);
		}
	}
}

ISC_RUN_TEST_IMPL(byaddr_parseptrname_partial) {
	struct {
		const char *ptrname;
		bool partial;
	} tests[] = {
		{ "04.23.5.in-addr.arpa.", false },
		{ "00.23.5.in-addr.arpa.", false },
		{ "000.23.5.in-addr.arpa.", false },
		{ "001.23.5.in-addr.arpa.", false },
		{ "0.168.192.in-addr.arpa.", true },
		{ "0.168.255.in-addr.arpa.", true },
		{ "0.168.256.in-addr.arpa.", false },
		{ "192.in-addr.arpa.", true },
		{ "0.168.192.inn-addr.arpa.", false },
		{ "0.168.192.in-addr.", false },
		{ "e.f.ip6.arpa.", true },
		{ "e.f.ip6.", false },
		{ "e.f.ip6.arpaa.", false },
		{ "g.f.ip6.arpa.", false },
		{ "a.c.d.c.ip6.arpa.", true },
		/* Empty prefixes */
		{ "in-addr.arpa.", true },
		{ "ip6.arpa.", true },
		/* Case insensitivity */
		{ "0.168.192.IN-ADDR.ARPA.", true },
		{ "E.F.IP6.ARPA.", true },
		/* IPv4 octet boundaries */
		{ "255.in-addr.arpa.", true },
		{ "256.in-addr.arpa.", false },
		{ "25a.in-addr.arpa.", false },
		{ "a.168.192.in-addr.arpa.", false },
		{ "1234.168.192.in-addr.arpa.", false },
		/* IPv4 names with too many labels */
		{ "5.4.3.2.1.in-addr.arpa.", false },
		/* IPv4 name with as many labels as a full IPv6 name */
		{ "1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1."
		  "1.1.in-addr.arpa.",
		  false },
		/* IPv6 prefixes with as many labels as a full IPv4 name */
		{ "4.3.2.1.ip6.arpa.", true },
		{ "a.b.c.g.ip6.arpa.", false },
		{ "a.b.cc.d.ip6.arpa.", false },
		/* IPv6 prefixes around the IPv4 label count */
		{ "c.d.c.ip6.arpa.", true },
		{ "b.a.c.d.c.ip6.arpa.", true },
		/* IPv6 multi-character label */
		{ "ab.f.ip6.arpa.", false },
		/* Longest IPv6 prefix (31 nibbles) */
		{ "f.a.c.3.2.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0.0.1.2.e."
		  "f.ip6.arpa.",
		  true },
		{ "f.a.c.3.2.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0.0.1.2.e."
		  "g.ip6.arpa.",
		  false },
		/* IPv6 name with too many labels (33 nibbles) */
		{ "0.e.f.a.c.3.2.1.0.e.f.a.c.7.6.5.4.1.1.1.1.0.0.0.0.0.0.0.0.1."
		  "2.e.f.ip6.arpa.",
		  false },
	};

	for (size_t i = 0; i < ARRAY_SIZE(tests); i++) {
		int result;
		char bdata[128];
		isc_buffer_t b;
		isc_netaddr_t addr;
		dns_name_t name;

		isc_buffer_init(&b, bdata, sizeof(bdata));
		dns_name_init(&name);
		dns_name_setbuffer(&name, &b);
		dns_name_fromstring(&name, tests[i].ptrname, NULL, 0, NULL);

		result = dns_byaddr_parseptrname(&name, &addr);
		assert_int_equal(result, tests[i].partial ? DNS_R_PARTIALMATCH
							  : ISC_R_FAILURE);

		dns_name_invalidate(&name);
		isc_buffer_clear(&b);
		isc_netaddr_totext(&addr, &b);
		isc_buffer_putuint8(&b, 0);
	}
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(byaddr_parseptrname)
ISC_TEST_ENTRY(byaddr_parseptrname_partial)
ISC_TEST_LIST_END
ISC_TEST_MAIN
