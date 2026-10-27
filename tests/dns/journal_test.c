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

#include <isc/file.h>
#include <isc/lib.h>
#include <isc/result.h>
#include <isc/util.h>

#include <dns/diff.h>
#include <dns/journal.h>
#include <dns/lib.h>

#include <tests/dns.h>

/*
 * Build the diff for one journal transaction stepping the SOA serial from
 * 'from' to 'to' and adding one TXT record that names the transaction.
 */
static void
make_diff(dns_diff_t *diff, uint32_t from, uint32_t to) {
	char soa_old[128], soa_new[128], txt[32];
	zonechange_t changes[4] = {
		{ DNS_DIFFOP_DEL, "example.", 3600, "SOA", soa_old },
		{ DNS_DIFFOP_ADD, "example.", 3600, "SOA", soa_new },
		{ DNS_DIFFOP_ADD, "a.example.", 300, "TXT", txt },
		{ 0, NULL, 0, NULL, NULL },
	};

	snprintf(soa_old, sizeof(soa_old),
		 "ns.example. hostmaster.example. %" PRIu32 " 1 2 3 4", from);
	snprintf(soa_new, sizeof(soa_new),
		 "ns.example. hostmaster.example. %" PRIu32 " 1 2 3 4", to);
	snprintf(txt, sizeof(txt), "\"txn-%" PRIu32 "\"", to);

	assert_int_equal(dns_test_difffromchanges(diff, changes, false),
			 ISC_R_SUCCESS);
}

static void
make_journal(char *name, size_t len) {
	FILE *f = NULL;

	strlcpy(name, "journalXXXXXX", len);
	assert_int_equal(isc_file_openunique(name, &f), ISC_R_SUCCESS);
	fclose(f);
	/* The journal code creates the file itself. */
	unlink(name);
}

static void
read_file(const char *name, unsigned char **datap, size_t *lenp) {
	FILE *f = NULL;
	off_t size;
	size_t len, n;

	assert_int_equal(isc_file_getsize(name, &size), ISC_R_SUCCESS);
	assert_true(size > 0);
	len = (size_t)size;

	*datap = malloc(len);
	assert_non_null(*datap);

	f = fopen(name, "rb");
	assert_non_null(f);
	n = fread(*datap, 1, len, f);
	fclose(f);
	assert_int_equal(n, len);

	*lenp = len;
}

/*
 * Write one transaction and commit it with dns_journal_commit_nosync().
 * The diff from make_diff() is already in journal order.
 */
static void
write_nosync(dns_journal_t *j, dns_diff_t *diff) {
	assert_int_equal(dns_journal_begin_transaction(j), ISC_R_SUCCESS);
	assert_int_equal(dns_journal_writediff(j, diff), ISC_R_SUCCESS);
	assert_int_equal(dns_journal_commit_nosync(j), ISC_R_SUCCESS);
}

/*
 * Write 'n' transactions starting at serial 'first'; with 'sync' false each
 * transaction is committed with dns_journal_commit_nosync() and one
 * dns_journal_sync() follows.
 */
static void
write_transactions(const char *name, uint32_t first, unsigned int n,
		   bool sync) {
	dns_journal_t *j = NULL;

	assert_int_equal(
		dns_journal_open(isc_g_mctx, name, DNS_JOURNAL_CREATE, &j),
		ISC_R_SUCCESS);
	for (unsigned int i = 0; i < n; i++) {
		dns_diff_t diff;

		dns_diff_init(isc_g_mctx, &diff);
		make_diff(&diff, first + i, first + i + 1);
		if (sync) {
			assert_int_equal(
				dns_journal_write_transaction(j, &diff),
				ISC_R_SUCCESS);
		} else {
			write_nosync(j, &diff);
		}
		dns_diff_clear(&diff);
	}
	if (!sync) {
		assert_int_equal(dns_journal_sync(j), ISC_R_SUCCESS);
	}
	dns_journal_destroy(&j);
}

static void
check_serials(const char *name, uint32_t first, uint32_t last) {
	dns_journal_t *j = NULL;

	assert_int_equal(
		dns_journal_open(isc_g_mctx, name, DNS_JOURNAL_READ, &j),
		ISC_R_SUCCESS);
	assert_int_equal(dns_journal_first_serial(j), first);
	assert_int_equal(dns_journal_last_serial(j), last);
	assert_int_equal(dns_journal_iter_init(j, first, last, NULL),
			 ISC_R_SUCCESS);
	dns_journal_destroy(&j);
}

/*
 * A batch of deferred commits followed by one sync produces a journal
 * byte-identical to the same transactions committed one by one.
 */
ISC_RUN_TEST_IMPL(journal_commit_nosync_identical) {
	char synced[32], batched[32];
	unsigned char *d1 = NULL, *d2 = NULL;
	size_t l1 = 0, l2 = 0;

	make_journal(synced, sizeof(synced));
	make_journal(batched, sizeof(batched));

	write_transactions(synced, 1, 5, true);
	write_transactions(batched, 1, 5, false);

	read_file(synced, &d1, &l1);
	read_file(batched, &d2, &l2);
	assert_int_equal(l1, l2);
	assert_memory_equal(d1, d2, l1);
	free(d1);
	free(d2);

	check_serials(synced, 1, 6);
	check_serials(batched, 1, 6);

	/* Another batch on top of an existing journal. */
	write_transactions(synced, 6, 3, true);
	write_transactions(batched, 6, 3, false);
	read_file(synced, &d1, &l1);
	read_file(batched, &d2, &l2);
	assert_int_equal(l1, l2);
	assert_memory_equal(d1, d2, l1);
	free(d1);
	free(d2);

	check_serials(batched, 1, 9);

	unlink(synced);
	unlink(batched);
}

/*
 * Transactions committed without sync and never synced are not part of
 * the journal: the on-disk header still points at the previous end, the
 * journal stays readable, and the next transaction overwrites them.
 */
ISC_RUN_TEST_IMPL(journal_destroy_unsynced) {
	char name[32];
	dns_journal_t *j = NULL;
	dns_diff_t diff;
	unsigned char *before = NULL, *after = NULL;
	size_t lbefore = 0, lafter = 0;

	make_journal(name, sizeof(name));
	write_transactions(name, 1, 2, true);
	check_serials(name, 1, 3);
	read_file(name, &before, &lbefore);

	/* Two deferred transactions, dropped without a sync. */
	assert_int_equal(
		dns_journal_open(isc_g_mctx, name, DNS_JOURNAL_WRITE, &j),
		ISC_R_SUCCESS);
	dns_diff_init(isc_g_mctx, &diff);
	make_diff(&diff, 3, 4);
	write_nosync(j, &diff);
	dns_diff_clear(&diff);
	make_diff(&diff, 4, 5);
	write_nosync(j, &diff);
	dns_diff_clear(&diff);
	dns_journal_destroy(&j);

	/* The header was not updated, so the journal still ends at 3. */
	check_serials(name, 1, 3);

	/* A new synced transaction lands where the dropped ones were. */
	write_transactions(name, 3, 1, true);
	check_serials(name, 1, 4);

	/*
	 * Everything the header references is what it would have been
	 * without the detour; the file is only longer, because the journal
	 * never truncates, and what lies past the end is never read.
	 */
	{
		char clean[32];
		unsigned char *d = NULL;
		size_t l = 0;

		make_journal(clean, sizeof(clean));
		write_transactions(clean, 1, 3, true);
		read_file(clean, &d, &l);
		read_file(name, &after, &lafter);
		assert_true(lafter >= l);
		assert_memory_equal(d, after, l);
		free(d);
		free(after);
		unlink(clean);
	}

	free(before);
	unlink(name);
}

/*
 * dns_journal_sync() with nothing pending is a no-op, and a plain
 * dns_journal_commit() after deferred commits syncs them too.
 */
ISC_RUN_TEST_IMPL(journal_sync_mixed) {
	char name[32];
	dns_journal_t *j = NULL;
	dns_diff_t diff;

	make_journal(name, sizeof(name));

	assert_int_equal(
		dns_journal_open(isc_g_mctx, name, DNS_JOURNAL_CREATE, &j),
		ISC_R_SUCCESS);
	assert_int_equal(dns_journal_sync(j), ISC_R_SUCCESS);

	dns_diff_init(isc_g_mctx, &diff);
	make_diff(&diff, 1, 2);
	write_nosync(j, &diff);
	dns_diff_clear(&diff);
	make_diff(&diff, 2, 3);
	assert_int_equal(dns_journal_write_transaction(j, &diff),
			 ISC_R_SUCCESS);
	dns_diff_clear(&diff);
	assert_int_equal(dns_journal_sync(j), ISC_R_SUCCESS);
	dns_journal_destroy(&j);

	check_serials(name, 1, 3);
	unlink(name);
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(journal_commit_nosync_identical)
ISC_TEST_ENTRY(journal_destroy_unsynced)
ISC_TEST_ENTRY(journal_sync_mixed)
ISC_TEST_LIST_END

ISC_TEST_MAIN
