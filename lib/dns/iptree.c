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
#include <string.h>

#include <isc/bit.h>
#include <isc/mem.h>
#include <isc/netaddr.h>
#include <isc/util.h>

#include <dns/ecs.h>
#include <dns/iptree.h>

#define WORD_MASK(b)  ((b) == 0 ? UINT32_MAX : (UINT32_MAX << (32 - (b))))
#define IP_BIT(ip, n) (1 & ((ip)[(n) / 32] >> (31 - ((n) % 32))))
/*
 * In the struct below, IPv4 and IPv6 addresses use a common address
 * prefix representation. IPv6 addresses occupy the entire 128 bits in
 * `address_prefix`. IPv4 addresses have address_prefix[0] set to 0,
 * address_prefix[1] set to 0, address_prefix[2] set to 0x0000ffff and
 * address_prefix[3] set to the IPv4 address prefix bits.
 *
 * Note: Avoid packing gaps between members when updating this struct.
 */
struct dns_iptree_node {
	/** Left and right child pointers */
	dns_iptree_node_t *parent;
	dns_iptree_node_t *child[2];

	/** Pointer to the value for this node (may be NULL) */
	void *data;

	/** Address prefix bits */
	uint32_t address_prefix[4];

	/** Address prefix length */
	uint8_t address_prefix_length;

	/** Scope prefix length (always >= address_prefix_length) */
	uint8_t scope_prefix_length;
};

/**
 * \brief Return the address prefix family of the node.
 */
static unsigned int
get_address_family(const dns_iptree_node_t *node) {
	const uint32_t *address_prefix;

	address_prefix = node->address_prefix;

	return address_prefix[0] == 0x00000000 &&
			       address_prefix[1] == 0x00000000 &&
			       address_prefix[2] == 0x0000ffff
		       ? AF_INET
		       : AF_INET6;
}

/**
 * \brief Create a new IP tree node.
 */
static dns_iptree_node_t *
new_node(isc_mem_t *mctx, const uint32_t *address_prefix,
	 uint8_t address_prefix_length, uint8_t scope_prefix_length) {
	dns_iptree_node_t *node;
	size_t i, words, wlen;

	INSIST(scope_prefix_length >= address_prefix_length);

	node = isc_mem_get(mctx, sizeof(*node));
	*node = (dns_iptree_node_t){
		.address_prefix_length = address_prefix_length,
		.scope_prefix_length = scope_prefix_length,
	};

	words = address_prefix_length / 32;
	wlen = address_prefix_length % 32;
	for (i = 0; i < words; i++) {
		node->address_prefix[i] = address_prefix[i];
	}
	if (wlen != 0) {
		node->address_prefix[i] = address_prefix[i] & WORD_MASK(wlen);
		i++;
	}

	return node;
}

/**
 * \brief Find the first differing bit in two address prefixes.
 */
uint8_t
dns_iptree_common_prefix(const uint32_t *key1, uint8_t prefix1,
			 const uint32_t *key2, uint8_t prefix2) {
	REQUIRE(key1 != NULL);
	REQUIRE(key2 != NULL);

	uint32_t delta;
	uint8_t maxbit = ISC_MIN(prefix1, prefix2);
	uint8_t bit = 0;
	uint8_t i;

	/*
	 * find the first differing words
	 */
	for (i = 0; bit < maxbit; i++, bit += 32) {
		delta = key1[i] ^ key2[i];
		if (delta != 0) {
			bit += stdc_leading_zeros(delta);
			break;
		}
	}
	return ISC_MIN(bit, maxbit);
}

static void
netaddr_to_array(const isc_netaddr_t *search_addr, uint32_t *search_prefix) {
	const unsigned char *addr6;
	uint32_t word;

	switch (search_addr->family) {
	case AF_INET:
		search_prefix[0] = 0x00000000;
		search_prefix[1] = 0x00000000;
		search_prefix[2] = 0x0000ffff;
		search_prefix[3] = ntohl(search_addr->type.in.s_addr);
		break;

	case AF_INET6:
		addr6 = search_addr->type.in6.s6_addr;

		word = (uint32_t)addr6[0] << 24;
		word |= addr6[1] << 16;
		word |= addr6[2] << 8;
		word |= addr6[3];
		search_prefix[0] = word;

		word = (uint32_t)addr6[4] << 24;
		word |= addr6[5] << 16;
		word |= addr6[6] << 8;
		word |= addr6[7];
		search_prefix[1] = word;

		word = (uint32_t)addr6[8] << 24;
		word |= addr6[9] << 16;
		word |= addr6[10] << 8;
		word |= addr6[11];
		search_prefix[2] = word;

		word = (uint32_t)addr6[12] << 24;
		word |= addr6[13] << 16;
		word |= addr6[14] << 8;
		word |= addr6[15];
		search_prefix[3] = word;

		break;

	default:
		UNREACHABLE();
	}
}

static void
array_to_netaddr(const uint32_t *search_prefix, isc_netaddr_t *search_addr) {
	memset(search_addr, 0, sizeof(isc_netaddr_t));

	if (search_prefix[0] == 0x00000000 && search_prefix[1] == 0x00000000 &&
	    search_prefix[2] == 0x0000ffff)
	{
		search_addr->family = AF_INET;

		search_addr->type.in.s_addr = htonl(search_prefix[3]);
	} else {
		unsigned char *addr6;
		uint32_t word;

		search_addr->family = AF_INET6;

		addr6 = search_addr->type.in6.s6_addr;

		word = search_prefix[0];
		addr6[0] = (word >> 24) & 0xff;
		addr6[1] = (word >> 16) & 0xff;
		addr6[2] = (word >> 8) & 0xff;
		addr6[3] = word & 0xff;

		word = search_prefix[1];
		addr6[4] = (word >> 24) & 0xff;
		addr6[5] = (word >> 16) & 0xff;
		addr6[6] = (word >> 8) & 0xff;
		addr6[7] = word & 0xff;

		word = search_prefix[2];
		addr6[8] = (word >> 24) & 0xff;
		addr6[9] = (word >> 16) & 0xff;
		addr6[10] = (word >> 8) & 0xff;
		addr6[11] = word & 0xff;

		word = search_prefix[3];
		addr6[12] = (word >> 24) & 0xff;
		addr6[13] = (word >> 16) & 0xff;
		addr6[14] = (word >> 8) & 0xff;
		addr6[15] = word & 0xff;
	}
}

static isc_result_t
find_or_create(dns_iptree_node_t **root, isc_mem_t *mctx,
	       uint32_t *search_prefix, uint8_t source_prefix_length,
	       uint8_t scope_prefix_length, unsigned int family, bool create,
	       dns_iptree_match_t match_fn, void *match_arg,
	       dns_iptree_node_t **found_node) {
	isc_result_t result = ISC_R_NOTFOUND;
	dns_iptree_node_t *cur = *root;
	dns_iptree_node_t *child = NULL, *parent = NULL;
	dns_iptree_node_t *new_parent = NULL, *sibling = NULL;
	uint8_t diff_bit;
	int child_num, cur_num;
	dns_iptree_node_t *target_node = NULL;
	uint8_t search_prefix_length;

	if (!create) {
		search_prefix_length = source_prefix_length;
		scope_prefix_length = source_prefix_length;
	} else if (scope_prefix_length <= source_prefix_length) {
		/* We search based on the shorter of source/scope */
		search_prefix_length = scope_prefix_length;
	} else {
		search_prefix_length = source_prefix_length;
	}

	for (;;) {
		if (cur == NULL) {
			/*
			 * No child so we cannot go down.  Quit with
			 * whatever we already found or add the target
			 * as a child of the current parent.
			 */
			if (!create) {
				break;
			}
			child = new_node(mctx, search_prefix,
					 search_prefix_length,
					 scope_prefix_length);
			child->parent = parent;
			*root = child;

			target_node = child;
			result = ISC_R_SUCCESS;
			break;
		}

		diff_bit = dns_iptree_common_prefix(
			search_prefix, search_prefix_length,
			cur->address_prefix, cur->address_prefix_length);
		/*
		 * diff_bit <= search_prefix_length and diff_bit <=
		 * cur->address_prefix_length always.  We are finished
		 * searching if we matched all of the search prefix.
		 */
		if (diff_bit == search_prefix_length) {
			if (search_prefix_length == cur->address_prefix_length)
			{
				/*
				 * If create is true and the node has
				 * data, only then return ISC_R_EXISTS.
				 * A node may have been created as a
				 * fork with no data, and we should
				 * not return ISC_R_EXISTS for
				 * such nodes.
				 */
				if (!create) {
					bool use_as_match = true;

					/*
					 * For a caller that matches on the
					 * data, a node without data must not
					 * hide a match with a shorter prefix.
					 */
					if (match_fn != NULL) {
						use_as_match =
							cur->data != NULL &&
							match_fn(&cur->data,
								 match_arg);
					}
					if (use_as_match) {
						target_node = cur;
						result = ISC_R_SUCCESS;
					}
					break;
				}

				if (cur->data != NULL) {
					target_node = cur;
					result = ISC_R_EXISTS;
					break;
				}

				/*
				 * At this node, data is NULL, so the
				 * address prefix corresponding to this
				 * node effectively doesn't exist, so we
				 * can modify scope_prefix_length at
				 * will.
				 */
				cur->scope_prefix_length = scope_prefix_length;
				target_node = cur;
				result = ISC_R_SUCCESS;
				break;
			}

			/*
			 * We know search_prefix_length <
			 * cur->address_prefix_length which means that
			 * the search prefix is shorter than the current
			 * node. Add the target as the current node's
			 * parent.
			 */
			if (!create) {
				break;
			}

			new_parent = new_node(mctx, search_prefix,
					      search_prefix_length,
					      scope_prefix_length);
			new_parent->parent = parent;
			*root = new_parent;
			child_num = IP_BIT(cur->address_prefix,
					   search_prefix_length);
			new_parent->child[child_num] = cur;
			new_parent->child[child_num]->parent = new_parent;
			target_node = new_parent;
			result = ISC_R_SUCCESS;
			break;
		}

		if (diff_bit != cur->address_prefix_length) {
			/*
			 * diff_bit < search_prefix_length and diff_bit <
			 * cur->address_prefix_length, so we failed to match
			 * both the target and the current node.  Insert a fork
			 * of a parent above the current node and add the target
			 * as a sibling of the current node
			 */
			if (!create) {
				break;
			}

			sibling = new_node(mctx, search_prefix,
					   search_prefix_length,
					   scope_prefix_length);
			new_parent = new_node(mctx, search_prefix, diff_bit,
					      diff_bit);
			new_parent->parent = parent;

			*root = new_parent;
			child_num = IP_BIT(search_prefix, diff_bit);
			new_parent->child[child_num] = sibling;
			new_parent->child[child_num]->parent = new_parent;
			new_parent->child[1 - child_num] = cur;
			new_parent->child[1 - child_num]->parent = new_parent;
			target_node = sibling;
			result = ISC_R_SUCCESS;
			break;
		}

		if ((cur->address_prefix_length == cur->scope_prefix_length) &&
		    (cur->data != NULL) &&
		    (family == AF_INET6 || cur->address_prefix_length >= 96))
		{
			bool use_as_match = true;

			if (match_fn != NULL && cur->data != NULL) {
				use_as_match = match_fn(&cur->data, match_arg);
			}
			if (use_as_match) {
				/*
				 * We have a partial match
				 * between of all of the current
				 * node but only part of the
				 * search prefix. Continue
				 * searching for other hits.
				 */
				target_node = cur;
				result = DNS_R_PARTIALMATCH;
			}
		}
		cur_num = IP_BIT(search_prefix, diff_bit);
		root = &cur->child[cur_num];
		parent = cur;
		cur = *root;
	}

	if (result != ISC_R_NOTFOUND) {
		*found_node = target_node;
	}

	return result;
}

isc_result_t
dns_iptree_search(dns_iptree_node_t **root, isc_mem_t *mctx,
		  const isc_netaddr_t *search_addr,
		  uint8_t source_prefix_length, uint8_t scope_prefix_length,
		  bool create, dns_iptree_match_t match_fn, void *match_arg,
		  dns_iptree_node_t **found_node) {
	REQUIRE(root != NULL);
	REQUIRE(mctx != NULL || !create);
	REQUIRE(search_addr != NULL);
	REQUIRE(source_prefix_length > 0);
	REQUIRE((search_addr->family == AF_INET && source_prefix_length <= 32 &&
		 scope_prefix_length <= 32) ||
		(search_addr->family == AF_INET6 &&
		 source_prefix_length <= 128 && scope_prefix_length <= 128));
	REQUIRE(create || scope_prefix_length == 0);
	REQUIRE(!create || (match_fn == NULL && match_arg == NULL));
	REQUIRE(found_node != NULL && *found_node == NULL);

	uint32_t search_prefix[4];
	unsigned int family = search_addr->family;

	netaddr_to_array(search_addr, search_prefix);
	/* IPv4 addresses are represented as mapped IPv6, so offset 96 bits */
	if (search_addr->family == AF_INET) {
		scope_prefix_length += 96;
		source_prefix_length += 96;
	}

	return find_or_create(root, mctx, search_prefix, source_prefix_length,
			      scope_prefix_length, family, create, match_fn,
			      match_arg, found_node);
}

void
dns_iptree_get_data(dns_iptree_node_t *found_node, void **found_data,
		    uint8_t *found_address_prefix_length,
		    uint8_t *found_scope_prefix_length) {
	REQUIRE(found_node != NULL);
	REQUIRE(found_data != NULL && *found_data == NULL);

	unsigned int family = get_address_family(found_node);

	*found_data = &found_node->data;

	SET_IF_NOT_NULL(found_address_prefix_length,
			(family == AF_INET6)
				? found_node->address_prefix_length
				: found_node->address_prefix_length - 96);

	SET_IF_NOT_NULL(found_scope_prefix_length,
			(family == AF_INET6)
				? found_node->scope_prefix_length
				: found_node->scope_prefix_length - 96);
}

void
dns_iptree_set_data(dns_iptree_node_t *node, void *data) {
	REQUIRE(node != NULL);

	node->data = data;
}

void
dns_iptree_set_scope(dns_iptree_node_t *node, uint8_t scope_prefix_length) {
	REQUIRE(node != NULL);

	unsigned int family = get_address_family(node);
	REQUIRE((family == AF_INET && scope_prefix_length <= 32) ||
		(family == AF_INET6 && scope_prefix_length <= 128));

	if (family == AF_INET) {
		scope_prefix_length += 96;
	}

	INSIST(scope_prefix_length >= node->address_prefix_length);

	node->scope_prefix_length = scope_prefix_length;
}

static void
dns__iptree_foreach(dns_iptree_node_t *parent, dns_iptree_node_t *root,
		    dns_iptree_foreach_callback_t callback_fn,
		    void *callback_args) {
	REQUIRE(callback_fn != NULL);

	if (root == NULL) {
		return;
	}

	REQUIRE(parent == root->parent);

	dns__iptree_foreach(root, root->child[0], callback_fn, callback_args);

	if (root->data != NULL) {
		callback_fn(&root->data, callback_args);
	}

	dns__iptree_foreach(root, root->child[1], callback_fn, callback_args);
}

void
dns_iptree_foreach(dns_iptree_node_t *root,
		   dns_iptree_foreach_callback_t callback_fn,
		   void *callback_args) {
	dns__iptree_foreach(NULL, root, callback_fn, callback_args);
}

static void
cleanup_empty_node(dns_iptree_node_t *parent, dns_iptree_node_t **root,
		   isc_mem_t *mctx);

static isc_result_t
dns__iptree_destroy_foreach(dns_iptree_node_t *parent, dns_iptree_node_t **root,
			    isc_mem_t *mctx,
			    dns_iptree_destroy_callback_t destroy_fn,
			    void *destroy_args) {
	REQUIRE(root != NULL);
	REQUIRE(mctx != NULL);
	REQUIRE(destroy_fn != NULL);

	isc_result_t result = ISC_R_SUCCESS;
	dns_iptree_node_t *cur = *root;

	if (cur == NULL) {
		return ISC_R_SUCCESS;
	}

	REQUIRE(parent == cur->parent);

	result = dns__iptree_destroy_foreach(cur, &cur->child[0], mctx,
					     destroy_fn, destroy_args);
	if (result == ISC_R_SUCCESS) {
		result = dns__iptree_destroy_foreach(cur, &cur->child[1], mctx,
						     destroy_fn, destroy_args);
	}

	if (result == ISC_R_SUCCESS && cur->data != NULL) {
		unsigned int family = get_address_family(cur);
		uint8_t address_prefix_length =
			(family == AF_INET6) ? cur->address_prefix_length
					     : cur->address_prefix_length - 96;
		uint8_t scope_prefix_length =
			(family == AF_INET6) ? cur->scope_prefix_length
					     : cur->scope_prefix_length - 96;
		isc_netaddr_t search_addr;

		array_to_netaddr(cur->address_prefix, &search_addr);
		result = destroy_fn(cur, &cur->data, &search_addr,
				    address_prefix_length, scope_prefix_length,
				    destroy_args);
	}

	/* Use the shared cleanup function */
	cleanup_empty_node(parent, root, mctx);

	return result;
}

isc_result_t
dns_iptree_destroy_foreach(dns_iptree_node_t **root, isc_mem_t *mctx,
			   dns_iptree_destroy_callback_t destroy_fn,
			   void *destroy_args) {
	return dns__iptree_destroy_foreach(NULL, root, mctx, destroy_fn,
					   destroy_args);
}

size_t
dns_iptree_get_nodecount(const dns_iptree_node_t *root) {
	size_t count = 0;

	if (root != NULL) {
		count += dns_iptree_get_nodecount(root->child[0]);
		count += dns_iptree_get_nodecount(root->child[1]);
		count++;
	}

	return count;
}

struct dns_iptree_iter {
	isc_mem_t *mctx;
	dns_iptree_node_t *levels[129];
	int current;
};

void
dns_iptree_iter_create(isc_mem_t *mctx, dns_iptree_node_t *root,
		       dns_iptree_iter_t **iterp) {
	REQUIRE(mctx != NULL);
	REQUIRE(iterp != NULL && *iterp == NULL);

	unsigned int i;

	*iterp = isc_mem_get(mctx, sizeof(**iterp));

	(*iterp)->mctx = mctx;
	(*iterp)->levels[0] = root;
	for (i = 1; i < 129; i++) {
		(*iterp)->levels[i] = NULL;
	}

	(*iterp)->current = -1;
}

isc_result_t
dns_iptree_iter_next(dns_iptree_iter_t *iter, void **data, dns_ecs_t *ecs) {
	REQUIRE(iter != NULL);
	REQUIRE(data != NULL && *data == NULL);
	REQUIRE(ecs != NULL);

	dns_iptree_node_t *node;
	isc_result_t result;

	if (iter->current == -1) {
		if (iter->levels[0] == NULL) {
			result = ISC_R_NOMORE;
			goto done;
		}
		iter->current++;
		INSIST(iter->current <= 128);
		node = iter->levels[iter->current];
		goto go_left;
	}

	node = iter->levels[iter->current];

	if (node->child[0] != NULL) {
		node = node->child[0];
		iter->current++;
		INSIST(iter->current <= 128);
		iter->levels[iter->current] = node;
		goto go_left;
	}

	goto go_right;

go_left:
	while ((node->data == NULL) && (node->child[0] != NULL)) {
		node = node->child[0];
		iter->current++;
		INSIST(iter->current <= 128);
		iter->levels[iter->current] = node;
	}
	if (node->data != NULL) {
		*data = node->data;
		array_to_netaddr(node->address_prefix, &ecs->addr);
		ecs->source = node->address_prefix_length;
		ecs->scope = node->scope_prefix_length;
		if (ecs->addr.family == AF_INET) {
			ecs->source -= 96;
			ecs->scope -= 96;
		}

		result = ISC_R_SUCCESS;
		goto done;
	}
go_right:
	if (node->child[1] != NULL) {
		node = node->child[1];
		iter->current++;
		INSIST(iter->current <= 128);
		iter->levels[iter->current] = node;
		goto go_left;
	}
go_parent:
	iter->levels[iter->current] = NULL;
	iter->current--;
	if (iter->current < 0) {
		result = ISC_R_NOMORE;
		goto done;
	}
	if (iter->levels[iter->current]->child[1] == node) {
		node = iter->levels[iter->current];
		goto go_parent;
	}
	node = iter->levels[iter->current];
	goto go_right;

done:
	return result;
}

void
dns_iptree_iter_destroy(dns_iptree_iter_t **iterp) {
	REQUIRE(iterp != NULL && *iterp != NULL);

	isc_mem_t *mctx = (*iterp)->mctx;

	isc_mem_put(mctx, *iterp, sizeof(**iterp));
}

static void
cleanup_empty_node(dns_iptree_node_t *parent, dns_iptree_node_t **root,
		   isc_mem_t *mctx) {
	REQUIRE(root != NULL);
	REQUIRE(mctx != NULL);

	dns_iptree_node_t *node = *root;

	if (node == NULL) {
		return;
	}

	REQUIRE(parent == node->parent);

	if (node->data != NULL) {
		/* Node still has data, keep it */
		return;
	}

	if (node->child[0] != NULL && node->child[1] != NULL) {
		/* If it has two children, keep it */
		return;
	}

	if (node->child[0] == NULL && node->child[1] == NULL) {
		/* No children - free the node */
		*root = NULL;
		isc_mem_put(mctx, node, sizeof(*node));
	} else if (node->child[0] == NULL) {
		/* Only right child - promote it */
		*root = node->child[1];
		node->child[1]->parent = parent;
		isc_mem_put(mctx, node, sizeof(*node));
	} else if (node->child[1] == NULL) {
		/* Only left child - promote it */
		*root = node->child[0];
		node->child[0]->parent = parent;
		isc_mem_put(mctx, node, sizeof(*node));
	}
}

void
dns_iptree_cleanupnode(dns_iptree_node_t **root, dns_iptree_node_t *node,
		       isc_mem_t *mctx) {
	REQUIRE(root != NULL && *root != NULL);
	REQUIRE(mctx != NULL);
	REQUIRE(node != NULL);

	dns_iptree_node_t *cur = node;
	dns_iptree_node_t *parent = NULL;
	dns_iptree_node_t **childp = NULL;

	while (cur != NULL && cur->data == NULL) {
		parent = cur->parent;

		if (parent == NULL) {
			/* Handle root node cleanup */
			INSIST(*root == cur);
			cleanup_empty_node(parent, root, mctx);
			break;
		} else if (parent->child[0] == cur) {
			childp = &parent->child[0];
		} else if (parent->child[1] == cur) {
			childp = &parent->child[1];
		} else {
			UNREACHABLE();
		}

		/* Try to clean up the current node */
		cleanup_empty_node(parent, childp, mctx);

		if (*childp == cur) {
			/* Node still exists (has data or two children) */
			break;
		}

		cur = parent;
	}
}
