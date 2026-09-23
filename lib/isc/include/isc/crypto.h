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

/*! \file isc/crypto.h */

#include <stddef.h>
#include <stdint.h>

#include <isc/md.h>
#include <isc/region.h>
#include <isc/types.h>

#define ISC_CRYPTO_AEAD_MAX_KEY_LENGTH	 32
#define ISC_CRYPTO_AEAD_MAX_NONCE_LENGTH 12
#define ISC_CRYPTO_AEAD_MAX_TAG_LENGTH	 16

/**
 * \brief
 * Context to an AEAD cipher.
 *
 * \warning Do not rely on the fact that this typedef is a `EVP_CIPHER_CTX`.
 * It _can_ and **will** change without any announcement.
 */
#ifdef HAVE_EVP_AEAD_CTX_NEW
typedef struct evp_aead_ctx_st isc_crypto_aead_t;
#else  /* HAVE_EVP_AEAD_CTX_NEW */
typedef struct evp_cipher_ctx_st isc_crypto_aead_t;
#endif /* HAVE_EVP_AEAD_CTX_NEW */

/**
 * \brief
 * Context to a XOF (Extendable-output function)
 *
 * \warning
 * Do not rely on the fact that this typedef is an `EVP_MD_CTX`.
 * It _can_ and **will** change without any announcement.
 */
#if __has_include(<openssl/is_awslc.h>) || __has_include(<openssl/is_boringssl.h>)
typedef struct env_md_ctx_st isc_crypto_xof_t;
#else
typedef struct evp_md_ctx_st isc_crypto_xof_t;
#endif

/**
 * \brief
 * Context to a mask generator to protect QUIC packet headers as specified by
 * RFC 9001, Section 5.4. [1]
 *
 * [1]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4
 */
typedef struct isc_crypto_quic_hp_protect isc_crypto_quic_hp_protect_t;

typedef enum isc_crypto_aead_algorithm {
	ISC_CRYPTO_AEAD_ALGORITHM_INVALID = 0,
	ISC_CRYPTO_AEAD_ALGORITHM_AES128GCM = 1,
	ISC_CRYPTO_AEAD_ALGORITHM_AES256GCM = 2,
	ISC_CRYPTO_AEAD_ALGORITHM_CHACHA20POLY1305 = 3,
	ISC_CRYPTO_AEAD_ALGORITHM_MAX = 4,
} isc_crypto_aead_algorithm_t;

typedef enum isc_crypto_aead_direction {
	ISC_CRYPTO_AEAD_DIRECTION_INVALID = 0,
	ISC_CRYPTO_AEAD_DIRECTION_SEAL = 1,
	ISC_CRYPTO_AEAD_DIRECTION_OPEN = 2,
	ISC_CRYPTO_AEAD_DIRECTION_MAX = 3,
} isc_crypto_aead_direction_t;

typedef enum isc_crypto_xof_algorithm {
	ISC_CRYPTO_XOF_ALGORITHM_INVALID = 0,
	ISC_CRYPTO_XOF_ALGORITHM_SHAKE128 = 1,
	ISC_CRYPTO_XOF_ALGORITHM_SHAKE256 = 2,
	ISC_CRYPTO_XOF_ALGORITHM_MAX = 3,
} isc_crypto_xof_algorithm_t;

typedef enum isc_crypto_quic_hp_protect_algorithm {
	ISC_CRYPTO_QUIC_HP_PROTECT_ALGORITHM_INVALID = 0,
	ISC_CRYPTO_QUIC_HP_PROTECT_ALGORITHM_AES128 = 1,
	ISC_CRYPTO_QUIC_HP_PROTECT_ALGORITHM_AES256 = 2,
	ISC_CRYPTO_QUIC_HP_PROTECT_ALGORITHM_CHACHA20 = 3,
	ISC_CRYPTO_QUIC_HP_PROTECT_ALGORITHM_MAX = 4,
} isc_crypto_quic_hp_protect_algorithm_t;

constexpr size_t isc_crypto_aes128gcm_key_length = 16;
constexpr size_t isc_crypto_aes256gcm_key_length = 32;
constexpr size_t isc_crypto_chacha20poly1305_key_length = 32;

constexpr size_t isc_crypto_aes128gcm_nonce_length = 12;
constexpr size_t isc_crypto_aes256gcm_nonce_length = 12;
constexpr size_t isc_crypto_chacha20poly1305_nonce_length = 12;

constexpr size_t isc_crypto_aes128gcm_tag_length = 16;
constexpr size_t isc_crypto_aes256gcm_tag_length = 16;
constexpr size_t isc_crypto_chacha20poly1305_tag_length = 16;

constexpr size_t isc_crypto_aead_tag_length = 16;

void
isc_crypto_aead_destroy(isc_crypto_aead_t **aeadp);
/**<
 * \brief
 * Destroy the AEAD context and wipe out the keys.
 *
 * Requires:
 * - `*aeadp` must be a valid AEAD context.
 */

isc_result_t
isc_crypto_aead_create(isc_crypto_aead_algorithm_t algorithm,
		       isc_constregion_t	   key,
		       isc_crypto_aead_direction_t direction,
		       isc_crypto_aead_t	 **aeadp);
/**<
 * \brief
 * Create an AEAD context for encryption or decryption operations.
 *
 * Requires:
 * - `algorithm` must be a valid algorithm enum value.
 * - `key.base != NULL` and key.length must be equal to the exact key length of
 * the algorithm.
 * - `direction` must be either #ISC_CRYPTO_AEAD_DIRECTION_SEAL or
 * #ISC_CRYPTO_AEAD_DIRECTION_OPEN
 * - `aeadp != NULL` and `*aeadp == NULL`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the aead algorithm is not available
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

isc_result_t
isc_crypto_aead_seal(isc_crypto_aead_t *aead, isc_constregion_t nonce,
		     isc_constregion_t plaintext, isc_region_t out,
		     size_t *out_sealed_len, isc_constregion_t additional_data);
/**<
 * \brief
 * Encrypt the plaintext and authenticate the ciphertext with the additional
 * data.
 *
 * Requires:
 * - `aead` is a valid AEAD context.
 * - `nonce.base != NULL` and has the appropriate length for the algorithm.
 * - `plaintext.base != NULL` and `out.base != NULL`
 * - `out.length == plaintext.length + isc_crypto_aead_tag_length`
 * - `out_sealed_len != NULL`
 * - `additional_data` must either have a `NULL` base or a non-zero length.
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_CRYPTOFAILURE on opaque cryptographical failure
 */

isc_result_t
isc_crypto_aead_open(isc_crypto_aead_t *aead, isc_constregion_t nonce,
		     isc_constregion_t ciphertext, isc_region_t out,
		     size_t *out_opened_len, isc_constregion_t additional_data);
/**<
 * \brief
 * Decrypt the ciphertext and authenticate the ciphertext with the additional
 * data.
 *
 * Requires:
 * - `aead` is a valid AEAD context.
 * - `nonce.base != NULL` and has the appropriate length for the algorithm.
 * - `ciphertext.base != NULL` and `out.base != NULL`
 * - `out.length == ciphertext.length - isc_crypto_aead_tag_length`
 * - `out_opened_len != NULL`
 * - `additional_data` must either have a `NULL` base or a non-zero length.
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_CRYPTOFAILURE on opaque cryptographical failure
 */

isc_result_t
isc_crypto_hkdf_extract(isc_region_t out, isc_md_type_t md,
			isc_constregion_t secret, isc_constregion_t salt);
/**<
 * HKDF-Extract as specified by RFC5869.
 *
 * Requires:
 * - `out.base != NULL` and `out.length != 0`
 * - `md` must be a valid hash type.
 * - `secret.base != NULL` and `secret.length != 0`
 * - `salt.base != NULL` and `sakt.length != 0`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the hash function is not supported
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

isc_result_t
isc_crypto_hkdf_expand(isc_region_t out, isc_md_type_t md,
		       isc_constregion_t prk, isc_constregion_t info);
/**<
 * HKDF-Expand as specified by RFC5869.
 *
 * Please note that `prk` can't be just substituted with the output of any
 * secret function. Please refer to RFC5869 Section 3.3 for more information on
 * what key values are appropriate for calling HKDF-Expand.
 *
 * Requires:
 * - `out.base != NULL` and `out.length != 0`
 * - `md` must be a valid hash type.
 * - `prk.base != NULL` and `prk.length != 0`
 * - `info.base != NULL` and `info.length != 0`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the hash function is not supported
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

isc_result_t
isc_crypto_hkdf_expand_label(isc_region_t out, isc_md_type_t md,
			     isc_constregion_t secret, isc_constregion_t label);
/**<
 * \brief
 * HKDF-Expand-Label as specified by RFC 8446 Section 7.1.
 * The context parameter is not supported and is passed as empty.
 *
 * Requires:
 * - `out.base != NULL` and `out.length != 0`
 * - `md` must be a valid hash type.
 * - `secret.base != NULL` and `secret.length != 0`
 * - `label.base != NULL` and `label.length != 0`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the hash function is not supported
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

isc_result_t
isc_crypto_hkdf(isc_region_t out, isc_md_type_t md, isc_constregion_t secret,
		isc_constregion_t salt, isc_constregion_t info);
/**<
 * \brief
 * HKDF-Extract-Expand as specified by RFC5869.
 *
 * Requires:
 * - `out.base != NULL` and `out.length != 0`
 * - `md` must be a valid hash type.
 * - `ikm.base != NULL` and `ikm.length != 0`
 * - `salt.base != NULL` and `ikm.length != 0`
 * - `info.base != NULL` and `info.length != 0`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the hash function is not supported
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

isc_result_t
isc_crypto_xof(isc_crypto_xof_algorithm_t algorithm, const uint8_t *data,
	       size_t datalen, uint8_t *out, size_t outlen)
	ISC_ATTR_ACCESS(read_only, 2, 3) ISC_ATTR_ACCESS(write_only, 4, 5);
/**<
 * \brief
 * Compute a XOF on `data`
 *
 * \par Requires
 * \li `algorithm != ISC_CRYPTO_XOF_ALGORITHM_INVALID`
 * \li `algorithm != ISC_CRYPTO_XOF_ALGORITHM_MAX`
 * \li `data != NULL` and points to `datalen` bytes of well-defined memory
 * \li `out != NULL` and points to `outlen` bytes of writable memory
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the algorithm is not supported
 * \retval ISC_R_CRYPTOFAILURE on opaque cryptographic failure
 */

isc_result_t
isc_crypto_xof_create(isc_crypto_xof_algorithm_t algorithm,
		      isc_crypto_xof_t	       **xofp);
/**<
 * \brief
 * Create a new XOF.
 *
 * \par Requires
 * \li `algorithm != ISC_CRYPTO_XOF_ALGORITHM_INVALID`
 * \li `algorithm != ISC_CRYPTO_XOF_ALGORITHM_MAX`
 * \li `xofp != NULL` and `*xofp == NULL`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_NOTIMPLEMENTED if the algorithm is not supported
 * \retval ISC_R_CRYPTOFAILURE on opaque cryptographic failure
 */

void
isc_crypto_xof_destroy(isc_crypto_xof_t **xofp);
/**<
 * \brief
 * Destroy the XOF.
 *
 * \par Requires
 * \li `xofp != NULL` and `*xof` is a valid `isc_crypto_xof_t`
 */

isc_result_t
isc_crypto_xof_absorb(isc_crypto_xof_t *xof, const uint8_t *data, size_t len)
	ISC_ATTR_ACCESS(read_only, 2, 3);
/**<
 * \brief
 * Absorb bytes into the XOF.
 *
 * \warning
 * Do not call this function after calling `isc_crypto_xof_squeeze`.
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_CRYPTOFAILURE on opaque cryptographic failure
 */

isc_result_t
isc_crypto_xof_squeeze(isc_crypto_xof_t *xof, uint8_t *out, size_t len)
	ISC_ATTR_ACCESS(write_only, 2, 3);
/**<
 * \brief
 * Squeeze bytes from the XOF.
 *
 * Per the nature of XOFs, this function can be called repeatedly without a
 * limit.
 *
 * \warning
 * Do not call `isc_crypto_xof_absorb` after calling this function.
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_CRYPTOFAILURE on opaque cryptographic failure
 */

void
isc_crypto_quic_hp_protect_destroy(isc_crypto_quic_hp_protect_t **protp);
/**<
 * \brief
 * Destroy a QUIC header protection context.
 *
 * Requires:
 * - `*protp` is a valid QUIC header protection context.
 */

isc_result_t
isc_crypto_quic_hp_protect_create(
	isc_mem_t *mctx, isc_constregion_t key,
	isc_crypto_quic_hp_protect_algorithm_t algorithm,
	isc_crypto_quic_hp_protect_t	     **protp);
/**<
 * \brief
 * Create a new QUIC header protection context.
 *
 * Requires:
 * - `mctx` is a valid memory context
 * - `key` is a valid AEAD-key that has the correct key size for
 * `aead_algorithm`.
 * - `aead_algorithm` is a valid AEAD type.
 * - `protp != NULL` and `*protp == NULL`
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

isc_result_t
isc_crypto_quic_hp_protect_mask(isc_crypto_quic_hp_protect_t *prot,
				uint8_t *out, const uint8_t *sample);
/**<
 * \brief
 * Generate a QUIC header protection mask.
 *
 * Requires:
 * - `prot` is a valid QUIC header protection context.
 * - `out` is non-`NULL` and points to 16 bytes.
 * - `sample` is non-NULL and points to 16 bytes of sampleable data.
 *
 * \retval ISC_R_SUCCESS on success
 * \retval ISC_R_CRYPTOFAILURE on libcrypto failure
 */

bool
isc_crypto_fips_mode(void);
/**<
 * Return if FIPS mode is currently enabled or not.
 */

isc_result_t
isc_crypto_fips_enable(void);
/**<
 * \brief
 * Enable FIPS mode. It cannot be disabled afterwards.
 *
 * \warning
 * This function is NOT thread safe.
 */

/**
 * Private
 */

void
isc__crypto_setdestroycheck(bool check);

void
isc__crypto_initialize(void);

void
isc__crypto_shutdown(void);
