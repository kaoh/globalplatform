/*
 *  Copyright (c) 2005-2026, Karsten Ohme
 *  This file is part of GlobalPlatform.
 *
 *  GlobalPlatform is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU Lesser General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  GlobalPlatform is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public License
 *  along with GlobalPlatform.  If not, see <https://www.gnu.org/licenses/>.
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library under certain conditions as described in each
 * individual source file, and distribute linked combinations
 * including the two.
 * You must obey the GNU Lesser General Public License in all respects
 * for all of the code used other than OpenSSL.  If you modify
 * file(s) with this exception, you may extend this exception to your
 * version of the file(s), but you are not obligated to do so.  If you
 * do not wish to do so, delete this exception statement from your
 * version.
 */

/**
 * @file
 * @brief This implements all crypto functions.
 */

#include "crypto.h"
#include "scp.h"
#include "globalplatform/connection.h"
#include "globalplatform/stringify.h"
#include "globalplatform/errorcodes.h"
#include "globalplatform/error.h"
#include "globalplatform/debug.h"
#include "util.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/aes.h>
#include <openssl/cmac.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#if OPENSSL_VERSION_NUMBER > 0x10100000L
#include <openssl/rsa.h>
#endif
#include <openssl/bn.h>

#if OPENSSL_VERSION_NUMBER < 0x10100000L
#define EVP_CIPHER_CTX_define EVP_CIPHER_CTX *ctx;  EVP_CIPHER_CTX _ctx
#define EVP_CIPHER_CTX_create &_ctx
#define EVP_CIPHER_CTX_free EVP_CIPHER_CTX_cleanup
#else
#define EVP_CIPHER_CTX_define EVP_CIPHER_CTX *ctx
#define EVP_CIPHER_CTX_create EVP_CIPHER_CTX_new()
#endif

#if defined OPENSSL_VERSION_MAJOR && (OPENSSL_VERSION_MAJOR >= 3)
#define OPENSSL3
#endif

#ifndef OPENSSL3
#define EVP_MAC_update CMAC_Update
#define EVP_MAC_final(ctx, out, outl, outsize) CMAC_Final(ctx, out, outl)
#define EVP_MAC_CTX CMAC_CTX
#define EVP_MAC_CTX_new(mac) CMAC_CTX_new()
#define EVP_MAC_CTX_free CMAC_CTX_free
#define EVP_MAC_init(ctx, key, keyLength, params) CMAC_Init(ctx, key, keyLength, params, NULL)
#endif

static const BYTE PADDING[8] = {(char) 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}; //!< Applied padding pattern for SCP02.
static const BYTE AES_PADDING[16] = {(char)0x80,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00}; //!< Padding pattern applied for SCP03.

OPGP_NO_API
OPGP_ERROR_STATUS calculate_enc_cbc(BYTE key[16], BYTE *message, DWORD messageLength,
							  BYTE *encryption, DWORD *encryptionLength);

OPGP_NO_API
OPGP_ERROR_STATUS calculate_MAC_aes(BYTE key[32], DWORD keyLength, BYTE *message, DWORD messageLength, BYTE mac[16]);

/**
    * Calculates the a cryptogram for multiple SCP03 operation like host cryptogram, card cryptogram and card challenge calculation.
    *
    * \param key [in] The AES key to use for the calculation.
    * \param keyLength [in] The AES key length in bytes (16, 24, or 32).
    * \param derivationConstant [in] The derivation constant for the key derivation function.
    * \param context1 [in] The context1 for the internal key derivation.
	* \param context1Length [in] The length of the context1 buffer.
    * \param context2 [in] The context2 for the internal key derivation.
	* \param context2Length [in] The length of the context2 buffer.
	* \param cryptogram [out] The calculated cryptogram. Must be large enough to hold the result. For session keys this is 128 bits, 64 bits otherwise.
    * \param cryptogramSize [in] The result size in bits of the cryptogram. Must be a multiple of 8.
    * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
    */
OPGP_ERROR_STATUS calculate_cryptogram_SCP03(BYTE key[32], DWORD keyLength, const BYTE derivationConstant, PBYTE context1, DWORD context1Length,
	PBYTE context2, DWORD context2Length, PBYTE cryptogram, DWORD cryptogramSize) {
		OPGP_ERROR_STATUS status;
		BYTE derivationData[48];
		BYTE mac[16];
		DWORD i;
		DWORD derivationDataLength = 16 + context1Length + context2Length;
		OPGP_LOG_START(_T("calculate_cryptogram_SCP03"));

		memset(derivationData, 0, 48);

		// sanity check, this should never be more than 48 bytes
		if (derivationDataLength > 48) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
		}
		derivationData[11] = derivationConstant; //<! "derivation constant" part of label
		derivationData[12] = 0x00; // <! "separation indicator"
		if (cryptogramSize > 255) {
			derivationData[13] = 0x01; // <! First byte of output length
		}
		else {
			derivationData[13] = 0x00; // <! First byte of output length
		}
		derivationData[14] = (BYTE) (cryptogramSize & 0x00FF); // <! Second byte of output length

		memcpy(derivationData + 16, context1, context1Length);
		memcpy(derivationData + 16 + context1Length, context2, context2Length);

		// support AES > 128 bits, 16 is AES block size
		for (i=0; i<(cryptogramSize/8)/16 + ((cryptogramSize/8) % 16 > 0 ? 1 : 0); i++) {
			derivationData[15] = i+1; // <! byte counter "i"
			status = calculate_MAC_aes(key, keyLength, derivationData, derivationDataLength, mac);
			if (OPGP_ERROR_CHECK(status)) {
				goto end;
			}
			// copy block size
			memcpy(cryptogram + 16*i, mac, (cryptogramSize/8 > 16 ? 16 : cryptogramSize/8));
		}

		{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

		OPGP_LOG_END(_T("calculate_cryptogram_SCP03"), status);
		return status;
}

/**
 * \brief Creates a MAC for commands (APDUs) using CMAC AES.
 * This is used by SCP03.
 * The MAC for the message is the first 8 Bytes of mac.
 * The next chainingValue is the full 16 Bytes of mac. Save this value for the next command MAC calculation.
 *
 * \param sMacKey [in] The S-MAC key (session MAC key) to use for MAC generation.
 * \param keyLength [in] The AES key length in bytes (16, 24, or 32).
 * \param message [in] The message to generate the MAC for.
 * \param messageLength [in] The length of the message.
 * \param chainingValue [in] The chaining value to use for the MAC generation. This is
 *                           usually the full 16 Byte MAC generated for the last command
 *                           or 16 bytes 0x00 for the first one (i.e. EXTERNAL AUTHENTICATE).
 * \param mac [out] The full 16 Byte MAC. Append the first 8 Bytes to the
 *                  message. Save the full 16 Bytes for further MAC generation if needed.
 */
OPGP_ERROR_STATUS calculate_CMAC_aes(PBYTE key, DWORD keyLength, BYTE *message, DWORD length,
        PBYTE chain, PBYTE mac) {
    return calculate_block_cmac(key, keyLength, message, length, chain, mac,
            keyLength == 16 ? "AES-128-CBC" : keyLength == 24 ? "AES-192-CBC" : "AES-256-CBC");
}

OPGP_ERROR_STATUS calculate_block_cmac(const BYTE *sMacKey, DWORD keyLength, const BYTE *message, DWORD messageLength,
		const BYTE *chainingValue, PBYTE mac, const char *cipher) {
	LONG result;
	OPGP_ERROR_STATUS status;
	size_t outl;
	EVP_MAC_CTX *ctx;
#ifdef OPENSSL3
	EVP_MAC *_mac = EVP_MAC_fetch(NULL, "cmac", NULL);
	OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string("cipher", (char *)cipher, 0);
	params[1] = OSSL_PARAM_construct_end();
#else
	const EVP_CIPHER *params = EVP_get_cipherbyname(cipher);
#endif

	OPGP_LOG_START(_T("calculate_CMAC_aes"));
#ifdef OPENSSL3
	ctx = _mac ? EVP_MAC_CTX_new(_mac) : NULL;
#else
	ctx = params ? EVP_MAC_CTX_new(_mac) : NULL;
#endif
	result = ctx != NULL && EVP_MAC_init(ctx, sMacKey, keyLength, params);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	if (chainingValue != NULL) {
		/*
		 * The input for CMAC is: chainingValue|message.
		 * The chaining value is 16 bytes long.
		*/
		result = EVP_MAC_update(ctx, chainingValue, 16);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	result = EVP_MAC_update(ctx, message, messageLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	// Write the final block to the mac
	result = EVP_MAC_final(ctx, mac, &outl, 16);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	EVP_MAC_CTX_free(ctx);
#ifdef OPENSSL3
	EVP_MAC_free(_mac);
#endif
	OPGP_LOG_END(_T("calculate_CMAC_aes"), status);
	return status;
}

/**
 * Calculates a message authentication code, using AES-128/224/256 in CBC mode. This is the algorithm specified in NIST 800-38B.
 * \param key [in] The AES key to use.
 * \param keyLength [in] The AES key length in bytes (16, 24, or 32).
 * \param *message [in] The message to calculate the MAC for.
 * \param messageLength [in] The message length.
 * \param mac [out] The calculated MAC.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_MAC_aes(BYTE key[32], DWORD keyLength, BYTE *message, DWORD messageLength, BYTE mac[16]) {
	OPGP_ERROR_STATUS status;
	OPGP_LOG_START(_T("calculate_MAC_aes"));
	status = calculate_CMAC_aes(key, keyLength, message, messageLength, NULL, mac);
	OPGP_LOG_END(_T("calculate_MAC_aes"), status);
	return status;
}

OPGP_ERROR_STATUS calculate_enc_ecb_SCP03(BYTE key[32], DWORD keyLength, BYTE *message, DWORD messageLength,
		BYTE *encryption, DWORD *encryptionLength) {
	OPGP_ERROR_STATUS status;
	int result;
	int outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_ecb_SCP03"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, keyLength == 16 ? EVP_aes_128_ecb() :
				(keyLength == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc()), NULL, key, NULL);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	result = EVP_EncryptUpdate(ctx, encryption, &outl, message, messageLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength += outl;
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_enc_ecb_SCP03"), status);
	return status;

}

/**
 * Calculates the encryption of a message in CBC mode for SCP03 using AES with no padding if not needed.
 * \param key [in] An AES key used to encrypt.
 * \param keyLength [in] The key length. 16, 24 or 32 bytes.
 * \param *message [in] The message to encrypt.
 * \param messageLength [in] The length of the message.
 * \param icv [in] The ICV to use.
 * \param *encryption [out] The encryption.
 * \param *encryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_cbc_SCP03_min_padding(BYTE key[32], DWORD keyLength,
		BYTE *message, DWORD messageLength,
							  BYTE icv[16],
							  BYTE *encryption, DWORD *encryptionLength) {
	OPGP_ERROR_STATUS status;
	int result;
	int outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_cbc_SCP03_min_padding"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, keyLength == 16 ? EVP_aes_128_cbc() :
			(keyLength == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc()), NULL, key, icv);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	result = EVP_EncryptUpdate(ctx, encryption, &outl, message, messageLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength += outl;
	result = EVP_EncryptUpdate(ctx, encryption + *encryptionLength, &outl, AES_PADDING, ((16 - (messageLength % 16)) % 16));
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength += outl;
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	EVP_CIPHER_CTX_free(ctx);
	OPGP_LOG_END(_T("calculate_enc_cbc_SCP03_min_padding"), status);
	return status;
}

/**
 * Calculates the encryption of a message in CBC mode for SCP03 using AES.
 * Pads the message with 0x80 and additional 0x00 until message length is a multiple of the block size.
 * \param key [in] An AES key used to encrypt.
 * \param keyLength [in] The key length. 16, 24 or 32 bytes.
 * \param *message [in] The message to encrypt.
 * \param messageLength [in] The length of the message.
 * \param icv [in] The ICV to use.
 * \param *encryption [out] The encryption.
 * \param *encryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_cbc_SCP03(BYTE key[32], DWORD keyLength, BYTE *message, DWORD messageLength,
							  BYTE icv[16],
							  BYTE *encryption, DWORD *encryptionLength) {
	OPGP_ERROR_STATUS status;
	int result;
	int outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_cbc_SCP03"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, keyLength == 16 ? EVP_aes_128_cbc() :
			(keyLength == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc()), NULL, key, icv);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	result = EVP_EncryptUpdate(ctx, encryption, &outl, message, messageLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength += outl;
	result = EVP_EncryptUpdate(ctx, encryption + *encryptionLength, &outl, AES_PADDING, (16 - messageLength % 16));
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength += outl;
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_enc_cbc_SCP03"), status);
	return status;
}

/**
 * Calculates the decryption of a message in CBC mode for SCP03 using AES.
 * Also take ISO7816-4 padding into account (0x80 and additional 0x00).
 * \param key [in] An AES key used to decrypt.
 * \param keyLength [in] The key length. 16, 24 or 32 bytes.
 * \param *message [in] The message to decrypt.
 * \param messageLength [in] The length of the message.
 * \param icv [in] The ICV to use.
 * \param *decryption [out] The encryption.
 * \param *decryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_dec_cbc_SCP03(PBYTE key, DWORD keyLength, BYTE *message, DWORD messageLength,
						  PBYTE icv,
						  BYTE *decryption, DWORD *decryptionLength) {
	OPGP_ERROR_STATUS status;
	int result;
	int outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_dec_cbc_SCP03"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*decryptionLength = 0;

	// initialize AES-CBC, deactivate padding
	result = EVP_DecryptInit_ex(ctx, keyLength == 16 ? EVP_aes_128_cbc() :
			(keyLength == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc()), NULL, key, icv);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);

	// decrypt ciphertext (which may include padded bytes)
	result = EVP_DecryptUpdate(ctx, decryption, &outl, message, messageLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*decryptionLength += outl;

	result = EVP_DecryptFinal_ex(ctx, decryption + *decryptionLength, &outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*decryptionLength += outl;

	// remove ISO7816-4 padding (0x80 followed by 0x00...) from plaintext
	if (*decryptionLength > 0) {
		DWORD len = *decryptionLength;
		int idx = (int)len - 1;

		// skip trailing 0x00 ... 0x00
		while (idx >= 0 && decryption[idx] == 0x00) {
			idx--;
		}

		// check 0x80 padding marker
		if (idx >= 0 && decryption[idx] == 0x80) {
			len = (DWORD)idx;  // everything before is real plaintext
		}

		*decryptionLength = len;
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_dec_cbc_SCP03"), status);
	return status;
}

/**
 * Calculates the encryption ICV for SCP03 using AES.
 * \param key [in] An AES key used to encrypt.
 * \param keyLength [in] The key length. 16, 24 or 32 bytes.
 * \param sessionEncryptionCounter [in] The session encryption counter.
 * \param icv [out] The ICV to use.
 * \param forResponse 1 if the calculation is performed for the response.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_icv_SCP03(PBYTE key, DWORD keyLength, LONG sessionEncryptionCounter, PBYTE icv, BOOL forResponse) {
	OPGP_ERROR_STATUS status;
	int result;
	int outl;
	EVP_CIPHER_CTX_define;
	BYTE encryptionCounter[16];
	OPGP_LOG_START(_T("calculate_enc_icv_SCP03"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);

	result = EVP_EncryptInit_ex(ctx, keyLength == 16 ? EVP_aes_128_cbc() :
			(keyLength == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc()), NULL, key, icv);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	memset(encryptionCounter, 0, 16);
	encryptionCounter[16-4] = (int)((sessionEncryptionCounter >> 24) & 0xFF) ;
	encryptionCounter[16-3] = (int)((sessionEncryptionCounter >> 16) & 0xFF) ;
	encryptionCounter[16-2] = (int)((sessionEncryptionCounter >> 8) & 0XFF);
	encryptionCounter[16-1] = (int)((sessionEncryptionCounter & 0XFF));
	if (forResponse) {
		encryptionCounter[0] |= 0x80;
	}

	result = EVP_EncryptUpdate(ctx, icv, &outl, encryptionCounter, 16);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_EncryptFinal_ex(ctx, icv, &outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_enc_icv_SCP03"), status);
	return status;
}


/**
 * Calculates the encryption of a message in CBC mode for SCP02.
 * Pads the message with 0x80 and additional 0x00 until message length is a multiple of 8.
 * \param key [in] A 3DES key used to encrypt.
 * \param *message [in] The message to encrypt.
 * \param messageLength [in] The length of the message.
 * \param *encryption [out] The encryption.
 * \param *encryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_cbc_SCP02(BYTE key[16], BYTE *message, DWORD messageLength,
							  BYTE *encryption, DWORD *encryptionLength) {
	OPGP_ERROR_STATUS status;
	int result;
	int i,outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_cbc_SCP02"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, EVP_des_ede_cbc(), NULL, key, ICV);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
		&outl, PADDING, 8 - (messageLength%8));
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_enc_cbc_SCP02"), status);
	return status;
}

/**
 * Calculates the card cryptogram for SCP01.
 * \param S_ENCSessionKey [in] The S-ENC Session Key for calculating the card cryptogram.
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param cardCryptogram [out] The calculated card cryptogram.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_card_cryptogram_SCP01(BYTE S_ENCSessionKey[16], BYTE cardChallenge[8],
									  BYTE hostChallenge[8], BYTE cardCryptogram[8]) {
	OPGP_ERROR_STATUS status;
	BYTE message[16];
	OPGP_LOG_START(_T("calculate_card_cryptogram_SCP01"));
	memcpy(message, hostChallenge, 8);
	memcpy(message+8, cardChallenge, 8);
	status = calculate_MAC(S_ENCSessionKey, message, 16, (PBYTE)ICV, cardCryptogram);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_card_cryptogram_SCP01"), status);
	return status;
}

/**
 * Calculates the card cryptogram for SCP02.
 * \param S_ENCSessionKey [in] The S-ENC Session Key for calculating the card cryptogram.
 * \param sequenceCounter [in] The sequence counter.
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param cardCryptogram [out] The calculated card cryptogram.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_card_cryptogram_SCP02(BYTE S_ENCSessionKey[16],
							BYTE sequenceCounter[2],
							PBYTE cardChallenge,
							BYTE hostChallenge[8],
							BYTE cardCryptogram[8]) {
	OPGP_ERROR_STATUS status;
	BYTE message[16];
	OPGP_LOG_START(_T("calculate_card_cryptogram_SCP02"));
	memcpy(message, hostChallenge, 8);
	memcpy(message+8, sequenceCounter, 2);
	memcpy(message+10, cardChallenge, 6);
	status = calculate_MAC(S_ENCSessionKey, message, 16, (PBYTE)ICV, cardCryptogram);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_card_cryptogram_SCP02"), status);
	return status;
}

/**
 * Calculates the card cryptogram for SCP03.
 * \param S_MACSessionKey [in] The S-MAC Session Key for calculating the card cryptogram.
 * \param keyLength [in] The key length in bytes (16, 24 or 32).
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param cardCryptogram [out] The calculated host cryptogram.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_card_cryptogram_SCP03(BYTE S_MACSessionKey[32],
											DWORD keyLength,
											BYTE cardChallenge[8],
											BYTE hostChallenge[8],
											BYTE cardCryptogram[8])
{
	OPGP_ERROR_STATUS status;
	OPGP_LOG_START(_T("calculate_card_cryptogram_SCP03"));
	status = calculate_cryptogram_SCP03(S_MACSessionKey, keyLength, 0x00, hostChallenge, 8, cardChallenge, 8, cardCryptogram, 64);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_card_cryptogram_SCP03"), status);
	return status;
}

/**
 * Calculates the card challenge when using pseudo-random challenge generation for SCP03.
 * \param S_ENC [in] The static S-ENC Key.
 * \param keyLength [in] The key length in bytes (16, 24 or 32).
 * \param sequenceCounter [in] The sequence counter.
 * \param invokingAID The invoking AID byte buffer.
 * \param invokingAIDLength The length of the invoking AID byte buffer.
 * \param cardChallenge [out] The calculated challenge.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_card_challenge_SCP03(BYTE S_ENC[32],
											DWORD keyLength,
											BYTE sequenceCounter[3],
											PBYTE invokingAID,
											DWORD invokingAIDLength,
											BYTE cardChallenge[8])
{
	OPGP_ERROR_STATUS status;
	OPGP_LOG_START(_T("calculate_card_challenge_SCP03"));
	status = calculate_cryptogram_SCP03(S_ENC, keyLength, 0x02, sequenceCounter, 3, invokingAID, invokingAIDLength, cardChallenge, 64);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_card_challenge_SCP03"), status);
	return status;
}

/**
 * Calculates the host cryptogram for SCP01.
 * \param S_ENCSessionKey [in] The S-ENC Session Key for calculating the card cryptogram.
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param hostCryptogram [out] The calculated host cryptogram.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_host_cryptogram_SCP01(BYTE S_ENCSessionKey[16],
											BYTE cardChallenge[8],
											BYTE hostChallenge[8],
											BYTE hostCryptogram[8]) {
	OPGP_ERROR_STATUS status;
	BYTE message[16];
	OPGP_LOG_START(_T("calculate_host_cryptogram_SCP01"));
	memcpy(message, cardChallenge, 8);
	memcpy(message+8, hostChallenge, 8);
	status = calculate_MAC(S_ENCSessionKey, message, 16, (PBYTE)ICV, hostCryptogram);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_host_cryptogram_SCP01"), status);
	return status;
}

/**
 * Calculates the host cryptogram for SCP02.
 * \param S_ENCSessionKey [in] The S-ENC Session Key for calculating the card cryptogram.
 * \param sequenceCounter [in] The sequence counter.
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param hostCryptogram [out] The calculated host cryptogram.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_host_cryptogram_SCP02(BYTE S_ENCSessionKey[16],
							BYTE sequenceCounter[2],
							PBYTE cardChallenge,
							BYTE hostChallenge[8],
							BYTE hostCryptogram[8]) {
	OPGP_ERROR_STATUS status;
	BYTE message[16];
	OPGP_LOG_START(_T("calculate_host_cryptogram_SCP02"));
	memcpy(message, sequenceCounter, 2);
	memcpy(message+2, cardChallenge, 6);
	memcpy(message+8, hostChallenge, 8);
	status = calculate_MAC(S_ENCSessionKey, message, 16, (PBYTE)ICV, hostCryptogram);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_host_cryptogram_SCP02"), status);
	return status;
}

/**
 * Calculates the host cryptogram for SCP03.
 * \param S_MACSessionKey [in] The S-MAC Session Key for calculating the card cryptogram.
 * \param keyLength [in] The key length in bytes (16, 24 or 32).
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param hostCryptogram [out] The calculated host cryptogram.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_host_cryptogram_SCP03(BYTE S_MACSessionKey[32],
											DWORD keyLength,
											BYTE cardChallenge[8],
											BYTE hostChallenge[8],
											BYTE hostCryptogram[8])
{
	OPGP_ERROR_STATUS status;
	OPGP_LOG_START(_T("calculate_host_cryptogram_SCP03"));
	status = calculate_cryptogram_SCP03(S_MACSessionKey, keyLength, 0x01, hostChallenge, 8, cardChallenge, 8, hostCryptogram, 64);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("calculate_host_cryptogram_SCP03"), status);
	return status;
}

/**
 * Creates the session key for SCP01.
 * \param key [in] The Secure Channel Encryption Key or Secure Channel Message
 * Authentication Code Key for calculating the corresponding session key.
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param sessionKey [out] The calculated 3DES session key.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS create_session_key_SCP01(BYTE key[16], BYTE cardChallenge[8],
						   BYTE hostChallenge[8], PBYTE sessionKey) {
	OPGP_ERROR_STATUS status;
	BYTE derivation_data[16];
	DWORD outl;

	OPGP_LOG_START(_T("create_session_key_SCP01"));
	memcpy(derivation_data, cardChallenge+4, 4);
	memcpy(derivation_data+4, hostChallenge, 4);
	memcpy(derivation_data+8, cardChallenge, 4);
	memcpy(derivation_data+12, hostChallenge+4, 4);

	status = calculate_enc_ecb_two_key_triple_des(key, derivation_data, 16, sessionKey, &outl);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("create_session_key_SCP01"), status);
	return status;
}

/**
 * Creates the session key for SCP02.
 * \param key [in] The Secure Channel Encryption Key or Secure Channel Message
 * Authentication Code Key or Data Encryption Key for calculating the corresponding session key.
 * \param constant [in] The constant for the corresponding session key.
 * \param sequenceCounter [in] The sequence counter.
 * \param sessionKey [out] The calculated 3DES session key.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS create_session_key_SCP02(BYTE key[16], BYTE constant[2],
									BYTE sequenceCounter[2], PBYTE sessionKey) {
	OPGP_ERROR_STATUS status;
	BYTE derivation_data[16];
	DWORD outl;
	int i;

	OPGP_LOG_START(_T("create_session_key_SCP02"));
	memcpy(derivation_data, constant, 2);
	memcpy(derivation_data+2, sequenceCounter, 2);
	for (i=4; i< 16; i++) {
		derivation_data[i] = 0x00;
	}

	status = calculate_enc_cbc(key, derivation_data, 16, sessionKey, &outl);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("create_session_key_SCP02"), status);
	return status;
}

/**
 * Creates an AES-128 session key for SCP03.
 * \param key [in] The Secure Channel Encryption Key or Secure Channel Message
 * Authentication Code Key for calculating the corresponding session key.
 * \param keyLength [in] The key length. 16, 24 or 32 bytes.
 * \param derivationConstant [in] The derivation constant, as defined in "Table 4-1: Data derivation constants" of SCP03.
 * \param cardChallenge [in] The card challenge.
 * \param hostChallenge [in] The host challenge.
 * \param sessionKey [out] The calculated AES session key.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS create_session_key_SCP03(BYTE key[32], DWORD keyLength, BYTE derivationConstant, BYTE cardChallenge[8],
						   BYTE hostChallenge[8], PBYTE sessionKey) {
	OPGP_ERROR_STATUS status;
	BYTE _sessionKey[32];
	OPGP_LOG_START(_T("create_session_key_SCP03"));

	status = calculate_cryptogram_SCP03(key, keyLength, derivationConstant, hostChallenge, 8, cardChallenge, 8, _sessionKey,
			keyLength == 16 ? 128 : (keyLength == 24 ? 192 : 256));
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	memcpy(sessionKey, _sessionKey, keyLength);
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("create_session_key_SCP03"), status);
	return status;
}

/**
 * Calculates the encryption of a message in ECB mode with two key triple DES.
 * Pads the message with 0x80 and additional 0x00 if message length is not a multiple of 8.
 * \param key [in] A 3DES key used to encrypt.
 * \param *message [in] The message to encrypt.
 * \param messageLength [in] The length of the message.
 * \param *encryption [out] The encryption.
 * \param *encryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STALTUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_ecb_two_key_triple_des(BYTE key[16], BYTE *message, DWORD messageLength,
							  BYTE *encryption, DWORD *encryptionLength) {
	int result;
	OPGP_ERROR_STATUS status;
	int i,outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_ecb_two_key_triple_des"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, EVP_des_ede(), NULL, key, ICV);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;

		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, PADDING, 8 - (messageLength%8));
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);
	OPGP_LOG_END(_T("calculate_enc_ecb_two_key_triple_des"), status);
	return status;
}

/**
 * Calculates the encryption of a message in ECB mode with single DES.
 * Pads the message with 0x80 and additional 0x00 if message length is not a multiple of 8.
 * \param key [in] A DES key used to encrypt.
 * \param *message [in] The message to encrypt.
 * \param messageLength [in] The length of the message.
 * \param *encryption [out] The encryption.
 * \param *encryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_ecb_single_des(BYTE key[8], BYTE *message, DWORD messageLength,
							  BYTE *encryption, DWORD *encryptionLength) {
	int result;
	OPGP_ERROR_STATUS status;
	int i,outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_ecb_single_des"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, EVP_des_ecb(), NULL, key, NULL);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;

		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, PADDING, 8 - (messageLength%8));
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_enc_ecb_single_des"), status);
	return status;
}

/**
 * Calculates a message authentication code.
 * Pads the message always with 0x80 and additional 0x00 until message length is a multiple of 8.
 * \param sessionKey [in] A 3DES key used to sign.
 * \param *message [in] The message to authenticate.
 * \param messageLength [in] The message length.
 * \param icv [in] The initial chaining vector.
 * \param mac [out] The calculated MAC.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_MAC(BYTE sessionKey[16], BYTE *message, DWORD messageLength,
						  BYTE icv[8], BYTE mac[8]) {
	LONG result;
	OPGP_ERROR_STATUS status;
	int i,outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_MAC"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);

	result = EVP_EncryptInit_ex(ctx, EVP_des_ede_cbc(), NULL, sessionKey, icv);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, mac,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, mac,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	result = EVP_EncryptUpdate(ctx, mac,
		&outl, PADDING, 8 - (messageLength%8));
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_EncryptFinal_ex(ctx, mac,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_MAC"), status);
	return status;
}

/**
 * Calculates the encryption of a message in CBC mode.
 * Pads the message with 0x80 and additional 0x00 if message length is not a multiple of 8.
 * \param key [in] A 3DES key used to encrypt.
 * \param *message [in] The message to encrypt.
 * \param messageLength [in] The length of the message.
 * \param *encryption [out] The encryption.
 * \param *encryptionLength [out] The length of the encryption.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_enc_cbc(BYTE key[16], BYTE *message, DWORD messageLength,
							  BYTE *encryption, DWORD *encryptionLength) {
	LONG result;
	OPGP_ERROR_STATUS status;
	int i,outl;
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_enc_cbc"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	*encryptionLength = 0;

	result = EVP_EncryptInit_ex(ctx, EVP_des_ede_cbc(), NULL, key, ICV);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;

		result = EVP_EncryptUpdate(ctx, encryption+*encryptionLength,
			&outl, PADDING, 8 - (messageLength%8));
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		*encryptionLength+=outl;
	}
	result = EVP_EncryptFinal_ex(ctx, encryption+*encryptionLength,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*encryptionLength+=outl;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);

	OPGP_LOG_END(_T("calculate_enc_cbc"), status);
	return status;
}

/**
 * Calculates a signature using an asymmetric private key.
 * RSA keys are signed with:
 * - PKCS#1 v1.5 + SHA-1 for keys <= 1024 bits
 * - RSA-PSS + SHA-256 for keys > 1024 and <= 2048 bits
 * - RSA-PSS + SHA-512 for keys > 2048 bits
 * ECC keys are signed and converted from DER to plain TR-03111 encoding (r||s).
 */
static OPGP_ERROR_STATUS calculate_signature_with_key(PBYTE message, DWORD messageLength,
													   EVP_PKEY *key, PBYTE signature,
													   PDWORD signatureLength) {
	LONG result;
	OPGP_ERROR_STATUS status;
	int keyType;
	keyType = EVP_PKEY_base_id(key);

	if ((signature == NULL) || (signatureLength == NULL))
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }

	if (keyType == EVP_PKEY_RSA) {
		EVP_MD_CTX *mdctx = NULL;
		EVP_PKEY_CTX *pctx = NULL;
		const EVP_MD *md = NULL;
		unsigned int actualSignatureLength = 0;
		int keySize = 0;
		int rsaBits = 0;

		keySize = EVP_PKEY_size(key);
		if (keySize <= 0) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		if (*signatureLength < (DWORD)keySize) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
		}

		result = EVP_PKEY_get_int_param(key, "bits", &rsaBits);
		if (result != 1 || rsaBits <= 0) {
			rsaBits = keySize * 8;
		}

			if (rsaBits <= 1024) {
				mdctx = EVP_MD_CTX_create();
				if (mdctx == NULL) {
					{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
				}
				EVP_MD_CTX_init(mdctx);
				result = EVP_SignInit_ex(mdctx, EVP_sha1(), NULL);
				if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}
			result = EVP_SignUpdate(mdctx, message, messageLength);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}
			result = EVP_SignFinal(mdctx, signature, &actualSignatureLength, key);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}
		} else {
			int saltLen;
			size_t sigLen;

			if (rsaBits <= 2048) {
				md = EVP_sha256();
			} else {
				md = EVP_sha512();
			}

			mdctx = EVP_MD_CTX_create();
			if (mdctx == NULL) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}

			result = EVP_DigestSignInit(mdctx, &pctx, md, NULL, key);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}
			result = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}

			saltLen = (rsaBits <= 2048) ? 32 : 64;
			result = EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltLen);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}
			result = EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}

			sigLen = (size_t)keySize;
			result = EVP_DigestSign(mdctx, signature, &sigLen, message, messageLength);
			if (result != 1) {
				{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto rsa_end; }
			}
			actualSignatureLength = (unsigned int)sigLen;
		}

		*signatureLength = actualSignatureLength;
		OPGP_ERROR_CREATE_NO_ERROR(status);
rsa_end:
		if (mdctx != NULL) {
			EVP_MD_CTX_destroy(mdctx);
		}
		goto end;
	}

#if defined(EVP_PKEY_SM2)
	if (keyType == EVP_PKEY_EC || keyType == EVP_PKEY_SM2) {
#else
	if (keyType == EVP_PKEY_EC) {
#endif
		EVP_MD_CTX *mdctx = NULL;
		EVP_PKEY_CTX *pctx = NULL;
		const EVP_MD *md = NULL;
		unsigned char *derSignature = NULL;
		size_t derSignatureLength = 0;
		const unsigned char *derPtr = NULL;
		ECDSA_SIG *ecdsaSignature = NULL;
		const BIGNUM *r = NULL;
		const BIGNUM *s = NULL;
		int keyBits = 0;
		int componentLength = 0;
		int rLength = 0;
		int sLength = 0;
		size_t plainSignatureLength = 0;

		keyBits = EVP_PKEY_bits(key);
		if (keyBits <= 0) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}
		componentLength = (keyBits + 7) / 8;
		plainSignatureLength = (size_t)componentLength * 2;
		if (*signatureLength < plainSignatureLength) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto ecc_end; }
		}

		/*
		 * GP ECDSA signatures for tokens/DAPs are digest-based and encoded in plain (r||s) format.
		 * Select digest by key size to match common GP profiles.
		 */
		if (keyBits <= 256) {
			md = EVP_sha256();
		} else if (keyBits <= 384) {
			md = EVP_sha384();
		} else {
			md = EVP_sha512();
		}

		mdctx = EVP_MD_CTX_create();
		if (mdctx == NULL) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}
		result = EVP_DigestSignInit(mdctx, &pctx, md, NULL, key);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}
		result = EVP_DigestSign(mdctx, NULL, &derSignatureLength, message, messageLength);
		if (result != 1 || derSignatureLength == 0) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}

		derSignature = (unsigned char *)malloc(derSignatureLength);
		if (derSignature == NULL) {
			{ OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM)); goto ecc_end; }
		}
		result = EVP_DigestSign(mdctx, derSignature, &derSignatureLength, message, messageLength);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}

		derPtr = derSignature;
		ecdsaSignature = d2i_ECDSA_SIG(NULL, &derPtr, (long)derSignatureLength);
		if ((ecdsaSignature == NULL) || (derPtr != (derSignature + derSignatureLength))) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}
#if OPENSSL_VERSION_NUMBER < 0x10100000L
		r = ecdsaSignature->r;
		s = ecdsaSignature->s;
#else
		ECDSA_SIG_get0(ecdsaSignature, &r, &s);
#endif
		if ((r == NULL) || (s == NULL)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}

		rLength = BN_num_bytes(r);
		sLength = BN_num_bytes(s);
		if ((rLength > componentLength) || (sLength > componentLength)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}

		memset(signature, 0, plainSignatureLength);
		if ((rLength > 0) && (BN_bn2bin(r, signature + (componentLength - rLength)) != rLength)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}
		if ((sLength > 0) && (BN_bn2bin(s, signature + componentLength + (componentLength - sLength)) != sLength)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto ecc_end; }
		}

		*signatureLength = (DWORD)plainSignatureLength;
		OPGP_ERROR_CREATE_NO_ERROR(status);
ecc_end:
		if (ecdsaSignature != NULL) {
			ECDSA_SIG_free(ecdsaSignature);
		}
		if (derSignature != NULL) {
			free(derSignature);
		}
		if (mdctx != NULL) {
			EVP_MD_CTX_destroy(mdctx);
		}
		goto end;
	}

	{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE)); goto end; }
end:
	return status;
}

/**
 * Calculates a signature using an RSA or ECC private key from a PEM file.
 * RSA and ECC signature encoding rules are selected automatically from the private key type.
 * \param message [in] The data to sign.
 * \param messageLength [in] The length of the message buffer.
 * \param PEMKeyFileName [in] A PEM file name with the private key.
 * \param *passPhrase [in] The passphrase. Must be an ASCII string. May be NULL for unencrypted keys.
 * \param signature [out] The calculated signature buffer.
 * \param signatureLength [in,out] On input: size of signature buffer. On output: actual signature length.
 */
OPGP_ERROR_STATUS calculate_signature(PBYTE message, DWORD messageLength, OPGP_STRING PEMKeyFileName,
									char *passPhrase, PBYTE signature, PDWORD signatureLength) {
	OPGP_ERROR_STATUS status;
	EVP_PKEY *key = NULL;
	FILE *PEMKeyFile = NULL;
	OPGP_LOG_START(_T("calculate_signature"));

	if ((PEMKeyFileName == NULL) || (_tcslen(PEMKeyFileName) == 0))
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_FILENAME, OPGP_stringify_error(OPGP_ERROR_INVALID_FILENAME)); goto end; }
	if (passPhrase == NULL) {
		passPhrase = "";
	}

	PEMKeyFile = _tfopen(PEMKeyFileName, _T("rb"));
	if (PEMKeyFile == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno)); goto end; }
	}
	key = EVP_PKEY_new();
	if (!PEM_read_PrivateKey(PEMKeyFile, &key, NULL, passPhrase)) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	status = calculate_signature_with_key(message, messageLength, key, signature, signatureLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	if (PEMKeyFile != NULL) {
		fclose(PEMKeyFile);
	}
	if (key != NULL) {
		EVP_PKEY_free(key);
	}
	OPGP_LOG_END(_T("calculate_signature"), status);
	return status;
}

/**
 * Backward compatible wrapper for callers using RSA-specific naming.
 */
OPGP_ERROR_STATUS calculate_rsa_signature(PBYTE message, DWORD messageLength, OPGP_STRING PEMKeyFileName,
									char *passPhrase, PBYTE signature, PDWORD signatureLength) {
	return calculate_signature(message, messageLength, PEMKeyFileName, passPhrase, signature, signatureLength);
}

/**
 * Backward compatible wrapper for callers using ECC-specific naming.
 */
OPGP_ERROR_STATUS calculate_ecc_signature(PBYTE message, DWORD messageLength, OPGP_STRING PEMKeyFileName,
									char *passPhrase, PBYTE signature, PDWORD signatureLength) {
	return calculate_signature(message, messageLength, PEMKeyFileName, passPhrase, signature, signatureLength);
}

/**
 * Validates a signature using an asymmetric public (or private) key.
 * RSA verification rules mirror calculate_signature_with_key().
 * ECC signatures are expected in plain TR-03111 format (r||s).
 */
static OPGP_ERROR_STATUS validate_signature_with_key(PBYTE message, DWORD messageLength,
													 EVP_PKEY *key, PBYTE signature,
													 DWORD signatureLength) {
	OPGP_ERROR_STATUS status;
	int result;
	int keyType;
	keyType = EVP_PKEY_base_id(key);

	if (signature == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}

	if (keyType == EVP_PKEY_RSA) {
		EVP_MD_CTX *mdctx = NULL;
		EVP_PKEY_CTX *pctx = NULL;
		const EVP_MD *md = NULL;
		int rsaBits = 0;

		result = EVP_PKEY_get_int_param(key, "bits", &rsaBits);
		if (result != 1 || rsaBits <= 0) {
			int keySize = EVP_PKEY_size(key);
			if (keySize <= 0) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}
			rsaBits = keySize * 8;
		}

		mdctx = EVP_MD_CTX_create();
		if (mdctx == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto rsa_end;
		}

		if (rsaBits <= 1024) {
			result = EVP_VerifyInit_ex(mdctx, EVP_sha1(), NULL);
			if (result != 1) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}
			result = EVP_VerifyUpdate(mdctx, message, messageLength);
			if (result != 1) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}
			result = EVP_VerifyFinal(mdctx, signature, (unsigned int)signatureLength, key);
		} else {
			int saltLen;
			if (rsaBits <= 2048) {
				md = EVP_sha256();
				saltLen = 32;
			} else {
				md = EVP_sha512();
				saltLen = 64;
			}

			result = EVP_DigestVerifyInit(mdctx, &pctx, md, NULL, key);
			if (result != 1) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}
			result = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
			if (result != 1) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}
			result = EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltLen);
			if (result != 1) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}
			result = EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md);
			if (result != 1) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
				goto rsa_end;
			}

			result = EVP_DigestVerify(mdctx, signature, signatureLength, message, messageLength);
		}

		if (result == 1) {
			OPGP_ERROR_CREATE_NO_ERROR(status);
		} else if (result == 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
		} else {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		}
rsa_end:
		if (mdctx != NULL) {
			EVP_MD_CTX_destroy(mdctx);
		}
		goto end;
	}

#if defined(EVP_PKEY_SM2)
	if (keyType == EVP_PKEY_EC || keyType == EVP_PKEY_SM2) {
#else
	if (keyType == EVP_PKEY_EC) {
#endif
		EVP_MD_CTX *mdctx = NULL;
		EVP_PKEY_CTX *pctx = NULL;
		const EVP_MD *md = NULL;
		ECDSA_SIG *ecdsaSignature = NULL;
		BIGNUM *r = NULL;
		BIGNUM *s = NULL;
		unsigned char *derSignature = NULL;
		unsigned char *derPtr = NULL;
		int keyBits;
		int componentLength;
		int derSignatureLength;

		keyBits = EVP_PKEY_bits(key);
		if (keyBits <= 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}
		componentLength = (keyBits + 7) / 8;
		if (signatureLength != (DWORD)(componentLength * 2)) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
			goto ecc_end;
		}

		r = BN_bin2bn(signature, componentLength, NULL);
		s = BN_bin2bn(signature + componentLength, componentLength, NULL);
		if (r == NULL || s == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}

		ecdsaSignature = ECDSA_SIG_new();
		if (ecdsaSignature == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}
#if OPENSSL_VERSION_NUMBER < 0x10100000L
		ecdsaSignature->r = r;
		ecdsaSignature->s = s;
		r = NULL;
		s = NULL;
#else
		if (ECDSA_SIG_set0(ecdsaSignature, r, s) != 1) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}
		r = NULL;
		s = NULL;
#endif

		derSignatureLength = i2d_ECDSA_SIG(ecdsaSignature, NULL);
		if (derSignatureLength <= 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}
		derSignature = (unsigned char *)malloc((size_t)derSignatureLength);
		if (derSignature == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
			goto ecc_end;
		}
		derPtr = derSignature;
		if (i2d_ECDSA_SIG(ecdsaSignature, &derPtr) != derSignatureLength) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}

		if (keyBits <= 256) {
			md = EVP_sha256();
		} else if (keyBits <= 384) {
			md = EVP_sha384();
		} else {
			md = EVP_sha512();
		}

		mdctx = EVP_MD_CTX_create();
		if (mdctx == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}
		result = EVP_DigestVerifyInit(mdctx, &pctx, md, NULL, key);
		if (result != 1) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto ecc_end;
		}
		result = EVP_DigestVerify(mdctx, derSignature, (size_t)derSignatureLength, message, messageLength);
		if (result == 1) {
			OPGP_ERROR_CREATE_NO_ERROR(status);
		} else if (result == 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
		} else {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		}

ecc_end:
		if (mdctx != NULL) {
			EVP_MD_CTX_destroy(mdctx);
		}
		if (ecdsaSignature != NULL) {
			ECDSA_SIG_free(ecdsaSignature);
		}
		if (r != NULL) {
			BN_free(r);
		}
		if (s != NULL) {
			BN_free(s);
		}
		if (derSignature != NULL) {
			free(derSignature);
		}
		goto end;
	}

	OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE));
end:
	return status;
}

OPGP_ERROR_STATUS validate_signature(PBYTE message, DWORD messageLength, OPGP_STRING PEMKeyFileName,
									char *passPhrase, PBYTE signature, DWORD signatureLength) {
	OPGP_ERROR_STATUS status;
	EVP_PKEY *key = NULL;
	FILE *PEMKeyFile = NULL;
	OPGP_LOG_START(_T("validate_signature"));

	if ((PEMKeyFileName == NULL) || (_tcslen(PEMKeyFileName) == 0)) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_FILENAME, OPGP_stringify_error(OPGP_ERROR_INVALID_FILENAME));
		goto end;
	}
	if (passPhrase == NULL) {
		passPhrase = "";
	}

	PEMKeyFile = _tfopen(PEMKeyFileName, _T("rb"));
	if (PEMKeyFile == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno));
		goto end;
	}

	if (!PEM_read_PUBKEY(PEMKeyFile, &key, NULL, passPhrase)) {
		ERR_clear_error();
		rewind(PEMKeyFile);
		if (!PEM_read_PrivateKey(PEMKeyFile, &key, NULL, passPhrase)) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto end;
		}
	}

	status = validate_signature_with_key(message, messageLength, key, signature, signatureLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	if (PEMKeyFile != NULL) {
		fclose(PEMKeyFile);
	}
	if (key != NULL) {
		EVP_PKEY_free(key);
	}
	OPGP_LOG_END(_T("validate_signature"), status);
	return status;
}

/**
 * Calculates a message authentication code using the left half key of a two key 3DES key
 * and the full key for the final operation.
 * Pads the message always with 0x80 and additional 0x00 until message length is a multiple of 8.
 * \param _3des_key [in] A 3DES key used to sign.
 * \param *message [in] The message to authenticate.
 * \param messageLength [in] The message length.
 * \param initialICV [in] The initial chaining vector.
 * \param mac [out] The calculated MAC.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_MAC_des_3des(BYTE _3des_key[16], BYTE *message, DWORD messageLength,
						  BYTE initialICV[8], BYTE mac[8]) {
	LONG result;
	OPGP_ERROR_STATUS status;
	int i,outl;
	EVP_CIPHER_CTX_define;
	BYTE des_key[8];
	BYTE _icv[8];
	OPGP_LOG_START(_T("calculate_MAC_des_3des"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	if (initialICV == NULL) {
		memcpy(_icv, ICV, 8);
	}
	else {
		memcpy(_icv, initialICV, 8);
	}
	/* If only one block */
	memcpy(mac, initialICV, 8);
//  DES CBC mode
	memcpy(des_key, _3des_key, 8);
	result = EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, des_key, _icv);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, mac,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	result = EVP_EncryptFinal_ex(ctx, mac,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_free(ctx);
//  3DES mode
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
	result = EVP_EncryptInit_ex(ctx, EVP_des_ede_cbc(), NULL, _3des_key, mac);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, mac,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	result = EVP_EncryptUpdate(ctx, mac,
		&outl, PADDING, 8 - (messageLength%8));
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_EncryptFinal_ex(ctx, mac,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);
	OPGP_LOG_END(_T("calculate_MAC_des_3des"), status);
	return status;
}


static OPGP_ERROR_STATUS build_confirmation_data(GP211_RECEIPT_DATA receiptData,
												 PBYTE confirmationData,
												 PDWORD confirmationDataLength) {
	OPGP_ERROR_STATUS status;
	DWORD i = 0;
	DWORD requiredLength;

	if (receiptData.confirmationCounterLength == 0 ||
		receiptData.confirmationCounterLength > sizeof(receiptData.confirmationCounter)) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
		goto end;
	}
	if (receiptData.cardUniqueDataLength > sizeof(receiptData.cardUniqueData)) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
		goto end;
	}
	requiredLength = 1 + receiptData.confirmationCounterLength + 1 + receiptData.cardUniqueDataLength;
	if (receiptData.tokenIdentifierPresent) {
		if (receiptData.tokenIdentifierLength > sizeof(receiptData.tokenIdentifier)) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
			goto end;
		}
		requiredLength += 1 + receiptData.tokenIdentifierLength;
	}
	if (receiptData.tokenDataDigestPresent) {
		if (receiptData.tokenDataDigestLength > sizeof(receiptData.tokenDataDigest)) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
			goto end;
		}
		requiredLength += 1 + receiptData.tokenDataDigestLength;
	}
	if (confirmationData == NULL || confirmationDataLength == NULL || *confirmationDataLength < requiredLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}

	confirmationData[i++] = receiptData.confirmationCounterLength;
	memcpy(confirmationData + i, receiptData.confirmationCounter, receiptData.confirmationCounterLength);
	i += receiptData.confirmationCounterLength;

	confirmationData[i++] = receiptData.cardUniqueDataLength;
	if (receiptData.cardUniqueDataLength > 0) {
		memcpy(confirmationData + i, receiptData.cardUniqueData, receiptData.cardUniqueDataLength);
		i += receiptData.cardUniqueDataLength;
	}

	if (receiptData.tokenIdentifierPresent) {
		confirmationData[i++] = receiptData.tokenIdentifierLength;
		if (receiptData.tokenIdentifierLength > 0) {
			memcpy(confirmationData + i, receiptData.tokenIdentifier, receiptData.tokenIdentifierLength);
			i += receiptData.tokenIdentifierLength;
		}
	}
	if (receiptData.tokenDataDigestPresent) {
		confirmationData[i++] = receiptData.tokenDataDigestLength;
		if (receiptData.tokenDataDigestLength > 0) {
			memcpy(confirmationData + i, receiptData.tokenDataDigest, receiptData.tokenDataDigestLength);
			i += receiptData.tokenDataDigestLength;
		}
	}

	*confirmationDataLength = i;
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	return status;
}

OPGP_ERROR_STATUS validate_receipt_ex(PBYTE validationData, DWORD validationDataLength,
							  PBYTE receipt, DWORD receiptLength,
							  PBYTE receiptKey, DWORD keyLength,
							  BYTE receiptKeyType,
							  OPGP_STRING PEMKeyFileName, char *passPhrase) {
	OPGP_ERROR_STATUS status;
	BYTE mac[16];
	OPGP_LOG_START(_T("validate_receipt_ex"));

	if (receipt == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}

	if (receiptKeyType == GP211_SCP02) {
		receiptKeyType = GP211_KEY_TYPE_DES;
	} else if (receiptKeyType == GP211_SCP03) {
		receiptKeyType = GP211_KEY_TYPE_AES;
	}

	switch (receiptKeyType) {
		case GP211_KEY_TYPE_DES:
		case GP211_KEY_TYPE_3DES:
		case GP211_KEY_TYPE_3DES_CBC:
		case GP211_KEY_TYPE_DES_CBC:
		case GP211_KEY_TYPE_DES_ECB:
			if (receiptLength != 8 || receiptKey == NULL || keyLength < 16) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
				goto end;
			}
			status = calculate_MAC_des_3des(receiptKey, validationData, validationDataLength, (PBYTE)ICV, mac);
			if (OPGP_ERROR_CHECK(status)) {
				goto end;
			}
			if (memcmp(mac, receipt, 8) != 0) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
				goto end;
			}
			break;
		case GP211_KEY_TYPE_AES:
			if (receiptLength != 16 || receiptKey == NULL || !(keyLength == 16 || keyLength == 24 || keyLength == 32)) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
				goto end;
			}
			status = calculate_MAC_aes(receiptKey, keyLength, validationData, validationDataLength, mac);
			if (OPGP_ERROR_CHECK(status)) {
				goto end;
			}
			if (memcmp(mac, receipt, 16) != 0) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_VALIDATION_FAILED, OPGP_stringify_error(OPGP_ERROR_VALIDATION_FAILED));
				goto end;
			}
			break;
		case GP211_KEY_TYPE_RSA:
		case GP211_KEY_TYPE_ECC:
			status = validate_signature(validationData, validationDataLength, PEMKeyFileName, passPhrase, receipt, receiptLength);
			if (OPGP_ERROR_CHECK(status)) {
				goto end;
			}
			break;
		default:
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE));
			goto end;
	}

	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	OPGP_LOG_END(_T("validate_receipt_ex"), status);
	return status;
}

OPGP_ERROR_STATUS validate_receipt(PBYTE validationData, DWORD validationDataLength,
							 BYTE receipt[16], PBYTE receiptKey, DWORD keyLength, BYTE secureChannelProtocol)
{
	OPGP_ERROR_STATUS status;
	DWORD receiptLength;
	BYTE receiptKeyType;
	OPGP_LOG_START(_T("validate_receipt"));

	if (secureChannelProtocol == GP211_SCP02) {
		receiptKeyType = GP211_KEY_TYPE_DES;
	} else if (secureChannelProtocol == GP211_SCP03) {
		receiptKeyType = GP211_KEY_TYPE_AES;
	} else {
		OPGP_ERROR_CREATE_ERROR(status, GP211_ERROR_INVALID_SCP, OPGP_stringify_error(GP211_ERROR_INVALID_SCP));
		goto end;
	}
	receiptLength = (receiptKeyType == GP211_KEY_TYPE_AES) ? 16 : 8;

	status = validate_receipt_ex(validationData, validationDataLength, receipt, receiptLength,
		receiptKey, keyLength, receiptKeyType, NULL, NULL);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	OPGP_LOG_END(_T("validate_receipt"), status);
	return status;
}

OPGP_ERROR_STATUS validate_delete_receipt(PBYTE receiptKey, DWORD keyLength, GP211_RECEIPT_DATA receiptData,
						   PBYTE AID, DWORD AIDLength,
						   BYTE receiptKeyType, OPGP_STRING PEMKeyFileName, char *passPhrase)
{
	OPGP_ERROR_STATUS status;
	DWORD i = 0;
	DWORD confirmationDataLength = 1 + receiptData.confirmationCounterLength + 1 + receiptData.cardUniqueDataLength;
	PBYTE confirmationData = NULL;
	PBYTE validationData = NULL;
	DWORD validationDataLength;
	OPGP_LOG_START(_T("validate_delete_receipt"));

	if (receiptData.tokenIdentifierPresent) {
		confirmationDataLength += 1 + receiptData.tokenIdentifierLength;
	}
	if (receiptData.tokenDataDigestPresent) {
		confirmationDataLength += 1 + receiptData.tokenDataDigestLength;
	}
	confirmationData = (PBYTE)malloc(confirmationDataLength);
	if (confirmationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	status = build_confirmation_data(receiptData, confirmationData, &confirmationDataLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	validationDataLength = confirmationDataLength + 1 + AIDLength;
	validationData = (PBYTE)malloc(validationDataLength);
	if (validationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	memcpy(validationData + i, confirmationData, confirmationDataLength);
	i += confirmationDataLength;
	validationData[i++] = (BYTE)AIDLength;
	if (AIDLength > 0) {
		memcpy(validationData + i, AID, AIDLength);
		i += AIDLength;
	}

	status = validate_receipt_ex(validationData, validationDataLength, receiptData.receipt, receiptData.receiptLength,
		receiptKey, keyLength, receiptKeyType, PEMKeyFileName, passPhrase);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	if (validationData) {
		free(validationData);
	}
	if (confirmationData) {
		free(confirmationData);
	}
	OPGP_LOG_END(_T("validate_delete_receipt"), status);
	return status;
}

/**
 * \param *secInfo [in, out] The pointer to the GP211_SECURITY_INFO structure returned by GP211_mutual_authentication().
 * \param data [in] The data to encrypt.
 * \param dataLength [in] The data length.
 * \param encryptedData [out] The encrypted data. No length checking is done. The buffer must have sufficient size, e.g. the next block size or twice the data size if unsure.
 * \param encryptedDataLength [out] The length of the encrypted data.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code  and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS encrypt_sensitive_data(GP211_SECURITY_INFO *secInfo,
	PBYTE data,
	DWORD dataLength,
	PBYTE encryptedData,
	PDWORD encryptedDataLength) {
	OPGP_ERROR_STATUS status;
	OPGP_LOG_START(_T("encrypt_sensitive_data"));
	if (secInfo->secureChannelProtocol == GP211_SCP04)
		return scp04_encrypt_dek(secInfo, data, dataLength, encryptedData, encryptedDataLength);
	// sensitive - encrypt
	// Initiation mode implicit
	if (secInfo->secureChannelProtocol == GP211_SCP02 && (secInfo->secureChannelProtocolImpl == GP211_SCP02_IMPL_i0B
		|| secInfo->secureChannelProtocolImpl == GP211_SCP02_IMPL_i1B
		|| secInfo->secureChannelProtocolImpl == GP211_SCP02_IMPL_i1A
		|| secInfo->secureChannelProtocolImpl == GP211_SCP02_IMPL_i0A)) {
		status = calculate_enc_cbc_SCP02(secInfo->dataEncryptionSessionKey, data, dataLength, encryptedData, encryptedDataLength);
	}
	else if (secInfo->secureChannelProtocol == GP211_SCP03) {
		status = calculate_enc_cbc_SCP03_min_padding(secInfo->dataEncryptionSessionKey, secInfo->keyLength, data, dataLength, (PBYTE)SCP03_ICV, encryptedData, encryptedDataLength);
	}
	else {
		// same for SCP01 and SCP02 in explicit mode
		status = calculate_enc_ecb_two_key_triple_des(secInfo->dataEncryptionSessionKey, data, dataLength, encryptedData, encryptedDataLength);
	}
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("encrypt_sensitive_data"), status);
	return status;
}

/**
 * \param *secInfo [in, out] The pointer to the GP211_SECURITY_INFO structure returned by GP211_mutual_authentication().
 * \param keyType [in] The key type. See GP211_KEY_TYPE_AES.
 * \param keyData [in] The key data.
 * \param keyDataLength [in] The key data length.
 * \param keyCheckValue [out] The key check value.
  * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code  and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_key_check_value(GP211_SECURITY_INFO *secInfo,
	BYTE keyType,
	PBYTE keyData,
	DWORD keyDataLength,
	BYTE keyCheckValue[3]) {
	OPGP_ERROR_STATUS status;
	BYTE dummy[16];
	DWORD dummyLength;
	BYTE keyCheckTest[16];
	OPGP_LOG_START(_T("calculate_key_check_value"));
	memset(keyCheckTest, 0, 16);
	if (keyType == GP211_KEY_TYPE_AES) {
		memset(keyCheckTest, 0x01, sizeof(keyCheckTest));
		status = calculate_enc_ecb_SCP03(keyData, keyDataLength, keyCheckTest, 16, dummy, &dummyLength);
	}
	else if (keyType == GP211_KEY_TYPE_SM4) {
		GP211_SECURITY_INFO sm4 = {0};
        if (keyDataLength != 16 || keyData == NULL) {
            OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE));
            goto end;
        }
        sm4.scp04Config = GP211_SCP04_SM4;
        sm4.keyLength = keyDataLength;
        memcpy(sm4.dataEncryptionSessionKey, keyData, keyDataLength);
        memset(keyCheckTest, 0x02, sizeof(keyCheckTest));
        dummyLength = sizeof(dummy);
        status = scp04_encrypt_dek(&sm4, keyCheckTest, 16, dummy, &dummyLength);
        OPENSSL_cleanse(&sm4, sizeof(sm4));
	}
	else {
		status = calculate_enc_ecb_two_key_triple_des(keyData, keyCheckTest, 8, dummy, &dummyLength);
	}
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	memcpy(keyCheckValue, dummy, 3);
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	OPGP_LOG_END(_T("calculate_key_check_value"), status);
	return status;
}

OPGP_ERROR_STATUS get_key_data_field(GP211_SECURITY_INFO *secInfo,
                                     PBYTE keyData,
                                     DWORD keyDataLength,
                                     BYTE keyType,
                                     PBYTE keyDataField,
                                     PDWORD keyDataFieldLength,
                                     BYTE keyCheckValue[3], BOOL includeKeyCheckValue) {
	OPGP_ERROR_STATUS status;
	DWORD i=0;
	BYTE encrypted_key[512];
	DWORD encrypted_key_length = sizeof(encrypted_key);
	LONG result;
	BOOL isSensitive;
	OPGP_LOG_START(_T("get_key_data_field"));
	isSensitive = (keyType == GP211_KEY_TYPE_AES || keyType == GP211_KEY_TYPE_3DES || keyType == GP211_KEY_TYPE_DES
		|| keyType == GP211_KEY_TYPE_SM4 || keyType == GP211_KEY_TYPE_3DES_CBC || keyType == GP211_KEY_TYPE_DES_CBC
		|| keyType == GP211_KEY_TYPE_DES_ECB || keyType == GP211_KEY_TYPE_RSA_PRIV_ENC_N || keyType == GP211_KEY_TYPE_RSA_PRIV_D
		|| keyType == GP211_KEY_TYPE_RSA_PRIV_P || keyType == GP211_KEY_TYPE_RSA_PRIV_Q || keyType == GP211_KEY_TYPE_RSA_PRIV_PQ
		|| keyType == GP211_KEY_TYPE_RSA_PRIV_DP1 || keyType == GP211_KEY_TYPE_RSA_PRIV_DQ1
		|| keyType == GP211_KEY_TYPE_ECC_PRIVATE);
	// set key type
	if (i+1 > *keyDataFieldLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}
	keyDataField[i++] = keyType;
	if (isSensitive) {
		status = encrypt_sensitive_data(secInfo, keyData, keyDataLength, encrypted_key, &encrypted_key_length);
		if (OPGP_ERROR_CHECK(status)) {
			goto end;
		}
		if (encrypted_key_length != keyDataLength) {
			// + n byte key component length field
			result = write_TLV_length(keyDataField, i, *keyDataFieldLength - i, (USHORT)(encrypted_key_length+1));
			if (result < 0) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
				goto end;
			}
			i+=result;
			result = write_TLV_length(keyDataField, i, *keyDataFieldLength - i, (USHORT)keyDataLength);
			if (result < 0) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
				goto end;
			}
			i+=result;
		}
		else {
			// not padded and no length must be specified
			result = write_TLV_length(keyDataField, i, *keyDataFieldLength - i, (USHORT)encrypted_key_length);
			if (result < 0) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
				goto end;
			}
			i+=result;
		}
        if (i > *keyDataFieldLength || encrypted_key_length > *keyDataFieldLength - i) {
            OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
            goto end;
        }
		memcpy(keyDataField+i, encrypted_key, encrypted_key_length);
		i+= encrypted_key_length;
	}
	else {
		result = write_TLV_length(keyDataField, i, *keyDataFieldLength - i, (USHORT)keyDataLength);
		if (result < 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		i+=result;
		if (i+keyDataLength > *keyDataFieldLength) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		// not sensitive - copy directly, no key component length is needed
		memcpy(keyDataField+i, keyData, keyDataLength);
		i+=keyDataLength;
	}
	if (includeKeyCheckValue) {
		if (isSensitive) {
			if (i+1+3 > *keyDataFieldLength) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
				goto end;
			}
			keyDataField[i++] = 0x03; // length of key check value
			status = calculate_key_check_value(secInfo, keyType, keyData, keyDataLength, keyCheckValue);
			if (OPGP_ERROR_CHECK(status)) {
				goto end;
			}
			memcpy(keyDataField+i, keyCheckValue, 3);
			i+=3;
		} else {
			if (i+1 > *keyDataFieldLength) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
				goto end;
			}
			keyDataField[i++] = 0;
		}
	}
	*keyDataFieldLength = i;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("get_key_data_field"), status);
	return status;
}

/**
 * Wraps a APDU with the necessary security information according to secInfo.
 * The wrappedapduCommand must be a buffer with enough space for the potential added padding for the encryption
 * and the MAC. The maximum possible extra space to the apduCommandLength is 8 bytes for the MAC plus 7 bytes for padding
 * and one Lc byte in the encryption process.
 * \param apduCommand [in] The command APDU.
 * \param apduCommandLength [in] The length of the command APDU.
 * \param wrappedApduCommand [out] The buffer for the wrapped APDU command.
 * \param wrappedApduCommandLength [in, out] The available and returned modified length of the wrappedApduCommand buffer.
 * \param *secInfo [in] The pointer to the GP211_SECURITY_INFO structure returned by GP211_mutual_authentication().
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS wrap_command(PBYTE apduCommand, DWORD apduCommandLength, PBYTE wrappedApduCommand, PDWORD wrappedApduCommandLength, GP211_SECURITY_INFO *secInfo) {
	OPGP_ERROR_STATUS status;
	DWORD lc = 0, le = 0;
	DWORD wrappedLength;
	BYTE mac[16]; // only first 8 bytes used by SCP01/02
	// 8 bytes reserved for MAC
	PBYTE encryption = NULL;
	DWORD encryptionLength = 0;
	BYTE caseAPDU;
	// padding is only needed for encryption
	DWORD paddingSize = 0;
	DWORD blockSize = 8;
	BOOL isExtended = 0;
	DWORD headerLength = 5;
	SCP_WRAP_COMMAND_CONTEXT wrapContext;

	OPGP_LOG_START(_T("wrap_command"));
	if (*wrappedApduCommandLength < apduCommandLength)
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
	memmove(wrappedApduCommand, apduCommand, apduCommandLength);

	if (secInfo && secInfo->secureChannelProtocol == GP211_SCP04 && secInfo->securityLevel)
		return scp04_wrap(secInfo, apduCommand, apduCommandLength, wrappedApduCommand, wrappedApduCommandLength);

	// trivial case, just return
	if (secInfo == NULL || secInfo->securityLevel == GP211_SCP02_SECURITY_LEVEL_NO_SECURE_MESSAGING
			|| secInfo->securityLevel == GP211_SCP01_SECURITY_LEVEL_NO_SECURE_MESSAGING
		|| secInfo->securityLevel == GP211_SCP03_SECURITY_LEVEL_NO_SECURE_MESSAGING) {
		*wrappedApduCommandLength = apduCommandLength;
		{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
	}

	if (parse_apdu_case(apduCommand, apduCommandLength, &caseAPDU, &lc, &le)) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_UNRECOGNIZED_APDU_COMMAND, OPGP_stringify_error(OPGP_ERROR_UNRECOGNIZED_APDU_COMMAND)); goto end; }
	}

	if (apduCommandLength >= 7 && apduCommand[4] == 0) {
		isExtended = 1;
		headerLength = 7;
	}

	switch(caseAPDU) {
		case 1:
		case 2:
			wrappedLength = 4;
			break;
		case 3:
		case 4:
			wrappedLength = lc + headerLength;
			break;
	}

	/*
	 * Philip Wendland: Check max length of APDU for Security Level 3.
	 * Added SCP03 stuff.
	 * Note: SCP03 AES uses padding to 16 bytes * X. The pad is bigger.
	 */
	if (((lc > 0 && secInfo->secureChannelProtocol == GP211_SCP01 && secInfo->securityLevel == GP211_SCP01_SECURITY_LEVEL_C_DEC_C_MAC)
		|| (secInfo->secureChannelProtocol == GP211_SCP02 &&
			(secInfo->securityLevel == GP211_SCP02_SECURITY_LEVEL_C_DEC_C_MAC
					|| secInfo->securityLevel == GP211_SCP02_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC))
		|| (lc > 0 && secInfo->secureChannelProtocol == GP211_SCP03
				&& (secInfo->securityLevel == GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC
						|| secInfo->securityLevel == GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC
						|| secInfo->securityLevel == GP211_SCP03_SECURITY_LEVEL_C_DEC_R_ENC_C_MAC_R_MAC)))
			) {

		if (secInfo->secureChannelProtocol == GP211_SCP03) {
			blockSize = 16;
		}
		// compute size of APDU with enc padding + MAC
		// padding 0x80 at least added or in SCP a length byte is prepended
		paddingSize = ((blockSize - ((lc + 1) % blockSize)) % blockSize) + 1;
	}
	// add padding + 8 byte MAC
	wrappedLength += paddingSize + 8;
	// there was no body before, add LC field length
	if (caseAPDU == 1 || caseAPDU == 2) {
		wrappedLength += headerLength - 4;
	}
	if (*wrappedApduCommandLength < wrappedLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}

	encryptionLength = lc + paddingSize + 16; // extra space for padding and SCP01 length byte
	encryption = (PBYTE)malloc(encryptionLength);
	if (encryption == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}

	wrapContext.caseAPDU = caseAPDU;
	wrapContext.lc = lc;
	wrapContext.wrappedLength = wrappedLength;
	wrapContext.paddingSize = paddingSize;
	wrapContext.headerLength = headerLength;
	wrapContext.isExtended = isExtended;

	status = scp_wrap_command_by_protocol(secInfo, apduCommand, wrappedApduCommand, &wrapContext, encryption, &encryptionLength, mac);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	// Set Le
	if (caseAPDU == 2 || caseAPDU == 4) {
		if (isExtended) {
			if (*wrappedApduCommandLength < wrappedLength + 2)
			{
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end;
			}
			wrappedApduCommand[wrappedLength] = (BYTE)(le >> 8);
			wrappedApduCommand[wrappedLength + 1] = (BYTE)(le & 0xFF);
			wrappedLength += 2;
		} else {
			if (*wrappedApduCommandLength < wrappedLength + 1)
			{
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end;
			}
			wrappedApduCommand[wrappedLength] = (BYTE)le;
			wrappedLength++;
		}
	}
	*wrappedApduCommandLength = wrappedLength;

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	if (encryption) free(encryption);

	OPGP_LOG_END(_T("wrap_command"), status);
	return status;
}

OPGP_ERROR_STATUS validate_install_receipt(PBYTE receiptKey, DWORD keyLength, GP211_RECEIPT_DATA receiptData,
						   PBYTE executableLoadFileAID, DWORD executableLoadFileAIDLength,
						   PBYTE applicationAID, DWORD applicationAIDLength,
						   BYTE receiptKeyType, OPGP_STRING PEMKeyFileName, char *passPhrase)
{
	OPGP_ERROR_STATUS status;
	DWORD i = 0;
	DWORD confirmationDataLength = 1 + receiptData.confirmationCounterLength + 1 + receiptData.cardUniqueDataLength;
	PBYTE confirmationData = NULL;
	PBYTE validationData = NULL;
	DWORD validationDataLength;
	OPGP_LOG_START(_T("validate_install_receipt"));

	if (receiptData.tokenIdentifierPresent) {
		confirmationDataLength += 1 + receiptData.tokenIdentifierLength;
	}
	if (receiptData.tokenDataDigestPresent) {
		confirmationDataLength += 1 + receiptData.tokenDataDigestLength;
	}
	confirmationData = (PBYTE)malloc(confirmationDataLength);
	if (confirmationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	status = build_confirmation_data(receiptData, confirmationData, &confirmationDataLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	validationDataLength = confirmationDataLength + 1 + executableLoadFileAIDLength + 1 + applicationAIDLength;
	validationData = (PBYTE)malloc(validationDataLength);
	if (validationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	memcpy(validationData + i, confirmationData, confirmationDataLength);
	i += confirmationDataLength;
	validationData[i++] = (BYTE)executableLoadFileAIDLength;
	if (executableLoadFileAIDLength > 0) {
		memcpy(validationData + i, executableLoadFileAID, executableLoadFileAIDLength);
		i += executableLoadFileAIDLength;
	}
	validationData[i++] = (BYTE)applicationAIDLength;
	if (applicationAIDLength > 0) {
		memcpy(validationData + i, applicationAID, applicationAIDLength);
		i += applicationAIDLength;
	}
	status = validate_receipt_ex(validationData, validationDataLength, receiptData.receipt, receiptData.receiptLength,
		receiptKey, keyLength, receiptKeyType, PEMKeyFileName, passPhrase);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	if (validationData) {
		free(validationData);
	}
	if (confirmationData) {
		free(confirmationData);
	}
	OPGP_LOG_END(_T("validate_install_receipt"), status);
	return status;
}

OPGP_ERROR_STATUS validate_load_receipt(PBYTE receiptKey, DWORD keyLength, GP211_RECEIPT_DATA receiptData,
						   PBYTE executableLoadFileAID, DWORD executableLoadFileAIDLength,
						   PBYTE securityDomainAID, DWORD securityDomainAIDLength,
						   BYTE receiptKeyType, OPGP_STRING PEMKeyFileName, char *passPhrase)
{
	OPGP_ERROR_STATUS status;
	DWORD i = 0;
	DWORD confirmationDataLength = 1 + receiptData.confirmationCounterLength + 1 + receiptData.cardUniqueDataLength;
	PBYTE confirmationData = NULL;
	PBYTE validationData = NULL;
	DWORD validationDataLength;
	OPGP_LOG_START(_T("validate_load_receipt"));

	if (receiptData.tokenIdentifierPresent) {
		confirmationDataLength += 1 + receiptData.tokenIdentifierLength;
	}
	if (receiptData.tokenDataDigestPresent) {
		confirmationDataLength += 1 + receiptData.tokenDataDigestLength;
	}
	confirmationData = (PBYTE)malloc(confirmationDataLength);
	if (confirmationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	status = build_confirmation_data(receiptData, confirmationData, &confirmationDataLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	validationDataLength = confirmationDataLength + 1 + executableLoadFileAIDLength + 1 + securityDomainAIDLength;
	validationData = (PBYTE)malloc(validationDataLength);
	if (validationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	memcpy(validationData + i, confirmationData, confirmationDataLength);
	i += confirmationDataLength;
	validationData[i++] = (BYTE)executableLoadFileAIDLength;
	if (executableLoadFileAIDLength > 0) {
		memcpy(validationData + i, executableLoadFileAID, executableLoadFileAIDLength);
		i += executableLoadFileAIDLength;
	}
	validationData[i++] = (BYTE)securityDomainAIDLength;
	if (securityDomainAIDLength > 0) {
		memcpy(validationData + i, securityDomainAID, securityDomainAIDLength);
		i += securityDomainAIDLength;
	}

	status = validate_receipt_ex(validationData, validationDataLength, receiptData.receipt, receiptData.receiptLength,
		receiptKey, keyLength, receiptKeyType, PEMKeyFileName, passPhrase);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	if (validationData) {
		free(validationData);
	}
	if (confirmationData) {
		free(confirmationData);
	}
	OPGP_LOG_END(_T("validate_load_receipt"), status);
	return status;
}

OPGP_ERROR_STATUS validate_extradition_receipt(PBYTE receiptKey, DWORD keyLength, GP211_RECEIPT_DATA receiptData,
						   PBYTE oldSecurityDomainAID, DWORD oldSecurityDomainAIDLength,
						   PBYTE newSecurityDomainAID, DWORD newSecurityDomainAIDLength,
						   PBYTE applicationOrExecutableLoadFileAID,
						   DWORD applicationOrExecutableLoadFileAIDLength,
						   BYTE receiptKeyType, OPGP_STRING PEMKeyFileName, char *passPhrase) {
	OPGP_ERROR_STATUS status;
	DWORD i = 0;
	DWORD confirmationDataLength = 1 + receiptData.confirmationCounterLength + 1 + receiptData.cardUniqueDataLength;
	PBYTE confirmationData = NULL;
	PBYTE validationData = NULL;
	DWORD validationDataLength;
	OPGP_LOG_START(_T("validate_extradition_receipt"));

	if (receiptData.tokenIdentifierPresent) {
		confirmationDataLength += 1 + receiptData.tokenIdentifierLength;
	}
	if (receiptData.tokenDataDigestPresent) {
		confirmationDataLength += 1 + receiptData.tokenDataDigestLength;
	}
	confirmationData = (PBYTE)malloc(confirmationDataLength);
	if (confirmationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	status = build_confirmation_data(receiptData, confirmationData, &confirmationDataLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	validationDataLength = confirmationDataLength
		+ 1 + oldSecurityDomainAIDLength
		+ 1 + applicationOrExecutableLoadFileAIDLength
		+ 1 + newSecurityDomainAIDLength;
	validationData = (PBYTE)malloc(validationDataLength);
	if (validationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	memcpy(validationData + i, confirmationData, confirmationDataLength);
	i += confirmationDataLength;
	validationData[i++] = (BYTE)oldSecurityDomainAIDLength;
	if (oldSecurityDomainAIDLength > 0) {
		memcpy(validationData + i, oldSecurityDomainAID, oldSecurityDomainAIDLength);
		i += oldSecurityDomainAIDLength;
	}
	validationData[i++] = (BYTE)applicationOrExecutableLoadFileAIDLength;
	if (applicationOrExecutableLoadFileAIDLength > 0) {
		memcpy(validationData + i, applicationOrExecutableLoadFileAID, applicationOrExecutableLoadFileAIDLength);
		i += applicationOrExecutableLoadFileAIDLength;
	}
	validationData[i++] = (BYTE)newSecurityDomainAIDLength;
	if (newSecurityDomainAIDLength > 0) {
		memcpy(validationData + i, newSecurityDomainAID, newSecurityDomainAIDLength);
		i += newSecurityDomainAIDLength;
	}

	status = validate_receipt_ex(validationData, validationDataLength, receiptData.receipt, receiptData.receiptLength,
		receiptKey, keyLength, receiptKeyType, PEMKeyFileName, passPhrase);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	if (validationData) {
		free(validationData);
	}
	if (confirmationData) {
		free(confirmationData);
	}
	OPGP_LOG_END(_T("validate_extradition_receipt"), status);
	return status;
}

OPGP_ERROR_STATUS validate_registry_update_receipt(PBYTE receiptKey, DWORD keyLength, GP211_RECEIPT_DATA receiptData,
						   PBYTE oldSecurityDomainAID, DWORD oldSecurityDomainAIDLength,
						   PBYTE applicationAID, DWORD applicationAIDLength,
						   PBYTE newSecurityDomainAID, DWORD newSecurityDomainAIDLength,
						   DWORD applicationPrivileges,
						   PBYTE registryUpdateParameters, DWORD registryUpdateParametersLength,
						   BYTE receiptKeyType, OPGP_STRING PEMKeyFileName, char *passPhrase) {
	OPGP_ERROR_STATUS status;
	DWORD i = 0;
	DWORD confirmationDataLength = 1 + receiptData.confirmationCounterLength + 1 + receiptData.cardUniqueDataLength;
	PBYTE confirmationData = NULL;
	PBYTE validationData = NULL;
	DWORD validationDataLength;
	BYTE privilegeLength = 0;
	OPGP_LOG_START(_T("validate_registry_update_receipt"));

	if (receiptData.tokenIdentifierPresent) {
		confirmationDataLength += 1 + receiptData.tokenIdentifierLength;
	}
	if (receiptData.tokenDataDigestPresent) {
		confirmationDataLength += 1 + receiptData.tokenDataDigestLength;
	}
	confirmationData = (PBYTE)malloc(confirmationDataLength);
	if (confirmationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	status = build_confirmation_data(receiptData, confirmationData, &confirmationDataLength);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}

	validationDataLength = confirmationDataLength
		+ 1 + oldSecurityDomainAIDLength
		+ 1 + applicationAIDLength
		+ 1 + newSecurityDomainAIDLength
		+ 1;

	if (applicationPrivileges & 0x00FFFF) {
		privilegeLength = 3;
	} else if (applicationPrivileges & 0xFF0000) {
		privilegeLength = 1;
	}
	validationDataLength += privilegeLength;

	if (registryUpdateParametersLength > 0) {
		if (registryUpdateParametersLength < 128) {
			validationDataLength += 1;
		} else if (registryUpdateParametersLength < 256) {
			validationDataLength += 2;
		} else {
			validationDataLength += 3;
		}
		validationDataLength += registryUpdateParametersLength;
	} else {
		validationDataLength += 1;
	}

	validationData = (PBYTE)malloc(validationDataLength);
	if (validationData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, ENOMEM, OPGP_stringify_error(ENOMEM));
		goto end;
	}
	memcpy(validationData + i, confirmationData, confirmationDataLength);
	i += confirmationDataLength;

	validationData[i++] = (BYTE)oldSecurityDomainAIDLength;
	if (oldSecurityDomainAIDLength > 0 && oldSecurityDomainAID != NULL) {
		memcpy(validationData + i, oldSecurityDomainAID, oldSecurityDomainAIDLength);
		i += oldSecurityDomainAIDLength;
	}

	validationData[i++] = (BYTE)applicationAIDLength;
	if (applicationAIDLength > 0 && applicationAID != NULL) {
		memcpy(validationData + i, applicationAID, applicationAIDLength);
		i += applicationAIDLength;
	}

	validationData[i++] = (BYTE)newSecurityDomainAIDLength;
	if (newSecurityDomainAIDLength > 0 && newSecurityDomainAID != NULL) {
		memcpy(validationData + i, newSecurityDomainAID, newSecurityDomainAIDLength);
		i += newSecurityDomainAIDLength;
	}

	validationData[i++] = privilegeLength;
	if (privilegeLength == 3) {
		validationData[i++] = (BYTE)((applicationPrivileges >> 16) & 0xFF);
		validationData[i++] = (BYTE)((applicationPrivileges >> 8) & 0xFF);
		validationData[i++] = (BYTE)(applicationPrivileges & 0xFF);
	} else if (privilegeLength == 1) {
		validationData[i++] = (BYTE)((applicationPrivileges >> 16) & 0xFF);
	}

	if (registryUpdateParametersLength > 0 && registryUpdateParameters != NULL) {
		LONG lenLen = write_TLV_length(validationData, i, validationDataLength - i, (USHORT)registryUpdateParametersLength);
		if (lenLen < 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		i += (DWORD)lenLen;
		memcpy(validationData + i, registryUpdateParameters, registryUpdateParametersLength);
		i += registryUpdateParametersLength;
	} else {
		validationData[i++] = 0x00;
	}

	status = validate_receipt_ex(validationData, validationDataLength, receiptData.receipt, receiptData.receiptLength,
		receiptKey, keyLength, receiptKeyType, PEMKeyFileName, passPhrase);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	OPGP_ERROR_CREATE_NO_ERROR(status);
end:
	if (validationData) {
		free(validationData);
	}
	if (confirmationData) {
		free(confirmationData);
	}
	OPGP_LOG_END(_T("validate_registry_update_receipt"), status);
	return status;
}

/**
 * \brief Calculates a R-MAC.
 * \param apduCommand [in] The APDU command.
 * \param apduCommandLength [in] The APDU command length.
 * \param responseApdu [in] The APDU response APDU.
 * \param responseApduLength [in] The APDU response APDU length.
 * \param *secInfo [in] The pointer to the GP211_SECURITY_INFO structure returned by GP211_mutual_authentication().
 * \param mac [out] The R-MAC.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS GP211_calculate_R_MAC(PBYTE apduCommand, DWORD apduCommandLength,
						   PBYTE responseApdu,
						   DWORD responseApduLength,
						   GP211_SECURITY_INFO *secInfo,
						   BYTE mac[8])
{
	OPGP_ERROR_STATUS status;
	PBYTE r_MacData = NULL;
	DWORD r_MacDataLength;
	DWORD offset=0;
	OPGP_LOG_START(_T("GP211_calculate_R_MAC"));
	r_MacDataLength = apduCommandLength + responseApduLength + 10;
	r_MacData = (PBYTE)malloc(r_MacDataLength);
	if (r_MacData == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}
	if (secInfo->secureChannelProtocol == GP211_SCP02) {
		BYTE caseAPDU;
		DWORD lc;
		DWORD le;
		DWORD headerLength = 5;
		if (parse_apdu_case(apduCommand, apduCommandLength, &caseAPDU, &lc, &le)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_UNRECOGNIZED_APDU_COMMAND, OPGP_stringify_error(OPGP_ERROR_UNRECOGNIZED_APDU_COMMAND)); goto end; }
		}
		if (apduCommandLength >= 7 && apduCommand[4] == 0) {
			headerLength = 7;
		}
		memcpy(r_MacData, apduCommand, 4);
		offset+=4;
		if (headerLength == 7) {
			r_MacData[offset++] = 0;
			r_MacData[offset++] = (BYTE)((lc >> 8) & 0xFF);
			r_MacData[offset++] = (BYTE)(lc & 0xFF);
		} else {
			r_MacData[offset++] = (BYTE)lc;
		}
		// copy data
		memcpy(r_MacData+offset, apduCommand+headerLength, lc);
		offset+=lc;
		// if R-MAC exists
		if (responseApduLength >= 10) {
			DWORD rMacLen = responseApduLength - 10;
			if (rMacLen > 255) {
				// This case is rare but for extended APDU we might need to support it.
				// However GP spec says for SCP02 R-MAC data field length is one byte.
				r_MacData[offset++] = (BYTE)rMacLen; 
			} else {
				r_MacData[offset++] = (BYTE)rMacLen;
			}
			memcpy(r_MacData+offset, responseApdu, rMacLen);
			offset += rMacLen;
		}
		else {
			r_MacData[offset++] = 0;
		}
		// copy SW
		memcpy(r_MacData+offset, responseApdu+responseApduLength-2, 2);
		offset+=2;
		r_MacDataLength = offset;
		status = calculate_MAC_des_3des(secInfo->R_MACSessionKey, r_MacData, r_MacDataLength, secInfo->lastR_MAC, mac);
		if (OPGP_ERROR_CHECK(status))
			goto end;
		{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
	}
	if (secInfo->secureChannelProtocol == GP211_SCP03) {
		BYTE scp03_mac[16];
		if (responseApduLength < 10) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}
		memcpy(r_MacData, responseApdu, responseApduLength-10);
		offset+=responseApduLength-10;
		// append SW
		memcpy(r_MacData+offset, responseApdu+responseApduLength-2, 2);
		offset+=2;
		status = calculate_CMAC_aes(secInfo->R_MACSessionKey, secInfo->keyLength, r_MacData, offset, secInfo->lastC_MAC, scp03_mac);
		if (OPGP_ERROR_CHECK(status)) {
			goto end;
		}
		memcpy(mac, scp03_mac, 8);
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	if (r_MacData) free(r_MacData);
	OPGP_LOG_END(_T("GP211_calculate_R_MAC"), status);
	return status;
}

/**
 * \param apduCommand [in] The command APDU.
 * \param apduCommandLength [in] The length of the command APDU.
 * \param responseApdu [in] The response data.
 * \param responseApduLength [in] The length of the response data.
 * \param unwrappedResponseApdu [out] The buffer for the unwrapped response APDU.
 * \param unwrappedResponseApduLength [in, out] The available and returned modified length of the unwrappedResponseAPDU buffer.
 * \param *secInfo [in] The pointer to the GP211_SECURITY_INFO structure returned by GP211_mutual_authentication().
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS unwrap_command(PBYTE apduCommand, DWORD apduCommandLength, PBYTE responseApdu,
				 DWORD responseApduLength, PBYTE unwrappedResponseApdu,
				 PDWORD unwrappedResponseApduLength, GP211_SECURITY_INFO *secInfo) {
	OPGP_ERROR_STATUS status;
	// 8 bytes reserved for MAC - 1 bytes for 0x80 padding at least
	BYTE decryption[246];
	DWORD decryptionLength = 246;
	BYTE ENC_ICV[16] = {0};
	DWORD sw;

    if (responseApduLength < 2) {
        OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
        return status;
    }
	if (secInfo && secInfo->secureChannelProtocol == GP211_SCP04)
		return scp04_unwrap(secInfo, responseApdu, responseApduLength, unwrappedResponseApdu, unwrappedResponseApduLength);

	status = GP211_check_R_MAC(apduCommand, apduCommandLength, responseApdu, responseApduLength, unwrappedResponseApdu,
			unwrappedResponseApduLength, secInfo);
	if (OPGP_ERROR_CHECK(status)) {
		goto end;
	}
	// decrypt for SCP03
	sw = get_short(responseApdu, responseApduLength-2);
	if (secInfo != NULL && secInfo->secureChannelProtocol == GP211_SCP03 &&
			secInfo->securityLevel == GP211_SCP03_SECURITY_LEVEL_C_DEC_R_ENC_C_MAC_R_MAC
			// more than status words
			&& responseApduLength > 2
			// SCP03:	No R-MAC shall be generated and no protection shall be applied to a response that includes an error status
			//word: in this case only the status word shall be returned in the response. All status words except '9000' and
			//warning status words (i.e. '62xx' and '63xx') shall be interpreted as error status words.
			&& (sw == 0x9000 || (sw >> 8) == 0x62 || (sw >> 8) == 0x63)
	) {

        // After GP211_check_R_MAC:
        //   unwrappedResponseApdu = [ciphertext][SW1][SW2]
        //   *unwrappedResponseApduLength = cipherLen + 2
        if (*unwrappedResponseApduLength < 2) {
            OPGP_ERROR_CREATE_ERROR(status,
                OPGP_ERROR_INSUFFICIENT_BUFFER,
                OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
            goto end;
        }

        DWORD cipherLen = *unwrappedResponseApduLength - 2;
        if (cipherLen > sizeof(decryption)) {
            OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
            goto end;
        }

        // calculate ICV for R-ENC
		status = calculate_enc_icv_SCP03(secInfo->encryptionSessionKey, secInfo->keyLength, secInfo->sessionEncryptionCounter - 1, ENC_ICV, 1);

        if (OPGP_ERROR_CHECK(status)) {
            goto end;
        }

        // decrypt just ciphertext (without SW)
		status = calculate_dec_cbc_SCP03(secInfo->encryptionSessionKey, secInfo->keyLength, unwrappedResponseApdu,
				cipherLen, ENC_ICV, decryption, &decryptionLength);

        if (OPGP_ERROR_CHECK(status)) {
            goto end;
        }

        // buffer overflow check (plaintext + SW)
        if (*unwrappedResponseApduLength < decryptionLength + 2) {
            OPGP_ERROR_CREATE_ERROR(status,
                OPGP_ERROR_INSUFFICIENT_BUFFER,
                OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
            goto end;
        }

        // copy plaintext
        memcpy(unwrappedResponseApdu, decryption, decryptionLength);

        // attach SW at the end of plaintext (from original response)  and set correct length
        unwrappedResponseApdu[decryptionLength]     = (BYTE)(sw >> 8);
        unwrappedResponseApdu[decryptionLength + 1] = (BYTE)(sw & 0xFF);

        *unwrappedResponseApduLength = decryptionLength + 2;

    }

    { OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    OPGP_LOG_END(_T("unwrap_command"), status);
    return status;
}

/**
 * \param apduCommand [in] The command APDU.
 * \param apduCommandLength [in] The length of the command APDU.
 * \param responseApdu [in] The response APDU.
 * \param responseApduLength [in] The length of the response APDU.
 * \param unwrappedResponseApdu [out] The buffer for the unwrapped response APDU.
 * \param unwrappedResponseApduLength [in, out] The available and returned modified length of the unwrappedResponseAPDU buffer.
 * \param *secInfo [in] The pointer to the GP211_SECURITY_INFO structure returned by GP211_mutual_authentication().
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS GP211_check_R_MAC(PBYTE apduCommand, DWORD apduCommandLength,
				 PBYTE responseApdu, DWORD responseApduLength,
				 PBYTE unwrappedResponseApdu, PDWORD unwrappedResponseApduLength,
				 GP211_SECURITY_INFO *secInfo) {
	OPGP_ERROR_STATUS status;
	BYTE mac[8];
	DWORD sw;
	OPGP_LOG_START(_T("GP211_check_R_MAC"));

	// trivial case, just return
	if (secInfo == NULL || secInfo->secureChannelProtocol == 0 || secInfo->secureChannelProtocol == GP211_SCP01
			|| (secInfo->secureChannelProtocol == GP211_SCP02 && (secInfo->securityLevel != GP211_SCP02_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC) &&
		(secInfo->securityLevel != GP211_SCP02_SECURITY_LEVEL_R_MAC) &&
		(secInfo->securityLevel != GP211_SCP02_SECURITY_LEVEL_C_MAC_R_MAC))
			||
			(secInfo->secureChannelProtocol == GP211_SCP03 && (secInfo->securityLevel != GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC) &&
					(secInfo->securityLevel != GP211_SCP03_SECURITY_LEVEL_C_DEC_R_ENC_C_MAC_R_MAC) &&
					(secInfo->securityLevel != GP211_SCP03_SECURITY_LEVEL_C_MAC_R_MAC))) {
		if (*unwrappedResponseApduLength < responseApduLength)
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
		memmove(unwrappedResponseApdu, responseApdu, responseApduLength);
		*unwrappedResponseApduLength = responseApduLength;
		{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
	}
	sw = get_short(responseApdu, responseApduLength-2);
// SCP03:	No R-MAC shall be generated and no protection shall be applied to a response that includes an error status
//word: in this case only the status word shall be returned in the response. All status words except '9000' and
//warning status words (i.e. '62xx' and '63xx') shall be interpreted as error status words.
	if ((sw == 0x9000 || (sw >> 8) == 0x62 || (sw >> 8) == 0x63) || secInfo->secureChannelProtocol != GP211_SCP03) {
		if (responseApduLength < 10) {
			OPGP_ERROR_CREATE_ERROR(status, GP211_ERROR_VALIDATION_R_MAC, OPGP_stringify_error(GP211_ERROR_VALIDATION_R_MAC));
			goto end;
		}
		status = GP211_calculate_R_MAC(apduCommand, apduCommandLength, responseApdu, responseApduLength, secInfo, mac);
		if (OPGP_ERROR_CHECK(status)) {
			goto end;
		}
	#ifdef OPGP_DEBUG
		OPGP_LOG_HEX(_T("check_R_MAC: received R-MAC: "), responseApdu+responseApduLength-10, 8);
		OPGP_LOG_HEX(_T("check_R_MAC: calculated R-MAC: "), mac, 8);
	#endif
		if (memcmp(mac, responseApdu+responseApduLength-10, 8)) {
			OPGP_ERROR_CREATE_ERROR(status, GP211_ERROR_VALIDATION_R_MAC, OPGP_stringify_error(GP211_ERROR_VALIDATION_R_MAC));
			goto end;
		}
		memcpy(secInfo->lastR_MAC, mac, 8);
		// remove R-MAC
		if (*unwrappedResponseApduLength < responseApduLength - 8)
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
		// - 8 bytes for MAC and 2 bytes for SW
		// use memmove, because the buffer may overlap
		memmove(unwrappedResponseApdu, responseApdu, responseApduLength - 10);
		// append SW
		memmove(unwrappedResponseApdu + responseApduLength - 10, responseApdu + responseApduLength - 2, 2);
		*unwrappedResponseApduLength = responseApduLength - 8;
	}
	else {
		memmove(unwrappedResponseApdu, responseApdu, responseApduLength);
		*unwrappedResponseApduLength = responseApduLength;
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:

	OPGP_LOG_END(_T("GP211_check_R_MAC"), status);
	return status;
}

static BOOL curve_name_equals(const char *curveName, const char *referenceName) {
	return curveName != NULL && referenceName != NULL && strcmp(curveName, referenceName) == 0;
}

static BOOL get_ecc_key_parameter_reference(const char *curveName, BYTE *eccKeyComponentType, BYTE *keyParameterReference) {
	if (curve_name_equals(curveName, "prime256v1") || curve_name_equals(curveName, "secp256r1")
			|| curve_name_equals(curveName, "P-256")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_P256;
		return 1;
	}
	if (curve_name_equals(curveName, "secp384r1") || curve_name_equals(curveName, "P-384")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_P384;
		return 1;
	}
	if (curve_name_equals(curveName, "secp521r1") || curve_name_equals(curveName, "P-521")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_P521;
		return 1;
	}
	if (curve_name_equals(curveName, "brainpoolP256r1")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_BRAINPOOLP256R1;
		return 1;
	}
	if (curve_name_equals(curveName, "brainpoolP256t1")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_BRAINPOOLP256T1;
		return 1;
	}
	if (curve_name_equals(curveName, "brainpoolP384r1")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_BRAINPOOLP384R1;
		return 1;
	}
	if (curve_name_equals(curveName, "brainpoolP384t1")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_BRAINPOOLP384T1;
		return 1;
	}
	if (curve_name_equals(curveName, "brainpoolP512r1")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_BRAINPOOLP512R1;
		return 1;
	}
	if (curve_name_equals(curveName, "brainpoolP512t1")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_BRAINPOOLP512T1;
		return 1;
	}
	if (curve_name_equals(curveName, "SM2") || curve_name_equals(curveName, "sm2")
			|| curve_name_equals(curveName, "sm2p256v1") || curve_name_equals(curveName, "id-sm2")) {
		*eccKeyComponentType = GP211_KEY_TYPE_ECC_SM2_PUBLIC_OR_PRIVATE;
		*keyParameterReference = GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_SM2P256V1;
		return 1;
	}
	return 0;
}

static BOOL bn_to_fixed_length_bytes(const BIGNUM *value, DWORD fixedLength, PBYTE out, DWORD outSize, PDWORD outLength) {
	int valueLength;
	if (value == NULL || out == NULL || outLength == NULL || fixedLength == 0 || fixedLength > outSize) {
		return 0;
	}
	valueLength = BN_num_bytes(value);
	if (valueLength < 0 || (DWORD)valueLength > fixedLength) {
		return 0;
	}
	memset(out, 0, fixedLength);
	if (valueLength > 0 && BN_bn2bin(value, out + (fixedLength - (DWORD)valueLength)) != valueLength) {
		return 0;
	}
	*outLength = fixedLength;
	return 1;
}

static BOOL bn_to_minimal_length_bytes(const BIGNUM *value, PBYTE out, DWORD outSize, PDWORD outLength) {
	int valueLength;
	if (value == NULL || out == NULL || outLength == NULL || outSize == 0) {
		return 0;
	}
	valueLength = BN_num_bytes(value);
	if (valueLength < 0 || (DWORD)valueLength > outSize) {
		return 0;
	}
	if (valueLength == 0) {
		out[0] = 0;
		*outLength = 1;
		return 1;
	}
	if (BN_bn2bin(value, out) != valueLength) {
		return 0;
	}
	*outLength = (DWORD)valueLength;
	return 1;
}

OPGP_ERROR_STATUS generate_ecc_keypair(int curveNid,
		PBYTE privateKey, PDWORD privateKeyLength,
		PBYTE publicKey, PDWORD publicKeyLength) {
	OPGP_ERROR_STATUS status;
	EC_KEY *ec = NULL;
	const EC_GROUP *group;
	const EC_POINT *point;
	const BIGNUM *privateBn;
	size_t encodedPublicLength;
	int privateLength;

	OPGP_LOG_START(_T("generate_ecc_keypair"));

	if (curveNid == NID_undef) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE)); goto end; }
	}
	if (privateKey == NULL || privateKeyLength == NULL || publicKey == NULL || publicKeyLength == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA)); goto end; }
	}

	ec = EC_KEY_new_by_curve_name(curveNid);
	if (ec == NULL || EC_KEY_generate_key(ec) != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	group = EC_KEY_get0_group(ec);
	point = EC_KEY_get0_public_key(ec);
	privateBn = EC_KEY_get0_private_key(ec);
	if (group == NULL || point == NULL || privateBn == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	encodedPublicLength = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
	if (encodedPublicLength == 0 || encodedPublicLength > *publicKeyLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
	}
	if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
			publicKey, *publicKeyLength, NULL) != encodedPublicLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*publicKeyLength = (DWORD)encodedPublicLength;

	privateLength = BN_num_bytes(privateBn);
	if (privateLength <= 0 || (DWORD)privateLength > *privateKeyLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
	}
	if (BN_bn2bin(privateBn, privateKey) != privateLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*privateKeyLength = (DWORD)privateLength;

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	if (ec != NULL) {
		EC_KEY_free(ec);
	}
	OPGP_LOG_END(_T("generate_ecc_keypair"), status);
	return status;
}

OPGP_ERROR_STATUS calculate_ecc_shared_secret(int curveNid,
		PBYTE privateKey, DWORD privateKeyLength,
		PBYTE peerPublicKey, DWORD peerPublicKeyLength,
		PBYTE sharedSecret, PDWORD sharedSecretLength) {
	OPGP_ERROR_STATUS status;
	EC_KEY *localEc = NULL;
	EC_KEY *peerEc = NULL;
	const EC_GROUP *group;
	BIGNUM *privateBn = NULL;
	EC_POINT *peerPoint = NULL;
	EVP_PKEY *localPkey = NULL;
	EVP_PKEY *peerPkey = NULL;
	EVP_PKEY_CTX *deriveCtx = NULL;
	size_t derivedLength;
	int result;

	OPGP_LOG_START(_T("calculate_ecc_shared_secret"));

	if (curveNid == NID_undef) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE)); goto end; }
	}
	if (privateKey == NULL || privateKeyLength == 0 || peerPublicKey == NULL || peerPublicKeyLength == 0
			|| sharedSecret == NULL || sharedSecretLength == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA)); goto end; }
	}

	localEc = EC_KEY_new_by_curve_name(curveNid);
	peerEc = EC_KEY_new_by_curve_name(curveNid);
	if (localEc == NULL || peerEc == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	privateBn = BN_bin2bn(privateKey, (int)privateKeyLength, NULL);
	if (privateBn == NULL || EC_KEY_set_private_key(localEc, privateBn) != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	group = EC_KEY_get0_group(peerEc);
	if (group == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	peerPoint = EC_POINT_new(group);
	if (peerPoint == NULL || EC_POINT_oct2point(group, peerPoint, peerPublicKey, peerPublicKeyLength, NULL) != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	if (EC_KEY_set_public_key(peerEc, peerPoint) != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	localPkey = EVP_PKEY_new();
	peerPkey = EVP_PKEY_new();
	if (localPkey == NULL || peerPkey == NULL
			|| EVP_PKEY_set1_EC_KEY(localPkey, localEc) != 1
			|| EVP_PKEY_set1_EC_KEY(peerPkey, peerEc) != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	deriveCtx = EVP_PKEY_CTX_new(localPkey, NULL);
	if (deriveCtx == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_PKEY_derive_init(deriveCtx);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_PKEY_derive_set_peer(deriveCtx, peerPkey);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_PKEY_derive(deriveCtx, NULL, &derivedLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	if (derivedLength > *sharedSecretLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
	}
	result = EVP_PKEY_derive(deriveCtx, sharedSecret, &derivedLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*sharedSecretLength = (DWORD)derivedLength;
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }

end:
	if (deriveCtx != NULL) {
		EVP_PKEY_CTX_free(deriveCtx);
	}
	if (peerPkey != NULL) {
		EVP_PKEY_free(peerPkey);
	}
	if (localPkey != NULL) {
		EVP_PKEY_free(localPkey);
	}
	if (peerPoint != NULL) {
		EC_POINT_free(peerPoint);
	}
	if (privateBn != NULL) {
		BN_free(privateBn);
	}
	if (peerEc != NULL) {
		EC_KEY_free(peerEc);
	}
	if (localEc != NULL) {
		EC_KEY_free(localEc);
	}
	OPGP_LOG_END(_T("calculate_ecc_shared_secret"), status);
	return status;
}

static BOOL is_ascii_whitespace(BYTE value) {
	return value == 0x20 || value == 0x09 || value == 0x0A || value == 0x0D || value == 0x0B || value == 0x0C;
}

BOOL contains_pem_certificate_header(const BYTE *data, DWORD dataLength) {
	static const char pemHeader[] = "-----BEGIN CERTIFICATE-----";
	DWORD i;
	size_t headerLength = sizeof(pemHeader) - 1;

	if (data == NULL || dataLength < headerLength) {
		return 0;
	}
	for (i = 0; i <= dataLength - headerLength; i++) {
		if (memcmp(data + i, pemHeader, headerLength) == 0) {
			return 1;
		}
	}
	return 0;
}

OPGP_ERROR_STATUS convert_pem_certificate_list_to_der(const BYTE *pemData, DWORD pemDataLength,
		PBYTE derData, PDWORD derDataLength) {
	OPGP_ERROR_STATUS status;
	BIO *bio = NULL;
	DWORD outputOffset = 0;
	DWORD certificateCount = 0;
	size_t pending;
	BYTE trailingData[128];

	if (pemData == NULL || pemDataLength == 0 || derData == NULL || derDataLength == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		return status;
	}

	bio = BIO_new_mem_buf(pemData, (int)pemDataLength);
	if (bio == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}

	while (1) {
		char *name = NULL;
		char *header = NULL;
		unsigned char *decoded = NULL;
		long decodedLength = 0;
		int decodeResult = PEM_read_bio(bio, &name, &header, &decoded, &decodedLength);

		if (decodeResult != 1) {
			OPENSSL_free(name);
			OPENSSL_free(header);
			OPENSSL_free(decoded);
			break;
		}

		if (name == NULL || strcmp(name, "CERTIFICATE") != 0 || decoded == NULL || decodedLength <= 0) {
			OPENSSL_free(name);
			OPENSSL_free(header);
			OPENSSL_free(decoded);
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}

		if ((DWORD)decodedLength > *derDataLength - outputOffset) {
			OPENSSL_free(name);
			OPENSSL_free(header);
			OPENSSL_free(decoded);
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}

		memcpy(derData + outputOffset, decoded, (size_t)decodedLength);
		outputOffset += (DWORD)decodedLength;
		certificateCount++;

		OPENSSL_free(name);
		OPENSSL_free(header);
		OPENSSL_free(decoded);
	}

	if (certificateCount == 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	pending = BIO_ctrl_pending(bio);
	while (pending > 0) {
		int readLength = BIO_read(bio, trailingData, sizeof(trailingData));
		DWORD i;
		if (readLength <= 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}
		for (i = 0; i < (DWORD)readLength; i++) {
			if (!is_ascii_whitespace(trailingData[i])) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
				goto end;
			}
		}
		pending = BIO_ctrl_pending(bio);
	}

	*derDataLength = outputOffset;
	OPGP_ERROR_CREATE_NO_ERROR(status);

end:
	if (bio != NULL) {
		BIO_free(bio);
	}
	ERR_clear_error();
	return status;
}

OPGP_ERROR_STATUS convert_der_certificate_list_to_pem(const BYTE *derData, DWORD derDataLength,
		PBYTE pemData, PDWORD pemDataLength) {
	OPGP_ERROR_STATUS status;
	BIO *bio = NULL;
	DWORD offset = 0;
	DWORD certificateCount = 0;
	size_t pending;
	int readLength;

	if (derData == NULL || derDataLength == 0 || pemData == NULL || pemDataLength == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		return status;
	}

	bio = BIO_new(BIO_s_mem());
	if (bio == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}

	while (offset < derDataLength) {
		GP_SIMPLE_TLV certificateTlv;
		LONG parseResult = parse_simple_tlv(derData + offset, derDataLength - offset, &certificateTlv);
		const unsigned char *parsePtr;
		X509 *certificate = NULL;

		if (parseResult < 0 || certificateTlv.tag != 0x30 || certificateTlv.tlvLength == 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}

		parsePtr = derData + offset;
		certificate = d2i_X509(NULL, &parsePtr, (long)certificateTlv.tlvLength);
		if (certificate == NULL || parsePtr != derData + offset + certificateTlv.tlvLength) {
			if (certificate != NULL) {
				X509_free(certificate);
			}
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}

		if (PEM_write_bio_X509(bio, certificate) != 1) {
			X509_free(certificate);
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto end;
		}
		X509_free(certificate);

		offset += certificateTlv.tlvLength;
		certificateCount++;
	}

	if (certificateCount == 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	pending = BIO_ctrl_pending(bio);
	if (pending > *pemDataLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}

	readLength = BIO_read(bio, pemData, (int)pending);
	if (readLength < 0 || (size_t)readLength != pending) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	*pemDataLength = (DWORD)readLength;
	OPGP_ERROR_CREATE_NO_ERROR(status);

end:
	if (bio != NULL) {
		BIO_free(bio);
	}
	ERR_clear_error();
	return status;
}

typedef struct {
	const BYTE *data;
	DWORD length;
	X509 *certificate;
	BOOL emitted;
} SCP11_X509_CHAIN_CERTIFICATE;

OPGP_ERROR_STATUS prepare_scp11_der_x509_certificate_chain(const BYTE *derData, DWORD derDataLength,
		PBYTE preparedData, PDWORD preparedDataLength) {
	OPGP_ERROR_STATUS status;
	SCP11_X509_CHAIN_CERTIFICATE *certificates = NULL;
	DWORD certificateCount = 0;
	DWORD emittedCertificateCount = 0;
	DWORD offset = 0;
	DWORD outputOffset = 0;
	DWORD i;
	BOOL parseFailed = 0;

	if (derData == NULL || derDataLength == 0 || preparedData == NULL || preparedDataLength == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		return status;
	}

	while (offset < derDataLength) {
		GP_SIMPLE_TLV certificateTlv;
		LONG parseResult = parse_simple_tlv(derData + offset, derDataLength - offset, &certificateTlv);
		const unsigned char *parsePtr;
		SCP11_X509_CHAIN_CERTIFICATE *newCertificates;

		if (parseResult < 0 || certificateTlv.tag != 0x30 || certificateTlv.tlvLength == 0) {
			parseFailed = 1;
			break;
		}

		newCertificates = (SCP11_X509_CHAIN_CERTIFICATE*)realloc(certificates,
				sizeof(SCP11_X509_CHAIN_CERTIFICATE) * (certificateCount + 1));
		if (newCertificates == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		certificates = newCertificates;
		memset(&certificates[certificateCount], 0, sizeof(certificates[certificateCount]));
		certificates[certificateCount].data = derData + offset;
		certificates[certificateCount].length = certificateTlv.tlvLength;

		parsePtr = derData + offset;
		certificates[certificateCount].certificate = d2i_X509(NULL, &parsePtr, (long)certificateTlv.tlvLength);
		if (certificates[certificateCount].certificate == NULL
				|| parsePtr != derData + offset + certificateTlv.tlvLength) {
			parseFailed = 1;
			break;
		}

		offset += certificateTlv.tlvLength;
		certificateCount++;
	}

	if (parseFailed || certificateCount <= 1) {
		if (derDataLength > *preparedDataLength) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		memcpy(preparedData, derData, derDataLength);
		*preparedDataLength = derDataLength;
		OPGP_ERROR_CREATE_NO_ERROR(status);
		goto end;
	}

	while (emittedCertificateCount < certificateCount) {
		BOOL found = 0;
		for (i = 0; i < certificateCount; i++) {
			DWORD j;
			BOOL hasIssuerInRemainingChain = 0;

			if (certificates[i].emitted) {
				continue;
			}
			for (j = 0; j < certificateCount; j++) {
				if (i == j || certificates[j].emitted) {
					continue;
				}
				if (X509_NAME_cmp(X509_get_issuer_name(certificates[i].certificate),
							X509_get_subject_name(certificates[j].certificate)) == 0) {
					hasIssuerInRemainingChain = 1;
					break;
				}
			}
			if (!hasIssuerInRemainingChain) {
				BOOL selfIssued = X509_NAME_cmp(X509_get_issuer_name(certificates[i].certificate),
						X509_get_subject_name(certificates[i].certificate)) == 0;
				certificates[i].emitted = 1;
				emittedCertificateCount++;
				found = 1;
				if (!selfIssued || outputOffset > 0) {
					if (certificates[i].length > *preparedDataLength - outputOffset) {
						OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
						goto end;
					}
					memcpy(preparedData + outputOffset, certificates[i].data, certificates[i].length);
					outputOffset += certificates[i].length;
				}
				break;
			}
		}
		if (!found) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}
	}

	if (outputOffset == 0) {
		if (derDataLength > *preparedDataLength) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		memcpy(preparedData, derData, derDataLength);
		outputOffset = derDataLength;
	}

	*preparedDataLength = outputOffset;
	OPGP_ERROR_CREATE_NO_ERROR(status);

end:
	if (certificates != NULL) {
		for (i = 0; i < certificateCount; i++) {
			if (certificates[i].certificate != NULL) {
				X509_free(certificates[i].certificate);
			}
		}
		free(certificates);
	}
	ERR_clear_error();
	return status;
}

static OPGP_ERROR_STATUS extract_scp11_legacy_authority_identifier(const BYTE *certificateData,
		DWORD certificateDataLength, PBYTE authorityIdentifier, PDWORD authorityIdentifierLength) {
	OPGP_ERROR_STATUS status;
	GP_SIMPLE_TLV certificateTlv;
	GP_SIMPLE_TLV innerTlv;
	DWORD offset = 0;

	if (parse_simple_tlv(certificateData, certificateDataLength, &certificateTlv) < 0
			|| certificateTlv.tag != 0x7F21 || certificateTlv.tlvLength != certificateDataLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		return status;
	}

	while (offset < certificateTlv.length) {
		LONG result = parse_simple_tlv(certificateTlv.value + offset, certificateTlv.length - offset, &innerTlv);
		if (result < 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			return status;
		}
		if (innerTlv.tag == 0x42) {
			if (innerTlv.length == 0 || innerTlv.length > *authorityIdentifierLength) {
				OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
				return status;
			}
			memcpy(authorityIdentifier, innerTlv.value, innerTlv.length);
			*authorityIdentifierLength = innerTlv.length;
			OPGP_ERROR_CREATE_NO_ERROR(status);
			return status;
		}
		offset += innerTlv.tlvLength;
	}

	OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
	return status;
}

static OPGP_ERROR_STATUS extract_x509_authority_key_identifier(const BYTE *certificateData,
		DWORD certificateDataLength, PBYTE authorityIdentifier, PDWORD authorityIdentifierLength) {
	OPGP_ERROR_STATUS status;
	X509 *certificate = NULL;
	AUTHORITY_KEYID *authorityKeyIdentifier = NULL;
	const unsigned char *parsePtr;
	int keyIdLength;

	parsePtr = certificateData;
	certificate = d2i_X509(NULL, &parsePtr, (long)certificateDataLength);
	if (certificate == NULL || parsePtr != certificateData + certificateDataLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	authorityKeyIdentifier = X509_get_ext_d2i(certificate, NID_authority_key_identifier, NULL, NULL);
	if (authorityKeyIdentifier == NULL || authorityKeyIdentifier->keyid == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	keyIdLength = ASN1_STRING_length(authorityKeyIdentifier->keyid);
	if (keyIdLength <= 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}
	if ((DWORD)keyIdLength > *authorityIdentifierLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}
	memcpy(authorityIdentifier, ASN1_STRING_get0_data(authorityKeyIdentifier->keyid),
			(size_t)keyIdLength);
	*authorityIdentifierLength = (DWORD)keyIdLength;
	OPGP_ERROR_CREATE_NO_ERROR(status);

end:
	if (authorityKeyIdentifier != NULL) {
		AUTHORITY_KEYID_free(authorityKeyIdentifier);
	}
	if (certificate != NULL) {
		X509_free(certificate);
	}
	ERR_clear_error();
	return status;
}

OPGP_ERROR_STATUS extract_scp11_ca_kloc_identifier_from_certificate_chain(const BYTE *certificateChainData,
		DWORD certificateChainDataLength, PBYTE authorityIdentifier, PDWORD authorityIdentifierLength) {
	OPGP_ERROR_STATUS status;
	GP_SIMPLE_TLV outerTlv;
	GP_SIMPLE_TLV firstCertificateTlv;
	const BYTE *certificateList;
	DWORD certificateListLength;
	PBYTE preparedCertificateList = NULL;
	DWORD preparedCertificateListLength = 0;

	if (certificateChainData == NULL || certificateChainDataLength == 0
			|| authorityIdentifier == NULL || authorityIdentifierLength == NULL
			|| *authorityIdentifierLength == 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		return status;
	}

	if (parse_simple_tlv(certificateChainData, certificateChainDataLength, &outerTlv) > 0
			&& outerTlv.tag == 0xBF21 && outerTlv.tlvLength == certificateChainDataLength) {
		certificateList = outerTlv.value;
		certificateListLength = outerTlv.length;
	} else {
		certificateList = certificateChainData;
		certificateListLength = certificateChainDataLength;
	}

	if (parse_simple_tlv(certificateList, certificateListLength, &firstCertificateTlv) < 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	if (firstCertificateTlv.tag == 0x30) {
		preparedCertificateList = (PBYTE)malloc(certificateListLength);
		if (preparedCertificateList == NULL) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		preparedCertificateListLength = certificateListLength;
		status = prepare_scp11_der_x509_certificate_chain(certificateList, certificateListLength,
				preparedCertificateList, &preparedCertificateListLength);
		if (OPGP_ERROR_CHECK(status)) {
			goto end;
		}
		certificateList = preparedCertificateList;
		certificateListLength = preparedCertificateListLength;
		if (parse_simple_tlv(certificateList, certificateListLength, &firstCertificateTlv) < 0
				|| firstCertificateTlv.tag != 0x30) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
			goto end;
		}
		status = extract_x509_authority_key_identifier(certificateList,
				firstCertificateTlv.tlvLength, authorityIdentifier, authorityIdentifierLength);
		goto end;
	}

	if (firstCertificateTlv.tag == 0x7F21) {
		status = extract_scp11_legacy_authority_identifier(certificateList,
				firstCertificateTlv.tlvLength, authorityIdentifier, authorityIdentifierLength);
		goto end;
	}

	OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));

end:
	if (preparedCertificateList != NULL) {
		free(preparedCertificateList);
	}
	return status;
}

OPGP_ERROR_STATUS read_certificate_file(OPGP_STRING PEMKeyFileName, char *passPhrase, PBYTE certificateData,
		PDWORD certificateDataLength) {
	OPGP_ERROR_STATUS status;
	FILE *certificateFile = NULL;
	X509 *certificate = NULL;
	int derLength;
	unsigned char *writePtr;
	size_t readLength;
	long fileLength;

	if (PEMKeyFileName == NULL || _tcslen(PEMKeyFileName) == 0 || certificateData == NULL || certificateDataLength == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_FILENAME, OPGP_stringify_error(OPGP_ERROR_INVALID_FILENAME));
		return status;
	}

	certificateFile = _tfopen(PEMKeyFileName, _T("rb"));
	if (certificateFile == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno));
		return status;
	}

	certificate = PEM_read_X509(certificateFile, NULL, NULL, passPhrase);
	if (certificate != NULL) {
		derLength = i2d_X509(certificate, NULL);
		if (derLength <= 0) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto end;
		}
		if ((DWORD)derLength > *certificateDataLength) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			goto end;
		}
		writePtr = certificateData;
		if (i2d_X509(certificate, &writePtr) != derLength) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
			goto end;
		}
		*certificateDataLength = (DWORD)derLength;
		OPGP_ERROR_CREATE_NO_ERROR(status);
		goto end;
	}

	if (fseek(certificateFile, 0, SEEK_END) != 0) {
		OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno));
		goto end;
	}
	fileLength = ftell(certificateFile);
	if (fileLength < 0) {
		OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno));
		goto end;
	}
	if ((DWORD)fileLength > *certificateDataLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}
	if (fseek(certificateFile, 0, SEEK_SET) != 0) {
		OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno));
		goto end;
	}
	readLength = fread(certificateData, 1, (size_t)fileLength, certificateFile);
	if ((long)readLength != fileLength) {
		OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno));
		goto end;
	}
	*certificateDataLength = (DWORD)readLength;
	OPGP_ERROR_CREATE_NO_ERROR(status);

end:
	if (certificate != NULL) {
		X509_free(certificate);
	}
	if (certificateFile != NULL) {
		fclose(certificateFile);
	}
	return status;
}

/**
 * \param PEMKeyFileName [in] The key file.
 * \param *passPhrase [in] The passphrase. Must be an ASCII string.
 * \param rsaModulus [out] The RSA modulus.
 * \param rsaModulusLength [inout]  The RSA modules length passed in and returned.
 * \param rsaExponent [out] The RSA exponent.
 */
OPGP_ERROR_STATUS read_public_rsa_key(OPGP_STRING PEMKeyFileName, char *passPhrase, PBYTE rsaModulus, PDWORD rsaModulusLength, LONG *rsaExponent) {
	OPGP_ERROR_STATUS status;
	EVP_PKEY *key = NULL;
	FILE *PEMKeyFile = NULL;
#ifndef OPENSSL3
	RSA* rsa = NULL;
#endif
	BIGNUM *n = NULL;
    BIGNUM *e = NULL;
    BYTE eLength;
    int nLength;
#ifdef OPENSSL3
    OSSL_PARAM *params = NULL;
    OSSL_PARAM *_n;
	OSSL_PARAM *_e;
#endif
	OPGP_LOG_START(_T("read_public_rsa_key"));
	if (PEMKeyFileName == NULL || _tcslen(PEMKeyFileName) == 0)
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_FILENAME, OPGP_stringify_error(OPGP_ERROR_INVALID_FILENAME)); goto end; }
	PEMKeyFile = _tfopen(PEMKeyFileName, _T("rb"));
	if (PEMKeyFile == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno)); goto end; }
	}
	key = EVP_PKEY_new();
	if (!PEM_read_PUBKEY(PEMKeyFile, &key, NULL, passPhrase)) {
        /* If it fails, it might be a private key from which we can also get the public key */
        rewind(PEMKeyFile);
        if (!PEM_read_PrivateKey(PEMKeyFile, &key, NULL, passPhrase)) {
            { OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
        }
	};
#ifndef OPENSSL3
	rsa = EVP_PKEY_get1_RSA(key);
	if (rsa == NULL) {
        { OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	#if OPENSSL_VERSION_NUMBER < 0x10100000L
	n = rsa->n;
	e = rsa->e;
	*rsaExponent = (LONG)rsa->e->d[0];
	memcpy(rsaModulus, rsa->n->d, sizeof(unsigned long)*rsa->n->top);
	goto exit;
	#else
	RSA_get0_key(rsa, (const BIGNUM **)&n, (const BIGNUM **)&e, NULL);
	#endif
#else
	if (!EVP_PKEY_todata(key, EVP_PKEY_PUBLIC_KEY, &params)) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	_n = OSSL_PARAM_locate(params, "n");
	if (_n == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	_e = OSSL_PARAM_locate(params, "e");
	if (_e == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	n = BN_new();
	if (n == NULL || !OSSL_PARAM_get_BN(_n, &n)) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	e = BN_new();
	if (e == NULL || !OSSL_PARAM_get_BN(_e, &e)) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
#endif
    // only 3 and 65537 supported
    eLength = BN_num_bytes(e);
    if (eLength > sizeof(LONG)) {
    	{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
    }
    {
      unsigned char rsaTmp[sizeof(LONG)];
      if (BN_bn2bin(e, rsaTmp) != eLength) {
	{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
      }
      *rsaExponent = get_number(rsaTmp, 0, eLength);
    }
    nLength = BN_num_bytes(n);
    if (nLength > *rsaModulusLength) {
        { OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
    }
	*rsaModulusLength = nLength;
    BN_bn2bin(n, rsaModulus);
#ifndef OPENSSL3
#if OPENSSL_VERSION_NUMBER < 0x10100000L
exit:
#endif
#endif
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
#ifndef OPENSSL3
    if (rsa != NULL) {
    	RSA_free(rsa);
    }
#else
    if (params != NULL) {
        OSSL_PARAM_free(params);
    }
    if (e != NULL) {
        BN_free(e);
    }
    if (n != NULL) {
        BN_free(n);
    }
#endif
    if (key != NULL) {
        EVP_PKEY_free(key);
    }
    if (PEMKeyFile != NULL) {
        fclose(PEMKeyFile);
    }
	OPGP_LOG_END(_T("read_public_rsa_key"), status);
	return status;
}

static OPGP_ERROR_STATUS extract_public_ecc_key_from_evp_pkey(EVP_PKEY *key,
		PBYTE eccPublicPoint, PDWORD eccPublicPointLength,
		PBYTE eccKeyComponentType, PBYTE keyParameterReference) {
	OPGP_ERROR_STATUS status;
	EC_KEY *ec = NULL;
	const EC_GROUP *group = NULL;
	const EC_POINT *point = NULL;
	const char *curveName = NULL;
	int curveNid;
	size_t encodedPointLength;

	if (key == NULL || eccPublicPoint == NULL || eccPublicPointLength == NULL
			|| eccKeyComponentType == NULL || keyParameterReference == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

#if defined(EVP_PKEY_SM2)
	if (EVP_PKEY_base_id(key) != EVP_PKEY_EC && EVP_PKEY_base_id(key) != EVP_PKEY_SM2) {
#else
	if (EVP_PKEY_base_id(key) != EVP_PKEY_EC) {
#endif
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE));
		goto end;
	}
	ec = EVP_PKEY_get1_EC_KEY(key);
	if (ec == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}
	group = EC_KEY_get0_group(ec);
	point = EC_KEY_get0_public_key(ec);
	if (group == NULL || point == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}
	curveNid = EC_GROUP_get_curve_name(group);
	if (curveNid == NID_undef) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, _T("Unsupported ECC curve"));
		goto end;
	}
	curveName = OBJ_nid2sn(curveNid);
	if (!get_ecc_key_parameter_reference(curveName, eccKeyComponentType, keyParameterReference)) {
		curveName = OBJ_nid2ln(curveNid);
		if (!get_ecc_key_parameter_reference(curveName, eccKeyComponentType, keyParameterReference)) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, _T("Unsupported ECC curve"));
			goto end;
		}
	}

	encodedPointLength = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
	if (encodedPointLength == 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}
	if (encodedPointLength > *eccPublicPointLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		goto end;
	}
	if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
			eccPublicPoint, *eccPublicPointLength, NULL) != encodedPointLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}
	*eccPublicPointLength = (DWORD)encodedPointLength;

	OPGP_ERROR_CREATE_NO_ERROR(status);

end:
	if (ec != NULL) {
		EC_KEY_free(ec);
	}
	return status;
}

OPGP_ERROR_STATUS read_public_ecc_key_from_der_certificate(const BYTE *certificateData, DWORD certificateDataLength,
		PBYTE eccPublicPoint, PDWORD eccPublicPointLength,
		PBYTE eccKeyComponentType, PBYTE keyParameterReference) {
	OPGP_ERROR_STATUS status;
	X509 *certificate = NULL;
	EVP_PKEY *key = NULL;
	const unsigned char *parsePtr;

	OPGP_LOG_START(_T("read_public_ecc_key_from_der_certificate"));

	if (certificateData == NULL || certificateDataLength == 0 || eccPublicPoint == NULL
			|| eccPublicPointLength == NULL || eccKeyComponentType == NULL || keyParameterReference == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	parsePtr = certificateData;
	certificate = d2i_X509(NULL, &parsePtr, (long)certificateDataLength);
	if (certificate == NULL || parsePtr != certificateData + certificateDataLength) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		goto end;
	}

	key = X509_get_pubkey(certificate);
	if (key == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT));
		goto end;
	}

	status = extract_public_ecc_key_from_evp_pkey(key, eccPublicPoint, eccPublicPointLength,
			eccKeyComponentType, keyParameterReference);

end:
	if (key != NULL) {
		EVP_PKEY_free(key);
	}
	if (certificate != NULL) {
		X509_free(certificate);
	}
	ERR_clear_error();
	OPGP_LOG_END(_T("read_public_ecc_key_from_der_certificate"), status);
	return status;
}

/**
 * \param PEMKeyFileName [in] The key file.
 * \param *passPhrase [in] The passphrase. Must be an ASCII string.
 * \param eccPublicPoint [out] The ECC public point in uncompressed form.
 * \param eccPublicPointLength [inout]  The ECC public point length passed in and returned.
 * \param eccKeyComponentType [out] GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE or GP211_KEY_TYPE_ECC_SM2_PUBLIC_OR_PRIVATE.
 * \param keyParameterReference [out] ECC key parameter reference (see GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE_*).
 * \param domainParameters [out] Optional ECC domain parameters for own-parameter key loading.
 */
OPGP_ERROR_STATUS read_public_ecc_key(OPGP_STRING PEMKeyFileName, char *passPhrase,
		PBYTE eccPublicPoint, PDWORD eccPublicPointLength,
		PBYTE eccKeyComponentType, PBYTE keyParameterReference,
		GP211_ECC_DOMAIN_PARAMETERS *domainParameters) {
	OPGP_ERROR_STATUS status;
	EVP_PKEY *key = NULL;
	FILE *PEMKeyFile = NULL;
	EC_KEY *ec = NULL;
	const EC_GROUP *group = NULL;
	const EC_POINT *point = NULL;
	const EC_POINT *generator = NULL;
	BIGNUM *fieldP = NULL;
	BIGNUM *fieldA = NULL;
	BIGNUM *fieldB = NULL;
	BIGNUM *order = NULL;
	BIGNUM *cofactor = NULL;
	const char *curveName = NULL;
	int curveNid;
	int fieldBits;
	DWORD fieldLength;
	size_t encodedPointLength;
	size_t encodedGeneratorLength;
	OPGP_LOG_START(_T("read_public_ecc_key"));

	if (PEMKeyFileName == NULL || _tcslen(PEMKeyFileName) == 0)
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_FILENAME, OPGP_stringify_error(OPGP_ERROR_INVALID_FILENAME)); goto end; }
	if (eccPublicPoint == NULL || eccPublicPointLength == NULL || eccKeyComponentType == NULL || keyParameterReference == NULL)
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
	if (domainParameters != NULL) {
		memset(domainParameters, 0, sizeof(*domainParameters));
	}
	if (passPhrase == NULL) {
		passPhrase = "";
	}
	PEMKeyFile = _tfopen(PEMKeyFileName, _T("rb"));
	if (PEMKeyFile == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, errno, OPGP_stringify_error(errno)); goto end; }
	}
	key = EVP_PKEY_new();
	if (!PEM_read_PUBKEY(PEMKeyFile, &key, NULL, passPhrase)) {
		/* If it fails, it might be a private key from which we can also get the public key */
		rewind(PEMKeyFile);
		if (!PEM_read_PrivateKey(PEMKeyFile, &key, NULL, passPhrase)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
#if defined(EVP_PKEY_SM2)
	if (EVP_PKEY_base_id(key) != EVP_PKEY_EC && EVP_PKEY_base_id(key) != EVP_PKEY_SM2) {
#else
	if (EVP_PKEY_base_id(key) != EVP_PKEY_EC) {
#endif
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, OPGP_stringify_error(OPGP_ERROR_WRONG_KEY_TYPE)); goto end; }
	}
	ec = EVP_PKEY_get1_EC_KEY(key);
	if (ec == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	group = EC_KEY_get0_group(ec);
	point = EC_KEY_get0_public_key(ec);
	if (group == NULL || point == NULL) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	curveNid = EC_GROUP_get_curve_name(group);
	if (curveNid == NID_undef) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, _T("Unsupported ECC curve for delegated management token key")); goto end; }
	}
	curveName = OBJ_nid2sn(curveNid);
	if (!get_ecc_key_parameter_reference(curveName, eccKeyComponentType, keyParameterReference)) {
		curveName = OBJ_nid2ln(curveNid);
		if (!get_ecc_key_parameter_reference(curveName, eccKeyComponentType, keyParameterReference)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_WRONG_KEY_TYPE, _T("Unsupported ECC curve for delegated management token key")); goto end; }
		}
	}
	encodedPointLength = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
	if (encodedPointLength == 0) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	if (encodedPointLength > *eccPublicPointLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
	}
	if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
			eccPublicPoint, *eccPublicPointLength, NULL) != encodedPointLength) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	*eccPublicPointLength = (DWORD)encodedPointLength;

	if (domainParameters != NULL) {
		fieldBits = EC_GROUP_get_degree(group);
		if (fieldBits <= 0) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		fieldLength = (DWORD)((fieldBits + 7) / 8);

		generator = EC_GROUP_get0_generator(group);
		if (generator == NULL) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}

		fieldP = BN_new();
		fieldA = BN_new();
		fieldB = BN_new();
		order = BN_new();
		cofactor = BN_new();
		if (fieldP == NULL || fieldA == NULL || fieldB == NULL || order == NULL || cofactor == NULL) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}

#if OPENSSL_VERSION_NUMBER < 0x10100000L
		if (EC_GROUP_get_curve_GFp(group, fieldP, fieldA, fieldB, NULL) != 1
				&& EC_GROUP_get_curve_GF2m(group, fieldP, fieldA, fieldB, NULL) != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
#else
		if (EC_GROUP_get_curve(group, fieldP, fieldA, fieldB, NULL) != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
#endif

		if (EC_GROUP_get_order(group, order, NULL) != 1 || EC_GROUP_get_cofactor(group, cofactor, NULL) != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}

		if (!bn_to_fixed_length_bytes(fieldP, fieldLength, domainParameters->fieldP, sizeof(domainParameters->fieldP), &domainParameters->fieldPLength)
				|| !bn_to_fixed_length_bytes(fieldA, fieldLength, domainParameters->fieldA, sizeof(domainParameters->fieldA), &domainParameters->fieldALength)
				|| !bn_to_fixed_length_bytes(fieldB, fieldLength, domainParameters->fieldB, sizeof(domainParameters->fieldB), &domainParameters->fieldBLength)
				|| !bn_to_fixed_length_bytes(order, fieldLength, domainParameters->order, sizeof(domainParameters->order), &domainParameters->orderLength)
				|| !bn_to_minimal_length_bytes(cofactor, domainParameters->cofactor, sizeof(domainParameters->cofactor), &domainParameters->cofactorLength)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
		}

		encodedGeneratorLength = EC_POINT_point2oct(group, generator, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
		if (encodedGeneratorLength == 0 || encodedGeneratorLength > sizeof(domainParameters->generator)) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER)); goto end; }
		}
		if (EC_POINT_point2oct(group, generator, POINT_CONVERSION_UNCOMPRESSED,
				domainParameters->generator, sizeof(domainParameters->generator), NULL) != encodedGeneratorLength) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
		domainParameters->generatorLength = (DWORD)encodedGeneratorLength;
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	if (cofactor != NULL) {
		BN_free(cofactor);
	}
	if (order != NULL) {
		BN_free(order);
	}
	if (fieldB != NULL) {
		BN_free(fieldB);
	}
	if (fieldA != NULL) {
		BN_free(fieldA);
	}
	if (fieldP != NULL) {
		BN_free(fieldP);
	}
	if (ec != NULL) {
		EC_KEY_free(ec);
	}
	if (key != NULL) {
		EVP_PKEY_free(key);
	}
	if (PEMKeyFile != NULL) {
		fclose(PEMKeyFile);
	}
	OPGP_LOG_END(_T("read_public_ecc_key"), status);
	return status;
}

/**
 * \param message [in] The message to generate the hash for.
 * \param messageLength [in] The length of the message buffer.
 * \param hash [out] The calculated hash.
 * \param md [in] The message digest to use.
 */
OPGP_ERROR_STATUS calculate_hash(PBYTE message, DWORD messageLength, BYTE hash[64], const EVP_MD *md) {
	int result;
	OPGP_ERROR_STATUS status;
	EVP_MD_CTX *mdctx;
	OPGP_LOG_START(_T("calculate_hash"));
	mdctx = EVP_MD_CTX_create();
	EVP_MD_CTX_init(mdctx);
	result = EVP_DigestInit_ex(mdctx, md, NULL);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	result = EVP_DigestUpdate(mdctx, message, messageLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	result = EVP_DigestFinal_ex(mdctx, hash, NULL);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	EVP_MD_CTX_destroy(mdctx);
	OPGP_LOG_END(_T("calculate_hash"), status);
	return status;
}

/**
 * \param message [in] The message to generate the hash for.
 * \param messageLength [in] The length of the message buffer.
 * \param hash [out] The calculated hash.
 * \param hashLength [in] The hash length for SCP03: 32 for AES-128, 48 for AES-192, 64 for AES-256.
 */
OPGP_ERROR_STATUS calculate_sha2_hash(PBYTE message, DWORD messageLength, BYTE hash[64], DWORD hashLength) {
	return calculate_hash(message, messageLength, hash,
			hashLength == 32 ? EVP_sha256() :
					(hashLength == 48 ? EVP_sha384() : EVP_sha512()));
}

/**
 * \param message [in] The message to generate the hash for.
 * \param messageLength [in] The length of the message buffer.
 * \param hash [out] The calculated hash.
 */
OPGP_ERROR_STATUS calculate_sha1_hash(PBYTE message, DWORD messageLength, BYTE hash[20]) {
	return calculate_hash(message, messageLength, hash, EVP_sha1());
}

/**
 * \param message [in] The message to generate the hash for.
 * \param messageLength [in] The length of the message buffer.
 * \param hash [out] The calculated hash (32 bytes for SM3).
 */
OPGP_ERROR_STATUS calculate_sm3_hash(PBYTE message, DWORD messageLength, BYTE hash[32]) {
	return calculate_hash(message, messageLength, hash, EVP_sm3());
}

/**
 * \param key [in] A 3DES key used to sign. For DES the right half of the key is used.
 * \param *message [in] The message to authenticate.
 * \param messageLength [in] The message length.
 * \param mac [out] The calculated MAC.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS calculate_MAC_right_des_3des(BYTE key[16], BYTE *message, DWORD messageLength, BYTE mac[8])
{
	int result;
	OPGP_ERROR_STATUS status;
	int i;
	int outl;
	BYTE des_key[8];
	EVP_CIPHER_CTX_define;
	OPGP_LOG_START(_T("calculate_MAC_des_final_3des"));
	ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);
// DES CBC mode
	memcpy(des_key, key+8, 8);
	result = EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, des_key, ICV);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);

	for (i=0; i<messageLength/8; i++) {
		result = EVP_EncryptUpdate(ctx, mac,
			&outl, message+i*8, 8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_EncryptFinal_ex(ctx, mac, &outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

    EVP_CIPHER_CTX_free(ctx);
    ctx = EVP_CIPHER_CTX_create;
	EVP_CIPHER_CTX_init(ctx);

	// 3DES CBC mode
	result = EVP_EncryptInit_ex(ctx, EVP_des_ede_cbc(), NULL, key, ICV);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	if (messageLength%8 != 0) {
		result = EVP_EncryptUpdate(ctx, mac,
			&outl, message+i*8, messageLength%8);
		if (result != 1) {
			{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
		}
	}
	result = EVP_EncryptUpdate(ctx, mac,
		&outl, PADDING, 8 - (messageLength%8));
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	result = EVP_EncryptFinal_ex(ctx, mac,
		&outl);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}

	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
    EVP_CIPHER_CTX_free(ctx);
	OPGP_LOG_END(_T("calculate_MAC_des_final_3des"), status);
	return status;
}

/**
 * \param *random [out] The random to generate.
 * \param randomLength [in] The random length to generate.
 * \return OPGP_ERROR_STATUS struct with error status OPGP_ERROR_STATUS_SUCCESS if no error occurs, otherwise error code and error message are contained in the OPGP_ERROR_STATUS struct
 */
OPGP_ERROR_STATUS get_random(BYTE *random, int randomLength)
{
	OPGP_ERROR_STATUS status;
	int result;
	OPGP_LOG_START(_T("get_random"));
	result = RAND_bytes(random, randomLength);
	if (result != 1) {
		{ OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_CRYPT, OPGP_stringify_error(OPGP_ERROR_CRYPT)); goto end; }
	}
	{ OPGP_ERROR_CREATE_NO_ERROR(status); goto end; }
end:
	OPGP_LOG_END(_T("get_random"), status);
	return status;
}
