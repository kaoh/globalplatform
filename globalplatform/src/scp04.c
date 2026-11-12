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
/*! \file Host-side secure messaging and mutual authentication for Amendment K v1.0.2. */
#ifdef WIN32
#include "stdafx.h"
#endif
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "globalplatform/globalplatform.h"
#include "crypto.h"
#include "util.h"

static OPGP_ERROR_STATUS result(DWORD code) {
    OPGP_ERROR_STATUS status;
    if (code) {
        OPGP_ERROR_CREATE_ERROR(status, code, OPGP_stringify_error(code));
    } else {
        OPGP_ERROR_CREATE_NO_ERROR(status);
    }
    return status;
}

static int supported(BYTE config) {
    return config >= GP211_SCP04_AES_CBC && config <= GP211_SCP04_AES_GCM;
}

static const char *cbc_name(BYTE config, DWORD keyLength) {
    if (config == GP211_SCP04_SM4) return "SM4-CBC";
    if (keyLength == 16) return "AES-128-CBC";
    if (keyLength == 24) return "AES-192-CBC";
    return "AES-256-CBC";
}

static int algorithms_available(BYTE config, DWORD keyLength) {
    const char *name = cbc_name(config, keyLength);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
    int available = cipher && mac;
    EVP_CIPHER_free(cipher);
    EVP_MAC_free(mac);
    if (available && config == GP211_SCP04_AES_GCM) {
        const char *gcmName = keyLength == 16 ? "AES-128-GCM" : keyLength == 24 ? "AES-192-GCM" : "AES-256-GCM";
        cipher = EVP_CIPHER_fetch(NULL, gcmName, NULL);
        available = cipher != NULL;
        EVP_CIPHER_free(cipher);
    }
    return available;
#else
    return EVP_get_cipherbyname(name) != NULL;
#endif
}

/* The same CMAC counter KDF is used for keys and authentication cryptograms.
 * Only the session-key context includes the configuration negotiation transcript. */
static OPGP_ERROR_STATUS derive(const GP211_SECURITY_INFO *sec, const BYTE *key, BYTE label,
        const BYTE *context, DWORD contextLen, BYTE *out, DWORD length) {
    BYTE prefix[16] = {0}, block[16];
    DWORD offset;
    OPGP_ERROR_STATUS status;
    prefix[11] = label;
    prefix[13] = (BYTE)((length * 8) >> 8);
    prefix[14] = (BYTE)(length * 8);
    for (offset = 0; offset < length; offset += 16) {
        prefix[15]++;
        status = calculate_block_cmac(key, sec->keyLength, context, contextLen, prefix, block,
                cbc_name(sec->scp04Config, sec->keyLength));
        if (OPGP_ERROR_CHECK(status)) break;
        memcpy(out + offset, block, length - offset < 16 ? length - offset : 16);
    }
    OPENSSL_cleanse(block, sizeof(block));
    return status;
}

/* No EVP padding. Command encryption and sensitive-data encryption have
 * different padding rules, and the counter block itself is never padded. */
static OPGP_ERROR_STATUS cbc(const GP211_SECURITY_INFO *sec, const BYTE *key, const BYTE iv[16],
        int encrypt, const BYTE *data, DWORD length, BYTE *out) {
    const EVP_CIPHER *cipher = EVP_get_cipherbyname(cbc_name(sec->scp04Config, sec->keyLength));
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int count, final;
    int ok = ctx && cipher && length <= INT_MAX &&
        EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, encrypt) &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) &&
        EVP_CipherUpdate(ctx, out, &count, data, (int)length) &&
        EVP_CipherFinal_ex(ctx, out + count, &final);
    EVP_CIPHER_CTX_free(ctx);
    return result(ok ? 0 : OPGP_ERROR_CRYPT);
}

static OPGP_ERROR_STATUS counter_iv(const GP211_SECURITY_INFO *sec, unsigned long count,
        int response, BYTE iv[16]) {
    BYTE block[16] = {0};
    BYTE zero[16] = {0};
    block[0] = response ? 0x80 : 0;
    for (size_t i = 16; count; count >>= 8) block[--i] = (BYTE)count;
    return cbc(sec, sec->encryptionSessionKey, zero, 1, block, sizeof(block), iv);
}

OPGP_ERROR_STATUS scp04_encrypt_dek(GP211_SECURITY_INFO *sec, const BYTE *data,
        DWORD length, BYTE *out, PDWORD capacity) {
    const BYTE zero[16] = {0};
    DWORD pad = (16 - length % 16) % 16;
    if (!supported(sec->scp04Config) || length > INT_MAX - 16 || *capacity < length + pad)
        return result(OPGP_ERROR_INSUFFICIENT_BUFFER);
    memmove(out, data, length);
    if (pad) {
        memset(out + length, 0, pad);
        out[length] = 0x80;
    }
    *capacity = length + pad;
    return cbc(sec, sec->dataEncryptionSessionKey, zero, 1, out, *capacity, out);
}

static OPGP_ERROR_STATUS gcm(const GP211_SECURITY_INFO *sec, int encrypt,
        const BYTE *aad, DWORD aadLen, const BYTE *data, DWORD length, BYTE *out, BYTE tag[16]) {
    const EVP_CIPHER *cipher = sec->keyLength == 16 ? EVP_aes_128_gcm() :
        sec->keyLength == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
    const BYTE *key = encrypt ? sec->encryptionSessionKey : sec->R_MACSessionKey;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n;
    BYTE final[16];
    int ok = ctx && EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, encrypt) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) &&
        EVP_CipherInit_ex(ctx, NULL, NULL, key, sec->lastC_MAC, encrypt) &&
        EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aadLen) &&
        (!length || EVP_CipherUpdate(ctx, out, &n, data, (int)length)) &&
        (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag)) &&
        EVP_CipherFinal_ex(ctx, final, &n) &&
        (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag));
    EVP_CIPHER_CTX_free(ctx);
    return result(ok ? 0 : encrypt ? OPGP_ERROR_CRYPT : GP211_ERROR_VALIDATION_R_MAC);
}

OPGP_ERROR_STATUS scp04_wrap(GP211_SECURITY_INFO *sec, PBYTE cmd, DWORD length,
        PBYTE out, PDWORD capacity) {
    BYTE apduCase, tag[16], iv[16];
    DWORD lc, le, dataLen, header, leLen;
    OPGP_ERROR_STATUS status;
    if (!supported(sec->scp04Config) || sec->sessionEncryptionCounter < 0 ||
            sec->sessionEncryptionCounter >= INT_MAX)
        return result(GP211_ERROR_INVALID_SCP_IMPL);
    if (parse_apdu_case(cmd, length, &apduCase, &lc, &le))
        return result(OPGP_ERROR_UNRECOGNIZED_APDU_COMMAND);
    int extended = length >= 7 && cmd[4] == 0;
    int aead = sec->scp04Config == GP211_SCP04_AES_GCM;
    int encrypt = (sec->securityLevel & 2) && lc;
    dataLen = lc;
    if (!aead && encrypt) dataLen += 16 - lc % 16;
    if (dataLen + 16 > 65535) return result(OPGP_ERROR_COMMAND_SECURE_MESSAGING_TOO_LARGE);
    DWORD inputHeader = extended ? 7 : 5;
    extended |= dataLen + 16 > 255;
    header = extended ? 7 : 5;
    leLen = le ? (extended ? 2 : 1) : 0;
    if (*capacity < header + dataLen + 16 + leLen) return result(OPGP_ERROR_INSUFFICIENT_BUFFER);

    memmove(out, cmd, 4);
    if (lc) memmove(out + header, cmd + inputHeader, lc);
    out[0] = (out[0] & 0xB0) | 4;
    if (extended) {
        out[4] = 0;
        out[5] = (BYTE)((dataLen + 16) >> 8);
    }
    out[header - 1] = (BYTE)(dataLen + 16);
    BYTE *body = out + header;
    if (aead) {
        status = gcm(sec, 1, out, encrypt ? header : header + lc, body, encrypt ? lc : 0, body, tag);
    } else {
        if (encrypt) {
            memset(body + lc, 0, dataLen - lc);
            body[lc] = 0x80;
            status = counter_iv(sec, sec->sessionEncryptionCounter, 0, iv);
            if (OPGP_ERROR_CHECK(status)) return status;
            status = cbc(sec, sec->encryptionSessionKey, iv, 1, body, dataLen, body);
            if (OPGP_ERROR_CHECK(status)) return status;
        }
        status = calculate_block_cmac(sec->C_MACSessionKey, sec->keyLength, out, header + dataLen,
                sec->lastC_MAC, tag, cbc_name(sec->scp04Config, sec->keyLength));
    }
    if (OPGP_ERROR_CHECK(status)) return status;
    memcpy(body + dataLen, tag, 16);
    memcpy(sec->lastC_MAC, tag, 16);
    if (leLen == 2) body[dataLen + 16] = (BYTE)(le >> 8);
    if (leLen) body[dataLen + 15 + leLen] = (BYTE)le;
    *capacity = header + dataLen + 16 + leLen;
    sec->sessionEncryptionCounter++;
    return result(0);
}

OPGP_ERROR_STATUS scp04_unwrap(GP211_SECURITY_INFO *sec, const BYTE *response, DWORD length,
        PBYTE out, PDWORD capacity) {
    if (!supported(sec->scp04Config) || length < 2 || length > 65538)
        return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    BYTE sw[2] = {response[length-2], response[length-1]};
    int protectedStatus = (sw[0] == 0x90 && sw[1] == 0) || sw[0] == 0x62 || sw[0] == 0x63;
    if (!protectedStatus && length != 2 && sec->securityLevel) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    if (!protectedStatus || !(sec->securityLevel & 0x10)) {
        if (*capacity < length) return result(OPGP_ERROR_INSUFFICIENT_BUFFER);
        memmove(out, response, length);
        *capacity = length;
        return result(0);
    }
    if (length < 18) return result(GP211_ERROR_VALIDATION_R_MAC);
    DWORD dataLen = length - 18;
    BYTE *plain = malloc(dataLen + 2);
    BYTE tag[16], expected[16], iv[16];
    if (!plain) return result(OPGP_ERROR_INSUFFICIENT_BUFFER);
    memcpy(plain, response, dataLen);
    memcpy(plain + dataLen, sw, 2);
    memcpy(tag, response + dataLen, 16);
    int decrypt = (sec->securityLevel & 0x20) && dataLen;
    OPGP_ERROR_STATUS status;
    if (sec->scp04Config == GP211_SCP04_AES_GCM) {
        status = gcm(sec, 0, decrypt ? sw : plain, decrypt ? 2 : dataLen + 2,
                response, decrypt ? dataLen : 0, plain, tag);
    } else {
        status = calculate_block_cmac(sec->R_MACSessionKey, sec->keyLength, plain, dataLen + 2,
                sec->lastC_MAC, expected, cbc_name(sec->scp04Config, sec->keyLength));
        if (!OPGP_ERROR_CHECK(status) && CRYPTO_memcmp(tag, expected, 16))
            status = result(GP211_ERROR_VALIDATION_R_MAC);
        if (!OPGP_ERROR_CHECK(status) && decrypt && dataLen % 16)
            status = result(OPGP_ERROR_INVALID_RESPONSE_DATA);
        if (!OPGP_ERROR_CHECK(status) && decrypt) {
            status = counter_iv(sec, sec->sessionEncryptionCounter - 1, 1, iv);
            if (!OPGP_ERROR_CHECK(status))
                status = cbc(sec, sec->encryptionSessionKey, iv, 0, response, dataLen, plain);
            if (!OPGP_ERROR_CHECK(status)) {
                DWORD start = dataLen - 16;
                while (dataLen > start && !plain[dataLen-1]) --dataLen;
                if (dataLen == start || plain[--dataLen] != 0x80)
                    status = result(OPGP_ERROR_INVALID_RESPONSE_DATA);
            }
        }
    }
    if (!OPGP_ERROR_CHECK(status) && *capacity < dataLen + 2) status = result(OPGP_ERROR_INSUFFICIENT_BUFFER);
    if (!OPGP_ERROR_CHECK(status)) {
        memcpy(out, plain, dataLen);
        memcpy(out + dataLen, sw, 2);
        *capacity = dataLen + 2;
    }
    OPENSSL_cleanse(plain, length - 16);
    free(plain);
    return status;
}

/* A configuration identifier ends at the first octet with bit 8 clear.
 * Keep the original bytes (including unknown identifiers) for the KDF. */
int scp04_configuration_mask(const BYTE *list, DWORD length) {
    int mask = 0;
    for (DWORD pos = 0; pos < length;) {
        DWORD start = pos;
        while (pos < length && (list[pos] & 0x80)) pos++;
        if (pos == length) return -1;
        if (pos == start) {
            BYTE id = list[pos];
            if (!id || (supported(id) && (mask & (1 << id)))) return -1;
            if (supported(id)) mask |= 1 << id;
        }
        pos++;
    }
    return mask;
}

static int next_tlv(GP_SIMPLE_TLV *input, USHORT tag, GP_SIMPLE_TLV *field) {
    if (parse_simple_tlv(input->value, input->length, field) < 0 || field->tag != tag) return 0;
    input->value += field->tlvLength;
    input->length -= field->tlvLength;
    return 1;
}

static OPGP_ERROR_STATUS exchange(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO card,
        PBYTE cmd, DWORD cmdLen, PBYTE response, PDWORD length) {
    OPGP_ERROR_STATUS status = OPGP_send_APDU(ctx, card, NULL, cmd, cmdLen, response, length);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (*length < 2) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    *length -= 2;
    USHORT sw = (response[*length] << 8) | response[*length + 1];
    return result(sw == 0x9000 ? 0 : OPGP_ISO7816_ERROR_PREFIX | sw);
}

static int valid_level(BYTE level) {
    return level == 0 || level == 1 || level == 3 || level == 0x11 ||
            level == 0x13 || level == 0x33;
}

static OPGP_ERROR_STATUS authenticate(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO card,
        const BYTE *enc, const BYTE *mac, const BYTE *dek, BYTE kvn, BYTE config,
        BYTE impl, BYTE level, GP211_SECURITY_INFO *sec) {
    BYTE response[1024], advertised[1024], context[33 + sizeof(response)];
    GP_SIMPLE_TLV outer, info, seq = {0}, challenge, cryptogram, list, discovered = {0};
    DWORD length;
    BYTE init[] = {0x80,0x50,kvn,0xff,21,0x80,1,config,0x8a,16,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    OPGP_ERROR_STATUS status;
    if (!enc || !mac || !dek || (sec->keyLength != 16 && sec->keyLength != 24 && sec->keyLength != 32))
        return result(OPGP_ERROR_WRONG_KEY_TYPE);
    if (level != GP211_SCP04_AUTO && !valid_level(level)) return result(GP211_ERROR_INVALID_SCP_IMPL);
    if (!config) {
        BYTE identifier[] = {0x9f,0x71};
        length = sizeof(advertised);
        status = GP211_get_data(ctx, card, NULL, identifier, advertised, &length);
        if (OPGP_ERROR_CHECK(status)) return status;
        if (parse_simple_tlv(advertised, length, &discovered) < 0 || discovered.tag != 0x9f71 ||
                discovered.tlvLength != length) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
        int mask = scp04_configuration_mask(discovered.value, discovered.length);
        if (mask < 0) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
        if (!mask) return result(OPGP_ERROR_NO_SUPPORTED_SCP_FOUND);
        if (mask & (mask - 1)) return result(GP211_ERROR_SCP04_CONFIG_REQUIRED);
        config = GP211_SCP04_AES_CBC;
        while (!(mask & (1 << config))) ++config;
        init[7] = config;
    }
    if (!supported(config)) return result(GP211_ERROR_INVALID_SCP_IMPL);
    if (config == GP211_SCP04_SM4 && sec->keyLength != 16) return result(OPGP_ERROR_WRONG_KEY_TYPE);
    if (!algorithms_available(config, sec->keyLength)) return result(GP211_ERROR_SCP04_ALGORITHM_UNAVAILABLE);
    sec->scp04Config = config;
    if (RAND_bytes(init + 10, 16) != 1) return result(OPGP_ERROR_CRYPT);
    length = sizeof(response);
    status = exchange(ctx, card, init, sizeof(init), response, &length);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (parse_simple_tlv(response, length, &outer) < 0 || outer.tag != 0xa0 ||
            outer.tlvLength != length) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    GP_SIMPLE_TLV diversification;
    next_tlv(&outer, 0x90, &diversification);
    if (!next_tlv(&outer, 0x91, &info) || info.length != 4) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    BYTE options = info.value[2];
    if (info.value[0] != GP211_SCP04 || info.value[1] != config || (kvn && info.value[3] != kvn))
        return result(GP211_ERROR_INCONSISTENT_SCP);
    if ((options & 0x8f) || (options & 0x60) == 0x40 ||
            (impl != GP211_SCP04_AUTO && impl != options)) return result(GP211_ERROR_INCONSISTENT_SCP_IMPL);
    if (level == GP211_SCP04_AUTO) level = 3 | ((options & 0x60) >> 1);
    if ((level & 0x30) & ~(options >> 1)) return result(GP211_ERROR_INVALID_SCP_IMPL);
    sec->secureChannelProtocolImpl = options;
    sec->keySetVersion = info.value[3];
    if ((options & 0x10) && (!next_tlv(&outer, 0x92, &seq) || seq.length != 3))
        return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    if (!next_tlv(&outer, 0x8b, &challenge) || challenge.length != 16 ||
            !next_tlv(&outer, 0x8c, &cryptogram) || cryptogram.length != 16 ||
            !next_tlv(&outer, 0x9f71, &list) || outer.length) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    int mask = scp04_configuration_mask(list.value, list.length);
    if (mask < 0 || !(mask & (1 << config)) || (discovered.value &&
            (discovered.length != list.length || memcmp(discovered.value, list.value, list.length))))
        return result(GP211_ERROR_INCONSISTENT_SCP);
    BYTE expected[16];
    if (seq.value) {
        if (sec->invokingAidLength < 5 || sec->invokingAidLength > sizeof(sec->invokingAid))
            return result(GP211_ERROR_MISSING_SD_AID);
        memcpy(context, seq.value, 3);
        memcpy(context + 3, sec->invokingAid, sec->invokingAidLength);
        status = derive(sec, config == GP211_SCP04_AES_GCM ? mac : enc, 2,
                context, 3 + sec->invokingAidLength, expected, 16);
        if (OPGP_ERROR_CHECK(status)) return status;
        if (CRYPTO_memcmp(expected, challenge.value, 16)) return result(OPGP_ERROR_CARD_CRYPTOGRAM_VERIFICATION);
    }
    memcpy(context, init + 10, 16);
    memcpy(context + 16, challenge.value, 16);
    context[32] = config;
    memcpy(context + 33, list.value, list.length);
    DWORD contextLen = 33 + list.length;
    status = derive(sec, enc, 4, context, contextLen, sec->encryptionSessionKey, sec->keyLength);
    if (OPGP_ERROR_CHECK(status)) return status;
    status = derive(sec, mac, 6, context, contextLen, sec->C_MACSessionKey, sec->keyLength);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (options & 0x20) {
        int aead = config == GP211_SCP04_AES_GCM;
        status = derive(sec, aead ? enc : mac, aead ? 5 : 7, context, contextLen,
                sec->R_MACSessionKey, sec->keyLength);
        if (OPGP_ERROR_CHECK(status)) return status;
    }
    status = derive(sec, sec->C_MACSessionKey, 0, context, 32, expected, 16);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (CRYPTO_memcmp(expected, cryptogram.value, 16)) return result(OPGP_ERROR_CARD_CRYPTOGRAM_VERIFICATION);

    BYTE external[23] = {0x80,0x82,level,0,18,0x8d,16};
    status = derive(sec, sec->C_MACSessionKey, 1, context, 32, external + 7, 16);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (config == GP211_SCP04_AES_GCM) memcpy(sec->lastC_MAC, challenge.value, 16);
    sec->securityLevel = 1;
    sec->secureChannelProtocol = GP211_SCP04;
    BYTE wrapped[39];
    DWORD wrappedLen = sizeof(wrapped);
    status = scp04_wrap(sec, external, sizeof(external), wrapped, &wrappedLen);
    if (OPGP_ERROR_CHECK(status)) return status;
    length = sizeof(response);
    status = exchange(ctx, card, wrapped, wrappedLen, response, &length);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (length != 0) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    memcpy(sec->dataEncryptionSessionKey, dek, sec->keyLength);
    sec->securityLevel = level;
    return result(0);
}

OPGP_ERROR_STATUS GP211_scp04_authenticate(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO card,
        const BYTE *enc, const BYTE *mac, const BYTE *dek, DWORD keyLength, BYTE kvn,
        BYTE config, BYTE impl, BYTE level, GP211_SECURITY_INFO *secInfo) {
    GP211_SECURITY_INFO pending = {0};
    if (!secInfo) return result(OPGP_ERROR_INVALID_RESPONSE_DATA);
    pending.invokingAidLength = secInfo->invokingAidLength;
    memcpy(pending.invokingAid, secInfo->invokingAid, sizeof(pending.invokingAid));
    pending.keyLength = keyLength;
    OPGP_ERROR_STATUS status = authenticate(ctx, card, enc, mac, dek, kvn, config, impl, level, &pending);
    if (!OPGP_ERROR_CHECK(status)) *secInfo = pending;
    else {
        OPENSSL_cleanse(secInfo, sizeof(*secInfo));
        memcpy(secInfo->invokingAid, pending.invokingAid, sizeof(pending.invokingAid));
        secInfo->invokingAidLength = pending.invokingAidLength;
    }
    OPENSSL_cleanse(&pending, sizeof(pending));
    return status;
}

/* All lengths here fit the single-octet DGI length form (below 255). */
static OPGP_ERROR_STATUS encode_key_set(GP211_SECURITY_INFO *sec, BYTE kvn, BYTE type, BYTE access,
        const BYTE *const keys[3], BYTE length, const BYTE *restrictions, BYTE restrictionLen,
        BYTE out[256], PDWORD outLen) {
    BYTE attributes[] = {0x97,2,0,GP211_SCP04,0x98,restrictionLen,0,0,0};
    DWORD pos = 3;
    out[0] = 0;
    out[1] = 0xb9;
    if (restrictionLen) memcpy(attributes + 6, restrictions, restrictionLen);
    OPGP_ERROR_STATUS status = append_tlv(out, 256, &pos, 0xb7, attributes,
            restrictionLen ? 6 + restrictionLen : 4);
    if (OPGP_ERROR_CHECK(status)) return status;
    for (BYTE i = 0; i < 3; ++i) {
        BYTE crt[23] = {0x95,1,0};
        DWORD crtLen = 3;
        if (access != GP211_SCP04_DEFAULT_ACCESS) {
            status = append_tlv(crt, sizeof(crt), &crtLen, 0x96, &access, 1);
            if (OPGP_ERROR_CHECK(status)) return status;
        }
        BYTE attributes[] = {0x80,1,type,0x81,1,length,0x82,1,(BYTE)(i+1),0x83,1,kvn,0x84,3,0,0,0};
        memcpy(crt + crtLen, attributes, sizeof(attributes));
        crtLen += sizeof(attributes);
        status = calculate_key_check_value(NULL, type, (PBYTE)keys[i], length, crt + crtLen - 3);
        if (OPGP_ERROR_CHECK(status)) return status;
        status = append_tlv(out, 256, &pos, 0xb9, crt, crtLen);
        if (OPGP_ERROR_CHECK(status)) return status;
    }
    out[2] = (BYTE)(pos - 3);
    for (BYTE i = 0; i < 3; ++i) {
        BYTE wrapped[64];
        DWORD wrappedLen = sizeof(wrapped);
        status = encrypt_sensitive_data(sec, (PBYTE)keys[i], length, wrapped, &wrappedLen);
        if (OPGP_ERROR_CHECK(status)) return status;
        status = append_tlv(out, 256, &pos, 0x8113, wrapped, wrappedLen);
        if (OPGP_ERROR_CHECK(status)) return status;
    }
    *outLen = pos;
    return result(0);
}

static int provisioning_list(const BYTE *list, BYTE length) {
    if (length > 3 || (!list && length)) return -1;
    for (BYTE i = 0; i < length; i++)
        if (!supported(list[i])) return -1;
    return scp04_configuration_mask(list, length);
}

OPGP_ERROR_STATUS GP211_store_scp04_keys(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO card,
        GP211_SECURITY_INFO *sec, PBYTE aid, DWORD aidLen, BYTE kvn, BYTE type, BYTE access,
        const BYTE *enc, const BYTE *mac, const BYTE *dek, DWORD length,
        const BYTE *configs, BYTE configLen, const BYTE *restrictions, BYTE restrictionLen,
        BYTE *completed) {
    BYTE payload[256], listDgi[] = {0x9f,0x71,configLen,0,0,0};
    DWORD payloadLen;
    const BYTE *keys[] = {enc, mac, dek};
    if (completed) *completed = 0;
    if (!sec || !aid || aidLen < 5 || aidLen > 16 || !kvn || !enc || !mac || !dek ||
            (sec->secureChannelProtocol != GP211_SCP03 && sec->secureChannelProtocol != GP211_SCP04))
        return result(GP211_ERROR_INVALID_SCP);
    if ((type != GP211_KEY_TYPE_AES && type != GP211_KEY_TYPE_SM4) ||
            (length != 16 && length != 24 && length != 32) || (type == GP211_KEY_TYPE_SM4 && length != 16))
        return result(OPGP_ERROR_WRONG_KEY_TYPE);
    int available = provisioning_list(configs, configLen), allowed = provisioning_list(restrictions, restrictionLen);
    int compatible = type == GP211_KEY_TYPE_AES ? (1 << 1) | (1 << 3) : 1 << 2;
    if (available < 0 || allowed < 0 || (allowed & ~compatible) ||
            (configLen && (!(available & compatible) || (allowed & ~available))))
        return result(GP211_ERROR_INVALID_SCP_IMPL);

    OPGP_ERROR_STATUS status = encode_key_set(sec, kvn, type, access, keys, (BYTE)length, restrictions, restrictionLen, payload, &payloadLen);
    if (OPGP_ERROR_CHECK(status)) return status;
    if (configLen) {
        memcpy(listDgi + 3, configs, configLen);
        status = GP211_install_for_personalization(ctx, card, sec, aid, aidLen);
        if (OPGP_ERROR_CHECK(status)) return status;
        status = GP211_store_data(ctx, card, sec, STORE_DATA_ENCRYPTION_NO_INFORMATION,
                STORE_DATA_FORMAT_DGI, 0, listDgi, 3 + configLen);
        if (OPGP_ERROR_CHECK(status)) return status;
        if (completed) *completed = GP211_SCP04_CONFIG_LIST_STORED;
    }
    status = GP211_install_for_personalization(ctx, card, sec, aid, aidLen);
    if (OPGP_ERROR_CHECK(status)) return status;
    status = GP211_store_data(ctx, card, sec, STORE_DATA_ENCRYPTION_APPLICATION_DEPENDENT,
            STORE_DATA_FORMAT_DGI, 0, payload, payloadLen);
    if (!OPGP_ERROR_CHECK(status) && completed) *completed = GP211_SCP04_KEYS_STORED;
    return status;
}
