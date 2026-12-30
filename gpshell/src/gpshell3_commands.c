/*
 *  Copyright (c) 2026, Karsten Ohme
 *  This file is part of GlobalPlatform.
 *
 *  GPShell is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  GPShell is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GPShell.  If not, see <https://www.gnu.org/licenses/>.
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library under certain conditions as described in each
 * individual source file, and distribute linked combinations
 * including the two.
 * You must obey the GNU General Public License in all respects
 * for all of the code used other than OpenSSL.  If you modify
 * file(s) with this exception, you may extend this exception to your
 * version of the file(s), but you are not obligated to do so.  If you
 * do not wish to do so, delete this exception statement from your
 * version.
 */

#ifndef _WIN32
#include <unistd.h>
#include <sys/types.h>
#endif

#include <stdio.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdbool.h>
#include <sys/stat.h>

#include <globalplatform/globalplatform.h>
#include "util.h"
#include "gpshell3_commands.h"
#include "gpshell3_registry.h"
#include "gpshell3_output.h"

#ifdef _WIN32
#define strtok_r strtok_s
#define strdup _strdup
#endif

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define MAX_READERS_BUF 4096
#define MAX_PATH_BUF 4096

#ifdef _WIN32
static int setenv(const char *name, const char *value, int overwrite) {
    if (!overwrite && getenv(name) != NULL) {
        return 0;
    }
    return _putenv_s(name, value ? value : "") == 0 ? 0 : -1;
}
#endif

static int to_opgp_string(const char *src, TCHAR *dst, size_t dst_len) {
    if (!src || !dst || dst_len == 0) {
        return -1;
    }
#ifdef _WIN32
#ifdef UNICODE
    int needed = MultiByteToWideChar(CP_ACP, 0, src, -1, NULL, 0);
    if (needed <= 0 || (size_t)needed > dst_len) {
        return -1;
    }
    if (!MultiByteToWideChar(CP_ACP, 0, src, -1, dst, (int)dst_len)) {
        return -1;
    }
    return 0;
#else
    strncpy(dst, src, dst_len - 1);
    dst[dst_len - 1] = '\0';
    return 0;
#endif
#else
#ifdef UNICODE
    mbstowcs(dst, src, dst_len - 1);
    dst[dst_len - 1] = L'\0';
    return 0;
#else
    strncpy(dst, src, dst_len - 1);
    dst[dst_len - 1] = '\0';
    return 0;
#endif
#endif
}


static OPGP_ERROR_STATUS g_last_opgp_error = { 0 };
static char g_last_connected_reader[256] = { 0 };

void gpshell3_clear_last_opgp_error(void) {
    memset(&g_last_opgp_error, 0, sizeof(g_last_opgp_error));
}

void gpshell3_set_last_opgp_error(OPGP_ERROR_STATUS status) {
    g_last_opgp_error = status;
}

void gpshell3_propagate_last_opgp_error(gpshell3_output_ctx_t *out, const char *default_code, const char *context_msg) {
    if (!out) return;
    if (g_last_opgp_error.errorCode != 0 || g_last_opgp_error.errorStatus != 0) {
        gpshell3_report_opgp_error(out, default_code, g_last_opgp_error, "%s", context_msg ? context_msg : "Operation failed");
    } else {
        gpshell3_report_error(out, default_code ? default_code : "COMMAND_FAILED", "%s", context_msg ? context_msg : "Command failed");
    }
}

static int from_opgp_string(const TCHAR *src, char *dst, size_t dst_len) {
    if (!src || !dst || dst_len == 0) return -1;
#ifdef UNICODE
    wcstombs(dst, src, dst_len - 1);
    dst[dst_len - 1] = '\0';
    return 0;
#else
    strncpy(dst, src, dst_len - 1);
    dst[dst_len - 1] = '\0';
    return 0;
#endif
}
static int status_ok(OPGP_ERROR_STATUS s, bool print_error) {
    if (s.errorStatus != OPGP_ERROR_STATUS_SUCCESS) {
        gpshell3_set_last_opgp_error(s);
        if (print_error) {
            _ftprintf(stderr, _T("Error 0x%08X: %s\n"), (unsigned int)s.errorCode, s.errorMessage);
        }
        return 0;
    }
    return 1;
}

// Remember the ISD AID that was actually selected during connection/authentication
// so subsequent operations (e.g., install) can reuse it without probing via GET DATA.
static unsigned char g_selected_isd[16];
static DWORD g_selected_isd_len = 0;
static BYTE g_current_scp = 0;
static BYTE g_current_scp_impl = 0;
static int g_current_scp_set = 0;

static int parse_int(const char *s) {
    if (s == NULL) return 0;
    return (int)strtol(s, NULL, 0);
}

static int parse_byte_option(const char *text, BYTE *out) {
    char *end;
    long value = strtol(text, &end, 0);
    if (end == text || *end || value < 0 || value > 255) return -1;
    *out = (BYTE)value;
    return 0;
}

static char *pem_password_separator(char *spec) {
#ifdef _WIN32
    /* The colon in an absolute drive path is part of the filename. */
    if (isalpha((unsigned char)spec[0]) && spec[1] == ':' &&
            (spec[2] == '/' || spec[2] == '\\')) {
        spec += 2;
    }
#endif
    return strchr(spec, ':');
}

static int hex_to_bytes(const char *hex, unsigned char *out, size_t *outlen) {
    size_t len = strlen(hex), i = 0, j = 0;
    if (len % 2 != 0) return -1;
    if (*outlen < len/2) return -2;
    for (; i < len; i += 2) {
        int v1, v2;
        char c1 = tolower((unsigned char)hex[i]);
        char c2 = tolower((unsigned char)hex[i+1]);
        v1 = (c1 >= '0' && c1 <= '9') ? c1 - '0' : (c1 >= 'a' && c1 <= 'f') ? c1 - 'a' + 10 : -1;
        v2 = (c2 >= '0' && c2 <= '9') ? c2 - '0' : (c2 >= 'a' && c2 <= 'f') ? c2 - 'a' + 10 : -1;
        if (v1 < 0 || v2 < 0) return -3;
        out[j++] = (unsigned char)((v1 << 4) | v2);
    }
    *outlen = j; return 0;
}

static int read_binary_file_into_buffer(const char *path, BYTE *out, size_t *outLen) {
    FILE *f;
    size_t readLen;
    int extra;

    if (!path || !out || !outLen || *outLen == 0) {
        return -1;
    }
    f = fopen(path, "rb");
    if (!f) {
        return -1;
    }
    readLen = fread(out, 1, *outLen, f);
    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    extra = fgetc(f);
    if (extra != EOF) {
        fclose(f);
        return -2;
    }
    fclose(f);
    *outLen = readLen;
    return 0;
}

static int path_is_readable_file(const char *path) {
    FILE *f;

    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    fclose(f);
    return 1;
}

static void print_hex(const unsigned char *buf, size_t len) {
    for (size_t i=0;i<len;i++) printf("%02X", buf[i]);
}

static void print_scp11_certificate_hex_field(const char *label, const BYTE *value, DWORD valueLength) {
    printf("%s : ", label);
    if (valueLength == 0 || value == NULL) {
        printf("(none)");
    } else {
        print_hex(value, valueLength);
    }
    printf("\n");
}

static void print_scp11_certificate(const GP211_SCP11_CERTIFICATE *certificate, size_t certificateIndex) {
    printf("CERT[%lu] : GP legacy (7F21)\n", (unsigned long)certificateIndex);
    print_scp11_certificate_hex_field("  serial-number", certificate->certificateSerialNumber,
                                      certificate->certificateSerialNumberLength);
    print_scp11_certificate_hex_field("  authority-identifier", certificate->authorityIdentifier,
                                      certificate->authorityIdentifierLength);
    print_scp11_certificate_hex_field("  subject-identifier", certificate->subjectIdentifier,
                                      certificate->subjectIdentifierLength);
    print_scp11_certificate_hex_field("  key-usage", certificate->keyUsage, certificate->keyUsageLength);
    if (certificate->effectiveDatePresent) {
        print_scp11_certificate_hex_field("  effective-date", certificate->effectiveDate,
                                          GP211_SCP11_CERTIFICATE_MAX_DATE_LENGTH);
    } else {
        print_scp11_certificate_hex_field("  effective-date", NULL, 0);
    }
    print_scp11_certificate_hex_field("  expiration-date", certificate->expirationDate,
                                      certificate->expirationDateLength);
    print_scp11_certificate_hex_field("  key-parameter-reference", certificate->keyParameterReference,
                                      certificate->keyParameterReferenceLength);
    print_scp11_certificate_hex_field("  public-key", certificate->publicKey,
                                      certificate->publicKeyLength);
    if (certificate->discretionaryDataTag != 0) {
        char label[48];
        snprintf(label, sizeof(label), "  discretionary-data-%04X", certificate->discretionaryDataTag);
        print_scp11_certificate_hex_field(label, certificate->discretionaryData,
                                          certificate->discretionaryDataLength);
    }
    if (certificate->authorizationsPresent) {
        print_scp11_certificate_hex_field("  authorizations", certificate->authorizations,
                                          certificate->authorizationsLength);
    }
    print_scp11_certificate_hex_field("  signature", certificate->signature,
                                      certificate->signatureLength);
}

typedef struct {
    unsigned short tag;
    const unsigned char *value;
    size_t length;
    size_t tlv_length;
} simple_tlv_view_t;

static int parse_simple_tlv_view(const unsigned char *buffer, size_t length, simple_tlv_view_t *tlv) {
    size_t offset = 0;
    unsigned char firstTagOctet;
    unsigned char firstLengthOctet;
    size_t numLengthOctets;
    size_t valueLength = 0;

    if (buffer == NULL || tlv == NULL || length < 2) {
        return -1;
    }

    firstTagOctet = buffer[offset++];
    if ((firstTagOctet & 0x1F) == 0x1F) {
        unsigned char secondTagOctet;
        if (length < offset + 1) {
            return -1;
        }
        secondTagOctet = buffer[offset++];
        if ((secondTagOctet & 0x80) != 0) {
            return -1;
        }
        tlv->tag = (unsigned short)((firstTagOctet << 8) | secondTagOctet);
    } else {
        tlv->tag = firstTagOctet;
    }

    if (length < offset + 1) {
        return -1;
    }
    firstLengthOctet = buffer[offset++];
    if ((firstLengthOctet & 0x80) != 0) {
        numLengthOctets = (size_t)(firstLengthOctet & 0x7F);
        if (numLengthOctets == 0 || numLengthOctets > 2 || length < offset + numLengthOctets) {
            return -1;
        }
        for (size_t i = 0; i < numLengthOctets; i++) {
            valueLength = (valueLength << 8) | buffer[offset++];
        }
    } else {
        valueLength = firstLengthOctet;
    }

    if (length < offset + valueLength) {
        return -1;
    }

    tlv->value = buffer + offset;
    tlv->length = valueLength;
    tlv->tlv_length = offset + valueLength;
    return 0;
}

static void scp_impl_to_hex(const GP211_CARD_RECOGNITION_DATA *data, DWORD index, char *out, size_t outlen) {
    size_t pos = 0;
    BYTE implLength = 0;

    if (out == NULL || outlen == 0 || data == NULL) return;
    out[0] = '\0';

    implLength = data->scpImplOidBytesLength[index];
    if (implLength > 0) {
        for (BYTE j = 0; j < implLength && pos + 2 < outlen; j++) {
            int written = snprintf(out + pos, outlen - pos, "%02X", data->scpImplOidBytes[index][j]);
            if (written < 0) {
                out[pos] = '\0';
                return;
            }
            if ((size_t)written >= outlen - pos) {
                pos = outlen - 1;
                out[pos] = '\0';
                return;
            }
            pos += (size_t)written;
        }
        return;
    }

    snprintf(out, outlen, "%02X", data->scpImpl[index]);
}

static void append_csv_token(char *out, size_t outlen, const char *token) {
    size_t used = 0;
    if (!out || outlen == 0 || !token || token[0] == '\0') return;
    used = strlen(out);
    if (used + 1 >= outlen) return;

    if (used > 0) {
        if (used + 2 >= outlen) return;
        out[used++] = ',';
        out[used++] = ' ';
    }

    for (const char *p = token; *p && used + 1 < outlen; ++p) {
        out[used++] = *p;
    }
    out[used] = '\0';
}

static void append_scpi_unknown_bits(char *out, size_t outlen, BYTE bits) {
    char buf[16];
    if (bits == 0) return;
    snprintf(buf, sizeof(buf), "rfu=0x%02X", bits);
    append_csv_token(out, outlen, buf);
}

static size_t scp_impl_to_bytes(const GP211_CARD_RECOGNITION_DATA *data, DWORD index, BYTE *out, size_t outlen) {
    size_t copyLen = 0;
    BYTE implLength = 0;
    if (!data || !out || outlen == 0) return 0;

    implLength = data->scpImplOidBytesLength[index];
    if (implLength == 0) {
        out[0] = data->scpImpl[index];
        return 1;
    }

    copyLen = (size_t)implLength;
    if (copyLen > outlen) copyLen = outlen;
    memcpy(out, data->scpImplOidBytes[index], copyLen);
    return copyLen;
}

static void scpi_scp02_to_string(const BYTE *impl, size_t implLen, char *out, size_t outlen) {
    BYTE i = 0;
    BYTE mode = 0;
    BYTE knownMask = 0;
    if (!out || outlen == 0) return;
    out[0] = '\0';

    if (!impl || implLen != 1) {
        snprintf(out, outlen, "unexpected-length=%u", (unsigned int)implLen);
        return;
    }

    i = impl[0];
    mode = (BYTE)(i & GP211_SCP02_SCPI_MODE_MASK);

    switch (mode) {
        case GP211_SCP02_SCPI_MODE_EXPLICIT:
            append_csv_token(out, outlen, "explicit-init");
            append_csv_token(out, outlen, "cmac=modified-apdu");
            append_csv_token(out, outlen, "icv=zero");
            break;
        case GP211_SCP02_SCPI_MODE_IMPLICIT:
            append_csv_token(out, outlen, "implicit-init");
            append_csv_token(out, outlen, "cmac=unmodified-apdu");
            append_csv_token(out, outlen, "icv=mac(aid)");
            break;
        default: {
            char modeBuf[16];
            snprintf(modeBuf, sizeof(modeBuf), "mode=0x%02X", mode);
            append_csv_token(out, outlen, modeBuf);
            break;
        }
    }

    append_csv_token(out, outlen,
        (i & GP211_SCP02_SCPI_CMAC_ICV_ENCRYPTION) ? "cmac-icv-encrypted" : "cmac-icv-plain");
    append_csv_token(out, outlen,
        (i & GP211_SCP02_SCPI_PSEUDO_RANDOM_CARD_CHALLENGE) ? "challenge=pseudo-random" : "challenge=unspecified");
    append_csv_token(out, outlen,
        (i & GP211_SCP02_SCPI_THREE_KEYS) ? "keys=3-static" : "keys=1-base");

    knownMask = (BYTE)(GP211_SCP02_SCPI_THREE_KEYS | GP211_SCP02_SCPI_MODE_MASK
        | GP211_SCP02_SCPI_CMAC_ICV_ENCRYPTION | GP211_SCP02_SCPI_PSEUDO_RANDOM_CARD_CHALLENGE);
    append_scpi_unknown_bits(out, outlen, (BYTE)(i & (BYTE)~knownMask));
}

static void scpi_scp03_to_string(const BYTE *impl, size_t implLen, char *out, size_t outlen) {
    BYTE i = 0;
    BYTE response = 0;
    BYTE knownMask = 0;
    if (!out || outlen == 0) return;
    out[0] = '\0';

    if (!impl || implLen != 1) {
        snprintf(out, outlen, "unexpected-length=%u", (unsigned int)implLen);
        return;
    }

    i = impl[0];
    response = (BYTE)(i & GP211_SCP03_SCPI_RESPONSE_MASK);

    append_csv_token(out, outlen,
        (i & GP211_SCP03_SCPI_PSEUDO_RANDOM_CARD_CHALLENGE) ? "challenge=pseudo-random" : "challenge=random");

    switch (response) {
        case GP211_SCP03_SCPI_RESPONSE_NONE:
            append_csv_token(out, outlen, "response=no-rmac/no-renc");
            break;
        case GP211_SCP03_SCPI_RESPONSE_R_MAC:
            append_csv_token(out, outlen, "response=rmac");
            break;
        case GP211_SCP03_SCPI_RESPONSE_R_ENC_R_MAC:
            append_csv_token(out, outlen, "response=rmac+renc");
            break;
        default: {
            char modeBuf[24];
            snprintf(modeBuf, sizeof(modeBuf), "response=0x%02X", response);
            append_csv_token(out, outlen, modeBuf);
            break;
        }
    }

    knownMask = (BYTE)(GP211_SCP03_SCPI_PSEUDO_RANDOM_CARD_CHALLENGE | GP211_SCP03_SCPI_RESPONSE_MASK);
    append_scpi_unknown_bits(out, outlen, (BYTE)(i & (BYTE)~knownMask));
}

static void scpi_scp11_to_string(const BYTE *impl, size_t implLen, char *out, size_t outlen) {
    BYTE b1 = 0;
    if (!out || outlen == 0) return;
    out[0] = '\0';

    if (!impl || implLen == 0) {
        snprintf(out, outlen, "unexpected-length=0");
        return;
    }

    b1 = impl[0];

    if ((b1 & GP211_SCP11_SCPI_B1_SCP11A_SUPPORTED) != 0) append_csv_token(out, outlen, "scp11a");
    if ((b1 & GP211_SCP11_SCPI_B1_SCP11B_SUPPORTED) != 0) append_csv_token(out, outlen, "scp11b");
    if ((b1 & GP211_SCP11_SCPI_B1_SCP11C_SUPPORTED) != 0) append_csv_token(out, outlen, "scp11c");

    append_csv_token(out, outlen,
        (b1 & GP211_SCP11_SCPI_B1_S16_MODE) ? "sm=s16" : "sm=s8");

    if ((b1 & GP211_SCP11_SCPI_B1_SCP11C_AUTH_BF20) != 0) append_csv_token(out, outlen, "scp11c-bf20-auth");
    if ((b1 & GP211_SCP11_SCPI_B1_CERT_CHAIN_SUPPORTED) != 0) append_csv_token(out, outlen, "cert-chain");
    if ((b1 & GP211_SCP11_SCPI_B1_SD_PERSISTENT_PK_OCE_ECKA) != 0) append_csv_token(out, outlen, "sd-stores-pk.oce.ecka");

    if ((b1 & GP211_SCP11_SCPI_B1_SECOND_BYTE_PRESENT) != 0) {
        if (implLen >= 2) {
            BYTE b2 = impl[1];
            BYTE knownMask = (BYTE)(GP211_SCP11_SCPI_B2_GP_LEGACY_CERT_NOT_SUPPORTED
                | GP211_SCP11_SCPI_B2_X509_CERT_SUPPORTED | GP211_SCP11_SCPI_B2_SCP11A_AUTH_BF20);
            if ((b2 & GP211_SCP11_SCPI_B2_SCP11A_AUTH_BF20) != 0) append_csv_token(out, outlen, "scp11a-bf20-auth");
            if ((b2 & GP211_SCP11_SCPI_B2_X509_CERT_SUPPORTED) != 0) append_csv_token(out, outlen, "x509-cert");
            if ((b2 & GP211_SCP11_SCPI_B2_GP_LEGACY_CERT_NOT_SUPPORTED) != 0) append_csv_token(out, outlen, "no-gp-legacy-cert");
            append_scpi_unknown_bits(out, outlen, (BYTE)(b2 & (BYTE)~knownMask));

            if (implLen > 2) {
                char extraBuf[24];
                snprintf(extraBuf, sizeof(extraBuf), "extra-bytes=%u", (unsigned int)(implLen - 2));
                append_csv_token(out, outlen, extraBuf);
            }
        } else {
            append_csv_token(out, outlen, "byte2-missing");
        }
    } else if (implLen >= 2) {
        append_csv_token(out, outlen, "byte2-present-without-flag");
    }
}

static void scpi_to_string(BYTE scp, const BYTE *impl, size_t implLen, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';

    switch (scp) {
        case GP211_SCP02:
            scpi_scp02_to_string(impl, implLen, out, outlen);
            break;
        case GP211_SCP03:
            scpi_scp03_to_string(impl, implLen, out, outlen);
            break;
        case GP211_SCP11:
            scpi_scp11_to_string(impl, implLen, out, outlen);
            break;
        default:
            break;
    }
}

static void print_aid(const OPGP_AID *aid) { print_hex(aid->AID, aid->AIDLength); }

static int cplc_date_to_dmy(const BYTE *data, int *day, int *month, int *year) {
    int y = (data[0] >> 4) & 0x0F;
    int d1 = data[0] & 0x0F;
    int d2 = (data[1] >> 4) & 0x0F;
    int d3 = data[1] & 0x0F;
    if (data[0] == 0x00 && data[1] == 0x00) return 0;
    if (y > 9 || d1 > 9 || d2 > 9 || d3 > 9) return 0;
    {
        int day_of_year = d1 * 100 + d2 * 10 + d3;
        int y_full = 2020 + y;
        int leap = (y_full % 4 == 0 && (y_full % 100 != 0 || y_full % 400 == 0));
        int days_in_month[12] = {31, 28 + leap, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        int max_days = leap ? 366 : 365;
        int m = 0;
        if (day_of_year <= 0 || day_of_year > max_days) return 0;
        while (m < 12 && day_of_year > days_in_month[m]) {
            day_of_year -= days_in_month[m];
            m++;
        }
        if (m >= 12) return 0;
        *day = day_of_year;
        *month = m + 1;
        *year = y_full;
        return 1;
    }
}

static void print_cplc_date_field_ushort(const char *label, USHORT data) {
    int day = 0, month = 0, year = 0;
    BYTE date_bytes[2] = { (BYTE)((data >> 8) & 0xFF), (BYTE)(data & 0xFF) };
    printf("%s : ", label);
    if (cplc_date_to_dmy(date_bytes, &day, &month, &year)) {
        printf("%d.%d.%d", day, month, year);
    } else {
        printf("unknown");
    }
    printf("\n");
}

static void print_card_data_hex_field(const char *label, const BYTE *data, size_t len) {
    printf("%s : ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02X", data[i]);
    }
    if (len == 0) {
        printf("(none)");
    }
    printf("\n");
}

static void print_card_data_oid_field(const char *label, const char *oid, DWORD oid_len) {
    printf("%s OID : ", label);
    if (oid_len > 0 && oid != NULL && oid[0] != '\0') {
        printf("%s", oid);
    } else {
        printf("(none)");
    }
    printf("\n");
}

static void print_capability_hex_field(const char *label, const BYTE *data, size_t len) {
    if (len == 0 || data == NULL) {
        return;
    }
    printf("%s : ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

static void print_capability_scpi_csv(const char *label, const BYTE *data, size_t len) {
    if (len == 0 || data == NULL) return;
    printf("%s : ", label);
    for (size_t i = 0; i < len; i++) {
        if (i) printf(", ");
        printf("i=%02X", data[i]);
    }
    printf("\n");
}

static void print_capability_hex_bytes_csv(const char *label, const BYTE *data, size_t len) {
    if (len == 0 || data == NULL) return;
    printf("%s : ", label);
    for (size_t i = 0; i < len; i++) {
        if (i) printf(", ");
        printf("0x%02X", data[i]);
    }
    printf("\n");
}

static DWORD gp211_privileges_3bytes_to_dword(const BYTE b[3]) {
    return ((DWORD)b[0] << 16) | ((DWORD)b[1] << 8) | (DWORD)b[2];
}

static const char *gp211_hash_to_string(BYTE hashId) {
    switch (hashId) {
        case GP211_HASH_SHA1: return "sha1";
        case GP211_HASH_SHA256: return "sha256";
        case GP211_HASH_SHA384: return "sha384";
        case GP211_HASH_SHA512: return "sha512";
        case GP211_HASH_SM3: return "sm3";
        default: return NULL;
    }
}

static void gp211_lfdbh_algorithms_to_string(const BYTE *algs, DWORD algsLen, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    size_t used = 0;
    int first = 1;

    for (DWORD i = 0; i < algsLen; i++) {
        const char *name = gp211_hash_to_string(algs[i]);
        char unknown[16];

        if (!name) {
            snprintf(unknown, sizeof(unknown), "0x%02X", algs[i]);
            name = unknown;
        }

        if (!first) {
            const char *sep = ", ";
            for (const char *p = sep; *p && used + 1 < outlen; ++p) out[used++] = *p;
        }
        first = 0;

        for (const char *p = name; *p && used + 1 < outlen; ++p) out[used++] = *p;
        out[used] = '\0';
    }

    if (first) snprintf(out, outlen, "none");
}

static void gp211_lfdb_encryption_to_string(BYTE suites, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    size_t used = 0;
    int first = 1;

    struct { BYTE bit; const char *name; } map[] = {
        { GP211_LFDB_ENCRYPTION_3DES_16B_KEY, "3des" },
        { GP211_LFDB_ENCRYPTION_AES_128, "aes128" },
        { GP211_LFDB_ENCRYPTION_AES_192, "aes192" },
        { GP211_LFDB_ENCRYPTION_AES_256, "aes256" },
        { GP211_LFDB_ENCRYPTION_SM4, "sm4" },
        { GP211_LFDB_ENCRYPTION_ICV_SUPPORTED, "icv" },
    };

    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if ((suites & map[i].bit) == 0) continue;

        if (!first) {
            const char *sep = ", ";
            for (const char *p = sep; *p && used + 1 < outlen; ++p) out[used++] = *p;
        }
        first = 0;

        for (const char *p = map[i].name; *p && used + 1 < outlen; ++p) out[used++] = *p;
        out[used] = '\0';
    }

    if (first) snprintf(out, outlen, "none");
}

static const char *gp211_elf_upgrade_to_string(BYTE v) {
    switch (v) {
        case GP211_ELF_UPGRADE_SINGLE: return "single";
        case GP211_ELF_UPGRADE_MULTI: return "multi";
        default: return NULL;
    }
}

static void gp211_scp_supported_key_sizes_to_string(BYTE sizes, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    size_t used = 0;
    int first = 1;

    struct { BYTE bit; const char *name; } map[] = {
        { GP211_SCP_SUPPORTED_KEY_SIZE_128, "128" },
        { GP211_SCP_SUPPORTED_KEY_SIZE_192, "192" },
        { GP211_SCP_SUPPORTED_KEY_SIZE_256, "256" },
    };

    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if ((sizes & map[i].bit) == 0) continue;

        if (!first) {
            const char *sep = ", ";
            for (const char *p = sep; *p && used + 1 < outlen; ++p) out[used++] = *p;
        }
        first = 0;

        for (const char *p = map[i].name; *p && used + 1 < outlen; ++p) out[used++] = *p;
        out[used] = '\0';
    }

    if (first) snprintf(out, outlen, "none");
}

static void gp211_signature_cs_to_string(USHORT suites, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    size_t used = 0;
    int first = 1;

    struct { USHORT bit; const char *name; } map[] = {
        { GP211_SIGNATURE_CS_RSA_1024_SHA1, "rsa1024-sha1" },
        { GP211_SIGNATURE_CS_RSA_PSS_SHA256, "rsa-pss-sha256" },
        { GP211_SIGNATURE_CS_DES_MAC_16B, "des-mac-16b" },
        { GP211_SIGNATURE_CS_CMAC_AES_128, "cmac-aes128" },
        { GP211_SIGNATURE_CS_CMAC_AES_192, "cmac-aes192" },
        { GP211_SIGNATURE_CS_CMAC_AES_256, "cmac-aes256" },
        { GP211_SIGNATURE_CS_ECDSA_256_SHA256, "ecdsa256-sha256" },
        { GP211_SIGNATURE_CS_ECDSA_384_SHA384, "ecdsa384-sha384" },

        { GP211_SIGNATURE_CS_ECDSA_512_SHA512, "ecdsa512-sha512" },
        { GP211_SIGNATURE_CS_ECDSA_521_SHA512, "ecdsa521-sha512" },
        { GP211_SIGNATURE_CS_SM2, "sm2" },
    };

    USHORT remaining = suites;

    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if ((suites & map[i].bit) == 0) continue;

        remaining = (USHORT)(remaining & (USHORT)~map[i].bit);

        if (!first) {
            const char *sep = ", ";
            for (const char *p = sep; *p && used + 1 < outlen; ++p) out[used++] = *p;
        }
        first = 0;

        for (const char *p = map[i].name; *p && used + 1 < outlen; ++p) out[used++] = *p;
        out[used] = '\0';
    }

    if (first) {
        snprintf(out, outlen, "none");
        return;
    }

    if (remaining) {
        char unk[32];
        snprintf(unk, sizeof(unk), "0x%04X", (unsigned int)remaining);

        const char *sep = ", ";
        for (const char *p = sep; *p && used + 1 < outlen; ++p) out[used++] = *p;
        for (const char *p = unk; *p && used + 1 < outlen; ++p) out[used++] = *p;
        out[used] = '\0';
    }
}

static BYTE sec_level_auto(BYTE proto, BYTE scpImpl) {
    if (proto == GP211_SCP03) {
        BYTE responseMode = (BYTE)(scpImpl & GP211_SCP03_SCPI_RESPONSE_MASK);
        if (responseMode == GP211_SCP03_SCPI_RESPONSE_R_ENC_R_MAC) {
            return GP211_SCP03_SECURITY_LEVEL_C_DEC_R_ENC_C_MAC_R_MAC;
        }
        if (responseMode == GP211_SCP03_SCPI_RESPONSE_R_MAC) {
            return GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC;
        }
        return GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC;
    }
    return GP211_SCP02_SECURITY_LEVEL_C_DEC_C_MAC;
}

static BYTE sec_level_from_option(BYTE proto, BYTE scpImpl, const char *opt) {
    if (!opt || strcmp(opt, "auto") == 0) {
        return sec_level_auto(proto, scpImpl);
    }
    if (strcmp(opt, "mac+enc") == 0) {
        return (proto == GP211_SCP03) ? GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC : GP211_SCP02_SECURITY_LEVEL_C_DEC_C_MAC;
    }
    if (strcmp(opt, "mac") == 0) {
        return (proto == GP211_SCP03) ? GP211_SCP03_SECURITY_LEVEL_C_MAC : GP211_SCP02_SECURITY_LEVEL_C_MAC;
    }
    if (strcmp(opt, "mac+enc+rmac") == 0) {
        if (proto == GP211_SCP03) {
            BYTE responseMode = (BYTE)(scpImpl & GP211_SCP03_SCPI_RESPONSE_MASK);
            if (responseMode == GP211_SCP03_SCPI_RESPONSE_R_MAC) {
                return GP211_SCP03_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC;
            }
            return GP211_SCP03_SECURITY_LEVEL_C_DEC_R_ENC_C_MAC_R_MAC;
        }
        return GP211_SCP02_SECURITY_LEVEL_C_DEC_C_MAC_R_MAC;
    }
    return sec_level_auto(proto, scpImpl);
}

// Parse comma-separated privilege names into a DWORD privilege bitfield
// Supports all GP211_APPLICATION_PRIVILEGES enum values (3 bytes)
static int parse_privileges(const char *list, DWORD *out)
{
    if (!list) { *out = 0; return 0; }

    // Map of privilege names to GP211_APPLICATION_PRIVILEGES enum values
    struct { const char *name; DWORD value; } priv_map[] = {
        { "sd", GP211_SECURITY_DOMAIN },
        { "security-domain", GP211_SECURITY_DOMAIN },
        { "dap-verif", GP211_DAP_VERIFICATION },
        { "dap", GP211_DAP_VERIFICATION },
        { "delegated-mgmt", GP211_DELEGATED_MANAGEMENT },
        { "dm", GP211_DELEGATED_MANAGEMENT },
        { "cm-lock", GP211_CARD_MANAGER_LOCK_PRIVILEGE },
        { "cm-terminate", GP211_CARD_MANAGER_TERMINATE_PRIVILEGE },
        { "default-selected", GP211_DEFAULT_SELECTED_CARD_RESET_PRIVILEGE },
        { "default", GP211_DEFAULT_SELECTED_CARD_RESET_PRIVILEGE },
        { "card-reset", GP211_DEFAULT_SELECTED_CARD_RESET_PRIVILEGE },
        { "pin-change", GP211_PIN_CHANGE_PRIVILEGE },
        { "pin", GP211_PIN_CHANGE_PRIVILEGE },
        { "mandated-dap", GP211_MANDATED_DAP_VERIFICATION },
        { "mandated-dap-verif", GP211_MANDATED_DAP_VERIFICATION },

        { "trusted-path", GP211_TRUSTED_PATH },
        { "authorized-mgmt", GP211_AUTHORIZED_MANAGEMENT },
        { "token-verif", GP211_TOKEN_VERIFICATION },
        { "token", GP211_TOKEN_VERIFICATION },
        { "global-delete", GP211_GLOBAL_DELETE },
        { "global-lock", GP211_GLOBAL_LOCK },
        { "global-registry", GP211_GLOBAL_REGISTRY },
        { "final-application", GP211_FINAL_APPLICATION },
        { "final-app", GP211_FINAL_APPLICATION },
        { "global-service", GP211_GLOBAL_SERVICE },

        { "receipt-generation", GP211_RECEIPT_GENERATION },
        { "receipt", GP211_RECEIPT_GENERATION },
        { "ciphered-load-file-data-block", GP211_CIPHERED_LOAD_FILE_DATA_BLOCK },
        { "ciphered-load", GP211_CIPHERED_LOAD_FILE_DATA_BLOCK },
        { "contactless-activation", GP211_CONTACTLESS_ACTIVATION },
        { "contactless-self-activation", GP211_CONTACTLESS_SELF_ACTIVATION },
    };

    DWORD p = 0;
    char buf[512];
    strncpy(buf, list, sizeof(buf)-1);
    buf[sizeof(buf)-1] = '\0';

    char *save = NULL;
    char *tok = strtok_r(buf, ",", &save);
    while (tok) {
        // Trim whitespace
        while (*tok == ' ' || *tok == '\t') tok++;
        char *end = tok + strlen(tok) - 1;
        while (end > tok && (*end == ' ' || *end == '\t')) *end-- = '\0';

        // Normalize to lowercase
        for (char *c = tok; *c; ++c) {
            *c = (char)tolower((unsigned char)*c);
        }

        // Look up privilege
        int found = 0;
        for (size_t i = 0; i < sizeof(priv_map)/sizeof(priv_map[0]); ++i) {
            if (!strcmp(tok, priv_map[i].name)) {
                p |= priv_map[i].value;
                found = 1;
                break;
            }
        }

        if (!found) {
            fprintf(stderr, "Unknown privilege '%s'\n", tok);
            fprintf(stderr, "Valid privileges: sd, dap-verif, delegated-mgmt, cm-lock, cm-terminate,\n");
            fprintf(stderr, "  default-selected, pin-change, mandated-dap, trusted-path, authorized-mgmt,\n");
            fprintf(stderr, "  token-verif, global-delete, global-lock, global-registry, final-application,\n");
            fprintf(stderr, "  global-service, receipt-generation, ciphered-load-file-data-block,\n");
            fprintf(stderr, "  contactless-activation, contactless-self-activation\n");
            return -1;
        }

        tok = strtok_r(NULL, ",", &save);
    }

    *out = p;
    return 0;
}

static int parse_sd_accept_list(const char *list, BYTE *out) {
    if (!list || !out) return -1;
    char buf[128];
    strncpy(buf, list, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    BYTE val = 0;
    int have = 0;
    char *save = NULL;
    char *tok = strtok_r(buf, ",", &save);
    while (tok) {
        while (isspace((unsigned char)*tok)) tok++;
        char *end = tok + strlen(tok);
        while (end > tok && isspace((unsigned char)end[-1])) { end--; }
        *end = '\0';
        for (char *c = tok; *c; ++c) *c = (char)tolower((unsigned char)*c);

        if (!strcmp(tok, "none")) {
            // no bits set
            have = 1;
        } else if (!strcmp(tok, "an-am")) {
            val |= GP211_SD_ACCEPT_ANCESTOR_AM;
            have = 1;
        } else if (!strcmp(tok, "am")) {
            val |= GP211_SD_ACCEPT_HIERARCHY_AM;
            have = 1;
        } else if (!strcmp(tok, "isd")) {
            val |= GP211_SD_ACCEPT_ISD;
            have = 1;
        } else if (!strcmp(tok, "an-am-dm")) {
            val |= GP211_SD_ACCEPT_DM_UNDER_ANCESTOR_AM;
            have = 1;
        } else if (!strcmp(tok, "all-am")) {
            val |= GP211_SD_ACCEPT_ALL_AM;
            have = 1;
        } else if (*tok != '\0') {
            fprintf(stderr, "install-sd: unknown accept token '%s'\n", tok);
            return -1;
        }
        tok = strtok_r(NULL, ",", &save);
    }
    if (!have) {
        fprintf(stderr, "install-sd: accept list is empty\n");
        return -1;
    }
    *out = val;
    return 0;
}

static int aid_matches_hex(const OPGP_AID *aid, const char *hex) {
    if (!aid || !hex) return 0;
    BYTE buf[16]; size_t len = sizeof(buf);
    if (hex_to_bytes(hex, buf, &len) != 0) return 0;
    if (aid->AIDLength != len) return 0;
    return memcmp(aid->AID, buf, len) == 0;
}

static int find_default_load_file(const GP211_APPLICATION_DATA *lfs, DWORD lfs_len, BYTE *out, size_t *out_len) {
    const char *candidates[] = { "A0000000035350", "A0000001515350" };
    for (size_t c = 0; c < ARRAY_SIZE(candidates); ++c) {
        for (DWORD i = 0; i < lfs_len; ++i) {
            if (aid_matches_hex(&lfs[i].aid, candidates[c])) {
                size_t len = lfs[i].aid.AIDLength;
                if (len > *out_len) return 0;
                memcpy(out, lfs[i].aid.AID, len);
                *out_len = len;
                return 1;
            }
        }
    }
    return 0;
}

static int find_default_module(const GP211_EXECUTABLE_MODULES_DATA *mods, DWORD mods_len, BYTE *out, size_t *out_len) {
    const char *candidates[] = { "A000000003535041", "A000000151535041" };
    for (size_t c = 0; c < ARRAY_SIZE(candidates); ++c) {
        for (DWORD i = 0; i < mods_len; ++i) {
            for (DWORD j = 0; j < mods[i].numExecutableModules &&
                 j < (DWORD)(sizeof(mods[i].executableModules)/sizeof(mods[i].executableModules[0])); ++j) {
                if (aid_matches_hex(&mods[i].executableModules[j], candidates[c])) {
                    size_t len = mods[i].executableModules[j].AIDLength;
                    if (len > *out_len) return 0;
                    memcpy(out, mods[i].executableModules[j].AID, len);
                    *out_len = len;
                    return 1;
                }
            }
        }
    }
    return 0;
}

typedef struct {
    BYTE receiptKeyType;
    BYTE receiptKey[32];
    DWORD receiptKeyLength;
    PBYTE receiptKeyPtr;
    TCHAR pemFileName[MAX_PATH_BUF];
    OPGP_STRING pemKeyFileName;
    char passPhrase[256];
    char *passPhrasePtr;
} RECEIPT_VERIFY_KEY_INPUT;

static int parse_receipt_length_ber_cli(const BYTE *buf, size_t bufLength, size_t *receiptLength, size_t *lengthFieldSize) {
    if (!buf || !receiptLength || !lengthFieldSize || bufLength < 1) {
        return -1;
    }
    if (buf[0] <= 0x7F) {
        *receiptLength = buf[0];
        *lengthFieldSize = 1;
        return 0;
    }
    if (buf[0] == 0x81) {
        if (bufLength < 2 || buf[1] < 0x80) {
            return -1;
        }
        *receiptLength = buf[1];
        *lengthFieldSize = 2;
        return 0;
    }
    return -1;
}

static int parse_receipt_from_rapdu_hex(const char *cmd, const char *rapduHex, GP211_RECEIPT_DATA *receiptData) {
    BYTE rapdu[1024];
    size_t rapduLen = sizeof(rapdu);
    size_t payloadLen;
    size_t offset = 0;
    size_t receiptLen = 0;
    size_t lengthFieldSize = 0;

    if (!rapduHex || !receiptData) {
        return -1;
    }
    if (hex_to_bytes(rapduHex, rapdu, &rapduLen) != 0) {
        fprintf(stderr, "%s: invalid response APDU hex\n", cmd);
        return -1;
    }
    if (rapduLen < 2) {
        fprintf(stderr, "%s: response APDU too short\n", cmd);
        return -1;
    }
    payloadLen = rapduLen;
    if (rapduLen >= 2 && rapdu[rapduLen - 2] == 0x90 && rapdu[rapduLen - 1] == 0x00) {
        payloadLen = rapduLen - 2;
    }
    if (payloadLen == 0) {
        fprintf(stderr, "%s: response APDU has no receipt payload\n", cmd);
        return -1;
    }

    memset(receiptData, 0, sizeof(*receiptData));
    if (parse_receipt_length_ber_cli(rapdu, payloadLen, &receiptLen, &lengthFieldSize) != 0) {
        fprintf(stderr, "%s: invalid receipt length BER field\n", cmd);
        return -1;
    }
    if (receiptLen > sizeof(receiptData->receipt)) {
        fprintf(stderr, "%s: receipt length too large\n", cmd);
        return -1;
    }

    offset += lengthFieldSize;
    if (payloadLen - offset < receiptLen) {
        fprintf(stderr, "%s: truncated receipt data\n", cmd);
        return -1;
    }
    receiptData->receiptLength = (BYTE)receiptLen;
    if (receiptLen > 0) {
        memcpy(receiptData->receipt, rapdu + offset, receiptLen);
    }
    offset += receiptLen;

    if (payloadLen - offset < 1) {
        fprintf(stderr, "%s: missing confirmation counter length\n", cmd);
        return -1;
    }
    receiptData->confirmationCounterLength = rapdu[offset++];
    if (receiptData->confirmationCounterLength == 0 ||
        receiptData->confirmationCounterLength > sizeof(receiptData->confirmationCounter) ||
        payloadLen - offset < receiptData->confirmationCounterLength) {
        fprintf(stderr, "%s: invalid confirmation counter field\n", cmd);
        return -1;
    }
    memcpy(receiptData->confirmationCounter, rapdu + offset, receiptData->confirmationCounterLength);
    offset += receiptData->confirmationCounterLength;

    if (payloadLen - offset < 1) {
        fprintf(stderr, "%s: missing SD unique data length\n", cmd);
        return -1;
    }
    receiptData->cardUniqueDataLength = rapdu[offset++];
    if (receiptData->cardUniqueDataLength > sizeof(receiptData->cardUniqueData) ||
        payloadLen - offset < receiptData->cardUniqueDataLength) {
        fprintf(stderr, "%s: invalid SD unique data field\n", cmd);
        return -1;
    }
    if (receiptData->cardUniqueDataLength > 0) {
        memcpy(receiptData->cardUniqueData, rapdu + offset, receiptData->cardUniqueDataLength);
    }
    offset += receiptData->cardUniqueDataLength;

    if (payloadLen > offset) {
        receiptData->tokenIdentifierPresent = 1;
        receiptData->tokenIdentifierLength = rapdu[offset++];
        if (receiptData->tokenIdentifierLength > sizeof(receiptData->tokenIdentifier) ||
            payloadLen - offset < receiptData->tokenIdentifierLength) {
            fprintf(stderr, "%s: invalid token identifier field\n", cmd);
            return -1;
        }
        if (receiptData->tokenIdentifierLength > 0) {
            memcpy(receiptData->tokenIdentifier, rapdu + offset, receiptData->tokenIdentifierLength);
        }
        offset += receiptData->tokenIdentifierLength;
    }

    if (payloadLen > offset) {
        receiptData->tokenDataDigestPresent = 1;
        receiptData->tokenDataDigestLength = rapdu[offset++];
        if (receiptData->tokenDataDigestLength > sizeof(receiptData->tokenDataDigest) ||
            payloadLen - offset < receiptData->tokenDataDigestLength) {
            fprintf(stderr, "%s: invalid token data digest field\n", cmd);
            return -1;
        }
        if (receiptData->tokenDataDigestLength > 0) {
            memcpy(receiptData->tokenDataDigest, rapdu + offset, receiptData->tokenDataDigestLength);
        }
        offset += receiptData->tokenDataDigestLength;
    }

    if (offset != payloadLen) {
        fprintf(stderr, "%s: trailing bytes in receipt payload\n", cmd);
        return -1;
    }
    return 0;
}

static int build_receipt_response_apdu_payload(const GP211_RECEIPT_DATA *receiptData, BYTE *out, size_t *outLen) {
    size_t i = 0;
    size_t cap;

    if (!receiptData || !out || !outLen) {
        return -1;
    }
    cap = *outLen;

    if (receiptData->receiptLength <= 0x7F) {
        if (i + 1 > cap) return -1;
        out[i++] = receiptData->receiptLength;
    } else {
        if (i + 2 > cap) return -1;
        out[i++] = 0x81;
        out[i++] = receiptData->receiptLength;
    }

    if (i + receiptData->receiptLength > cap) return -1;
    if (receiptData->receiptLength > 0) {
        memcpy(out + i, receiptData->receipt, receiptData->receiptLength);
        i += receiptData->receiptLength;
    }

    if (i + 1 + receiptData->confirmationCounterLength > cap) return -1;
    out[i++] = receiptData->confirmationCounterLength;
    if (receiptData->confirmationCounterLength > 0) {
        memcpy(out + i, receiptData->confirmationCounter, receiptData->confirmationCounterLength);
        i += receiptData->confirmationCounterLength;
    }

    if (i + 1 + receiptData->cardUniqueDataLength > cap) return -1;
    out[i++] = receiptData->cardUniqueDataLength;
    if (receiptData->cardUniqueDataLength > 0) {
        memcpy(out + i, receiptData->cardUniqueData, receiptData->cardUniqueDataLength);
        i += receiptData->cardUniqueDataLength;
    }

    if (receiptData->tokenIdentifierPresent) {
        if (i + 1 + receiptData->tokenIdentifierLength > cap) return -1;
        out[i++] = receiptData->tokenIdentifierLength;
        if (receiptData->tokenIdentifierLength > 0) {
            memcpy(out + i, receiptData->tokenIdentifier, receiptData->tokenIdentifierLength);
            i += receiptData->tokenIdentifierLength;
        }
    }

    if (receiptData->tokenDataDigestPresent) {
        if (i + 1 + receiptData->tokenDataDigestLength > cap) return -1;
        out[i++] = receiptData->tokenDataDigestLength;
        if (receiptData->tokenDataDigestLength > 0) {
            memcpy(out + i, receiptData->tokenDataDigest, receiptData->tokenDataDigestLength);
            i += receiptData->tokenDataDigestLength;
        }
    }

    *outLen = i;
    return 0;
}

static void print_receipt_confirmation_data(const GP211_RECEIPT_DATA *receiptData) {
    if (!receiptData) {
        return;
    }
    printf("Confirmation Counter: ");
    print_hex(receiptData->confirmationCounter, receiptData->confirmationCounterLength);
    printf("\n");
    printf("SD Unique Data: ");
    print_hex(receiptData->cardUniqueData, receiptData->cardUniqueDataLength);
    printf("\n");
    if (receiptData->tokenIdentifierPresent) {
        printf("Token Identifier: ");
        print_hex(receiptData->tokenIdentifier, receiptData->tokenIdentifierLength);
        printf("\n");
    }
    if (receiptData->tokenDataDigestPresent) {
        printf("Token Data Digest: ");
        print_hex(receiptData->tokenDataDigest, receiptData->tokenDataDigestLength);
        printf("\n");
    }
}

static void print_received_receipt(const char *operation, const GP211_RECEIPT_DATA *receiptData) {
    BYTE apduPayload[1024];
    size_t apduPayloadLen = sizeof(apduPayload);

    if (!operation || !receiptData) {
        return;
    }
    printf("%s receipt received.\n", operation);
    printf("Receipt: ");
    print_hex(receiptData->receipt, receiptData->receiptLength);
    printf("\n");
    if (build_receipt_response_apdu_payload(receiptData, apduPayload, &apduPayloadLen) == 0) {
        printf("Response APDU (without 9000): ");
        print_hex(apduPayload, (DWORD)apduPayloadLen);
        printf("\n");
    }
    print_receipt_confirmation_data(receiptData);
}

static void output_received_receipt(gpshell3_output_ctx_t *out, const char *field,
                                    const char *operation, const GP211_RECEIPT_DATA *receipt) {
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        BYTE payload[1024];
        size_t length = sizeof(payload);
        if (build_receipt_response_apdu_payload(receipt, payload, &length) == 0)
            gpshell3_output_add_hex(out, field, payload, (DWORD)length);
    } else {
        print_received_receipt(operation, receipt);
    }
}

static int parse_receipt_verify_key(const char *cmd, const char *typeOpt, const char *keyHex, const char *pemSpec,
                                    RECEIPT_VERIFY_KEY_INPUT *out) {
    const char *type = typeOpt ? typeOpt : "aes";
    size_t len;

    if (!cmd || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (strcmp(type, "des") == 0 || strcmp(type, "3des") == 0) {
        if (!keyHex) {
            fprintf(stderr, "%s: --key <hex> is required for type des\n", cmd);
            return -1;
        }
        out->receiptKeyType = GP211_KEY_TYPE_DES;
        len = sizeof(out->receiptKey);
        if (hex_to_bytes(keyHex, out->receiptKey, &len) != 0 || !(len == 16 || len == 24)) {
            fprintf(stderr, "%s: invalid DES receipt key (must be 16 or 24 bytes)\n", cmd);
            return -1;
        }
        out->receiptKeyLength = (DWORD)len;
        out->receiptKeyPtr = out->receiptKey;
        return 0;
    }

    if (strcmp(type, "aes") == 0) {
        if (!keyHex) {
            fprintf(stderr, "%s: --key <hex> is required for type aes\n", cmd);
            return -1;
        }
        out->receiptKeyType = GP211_KEY_TYPE_AES;
        len = sizeof(out->receiptKey);
        if (hex_to_bytes(keyHex, out->receiptKey, &len) != 0 || !(len == 16 || len == 24 || len == 32)) {
            fprintf(stderr, "%s: invalid AES receipt key (must be 16, 24, or 32 bytes)\n", cmd);
            return -1;
        }
        out->receiptKeyLength = (DWORD)len;
        out->receiptKeyPtr = out->receiptKey;
        return 0;
    }

    if (strcmp(type, "rsa") == 0 || strcmp(type, "ecc") == 0) {
        char pemCopy[MAX_PATH_BUF];
        char *sep;
        const char *pemPath;

        if (!pemSpec) {
            fprintf(stderr, "%s: --pem <file>[:pass] is required for type %s\n", cmd, type);
            return -1;
        }
        out->receiptKeyType = (strcmp(type, "rsa") == 0) ? GP211_KEY_TYPE_RSA : GP211_KEY_TYPE_ECC;
        strncpy(pemCopy, pemSpec, sizeof(pemCopy) - 1);
        pemCopy[sizeof(pemCopy) - 1] = '\0';
        sep = pem_password_separator(pemCopy);
        if (sep) {
            *sep = '\0';
            strncpy(out->passPhrase, sep + 1, sizeof(out->passPhrase) - 1);
            out->passPhrase[sizeof(out->passPhrase) - 1] = '\0';
            out->passPhrasePtr = out->passPhrase;
        } else {
            out->passPhrasePtr = NULL;
        }
        pemPath = pemCopy;
        if (to_opgp_string(pemPath, out->pemFileName, ARRAY_SIZE(out->pemFileName)) != 0) {
            fprintf(stderr, "%s: PEM file path too long\n", cmd);
            return -1;
        }
        out->pemKeyFileName = out->pemFileName;
        return 0;
    }

    fprintf(stderr, "%s: unsupported --type '%s' (use des|aes|rsa|ecc)\n", cmd, type);
    return -1;
}

static int parse_required_hex_field(const char *cmd, const char *fieldName, const char *hex,
                                    BYTE *out, size_t *outLen) {
    if (!hex) {
        fprintf(stderr, "%s: missing %s\n", cmd, fieldName);
        return -1;
    }
    if (hex_to_bytes(hex, out, outLen) != 0) {
        fprintf(stderr, "%s: invalid %s\n", cmd, fieldName);
        return -1;
    }
    return 0;
}

static int select_isd(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, const char *isd_hex_opt) {
    OPGP_ERROR_STATUS s;
    if (isd_hex_opt) {
        unsigned char aidbuf[16]; size_t aidlen = sizeof(aidbuf);
        if (hex_to_bytes(isd_hex_opt, aidbuf, &aidlen) != 0) return -1;
        s = OPGP_select_application(ctx, info, sec, aidbuf, (DWORD)aidlen);
        if (status_ok(s, true)) {
            if (aidlen <= sizeof(g_selected_isd)) { memcpy(g_selected_isd, aidbuf, aidlen); g_selected_isd_len = (DWORD)aidlen; }
            return 0;
        }
        return -1; /* An explicit domain must never fall back to the issuer. */
    }
    s = OPGP_select_application(ctx, info, sec, (PBYTE)GP231_ISD_AID, 8);
    if (status_ok(s, true)) {
        memcpy(g_selected_isd, GP231_ISD_AID, 8); g_selected_isd_len = 8; return 0;
    }
    // has on 00 less but would still work on GP2.3.1 cards
    s = OPGP_select_application(ctx, info, sec, (PBYTE)GP211_CARD_MANAGER_AID, 7);
    if (status_ok(s, true)) {
        memcpy(g_selected_isd, GP211_CARD_MANAGER_AID, 7); g_selected_isd_len = 7; return 0;
    }
    s = OPGP_select_application(ctx, info, sec, (PBYTE)GP211_CARD_MANAGER_AID_ALT1, 8);
    if (status_ok(s, true)) {
        memcpy(g_selected_isd, GP211_CARD_MANAGER_AID_ALT1, 8); g_selected_isd_len = 8; return 0;
    }
    s = OPGP_select_application(ctx, info, sec, (PBYTE)GP211_CARD_MANAGER_AID_ALT2, 7);
    if (status_ok(s, true)) {
        memcpy(g_selected_isd, GP211_CARD_MANAGER_AID_ALT2, 7); g_selected_isd_len = 7; return 0;
    }
    s = OPGP_select_application(ctx, info, sec, (PBYTE)GP211_CARD_MANAGER_AID_GEMPLUS, 8);
    if (status_ok(s, true)) {
        memcpy(g_selected_isd, GP211_CARD_MANAGER_AID_GEMPLUS, 8); g_selected_isd_len = 8; return 0;
    }
    return -1;
}

static int connect_pcsc(OPGP_CARD_CONTEXT *pctx, OPGP_CARD_INFO *pinfo, const char *reader, const char *protocol, int trace, int verbose) {
    OPGP_ERROR_STATUS s;
    g_last_connected_reader[0] = '\0';
    s = OPGP_establish_context(pctx);
    if (!status_ok(s, true)) { fprintf(stderr, "Failed to establish PC/SC context\n"); return -1; }
    if (trace) { OPGP_enable_trace_mode(OPGP_TRACE_MODE_ENABLE, stderr); }
    TCHAR readers[MAX_READERS_BUF];
    DWORD rlen = (DWORD)ARRAY_SIZE(readers);
    TCHAR reader_buf[MAX_READERS_BUF];
    OPGP_CSTRING reader_t = NULL;
    if (!reader) {
        s = OPGP_list_readers(*pctx, readers, &rlen, 1);
        if (!status_ok(s, true) || rlen <= 1 || readers[0] == _T('\0')) {
            fprintf(stderr, "No PC/SC readers with a smart card inserted found\n");
            // release context on error path to avoid leaks
            OPGP_release_context(pctx);
            return -1;
        }
        reader_t = readers; // first reader
    } else {
        // Check if reader is a numeric index (1-based)
        char *endptr;
        long reader_num = strtol(reader, &endptr, 10);
        if (*endptr == '\0' && reader_num > 0) {
            // It's a number - list all readers and select by index
            s = OPGP_list_readers(*pctx, readers, &rlen, 0);
            if (!status_ok(s, true) || rlen <= 1) {
                fprintf(stderr, "No PC/SC readers found\n");
                OPGP_release_context(pctx);
                return -1;
            }
            // Parse reader list (null-separated strings)
            const TCHAR *current = readers;
            int count = 0;
            while (*current && current < readers + rlen) {
                count++;
                if (count == reader_num) {
                    reader_t = current;
                    break;
                }
                current += _tcslen(current) + 1;
            }
            if (count < reader_num) {
                fprintf(stderr, "Reader number %ld not found (only %d readers available)\n", reader_num, count);
                OPGP_release_context(pctx);
                return -1;
            }
        }
        if (!reader_t) {
            if (to_opgp_string(reader, reader_buf, ARRAY_SIZE(reader_buf)) != 0) {
                fprintf(stderr, "Reader name too long\n");
                OPGP_release_context(pctx);
                return -1;
            }
            reader_t = reader_buf;
        }
    }
    if (verbose) { _ftprintf(stderr, _T("Selected reader: %s\n"), reader_t); }
    DWORD proto = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1;
    if (protocol) {
        if (strcmp(protocol, "t0") == 0) proto = SCARD_PROTOCOL_T0;
        else if (strcmp(protocol, "t1") == 0) proto = SCARD_PROTOCOL_T1;
    }
    s = OPGP_card_connect(*pctx, reader_t, pinfo, proto);
    if (!status_ok(s, true)) {
        _ftprintf(stderr, _T("Failed to connect to reader '%s'\n"), reader_t);
        // release context on error path to avoid leaks
        OPGP_release_context(pctx);
        return -1;
    }
    if (reader_t) {
        from_opgp_string(reader_t, g_last_connected_reader, sizeof(g_last_connected_reader));
    }
    return 0;
}

static int mutual_auth(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec,
                       BYTE keyset_ver, BYTE key_index, int derivation, const char *sec_level_opt, int verbose,
                       const BYTE *baseKey_in, const BYTE *enc_in, const BYTE *mac_in, const BYTE *dek_in, BYTE keyLength_in,
                       const char *scp_protocol, const char *scp_impl, const char *scp11_cert_file,
                       const char *scp11_sd_public_key, BYTE scp11SessionKeyLength, BYTE scp04Config) {
    BYTE scp = 0, scpImpl = 0;
    BYTE scp11CertificateData[16384];
    size_t scp11CertificateDataLength = sizeof(scp11CertificateData);
    BYTE scp11SdPublicKey[128];
    size_t scp11SdPublicKeyLength = sizeof(scp11SdPublicKey);
    PBYTE certOceEcka = NULL;
    DWORD certOceEckaLength = 0;
    PBYTE sdPublicKey = NULL;
    DWORD sdPublicKeyLength = 0;
    TCHAR sdPublicKeyFileName[MAX_PATH_BUF];
    OPGP_STRING sdPublicKeyFileNamePtr = NULL;

    // Parse SCP protocol if provided
    if (scp_protocol) {
        if (parse_byte_option(strncmp(scp_protocol, "scp", 3) == 0 ? scp_protocol + 3 : scp_protocol, &scp)) {
            fprintf(stderr, "Invalid secure channel protocol\n");
            return -1;
        }
        if (scp == 1) {
            scp = GP211_SCP01;
            scpImpl = GP211_SCP01_IMPL_i05;
        }
        else if (scp == 2) scp = GP211_SCP02;
        else if (scp == 3) scp = GP211_SCP03;
        else if (scp == 11 || scp == GP211_SCP11) scp = GP211_SCP11;
        else if (scp != GP211_SCP04) {
            fprintf(stderr, "Unsupported secure channel protocol\n");
            return -1;
        }
    }

    // Parse SCP implementation if provided
    if (scp_impl) {
        size_t impl_len = sizeof(scpImpl);
        if (hex_to_bytes(scp_impl, &scpImpl, &impl_len) != 0 || impl_len != 1) {
            fprintf(stderr, "Invalid --scp-impl hex (must be 1 byte)\n");
            return -1;
        }
    }

    if (scp04Config) {
        if (scp_protocol && scp != GP211_SCP04) {
            fprintf(stderr, "--scp04-config requires SCP04\n");
            return -1;
        }
        scp = GP211_SCP04;
    }
    // SCP04 obtains its implementation option from INITIALIZE UPDATE.
    if (scp_protocol && !scp_impl && scp != GP211_SCP01 && scp != GP211_SCP04) {
        GP211_CARD_RECOGNITION_DATA recognition;
        OPGP_ERROR_STATUS status = GP211_get_card_recognition_data(ctx, info, sec, &recognition);
        if (!OPGP_ERROR_CHECK(status)) {
            for (DWORD i = 0; i < recognition.scpLength; ++i) {
                if (recognition.scp[i] == scp) {
                    scpImpl = recognition.scpImpl[i];
                    break;
                }
            }
        }
    } else if (!scp_protocol && scp != GP211_SCP04) {
        OPGP_ERROR_STATUS s = GP211_get_secure_channel_protocol_details(ctx, info, sec, &scp, &scpImpl);
        if (!status_ok(s, false)) {
            if (verbose) fprintf(stderr, "Failed to get SCP details, trying to auto-detect\n");
        }
    }
    BYTE secLevel = sec_level_from_option(scp, scpImpl, sec_level_opt);

    if (scp11_cert_file && scp11_cert_file[0] != '\0') {
        if (scp != GP211_SCP11) {
            fprintf(stderr, "--scp11-cert requires SCP11 (use --scp 11 or card SCP11 auto-detection)\n");
            return -1;
        }
        if (read_binary_file_into_buffer(scp11_cert_file, scp11CertificateData, &scp11CertificateDataLength) != 0
            || scp11CertificateDataLength == 0) {
            fprintf(stderr, "Failed to read --scp11-cert file: %s\n", scp11_cert_file);
            return -1;
        }
        certOceEcka = scp11CertificateData;
        certOceEckaLength = (DWORD)scp11CertificateDataLength;
    }

    if (scp11_sd_public_key && scp11_sd_public_key[0] != '\0') {
        if (scp != GP211_SCP11) {
            fprintf(stderr, "--scp11-sd-public-key requires SCP11 (use --scp 11 or card SCP11 auto-detection)\n");
            return -1;
        }
        if (path_is_readable_file(scp11_sd_public_key)) {
            if (to_opgp_string(scp11_sd_public_key, sdPublicKeyFileName, MAX_PATH_BUF) != 0) {
                fprintf(stderr, "Invalid --scp11-sd-public-key path\n");
                return -1;
            }
            sdPublicKeyFileNamePtr = sdPublicKeyFileName;
        } else {
            if (hex_to_bytes(scp11_sd_public_key, scp11SdPublicKey, &scp11SdPublicKeyLength) != 0) {
                fprintf(stderr, "Invalid --scp11-sd-public-key (expected PEM file path or hex-encoded raw/B0-wrapped public key)\n");
                return -1;
            }
            sdPublicKey = scp11SdPublicKey;
            sdPublicKeyLength = (DWORD)scp11SdPublicKeyLength;
        }
    }

    if (scp == GP211_SCP11 && baseKey_in == NULL) {
        fprintf(stderr, "SCP11 requires --key with SK.OCE.ECKA as raw private key hex\n");
        return -1;
    }

    BYTE S_ENC[32]={0}, S_MAC[32]={0}, DEK[32]={0}, baseKey[32]={0};
    BYTE keyLength = (scp == GP211_SCP11)
            ? (scp11SessionKeyLength > 0 ? scp11SessionKeyLength : 16)
            : (keyLength_in > 0 ? keyLength_in : 16);
    int hasBaseOnly = (baseKey_in != NULL && enc_in == NULL && mac_in == NULL && dek_in == NULL);

    // Use provided keys or default to VISA default key
    if (baseKey_in) {
        BYTE baseKeyLength = (scp == GP211_SCP11) ? keyLength_in : keyLength;
        if (baseKeyLength == 0 || baseKeyLength > sizeof(baseKey)) {
            fprintf(stderr, "Invalid --key length\n");
            return -1;
        }
        memcpy(baseKey, baseKey_in, baseKeyLength);
    } else {
        memcpy(baseKey, OPGP_VISA_DEFAULT_KEY, 16);
    }

    if (enc_in) {
        memcpy(S_ENC, enc_in, keyLength);
    } else if (hasBaseOnly) {
        memcpy(S_ENC, baseKey, keyLength);
    } else {
        memcpy(S_ENC, OPGP_VISA_DEFAULT_KEY, 16);
    }

    if (mac_in) {
        memcpy(S_MAC, mac_in, keyLength);
    } else if (hasBaseOnly) {
        memcpy(S_MAC, baseKey, keyLength);
    } else {
        memcpy(S_MAC, OPGP_VISA_DEFAULT_KEY, 16);
    }

    if (dek_in) {
        memcpy(DEK, dek_in, keyLength);
    } else if (hasBaseOnly) {
        memcpy(DEK, baseKey, keyLength);
    } else {
        memcpy(DEK, OPGP_VISA_DEFAULT_KEY, 16);
    }
    if (g_selected_isd_len > 0) {
        memcpy(sec->invokingAid, g_selected_isd, g_selected_isd_len);
        sec->invokingAidLength = g_selected_isd_len;
    }

    BYTE deriv = OPGP_DERIVATION_METHOD_NONE;
    if (derivation == 1) deriv = OPGP_DERIVATION_METHOD_VISA2;
    else if (derivation == 2) deriv = OPGP_DERIVATION_METHOD_EMV_CPS11;
    OPGP_ERROR_STATUS s2;
    if (scp == GP211_SCP04) {
        if (derivation || (!hasBaseOnly && !(enc_in && mac_in && dek_in))) {
            fprintf(stderr, "SCP04 requires explicit static keys with no legacy diversification\n");
            return -1;
        }
        const char *names[] = {"none", "mac", "mac+enc", "mac+rmac", "mac+enc+rmac", "mac+enc+rmac+renc"};
        const BYTE levels[] = {0, 1, 3, 0x11, 0x13, 0x33};
        secLevel = GP211_SCP04_AUTO;
        if (sec_level_opt && strcmp(sec_level_opt, "auto")) {
            for (size_t i = 0; i < sizeof(levels); i++)
                if (!strcmp(names[i], sec_level_opt)) secLevel = levels[i];
            if (secLevel == GP211_SCP04_AUTO) {
                fprintf(stderr, "Invalid SCP04 security level\n");
                return -1;
            }
        }
        s2 = GP211_scp04_authenticate(ctx, info, S_ENC, S_MAC, DEK, keyLength, keyset_ver,
                scp04Config, scp_impl ? scpImpl : GP211_SCP04_AUTO, secLevel, sec);
        scpImpl = sec->secureChannelProtocolImpl;
        if (!OPGP_ERROR_CHECK(s2) && verbose)
            fprintf(stderr, "SCP04 configuration %u, i=0x%02X, security level 0x%02X\n",
                    sec->scp04Config, scpImpl, sec->securityLevel);
    } else s2 = GP211_mutual_authentication(ctx, info, baseKey, S_ENC, S_MAC, DEK, keyLength,
                                     keyset_ver, key_index, scp, scpImpl, secLevel, deriv,
                                     certOceEcka, certOceEckaLength,
                                     sdPublicKey, sdPublicKeyLength, sdPublicKeyFileNamePtr,
                                     sec);
    if (!status_ok(s2, true)) {
        return -1;
    }
    g_current_scp = scp;
    g_current_scp_impl = scpImpl;
    g_current_scp_set = 1;
    return 0;
}

static const char* lc_to_string(BYTE lifeCycle, BYTE element) {
    const char *lcLoaded = "loaded";
    const char *lcInstalled = "installed";
    const char *lcSelectable = "selectable";
    const char *lcLocked = "locked";
    const char *lcPersonalized = "personalized";
    const char *lcOpReady = "op-ready";
    const char *lcInitialized = "initialized";
    const char *lcSecured = "secured";
    const char *lcCardLocked = "card-locked";
    const char *lcTerminated = "terminated";

    const char *lifeCycleState = "unknown";

    switch (element) {
        case GP211_STATUS_LOAD_FILES:
        case GP211_STATUS_LOAD_FILES_AND_EXECUTABLE_MODULES:
            if ((lifeCycle & GP211_LIFE_CYCLE_LOAD_FILE_LOADED) == GP211_LIFE_CYCLE_LOAD_FILE_LOADED) {
                lifeCycleState = lcLoaded;
            }
            break;
        case GP211_STATUS_APPLICATIONS:
            if ((lifeCycle & GP211_LIFE_CYCLE_APPLICATION_INSTALLED) == GP211_LIFE_CYCLE_APPLICATION_INSTALLED) {
                lifeCycleState = lcInstalled;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_APPLICATION_SELECTABLE) == GP211_LIFE_CYCLE_APPLICATION_SELECTABLE) {
                lifeCycleState = lcSelectable;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_SECURITY_DOMAIN_PERSONALIZED)  == GP211_LIFE_CYCLE_SECURITY_DOMAIN_PERSONALIZED) {
                lifeCycleState = lcPersonalized;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_APPLICATION_LOCKED) == GP211_LIFE_CYCLE_APPLICATION_LOCKED) {
                lifeCycleState = lcLocked;
            }
            break;
        case GP211_STATUS_ISSUER_SECURITY_DOMAIN:
            if ((lifeCycle & GP211_LIFE_CYCLE_CARD_OP_READY) == GP211_LIFE_CYCLE_CARD_OP_READY) {
                lifeCycleState = lcOpReady;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_CARD_INITIALIZED) == GP211_LIFE_CYCLE_CARD_INITIALIZED) {
                lifeCycleState = lcInitialized;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_CARD_SECURED)  == GP211_LIFE_CYCLE_CARD_SECURED) {
                lifeCycleState = lcSecured;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_CARD_LOCKED) == GP211_LIFE_CYCLE_CARD_LOCKED) {
                lifeCycleState = lcCardLocked;
            }
            if ((lifeCycle & GP211_LIFE_CYCLE_CARD_TERMINATED) == GP211_LIFE_CYCLE_CARD_TERMINATED) {
                lifeCycleState = lcTerminated;
            }
            break;
        default:
            break;
    }

    return lifeCycleState;
}

// Stringify privilege bitfield similar to gpshell.c:privilegesToString
static void privileges_to_string(DWORD privileges, char *out, size_t outlen) {
    struct { DWORD bit; const char *name; } map[] = {
        { GP211_SECURITY_DOMAIN, "sd" },
        { GP211_DAP_VERIFICATION, "dap-verif" },
        { GP211_DELEGATED_MANAGEMENT, "delegated-mgmt" },
        { GP211_CARD_MANAGER_LOCK_PRIVILEGE, "cm-lock" },
        { GP211_CARD_MANAGER_TERMINATE_PRIVILEGE, "cm-terminate" },
        { GP211_DEFAULT_SELECTED_CARD_RESET_PRIVILEGE, "default-selected" },
        { GP211_PIN_CHANGE_PRIVILEGE, "pin-change" },
        { GP211_MANDATED_DAP_VERIFICATION, "mandated-dap" },
        { GP211_TRUSTED_PATH, "trusted-path" },
        { GP211_AUTHORIZED_MANAGEMENT, "authorized-mgmt" },
        { GP211_TOKEN_VERIFICATION, "token-verif" },
        { GP211_GLOBAL_DELETE, "global-delete" },
        { GP211_GLOBAL_LOCK, "global-lock" },
        { GP211_GLOBAL_REGISTRY, "global-registry" },
        { GP211_FINAL_APPLICATION, "final-application" },
        { GP211_GLOBAL_SERVICE, "global-service" },
        { GP211_RECEIPT_GENERATION, "receipt-generation" },
        { GP211_CIPHERED_LOAD_FILE_DATA_BLOCK, "ciphered-load-file-data-block" },
        { GP211_CONTACTLESS_ACTIVATION, "contactless-activation" },
        { GP211_CONTACTLESS_SELF_ACTIVATION, "contactless-self-activation" },
    };

    if (!out || outlen == 0) return;
    out[0] = '\0';
    size_t used = 0;
    int first = 1;
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); ++i) {
        if ((privileges & map[i].bit) == map[i].bit) {
            const char *name = map[i].name;
            size_t nlen = strlen(name);
            // add separator if not first
            if (!first) {
                if (used + 1 < outlen) { out[used++] = ','; }
            }
            first = 0;
            // copy name
            for (size_t j = 0; j < nlen && used + 1 < outlen; ++j) {
                out[used++] = name[j];
            }
            if (used < outlen) out[used] = '\0';
        }
    }
    if (first) {
        // no bits matched
        snprintf(out, outlen, "none");
    }
}

static int aid_equal(const OPGP_AID *a, const OPGP_AID *b) {
    if (a->AIDLength != b->AIDLength) return 0;
    return memcmp(a->AID, b->AID, a->AIDLength) == 0;
}

static int aid_is_present(const OPGP_AID *a) {
    return a && a->AIDLength > 0;
}

static void append_unique_aid(OPGP_AID *aids, DWORD *aid_count, DWORD aid_capacity, const OPGP_AID *aid) {
    if (!aid_is_present(aid) || !aids || !aid_count) return;
    for (DWORD i = 0; i < *aid_count; ++i) {
        if (aid_equal(&aids[i], aid)) return;
    }
    if (*aid_count < aid_capacity) {
        aids[(*aid_count)++] = *aid;
    }
}

static void aid_to_hex_str(const OPGP_AID *a, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    size_t need = (size_t)a->AIDLength * 2 + 1;
    if (outlen < need) { out[0] = '\0'; return; }
    size_t pos = 0;
    for (size_t i = 0; i < (size_t)a->AIDLength; ++i) {
        snprintf(out + pos, outlen - pos, "%02X", a->AID[i]);
        pos += 2;
    }
    out[pos] = '\0';
}

static int status_is_get_status_unsupported(OPGP_ERROR_STATUS s) {
    return s.errorCode == OPGP_ISO7816_ERROR_INVALID_INS
        || s.errorCode == OPGP_ISO7816_ERROR_WRONG_CLA
        || s.errorCode == OPGP_ISO7816_ERROR_FUNC_NOT_SUPPORTED;
}

static int list_apps_probe_common_aids(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info) {
    static const BYTE YK_AID_OTP[] = { 0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01 };
    static const BYTE YK_AID_MANAGEMENT[] = { 0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17 };
    static const BYTE YK_AID_OPENPGP[] = { 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01 };
    static const BYTE YK_AID_OATH[] = { 0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01 };
    static const BYTE YK_AID_PIV[] = { 0xA0, 0x00, 0x00, 0x03, 0x08 };
    static const BYTE YK_AID_FIDO[] = { 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01 };
    static const BYTE YK_AID_HSMAUTH[] = { 0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x07, 0x01 };

    struct aid_probe {
        const BYTE *aid;
        BYTE aid_len;
        const char *label;
    };

    struct aid_probe probes[] = {
        { GP231_ISD_AID, (BYTE)sizeof(GP231_ISD_AID), "ISD (GP231)" },
        { GP211_CARD_MANAGER_AID, (BYTE)sizeof(GP211_CARD_MANAGER_AID), "Card Manager" },
        { GP211_CARD_MANAGER_AID_ALT1, (BYTE)sizeof(GP211_CARD_MANAGER_AID_ALT1), "Card Manager (Alt1)" },
        { GP211_CARD_MANAGER_AID_ALT2, (BYTE)sizeof(GP211_CARD_MANAGER_AID_ALT2), "Card Manager (Alt2)" },
        { GP211_CARD_MANAGER_AID_GEMPLUS, (BYTE)sizeof(GP211_CARD_MANAGER_AID_GEMPLUS), "Card Manager (Gemplus)" },
        { YK_AID_OTP, (BYTE)sizeof(YK_AID_OTP), "YubiKey OTP" },
        { YK_AID_MANAGEMENT, (BYTE)sizeof(YK_AID_MANAGEMENT), "YubiKey Management" },
        { YK_AID_OPENPGP, (BYTE)sizeof(YK_AID_OPENPGP), "YubiKey OpenPGP" },
        { YK_AID_OATH, (BYTE)sizeof(YK_AID_OATH), "YubiKey OATH" },
        { YK_AID_PIV, (BYTE)sizeof(YK_AID_PIV), "YubiKey PIV" },
        { YK_AID_FIDO, (BYTE)sizeof(YK_AID_FIDO), "YubiKey FIDO" },
        { YK_AID_HSMAUTH, (BYTE)sizeof(YK_AID_HSMAUTH), "YubiKey HSMAuth" },
    };

    OPGP_AID tried[64];
    DWORD tried_count = 0;
    int found = 0;

    printf("== applications (select probe) ==\n");

    // If we know what was selected for SCP, probe it first.
    if (g_selected_isd_len > 0 && g_selected_isd_len <= sizeof(tried[0].AID)) {
        OPGP_AID selected = { 0 };
        OPGP_ERROR_STATUS s;
        selected.AIDLength = (BYTE)g_selected_isd_len;
        memcpy(selected.AID, g_selected_isd, g_selected_isd_len);
        append_unique_aid(tried, &tried_count, ARRAY_SIZE(tried), &selected);
        s = OPGP_select_application(ctx, info, NULL, selected.AID, selected.AIDLength);
        if (status_ok(s, false)) {
            char aid_hex[64];
            aid_to_hex_str(&selected, aid_hex, sizeof(aid_hex));
            printf("  %s  [%s]\n", aid_hex, "Selected ISD");
            found = 1;
        }
    }

    for (size_t i = 0; i < ARRAY_SIZE(probes); ++i) {
        OPGP_AID a = { 0 };
        DWORD before;
        OPGP_ERROR_STATUS s;
        if (probes[i].aid_len > sizeof(a.AID)) continue;
        a.AIDLength = probes[i].aid_len;
        memcpy(a.AID, probes[i].aid, probes[i].aid_len);

        before = tried_count;
        append_unique_aid(tried, &tried_count, ARRAY_SIZE(tried), &a);
        if (tried_count == before) {
            continue;
        }

        s = OPGP_select_application(ctx, info, NULL, a.AID, a.AIDLength);
        if (status_ok(s, false)) {
            char aid_hex[64];
            aid_to_hex_str(&a, aid_hex, sizeof(aid_hex));
            printf("  %s  [%s]\n", aid_hex, probes[i].label);
            found = 1;
        }
    }

    if (!found) {
        printf("  (no known applet AIDs responded to SELECT)\n");
    }
    return 0;
}


/* --- Session Connection & Authentication Implementation --- */


int gpshell3_connect_pcsc(gpshell3_session_t *session, const char *reader, const char *protocol, int trace, int verbose) {
    if (!session) return -1;
    if (session->ctx.libraryName[0] == 0) {
        gpshell3_session_init(session);
    }
    int rc = connect_pcsc(&session->ctx, &session->info, reader, protocol, trace, verbose);
    if (rc == 0) {
        session->is_connected = true;
        if (g_last_connected_reader[0]) {
            snprintf(session->connected_reader, sizeof(session->connected_reader), "%s", g_last_connected_reader);
        } else if (reader && reader[0]) {
            snprintf(session->connected_reader, sizeof(session->connected_reader), "%s", reader);
        }
    }
    return rc;
}

int gpshell3_select_isd(gpshell3_session_t *session, const char *sd_hex) {
    if (!session || !session->is_connected) return -1;
    int rc = select_isd(session->ctx, session->info, &session->sec, sd_hex);
    if (rc == 0) {
        memcpy(session->selected_isd, g_selected_isd, g_selected_isd_len);
        session->selected_isd_len = g_selected_isd_len;
    }
    return rc;
}

int gpshell3_mutual_auth(gpshell3_session_t *session, BYTE keyset_ver, BYTE key_index, int derivation,
                         const char *sec_level_opt, int verbose,
                         const BYTE *baseKey, const BYTE *enc_key, const BYTE *mac_key, const BYTE *dek_key,
                         BYTE keyLength, const char *scp_protocol, const char *scp_impl,
                         const char *scp11_cert_file, const char *scp11_sd_public_key,
                         BYTE scp11SessionKeyLength, BYTE scp04Config) {
    if (!session || !session->is_connected) return -1;
    int rc = mutual_auth(session->ctx, session->info, &session->sec, keyset_ver, key_index, derivation,
                         sec_level_opt, verbose, baseKey, enc_key, mac_key, dek_key, keyLength,
                         scp_protocol, scp_impl, scp11_cert_file, scp11_sd_public_key, scp11SessionKeyLength, scp04Config);
    if (rc == 0) {
        session->is_authenticated = true;
        session->current_scp = g_current_scp;
        session->current_scp_impl = g_current_scp_impl;
    }
    return rc;
}

static void inspect_bytes_to_hex(const BYTE *data, size_t len, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    if (!data || len == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 2 < outlen; ++i) {
        snprintf(out + pos, outlen - pos, "%02X", data[i]);
        pos += 2;
    }
    out[pos] = '\0';
}

static void format_cplc_date_iso(USHORT date_ushort, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    if (date_ushort == 0) {
        snprintf(out, outlen, "none");
        return;
    }
    int day = 0, month = 0, year = 0;
    BYTE b[2] = { (BYTE)((date_ushort >> 8) & 0xFF), (BYTE)(date_ushort & 0xFF) };
    cplc_date_to_dmy(b, &day, &month, &year);
    snprintf(out, outlen, "%04d-%02d-%02d", year, month, day);
}

static const char* get_ic_fab_name(USHORT id) {
    switch (id) {
        case 0x4790: return "NXP Semiconductors";
        case 0x4090: return "Infineon Technologies";
        case 0x4070: return "Infineon (Legacy)";
        case 0x4250: return "Samsung";
        case 0x3060: return "Renesas";
        case 0x4180: return "Atmel";
        case 0x4220: return "Thales (Legacy Gemplus/Gemalto)";
        case 0x1671: return "Giesecke+Devrient (G+D)";
        case 0x4750:
        case 0x2050: return "STMicroelectronics";
        default: return "Unknown Fabricator";
    }
}

static const char* get_ic_type_name(USHORT id) {
    switch (id) {
        case 0xD321: return "NXP SmartMX3 P71D321";
        case 0xD600: return "NXP SmartMX3 P71D600";
        case 0x5183: return "NXP SmartMX2 (P60-Series)";
        case 0x5205: return "SmartMX (P5C-Series)";
        case 0x1915: return "Infineon SLC38-Series";
        case 0x0062:
        case 0x6642:
        case 0x5072: return "Infineon SLE66-Series";
        case 0x6128:
        case 0x6162: return "Infineon SLE66PE-Series";
        case 0x6514: return "Infineon SLE78-Series";
        case 0x5000: return "STMicroelectronics ST23-Series";
        case 0x0061: return "STMicroelectronics ST33-Series";
        default: return "Unknown IC Type";
    }
}

static const char* get_os_id_name(USHORT id) {
    switch (id) {
        case 0x4090: return "Infineon Technologies";
        case 0x4700:
        case 0x4791: return "NXP JCOP";
        case 0x4051: return "IBM JCOP";
        case 0x4041: return "Oberthur / IDEMIA OS";
        case 0xA005: return "Oberthur AuthentIC";
        case 0x1671: return "G+D Sm@rtCafe";
        case 0xD001: return "G+D OS";
        case 0x0011: return "Cyberflex OS";
        case 0x1981: return "Palmera Protect V5";
        case 0x1291: return "GemXpresso Pro";
        default: return "Unknown OS";
    }
}

static cJSON* cplc_to_json(const OPGP_CPLC *cplc) {
    if (!cplc) return NULL;
    cJSON *obj = cJSON_CreateObject();
    char buf[128];

    snprintf(buf, sizeof(buf), "%04X", cplc->icFabricator);
    cJSON_AddStringToObject(obj, "icFabricator", buf);
    cJSON_AddStringToObject(obj, "icFabricatorName", get_ic_fab_name(cplc->icFabricator));

    snprintf(buf, sizeof(buf), "%04X", cplc->icType);
    cJSON_AddStringToObject(obj, "icType", buf);
    cJSON_AddStringToObject(obj, "icTypeName", get_ic_type_name(cplc->icType));

    snprintf(buf, sizeof(buf), "%04X", cplc->operatingSystemId);
    cJSON_AddStringToObject(obj, "operatingSystemId", buf);
    cJSON_AddStringToObject(obj, "operatingSystemName", get_os_id_name(cplc->operatingSystemId));

    format_cplc_date_iso(cplc->operatingSystemReleaseDate, buf, sizeof(buf));
    cJSON_AddStringToObject(obj, "operatingSystemReleaseDate", buf);

    snprintf(buf, sizeof(buf), "%04X", cplc->operatingSystemReleaseLevel);
    cJSON_AddStringToObject(obj, "operatingSystemReleaseLevel", buf);

    format_cplc_date_iso(cplc->icFabricationDate, buf, sizeof(buf));
    cJSON_AddStringToObject(obj, "icFabricationDate", buf);

    DWORD serial = ((DWORD)cplc->icSerialNumberHigh << 16) | cplc->icSerialNumberLow;
    snprintf(buf, sizeof(buf), "%08lX", (unsigned long)serial);
    cJSON_AddStringToObject(obj, "icSerialNumber", buf);

    snprintf(buf, sizeof(buf), "%04X", cplc->icBatchIdentifier);
    cJSON_AddStringToObject(obj, "icBatchIdentifier", buf);

    snprintf(buf, sizeof(buf), "%04X", cplc->icModuleFabricator);
    cJSON_AddStringToObject(obj, "icModuleFabricator", buf);

    format_cplc_date_iso(cplc->icModulePackagingDate, buf, sizeof(buf));
    cJSON_AddStringToObject(obj, "icModulePackagingDate", buf);

    snprintf(buf, sizeof(buf), "%04X", cplc->iccManufacturer);
    cJSON_AddStringToObject(obj, "iccManufacturer", buf);

    format_cplc_date_iso(cplc->icEmbeddingDate, buf, sizeof(buf));
    cJSON_AddStringToObject(obj, "icEmbeddingDate", buf);

    snprintf(buf, sizeof(buf), "%04X", cplc->icPrePersonalizer);
    cJSON_AddStringToObject(obj, "icPrePersonalizer", buf);

    format_cplc_date_iso(cplc->icPrePersonalizationEquipmentDate, buf, sizeof(buf));
    cJSON_AddStringToObject(obj, "icPrePersonalizationEquipmentDate", buf);

    snprintf(buf, sizeof(buf), "%08lX", (unsigned long)cplc->icPrePersonalizationEquipmentId);
    cJSON_AddStringToObject(obj, "icPrePersonalizationEquipmentId", buf);

    snprintf(buf, sizeof(buf), "%04X", cplc->icPersonalizer);
    cJSON_AddStringToObject(obj, "icPersonalizer", buf);

    format_cplc_date_iso(cplc->icPersonalizationDate, buf, sizeof(buf));
    cJSON_AddStringToObject(obj, "icPersonalizationDate", buf);

    snprintf(buf, sizeof(buf), "%08lX", (unsigned long)cplc->icPersonalizationEquipmentId);
    cJSON_AddStringToObject(obj, "icPersonalizationEquipmentId", buf);

    return obj;
}

static void print_cplc_data(const OPGP_CPLC *cplc) {
    {
        const char *name = get_ic_fab_name(cplc->icFabricator);
        if (strncmp(name, "Unknown", 7) == 0) {
            printf("IC Fabricator : %04X\n", cplc->icFabricator);
        } else {
            printf("IC Fabricator : %s\n", name);
        }
    }
    {
        const char *name = get_ic_type_name(cplc->icType);
        if (strncmp(name, "Unknown", 7) == 0) {
            printf("IC Type       : %04X\n", cplc->icType);
        } else {
            printf("IC Type       : %s\n", name);
        }
    }
    {
        const char *name = get_os_id_name(cplc->operatingSystemId);
        if (strncmp(name, "Unknown", 7) == 0) {
            printf("OS ID         : %04X\n", cplc->operatingSystemId);
        } else {
            printf("OS ID         : %s\n", name);
        }
    }

    print_cplc_date_field_ushort("Operating System release date", cplc->operatingSystemReleaseDate);
    printf("Operating System release level : %04X\n", cplc->operatingSystemReleaseLevel);
    print_cplc_date_field_ushort("IC Fabrication Date", cplc->icFabricationDate);
    {
        DWORD serial = ((DWORD)cplc->icSerialNumberHigh << 16) | cplc->icSerialNumberLow;
        printf("IC Serial Number : %u\n", (unsigned int)serial);
    }
    printf("IC Batch Identifier : %04X\n", cplc->icBatchIdentifier);
    printf("IC Module Fabricator : %04X\n", cplc->icModuleFabricator);
    print_cplc_date_field_ushort("IC Module Packaging Date", cplc->icModulePackagingDate);
    printf("ICC Manufacturer : %04X\n", cplc->iccManufacturer);
    print_cplc_date_field_ushort("IC Embedding Date", cplc->icEmbeddingDate);
    printf("IC Pre-Personalizer : %04X\n", cplc->icPrePersonalizer);
    print_cplc_date_field_ushort("IC Pre-Perso. Equipment Date", cplc->icPrePersonalizationEquipmentDate);
    printf("IC Pre-Perso. Equipment ID : %08lX\n", (unsigned long)cplc->icPrePersonalizationEquipmentId);
    printf("IC Personalizer : %04X\n", cplc->icPersonalizer);
    print_cplc_date_field_ushort("IC Personalization Date", cplc->icPersonalizationDate);
    printf("IC Perso. Equipment ID : %08lX\n", (unsigned long)cplc->icPersonalizationEquipmentId);
}
static int cmd_list_apps(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    GP211_APPLICATION_DATA apps[256];
    GP211_APPLICATION_DATA isds[64];
    GP211_APPLICATION_DATA lfs[256];
    GP211_EXECUTABLE_MODULES_DATA mods[128];

    DWORD apps_len = sizeof(apps)/sizeof(apps[0]);
    DWORD isds_len = sizeof(isds)/sizeof(isds[0]);
    DWORD lfs_len  = sizeof(lfs)/sizeof(lfs[0]);
    DWORD mods_len = sizeof(mods)/sizeof(mods[0]);
    BYTE status_format = GP211_STATUS_FORMAT_NEW;

    OPGP_ERROR_STATUS s;

    s = GP211_get_status(ctx, info, sec, GP211_STATUS_APPLICATIONS, status_format, apps, NULL, &apps_len);
    if (!status_ok(s, false)) {
        DWORD apps_len_legacy = sizeof(apps)/sizeof(apps[0]);
        OPGP_ERROR_STATUS s_legacy = GP211_get_status(ctx, info, sec, GP211_STATUS_APPLICATIONS,
                                                      GP211_STATUS_FORMAT_DEPRECATED, apps, NULL, &apps_len_legacy);
        if (status_ok(s_legacy, false)) {
            status_format = GP211_STATUS_FORMAT_DEPRECATED;
            apps_len = apps_len_legacy;
        } else if (status_is_get_status_unsupported(s) || status_is_get_status_unsupported(s_legacy)) {
            if (out && out->mode == OUTPUT_FORMAT_JSON) {
                gpshell3_output_add_array(out, "securityDomains", cJSON_CreateArray());
                gpshell3_output_add_array(out, "applications", cJSON_CreateArray());
                gpshell3_output_add_array(out, "loadFiles", cJSON_CreateArray());
                return 0;
            }
            fprintf(stderr, "GET STATUS is not supported by the selected Security Domain (SW=0x%04X). Falling back to SELECT probing.\n",
                    (unsigned int)((s_legacy.errorCode != 0 ? s_legacy.errorCode : s.errorCode) & 0xFFFF));
            return list_apps_probe_common_aids(ctx, info);
        } else {
            status_ok(s, true);
            if (out) gpshell3_report_opgp_error(out, NULL, s, "get status (applications) failed");
            else fprintf(stderr, "GET STATUS (applications) failed\n");
            return -1;
        }
    }

    s = GP211_get_status(ctx, info, sec, GP211_STATUS_ISSUER_SECURITY_DOMAIN, status_format, isds, NULL, &isds_len);
    if (!status_ok(s, true)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get status (issuer security domain) failed");
        else fprintf(stderr, "GET STATUS (issuer security domain) failed\n");
        return -1;
    }

    s = GP211_get_status(ctx, info, sec, GP211_STATUS_LOAD_FILES, status_format, lfs, NULL, &lfs_len);
    if (!status_ok(s, true)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get status (load files) failed");
        else fprintf(stderr, "GET STATUS (load files) failed\n");
        return -1;
    }

    s = GP211_get_status(ctx, info, sec, GP211_STATUS_LOAD_FILES_AND_EXECUTABLE_MODULES, status_format, NULL, mods, &mods_len);
    if (!status_ok(s, true)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get status (load files and executable modules) failed");
        else fprintf(stderr, "GET STATUS (load files and executable modules) failed\n");
        return -1;
    }

    // Collect distinct Security Domains from issuer SD entries and linked content.
    OPGP_AID sds[256];
    DWORD sd_count = 0;
    bool has_unassigned = false;

    for (DWORD i = 0; i < apps_len; ++i) {
        append_unique_aid(sds, &sd_count, ARRAY_SIZE(sds), &apps[i].associatedSecurityDomainAID);
        if (!aid_is_present(&apps[i].associatedSecurityDomainAID)) has_unassigned = true;
    }
    for (DWORD i = 0; i < isds_len; ++i) {
        append_unique_aid(sds, &sd_count, ARRAY_SIZE(sds), &isds[i].aid);
    }
    for (DWORD i = 0; i < lfs_len; ++i) {
        append_unique_aid(sds, &sd_count, ARRAY_SIZE(sds), &lfs[i].associatedSecurityDomainAID);
        if (!aid_is_present(&lfs[i].associatedSecurityDomainAID)) has_unassigned = true;
    }
    for (DWORD i = 0; i < mods_len; ++i) {
        append_unique_aid(sds, &sd_count, ARRAY_SIZE(sds), &mods[i].associatedSecurityDomainAID);
        if (!aid_is_present(&mods[i].associatedSecurityDomainAID)) has_unassigned = true;
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        cJSON *sds_arr = cJSON_CreateArray();
        cJSON *apps_arr = cJSON_CreateArray();
        cJSON *lfs_arr = cJSON_CreateArray();

        for (DWORD sd_i = 0; sd_i < sd_count; ++sd_i) {
            cJSON *sd_obj = cJSON_CreateObject();
            char sd_hex[64];
            aid_to_hex_str(&sds[sd_i], sd_hex, sizeof(sd_hex));
            cJSON_AddStringToObject(sd_obj, "aid", sd_hex);

            const GP211_APPLICATION_DATA *sd_info = NULL;
            for (DWORD i = 0; i < isds_len; ++i) {
                if (aid_equal(&isds[i].aid, &sds[sd_i]) ||
                    aid_equal(&isds[i].associatedSecurityDomainAID, &sds[sd_i])) {
                    sd_info = &isds[i];
                    break;
                }
            }
            if (sd_info) {
                cJSON_AddStringToObject(sd_obj, "lifeCycle", lc_to_string(sd_info->lifeCycleState, GP211_STATUS_ISSUER_SECURITY_DOMAIN));
                if (sd_info->privileges) {
                    char pbuf[512];
                    privileges_to_string(sd_info->privileges, pbuf, sizeof(pbuf));
                    cJSON_AddStringToObject(sd_obj, "privileges", pbuf);
                }
            }
            cJSON_AddItemToArray(sds_arr, sd_obj);
        }

        for (DWORD i = 0; i < apps_len; ++i) {
            cJSON *app_obj = cJSON_CreateObject();
            char a_hex[64];
            aid_to_hex_str(&apps[i].aid, a_hex, sizeof(a_hex));
            cJSON_AddStringToObject(app_obj, "aid", a_hex);
            cJSON_AddStringToObject(app_obj, "lifeCycle", lc_to_string(apps[i].lifeCycleState, GP211_STATUS_APPLICATIONS));
            if (apps[i].privileges) {
                char pbuf[512];
                privileges_to_string(apps[i].privileges, pbuf, sizeof(pbuf));
                cJSON_AddStringToObject(app_obj, "privileges", pbuf);
            }
            if (apps[i].versionNumber[0] || apps[i].versionNumber[1]) {
                char vbuf[32];
                snprintf(vbuf, sizeof(vbuf), "%u.%u", apps[i].versionNumber[0], apps[i].versionNumber[1]);
                cJSON_AddStringToObject(app_obj, "version", vbuf);
            }
            if (aid_is_present(&apps[i].associatedSecurityDomainAID)) {
                char asd_hex[64];
                aid_to_hex_str(&apps[i].associatedSecurityDomainAID, asd_hex, sizeof(asd_hex));
                cJSON_AddStringToObject(app_obj, "associatedSecurityDomainAid", asd_hex);
            }
            cJSON_AddItemToArray(apps_arr, app_obj);
        }

        for (DWORD i = 0; i < lfs_len; ++i) {
            cJSON *lf_obj = cJSON_CreateObject();
            char lf_hex[64];
            aid_to_hex_str(&lfs[i].aid, lf_hex, sizeof(lf_hex));
            cJSON_AddStringToObject(lf_obj, "aid", lf_hex);
            cJSON_AddStringToObject(lf_obj, "lifeCycle", lc_to_string(lfs[i].lifeCycleState, GP211_STATUS_LOAD_FILES));
            if (lfs[i].versionNumber[0] || lfs[i].versionNumber[1]) {
                char vbuf[32];
                snprintf(vbuf, sizeof(vbuf), "%u.%u", lfs[i].versionNumber[0], lfs[i].versionNumber[1]);
                cJSON_AddStringToObject(lf_obj, "version", vbuf);
            }
            if (aid_is_present(&lfs[i].associatedSecurityDomainAID)) {
                char asd_hex[64];
                aid_to_hex_str(&lfs[i].associatedSecurityDomainAID, asd_hex, sizeof(asd_hex));
                cJSON_AddStringToObject(lf_obj, "associatedSecurityDomainAid", asd_hex);
            }
            cJSON *mods_arr = cJSON_CreateArray();
            for (DWORD m = 0; m < mods_len; ++m) {
                if (!aid_equal(&mods[m].aid, &lfs[i].aid)) continue;
                for (DWORD j = 0; j < mods[m].numExecutableModules && j < (DWORD)(sizeof(mods[m].executableModules)/sizeof(mods[m].executableModules[0])); ++j) {
                    char m_hex[64];
                    aid_to_hex_str(&mods[m].executableModules[j], m_hex, sizeof(m_hex));
                    cJSON_AddItemToArray(mods_arr, cJSON_CreateString(m_hex));
                }
                break;
            }
            cJSON_AddItemToObject(lf_obj, "executableModules", mods_arr);
            cJSON_AddItemToArray(lfs_arr, lf_obj);
        }

        gpshell3_output_add_array(out, "securityDomains", sds_arr);
        gpshell3_output_add_array(out, "applications", apps_arr);
        gpshell3_output_add_array(out, "loadFiles", lfs_arr);
        return 0;
    }

    printf("== security domains ==\n");
    if (sd_count == 0 && !has_unassigned) {
        printf("(none)\n");
        return 0;
    }

    for (DWORD sd_i = 0; sd_i < sd_count + (has_unassigned ? 1U : 0U); ++sd_i) {
        const bool is_unassigned_group = (sd_i == sd_count);
        const OPGP_AID *group_sd = is_unassigned_group ? NULL : &sds[sd_i];

        const GP211_APPLICATION_DATA *sd_info = NULL;
        if (!is_unassigned_group) {
            char sd_hex[64];
            aid_to_hex_str(group_sd, sd_hex, sizeof(sd_hex));

            for (DWORD i = 0; i < isds_len; ++i) {
                if (aid_equal(&isds[i].aid, group_sd) ||
                    aid_equal(&isds[i].associatedSecurityDomainAID, group_sd)) {
                    sd_info = &isds[i];
                    break;
                }
            }

            if (sd_info) {
                printf("SD %s lc=%s", sd_hex, lc_to_string(sd_info->lifeCycleState, GP211_STATUS_ISSUER_SECURITY_DOMAIN));
                if (sd_info->privileges) {
                    char pbuf[512];
                    privileges_to_string(sd_info->privileges, pbuf, sizeof(pbuf));
                    printf(" priv=[%s]", pbuf);
                }
                printf("\n");
            } else {
                printf("SD %s\n", sd_hex);
            }
        } else {
            printf("SD Unassigned\n");
        }

        int any_apps = 0;
        for (DWORD i = 0; i < apps_len; ++i) {
            if (is_unassigned_group) {
                if (aid_is_present(&apps[i].associatedSecurityDomainAID)) continue;
            } else if (!aid_equal(&apps[i].associatedSecurityDomainAID, group_sd)) {
                continue;
            }
            if (!any_apps) { printf("  Applications:\n"); any_apps = 1; }
            printf("    ");
            print_aid(&apps[i].aid);
            printf(" lc=%s", lc_to_string(apps[i].lifeCycleState, GP211_STATUS_APPLICATIONS));
            if (apps[i].privileges) {
                char pbuf[512];
                privileges_to_string(apps[i].privileges, pbuf, sizeof(pbuf));
                printf(" priv=[%s]", pbuf);
            }
            if (apps[i].versionNumber[0] || apps[i].versionNumber[1]) {
                printf(" ver=%u.%u", apps[i].versionNumber[0], apps[i].versionNumber[1]);
            }
            printf("\n");
        }

        int any_lf = 0;
        for (DWORD i = 0; i < lfs_len; ++i) {
            if (is_unassigned_group) {
                if (aid_is_present(&lfs[i].associatedSecurityDomainAID)) continue;
            } else if (!aid_equal(&lfs[i].associatedSecurityDomainAID, group_sd)) {
                continue;
            }
            if (!any_lf) { printf("  Load files:\n"); any_lf = 1; }

            printf("    ");
            print_aid(&lfs[i].aid);
            printf(" lc=%s", lc_to_string(lfs[i].lifeCycleState, GP211_STATUS_LOAD_FILES));
            if (lfs[i].versionNumber[0] || lfs[i].versionNumber[1]) {
                printf(" ver=%u.%u", lfs[i].versionNumber[0], lfs[i].versionNumber[1]);
            }
            printf("\n");

            for (DWORD m = 0; m < mods_len; ++m) {
                if (!aid_equal(&mods[m].aid, &lfs[i].aid)) continue;
                if (mods[m].numExecutableModules > 0) {
                    printf("      Modules:\n");
                    for (DWORD j = 0;
                         j < mods[m].numExecutableModules &&
                         j < (DWORD)(sizeof(mods[m].executableModules)/sizeof(mods[m].executableModules[0]));
                         ++j) {
                        printf("        ");
                        print_aid(&mods[m].executableModules[j]);
                        printf("\n");
                    }
                }
                break;
            }
        }

        if (!any_apps && !any_lf) {
            printf("  (no applications or load files)\n");
        }
    }

    return 0;
}
static const char* key_type_to_string(BYTE type) {
    switch (type) {
        case GP211_KEY_TYPE_DES: return "DES";
        case GP211_KEY_TYPE_3DES: return "3DES";
        case GP211_KEY_TYPE_3DES_CBC: return "3DES-CBC";
        case GP211_KEY_TYPE_DES_ECB: return "DES-ECB";
        case GP211_KEY_TYPE_DES_CBC: return "DES-CBC";
        case GP211_KEY_TYPE_PSK_TLS: return "Pre-Shared Key TLS";
        case GP211_KEY_TYPE_AES: return "AES";
        case GP211_KEY_TYPE_SM4: return "SM4";
        case GP211_KEY_TYPE_RSA_PUB_E: return "RSA Public Key - e";
        case GP211_KEY_TYPE_RSA_PUB_N: return "RSA Public Key - N";
        case GP211_KEY_TYPE_RSA_PRIV_ENC_N: return "RSA Private Key - N";
        case GP211_KEY_TYPE_RSA_PRIV_D: return "RSA Private Key - d";
        case GP211_KEY_TYPE_RSA_PRIV_P: return "RSA Private Key - CR P";
        case GP211_KEY_TYPE_RSA_PRIV_Q: return "RSA Private Key - CR Q";
        case GP211_KEY_TYPE_RSA_PRIV_PQ: return "RSA Private Key - CR PQ";
        case GP211_KEY_TYPE_RSA_PRIV_DP1: return "RSA Private Key - CR DP1";
        case GP211_KEY_TYPE_RSA_PRIV_DQ1: return "RSA Private Key - CR DQ1";
        case GP211_KEY_TYPE_ECC_PUBLIC_OR_PRIVATE: return "ECC Public Key";
        case GP211_KEY_TYPE_ECC_PRIVATE: return "ECC Private Key";
        case GP211_KEY_TYPE_ECC_FIELD_PARAMETER_P: return "ECC Field Parameter P";
        case GP211_KEY_TYPE_ECC_FIELD_PARAMETER_A: return "ECC Field Parameter A";
        case GP211_KEY_TYPE_ECC_FIELD_PARAMETER_B: return "ECC Field Parameter B";
        case GP211_KEY_TYPE_ECC_FIELD_PARAMETER_G: return "ECC Field Parameter G";
        case GP211_KEY_TYPE_ECC_FIELD_PARAMETER_N: return "ECC Field Parameter N";
        case GP211_KEY_TYPE_ECC_SM2_PUBLIC_OR_PRIVATE: return "SM2 Public/Private Key";
        case GP211_KEY_TYPE_ECC_KEY_PARAMETER_REFERENCE: return "ECC Key Parameter Reference";
        case GP211_KEY_TYPE_ECC: return "ECC";
        default: return NULL;
    }
}

static const char* key_access_to_string(BYTE access) {
    switch (access) {
        case 0x00: return "Security Domain and Application";
        case 0x01: return "Security Domain";
        case 0x02: return "Application";
        default: return NULL;
    }
}

static void key_usage_to_string(unsigned short usage, char *out, size_t outlen) {
    if (!out || outlen == 0) return;
    out[0] = '\0';
    size_t used = 0;
    int found = 0;

    BYTE firstByte = (BYTE)((usage >> 8) & 0xFF);
    BYTE secondByte = (BYTE)(usage & 0xFF);

    // Map first byte (leftmost)
    const char *firstByteStr = NULL;
    switch (firstByte) {
        case 0x14: firstByteStr = "C-MAC"; break;
        case 0x24: firstByteStr = "R-MAC"; break;
        case 0x34: firstByteStr = "C-MAC + R-MAC"; break;
        case 0x18: firstByteStr = "C-ENC"; break;
        case 0x28: firstByteStr = "R-ENC"; break;
        case 0x38: firstByteStr = "C-ENC + R-ENC"; break;
        case 0x48: firstByteStr = "C-DEK"; break;
        case 0x88: firstByteStr = "R-DEK"; break;
        case 0xC8: firstByteStr = "C-DEK + R-DEK"; break;
        case 0x82: firstByteStr = "PK.SD.AUT"; break;
        case 0x42: firstByteStr = "SK.SD.AUT"; break;
        case 0x81: firstByteStr = "Token"; break;
        case 0x44: firstByteStr = "Receipt"; break;
        case 0x84: firstByteStr = "DAP"; break;
    }

    if (firstByteStr) {
        size_t len = strlen(firstByteStr);
        if (used + len < outlen) {
            strcpy(out + used, firstByteStr);
            used += len;
            found = 1;
        }
    }

    // Map second byte (rightmost) - only 0x80 is defined
    if (secondByte == 0x80) {
        const char *secondByteStr = "Key Agreement (KAT)";
        size_t len = strlen(secondByteStr);
        if (found && used + 2 < outlen) {
            strcpy(out + used, ", ");
            used += 2;
        }
        if (used + len < outlen) {
            strcpy(out + used, secondByteStr);
            used += len;
            found = 1;
        }
    }

    if (!found) {
        snprintf(out, outlen, "0x%04X", usage);
    }
}

// Sort by (kv, idx)
static int key_info_cmp(const void *pa, const void *pb) {
    const GP211_KEY_INFORMATION *a = pa;
    const GP211_KEY_INFORMATION *b = pb;
    if (a->keySetVersion != b->keySetVersion) return (int)a->keySetVersion - (int)b->keySetVersion;
    return (int)a->keyIndex - (int)b->keyIndex;
}

static int cmd_list_keys(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    GP211_KEY_INFORMATION infos[64]; DWORD ilen;
    BYTE keyIndex = 0;
    OPGP_ERROR_STATUS s;

    GP211_KEY_INFORMATION all[512];
    DWORD all_len = 0;

    while (1) {
        ilen = sizeof(infos)/sizeof(infos[0]);
        memset(infos, 0, sizeof(infos));
        s = GP211_get_key_information_templates(ctx, info, sec, keyIndex, infos, &ilen);

        if (s.errorCode == OPGP_ISO7816_ERROR_DATA_NOT_FOUND) {
            break;
        }

        if (!status_ok(s, true)) {
            if (out) gpshell3_report_opgp_error(out, NULL, s, "get key information templates failed");
            return -1;
        }

        if (ilen > ARRAY_SIZE(all) - all_len || keyIndex == 255) {
            if (out) gpshell3_report_error(out, "INCOMPLETE_INVENTORY", "Key inventory exceeds supported size");
            return -1;
        }
        for (DWORD i = 0; i < ilen; i++) all[all_len++] = infos[i];

        keyIndex++;
    }

    if (all_len > 1) {
        qsort(all, all_len, sizeof(all[0]), key_info_cmp);
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        cJSON *keys_arr = cJSON_CreateArray();
        for (DWORD i = 0; i < all_len; i++) {
            for (BYTE k = 0; k < all[i].numKeyComponents; k++) {
                cJSON *item = cJSON_CreateObject();
                cJSON_AddNumberToObject(item, "keySetVersion", all[i].keySetVersion);
                cJSON_AddNumberToObject(item, "keyIndex", all[i].keyIndex);

                const char *t = key_type_to_string(all[i].keyComponents[k].keyType);
                if (t) cJSON_AddStringToObject(item, "keyType", t);
                else {
                    char hex[16]; snprintf(hex, sizeof(hex), "0x%02X", all[i].keyComponents[k].keyType);
                    cJSON_AddStringToObject(item, "keyType", hex);
                }

                cJSON_AddNumberToObject(item, "keyLength", (double)all[i].keyComponents[k].keyLength);

                if (all[i].keyComponents[k].extended) {
                    char ubuf[64];
                    key_usage_to_string(all[i].keyComponents[k].keyUsage, ubuf, sizeof(ubuf));
                    cJSON_AddStringToObject(item, "keyUsage", ubuf);

                    const char *a = key_access_to_string(all[i].keyComponents[k].keyAccess);
                    if (a) cJSON_AddStringToObject(item, "keyAccess", a);
                    else {
                        char hex[16]; snprintf(hex, sizeof(hex), "0x%02X", all[i].keyComponents[k].keyAccess);
                        cJSON_AddStringToObject(item, "keyAccess", hex);
                    }
                }

                cJSON_AddItemToArray(keys_arr, item);
            }
        }
        gpshell3_output_add_array(out, "keys", keys_arr);
        return 0;
    }

    printf("== keys ==\n");
    if (all_len == 0) {
        printf("(none)\n");
        return 0;
    }

    int current_kv = -1;
    for (DWORD i = 0; i < all_len; i++) {
        if (current_kv != (int)all[i].keySetVersion) {
            current_kv = (int)all[i].keySetVersion;
            printf("kv=0x%02x:\n", current_kv);
        }

        printf("  idx=%u (0x%02X) ", all[i].keyIndex, all[i].keyIndex);
        for (BYTE k = 0; k < all[i].numKeyComponents; k++) {
            if (k > 0) printf("         ");
            const char *typeStr = key_type_to_string(all[i].keyComponents[k].keyType);
            if (typeStr) {
                printf("type=%s ", typeStr);
            } else {
                printf("type=0x%02X ", all[i].keyComponents[k].keyType);
            }

            printf("len=%u", all[i].keyComponents[k].keyLength);

            if (all[i].keyComponents[k].extended) {
                char usageBuf[256];
                key_usage_to_string(all[i].keyComponents[k].keyUsage, usageBuf, sizeof(usageBuf));
                printf(" usage=%s", usageBuf);

                const char *accessStr = key_access_to_string(all[i].keyComponents[k].keyAccess);
                if (accessStr) {
                    printf(" access=%s", accessStr);
                } else {
                    printf(" access=0x%02X", all[i].keyComponents[k].keyAccess);
                }
            }
            printf("\n");
        }
    }

    return 0;
}
static int cmd_install(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec,
                       int argc, char **argv, gpshell3_output_ctx_t *out) {
    int load_only = 0;
    int install_only = 0;
    DWORD v_data_limit = 0, nv_data_limit = 0;
    const char *dap_hex = NULL; const char *dap_sd_hex = NULL; const char *applet_aid_hex=NULL; const char *module_aid_hex=NULL; const char *priv_list=NULL; const char *params_hex=NULL;
    const char *load_token_hex = NULL; const char *install_token_hex = NULL; const char *load_file_hash_hex = NULL;
    const char *load_file_aid_hex = NULL;
    const char *capfile = NULL;
    int ai = 0;
    for (; ai < argc; ++ai) {
        if (strcmp(argv[ai], "--load-only") == 0) load_only = 1;
        else if (strcmp(argv[ai], "--install-only") == 0) install_only = 1;
        else if (strcmp(argv[ai], "--dap") == 0 && ai+1 < argc) { dap_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--dap-sd") == 0 && ai+1 < argc) { dap_sd_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--load-token") == 0 && ai+1 < argc) { load_token_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--install-token") == 0 && ai+1 < argc) { install_token_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--hash") == 0 && ai+1 < argc) { load_file_hash_hex = argv[++ai]; }
        else if ((strcmp(argv[ai], "--load-file") == 0 || strcmp(argv[ai], "--load-file-aid") == 0) && ai+1 < argc) { load_file_aid_hex = argv[++ai]; }
        else if ((strcmp(argv[ai], "--applet") == 0 || strcmp(argv[ai], "--applet-aid") == 0) && ai+1 < argc) { applet_aid_hex = argv[++ai]; }
        else if ((strcmp(argv[ai], "--module") == 0 || strcmp(argv[ai], "--module-aid") == 0) && ai+1 < argc) { module_aid_hex = argv[++ai]; }
        else if ((strcmp(argv[ai], "--priv") == 0 || strcmp(argv[ai], "--privileges") == 0) && ai+1 < argc) { priv_list = argv[++ai]; }
        else if (strcmp(argv[ai], "--v-data-limit") == 0 && ai+1 < argc) { v_data_limit = (DWORD)parse_int(argv[++ai]); }
        else if (strcmp(argv[ai], "--nv-data-limit") == 0 && ai+1 < argc) { nv_data_limit = (DWORD)parse_int(argv[++ai]); }
        else if (strcmp(argv[ai], "--params") == 0 && ai+1 < argc) { params_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--cap-file") == 0 && ai+1 < argc) { capfile = argv[++ai]; }
        else if (argv[ai][0] != '-' && !capfile) { capfile = argv[ai]; }
        else break;
    }
    if (!capfile && ai < argc && argv[ai][0] != '-') {
        capfile = argv[ai++];
    }
    if (!capfile && !install_only) { fprintf(stderr, "install: missing <cap-file>\n"); return -1; }
    TCHAR capfile_t[MAX_PATH_BUF];
    OPGP_STRING capfile_opgp = NULL;
    if (capfile) {
        if (to_opgp_string(capfile, capfile_t, ARRAY_SIZE(capfile_t)) != 0) {
            fprintf(stderr, "install: cap file path too long\n");
            return -1;
        }
        capfile_opgp = capfile_t;
    }

    // Validate mutually exclusive flags
    if (load_only && install_only) {
        fprintf(stderr, "install: --load-only and --install-only are mutually exclusive\n");
        return -1;
    }

    // Validate --install-only requirements
    if (install_only) {
        if (!load_file_aid_hex) {
            fprintf(stderr, "install: --install-only requires --load-file <AIDhex>\n");
            return -1;
        }
        if (!module_aid_hex) {
            fprintf(stderr, "install: --install-only requires --module <AIDhex>\n");
            return -1;
        }
        if (!applet_aid_hex) {
            fprintf(stderr, "install: --install-only requires --applet <AIDhex>\n");
            return -1;
        }
    }
    if (dap_sd_hex != NULL && dap_hex == NULL) {
        fprintf(stderr, "install: --dap-sd requires --dap\n");
        return -1;
    }

    GP211_DAP_BLOCK dapBlocks[1]; DWORD dapCount = 0;
    // Use the ISD AID that was selected during connection/authentication, without probing via GET DATA.
    unsigned char sdAid[16]; DWORD sdAidLen = 0;
    if (g_selected_isd_len > 0 && g_selected_isd_len <= sizeof(sdAid)) {
        memcpy(sdAid, g_selected_isd, g_selected_isd_len);
        sdAidLen = g_selected_isd_len;
    } else {
        memcpy(sdAid, GP231_ISD_AID, 7);
        sdAidLen = 7;
    }
    unsigned char dapSdAid[16]; DWORD dapSdAidLen = sdAidLen;
    memcpy(dapSdAid, sdAid, sdAidLen);
    if (dap_sd_hex != NULL) {
        size_t dap_sd_len = sizeof(dapSdAid);
        if (hex_to_bytes(dap_sd_hex, dapSdAid, &dap_sd_len) != 0) {
            fprintf(stderr, "install: invalid --dap-sd AID\n");
            return -1;
        }
        dapSdAidLen = (DWORD)dap_sd_len;
    }

    // Parse generic DAP signature if provided
    if (dap_hex) {
        unsigned char sig_buf[256]; size_t sig_len = sizeof(sig_buf);

        // Check if it's a file path (starts with '@')
        if (dap_hex[0] == '@') {
            const char *filepath = dap_hex + 1;
            FILE *f = fopen(filepath, "rb");
            if (!f) { fprintf(stderr, "Failed to open DAP signature file: %s\n", filepath); return -1; }
            sig_len = fread(sig_buf, 1, sizeof(sig_buf), f);
            fclose(f);
            if (sig_len == 0) { fprintf(stderr, "Empty DAP signature file\n"); return -1; }
        } else {
            // Parse as hex string
            if (hex_to_bytes(dap_hex, sig_buf, &sig_len) != 0) { fprintf(stderr, "Invalid DAP signature hex\n"); return -1; }
        }

        // Fill in DAP block with signature and SD AID
        memcpy(dapBlocks[0].securityDomainAID, dapSdAid, dapSdAidLen);
        dapBlocks[0].securityDomainAIDLength = (BYTE)dapSdAidLen;
        memcpy(dapBlocks[0].signature, sig_buf, sig_len);
        dapBlocks[0].signatureLength = (BYTE)sig_len;
        dapCount = 1;
    }

    // Read CAP load file parameters to obtain the package AID (unless --install-only)
    OPGP_LOAD_FILE_PARAMETERS lfp; memset(&lfp,0,sizeof(lfp));
    unsigned char load_file_aid[16]; size_t load_file_aid_len = 0;

    if (install_only) {
        // Parse load file AID from command line for --install-only mode
        load_file_aid_len = sizeof(load_file_aid);
        if (hex_to_bytes(load_file_aid_hex, load_file_aid, &load_file_aid_len) != 0) {
            fprintf(stderr, "Invalid --load-file AID\n");
            return -1;
        }
    } else {
        // Read CAP file parameters for normal or --load-only mode
        if (!status_ok(OPGP_read_executable_load_file_parameters(capfile_opgp, &lfp), false)) {
            fprintf(stderr, "Failed to read CAP load file parameters\n");
            return -1;
        }

        // Parse optional load file hash
        BYTE loadFileHash[64]; memset(loadFileHash, 0, sizeof(loadFileHash));
        BYTE *loadFileHashPtr = NULL;
        DWORD loadFileHashLen = 0;
        if (load_file_hash_hex) {
            size_t hash_len = sizeof(loadFileHash);
            if (hex_to_bytes(load_file_hash_hex, loadFileHash, &hash_len) != 0) {
                fprintf(stderr, "Invalid load file hash hex\n");
                return -1;
            }
            loadFileHashPtr = loadFileHash;
            loadFileHashLen = (DWORD)hash_len;
        }

        // Parse optional load token
        BYTE loadToken[512]; memset(loadToken, 0, sizeof(loadToken));
        BYTE *loadTokenPtr = NULL;
        DWORD loadTokenLen = 0;
        if (load_token_hex) {
            size_t token_len = sizeof(loadToken);
            if (hex_to_bytes(load_token_hex, loadToken, &token_len) != 0 || token_len == 0) {
                fprintf(stderr, "Invalid load token hex\n");
                return -1;
            }
            loadTokenPtr = loadToken;
            loadTokenLen = (DWORD)token_len;
        }

        if (!status_ok(GP211_install_for_load(ctx, info, sec,
                lfp.loadFileAID.AID, lfp.loadFileAID.AIDLength,
                sdAid, sdAidLen,
                loadFileHashPtr, loadFileHashLen,
                loadTokenPtr, loadTokenLen,
                lfp.loadFileSize, v_data_limit, nv_data_limit), true)) {
            return -1;
        }

        GP211_RECEIPT_DATA receipt; DWORD receiptAvail=0; memset(&receipt, 0, sizeof(receipt));
        if (!status_ok(GP211_load(ctx, info, sec, dapCount?dapBlocks:NULL, dapCount, capfile_opgp, &receipt, &receiptAvail, NULL), true)) {
            return -1;
        }
        if (receiptAvail) {
            output_received_receipt(out, "loadReceipt", "Load", &receipt);
        }
        if (load_only) { return 0; }
    }

    unsigned char applet_aid[16]; size_t applet_len=0;
    if (applet_aid_hex) {
        applet_len = sizeof(applet_aid);
        if (hex_to_bytes(applet_aid_hex, applet_aid, &applet_len)!=0) {
            fprintf(stderr, "Invalid --applet AID\n");
            return -1;
        }
    }
    unsigned char module_aid[16]; size_t module_len=0;
    if (module_aid_hex) {
        module_len = sizeof(module_aid);
        if (hex_to_bytes(module_aid_hex, module_aid, &module_len)!=0) {
            fprintf(stderr, "Invalid --module AID\n");
            return -1;
        }
    }

    unsigned char inst_param[256]; size_t inst_param_len=0;
    if (params_hex) {
        inst_param_len = sizeof(inst_param);
        if (hex_to_bytes(params_hex, inst_param, &inst_param_len)!=0) {
            fprintf(stderr, "Invalid --params hex\n");
            return -1;
        }
    }
    // Parse optional install token
    BYTE installToken[512]; memset(installToken,0,sizeof(installToken));
    BYTE *installTokenPtr = NULL;
    DWORD installTokenLen = 0;
    if (install_token_hex) {
        size_t token_len = sizeof(installToken);
        if (hex_to_bytes(install_token_hex, installToken, &token_len) != 0 || token_len == 0) {
            fprintf(stderr, "Invalid install token hex\n");
            return -1;
        }
        installTokenPtr = installToken;
        installTokenLen = (DWORD)token_len;
    }

    GP211_RECEIPT_DATA rec2; DWORD rec2Avail=0; memset(&rec2,0,sizeof(rec2));
    DWORD privileges = 0x00;
    if (priv_list) {
        if (parse_privileges(priv_list, &privileges) != 0) {
            return -1;
        }
    }

    // Determine which load file AID to use
    PBYTE effectiveLoadFileAID;
    DWORD effectiveLoadFileAIDLength;
    if (install_only) {
        effectiveLoadFileAID = load_file_aid;
        effectiveLoadFileAIDLength = (DWORD)load_file_aid_len;
    } else {
        effectiveLoadFileAID = lfp.loadFileAID.AID;
        effectiveLoadFileAIDLength = lfp.loadFileAID.AIDLength;
    }

    if (applet_len || module_len) {
        if (applet_len == 0 && module_len > 0) {
            // Use module AID also as applet instance AID
            memcpy(applet_aid, module_aid, module_len);
            applet_len = module_len;
        } else if (module_len == 0 && applet_len > 0) {
            // Use applet AID also as module/class AID
            memcpy(module_aid, applet_aid, applet_len);
            module_len = applet_len;
        }

        if (!status_ok(GP211_install_for_install_and_make_selectable(ctx, info, sec,
                effectiveLoadFileAID, effectiveLoadFileAIDLength,
                module_aid, (DWORD)module_len,
                applet_aid, (DWORD)applet_len,
                privileges, v_data_limit, nv_data_limit,
                inst_param_len ? inst_param : NULL, (DWORD)inst_param_len,
                NULL, 0,
                NULL, 0,
                NULL, 0,
                installTokenPtr, installTokenLen, &rec2, &rec2Avail), true)) {
            return -1;
        }
        if (rec2Avail) {
            output_received_receipt(out, "installReceipt", "Install", &rec2);
        }
    } else {
        // Neither provided: iterate over all applets from CAP
        if (install_only) {
            fprintf(stderr, "INSTALL: --install-only requires explicit --applet and --module\n");
            return -1;
        }
        int i = 0; int did_any = 0;
        while (i < lfp.numAppletAIDs) {
            did_any = 1;
            PBYTE aid = (PBYTE)lfp.appletAIDs[i].AID;
            DWORD aidLen = lfp.appletAIDs[i].AIDLength;
            if (!status_ok(GP211_install_for_install_and_make_selectable(ctx, info, sec,
                    effectiveLoadFileAID, effectiveLoadFileAIDLength,
                    aid, aidLen,
                    aid, aidLen,
                    privileges, v_data_limit, nv_data_limit,
                    inst_param_len ? inst_param : NULL, (DWORD)inst_param_len,
                    NULL, 0,
                    NULL, 0,
                    NULL, 0,
                    installTokenPtr, installTokenLen, &rec2, &rec2Avail), false)) {
                fprintf(stderr, "Failed for applet index %d\n", i);
                return -1;
            }
            if (rec2Avail) {
                output_received_receipt(out, "installReceipt", "Install", &rec2);
            }
            i++;
        }
        if (!did_any) {
            fprintf(stderr, "INSTALL: No applets found in CAP to install\n");
            return -1;
        }
    }
    return 0;
}

static int cmd_install_sd(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec,
                          int argc, char **argv,
                          BYTE keyset_ver, BYTE key_index, int derivation, const char *sec_level_opt, int verbose,
                          BYTE *baseKeyPtr, BYTE *encKeyPtr, BYTE *macKeyPtr, BYTE *dekKeyPtr, BYTE keyLength,
                          const char *scp_protocol, const char *scp_impl, gpshell3_output_ctx_t *out) {
    const char *load_file_hex = NULL;
    const char *module_hex = NULL;
    const char *extradition_here_opt = NULL;
    const char *delete_here_opt = NULL;
    const char *extradition_away_opt = NULL;
    const char *priv_list = NULL;
    int expl_personalized = 0;
    int ai = 0;
    for (; ai < argc; ++ai) {
        if (strcmp(argv[ai], "--load-file") == 0 && ai + 1 < argc) { load_file_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--module") == 0 && ai + 1 < argc) { module_hex = argv[++ai]; }
        else if (strcmp(argv[ai], "--expl-personalized") == 0) { expl_personalized = 1; }
        else if ((!strcmp(argv[ai], "--priv") || !strcmp(argv[ai], "--privileges")) && ai + 1 < argc) { priv_list = argv[++ai]; }
        else if (strcmp(argv[ai], "--extradition-here") == 0 && ai + 1 < argc) { extradition_here_opt = argv[++ai]; }
        else if (strcmp(argv[ai], "--delete-here") == 0 && ai + 1 < argc) { delete_here_opt = argv[++ai]; }
        else if (strcmp(argv[ai], "--extradition-away") == 0 && ai + 1 < argc) { extradition_away_opt = argv[++ai]; }
        else break;
    }
    if (ai >= argc) { fprintf(stderr, "install-sd: missing <instance-aid>\n"); return -1; }
    const char *instance_hex = argv[ai++];
    if (ai < argc) { fprintf(stderr, "install-sd: unexpected argument: %s\n", argv[ai]); return -1; }

    BYTE instance_aid[16]; size_t instance_len = sizeof(instance_aid);
    if (hex_to_bytes(instance_hex, instance_aid, &instance_len) != 0) {
        fprintf(stderr, "install-sd: invalid <instance-aid>\n");
        return -1;
    }

    // List existing issuer security domains to avoid duplicates
    GP211_APPLICATION_DATA isds[64];
    DWORD isds_len = (DWORD)ARRAY_SIZE(isds);
    if (!status_ok(GP211_get_status(ctx, info, sec, GP211_STATUS_ISSUER_SECURITY_DOMAIN,
                                    GP211_STATUS_FORMAT_NEW, isds, NULL, &isds_len), false)) {
        fprintf(stderr, "GET STATUS (issuer security domain) failed\n");
        return -1;
    }
    for (DWORD i = 0; i < isds_len; ++i) {
        if (isds[i].aid.AIDLength == instance_len &&
            memcmp(isds[i].aid.AID, instance_aid, instance_len) == 0) {
            fprintf(stderr, "install-sd: instance AID already exists\n");
            return -1;
        }
    }

    BYTE load_file_aid[16]; size_t load_file_len = sizeof(load_file_aid);
    if (load_file_hex) {
        if (hex_to_bytes(load_file_hex, load_file_aid, &load_file_len) != 0) {
            fprintf(stderr, "install-sd: invalid --load-file AID\n");
            return -1;
        }
    } else {
        GP211_APPLICATION_DATA lfs[256];
        DWORD lfs_len = (DWORD)ARRAY_SIZE(lfs);
        if (!status_ok(GP211_get_status(ctx, info, sec, GP211_STATUS_LOAD_FILES,
                                        GP211_STATUS_FORMAT_NEW, lfs, NULL, &lfs_len), false)) {
            fprintf(stderr, "GET STATUS (load files) failed\n");
            return -1;
        }
        if (!find_default_load_file(lfs, lfs_len, load_file_aid, &load_file_len)) {
            fprintf(stderr, "install-sd: --load-file required (default load file not found)\n");
            return -1;
        }
    }

    BYTE module_aid[16]; size_t module_len = sizeof(module_aid);
    if (module_hex) {
        if (hex_to_bytes(module_hex, module_aid, &module_len) != 0) {
            fprintf(stderr, "install-sd: invalid --module AID\n");
            return -1;
        }
    } else {
        GP211_EXECUTABLE_MODULES_DATA mods[128];
        DWORD mods_len = (DWORD)ARRAY_SIZE(mods);
        if (!status_ok(GP211_get_status(ctx, info, sec, GP211_STATUS_LOAD_FILES_AND_EXECUTABLE_MODULES,
                                        GP211_STATUS_FORMAT_NEW, NULL, mods, &mods_len), false)) {
            fprintf(stderr, "GET STATUS (load files and modules) failed\n");
            return -1;
        }
        if (!find_default_module(mods, mods_len, module_aid, &module_len)) {
            fprintf(stderr, "install-sd: --module required (default module not found)\n");
            return -1;
        }
    }

    BYTE accept_here = GP211_SD_ACCEPT_ISD;
    BYTE accept_delete = GP211_SD_ACCEPT_ISD;
    BYTE accept_away = GP211_SD_ACCEPT_ISD;
    if (extradition_here_opt && parse_sd_accept_list(extradition_here_opt, &accept_here) != 0) return -1;
    if (delete_here_opt && parse_sd_accept_list(delete_here_opt, &accept_delete) != 0) return -1;
    if (extradition_away_opt && parse_sd_accept_list(extradition_away_opt, &accept_away) != 0) return -1;

    if (!g_current_scp_set) {
        fprintf(stderr, "install-sd: secure channel not established\n");
        return -1;
    }

    GP211_SD_INSTALL_PARAMS params;
    memset(&params, 0, sizeof(params));
    params.scpEntriesLength = 1;
    params.scpEntries[0].scpIdentifier = g_current_scp;
    params.scpEntries[0].scpImpl = g_current_scp_impl;
    params.personalizedStatePresent = expl_personalized ? 1 : 0;
    params.acceptExtraditionHere[0] = accept_here;
    params.acceptExtraditionHere[1] = accept_here;
    params.acceptExtraditionHereLength = 2;
    params.acceptDeletion = accept_delete;
    params.acceptDeletionLength = 1;
    params.acceptExtraditionAway[0] = accept_away;
    params.acceptExtraditionAway[1] = accept_away;
    params.acceptExtraditionAwayLength = 2;

    BYTE sd_params[256];
    DWORD sd_params_len = (DWORD)sizeof(sd_params);
    if (!status_ok(GP211_build_sd_parameters(&params, sd_params, &sd_params_len), false)) {
        fprintf(stderr, "install-sd: failed to build SD parameters\n");
        return -1;
    }

    GP211_RECEIPT_DATA rec; DWORD recAvail = 0; memset(&rec, 0, sizeof(rec));
    DWORD privileges = GP211_SECURITY_DOMAIN;
    if (priv_list) {
        if (parse_privileges(priv_list, &privileges) != 0) {
            return -1;
        }
        privileges |= GP211_SECURITY_DOMAIN;
    }
    GP211_CARD_RECOGNITION_DATA crd;
    if (!status_ok(GP211_get_card_recognition_data(ctx, info, sec, &crd), false)) {
        fprintf(stderr, "install-sd: GP211_get_card_recognition_data failed\n");
        return -1;
    }

    if (!status_ok(GP211_install_for_install_and_make_selectable(ctx, info, sec,
            load_file_aid, (DWORD)load_file_len,
            module_aid, (DWORD)module_len,
            instance_aid, (DWORD)instance_len,
            privileges, 0, 0,
            NULL, 0,
            sd_params, sd_params_len,
            NULL, 0,
            NULL, 0,
            NULL, 0,
            &rec, &recAvail), true)) {
        return -1;
    }
    if (recAvail) {
        output_received_receipt(out, "installReceipt", "Install SD", &rec);
    }

    // TODO: add card data
    // // Select the new security domain
    // if (!status_ok(OPGP_select_application(ctx, info, sec, instance_aid, (DWORD)instance_len))) {
    //     fprintf(stderr, "install-sd: OPGP_select_application failed for the new SD\n");
    //     return -1;
    // }
    //
    // // Re-establish secure channel with the newly selected SD (using issuer SD keys)
    // if (mutual_auth(ctx, info, sec, keyset_ver, key_index, derivation, sec_level_opt, verbose,
    //                 baseKeyPtr, encKeyPtr, macKeyPtr, dekKeyPtr, keyLength,
    //                 scp_protocol, scp_impl) != 0) {
    //     fprintf(stderr, "install-sd: mutual authentication failed\n");
    //     return -1;
    // }
    //
    // crd.scp[0] = g_current_scp;
    // crd.scpImpl[0] = g_current_scp_impl;
    // crd.scpLength = 1;
    //
    // crd.cardConfigurationDetailsOid[0] = '\0';
    // crd.cardChipDetailsOid[0] = '\0';
    // crd.issuerSecurityDomainsTrustPointCertificateInformationOid[0] = '\0';
    // crd.issuerSecurityDomainCertificateInformationOid[0] = '\0';
    //
    // BYTE crd_buf[1024];
    // DWORD crd_buf_len = (DWORD)sizeof(crd_buf);
    // if (!status_ok(GP211_build_card_recognition_data(&crd, crd_buf, &crd_buf_len))) {
    //     fprintf(stderr, "install-sd: GP211_build_card_recognition_data failed\n");
    //     return -1;
    // }
    //
    // if (!status_ok(GP211_store_data(ctx, info, sec, STORE_DATA_ENCRYPTION_NO_INFORMATION,
    //                                STORE_DATA_FORMAT_BER_TLV, false, crd_buf, crd_buf_len))) {
    //     fprintf(stderr, "install-sd: GP211_store_data failed\n");
    //     return -1;
    // }

    return 0;
}

static int cmd_delete(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv, gpshell3_output_ctx_t *out) {
    const char *aid_hex = NULL;
    const char *token_hex = NULL;
    BYTE delete_token[255];
    BYTE *delete_token_ptr = NULL;
    DWORD delete_token_len = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token_hex = argv[++i];
        }
        else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) {
            aid_hex = argv[++i];
        }
        else if (argv[i][0] == '-') {
            fprintf(stderr, "delete: unknown option %s\n", argv[i]);
            return -1;
        }
        else if (aid_hex == NULL) {
            aid_hex = argv[i];
        }
        else {
            fprintf(stderr, "delete: unexpected argument %s\n", argv[i]);
            return -1;
        }
    }

    if (!aid_hex) { fprintf(stderr, "delete: missing <AIDhex>\n"); return -1; }
    unsigned char aidb[16]; size_t alen=sizeof(aidb);
    if (hex_to_bytes(aid_hex, aidb, &alen)!=0) { fprintf(stderr, "Invalid AID hex\n"); return -1; }

    if (token_hex != NULL) {
        size_t token_len = sizeof(delete_token);
        if (hex_to_bytes(token_hex, delete_token, &token_len) != 0 || token_len == 0) {
            fprintf(stderr, "delete: invalid --token hex\n");
            return -1;
        }
        delete_token_ptr = delete_token;
        delete_token_len = (DWORD)token_len;
    }

    OPGP_AID a; memset(&a,0,sizeof(a)); a.AIDLength=(BYTE)alen; memcpy(a.AID, aidb, alen);
    GP211_RECEIPT_DATA rec; DWORD recAvail = 0; memset(&rec,0,sizeof(rec));
    if (!status_ok(GP211_delete_application(ctx, info, sec, &a, 1, &rec, &recAvail, delete_token_ptr, delete_token_len), true)) {
        return -1;
    }
    if (recAvail) {
        output_received_receipt(out, "deleteReceipt", "Delete", &rec);
    }
    return 0;
}

static int cmd_move(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    const char *token_hex = NULL;
    const char *app_aid_hex = NULL;
    const char *sd_aid_hex = NULL;
    BYTE token[512];
    BYTE *token_ptr = NULL;
    DWORD token_len = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            token_hex = argv[++i];
        }
        else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) {
            app_aid_hex = argv[++i];
        }
        else if ((strcmp(argv[i], "--new-sd") == 0 || strcmp(argv[i], "--sd-aid") == 0) && i + 1 < argc) {
            sd_aid_hex = argv[++i];
        }
        else if (argv[i][0] == '-') {
            fprintf(stderr, "move: unknown option %s\n", argv[i]);
            return -1;
        }
        else if (app_aid_hex == NULL) {
            app_aid_hex = argv[i];
        }
        else if (sd_aid_hex == NULL) {
            sd_aid_hex = argv[i];
        }
        else {
            fprintf(stderr, "move: unexpected argument %s\n", argv[i]);
            return -1;
        }
    }

    if (app_aid_hex == NULL || sd_aid_hex == NULL) {
        fprintf(stderr, "move: missing parameters <applicationAID> <securityDomainAID>\n");
        return -1;
    }

    unsigned char app_aid_bytes[16];
    size_t app_aid_len = sizeof(app_aid_bytes);
    if (hex_to_bytes(app_aid_hex, app_aid_bytes, &app_aid_len) != 0) {
        fprintf(stderr, "move: invalid applicationAID hex\n");
        return -1;
    }

    unsigned char sd_aid_bytes[16];
    size_t sd_aid_len = sizeof(sd_aid_bytes);
    if (hex_to_bytes(sd_aid_hex, sd_aid_bytes, &sd_aid_len) != 0) {
        fprintf(stderr, "move: invalid securityDomainAID hex\n");
        return -1;
    }

    if (token_hex != NULL) {
        size_t token_size = sizeof(token);
        if (hex_to_bytes(token_hex, token, &token_size) != 0 || token_size == 0) {
            fprintf(stderr, "move: invalid --token hex\n");
            return -1;
        }
        token_ptr = token;
        token_len = (DWORD)token_size;
    }

    GP211_RECEIPT_DATA rec;
    DWORD recAvail = 0;
    memset(&rec, 0, sizeof(rec));

    if (!status_ok(GP211_install_for_extradition(ctx, info, sec,
                                               sd_aid_bytes, (DWORD)sd_aid_len,
                                               app_aid_bytes, (DWORD)app_aid_len,
                                               token_ptr, token_len, &rec, &recAvail), true)) {
        return -1;
    }
    if (recAvail) {
        print_received_receipt("Move", &rec);
    }
    return 0;
}

static int cmd_verify_delete_receipt(int argc, char **argv) {
    const char *cmd = "verify-delete-receipt";
    const char *type_opt = "aes";
    const char *key_hex = NULL;
    const char *pem_spec = NULL;
    const char *aid_hex = NULL;
    const char *rapdu_hex = NULL;
    BYTE aid[16];
    size_t aid_len = sizeof(aid);
    GP211_RECEIPT_DATA receiptData;
    RECEIPT_VERIFY_KEY_INPUT keyInput;
    OPGP_ERROR_STATUS s;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0 && i + 1 < argc) type_opt = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_hex = argv[++i];
        else if (strcmp(argv[i], "--pem") == 0 && i + 1 < argc) pem_spec = argv[++i];
        else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) aid_hex = argv[++i];
        else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", cmd, argv[i]);
            return -1;
        } else {
            if (i != argc - 1 || rapdu_hex != NULL) {
                fprintf(stderr, "%s: response APDU must be the last positional parameter\n", cmd);
                return -1;
            }
            rapdu_hex = argv[i];
        }
    }
    if (!rapdu_hex) {
        fprintf(stderr, "%s: missing <response-apdu-hex>\n", cmd);
        return -1;
    }
    if (parse_required_hex_field(cmd, "--aid <AIDhex>", aid_hex, aid, &aid_len) != 0) return -1;
    if (parse_receipt_verify_key(cmd, type_opt, key_hex, pem_spec, &keyInput) != 0) return -1;
    if (parse_receipt_from_rapdu_hex(cmd, rapdu_hex, &receiptData) != 0) return -1;
    print_receipt_confirmation_data(&receiptData);

    s = GP211_validate_delete_receipt(keyInput.receiptKeyPtr, keyInput.receiptKeyLength, receiptData,
                                      aid, (DWORD)aid_len,
                                      keyInput.receiptKeyType, keyInput.pemKeyFileName, keyInput.passPhrasePtr);
    if (!status_ok(s, true)) return -1;
    printf("%s: receipt verification successful\n", cmd);
    return 0;
}

static int cmd_verify_load_receipt(int argc, char **argv) {
    const char *cmd = "verify-load-receipt";
    const char *type_opt = "aes";
    const char *key_hex = NULL;
    const char *pem_spec = NULL;
    const char *load_file_hex = NULL;
    const char *sd_hex = NULL;
    const char *rapdu_hex = NULL;
    BYTE load_file_aid[16];
    size_t load_file_aid_len = sizeof(load_file_aid);
    BYTE sd_aid[16];
    size_t sd_aid_len = sizeof(sd_aid);
    GP211_RECEIPT_DATA receiptData;
    RECEIPT_VERIFY_KEY_INPUT keyInput;
    OPGP_ERROR_STATUS s;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0 && i + 1 < argc) type_opt = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_hex = argv[++i];
        else if (strcmp(argv[i], "--pem") == 0 && i + 1 < argc) pem_spec = argv[++i];
        else if (strcmp(argv[i], "--load-file") == 0 && i + 1 < argc) load_file_hex = argv[++i];
        else if (strcmp(argv[i], "--sd") == 0 && i + 1 < argc) sd_hex = argv[++i];
        else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", cmd, argv[i]);
            return -1;
        } else {
            if (i != argc - 1 || rapdu_hex != NULL) {
                fprintf(stderr, "%s: response APDU must be the last positional parameter\n", cmd);
                return -1;
            }
            rapdu_hex = argv[i];
        }
    }
    if (!rapdu_hex) {
        fprintf(stderr, "%s: missing <response-apdu-hex>\n", cmd);
        return -1;
    }
    if (parse_required_hex_field(cmd, "--load-file <AIDhex>", load_file_hex, load_file_aid, &load_file_aid_len) != 0) return -1;
    if (parse_required_hex_field(cmd, "--sd <AIDhex>", sd_hex, sd_aid, &sd_aid_len) != 0) return -1;
    if (parse_receipt_verify_key(cmd, type_opt, key_hex, pem_spec, &keyInput) != 0) return -1;
    if (parse_receipt_from_rapdu_hex(cmd, rapdu_hex, &receiptData) != 0) return -1;
    print_receipt_confirmation_data(&receiptData);

    s = GP211_validate_load_receipt(keyInput.receiptKeyPtr, keyInput.receiptKeyLength, receiptData,
                                    load_file_aid, (DWORD)load_file_aid_len,
                                    sd_aid, (DWORD)sd_aid_len,
                                    keyInput.receiptKeyType, keyInput.pemKeyFileName, keyInput.passPhrasePtr);
    if (!status_ok(s, true)) return -1;
    printf("%s: receipt verification successful\n", cmd);
    return 0;
}

static int cmd_verify_install_receipt(int argc, char **argv) {
    const char *cmd = "verify-install-receipt";
    const char *type_opt = "aes";
    const char *key_hex = NULL;
    const char *pem_spec = NULL;
    const char *load_file_hex = NULL;
    const char *aid_hex = NULL;
    const char *rapdu_hex = NULL;
    BYTE load_file_aid[16];
    size_t load_file_aid_len = sizeof(load_file_aid);
    BYTE aid[16];
    size_t aid_len = sizeof(aid);
    GP211_RECEIPT_DATA receiptData;
    RECEIPT_VERIFY_KEY_INPUT keyInput;
    OPGP_ERROR_STATUS s;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0 && i + 1 < argc) type_opt = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_hex = argv[++i];
        else if (strcmp(argv[i], "--pem") == 0 && i + 1 < argc) pem_spec = argv[++i];
        else if (strcmp(argv[i], "--load-file") == 0 && i + 1 < argc) load_file_hex = argv[++i];
        else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) aid_hex = argv[++i];
        else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", cmd, argv[i]);
            return -1;
        } else {
            if (i != argc - 1 || rapdu_hex != NULL) {
                fprintf(stderr, "%s: response APDU must be the last positional parameter\n", cmd);
                return -1;
            }
            rapdu_hex = argv[i];
        }
    }
    if (!rapdu_hex) {
        fprintf(stderr, "%s: missing <response-apdu-hex>\n", cmd);
        return -1;
    }
    if (parse_required_hex_field(cmd, "--load-file <AIDhex>", load_file_hex, load_file_aid, &load_file_aid_len) != 0) return -1;
    if (parse_required_hex_field(cmd, "--aid <AIDhex>", aid_hex, aid, &aid_len) != 0) return -1;
    if (parse_receipt_verify_key(cmd, type_opt, key_hex, pem_spec, &keyInput) != 0) return -1;
    if (parse_receipt_from_rapdu_hex(cmd, rapdu_hex, &receiptData) != 0) return -1;
    print_receipt_confirmation_data(&receiptData);

    s = GP211_validate_install_receipt(keyInput.receiptKeyPtr, keyInput.receiptKeyLength, receiptData,
                                       load_file_aid, (DWORD)load_file_aid_len,
                                       aid, (DWORD)aid_len,
                                       keyInput.receiptKeyType, keyInput.pemKeyFileName, keyInput.passPhrasePtr);
    if (!status_ok(s, true)) return -1;
    printf("%s: receipt verification successful\n", cmd);
    return 0;
}

static int cmd_verify_move_receipt(int argc, char **argv) {
    const char *cmd = "verify-move-receipt";
    const char *type_opt = "aes";
    const char *key_hex = NULL;
    const char *pem_spec = NULL;
    const char *aid_hex = NULL;
    const char *oldsd_hex = NULL;
    const char *newsd_hex = NULL;
    const char *rapdu_hex = NULL;
    BYTE aid[16];
    size_t aid_len = sizeof(aid);
    BYTE oldsd[16];
    size_t oldsd_len = sizeof(oldsd);
    BYTE newsd[16];
    size_t newsd_len = sizeof(newsd);
    GP211_RECEIPT_DATA receiptData;
    RECEIPT_VERIFY_KEY_INPUT keyInput;
    OPGP_ERROR_STATUS s;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0 && i + 1 < argc) type_opt = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_hex = argv[++i];
        else if (strcmp(argv[i], "--pem") == 0 && i + 1 < argc) pem_spec = argv[++i];
        else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) aid_hex = argv[++i];
        else if (strcmp(argv[i], "--oldsd") == 0 && i + 1 < argc) oldsd_hex = argv[++i];
        else if (strcmp(argv[i], "--newsd") == 0 && i + 1 < argc) newsd_hex = argv[++i];
        else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", cmd, argv[i]);
            return -1;
        } else {
            if (i != argc - 1 || rapdu_hex != NULL) {
                fprintf(stderr, "%s: response APDU must be the last positional parameter\n", cmd);
                return -1;
            }
            rapdu_hex = argv[i];
        }
    }
    if (!rapdu_hex) {
        fprintf(stderr, "%s: missing <response-apdu-hex>\n", cmd);
        return -1;
    }
    if (parse_required_hex_field(cmd, "--aid <AIDhex>", aid_hex, aid, &aid_len) != 0) return -1;
    if (parse_required_hex_field(cmd, "--oldsd <AIDhex>", oldsd_hex, oldsd, &oldsd_len) != 0) return -1;
    if (parse_required_hex_field(cmd, "--newsd <AIDhex>", newsd_hex, newsd, &newsd_len) != 0) return -1;
    if (parse_receipt_verify_key(cmd, type_opt, key_hex, pem_spec, &keyInput) != 0) return -1;
    if (parse_receipt_from_rapdu_hex(cmd, rapdu_hex, &receiptData) != 0) return -1;
    print_receipt_confirmation_data(&receiptData);

    s = GP211_validate_extradition_receipt(keyInput.receiptKeyPtr, keyInput.receiptKeyLength, receiptData,
                                           oldsd, (DWORD)oldsd_len,
                                           newsd, (DWORD)newsd_len,
                                           aid, (DWORD)aid_len,
                                           keyInput.receiptKeyType, keyInput.pemKeyFileName, keyInput.passPhrasePtr);
    if (!status_ok(s, true)) return -1;
    printf("%s: receipt verification successful\n", cmd);
    return 0;
}

static int cmd_verify_registry_update_receipt(int argc, char **argv) {
    const char *cmd = "verify-registry-update-receipt";
    const char *type_opt = "aes";
    const char *key_hex = NULL;
    const char *pem_spec = NULL;
    const char *aid_hex = NULL;
    const char *oldsd_hex = NULL;
    const char *newsd_hex = NULL;
    const char *priv_list = NULL;
    const char *rapdu_hex = NULL;
    BYTE aid[16];
    size_t aid_len = sizeof(aid);
    BYTE oldsd[16];
    size_t oldsd_len = sizeof(oldsd);
    BYTE newsd[16];
    size_t newsd_len = sizeof(newsd);
    DWORD privileges = 0;
    GP211_RECEIPT_DATA receiptData;
    RECEIPT_VERIFY_KEY_INPUT keyInput;
    OPGP_ERROR_STATUS s;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--type") == 0 && i + 1 < argc) type_opt = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_hex = argv[++i];
        else if (strcmp(argv[i], "--pem") == 0 && i + 1 < argc) pem_spec = argv[++i];
        else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) aid_hex = argv[++i];
        else if (strcmp(argv[i], "--oldsd") == 0 && i + 1 < argc) oldsd_hex = argv[++i];
        else if (strcmp(argv[i], "--newsd") == 0 && i + 1 < argc) newsd_hex = argv[++i];
        else if (strcmp(argv[i], "--priv") == 0 && i + 1 < argc) priv_list = argv[++i];
        else if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option %s\n", cmd, argv[i]);
            return -1;
        } else {
            if (i != argc - 1 || rapdu_hex != NULL) {
                fprintf(stderr, "%s: response APDU must be the last positional parameter\n", cmd);
                return -1;
            }
            rapdu_hex = argv[i];
        }
    }
    if (!rapdu_hex) {
        fprintf(stderr, "%s: missing <response-apdu-hex>\n", cmd);
        return -1;
    }
    if (!priv_list) {
        fprintf(stderr, "%s: missing --priv <list>\n", cmd);
        return -1;
    }
    if (parse_required_hex_field(cmd, "--aid <AIDhex>", aid_hex, aid, &aid_len) != 0) return -1;
    if (parse_required_hex_field(cmd, "--oldsd <AIDhex>", oldsd_hex, oldsd, &oldsd_len) != 0) return -1;
    if (parse_required_hex_field(cmd, "--newsd <AIDhex>", newsd_hex, newsd, &newsd_len) != 0) return -1;
    if (parse_privileges(priv_list, &privileges) != 0) return -1;
    if (parse_receipt_verify_key(cmd, type_opt, key_hex, pem_spec, &keyInput) != 0) return -1;
    if (parse_receipt_from_rapdu_hex(cmd, rapdu_hex, &receiptData) != 0) return -1;
    print_receipt_confirmation_data(&receiptData);

    s = GP211_validate_registry_update_receipt(keyInput.receiptKeyPtr, keyInput.receiptKeyLength, receiptData,
                                               oldsd, (DWORD)oldsd_len,
                                               aid, (DWORD)aid_len,
                                               newsd, (DWORD)newsd_len,
                                               privileges,
                                               NULL, 0,
                                               keyInput.receiptKeyType, keyInput.pemKeyFileName, keyInput.passPhrasePtr);
    if (!status_ok(s, true)) return -1;
    printf("%s: receipt verification successful\n", cmd);
    return 0;
}

static int cmd_put_key(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE setVer=0, idx=0, newSetVer=0;
    int kvSet=0, newKvSet=0;
    const char *type="aes"; const char *hexkey=NULL; const char *pem=NULL; char *pass=NULL; const char *eccCurve="explicit";
    for (int i=0;i<argc;i++) {
        if ((strcmp(argv[i], "--kv")==0 || strcmp(argv[i], "--key-set-version")==0) && i+1<argc) { setVer=(BYTE)parse_int(argv[++i]); kvSet=1; }
        else if ((strcmp(argv[i], "--idx")==0 || strcmp(argv[i], "--key-index")==0) && i+1<argc) idx=(BYTE)parse_int(argv[++i]);
        else if ((strcmp(argv[i], "--new-kv")==0 || strcmp(argv[i], "--new-key-set-version")==0) && i+1<argc) { newSetVer=(BYTE)parse_int(argv[++i]); newKvSet=1; }
        else if ((strcmp(argv[i], "--type")==0 || strcmp(argv[i], "--key-type")==0) && i+1<argc) type=argv[++i];
        else if (strcmp(argv[i], "--key")==0 && i+1<argc) hexkey=argv[++i];
        else if (strcmp(argv[i], "--pem")==0 && i+1<argc) { pem=argv[++i]; char *c=pem_password_separator((char *)pem); if (c){ *c='\0'; pass=c+1; } }
        else if ((strcmp(argv[i], "--ecc-curve")==0 || strcmp(argv[i], "--ecc-params")==0) && i+1<argc) eccCurve=argv[++i];
    }
    if (!kvSet) { fprintf(stderr, "put-key: missing --kv <ver>\n"); return -1; }
    if (!newKvSet) { fprintf(stderr, "put-key: missing --new-kv <ver>\n"); return -1; }
    if (strcmp(type, "rsa")==0) {
        if (!pem) { fprintf(stderr, "put-key rsa: --pem <file>[:pass] required\n"); return -1; }
        TCHAR pem_t[MAX_PATH_BUF];
        OPGP_STRING pem_opgp = NULL;
        if (to_opgp_string(pem, pem_t, ARRAY_SIZE(pem_t)) != 0) {
            fprintf(stderr, "put-key: pem path too long\n");
            return -1;
        }
        pem_opgp = pem_t;
        if (!status_ok(GP211_put_rsa_key(ctx, info, sec, setVer, idx, newSetVer, pem_opgp, pass), true)) {
            return -1;
        }
        return 0;
    }
    if (strcmp(type, "ecc")==0) {
        if (!pem) { fprintf(stderr, "put-key ecc: --pem <file>[:pass] required\n"); return -1; }
        TCHAR pem_t[MAX_PATH_BUF];
        OPGP_STRING pem_opgp = NULL;
        if (to_opgp_string(pem, pem_t, ARRAY_SIZE(pem_t)) != 0) {
            fprintf(stderr, "put-key: pem path too long\n");
            return -1;
        }
        pem_opgp = pem_t;
        if (strcmp(eccCurve, "reference") == 0 || strcmp(eccCurve, "ref") == 0 || strcmp(eccCurve, "referenced") == 0) {
            if (!status_ok(GP211_put_ecc_key_with_curve_parameter_reference(ctx, info, sec, setVer, idx, newSetVer, pem_opgp, pass), true)) {
                return -1;
            }
        } else if (strcmp(eccCurve, "explicit") == 0 || strcmp(eccCurve, "full") == 0 || strcmp(eccCurve, "params") == 0) {
            if (!status_ok(GP211_put_ecc_key(ctx, info, sec, setVer, idx, newSetVer, pem_opgp, pass), true)) {
                return -1;
            }
        } else {
            fprintf(stderr, "put-key ecc: unsupported --ecc-curve '%s' (use reference|explicit)\n", eccCurve);
            return -1;
        }
        return 0;
    }
    if (strcmp(type, "ecc-private")==0 || strcmp(type, "ecc-priv")==0) {
        if (!hexkey) { fprintf(stderr, "put-key ecc-private: --key <hex> required\n"); return -1; }
        unsigned char k[32]; size_t klen=sizeof(k);
        if (hex_to_bytes(hexkey, k, &klen)!=0 || klen!=32) {
            fprintf(stderr, "put-key ecc-private: key must be 32 bytes hex for P-256\n");
            return -1;
        }
        if (!status_ok(GP211_put_ecc_private_key_with_curve_parameter_reference(ctx, info, sec, setVer, idx, newSetVer, k, (DWORD)klen), true)) {
            return -1;
        }
        return 0;
    }
    if (strcmp(type, "aes")==0) {
        if (!hexkey) { fprintf(stderr, "put-key aes: --key <hex> required\n"); return -1; }
        unsigned char k[32]; size_t klen=sizeof(k);
        if (hex_to_bytes(hexkey, k, &klen)!=0 || (klen!=16 && klen!=24 && klen!=32)) {
            fprintf(stderr, "Invalid AES key len\n");
            return -1;
        }
        if (!status_ok(GP211_put_aes_key(ctx, info, sec, setVer, idx, newSetVer, k, (DWORD)klen), true)) {
            return -1;
        }
        return 0;
    }
    if (strcmp(type, "3des")==0) {
        if (!hexkey) { fprintf(stderr, "put-key 3des: --key <hex> required\n"); return -1; }
        unsigned char k[16]; size_t klen=sizeof(k);
        if (hex_to_bytes(hexkey, k, &klen)!=0 || klen!=16) {
            fprintf(stderr, "3DES key must be 16 hex bytes\n");
            return -1;
        }
        if (!status_ok(GP211_put_3des_key(ctx, info, sec, setVer, idx, newSetVer, k), true)) {
            return -1;
        }
        return 0;
    }
    fprintf(stderr, "put-key: unsupported --type '%s' (use 3des|aes|rsa|ecc|ecc-private). For Secure Channel keys use put-sc-keys.\n", type);
    return -1;
}

static int cmd_put_auth(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec,
        int argc, char **argv, gpshell3_output_ctx_t *out) {
    BYTE setVer=1, newSetVer=1; const char *base=NULL, *enc=NULL, *mac=NULL, *dek=NULL;
    const char *type="aes", *derive="none";
    const char *target = NULL, *destination = NULL, *configs = NULL, *restrictions = NULL;
    bool newVersionSpecified = false, versionSpecified = false;
    for (int i=0;i<argc;i++) {
        if ((strcmp(argv[i], "--kv")==0 || strcmp(argv[i], "--key-set-version")==0) && i+1<argc) {
            if (parse_byte_option(argv[++i], &setVer)) {
                gpshell3_report_error(out, "INVALID_ARGUMENT", "Key version must be between 0 and 255");
                return -1;
            }
            versionSpecified = true;
        } else if ((strcmp(argv[i], "--new-kv")==0 || strcmp(argv[i], "--new-key-set-version")==0) && i+1<argc) {
            if (parse_byte_option(argv[++i], &newSetVer)) {
                gpshell3_report_error(out, "INVALID_ARGUMENT", "New key version must be between 0 and 255");
                return -1;
            }
            newVersionSpecified = true;
        } else if (!strcmp(argv[i], "--target-scp") && i+1<argc) target = argv[++i];
        else if (!strcmp(argv[i], "--target-aid") && i+1<argc) destination = argv[++i];
        else if (!strcmp(argv[i], "--config-list") && i+1<argc) configs = argv[++i];
        else if (!strcmp(argv[i], "--key-configs") && i+1<argc) restrictions = argv[++i];
        else if (strcmp(argv[i], "--base")==0 && i+1<argc) base=argv[++i];
        else if (strcmp(argv[i], "--key")==0 && i+1<argc) base=argv[++i];
        else if (strcmp(argv[i], "--enc")==0 && i+1<argc) enc=argv[++i];
        else if (strcmp(argv[i], "--mac")==0 && i+1<argc) mac=argv[++i];
        else if (strcmp(argv[i], "--dek")==0 && i+1<argc) dek=argv[++i];
        else if ((strcmp(argv[i], "--type")==0 || strcmp(argv[i], "--key-type")==0) && i+1<argc) type=argv[++i];
        else if (strcmp(argv[i], "--derive")==0 && i+1<argc) derive=argv[++i];
        else {
            gpshell3_report_error(out, "INVALID_ARGUMENT", "Unknown or incomplete put-auth option");
            return -1;
        }
    }
    if (base && (enc || mac || dek)) {
        fprintf(stderr, "put-auth: use either --base/--key OR all of --enc/--mac/--dek\n");
        return -1;
    }
    if (!base && !(enc && mac && dek)) {
        fprintf(stderr, "put-auth: specify either --base/--key <hex> or --enc/--mac/--dek <hex>\n");
        return -1;
    }

    if (target && strcmp(target, "4") && strcmp(target, "scp04")) {
        fprintf(stderr, "put-auth: --target-scp accepts 4 for Amendment K key loading\n");
        return -1;
    }
    if (target || sec->secureChannelProtocol == GP211_SCP04) {
        BYTE aid[16], configList[3], keyConfigs[3], keys[3][32], completed = 0;
        size_t aidLen = sizeof(aid), configLen = 0, restrictionLen = 0;
        BYTE typeId = !strcmp(type, "aes") ? GP211_KEY_TYPE_AES : GP211_KEY_TYPE_SM4;
        if ((strcmp(type, "aes") && strcmp(type, "sm4")) || strcmp(derive, "none")) {
            fprintf(stderr, "SCP04 key loading requires AES or SM4 static keys\n");
            return -1;
        }
        if (destination) {
            if (hex_to_bytes(destination, aid, &aidLen) || aidLen < 5) return -1;
        } else {
            aidLen = g_selected_isd_len;
            if (aidLen < 5 || aidLen > sizeof(aid)) {
                fprintf(stderr, "put-auth: specify --target-aid for the destination SD\n");
                return -1;
            }
            memcpy(aid, g_selected_isd, aidLen);
        }
        if (configs) {
            configLen = sizeof(configList);
            if (hex_to_bytes(configs, configList, &configLen) || !configLen) return -1;
        }
        if (restrictions) {
            restrictionLen = sizeof(keyConfigs);
            if (hex_to_bytes(restrictions, keyConfigs, &restrictionLen) || !restrictionLen) return -1;
        }
        if (!newVersionSpecified && !versionSpecified) {
            fprintf(stderr, "put-auth: supply the destination key version with --new-kv\n");
            return -1;
        }
        if (versionSpecified && newVersionSpecified && setVer && setVer != newSetVer) {
            gpshell3_report_error(out, "INVALID_ARGUMENT", "SCP04 STORE DATA addresses one destination key version");
            return -1;
        }
        const char *values[] = {base ? base : enc, base ? base : mac, base ? base : dek};
        size_t keyLen = 0;
        for (size_t j = 0; j < 3; ++j) {
            size_t len = sizeof(keys[j]);
            if (hex_to_bytes(values[j], keys[j], &len) || (j && keyLen != len)) {
                OPENSSL_cleanse(keys, sizeof(keys));
                fprintf(stderr, "put-auth: invalid or unequal key lengths\n");
                return -1;
            }
            keyLen = len;
        }
        OPGP_ERROR_STATUS status = GP211_store_scp04_keys(ctx, info, sec, aid, (BYTE)aidLen,
                newVersionSpecified ? newSetVer : setVer, typeId, GP211_SCP04_DEFAULT_ACCESS, keys[0], keys[1], keys[2], (BYTE)keyLen,
                configList, (BYTE)configLen, keyConfigs, (BYTE)restrictionLen, &completed);
        OPENSSL_cleanse(keys, sizeof(keys));
        if (!status_ok(status, true)) {
            gpshell3_report_opgp_error(out, NULL, status, "%s", completed == GP211_SCP04_CONFIG_LIST_STORED ?
                    "Configuration list stored. Key storage was not confirmed." : "No SCP04 write confirmed.");
            return -1;
        }
        return 0;
    }
    if (destination || configs || restrictions) {
        fprintf(stderr, "put-auth: SCP04 provisioning options require --target-scp 4\n");
        return -1;
    }

    // Determine key type
    BYTE keyType = GP211_KEY_TYPE_AES;
    if (strcmp(type, "3des")==0) {
        keyType = GP211_KEY_TYPE_DES;
    } else if (strcmp(type, "aes")==0) {
        keyType = GP211_KEY_TYPE_AES;
    } else {
        fprintf(stderr, "put-auth: unsupported --type '%s' (use aes|3des)\n", type);
        return -1;
    }

    // Determine derivation method
    BYTE derivation = OPGP_DERIVATION_METHOD_NONE;
    if (strcmp(derive, "emv")==0) {
        derivation = OPGP_DERIVATION_METHOD_EMV_CPS11;
    } else if (strcmp(derive, "visa2")==0) {
        derivation = OPGP_DERIVATION_METHOD_VISA2;
    } else if (strcmp(derive, "none")!=0) {
        fprintf(stderr, "put-auth: unsupported --derive '%s' (use none|emv|visa2)\n", derive);
        return -1;
    }

    // Validate derivation usage
    if ((enc || mac || dek) && derivation != OPGP_DERIVATION_METHOD_NONE) {
        fprintf(stderr, "put-auth: --derive cannot be used when --enc/--mac/--dek are provided\n");
        return -1;
    }

    if (base) {
        unsigned char b[32]; size_t blen=sizeof(b);
        unsigned char master[32] = {0};
        unsigned char s_enc_key[32] = {0};
        unsigned char s_mac_key[32] = {0};
        unsigned char dek_key[32] = {0};
        BYTE *putBaseKey = NULL;
        BYTE *putSEnc = NULL;
        BYTE *putSMac = NULL;
        BYTE *putDek = NULL;
        bool requiresThreeKeys = !(sec->secureChannelProtocol == GP211_SCP02 &&
                                   (sec->secureChannelProtocolImpl & 0x01) == 0);
        if (hex_to_bytes(base, b, &blen)!=0 || (blen!=16 && blen!=24 && blen!=32)) {
            fprintf(stderr, "Invalid base key length\n");
            return -1;
        }

        // Apply key derivation if requested
        if (derivation == OPGP_DERIVATION_METHOD_EMV_CPS11) {
            memcpy(master, b, blen);
            OPGP_ERROR_STATUS s = GP211_EMV_CPS11_derive_keys(ctx, info, sec, master, s_enc_key, s_mac_key, dek_key);
            if (!status_ok(s, true)) {
                fprintf(stderr, "EMV CPS11 key derivation failed\n");
                return -1;
            }
            putSEnc = s_enc_key;
            putSMac = s_mac_key;
            putDek = dek_key;
        } else if (derivation == OPGP_DERIVATION_METHOD_VISA2) {
            if (g_selected_isd_len == 0) {
                fprintf(stderr, "VISA2 derivation requires a selected ISD AID\n");
                return -1;
            }
            memcpy(master, b, blen);
            OPGP_ERROR_STATUS s = GP211_VISA2_derive_keys(ctx, info, sec, g_selected_isd, g_selected_isd_len, master,
                                                          s_enc_key, s_mac_key, dek_key);
            if (!status_ok(s, true)) {
                fprintf(stderr, "VISA2 key derivation failed\n");
                return -1;
            }
            putSEnc = s_enc_key;
            putSMac = s_mac_key;
            putDek = dek_key;
        } else if (requiresThreeKeys) {
            // SCPs that require explicit S-ENC/S-MAC/DEK: reuse the provided single key for all three.
            memcpy(s_enc_key, b, blen);
            memcpy(s_mac_key, b, blen);
            memcpy(dek_key, b, blen);
            putSEnc = s_enc_key;
            putSMac = s_mac_key;
            putDek = dek_key;
        } else {
            // SCP02 variants that use a single base key.
            putBaseKey = b;
        }

        OPGP_ERROR_STATUS s = GP211_put_secure_channel_keys(ctx, info, sec, setVer, newSetVer,
                                                            putBaseKey, putSEnc, putSMac, putDek,
                                                            (DWORD)blen, keyType);
        if (!status_ok(s, true)) {
            return -1;
        }
        return 0;
    }
    unsigned char se[32], sm[32], dk[32]; size_t el=sizeof(se), ml=sizeof(sm), dl=sizeof(dk);
    if (hex_to_bytes(enc, se, &el)!=0 || hex_to_bytes(mac, sm, &ml)!=0 || hex_to_bytes(dek, dk, &dl)!=0) {
        fprintf(stderr, "Invalid hex for ENC/MAC/DEK\n");
        return -1;
    }
    if (!((el==ml && ml==dl) && (el==16 || el==24 || el==32))) {
        fprintf(stderr, "Keys must have equal length of 16/24/32 bytes\n");
        return -1;
    }

    OPGP_ERROR_STATUS s = GP211_put_secure_channel_keys(ctx, info, sec, setVer, newSetVer, NULL, se, sm, dk, (DWORD)el, keyType);
    if (!status_ok(s, true)) {
        return -1;
    }
    return 0;
}

static int cmd_put_dm_token(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE setVer=0, newSetVer=GP211_KEY_VERSION_TOKEN_VERIFICATION;
    const char *tokenType="rsa";
    const char *pem=NULL;
    char *pass=NULL;

    for (int i=0; i<argc; i++) {
        if ((!strcmp(argv[i], "--kv") || !strcmp(argv[i], "--key-set-version")) && i+1<argc) {
            setVer = (BYTE)parse_int(argv[++i]);
        }
        else if ((!strcmp(argv[i], "--new-kv") || !strcmp(argv[i], "--new-key-set-version")) && i+1<argc) {
            newSetVer = (BYTE)parse_int(argv[++i]);
        }
        else if (strcmp(argv[i], "--token-type")==0 && i+1<argc) {
            tokenType = argv[++i];
        }
        else if (!pem) {
            pem = argv[i];
            char *c = pem_password_separator((char *)pem);
            if (c) {
                *c = '\0';
                pass = c + 1;
            }
        }
    }

    if (!pem) {
        fprintf(stderr, "put-dm-token: missing PEM file path\n");
        return -1;
    }

    BYTE tokenKeyType;
    if (strcmp(tokenType, "rsa")==0) {
        tokenKeyType = GP211_KEY_TYPE_RSA;
    } else if (strcmp(tokenType, "ecc")==0) {
        tokenKeyType = GP211_KEY_TYPE_ECC;
    } else {
        fprintf(stderr, "put-dm-token: unsupported --token-type '%s' (use rsa|ecc)\n", tokenType);
        return -1;
    }

    TCHAR pem_t[MAX_PATH_BUF];
    if (to_opgp_string(pem, pem_t, ARRAY_SIZE(pem_t)) != 0) {
        fprintf(stderr, "put-dm-token: pem path too long\n");
        return -1;
    }

    if (!status_ok(GP211_put_delegated_management_token_keys(ctx, info, sec,
                                                              setVer, newSetVer,
                                                              pem_t, pass,
                                                              tokenKeyType), true)) {
        return -1;
    }
    return 0;
}

static int cmd_put_dm_receipt(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE setVer=0, newSetVer=(BYTE)GP211_KEY_VERSION_RECEIPT_GENERATION;
    const char *receiptType="aes";
    const char *receiptKeyHex=NULL;
    BYTE receiptKey[32];
    DWORD keyLength=0;

    for (int i=0; i<argc; i++) {
        if ((!strcmp(argv[i], "--kv") || !strcmp(argv[i], "--key-set-version")) && i+1<argc) {
            setVer = (BYTE)parse_int(argv[++i]);
        }
        else if ((!strcmp(argv[i], "--new-kv") || !strcmp(argv[i], "--new-key-set-version")) && i+1<argc) {
            newSetVer = (BYTE)parse_int(argv[++i]);
        }
        else if (strcmp(argv[i], "--receipt-type")==0 && i+1<argc) {
            receiptType = argv[++i];
        }
        else if (!receiptKeyHex) {
            receiptKeyHex = argv[i];
        }
    }

    if (!receiptKeyHex) {
        fprintf(stderr, "put-dm-receipt: missing receipt key hex\n");
        return -1;
    }

    size_t len = sizeof(receiptKey);
    if (hex_to_bytes(receiptKeyHex, receiptKey, &len) != 0) {
        fprintf(stderr, "put-dm-receipt: invalid receipt key hex\n");
        return -1;
    }
    keyLength = (DWORD)len;

    BYTE receiptKeyType = 0;
    if (strcmp(receiptType, "aes")==0) {
        receiptKeyType = 0x88; // GP211_KEY_TYPE_AES
    } else if (strcmp(receiptType, "des")==0) {
        receiptKeyType = 0x80; // GP211_KEY_TYPE_DES
    } else {
        fprintf(stderr, "put-dm-receipt: unsupported --receipt-type '%s' (use aes|des)\n", receiptType);
        return -1;
    }

    if (!status_ok(GP211_put_delegated_management_receipt_keys(ctx, info, sec,
                                                                setVer, newSetVer,
                                                                receiptKey, keyLength, receiptKeyType), true)) {
        return -1;
    }
    return 0;
}

static int cmd_put_dap_key(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE setVer = 0;
    BYTE newSetVer = (BYTE)GP211_KEY_VERSION_DAP_VERIFICATION;
    const char *keyTypeStr = "ecc";
    const char *keyValue = NULL;
    BYTE keyType = 0;
    BYTE symmetricKey[32];
    DWORD keyLength = 0;
    TCHAR pem_t[MAX_PATH_BUF];
    OPGP_STRING pem_opgp = NULL;
    char *pass = NULL;

    for (int i = 0; i < argc; i++) {
        if ((!strcmp(argv[i], "--kv") || !strcmp(argv[i], "--key-set-version")) && i + 1 < argc) {
            setVer = (BYTE)parse_int(argv[++i]);
        } else if ((!strcmp(argv[i], "--new-kv") || !strcmp(argv[i], "--new-key-set-version")) && i + 1 < argc) {
            newSetVer = (BYTE)parse_int(argv[++i]);
        } else if (strcmp(argv[i], "--key-type") == 0 && i + 1 < argc) {
            keyTypeStr = argv[++i];
        } else if (!keyValue) {
            keyValue = argv[i];
        }
    }

    if (!keyValue) {
        fprintf(stderr, "put-dap-key: missing key value (<pem-file>[:pass] or <key-hex>)\n");
        return -1;
    }

    if (strcmp(keyTypeStr, "ecc") == 0) {
        keyType = GP211_KEY_TYPE_ECC;
    } else if (strcmp(keyTypeStr, "rsa") == 0) {
        keyType = GP211_KEY_TYPE_RSA;
    } else if (strcmp(keyTypeStr, "aes") == 0) {
        keyType = GP211_KEY_TYPE_AES;
    } else if (strcmp(keyTypeStr, "3des") == 0) {
        keyType = GP211_KEY_TYPE_3DES;
    } else {
        fprintf(stderr, "put-dap-key: unsupported --key-type '%s' (use ecc|rsa|aes|3des)\n", keyTypeStr);
        return -1;
    }

    if (keyType == GP211_KEY_TYPE_ECC || keyType == GP211_KEY_TYPE_RSA) {
        const char *pem = keyValue;
        char *c = pem_password_separator((char *)pem);
        if (c) {
            *c = '\0';
            pass = c + 1;
        }

        if (to_opgp_string(pem, pem_t, ARRAY_SIZE(pem_t)) != 0) {
            fprintf(stderr, "put-dap-key: pem path too long\n");
            return -1;
        }
        pem_opgp = pem_t;
    } else {
        size_t len = sizeof(symmetricKey);
        if (hex_to_bytes(keyValue, symmetricKey, &len) != 0) {
            fprintf(stderr, "put-dap-key: invalid symmetric key hex\n");
            return -1;
        }
        if (keyType == GP211_KEY_TYPE_AES && (len != 16 && len != 24 && len != 32)) {
            fprintf(stderr, "put-dap-key: AES key must be 16, 24, or 32 bytes\n");
            return -1;
        }
        if (keyType == GP211_KEY_TYPE_3DES && len != 16) {
            fprintf(stderr, "put-dap-key: 3DES key must be 16 bytes\n");
            return -1;
        }
        keyLength = (DWORD)len;
    }

    if (!status_ok(GP211_put_dap_keys(ctx, info, sec,
                                      setVer, newSetVer,
                                      pem_opgp, pass,
                                      keyType,
                                      keyLength ? symmetricKey : NULL, keyLength), true)) {
        return -1;
    }
    return 0;
}

static int cmd_del_key(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE setVer=0; BYTE idx=0xFF; // 0xFF => delete all keys in set
    for (int i=0;i<argc;i++) {
        if ((strcmp(argv[i], "--kv")==0 || strcmp(argv[i], "--key-set-version")==0) && i+1<argc) setVer=(BYTE)parse_int(argv[++i]);
        else if ((strcmp(argv[i], "--idx")==0 || strcmp(argv[i], "--key-index")==0) && i+1<argc) idx=(BYTE)parse_int(argv[++i]);
    }
    if (!status_ok(GP211_delete_key(ctx, info, sec, setVer, idx), true)) {
        return -1;
    }
    return 0;
}

static int cmd_update_registry(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    const char *aid_hex = NULL;
    const char *sd_aid_hex = NULL;
    const char *priv_list = NULL;
    const char *token_hex = NULL;
    BYTE token[512];
    BYTE *token_ptr = NULL;
    DWORD token_len = 0;
    DWORD privileges = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--priv") == 0 || strcmp(argv[i], "--privileges") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "update-registry: --priv requires <p1,p2,...>\n");
                return -1;
            }
            priv_list = argv[++i];
        }
        else if (strcmp(argv[i], "--sd") == 0 || strcmp(argv[i], "--sd-aid") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "update-registry: --sd requires <AIDhex>\n");
                return -1;
            }
            sd_aid_hex = argv[++i];
        }
        else if (strcmp(argv[i], "--token") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "update-registry: --token requires <hex>\n");
                return -1;
            }
            token_hex = argv[++i];
        }
        else if (strcmp(argv[i], "--aid") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "update-registry: --aid requires <AIDhex>\n");
                return -1;
            }
            aid_hex = argv[++i];
        }
        else if (argv[i][0] == '-') {
            fprintf(stderr, "update-registry: unknown option %s\n", argv[i]);
            return -1;
        }
        else if (aid_hex == NULL) {
            aid_hex = argv[i];
        }
        else {
            fprintf(stderr, "update-registry: unexpected argument %s\n", argv[i]);
            return -1;
        }
    }

    if (!aid_hex) {
        fprintf(stderr, "update-registry: missing mandatory <AIDhex>\n");
        return -1;
    }

    if (!sec) {
        fprintf(stderr, "update-registry: secure channel required\n");
        return -1;
    }

    unsigned char aid[16];
    size_t aid_len = sizeof(aid);
    if (hex_to_bytes(aid_hex, aid, &aid_len) != 0) {
        fprintf(stderr, "update-registry: invalid <AIDhex> hex\n");
        return -1;
    }

    unsigned char sd_aid[16];
    size_t sd_aid_len = 0;
    if (sd_aid_hex) {
        sd_aid_len = sizeof(sd_aid);
        if (hex_to_bytes(sd_aid_hex, sd_aid, &sd_aid_len) != 0) {
            fprintf(stderr, "update-registry: invalid --sd <AIDhex> hex\n");
            return -1;
        }
    }

    if (priv_list) {
        if (parse_privileges(priv_list, &privileges) != 0) {
            fprintf(stderr, "update-registry: invalid privileges: %s\n", priv_list);
            return -1;
        }
    }

    if (token_hex) {
        size_t len = sizeof(token);
        if (hex_to_bytes(token_hex, token, &len) != 0 || len == 0) {
            fprintf(stderr, "update-registry: invalid --token hex\n");
            return -1;
        }
        token_ptr = token;
        token_len = (DWORD)len;
    }

    GP211_RECEIPT_DATA receipt;
    DWORD receiptAvailable = 0;
    OPGP_ERROR_STATUS s = GP211_install_for_registry_update(ctx, info, sec,
                                                            sd_aid_hex ? sd_aid : NULL, (DWORD)sd_aid_len,
                                                            aid, (DWORD)aid_len,
                                                            privileges,
                                                            NULL, 0, // Registry Update Parameters not supported
                                                            token_ptr, token_len,
                                                            &receipt, &receiptAvailable);

    if (!status_ok(s, true)) {
        return -1;
    }

    if (receiptAvailable) {
        print_received_receipt("Registry update", &receipt);
    }

    return 0;
}

static int compact_hex(const char *in, char *out, size_t outsz) {
    // Copy only hex digits, ignore spaces and tabs; fail on other chars
    size_t j=0;
    for (const char *p=in; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c==' ' || c=='\t') continue;
        if (!isxdigit(c)) {
            if (c==';' || c==',') break; // caller should split before calling
            return -1;
        }
        if (j+1 >= outsz) return -2;
        out[j++] = (char)toupper(c);
    }
    out[j] = '\0';
    if (j % 2 != 0) return -3;
    return 0;
}

static int is_hex_byte_token(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 2) return 0;
    for (size_t i=0;i<n;i++) if (!isxdigit((unsigned char)s[i])) return 0;
    return 1;
}

static int cmd_apdu(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv, gpshell3_output_ctx_t *out) {
    if (argc < 1) {
        if (out) gpshell3_report_error(out, "INVALID_ARGUMENT", "Missing APDU argument");
        else fprintf(stderr, "apdu: missing arguments\n");
        return -1;
    }
    int nostop = 0;
    enum { MAX_APDUS = 256 };
    char *apdus[MAX_APDUS]; int napdus=0;
    for (int i=0;i<argc;i++) {
        const char *a = argv[i];
        if (strcmp(a, "--nostop")==0 || strcmp(a, "--ignore-errors")==0) { nostop=1; continue; }
        if (strcmp(a, "--auth")==0 || strcmp(a, "--secure")==0) { /* handled in main; skip here */ continue; }
        if (strcmp(a, "--apdu")==0) { continue; }
        if (strcmp(a, "--session-id")==0 || strcmp(a, "--sessionId")==0 || strcmp(a, "--session")==0) { i++; continue; }
        // Case 1: sequence of hex byte tokens across argv -> one APDU
        if (is_hex_byte_token(a)) {
            char buf[4096]; buf[0]='\0'; size_t bl=0;
            while (i<argc && is_hex_byte_token(argv[i])) {
                const char *b = argv[i];
                size_t bn = strlen(b);
                if (bl + bn >= sizeof(buf)-1) {
                    if (out) gpshell3_report_error(out, "INVALID_ARGUMENT", "APDU too long");
                    else fprintf(stderr, "APDU too long\n");
                    return -1;
                }
                for (size_t t=0;t<bn;t++) buf[bl++] = (char)toupper((unsigned char)b[t]);
                i++;
            }
            i--; // compensate last increment in while
            buf[bl]='\0';
            if (napdus < MAX_APDUS) apdus[napdus++] = strdup(buf);
            continue;
        }
        // Case 2: split by ';' or ',' within the same argument
        char *dup = strdup(a);
        if (!dup) {
            if (out) gpshell3_report_error(out, "INTERNAL_ERROR", "Out of memory");
            else fprintf(stderr, "oom\n");
            return -1;
        }
        char *save=NULL; char *tok = strtok_r(dup, ";,", &save);
        while (tok) {
            if (napdus < MAX_APDUS) {
                apdus[napdus++] = strdup(tok);
            }
            tok = strtok_r(NULL, ";,", &save);
        }
        free(dup);
        if (napdus >= MAX_APDUS) break;
    }
    if (napdus == 0) {
        if (out) gpshell3_report_error(out, "INVALID_ARGUMENT", "No APDUs provided");
        else fprintf(stderr, "apdu: no APDUs provided\n");
        return -1;
    }

    int rc = 0;
    cJSON *responses_arr = (out && out->mode == OUTPUT_FORMAT_JSON && napdus > 1) ? cJSON_CreateArray() : NULL;

    for (int k=0;k<napdus;k++) {
        char hexbuf[4096];
        if (compact_hex(apdus[k], hexbuf, sizeof(hexbuf)) != 0) {
            if (out) {
                if (napdus == 1) gpshell3_report_error(out, "INVALID_ARGUMENT", "Invalid hex in APDU: %s", apdus[k]);
                else gpshell3_report_error(out, "INVALID_ARGUMENT", "Invalid hex in APDU %d: %s", k+1, apdus[k]);
            } else {
                fprintf(stderr, "Invalid hex in APDU %d\n", k+1);
            }
            rc = -1; if (!nostop) { break; } else { continue; }
        }
        unsigned char capdu[APDU_COMMAND_LEN]; size_t clen=sizeof(capdu);
        if (hex_to_bytes(hexbuf, capdu, &clen)!=0) {
            if (out) {
                if (napdus == 1) gpshell3_report_error(out, "INVALID_ARGUMENT", "Invalid hex length in APDU: %s", apdus[k]);
                else gpshell3_report_error(out, "INVALID_ARGUMENT", "Invalid hex length in APDU %d: %s", k+1, apdus[k]);
            } else {
                fprintf(stderr, "Invalid hex length in APDU %d\n", k+1);
            }
            rc = -1; if (!nostop) { break; } else { continue; }
        }
        unsigned char rapdu[APDU_RESPONSE_LEN]; DWORD rlen=sizeof(rapdu);
        OPGP_ERROR_STATUS s = GP211_send_APDU(ctx, info, sec, capdu, (DWORD)clen, rapdu, &rlen);
        if (!status_ok(s, true)) {
            if (out) gpshell3_report_opgp_error(out, NULL, s, "APDU %d send failed", k+1);
            else _ftprintf(stderr, _T("APDU %d send failed: 0x%08X (%s)\n"), k+1, (unsigned int)s.errorCode, s.errorMessage);
            rc = -1; if (!nostop) { break; } else { continue; }
        }

        char full_resp[APDU_RESPONSE_LEN * 2 + 1];
        inspect_bytes_to_hex(rapdu, rlen, full_resp, sizeof(full_resp));

        char sw_str[5] = { 0 };
        char data_str[APDU_RESPONSE_LEN * 2 + 1] = { 0 };
        if (rlen >= 2) {
            snprintf(sw_str, sizeof(sw_str), "%02X%02X", rapdu[rlen-2], rapdu[rlen-1]);
            inspect_bytes_to_hex(rapdu, rlen - 2, data_str, sizeof(data_str));
        }

        if (out && out->mode == OUTPUT_FORMAT_JSON) {
            if (napdus == 1) {
                gpshell3_output_add_string(out, "response", full_resp);
                if (sw_str[0]) gpshell3_output_add_string(out, "statusWord", sw_str);
                gpshell3_output_add_string(out, "data", data_str);
            } else if (responses_arr) {
                cJSON *resp_item = cJSON_CreateObject();
                cJSON_AddStringToObject(resp_item, "response", full_resp);
                if (sw_str[0]) cJSON_AddStringToObject(resp_item, "statusWord", sw_str);
                cJSON_AddStringToObject(resp_item, "data", data_str);
                cJSON_AddItemToArray(responses_arr, resp_item);

                if (k == napdus - 1) {
                    gpshell3_output_add_string(out, "response", full_resp);
                    if (sw_str[0]) gpshell3_output_add_string(out, "statusWord", sw_str);
                    gpshell3_output_add_string(out, "data", data_str);
                }
            }
        } else {
            print_hex(rapdu, rlen); printf("\n");
        }
    }

    if (responses_arr) {
        gpshell3_output_add_array(out, "responses", responses_arr);
    }

    for (int k=0;k<napdus;k++) free(apdus[k]);
    return rc;
}

static int cmd_hash(int argc, char **argv, gpshell3_output_ctx_t *out) {
    const char *hash_alg = "sha256"; // default
    int ai = 0;
    for (; ai < argc; ++ai) {
        if (strcmp(argv[ai], "--sha1") == 0) { hash_alg = "sha1"; }
        else if (strcmp(argv[ai], "--sha256") == 0 || strcmp(argv[ai], "--sha2-256") == 0) { hash_alg = "sha256"; }
        else if (strcmp(argv[ai], "--sha384") == 0 || strcmp(argv[ai], "--sha2-384") == 0) { hash_alg = "sha384"; }
        else if (strcmp(argv[ai], "--sha512") == 0 || strcmp(argv[ai], "--sha2-512") == 0) { hash_alg = "sha512"; }
        else if (strcmp(argv[ai], "--sm3") == 0) { hash_alg = "sm3"; }
        else break;
    }
    if (ai >= argc) {
        if (out) gpshell3_report_error(out, "MISSING_ARGUMENT", "Missing CAP file argument for hash");
        else fprintf(stderr, "hash: missing <cap-file>\n");
        return -1;
    }
    const char *cap = argv[ai++];
    TCHAR cap_t[MAX_PATH_BUF];
    OPGP_STRING cap_opgp = NULL;
    if (to_opgp_string(cap, cap_t, ARRAY_SIZE(cap_t)) != 0) {
        if (out) gpshell3_report_error(out, "INVALID_ARGUMENT", "CAP file path too long");
        else fprintf(stderr, "hash: cap file path too long\n");
        return -1;
    }
    cap_opgp = cap_t;

    BYTE hashType = GP211_HASH_SHA256;
    DWORD hash_len = 32;
    if (strcmp(hash_alg, "sha1") == 0) { hashType = GP211_HASH_SHA1; hash_len = 20; }
    else if (strcmp(hash_alg, "sha256") == 0) { hashType = GP211_HASH_SHA256; hash_len = 32; }
    else if (strcmp(hash_alg, "sha384") == 0) { hashType = GP211_HASH_SHA384; hash_len = 48; }
    else if (strcmp(hash_alg, "sha512") == 0) { hashType = GP211_HASH_SHA512; hash_len = 64; }
    else if (strcmp(hash_alg, "sm3") == 0) { hashType = GP211_HASH_SM3; hash_len = 32; }

    BYTE hash[64]; memset(hash, 0, sizeof(hash));
    OPGP_ERROR_STATUS s = GP211_calculate_load_file_data_block_hash(cap_opgp, hash, hash_len, hashType);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "calculate load file data block hash failed");
        else fprintf(stderr, "hash failed\n");
        return -1;
    }
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        char hhex[130];
        inspect_bytes_to_hex(hash, hash_len, hhex, sizeof(hhex));
        gpshell3_output_add_string(out, "hash", hhex);
        gpshell3_output_add_string(out, "algorithm", hash_alg);
        return 0;
    }
    print_hex(hash, hash_len); printf("\n");
    return 0;
}
static int cmd_sign_dap(const char *dap_type, int argc, char **argv) {
    // Parse optional flags
    const char *output_file = NULL;
    int ai = 0;
    while (ai < argc && argv[ai][0] == '-') {
        if (strcmp(argv[ai], "--output") == 0 && ai+1 < argc) { output_file = argv[++ai]; ai++; }
        else break;
    }

    if (strcmp(dap_type, "rsa") == 0) {
        if (argc - ai < 2) { fprintf(stderr, "sign-dap rsa [--output <file>] <hash-hex> <pem>[:pass]\n"); return -1; }
        const char *hash_hex = argv[ai++]; const char *pem = argv[ai++];
        unsigned char hash[64]; size_t hashlen=sizeof(hash);
        unsigned char signature[512]; DWORD signatureLen = sizeof(signature);
        if (hex_to_bytes(hash_hex, hash, &hashlen)!=0) { fprintf(stderr, "Invalid hash hex\n"); return -1; }
        char pemcopy[512]; strncpy(pemcopy, pem, sizeof(pemcopy)-1); pemcopy[sizeof(pemcopy)-1]='\0'; char *pass=""; char *c=pem_password_separator(pemcopy); if (c){*c='\0'; pass=c+1;}
        TCHAR pem_t[MAX_PATH_BUF];
        OPGP_STRING pem_opgp = NULL;
        if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
            fprintf(stderr, "sign-dap: pem path too long\n");
            return -1;
        }
        pem_opgp = pem_t;
        if (!status_ok(GP211_calculate_rsa_schemeX_DAP(hash, (DWORD)hashlen, pem_opgp, pass, signature, &signatureLen), false)) { fprintf(stderr, "calc rsa DAP failed\n"); return -1; }

        if (output_file) {
            FILE *f = fopen(output_file, "wb");
            if (!f) { fprintf(stderr, "Failed to open output file: %s\n", output_file); return -1; }
            fwrite(signature, 1, signatureLen, f);
            fclose(f);
        } else {
            print_hex(signature, signatureLen); printf("\n");
        }
        return 0;
    } else if (strcmp(dap_type, "ecc") == 0) {
        if (argc - ai < 2) { fprintf(stderr, "sign-dap ecc [--output <file>] <hash-hex> <pem>[:pass]\n"); return -1; }
        const char *hash_hex = argv[ai++]; const char *pem = argv[ai++];
        unsigned char hash[64]; size_t hashlen=sizeof(hash);
        unsigned char signature[512]; DWORD signatureLen = sizeof(signature);
        if (hex_to_bytes(hash_hex, hash, &hashlen)!=0) { fprintf(stderr, "Invalid hash hex\n"); return -1; }
        char pemcopy[512]; strncpy(pemcopy, pem, sizeof(pemcopy)-1); pemcopy[sizeof(pemcopy)-1]='\0'; char *pass=""; char *c=pem_password_separator(pemcopy); if (c){*c='\0'; pass=c+1;}
        TCHAR pem_t[MAX_PATH_BUF];
        OPGP_STRING pem_opgp = NULL;
        if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
            fprintf(stderr, "sign-dap: pem path too long\n");
            return -1;
        }
        pem_opgp = pem_t;
        if (!status_ok(GP211_calculate_ecc_DAP(hash, (DWORD)hashlen, pem_opgp, pass, signature, &signatureLen), false)) { fprintf(stderr, "calc ecc DAP failed\n"); return -1; }

        if (output_file) {
            FILE *f = fopen(output_file, "wb");
            if (!f) { fprintf(stderr, "Failed to open output file: %s\n", output_file); return -1; }
            fwrite(signature, 1, signatureLen, f);
            fclose(f);
        } else {
            print_hex(signature, signatureLen); printf("\n");
        }
        return 0;
    } else {
        if (argc - ai < 2) { fprintf(stderr, "sign-dap aes [--output <file>] <hash-hex> <hexkey>\n"); return -1; }
        const char *hash_hex = argv[ai++]; const char *hexkey = argv[ai++];
        unsigned char hash[64]; size_t hashlen=sizeof(hash);
        unsigned char signature[64]; DWORD signatureLen = sizeof(signature);
        if (hex_to_bytes(hash_hex, hash, &hashlen)!=0) { fprintf(stderr, "Invalid hash hex\n"); return -1; }
        unsigned char key[32]; size_t klen=sizeof(key); if (hex_to_bytes(hexkey, key, &klen)!=0) { fprintf(stderr, "Invalid hexkey\n"); return -1; }
        // Determine SCP based on hash length
        BYTE scp = (hashlen > 20) ? GP211_SCP03 : GP211_SCP02;
        if (!status_ok(GP211_calculate_DAP(hash, (BYTE)hashlen, key, (DWORD)klen, signature, &signatureLen, scp), false)) { fprintf(stderr, "calc aes DAP failed\n"); return -1; }

        if (output_file) {
            FILE *f = fopen(output_file, "wb");
            if (!f) { fprintf(stderr, "Failed to open output file: %s\n", output_file); return -1; }
            fwrite(signature, 1, signatureLen, f);
            fclose(f);
        } else {
            print_hex(signature, signatureLen); printf("\n");
        }
        return 0;
    }
}

static int write_hex_or_binary_output(const BYTE *data, DWORD dataLength, const char *outputFile) {
    if (outputFile != NULL) {
        FILE *f = fopen(outputFile, "wb");
        if (f == NULL) {
            fprintf(stderr, "Failed to open output file: %s\n", outputFile);
            return -1;
        }
        if (fwrite(data, 1, dataLength, f) != dataLength) {
            fprintf(stderr, "Failed to write output file: %s\n", outputFile);
            fclose(f);
            return -1;
        }
        fclose(f);
        return 0;
    }
    print_hex(data, dataLength);
    printf("\n");
    return 0;
}

static int cmd_sign_load_token(int argc, char **argv) {
    const char *output_file = NULL;
    DWORD v_data_limit = 0;
    DWORD nv_data_limit = 0;
    int ai = 0;

    while (ai < argc && argv[ai][0] == '-') {
        if (strcmp(argv[ai], "--output") == 0 && ai + 1 < argc) {
            output_file = argv[++ai];
        } else if (strcmp(argv[ai], "--v-data-limit") == 0 && ai + 1 < argc) {
            v_data_limit = (DWORD)parse_int(argv[++ai]);
        } else if (strcmp(argv[ai], "--nv-data-limit") == 0 && ai + 1 < argc) {
            nv_data_limit = (DWORD)parse_int(argv[++ai]);
        } else {
            break;
        }
        ai++;
    }

    if (argc - ai < 4) {
        fprintf(stderr, "sign-load-token [--output <file>] [--v-data-limit <n>] [--nv-data-limit <n>] <cap-file> <sd-aidhex> <hash-hex> <pem>[:pass]\n");
        return -1;
    }

    const char *cap_file = argv[ai++];
    const char *sd_hex = argv[ai++];
    const char *hash_hex = argv[ai++];
    const char *pem_arg = argv[ai++];

    if (ai != argc) {
        fprintf(stderr, "sign-load-token: unexpected argument %s\n", argv[ai]);
        return -1;
    }

    TCHAR capfile_t[MAX_PATH_BUF];
    OPGP_STRING capfile_opgp = NULL;
    OPGP_LOAD_FILE_PARAMETERS lfp;
    memset(&lfp, 0, sizeof(lfp));
    if (to_opgp_string(cap_file, capfile_t, ARRAY_SIZE(capfile_t)) != 0) {
        fprintf(stderr, "sign-load-token: cap file path too long\n");
        return -1;
    }
    capfile_opgp = capfile_t;
    if (!status_ok(OPGP_read_executable_load_file_parameters(capfile_opgp, &lfp), false)) {
        fprintf(stderr, "sign-load-token: failed to read CAP load file parameters\n");
        return -1;
    }

    BYTE sd_aid[16];
    size_t sd_aid_len = sizeof(sd_aid);
    if (hex_to_bytes(sd_hex, sd_aid, &sd_aid_len) != 0) {
        fprintf(stderr, "sign-load-token: invalid <sd-aidhex>\n");
        return -1;
    }

    BYTE hash[64];
    size_t hash_len = sizeof(hash);
    if (hex_to_bytes(hash_hex, hash, &hash_len) != 0 || hash_len == 0) {
        fprintf(stderr, "sign-load-token: invalid <hash-hex>\n");
        return -1;
    }

    char pemcopy[MAX_PATH_BUF];
    char *pass = "";
    char *sep;
    TCHAR pem_t[MAX_PATH_BUF];
    OPGP_STRING pem_opgp = NULL;
    strncpy(pemcopy, pem_arg, sizeof(pemcopy) - 1);
    pemcopy[sizeof(pemcopy) - 1] = '\0';
    sep = pem_password_separator(pemcopy);
    if (sep != NULL) {
        *sep = '\0';
        pass = sep + 1;
    }
    if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
        fprintf(stderr, "sign-load-token: pem path too long\n");
        return -1;
    }
    pem_opgp = pem_t;

    BYTE token[512];
    DWORD token_len = sizeof(token);
    if (!status_ok(GP211_calculate_load_token(lfp.loadFileAID.AID, lfp.loadFileAID.AIDLength,
                                              sd_aid, (DWORD)sd_aid_len,
                                              hash, (DWORD)hash_len,
                                              lfp.loadFileSize, v_data_limit, nv_data_limit,
                                              token, &token_len,
                                              pem_opgp, pass), false)) {
        fprintf(stderr, "sign-load-token failed\n");
        return -1;
    }

    return write_hex_or_binary_output(token, token_len, output_file);
}

static int cmd_gp211_calculate_install_token(int argc, char **argv) {
    const char *output_file = NULL;
    BYTE p1 = 0x0C;
    DWORD privileges = 0;
    DWORD v_data_limit = 0;
    DWORD nv_data_limit = 0;
    const char *params_hex = NULL;
    const char *sd_params_hex = NULL;
    const char *uicc_params_hex = NULL;
    const char *sim_params_hex = NULL;
    int ai = 0;

    while (ai < argc && argv[ai][0] == '-') {
        if (strcmp(argv[ai], "--output") == 0 && ai + 1 < argc) {
            output_file = argv[++ai];
        } else if (strcmp(argv[ai], "--p1") == 0 && ai + 1 < argc) {
            p1 = (BYTE)parse_int(argv[++ai]);
        } else if (strcmp(argv[ai], "--priv") == 0 && ai + 1 < argc) {
            privileges = (DWORD)strtoul(argv[++ai], NULL, 0);
            if (privileges < 0x100) {
                privileges <<= 16;
            }
        } else if (strcmp(argv[ai], "--v-data-limit") == 0 && ai + 1 < argc) {
            v_data_limit = (DWORD)parse_int(argv[++ai]);
        } else if (strcmp(argv[ai], "--nv-data-limit") == 0 && ai + 1 < argc) {
            nv_data_limit = (DWORD)parse_int(argv[++ai]);
        } else if (strcmp(argv[ai], "--params") == 0 && ai + 1 < argc) {
            params_hex = argv[++ai];
        } else if (strcmp(argv[ai], "--sd-params") == 0 && ai + 1 < argc) {
            sd_params_hex = argv[++ai];
        } else if (strcmp(argv[ai], "--uicc-params") == 0 && ai + 1 < argc) {
            uicc_params_hex = argv[++ai];
        } else if (strcmp(argv[ai], "--sim-params") == 0 && ai + 1 < argc) {
            sim_params_hex = argv[++ai];
        } else {
            break;
        }
        ai++;
    }

    if (argc - ai < 4) {
        fprintf(stderr, "sign-install-token [--output <file>] [--p1 <n>] [--priv <n>] [--v-data-limit <n>] [--nv-data-limit <n>] [--params <hex>] [--sd-params <hex>] [--uicc-params <hex>] [--sim-params <hex>] <load-file-aidhex> <module-aidhex> <app-aidhex> <pem>[:pass]\n");
        return -1;
    }

    const char *load_file_hex = argv[ai++];
    const char *module_hex = argv[ai++];
    const char *app_hex = argv[ai++];
    const char *pem_arg = argv[ai++];
    if (ai != argc) {
        fprintf(stderr, "sign-install-token: unexpected argument %s\n", argv[ai]);
        return -1;
    }

    BYTE load_file_aid[16];
    size_t load_file_aid_len = sizeof(load_file_aid);
    BYTE module_aid[16];
    size_t module_aid_len = sizeof(module_aid);
    BYTE app_aid[16];
    size_t app_aid_len = sizeof(app_aid);

    if (hex_to_bytes(load_file_hex, load_file_aid, &load_file_aid_len) != 0) {
        fprintf(stderr, "sign-install-token: invalid <load-file-aidhex>\n");
        return -1;
    }
    if (hex_to_bytes(module_hex, module_aid, &module_aid_len) != 0) {
        fprintf(stderr, "sign-install-token: invalid <module-aidhex>\n");
        return -1;
    }
    if (hex_to_bytes(app_hex, app_aid, &app_aid_len) != 0) {
        fprintf(stderr, "sign-install-token: invalid <app-aidhex>\n");
        return -1;
    }

    BYTE params[512];
    size_t params_len = 0;
    BYTE sd_params[512];
    size_t sd_params_len = 0;
    BYTE uicc_params[512];
    size_t uicc_params_len = 0;
    BYTE sim_params[512];
    size_t sim_params_len = 0;

    if (params_hex != NULL) {
        params_len = sizeof(params);
        if (hex_to_bytes(params_hex, params, &params_len) != 0) {
            fprintf(stderr, "sign-install-token: invalid --params\n");
            return -1;
        }
    }
    if (sd_params_hex != NULL) {
        sd_params_len = sizeof(sd_params);
        if (hex_to_bytes(sd_params_hex, sd_params, &sd_params_len) != 0) {
            fprintf(stderr, "sign-install-token: invalid --sd-params\n");
            return -1;
        }
    }
    if (uicc_params_hex != NULL) {
        uicc_params_len = sizeof(uicc_params);
        if (hex_to_bytes(uicc_params_hex, uicc_params, &uicc_params_len) != 0) {
            fprintf(stderr, "sign-install-token: invalid --uicc-params\n");
            return -1;
        }
    }
    if (sim_params_hex != NULL) {
        sim_params_len = sizeof(sim_params);
        if (hex_to_bytes(sim_params_hex, sim_params, &sim_params_len) != 0) {
            fprintf(stderr, "sign-install-token: invalid --sim-params\n");
            return -1;
        }
    }

    char pemcopy[MAX_PATH_BUF];
    char *pass = "";
    char *sep;
    TCHAR pem_t[MAX_PATH_BUF];
    OPGP_STRING pem_opgp = NULL;
    strncpy(pemcopy, pem_arg, sizeof(pemcopy) - 1);
    pemcopy[sizeof(pemcopy) - 1] = '\0';
    sep = pem_password_separator(pemcopy);
    if (sep != NULL) {
        *sep = '\0';
        pass = sep + 1;
    }
    if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
        fprintf(stderr, "sign-install-token: pem path too long\n");
        return -1;
    }
    pem_opgp = pem_t;

    BYTE token[512];
    DWORD token_len = sizeof(token);
    if (!status_ok(GP211_calculate_install_token(p1,
                                                 load_file_aid, (DWORD)load_file_aid_len,
                                                 module_aid, (DWORD)module_aid_len,
                                                 app_aid, (DWORD)app_aid_len,
                                                 privileges, v_data_limit, nv_data_limit,
                                                 params_len ? params : NULL, (DWORD)params_len,
                                                 sd_params_len ? sd_params : NULL, (DWORD)sd_params_len,
                                                 uicc_params_len ? uicc_params : NULL, (DWORD)uicc_params_len,
                                                 sim_params_len ? sim_params : NULL, (DWORD)sim_params_len,
                                                 token, &token_len,
                                                 pem_opgp, pass), false)) {
        fprintf(stderr, "sign-install-token failed\n");
        return -1;
    }

    return write_hex_or_binary_output(token, token_len, output_file);
}

static int cmd_gp211_calculate_extradition_token(int argc, char **argv) {
    const char *output_file = NULL;
    int ai = 0;
    while (ai < argc && argv[ai][0] == '-') {
        if (strcmp(argv[ai], "--output") == 0 && ai + 1 < argc) {
            output_file = argv[++ai];
        } else {
            break;
        }
        ai++;
    }

    if (argc - ai < 3) {
        fprintf(stderr, "sign-extradition-token [--output <file>] <sd-aidhex> <app-aidhex> <pem>[:pass]\n");
        return -1;
    }

    const char *sd_hex = argv[ai++];
    const char *app_hex = argv[ai++];
    const char *pem_arg = argv[ai++];
    if (ai != argc) {
        fprintf(stderr, "sign-extradition-token: unexpected argument %s\n", argv[ai]);
        return -1;
    }

    BYTE sd_aid[16];
    size_t sd_aid_len = sizeof(sd_aid);
    BYTE app_aid[16];
    size_t app_aid_len = sizeof(app_aid);
    if (hex_to_bytes(sd_hex, sd_aid, &sd_aid_len) != 0) {
        fprintf(stderr, "sign-extradition-token: invalid <sd-aidhex>\n");
        return -1;
    }
    if (hex_to_bytes(app_hex, app_aid, &app_aid_len) != 0) {
        fprintf(stderr, "sign-extradition-token: invalid <app-aidhex>\n");
        return -1;
    }

    char pemcopy[MAX_PATH_BUF];
    char *pass = "";
    char *sep;
    TCHAR pem_t[MAX_PATH_BUF];
    OPGP_STRING pem_opgp = NULL;
    strncpy(pemcopy, pem_arg, sizeof(pemcopy) - 1);
    pemcopy[sizeof(pemcopy) - 1] = '\0';
    sep = pem_password_separator(pemcopy);
    if (sep != NULL) {
        *sep = '\0';
        pass = sep + 1;
    }
    if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
        fprintf(stderr, "sign-extradition-token: pem path too long\n");
        return -1;
    }
    pem_opgp = pem_t;

    BYTE token[512];
    DWORD token_len = sizeof(token);
    if (!status_ok(GP211_calculate_extradition_token(sd_aid, (DWORD)sd_aid_len,
                                                     app_aid, (DWORD)app_aid_len,
                                                     token, &token_len,
                                                     pem_opgp, pass), false)) {
        fprintf(stderr, "sign-extradition-token failed\n");
        return -1;
    }
    return write_hex_or_binary_output(token, token_len, output_file);
}

static int cmd_gp211_calculate_update_registry_token(int argc, char **argv) {
    const char *output_file = NULL;
    DWORD privileges = 0;
    const char *registry_params_hex = NULL;
    int ai = 0;

    while (ai < argc && argv[ai][0] == '-') {
        if (strcmp(argv[ai], "--output") == 0 && ai + 1 < argc) {
            output_file = argv[++ai];
        } else if (strcmp(argv[ai], "--priv") == 0 && ai + 1 < argc) {
            privileges = (DWORD)strtoul(argv[++ai], NULL, 0);
            if (privileges < 0x100) {
                privileges <<= 16;
            }
        } else if (strcmp(argv[ai], "--registry-params") == 0 && ai + 1 < argc) {
            registry_params_hex = argv[++ai];
        } else {
            break;
        }
        ai++;
    }

    if (argc - ai < 3) {
        fprintf(stderr, "sign-update-registry-token [--output <file>] [--priv <n>] [--registry-params <hex>] <sd-aidhex> <app-aidhex> <pem>[:pass]\n");
        return -1;
    }

    const char *sd_hex = argv[ai++];
    const char *app_hex = argv[ai++];
    const char *pem_arg = argv[ai++];
    if (ai != argc) {
        fprintf(stderr, "sign-update-registry-token: unexpected argument %s\n", argv[ai]);
        return -1;
    }

    BYTE sd_aid[16];
    size_t sd_aid_len = sizeof(sd_aid);
    BYTE app_aid[16];
    size_t app_aid_len = sizeof(app_aid);
    if (hex_to_bytes(sd_hex, sd_aid, &sd_aid_len) != 0) {
        fprintf(stderr, "sign-update-registry-token: invalid <sd-aidhex>\n");
        return -1;
    }
    if (hex_to_bytes(app_hex, app_aid, &app_aid_len) != 0) {
        fprintf(stderr, "sign-update-registry-token: invalid <app-aidhex>\n");
        return -1;
    }

    BYTE registry_params[512];
    size_t registry_params_len = 0;
    if (registry_params_hex != NULL) {
        registry_params_len = sizeof(registry_params);
        if (hex_to_bytes(registry_params_hex, registry_params, &registry_params_len) != 0) {
            fprintf(stderr, "sign-update-registry-token: invalid --registry-params\n");
            return -1;
        }
    }

    char pemcopy[MAX_PATH_BUF];
    char *pass = "";
    char *sep;
    TCHAR pem_t[MAX_PATH_BUF];
    OPGP_STRING pem_opgp = NULL;
    strncpy(pemcopy, pem_arg, sizeof(pemcopy) - 1);
    pemcopy[sizeof(pemcopy) - 1] = '\0';
    sep = pem_password_separator(pemcopy);
    if (sep != NULL) {
        *sep = '\0';
        pass = sep + 1;
    }
    if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
        fprintf(stderr, "sign-update-registry-token: pem path too long\n");
        return -1;
    }
    pem_opgp = pem_t;

    BYTE token[512];
    DWORD token_len = sizeof(token);
    if (!status_ok(GP211_calculate_update_registry_token(sd_aid, (DWORD)sd_aid_len,
                                                         app_aid, (DWORD)app_aid_len,
                                                         privileges,
                                                         registry_params_len ? registry_params : NULL,
                                                         (DWORD)registry_params_len,
                                                         token, &token_len,
                                                         pem_opgp, pass), false)) {
        fprintf(stderr, "sign-update-registry-token failed\n");
        return -1;
    }
    return write_hex_or_binary_output(token, token_len, output_file);
}

static int cmd_gp211_calculate_delete_token(int argc, char **argv) {
    const char *output_file = NULL;
    int ai = 0;
    while (ai < argc && argv[ai][0] == '-') {
        if (strcmp(argv[ai], "--output") == 0 && ai + 1 < argc) {
            output_file = argv[++ai];
        } else {
            break;
        }
        ai++;
    }

    if (argc - ai < 2) {
        fprintf(stderr, "sign-delete-token [--output <file>] <aidhex> <pem>[:pass]\n");
        return -1;
    }

    const char *aid_hex = argv[ai++];
    const char *pem_arg = argv[ai++];
    if (ai != argc) {
        fprintf(stderr, "sign-delete-token: unexpected argument %s\n", argv[ai]);
        return -1;
    }

    BYTE aid[16];
    size_t aid_len = sizeof(aid);
    if (hex_to_bytes(aid_hex, aid, &aid_len) != 0) {
        fprintf(stderr, "sign-delete-token: invalid <aidhex>\n");
        return -1;
    }

    char pemcopy[MAX_PATH_BUF];
    char *pass = "";
    char *sep;
    TCHAR pem_t[MAX_PATH_BUF];
    OPGP_STRING pem_opgp = NULL;
    strncpy(pemcopy, pem_arg, sizeof(pemcopy) - 1);
    pemcopy[sizeof(pemcopy) - 1] = '\0';
    sep = pem_password_separator(pemcopy);
    if (sep != NULL) {
        *sep = '\0';
        pass = sep + 1;
    }
    if (to_opgp_string(pemcopy, pem_t, ARRAY_SIZE(pem_t)) != 0) {
        fprintf(stderr, "sign-delete-token: pem path too long\n");
        return -1;
    }
    pem_opgp = pem_t;

    BYTE token[512];
    DWORD token_len = sizeof(token);
    if (!status_ok(GP211_calculate_delete_token(aid, (DWORD)aid_len,
                                                token, &token_len,
                                                pem_opgp, pass), false)) {
        fprintf(stderr, "sign-delete-token failed\n");
        return -1;
    }
    return write_hex_or_binary_output(token, token_len, output_file);
}

static int cmd_status(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    if (argc < 1) { fprintf(stderr, "status: missing element type (isd|sd|app|sd-app)\n"); return -1; }

    const char *element_type = argv[0];
    const char *lc_state = NULL;
    const char *aid_hex = NULL;

    int ai = 1;
    for (; ai < argc; ++ai) {
        if (strcmp(argv[ai], "--lc") == 0 && ai+1 < argc) {
            lc_state = argv[++ai];
        } else {
            aid_hex = argv[ai];
            break;
        }
    }

    if (!aid_hex) { fprintf(stderr, "status: missing <AIDhex>\n"); return -1; }

    // Parse AID
    unsigned char aid[16]; size_t aidlen = sizeof(aid);
    if (hex_to_bytes(aid_hex, aid, &aidlen) != 0) {
        fprintf(stderr, "Invalid AID hex\n");
        return -1;
    }

    // Determine status type and lifecycle state
    BYTE statusType = 0;
    BYTE lifeCycleState = 0;

    if (strcmp(element_type, "isd") == 0) {
        statusType = GP211_STATUS_TYPE_ISSUER_SECURITY_DOMAIN;

        if (!lc_state) {
            fprintf(stderr, "status isd: --lc <state> required (locked|terminated)\n");
            return -1;
        }

        if (strcmp(lc_state, "locked") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_CARD_LOCKED;
        } else if (strcmp(lc_state, "terminated") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_CARD_TERMINATED;

            // Display prominent warning for terminated state
            fprintf(stderr, "\n");
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, "                              *** WARNING ***\n");
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, "You are about to TERMINATE the Issuer Security Domain!\n");
            fprintf(stderr, "\n");
            fprintf(stderr, "THIS ACTION CANNOT BE UNDONE!\n");
            fprintf(stderr, "The card will be PERMANENTLY TERMINATED and UNUSABLE after this operation.\n");
            fprintf(stderr, "\n");
            fprintf(stderr, "To confirm, please enter the AID again: ");
            fprintf(stderr, "\n> ");

            char confirm[64];
            if (fgets(confirm, sizeof(confirm), stdin)) {
                // Remove trailing newline
                size_t len = strlen(confirm);
                if (len > 0 && confirm[len-1] == '\n') confirm[len-1] = '\0';

                if (strcmp(confirm, aid_hex) != 0) {
                    fprintf(stderr, "AID does not match. Operation cancelled.\n");
                    return 0;
                }
            } else {
                fprintf(stderr, "Failed to read confirmation. Operation cancelled.\n");
                return 0;
            }
            fprintf(stderr, "================================================================================\n");
            fprintf(stderr, "\n");
        } else {
            fprintf(stderr, "status isd: invalid lifecycle state '%s' (use: locked|terminated)\n", lc_state);
            return -1;
        }
    } else if (strcmp(element_type, "sd") == 0) {
        statusType = GP211_STATUS_TYPE_APPLICATIONS;

        if (!lc_state) {
            fprintf(stderr, "status sd: --lc <state> required (personalized|locked)\n");
            return -1;
        }

        if (strcmp(lc_state, "personalized") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_SECURITY_DOMAIN_PERSONALIZED;
        } else if (strcmp(lc_state, "locked") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_SECURITY_DOMAIN_LOCKED;
        } else {
            fprintf(stderr, "status sd: invalid lifecycle state '%s' (use: personalized|locked)\n", lc_state);
            return -1;
        }
    } else if (strcmp(element_type, "app") == 0) {
        statusType = GP211_STATUS_TYPE_APPLICATIONS;

        if (!lc_state) {
            fprintf(stderr, "status app: --lc <state> required (locked|selectable)\n");
            return -1;
        }

        if (strcmp(lc_state, "locked") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_APPLICATION_LOCKED;
        } else if (strcmp(lc_state, "selectable") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_APPLICATION_SELECTABLE;
        } else {
            fprintf(stderr, "status app: invalid lifecycle state '%s' (use: locked|selectable)\n", lc_state);
            return -1;
        }
    } else if (strcmp(element_type, "sd-app") == 0) {
        statusType = GP211_STATUS_TYPE_SECURITY_DOMAIN_AND_APPLICATIONS;

        if (!lc_state) {
            fprintf(stderr, "status sd-app: --lc <state> required (locked|unlocked)\n");
            return -1;
        }

        if (strcmp(lc_state, "locked") == 0) {
            lifeCycleState = GP211_LIFE_CYCLE_SECURITY_DOMAIN_LOCKED;
        } else if (strcmp(lc_state, "unlocked") == 0) {
            lifeCycleState = 0;
        } else {
            fprintf(stderr, "status app: invalid lifecycle state '%s' (use: locked|unlocked)\n", lc_state);
            return -1;
        }
    } else {
        fprintf(stderr, "status: invalid element type '%s' (use: isd|sd|app|sd-app)\n", element_type);
        return -1;
    }

    // Call GP211_set_status
    if (!status_ok(GP211_set_status(ctx, info, sec, statusType, aid, (DWORD)aidlen, lifeCycleState), true)) {
        return -1;
    }

    return 0;
}

static int cmd_store(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "store: requires <aid> <data> arguments\n");
        return -1;
    }

    // Parse options
    BYTE encryptionFlags = STORE_DATA_ENCRYPTION_NO_INFORMATION;
    BYTE formatFlags = STORE_DATA_FORMAT_NO_INFORMATION;
    BOOL responseDataExpected = false;

    int i = 0;
    while (i < argc - 2) {  // Leave at least 2 args for aid and data
        const char *arg = argv[i];
        if (strcmp(arg, "--encryption") == 0 || strcmp(arg, "-e") == 0) {
            if (i + 1 >= argc - 2) {
                fprintf(stderr, "store: --encryption requires argument\n");
                return -1;
            }
            i++;
            const char *val = argv[i];
            if (strcmp(val, "noinfo") == 0) {
                encryptionFlags = STORE_DATA_ENCRYPTION_NO_INFORMATION;
            } else if (strcmp(val, "app") == 0) {
                encryptionFlags = STORE_DATA_ENCRYPTION_APPLICATION_DEPENDENT;
            } else if (strcmp(val, "enc") == 0) {
                encryptionFlags = STORE_DATA_ENCRYPTION_ENCRYPTED;
            } else {
                fprintf(stderr, "store: unknown encryption value '%s' (use: noinfo, app, enc)\n", val);
                return -1;
            }
        } else if (strcmp(arg, "--format") == 0 || strcmp(arg, "-f") == 0) {
            if (i + 1 >= argc - 2) {
                fprintf(stderr, "store: --format requires argument\n");
                return -1;
            }
            i++;
            const char *val = argv[i];
            if (strcmp(val, "noinfo") == 0) {
                formatFlags = STORE_DATA_FORMAT_NO_INFORMATION;
            } else if (strcmp(val, "dgi") == 0) {
                formatFlags = STORE_DATA_FORMAT_DGI;
            } else if (strcmp(val, "ber") == 0) {
                formatFlags = STORE_DATA_FORMAT_BER_TLV;
            } else {
                fprintf(stderr, "store: unknown format value '%s' (use: noinfo, dgi, ber)\n", val);
                return -1;
            }
        } else if (strcmp(arg, "--response") == 0 || strcmp(arg, "-r") == 0) {
            if (i + 1 >= argc - 2) {
                fprintf(stderr, "store: --response requires argument\n");
                return -1;
            }
            i++;
            const char *val = argv[i];
            if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0) {
                responseDataExpected = true;
            } else if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0) {
                responseDataExpected = false;
            } else {
                fprintf(stderr, "store: --response expects true/false or 1/0\n");
                return -1;
            }
        } else {
            break;  // Not an option, must be aid
        }
        i++;
    }

    if (argc - i < 2) {
        fprintf(stderr, "store: requires <aid> <data> positional arguments\n");
        return -1;
    }

    const char *aid_hex = argv[i];
    const char *data_str = argv[i + 1];

    // Parse AID
    unsigned char aid[16];
    size_t aidlen = sizeof(aid);
    if (hex_to_bytes(aid_hex, aid, &aidlen) != 0) {
        fprintf(stderr, "store: invalid AID hex string\n");
        return -1;
    }

    // Parse data using compact_hex to support flexible format
    char compacted[8192];
    if (compact_hex(data_str, compacted, sizeof(compacted)) != 0) {
        fprintf(stderr, "store: invalid data hex string\n");
        return -1;
    }

    unsigned char data[4096];
    size_t datalen = sizeof(data);
    if (hex_to_bytes(compacted, data, &datalen) != 0) {
        fprintf(stderr, "store: failed to parse data hex\n");
        return -1;
    }

    // Step 1: Install for personalization
    if (!status_ok(GP211_install_for_personalization(ctx, info, sec, aid, (DWORD)aidlen), false)) {
        fprintf(stderr, "store: GP211_install_for_personalization failed\n");
        return -1;
    }

    // Step 2: Store data
    if (!status_ok(GP211_store_data(ctx, info, sec, encryptionFlags, formatFlags,
                                     responseDataExpected, data, (DWORD)datalen), false)) {
        fprintf(stderr, "store: GP211_store_data failed\n");
        return -1;
    }


    return 0;
}


static int cmd_cplc(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    OPGP_CPLC cplc_data;
    OPGP_ERROR_STATUS s = OPGP_get_cplc(ctx, info, sec, &cplc_data);

    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get CPLC failed");
        else fprintf(stderr, "clpc: OPGP_get_cplc failed\n");
        return -1;
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        gpshell3_output_add_object(out, "cplc", cplc_to_json(&cplc_data));
        BYTE wire_bytes[42];
        gpshell3_cplc_to_wire_bytes(&cplc_data, wire_bytes);
        char raw_hex[42 * 2 + 1];
        inspect_bytes_to_hex(wire_bytes, sizeof(wire_bytes), raw_hex, sizeof(raw_hex));
        gpshell3_output_add_string(out, "raw", raw_hex);
        return 0;
    }

    print_cplc_data(&cplc_data);
    return 0;
}

static int cmd_card_info(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    GP211_CARD_RECOGNITION_DATA data;
    OPGP_ERROR_STATUS s = GP211_get_card_recognition_data(ctx, info, sec, &data);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get card recognition data failed");
        else fprintf(stderr, "card-info: GP211_get_card_recognition_data failed\n");
        return -1;
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        if (data.version[0] != '\0') {
            gpshell3_output_add_string(out, "globalPlatformVersion", data.version);
        }
        cJSON *scp_arr = cJSON_CreateArray();
        for (DWORD i = 0; i < data.scpLength; i++) {
            cJSON *scp_obj = cJSON_CreateObject();
            cJSON_AddNumberToObject(scp_obj, "scp", data.scp[i]);
            BYTE implBytes[GP211_MAX_CARD_RECOGNITION_SCP_IMPL_OID_BYTES];
            size_t implLen = scp_impl_to_bytes(&data, i, implBytes, sizeof(implBytes));
            char implHex[2 * GP211_MAX_CARD_RECOGNITION_SCP_IMPL_OID_BYTES + 1];
            scp_impl_to_hex(&data, i, implHex, sizeof(implHex));
            cJSON_AddStringToObject(scp_obj, "implementation", implHex);
            char scpiDetails[256];
            scpi_to_string(data.scp[i], implBytes, implLen, scpiDetails, sizeof(scpiDetails));
            if (scpiDetails[0] != '\0') {
                cJSON_AddStringToObject(scp_obj, "details", scpiDetails);
            }
            cJSON_AddItemToArray(scp_arr, scp_obj);
        }
        gpshell3_output_add_array(out, "scpList", scp_arr);

        if (data.cardConfigurationDetailsOidLength > 0 && data.cardConfigurationDetailsOid[0] != '\0') {
            gpshell3_output_add_string(out, "cardConfigurationDetailsOid", data.cardConfigurationDetailsOid);
        }
        if (data.cardConfigurationDetailsLength > 0) {
            char hex[2 * sizeof(data.cardConfigurationDetails) + 1];
            inspect_bytes_to_hex(data.cardConfigurationDetails, data.cardConfigurationDetailsLength, hex, sizeof(hex));
            gpshell3_output_add_string(out, "cardConfigurationDetails", hex);
        }
        if (data.cardChipDetailsOidLength > 0 && data.cardChipDetailsOid[0] != '\0') {
            gpshell3_output_add_string(out, "cardChipDetailsOid", data.cardChipDetailsOid);
        }
        if (data.cardChipDetailsLength > 0) {
            char hex[2 * sizeof(data.cardChipDetails) + 1];
            inspect_bytes_to_hex(data.cardChipDetails, data.cardChipDetailsLength, hex, sizeof(hex));
            gpshell3_output_add_string(out, "cardChipDetails", hex);
        }
        if (data.issuerSecurityDomainsTrustPointCertificateInformationOidLength > 0 && data.issuerSecurityDomainsTrustPointCertificateInformationOid[0] != '\0') {
            gpshell3_output_add_string(out, "issuerSecurityDomainsTrustPointCertificateInformationOid", data.issuerSecurityDomainsTrustPointCertificateInformationOid);
        }
        if (data.issuerSecurityDomainsTrustPointCertificateInformationLength > 0) {
            char hex[2 * sizeof(data.issuerSecurityDomainsTrustPointCertificateInformation) + 1];
            inspect_bytes_to_hex(data.issuerSecurityDomainsTrustPointCertificateInformation, data.issuerSecurityDomainsTrustPointCertificateInformationLength, hex, sizeof(hex));
            gpshell3_output_add_string(out, "issuerSecurityDomainsTrustPointCertificateInformation", hex);
        }
        if (data.issuerSecurityDomainCertificateInformationOidLength > 0 && data.issuerSecurityDomainCertificateInformationOid[0] != '\0') {
            gpshell3_output_add_string(out, "issuerSecurityDomainCertificateInformationOid", data.issuerSecurityDomainCertificateInformationOid);
        }
        if (data.issuerSecurityDomainCertificateInformationLength > 0) {
            char hex[2 * sizeof(data.issuerSecurityDomainCertificateInformation) + 1];
            inspect_bytes_to_hex(data.issuerSecurityDomainCertificateInformation, data.issuerSecurityDomainCertificateInformationLength, hex, sizeof(hex));
            gpshell3_output_add_string(out, "issuerSecurityDomainCertificateInformation", hex);
        }
        return 0;
    }

    if (data.version[0] != '\0') {
        printf("GlobalPlatform Version : %s\n", data.version);
    }

    if (data.scpLength == 0) {
        printf("SCP List : (none)\n");
    } else {
        for (DWORD i = 0; i < data.scpLength; i++) {
            BYTE implBytes[GP211_MAX_CARD_RECOGNITION_SCP_IMPL_OID_BYTES];
            size_t implLen = 0;
            char implHex[2 * GP211_MAX_CARD_RECOGNITION_SCP_IMPL_OID_BYTES + 1];
            char scpiDetails[256];
            implLen = scp_impl_to_bytes(&data, i, implBytes, sizeof(implBytes));
            scp_impl_to_hex(&data, i, implHex, sizeof(implHex));
            scpi_to_string(data.scp[i], implBytes, implLen, scpiDetails, sizeof(scpiDetails));
            if (data.scpLength == 1) {
                if (scpiDetails[0] != '\0') {
                    printf("SCP : SCP%02X i=%s [%s]\n", data.scp[i], implHex, scpiDetails);
                } else {
                    printf("SCP : SCP%02X i=%s\n", data.scp[i], implHex);
                }
            } else {
                if (scpiDetails[0] != '\0') {
                    printf("SCP #%u : SCP%02X i=%s [%s]\n", (unsigned int)i, data.scp[i], implHex, scpiDetails);
                } else {
                    printf("SCP #%u : SCP%02X i=%s\n", (unsigned int)i, data.scp[i], implHex);
                }
            }
        }
    }

    if (data.cardConfigurationDetailsOidLength > 0) {
        print_card_data_oid_field("Card Configuration Details", data.cardConfigurationDetailsOid,
                                  data.cardConfigurationDetailsOidLength);
    }
    if (data.cardConfigurationDetailsLength > 0) {
        print_card_data_hex_field("Card Configuration Details Data", data.cardConfigurationDetails,
                                  data.cardConfigurationDetailsLength);
    }

    if (data.cardChipDetailsOidLength > 0) {
        print_card_data_oid_field("Card/Chip Details", data.cardChipDetailsOid,
                                  data.cardChipDetailsOidLength);
    }
    if (data.cardChipDetailsLength > 0) {
        print_card_data_hex_field("Card/Chip Details Data", data.cardChipDetails,
                                  data.cardChipDetailsLength);
    }

    if (data.issuerSecurityDomainsTrustPointCertificateInformationOidLength > 0) {
        print_card_data_oid_field("ISD Trust Point Cert Info",
                                  data.issuerSecurityDomainsTrustPointCertificateInformationOid,
                                  data.issuerSecurityDomainsTrustPointCertificateInformationOidLength);
    }
    if (data.issuerSecurityDomainsTrustPointCertificateInformationLength > 0) {
        print_card_data_hex_field("ISD Trust Point Cert Info Data",
                                  data.issuerSecurityDomainsTrustPointCertificateInformation,
                                  data.issuerSecurityDomainsTrustPointCertificateInformationLength);
    }

    if (data.issuerSecurityDomainCertificateInformationOidLength > 0) {
        print_card_data_oid_field("ISD Certificate Info", data.issuerSecurityDomainCertificateInformationOid,
                                  data.issuerSecurityDomainCertificateInformationOidLength);
    }
    if (data.issuerSecurityDomainCertificateInformationLength > 0) {
        print_card_data_hex_field("ISD Certificate Info Data",
                                  data.issuerSecurityDomainCertificateInformation,
                                  data.issuerSecurityDomainCertificateInformationLength);
    }

    return 0;
}

static int cmd_card_capability(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    GP211_CARD_CAPABILITY_INFORMATION data;
    OPGP_ERROR_STATUS s = GP211_get_card_capability_information(ctx, info, sec, &data);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get card capability information failed");
        else fprintf(stderr, "card-cap: GP211_get_card_capability_information failed\n");
        return -1;
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        cJSON *scp_arr = cJSON_CreateArray();
        for (DWORD i = 0; i < data.scpInformationLength; i++) {
            cJSON *scp_obj = cJSON_CreateObject();
            cJSON_AddNumberToObject(scp_obj, "scpIdentifier", data.scpInformation[i].scpIdentifier);
            if (data.scpInformation[i].scpOptionsLength > 0) {
                char hex[128];
                inspect_bytes_to_hex(data.scpInformation[i].scpOptions, data.scpInformation[i].scpOptionsLength, hex, sizeof(hex));
                cJSON_AddStringToObject(scp_obj, "scpOptions", hex);
            }
            if (data.scpInformation[i].supportedKeySizes != 0) {
                char kbuf[64];
                gp211_scp_supported_key_sizes_to_string(data.scpInformation[i].supportedKeySizes, kbuf, sizeof(kbuf));
                cJSON_AddStringToObject(scp_obj, "supportedKeySizes", kbuf);
            }
            if (data.scpInformation[i].scpIdentifier == GP211_SCP04) {
                cJSON *configs = cJSON_AddArrayToObject(scp_obj, "scp04Configurations");
                for (int id = 1; id <= 3; id++)
                    if (data.scpInformation[i].scp04Configurations & (1 << id))
                        cJSON_AddItemToArray(configs, cJSON_CreateNumber(id));
            }
            cJSON_AddItemToArray(scp_arr, scp_obj);
        }
        gpshell3_output_add_array(out, "scpList", scp_arr);

        if (data.ssdPrivileges[0] || data.ssdPrivileges[1] || data.ssdPrivileges[2]) {
            DWORD p = gp211_privileges_3bytes_to_dword(data.ssdPrivileges);
            char pbuf[512];
            privileges_to_string(p, pbuf, sizeof(pbuf));
            gpshell3_output_add_string(out, "ssdPrivileges", pbuf);
        }
        if (data.appPrivileges[0] || data.appPrivileges[1] || data.appPrivileges[2]) {
            DWORD p = gp211_privileges_3bytes_to_dword(data.appPrivileges);
            char pbuf[512];
            privileges_to_string(p, pbuf, sizeof(pbuf));
            gpshell3_output_add_string(out, "appPrivileges", pbuf);
        }
        if (data.tokenCipherSuites != 0) {
            char sbuf[256];
            gp211_signature_cs_to_string(data.tokenCipherSuites, sbuf, sizeof(sbuf));
            gpshell3_output_add_string(out, "tokenCipherSuites", sbuf);
        }
        if (data.receiptCipherSuites != 0) {
            char sbuf[256];
            gp211_signature_cs_to_string(data.receiptCipherSuites, sbuf, sizeof(sbuf));
            gpshell3_output_add_string(out, "receiptCipherSuites", sbuf);
        }
        if (data.dapCipherSuites != 0) {
            char sbuf[256];
            gp211_signature_cs_to_string(data.dapCipherSuites, sbuf, sizeof(sbuf));
            gpshell3_output_add_string(out, "dapCipherSuites", sbuf);
        }
        return 0;
    }

    for (DWORD i = 0; i < data.scpInformationLength; i++) {
        char label[64];
        if (data.scpInformationLength == 1) {
            printf("SCP : SCP%02X\n", data.scpInformation[i].scpIdentifier);
        } else {
            printf("SCP #%u : SCP%02X\n", (unsigned int)i, data.scpInformation[i].scpIdentifier);
        }
        if (data.scpInformation[i].scpOptionsLength > 0) {
            if (data.scpInformationLength == 1) snprintf(label, sizeof(label), "SCP Options");
            else snprintf(label, sizeof(label), "SCP #%u Options", (unsigned int)i);
            print_capability_scpi_csv(label, data.scpInformation[i].scpOptions, data.scpInformation[i].scpOptionsLength);
        }
        if (data.scpInformation[i].scpOptionsMaskLength > 0) {
            if (data.scpInformationLength == 1) snprintf(label, sizeof(label), "SCP Options Mask");
            else snprintf(label, sizeof(label), "SCP #%u Options Mask", (unsigned int)i);
            print_capability_hex_bytes_csv(label, data.scpInformation[i].scpOptionsMask, data.scpInformation[i].scpOptionsMaskLength);
        }
        if (data.scpInformation[i].supportedKeySizes != 0) {
            if (data.scpInformationLength == 1) snprintf(label, sizeof(label), "SCP Supported Key Sizes");
            else snprintf(label, sizeof(label), "SCP #%u Supported Key Sizes", (unsigned int)i);
            {
                char kbuf[64];
                gp211_scp_supported_key_sizes_to_string(data.scpInformation[i].supportedKeySizes, kbuf, sizeof(kbuf));
                if (strcmp(kbuf, "none") == 0) {
                    printf("%s : 0x%02X\n", label, data.scpInformation[i].supportedKeySizes);
                } else {
                    printf("%s : %s\n", label, kbuf);
                }
            }
        }
        if (data.scpInformation[i].scpIdentifier == GP211_SCP04) {
            printf("SCP04 configurations:");
            for (int id = 1; id <= 3; id++)
                if (data.scpInformation[i].scp04Configurations & (1 << id)) printf(" %02X", id);
            printf("\n");
        }
        if (data.scpInformation[i].tlsCipherSuitesLength > 0) {
            if (data.scpInformationLength == 1) snprintf(label, sizeof(label), "SCP TLS Cipher Suites");
            else snprintf(label, sizeof(label), "SCP #%u TLS Cipher Suites", (unsigned int)i);
            print_capability_hex_field(label, data.scpInformation[i].tlsCipherSuites, data.scpInformation[i].tlsCipherSuitesLength);
        }
        if (data.scpInformation[i].maxPskLength != 0) {
            if (data.scpInformationLength == 1) snprintf(label, sizeof(label), "SCP Max PSK Length");
            else snprintf(label, sizeof(label), "SCP #%u Max PSK Length", (unsigned int)i);
            printf("%s : %u\n", label, (unsigned int)data.scpInformation[i].maxPskLength);
        }
    }

    if (data.ssdPrivileges[0] || data.ssdPrivileges[1] || data.ssdPrivileges[2]) {
        DWORD p = gp211_privileges_3bytes_to_dword(data.ssdPrivileges);
        char pbuf[512];
        privileges_to_string(p, pbuf, sizeof(pbuf));
        printf("SSD Privileges : [%s]\n", pbuf);
    }
    if (data.appPrivileges[0] || data.appPrivileges[1] || data.appPrivileges[2]) {
        DWORD p = gp211_privileges_3bytes_to_dword(data.appPrivileges);
        char pbuf[512];
        privileges_to_string(p, pbuf, sizeof(pbuf));
        printf("Application Privileges : [%s]\n", pbuf);
    }
    if (data.lfdbhAlgorithmsLength > 0) {
        char abuf[256];
        gp211_lfdbh_algorithms_to_string(data.lfdbhAlgorithms, data.lfdbhAlgorithmsLength, abuf, sizeof(abuf));
        printf("Load-file data block hash Algorithms : %s\n", abuf);
    }
    if (data.lfdbencryptionCipherSuites != 0) {
        char sbuf[256];
        gp211_lfdb_encryption_to_string(data.lfdbencryptionCipherSuites, sbuf, sizeof(sbuf));
        if (strcmp(sbuf, "none") == 0) {
            printf("Load-file data block Encryption Cipher Suites : 0x%02X\n", data.lfdbencryptionCipherSuites);
        } else {
            printf("Load-file data block Encryption Cipher Suites : %s\n", sbuf);
        }
    }
    if (data.tokenCipherSuites != 0) {
        char sbuf[256];
        gp211_signature_cs_to_string(data.tokenCipherSuites, sbuf, sizeof(sbuf));
        if (strcmp(sbuf, "none") == 0) {
            printf("Token Cipher Suites : 0x%04X\n", data.tokenCipherSuites);
        } else {
            printf("Token Cipher Suites : %s\n", sbuf);
        }
    }
    if (data.receiptCipherSuites != 0) {
        char sbuf[256];
        gp211_signature_cs_to_string(data.receiptCipherSuites, sbuf, sizeof(sbuf));
        if (strcmp(sbuf, "none") == 0) {
            printf("Receipt Cipher Suites : 0x%04X\n", data.receiptCipherSuites);
        } else {
            printf("Receipt Cipher Suites : %s\n", sbuf);
        }
    }
    if (data.dapCipherSuites != 0) {
        char sbuf[256];
        gp211_signature_cs_to_string(data.dapCipherSuites, sbuf, sizeof(sbuf));
        if (strcmp(sbuf, "none") == 0) {
            printf("DAP Cipher Suites : 0x%04X\n", data.dapCipherSuites);
        } else {
            printf("DAP Cipher Suites : %s\n", sbuf);
        }
    }
    if (data.keyParameterReferenceListLength > 0) {
        print_capability_hex_field("Key Parameter Reference List", data.keyParameterReferenceList,
                                   data.keyParameterReferenceListLength);
    }

    {
        const char *elf = gp211_elf_upgrade_to_string(data.elfUpgrade);
        if (elf) printf("ELF Upgrade Options : %s\n", elf);
        else if (data.elfUpgrade != 0) printf("ELF Upgrade Options : 0x%02X\n", data.elfUpgrade);
    }

    if (data.tokenIdentifierDenyList) {
        printf("Token Identifier Deny List : yes\n");
    }
    if (data.securityDomainSelfRemoval) {
        printf("Security Domain Self-Removal : yes\n");
    }

    return 0;
}

static int cmd_card_resources(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    OPGP_EXTENDED_CARD_RESOURCE_INFORMATION data;
    OPGP_ERROR_STATUS s = OPGP_get_extended_card_resources_information(ctx, info, sec, &data);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get extended card resources information failed");
        else fprintf(stderr, "card-resources: OPGP_get_extended_card_resources_information failed\n");
        return -1;
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        gpshell3_output_add_int(out, "numInstalledApplications", (int)data.numInstalledApplications);
        gpshell3_output_add_int(out, "freeNonVolatileMemory", (int)data.freeNonVolatileMemory);
        gpshell3_output_add_int(out, "freeVolatileMemory", (int)data.freeVolatileMemory);
        return 0;
    }

    printf("Num Applications : %lu\n", (unsigned long)data.numInstalledApplications);
    printf("Free non-volatile memory (B) : %lu\n", (unsigned long)data.freeNonVolatileMemory);
    printf("Free volatile memory (B) : %lu\n", (unsigned long)data.freeVolatileMemory);
    return 0;
}

static int cmd_diversification(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    BYTE data[256];
    DWORD dataLen = sizeof(data);
    OPGP_ERROR_STATUS s = GP211_get_diversification_data(ctx, info, sec, data, &dataLen);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get diversification data failed");
        else fprintf(stderr, "diversification: GP211_get_diversification_data failed\n");
        return -1;
    }
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        char hex[514];
        inspect_bytes_to_hex(data, dataLen, hex, sizeof(hex));
        gpshell3_output_add_string(out, "diversificationData", hex);
        return 0;
    }
    print_hex(data, dataLen);
    printf("\n");
    return 0;
}

static int cmd_iin(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    BYTE data[256];
    DWORD dataLen = sizeof(data);
    OPGP_ERROR_STATUS s = GP211_get_data(ctx, info, sec, (BYTE *)GP211_GET_DATA_ISSUER_IDENTIFICATION_NUMBER, data, &dataLen);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get IIN failed");
        else fprintf(stderr, "iin: GP211_get_data failed\n");
        return -1;
    }
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        char hex[514];
        inspect_bytes_to_hex(data, dataLen, hex, sizeof(hex));
        gpshell3_output_add_string(out, "iin", hex);
        return 0;
    }
    print_hex(data, dataLen);
    printf("\n");
    return 0;
}

static int cmd_cin(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    BYTE data[256];
    DWORD dataLen = sizeof(data);
    OPGP_ERROR_STATUS s = GP211_get_data(ctx, info, sec, (BYTE *)GP211_GET_DATA_CARD_IMAGE_NUMBER, data, &dataLen);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get CIN failed");
        else fprintf(stderr, "cin: GP211_get_data failed\n");
        return -1;
    }
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        char hex[514];
        inspect_bytes_to_hex(data, dataLen, hex, sizeof(hex));
        gpshell3_output_add_string(out, "cin", hex);
        return 0;
    }
    print_hex(data, dataLen);
    printf("\n");
    return 0;
}

static int cmd_seq_counter(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    DWORD counter = 0;
    OPGP_ERROR_STATUS s = GP211_get_sequence_counter(ctx, info, sec, &counter);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get sequence counter failed");
        else fprintf(stderr, "seq-counter: GP211_get_sequence_counter failed\n");
        return -1;
    }
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        gpshell3_output_add_int(out, "sequenceCounter", (int)counter);
        return 0;
    }
    printf("Sequence Counter : %lu\n", (unsigned long)counter);
    return 0;
}

static int cmd_confirm_counter(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    DWORD counter = 0;
    OPGP_ERROR_STATUS s = GP211_get_confirmation_counter(ctx, info, sec, &counter);
    if (!status_ok(s, false)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "get confirmation counter failed");
        else fprintf(stderr, "confirm-counter: GP211_get_confirmation_counter failed\n");
        return -1;
    }
    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        gpshell3_output_add_int(out, "confirmationCounter", (int)counter);
        return 0;
    }
    printf("Confirmation Counter : %lu\n", (unsigned long)counter);
    return 0;
}

static int cmd_card_data(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, gpshell3_output_ctx_t *out) {
    int rc = 0;

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("== iin ==\n");
    rc = cmd_iin(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== cin ==\n");
    rc |= cmd_cin(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== cplc ==\n");
    rc |= cmd_cplc(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== card-info ==\n");
    rc |= cmd_card_info(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== card-cap ==\n");
    rc |= cmd_card_capability(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== card-resources ==\n");
    rc |= cmd_card_resources(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== confirm-counter ==\n");
    rc |= cmd_confirm_counter(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== seq-counter ==\n");
    rc |= cmd_seq_counter(ctx, info, sec, out);

    if (!out || out->mode != OUTPUT_FORMAT_JSON) printf("\n== div-data ==\n");
    rc |= cmd_diversification(ctx, info, sec, out);
    return rc;
}
static int cmd_scp11_cert_data(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec) {
    typedef struct {
        BYTE keyIdentifier;
        BYTE keyVersionNumber;
    } key_ref_t;

    int rc = 0;
    key_ref_t klccKeyRefs[64];
    size_t klccKeyRefCount = 0;
    BYTE certificateStore[4096];
    BYTE supportedCaData[4096];
    DWORD supportedCaDataLength;

    for (int caType = 0; caType < 2; caType++) {
        BOOL isKlcc = (caType == 1);
        unsigned short expectedOuterTag = isKlcc ? 0xFF34 : 0xFF33;
        const char *title = isKlcc ? "supported-ca-klcc-identifiers" : "supported-ca-kloc-identifiers";
        size_t offset = 0;
        size_t entry = 0;
        simple_tlv_view_t outer;

        supportedCaDataLength = sizeof(supportedCaData);
        printf("\n== %s ==\n", title);
        {
            OPGP_ERROR_STATUS status = GP211_get_supported_ca_identifiers(ctx, info, sec, isKlcc,
                                                                           supportedCaData, &supportedCaDataLength);
            if (!status_ok(status, false)) {
                fprintf(stderr, "scp11-cert-data: GP211_get_supported_ca_identifiers failed (%s): 0x%08X (%s)\n",
                        title, (unsigned int)status.errorCode, status.errorMessage);
                rc = -1;
                continue;
            }
        }

        if (parse_simple_tlv_view(supportedCaData, (size_t)supportedCaDataLength, &outer) != 0
            || outer.tag != expectedOuterTag) {
            fprintf(stderr, "scp11-cert-data: could not parse %s response\n", title);
            rc = -1;
            continue;
        }

        while (offset < outer.length) {
            simple_tlv_view_t caIdTlv;
            size_t nextOffset;

            if (parse_simple_tlv_view(outer.value + offset, outer.length - offset, &caIdTlv) != 0) {
                fprintf(stderr, "scp11-cert-data: malformed %s entry\n", title);
                rc = -1;
                break;
            }

            if (caIdTlv.tag == 0x42) {
                int hasKidKvn = 0;
                BYTE listedKid = 0;
                BYTE listedKvn = 0;
                printf("CA[%lu] : ", (unsigned long)entry++);
                print_hex(caIdTlv.value, caIdTlv.length);

                nextOffset = offset + caIdTlv.tlv_length;
                if (nextOffset < outer.length) {
                    simple_tlv_view_t kidKvnTlv;
                    if (parse_simple_tlv_view(outer.value + nextOffset, outer.length - nextOffset, &kidKvnTlv) == 0
                        && kidKvnTlv.tag == 0x83 && kidKvnTlv.length == 2) {
                        hasKidKvn = 1;
                        listedKid = kidKvnTlv.value[0];
                        listedKvn = kidKvnTlv.value[1];
                        printf("  listed-kid=0x%02X listed-kvn=0x%02X",
                               listedKid, listedKvn);
                    }
                }
                if (isKlcc && hasKidKvn) {
                    int duplicate = 0;
                    for (size_t i = 0; i < klccKeyRefCount; i++) {
                        if (klccKeyRefs[i].keyIdentifier == listedKid
                            && klccKeyRefs[i].keyVersionNumber == listedKvn) {
                            duplicate = 1;
                            break;
                        }
                    }
                    if (!duplicate) {
                        if (klccKeyRefCount < ARRAY_SIZE(klccKeyRefs)) {
                            klccKeyRefs[klccKeyRefCount].keyIdentifier = listedKid;
                            klccKeyRefs[klccKeyRefCount].keyVersionNumber = listedKvn;
                            klccKeyRefCount++;
                        } else {
                            fprintf(stderr, "scp11-cert-data: too many KLCC key references, truncating\n");
                        }
                    }
                }
                printf("\n");
            }

            offset += caIdTlv.tlv_length;
        }
    }

    printf("\n== ecka-certificate-store ==\n");
    if (klccKeyRefCount == 0) {
        printf("(skipped: no KLCC identifier with key reference returned)\n");
        return rc;
    }

    for (size_t i = 0; i < klccKeyRefCount; i++) {
        DWORD certificateStoreLength = sizeof(certificateStore);
        BYTE parsedCertificateStore[16384];
        DWORD parsedCertificateStoreLength = sizeof(parsedCertificateStore);
        BYTE keyIdentifier = klccKeyRefs[i].keyIdentifier;
        BYTE keyVersionNumber = klccKeyRefs[i].keyVersionNumber;
        int parsed = 1;
        simple_tlv_view_t certificateStoreTlv;
        size_t certificateOffset = 0;
        size_t certificateIndex = 0;
        unsigned short certificateTag = 0;

        if (i > 0) {
            printf("\n");
        }
        printf("KID=0x%02X KVN=0x%02X\n", keyIdentifier, keyVersionNumber);

        {
            OPGP_ERROR_STATUS status = GP211_get_ecka_certificate(ctx, info, sec, keyVersionNumber, keyIdentifier,
                                                                  certificateStore, &certificateStoreLength);
            if (!status_ok(status, false)) {
                fprintf(stderr,
                        "scp11-cert-data: GP211_get_ecka_certificate failed (kid=0x%02X kvn=0x%02X): 0x%08X (%s)\n",
                        keyIdentifier, keyVersionNumber, (unsigned int)status.errorCode, status.errorMessage);
                rc = -1;
                continue;
            }
        }

        printf("Length : %lu\n", (unsigned long)certificateStoreLength);
        if (parse_simple_tlv_view(certificateStore, (size_t)certificateStoreLength, &certificateStoreTlv) != 0
            || certificateStoreTlv.tag != 0xBF21
            || certificateStoreTlv.tlv_length != (size_t)certificateStoreLength) {
            parsed = 0;
        }

        while (parsed && certificateOffset < certificateStoreTlv.length) {
            simple_tlv_view_t certificateTlv;
            if (parse_simple_tlv_view(certificateStoreTlv.value + certificateOffset,
                                      certificateStoreTlv.length - certificateOffset, &certificateTlv) != 0
                || certificateTlv.tlv_length == 0) {
                parsed = 0;
                break;
            }

            if (certificateTag == 0) {
                certificateTag = certificateTlv.tag;
                if (certificateTag != 0x7F21 && certificateTag != 0x30) {
                    parsed = 0;
                    break;
                }
            } else if (certificateTlv.tag != certificateTag) {
                parsed = 0;
                break;
            }

            if (certificateTag == 0x7F21) {
                GP211_SCP11_CERTIFICATE certificate;
                OPGP_ERROR_STATUS status = GP211_parse_scp11_certificate((PBYTE)(certificateStoreTlv.value + certificateOffset),
                                                                         (DWORD)certificateTlv.tlv_length, &certificate);
                if (!status_ok(status, false)) {
                    fprintf(stderr,
                            "scp11-cert-data: GP211_parse_scp11_certificate failed (kid=0x%02X kvn=0x%02X): 0x%08X (%s)\n",
                            keyIdentifier, keyVersionNumber, (unsigned int)status.errorCode, status.errorMessage);
                    parsed = 0;
                    break;
                }
                if (certificateIndex > 0) {
                    printf("\n");
                }
                print_scp11_certificate(&certificate, certificateIndex);
            }

            certificateOffset += certificateTlv.tlv_length;
            certificateIndex++;
        }

        if (parsed && (certificateTag == 0 || certificateOffset != certificateStoreTlv.length)) {
            parsed = 0;
        }

        if (parsed && certificateTag == 0x30) {
            OPGP_ERROR_STATUS status = GP211_parse_certificate_store(certificateStore, certificateStoreLength,
                                                                     parsedCertificateStore, &parsedCertificateStoreLength);
            if (!status_ok(status, false)) {
                fprintf(stderr,
                        "scp11-cert-data: GP211_parse_certificate_store failed (kid=0x%02X kvn=0x%02X): 0x%08X (%s)\n",
                        keyIdentifier, keyVersionNumber, (unsigned int)status.errorCode, status.errorMessage);
                parsed = 0;
            } else {
                fwrite(parsedCertificateStore, 1, parsedCertificateStoreLength, stdout);
            }
        }

        if (parsed && certificateTag == 0x30
            && (parsedCertificateStoreLength == 0 || parsedCertificateStore[parsedCertificateStoreLength - 1] != '\n')) {
            printf("\n");
        }

        if (!parsed) {
            printf("Data   : ");
            print_hex(certificateStore, certificateStoreLength);
            printf("\n");
            rc = -1;
        }
    }

    return rc;
}

static int cmd_scp11_store_cert(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE keyVersionNumber = 0;
    BYTE keyIdentifier = 0;
    int haveKeyVersionNumber = 0;
    int haveKeyIdentifier = 0;
    const char *certificateStoreFile = NULL;
    TCHAR certificateStoreFileName[MAX_PATH_BUF];
    OPGP_ERROR_STATUS status;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--kv") == 0 && i + 1 < argc) {
            keyVersionNumber = (BYTE)parse_int(argv[++i]);
            haveKeyVersionNumber = 1;
        } else if (strcmp(argv[i], "--idx") == 0 && i + 1 < argc) {
            keyIdentifier = (BYTE)parse_int(argv[++i]);
            haveKeyIdentifier = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "scp11-store-cert: unknown option '%s'\n", argv[i]);
            return -1;
        } else if (certificateStoreFile == NULL) {
            certificateStoreFile = argv[i];
        } else {
            fprintf(stderr, "scp11-store-cert: unexpected argument '%s'\n", argv[i]);
            return -1;
        }
    }

    if (!haveKeyVersionNumber || !haveKeyIdentifier || certificateStoreFile == NULL) {
        fprintf(stderr, "Usage: scp11-store-cert --kv <ver> --idx <idx> <certificate-store-file>\n");
        return -1;
    }
    if (to_opgp_string(certificateStoreFile, certificateStoreFileName, ARRAY_SIZE(certificateStoreFileName)) != 0) {
        fprintf(stderr, "scp11-store-cert: certificate file path too long\n");
        return -1;
    }

    status = GP211_store_data_ecka_certificate(ctx, info, sec, keyVersionNumber, keyIdentifier, certificateStoreFileName);
    if (!status_ok(status, false)) {
        fprintf(stderr,
                "scp11-store-cert: GP211_store_data_ecka_certificate failed (kid=0x%02X kvn=0x%02X): 0x%08X (%s)\n",
                keyIdentifier, keyVersionNumber, (unsigned int)status.errorCode, status.errorMessage);
        return -1;
    }
    return 0;
}

static int cmd_scp11_store_ca_id(OPGP_CARD_CONTEXT ctx, OPGP_CARD_INFO info, GP211_SECURITY_INFO *sec, int argc, char **argv) {
    BYTE keyVersionNumber = 0;
    BYTE keyIdentifier = 0;
    int haveKeyVersionNumber = 0;
    int haveKeyIdentifier = 0;
    const char *caIdHex = NULL;
    BYTE caId[128];
    size_t caIdLength = sizeof(caId);
    OPGP_ERROR_STATUS status;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--ca-id") == 0 && i + 1 < argc) {
            caIdHex = argv[++i];
        } else if (strcmp(argv[i], "--kv") == 0 && i + 1 < argc) {
            keyVersionNumber = (BYTE)parse_int(argv[++i]);
            haveKeyVersionNumber = 1;
        } else if (strcmp(argv[i], "--idx") == 0 && i + 1 < argc) {
            keyIdentifier = (BYTE)parse_int(argv[++i]);
            haveKeyIdentifier = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "scp11-store-ca-id: unknown option '%s'\n", argv[i]);
            return -1;
        } else {
            fprintf(stderr, "scp11-store-ca-id: unexpected argument '%s'\n", argv[i]);
            return -1;
        }
    }

    if (caIdHex == NULL || !haveKeyVersionNumber || !haveKeyIdentifier) {
        fprintf(stderr, "Usage: scp11-store-ca-id --ca-id <hex> --kv <ver> --idx <idx>\n");
        return -1;
    }
    if (hex_to_bytes(caIdHex, caId, &caIdLength) != 0 || caIdLength == 0) {
        fprintf(stderr, "scp11-store-ca-id: invalid --ca-id\n");
        return -1;
    }

    status = GP211_store_data_ca_kloc_kid_kvn(ctx, info, sec, caId, (DWORD)caIdLength, keyIdentifier, keyVersionNumber);
    if (!status_ok(status, false)) {
        fprintf(stderr,
                "scp11-store-ca-id: GP211_store_data_ca_kloc_kid_kvn failed (kid=0x%02X kvn=0x%02X): 0x%08X (%s)\n",
                keyIdentifier, keyVersionNumber, (unsigned int)status.errorCode, status.errorMessage);
        return -1;
    }
    return 0;
}

static void sync_session_globals_to(const gpshell3_session_t *session) {
    if (session) {
        if (session->selected_isd_len > 0) {
            memcpy(g_selected_isd, session->selected_isd, session->selected_isd_len);
            g_selected_isd_len = session->selected_isd_len;
        }
        if (session->current_scp) {
            g_current_scp = session->current_scp;
            g_current_scp_impl = session->current_scp_impl;
            g_current_scp_set = 1;
        }
    }
}

static void sync_session_globals_from(gpshell3_session_t *session) {
    if (session) {
        if (g_selected_isd_len > 0) {
            memcpy(session->selected_isd, g_selected_isd, g_selected_isd_len);
            session->selected_isd_len = g_selected_isd_len;
        }
        if (g_current_scp_set) {
            session->current_scp = g_current_scp;
            session->current_scp_impl = g_current_scp_impl;
        }
    }
}


/* ========================================================================= */
/* --- Command Adapters and Schemas (45 Commands) ---                        */
/* ========================================================================= */

#define GEN_SCHEMA_STUBS(name)

static char** json_to_argv_with_operand(cJSON *args, int *argc_out, const char *operand) {
    if (!args || !cJSON_IsObject(args)) {
        *argc_out = 0;
        return NULL;
    }
    int count = 0;
    cJSON *item = NULL;
    cJSON_ArrayForEach(item, args) {
        const char *k = item->string;
        if (k && (!strcmp(k, "sessionId") || !strcmp(k, "session_id"))) {
            continue;
        }
        if (cJSON_IsBool(item)) {
            if (cJSON_IsTrue(item)) count += 1;
        } else if (cJSON_IsNumber(item)) {
            count += 2;
        } else if (cJSON_IsString(item)) {
            count += 2;
        } else if (cJSON_IsArray(item)) {
            count += 2;
        }
    }
    char **argv = (char **)calloc(count * 2 + 10, sizeof(char *));
    int i = 0;
    cJSON_ArrayForEach(item, args) {
        const char *k = item->string;
        if (k && (!strcmp(k, "sessionId") || !strcmp(k, "session_id"))) {
            continue;
        }
        if (operand && k && !strcmp(k, operand)) continue;
        char flag[128];
        flag[0] = '\0';
        if (k) {
            snprintf(flag, sizeof(flag), "--");
            size_t flen = 2;
            for (const char *p = k; *p && flen + 2 < sizeof(flag); p++) {
                if (isupper((unsigned char)*p)) {
                    flag[flen++] = '-';
                    flag[flen++] = (char)tolower((unsigned char)*p);
                } else {
                    flag[flen++] = *p;
                }
            }
            flag[flen] = '\0';
        }

        if (cJSON_IsBool(item)) {
            if (cJSON_IsTrue(item)) {
                argv[i++] = strdup(flag);
            }
        } else if (cJSON_IsNumber(item)) {
            argv[i++] = strdup(flag);
            char numbuf[32];
            snprintf(numbuf, sizeof(numbuf), "%ld", (long)item->valuedouble);
            argv[i++] = strdup(numbuf);
        } else if (cJSON_IsString(item)) {
            if (!strcmp(k, "capFile") || !strcmp(k, "dataFile") || !strcmp(k, "pemFile") || !strcmp(k, "keyFile") || !strcmp(k, "certFile") || !strcmp(k, "apdu")) {
                argv[i++] = strdup(item->valuestring);
            } else {
                argv[i++] = strdup(flag);
                argv[i++] = strdup(item->valuestring);
            }
        } else if (cJSON_IsArray(item)) {
            argv[i++] = strdup(flag);
            char jbuf[1024] = { 0 };
            size_t jlen = 0;
            cJSON *arr_elem = NULL;
            cJSON_ArrayForEach(arr_elem, item) {
                if (cJSON_IsString(arr_elem)) {
                    if (jlen > 0 && jlen + 1 < sizeof(jbuf)) jbuf[jlen++] = ',';
                    snprintf(jbuf + jlen, sizeof(jbuf) - jlen, "%s", arr_elem->valuestring);
                    jlen = strlen(jbuf);
                }
            }
            argv[i++] = strdup(jbuf);
        }
    }
    if (operand) {
        const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(args, operand));
        if (value) argv[i++] = strdup(value);
    }
    *argc_out = i;
    return argv;
}

static char** json_to_argv(cJSON *args, int *argc_out) {
    return json_to_argv_with_operand(args, argc_out, NULL);
}

static void free_argv(int argc, char **argv) {
    if (!argv) return;
    for (int i = 0; i < argc; i++) {
        if (argv[i]) free(argv[i]);
    }
    free(argv);
}

/* 1. list-readers */
cJSON *gpshell3_cmd_list_readers_input_schema(void) {
    return gpshell3_schema_object();
}
cJSON *gpshell3_cmd_list_readers_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_array(s, "readers", "List of smart card reader names", "string", true);
    return s;
}
int gpshell3_cmd_list_readers_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session; (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_list_readers");
    OPGP_CARD_CONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
    _tcsncpy(ctx.libraryName, _T("gppcscconnectionplugin"), _tcslen(_T("gppcscconnectionplugin"))+1);
    _tcsncpy(ctx.libraryVersion, _T("1"), _tcslen(_T("1"))+1);
    OPGP_ERROR_STATUS s = OPGP_establish_context(&ctx);
    if (!status_ok(s, true)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "establish PC/SC context failed");
        else fprintf(stderr, "list-readers: failed to establish PC/SC context\n");
        return -1;
    }

    TCHAR buf[MAX_READERS_BUF];
    DWORD len = (DWORD)ARRAY_SIZE(buf);
    s = OPGP_list_readers(ctx, buf, &len, 0);
    if (!status_ok(s, true)) {
        if (out) gpshell3_report_opgp_error(out, NULL, s, "list readers failed");
        else _ftprintf(stderr, _T("list-readers failed with error 0x%08X (%s)\n"), (unsigned int)s.errorCode, s.errorMessage);
        OPGP_release_context(&ctx);
        return -1;
    }

    cJSON *readers_arr = (out && out->mode == OUTPUT_FORMAT_JSON) ? cJSON_CreateArray() : NULL;
    for (DWORD j = 0; j < len; ) {
        if (buf[j] == _T('\0')) break;
        char r_utf8[256];
        from_opgp_string(&buf[j], r_utf8, sizeof(r_utf8));
        if (readers_arr) {
            cJSON_AddItemToArray(readers_arr, cJSON_CreateString(r_utf8));
        } else {
            _tprintf(_T("* reader name %s\n"), &buf[j]);
        }
        j += (DWORD)_tcslen(&buf[j]) + 1;
    }
    if (readers_arr) {
        gpshell3_output_add_array(out, "readers", readers_arr);
    }
    OPGP_release_context(&ctx);
    return 0;
}
int gpshell3_cmd_list_readers_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_list_readers_cli(session, 0, NULL, out);
}

static int cmd_inspect_card(const char *reader_opt, gpshell3_output_ctx_t *out) {
    OPGP_CARD_CONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
    _tcsncpy(ctx.libraryName, _T("gppcscconnectionplugin"), _tcslen(_T("gppcscconnectionplugin"))+1);
    _tcsncpy(ctx.libraryVersion, _T("1"), _tcslen(_T("1"))+1);
    OPGP_ERROR_STATUS s = OPGP_establish_context(&ctx);
    if (!status_ok(s, true)) {
        if (out && out->mode == OUTPUT_FORMAT_JSON) {
            gpshell3_output_add_bool(out, "cardPresent", false);
            cJSON *arr = cJSON_CreateArray();
            gpshell3_output_add_array(out, "readers", arr);
            gpshell3_output_add_string(out, "message", "Failed to establish PC/SC smart card context");
            return 0;
        }
        fprintf(stderr, "inspect-card: failed to establish PC/SC context\n");
        return -1;
    }

    TCHAR buf[MAX_READERS_BUF];
    DWORD len = (DWORD)ARRAY_SIZE(buf);
    s = OPGP_list_readers(ctx, buf, &len, 1 /* SCARD_STATE_PRESENT */);

    char *readers_with_card[64];
    int count = 0;
    if (status_ok(s, true)) {
        for (DWORD j = 0; j < len; ) {
            if (buf[j] == _T('\0')) break;
            char r_utf8[256];
            from_opgp_string(&buf[j], r_utf8, sizeof(r_utf8));
            readers_with_card[count++] = strdup(r_utf8);
            j += (DWORD)_tcslen(&buf[j]) + 1;
            if (count >= 64) break;
        }
    }

    if (count == 0 && reader_opt == NULL) {
        if (out && out->mode == OUTPUT_FORMAT_JSON) {
            gpshell3_output_add_bool(out, "cardPresent", false);
            cJSON *arr = cJSON_CreateArray();
            gpshell3_output_add_array(out, "readers", arr);
            gpshell3_output_add_string(out, "message", "No smart card readers with an inserted card found");
        } else {
            printf("No smart card readers with an inserted card found.\n");
        }
        OPGP_release_context(&ctx);
        return 0;
    }

    if (count > 1 && reader_opt == NULL) {
        if (out && out->mode == OUTPUT_FORMAT_JSON) {
            gpshell3_output_add_bool(out, "cardPresent", false);
            gpshell3_output_add_bool(out, "multipleCards", true);
            cJSON *arr = cJSON_CreateArray();
            for (int k = 0; k < count; k++) {
                cJSON_AddItemToArray(arr, cJSON_CreateString(readers_with_card[k]));
            }
            gpshell3_output_add_array(out, "readers", arr);
            gpshell3_output_add_string(out, "message", "Multiple cards detected. Please specify a reader.");
        } else {
            printf("Multiple cards detected:\n");
            for (int k = 0; k < count; k++) {
                printf("  [%d] %s\n", k, readers_with_card[k]);
            }
            printf("Please specify a reader with --reader <name>.\n");
        }
        for (int k = 0; k < count; k++) free(readers_with_card[k]);
        OPGP_release_context(&ctx);
        return 0;
    }

    const char *target_reader = reader_opt ? reader_opt : (count > 0 ? readers_with_card[0] : NULL);

    OPGP_CARD_INFO card_info; memset(&card_info, 0, sizeof(card_info));
    OPGP_release_context(&ctx);

    if (connect_pcsc(&ctx, &card_info, target_reader, NULL, 0, 0) != 0) {
        if (out && out->mode == OUTPUT_FORMAT_JSON) {
            gpshell3_output_add_bool(out, "cardPresent", false);
            if (target_reader) gpshell3_output_add_string(out, "reader", target_reader);
            gpshell3_output_add_string(out, "message", "Failed to connect to card in reader");
        } else {
            fprintf(stderr, "Failed to connect to card in reader %s\n", target_reader ? target_reader : "default");
        }
        for (int k = 0; k < count; k++) free(readers_with_card[k]);
        return 0;
    }

    char connected_reader_utf8[256] = { 0 };
    if (g_last_connected_reader[0]) {
        snprintf(connected_reader_utf8, sizeof(connected_reader_utf8), "%s", g_last_connected_reader);
    } else if (target_reader) {
        snprintf(connected_reader_utf8, sizeof(connected_reader_utf8), "%s", target_reader);
    }

    select_isd(ctx, card_info, NULL, NULL);

    char isd_hex[64] = { 0 };
    if (g_selected_isd_len > 0) {
        inspect_bytes_to_hex(g_selected_isd, g_selected_isd_len, isd_hex, sizeof(isd_hex));
    }

    OPGP_CPLC cplc_data;
    bool has_cplc = status_ok(OPGP_get_cplc(ctx, card_info, NULL, &cplc_data), false);

    GP211_CARD_RECOGNITION_DATA rec_data;
    bool has_rec = status_ok(GP211_get_card_recognition_data(ctx, card_info, NULL, &rec_data), false);

    BYTE iin_data[64]; DWORD iin_len = sizeof(iin_data);
    bool has_iin = status_ok(GP211_get_data(ctx, card_info, NULL, (BYTE *)GP211_GET_DATA_ISSUER_IDENTIFICATION_NUMBER, iin_data, &iin_len), false);

    BYTE cin_data[64]; DWORD cin_len = sizeof(cin_data);
    bool has_cin = status_ok(GP211_get_data(ctx, card_info, NULL, (BYTE *)GP211_GET_DATA_CARD_IMAGE_NUMBER, cin_data, &cin_len), false);

    GP211_APPLICATION_DATA apps[64]; DWORD apps_len = sizeof(apps)/sizeof(apps[0]);
    OPGP_ERROR_STATUS s_apps = GP211_get_status(ctx, card_info, NULL, GP211_STATUS_APPLICATIONS, GP211_STATUS_FORMAT_NEW, apps, NULL, &apps_len);
    bool requires_auth = false;
    if (!status_ok(s_apps, false)) {
        DWORD apps_len_legacy = sizeof(apps)/sizeof(apps[0]);
        OPGP_ERROR_STATUS s_apps_leg = GP211_get_status(ctx, card_info, NULL, GP211_STATUS_APPLICATIONS, GP211_STATUS_FORMAT_DEPRECATED, apps, NULL, &apps_len_legacy);
        if (status_ok(s_apps_leg, false)) {
            apps_len = apps_len_legacy;
        } else {
            requires_auth = true;
            apps_len = 0;
        }
    }

    if (out && out->mode == OUTPUT_FORMAT_JSON) {
        gpshell3_output_add_bool(out, "cardPresent", true);
        if (connected_reader_utf8[0]) gpshell3_output_add_string(out, "reader", connected_reader_utf8);
        if (card_info.ATRLength > 0) gpshell3_output_add_hex(out, "atr", card_info.ATR, card_info.ATRLength);
        if (isd_hex[0]) gpshell3_output_add_string(out, "selectedIsd", isd_hex);
        gpshell3_output_add_bool(out, "requiresAuthentication", requires_auth);
        gpshell3_output_add_string(out, "applicationsStatus", requires_auth ? "AUTHENTICATION_REQUIRED" : "AVAILABLE");

        if (has_cplc) {
            gpshell3_output_add_object(out, "cplc", cplc_to_json(&cplc_data));
        }

        cJSON *card_data_obj = cJSON_CreateObject();
        if (has_iin && iin_len > 0) {
            char hex[128]; inspect_bytes_to_hex(iin_data, iin_len, hex, sizeof(hex));
            cJSON_AddStringToObject(card_data_obj, "iin", hex);
        }
        if (has_cin && cin_len > 0) {
            char hex[128]; inspect_bytes_to_hex(cin_data, cin_len, hex, sizeof(hex));
            cJSON_AddStringToObject(card_data_obj, "cin", hex);
        }
        if (has_rec && rec_data.version[0]) {
            cJSON_AddStringToObject(card_data_obj, "cardRecognitionVersion", rec_data.version);
        }
        gpshell3_output_add_object(out, "cardData", card_data_obj);

        cJSON *apps_arr = cJSON_CreateArray();
        for (DWORD i = 0; i < apps_len; i++) {
            cJSON *app = cJSON_CreateObject();
            char a_hex[64]; aid_to_hex_str(&apps[i].aid, a_hex, sizeof(a_hex));
            cJSON_AddStringToObject(app, "aid", a_hex);
            cJSON_AddStringToObject(app, "lifeCycle", lc_to_string(apps[i].lifeCycleState, GP211_STATUS_APPLICATIONS));
            cJSON_AddItemToArray(apps_arr, app);
        }
        gpshell3_output_add_array(out, "applications", apps_arr);
    } else {
        printf("Card present in reader : %s\n", connected_reader_utf8);
        if (card_info.ATRLength > 0) {
            char *atr_hex = gpshell3_bytes_to_hex(card_info.ATR, card_info.ATRLength);
            if (atr_hex) {
                printf("Card ATR               : %s\n", atr_hex);
                free(atr_hex);
            }
        }
        if (isd_hex[0]) printf("Selected ISD AID       : %s\n", isd_hex);
        printf("Requires Authentication: %s\n", requires_auth ? "yes (SW 6982)" : "no");
        printf("Applications Status    : %s\n", requires_auth ? "AUTHENTICATION_REQUIRED" : "AVAILABLE");
        if (has_cplc) {
            printf("\n== CPLC ==\n");
            print_cplc_data(&cplc_data);
        }
        if (has_rec && rec_data.version[0]) {
            printf("\nGP Version             : %s\n", rec_data.version);
        }
    }

    OPGP_card_disconnect(ctx, &card_info);
    OPGP_release_context(&ctx);
    for (int k = 0; k < count; k++) free(readers_with_card[k]);
    return 0;
}

/* 2. inspect-card */
cJSON *gpshell3_cmd_inspect_card_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "reader", "Optional. Smart card reader name or index. Omit to auto-detect.", false);
    return s;
}
cJSON *gpshell3_cmd_inspect_card_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "cardPresent", "Whether a card is present", true);
    gpshell3_schema_add_prop_string(s, "reader", "Connected reader name", false);
    gpshell3_schema_add_prop_string(s, "atr", "Card Answer To Reset (ATR) in hex", false);
    gpshell3_schema_add_prop_string(s, "selectedIsd", "Selected ISD AID (hex)", false);
    gpshell3_schema_add_prop_bool(s, "requiresAuthentication", "Whether card requires authenticated session for further ops", false);
    gpshell3_schema_add_prop_string(s, "applicationsStatus", "Status of application list retrieval ('AVAILABLE', 'AUTHENTICATION_REQUIRED')", false);
    gpshell3_schema_add_prop_object(s, "cplc", "CPLC hardware data", false);
    gpshell3_schema_add_prop_object(s, "cardData", "Card recognition and identification data", false);
    gpshell3_schema_add_prop_array(s, "applications", "Accessible applications", "object", false);
    gpshell3_schema_add_prop_bool(s, "multipleCards", "Whether multiple cards were detected", false);
    gpshell3_schema_add_prop_array(s, "readers", "Available readers", "string", false);
    gpshell3_schema_add_prop_string(s, "message", "Status or guidance message", false);
    return s;
}
int gpshell3_cmd_inspect_card_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_inspect_card");
    const char *reader_opt = NULL;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--reader") && i + 1 < argc) {
            reader_opt = argv[++i];
        } else if (argv[i][0] != '-') {
            reader_opt = argv[i];
        }
    }
    return cmd_inspect_card(reader_opt, out);
}
int gpshell3_cmd_inspect_card_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    const char *reader_opt = NULL;
    if (args && cJSON_IsObject(args)) {
        cJSON *r = cJSON_GetObjectItem(args, "reader");
        if (r && cJSON_IsString(r)) reader_opt = r->valuestring;
    }
    gpshell3_output_set_command(out, "gpshell3_inspect_card");
    return cmd_inspect_card(reader_opt, out);
}

/* 3. hash */
cJSON *gpshell3_cmd_hash_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "capFile", "Path to the Java Card CAP file", true);
    const char *algs[] = {"sha1", "sha256", "sha384", "sha512", "sm3"};
    gpshell3_schema_add_prop_enum(s, "algorithm", "Hash algorithm (default: sha256)", algs, 5, false);
    return s;
}
cJSON *gpshell3_cmd_hash_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "hash", "Hex-encoded cryptographic hash", true);
    gpshell3_schema_add_prop_string(s, "algorithm", "Hash algorithm used", true);
    return s;
}
int gpshell3_cmd_hash_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_hash");
    return cmd_hash(argc, argv, out);
}
int gpshell3_cmd_hash_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_hash_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 4. sign-dap */
cJSON *gpshell3_cmd_sign_dap_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"rsa", "ecc", "aes"};
    gpshell3_schema_add_prop_enum(s, "type", "DAP key type (rsa, ecc, aes)", types, 3, false);
    gpshell3_schema_add_prop_string(s, "hash", "Hash hex string", true);
    gpshell3_schema_add_prop_string(s, "key", "Key (hex string for aes, PEM path for rsa/ecc)", true);
    gpshell3_schema_add_prop_string(s, "outputFile", "Output file for signature", false);
    return s;
}
cJSON *gpshell3_cmd_sign_dap_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "dap", "Hex-encoded DAP signature", true);
    return s;
}
int gpshell3_cmd_sign_dap_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_sign_dap");
    const char *dap_type = "aes";
    int ai = 0;
    if (argc > 0 && (argv[0][0] != '-' || !strcmp(argv[0], "rsa") || !strcmp(argv[0], "ecc") || !strcmp(argv[0], "aes"))) {
        if (!strcmp(argv[0], "rsa") || !strcmp(argv[0], "ecc") || !strcmp(argv[0], "aes")) {
            dap_type = argv[0];
            ai = 1;
        }
    }
    return cmd_sign_dap(dap_type, argc - ai, argv + ai);
}
int gpshell3_cmd_sign_dap_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_sign_dap_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 5. sign-load-token */
cJSON *gpshell3_cmd_sign_load_token_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "key", "Private key (PEM path)", true);
    gpshell3_schema_add_prop_string(s, "loadFileAid", "Load File AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "targetSd", "Target Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "hash", "Load File Data Block Hash (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_sign_load_token_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "token", "Hex-encoded Delegated Management Load Token", true);
    return s;
}
int gpshell3_cmd_sign_load_token_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_sign_load_token");
    return cmd_sign_load_token(argc, argv);
}
int gpshell3_cmd_sign_load_token_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_sign_load_token_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 6. sign-install-token */
cJSON *gpshell3_cmd_sign_install_token_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "key", "Private key (PEM path)", true);
    gpshell3_schema_add_prop_string(s, "loadFileAid", "Load File AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "moduleAid", "Module AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "appletAid", "Applet instance AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "privileges", "Privileges bitfield (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_sign_install_token_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "token", "Hex-encoded Delegated Management Install Token", true);
    return s;
}
int gpshell3_cmd_sign_install_token_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_sign_install_token");
    return cmd_gp211_calculate_install_token(argc, argv);
}
int gpshell3_cmd_sign_install_token_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_sign_install_token_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 7. sign-extradition-token */
cJSON *gpshell3_cmd_sign_extradition_token_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "key", "Private key (PEM path)", true);
    gpshell3_schema_add_prop_string(s, "targetSd", "Target Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "applet", "Application AID to extradite (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_sign_extradition_token_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "token", "Hex-encoded Delegated Management Extradition Token", true);
    return s;
}
int gpshell3_cmd_sign_extradition_token_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_sign_extradition_token");
    return cmd_gp211_calculate_extradition_token(argc, argv);
}
int gpshell3_cmd_sign_extradition_token_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_sign_extradition_token_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 8. sign-update-registry-token */
cJSON *gpshell3_cmd_sign_update_registry_token_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "key", "Private key (PEM path)", true);
    gpshell3_schema_add_prop_string(s, "targetSd", "Target Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "applet", "Application AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "privileges", "Privileges bitfield (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_sign_update_registry_token_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "token", "Hex-encoded Delegated Management Update Registry Token", true);
    return s;
}
int gpshell3_cmd_sign_update_registry_token_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_sign_update_registry_token");
    return cmd_gp211_calculate_update_registry_token(argc, argv);
}
int gpshell3_cmd_sign_update_registry_token_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_sign_update_registry_token_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 9. sign-delete-token */
cJSON *gpshell3_cmd_sign_delete_token_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "key", "Private key (PEM path)", true);
    gpshell3_schema_add_prop_string(s, "aid", "Target AID to delete (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_sign_delete_token_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "token", "Hex-encoded Delegated Management Delete Token", true);
    return s;
}
int gpshell3_cmd_sign_delete_token_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_sign_delete_token");
    return cmd_gp211_calculate_delete_token(argc, argv);
}
int gpshell3_cmd_sign_delete_token_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_sign_delete_token_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 10. verify-delete-receipt */
cJSON *gpshell3_cmd_verify_delete_receipt_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"aes", "des", "rsa", "ecc"};
    gpshell3_schema_add_prop_enum(s, "type", "Key type (aes, des, rsa, ecc)", types, 4, false);
    gpshell3_schema_add_prop_string(s, "key", "Symmetric key hex string", false);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path [:passphrase]", false);
    gpshell3_schema_add_prop_string(s, "receipt", "Response APDU hex string containing receipt payload", true);
    return s;
}
cJSON *gpshell3_cmd_verify_delete_receipt_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "valid", "True if receipt is cryptographically valid", true);
    return s;
}
int gpshell3_cmd_verify_delete_receipt_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_verify_delete_receipt");
    int rc = cmd_verify_delete_receipt(argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "valid", true);
    return rc;
}
int gpshell3_cmd_verify_delete_receipt_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_verify_delete_receipt_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 11. verify-load-receipt */
cJSON *gpshell3_cmd_verify_load_receipt_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"aes", "des", "rsa", "ecc"};
    gpshell3_schema_add_prop_enum(s, "type", "Key type (aes, des, rsa, ecc)", types, 4, false);
    gpshell3_schema_add_prop_string(s, "key", "Symmetric key hex string", false);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path [:passphrase]", false);
    gpshell3_schema_add_prop_string(s, "aid", "Load File AID (hex)", false);
    gpshell3_schema_add_prop_string(s, "receipt", "Response APDU hex string containing receipt payload", true);
    return s;
}
cJSON *gpshell3_cmd_verify_load_receipt_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "valid", "True if receipt is cryptographically valid", true);
    return s;
}
int gpshell3_cmd_verify_load_receipt_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_verify_load_receipt");
    int rc = cmd_verify_load_receipt(argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "valid", true);
    return rc;
}
int gpshell3_cmd_verify_load_receipt_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_verify_load_receipt_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 12. verify-install-receipt */
cJSON *gpshell3_cmd_verify_install_receipt_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"aes", "des", "rsa", "ecc"};
    gpshell3_schema_add_prop_enum(s, "type", "Key type (aes, des, rsa, ecc)", types, 4, false);
    gpshell3_schema_add_prop_string(s, "key", "Symmetric key hex string", false);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path [:passphrase]", false);
    gpshell3_schema_add_prop_string(s, "aid", "Applet instance AID (hex)", false);
    gpshell3_schema_add_prop_string(s, "receipt", "Response APDU hex string containing receipt payload", true);
    return s;
}
cJSON *gpshell3_cmd_verify_install_receipt_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "valid", "True if receipt is cryptographically valid", true);
    return s;
}
int gpshell3_cmd_verify_install_receipt_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_verify_install_receipt");
    int rc = cmd_verify_install_receipt(argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "valid", true);
    return rc;
}
int gpshell3_cmd_verify_install_receipt_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_verify_install_receipt_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 13. verify-move-receipt */
cJSON *gpshell3_cmd_verify_move_receipt_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"aes", "des", "rsa", "ecc"};
    gpshell3_schema_add_prop_enum(s, "type", "Key type (aes, des, rsa, ecc)", types, 4, false);
    gpshell3_schema_add_prop_string(s, "key", "Symmetric key hex string", false);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path [:passphrase]", false);
    gpshell3_schema_add_prop_string(s, "aid", "Applet AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "oldSd", "Old Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "newSd", "New Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "receipt", "Response APDU hex string containing receipt payload", true);
    return s;
}
cJSON *gpshell3_cmd_verify_move_receipt_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "valid", "True if receipt is cryptographically valid", true);
    return s;
}
int gpshell3_cmd_verify_move_receipt_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_verify_move_receipt");
    int rc = cmd_verify_move_receipt(argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "valid", true);
    return rc;
}
int gpshell3_cmd_verify_move_receipt_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_verify_move_receipt_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 14. verify-registry-update-receipt */
cJSON *gpshell3_cmd_verify_registry_update_receipt_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"aes", "des", "rsa", "ecc"};
    gpshell3_schema_add_prop_enum(s, "type", "Key type (aes, des, rsa, ecc)", types, 4, false);
    gpshell3_schema_add_prop_string(s, "key", "Symmetric key hex string", false);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path [:passphrase]", false);
    gpshell3_schema_add_prop_string(s, "aid", "Applet AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "oldSd", "Old Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "newSd", "New Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "privileges", "Privileges list (e.g. sd,token)", true);
    gpshell3_schema_add_prop_string(s, "receipt", "Response APDU hex string containing receipt payload", true);
    return s;
}
cJSON *gpshell3_cmd_verify_registry_update_receipt_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "valid", "True if receipt is cryptographically valid", true);
    return s;
}
int gpshell3_cmd_verify_registry_update_receipt_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)session;
    gpshell3_output_set_command(out, "gpshell3_verify_registry_update_receipt");
    int rc = cmd_verify_registry_update_receipt(argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "valid", true);
    return rc;
}
int gpshell3_cmd_verify_registry_update_receipt_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_verify_registry_update_receipt_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 15. list-apps */
cJSON *gpshell3_cmd_list_apps_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_list_apps_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_array(s, "securityDomains", "List of Security Domains", "object", false);
    gpshell3_schema_add_prop_array(s, "applications", "List of installed Applications", "object", false);
    gpshell3_schema_add_prop_array(s, "loadFiles", "List of Executable Load Files", "object", false);
    return s;
}
int gpshell3_cmd_list_apps_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_list_apps");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "list-apps requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_list_apps(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_list_apps_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_list_apps_cli(session, 0, NULL, out);
}

/* 16. list-keys */
cJSON *gpshell3_cmd_list_keys_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_list_keys_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_array(s, "keys", "List of key templates", "object", true);
    return s;
}
int gpshell3_cmd_list_keys_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_list_keys");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "list-keys requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_list_keys(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_list_keys_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_list_keys_cli(session, 0, NULL, out);
}

/* 17. cplc */
cJSON *gpshell3_cmd_cplc_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_cplc_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_object(s, "cplc", "Parsed CPLC information", false);
    gpshell3_schema_add_prop_string(s, "raw", "Raw CPLC data (hex)", false);
    return s;
}
int gpshell3_cmd_cplc_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_cplc");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "cplc requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_cplc(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_cplc_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_cplc_cli(session, 0, NULL, out);
}

/* 18. card-data */
cJSON *gpshell3_cmd_card_data_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_card_data_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "cardData", "Card data (tag 0x0066)", false);
    return s;
}
int gpshell3_cmd_card_data_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_card_data");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "card-data requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_card_data(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_card_data_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_card_data_cli(session, 0, NULL, out);
}

/* 19. iin */
cJSON *gpshell3_cmd_iin_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_iin_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "iin", "IIN hex", true);
    return s;
}
int gpshell3_cmd_iin_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_iin");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "iin requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_iin(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_iin_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_iin_cli(session, 0, NULL, out);
}

/* 20. cin */
cJSON *gpshell3_cmd_cin_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_cin_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "cin", "CIN hex", true);
    return s;
}
int gpshell3_cmd_cin_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_cin");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "cin requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_cin(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_cin_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_cin_cli(session, 0, NULL, out);
}

/* 21. card-info */
cJSON *gpshell3_cmd_card_info_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_card_info_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "globalPlatformVersion", "GlobalPlatform specification version", false);
    gpshell3_schema_add_prop_array(s, "scpList", "Supported SCP protocols and implementations", "object", false);
    gpshell3_schema_add_prop_string(s, "cardConfigurationDetails", "Card configuration details (hex)", false);
    gpshell3_schema_add_prop_string(s, "cardChipDetails", "Card/chip details (hex)", false);
    return s;
}
int gpshell3_cmd_card_info_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_card_info");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "card-info requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_card_info(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_card_info_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_card_info_cli(session, 0, NULL, out);
}

/* 22. card-cap */
cJSON *gpshell3_cmd_card_cap_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_card_cap_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_array(s, "scpList", "SCP capabilities", "object", false);
    gpshell3_schema_add_prop_string(s, "ssdPrivileges", "SSD privileges", false);
    gpshell3_schema_add_prop_string(s, "appPrivileges", "Application privileges", false);
    return s;
}
int gpshell3_cmd_card_cap_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_card_cap");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "card-cap requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_card_capability(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_card_cap_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_card_cap_cli(session, 0, NULL, out);
}

/* 23. card-resources */
cJSON *gpshell3_cmd_card_resources_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_card_resources_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "numInstalledApplications", "Number of installed applications", false);
    gpshell3_schema_add_prop_int(s, "freeNonVolatileMemory", "Free non-volatile memory in bytes", false);
    gpshell3_schema_add_prop_int(s, "freeVolatileMemory", "Free volatile memory in bytes", false);
    return s;
}
int gpshell3_cmd_card_resources_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_card_resources");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "card-resources requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_card_resources(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_card_resources_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_card_resources_cli(session, 0, NULL, out);
}

/* 24. div-data */
cJSON *gpshell3_cmd_div_data_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_div_data_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "diversificationData", "Diversification data (hex)", true);
    return s;
}
int gpshell3_cmd_div_data_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_div_data");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "div-data requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_diversification(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_div_data_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_div_data_cli(session, 0, NULL, out);
}

/* 25. seq-counter */
cJSON *gpshell3_cmd_seq_counter_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_seq_counter_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "sequenceCounter", "Sequence counter", true);
    return s;
}
int gpshell3_cmd_seq_counter_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_seq_counter");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "seq-counter requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_seq_counter(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_seq_counter_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_seq_counter_cli(session, 0, NULL, out);
}

/* 26. confirm-counter */
cJSON *gpshell3_cmd_confirm_counter_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_confirm_counter_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "confirmationCounter", "Confirmation counter", true);
    return s;
}
int gpshell3_cmd_confirm_counter_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_confirm_counter");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "confirm-counter requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_confirm_counter(session->ctx, session->info, &session->sec, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_confirm_counter_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_confirm_counter_cli(session, 0, NULL, out);
}

/* 27. scp11-cert-data */
cJSON *gpshell3_cmd_scp11_cert_data_input_schema(void) { return gpshell3_schema_object(); }
cJSON *gpshell3_cmd_scp11_cert_data_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "certificates", "SCP11 certificate data", true);
    return s;
}
int gpshell3_cmd_scp11_cert_data_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    (void)argc; (void)argv;
    gpshell3_output_set_command(out, "gpshell3_scp11_cert_data");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "scp11-cert-data requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_scp11_cert_data(session->ctx, session->info, &session->sec);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_scp11_cert_data_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    (void)args;
    return gpshell3_cmd_scp11_cert_data_cli(session, 0, NULL, out);
}

/* 28. store-iin */
cJSON *gpshell3_cmd_store_iin_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "iin", "Issuer Identification Number (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_store_iin_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "stored", "True on success", true);
    return s;
}
int gpshell3_cmd_store_iin_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_store_iin");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "store-iin requires active session"); return -1; }
    if (argc < 1) { gpshell3_report_error(out, "USAGE", "Usage: store-iin <identification number>"); return -1; }
    BYTE bcd[64]; DWORD bcdLen = sizeof(bcd);
    OPGP_ERROR_STATUS status = OPGP_build_bcd_encoding(argv[0], bcd, &bcdLen);
    if (!status_ok(status, false)) { gpshell3_report_error(out, "BCD_ERROR", "BCD encoding failed"); return -1; }
    BYTE tlv[128]; DWORD tlvLen = 0;
    tlv[tlvLen++] = 0x42; tlv[tlvLen++] = (BYTE)bcdLen;
    memcpy(tlv + tlvLen, bcd, bcdLen); tlvLen += bcdLen;
    status = GP211_store_data(session->ctx, session->info, &session->sec, STORE_DATA_ENCRYPTION_NO_INFORMATION, STORE_DATA_FORMAT_BER_TLV, false, tlv, tlvLen);
    if (!status_ok(status, false)) { gpshell3_report_opgp_error(out, NULL, status, "GP211_store_data failed"); return -1; }
    if (out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "stored", true);
    return 0;
}
int gpshell3_cmd_store_iin_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_store_iin_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 29. store-cin */
cJSON *gpshell3_cmd_store_cin_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "cin", "Card Image Number (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_store_cin_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "stored", "True on success", true);
    return s;
}
int gpshell3_cmd_store_cin_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_store_cin");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "store-cin requires active session"); return -1; }
    if (argc < 1) { gpshell3_report_error(out, "USAGE", "Usage: store-cin <identification number>"); return -1; }
    BYTE bcd[64]; DWORD bcdLen = sizeof(bcd);
    OPGP_ERROR_STATUS status = OPGP_build_bcd_encoding(argv[0], bcd, &bcdLen);
    if (!status_ok(status, false)) { gpshell3_report_error(out, "BCD_ERROR", "BCD encoding failed"); return -1; }
    BYTE tlv[128]; DWORD tlvLen = 0;
    tlv[tlvLen++] = 0x45; tlv[tlvLen++] = (BYTE)bcdLen;
    memcpy(tlv + tlvLen, bcd, bcdLen); tlvLen += bcdLen;
    status = GP211_store_data(session->ctx, session->info, &session->sec, STORE_DATA_ENCRYPTION_NO_INFORMATION, STORE_DATA_FORMAT_BER_TLV, false, tlv, tlvLen);
    if (!status_ok(status, false)) { gpshell3_report_opgp_error(out, NULL, status, "GP211_store_data failed"); return -1; }
    if (out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "stored", true);
    return 0;
}
int gpshell3_cmd_store_cin_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_store_cin_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 30. scp11-store-cert */
cJSON *gpshell3_cmd_scp11_store_cert_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "certFile", "Path to certificate file", true);
    return s;
}
cJSON *gpshell3_cmd_scp11_store_cert_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "stored", "True on success", true);
    return s;
}
int gpshell3_cmd_scp11_store_cert_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_scp11_store_cert");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "scp11-store-cert requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_scp11_store_cert(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out) {
        if (out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "stored", true);
        else fprintf(out->out_stream ? out->out_stream : stdout, "Store data successful\n");
    }
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_scp11_store_cert_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_scp11_store_cert_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 31. scp11-store-ca-id */
cJSON *gpshell3_cmd_scp11_store_ca_id_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "caKeyId", "CA Key Identifier (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_scp11_store_ca_id_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "stored", "True on success", true);
    return s;
}
int gpshell3_cmd_scp11_store_ca_id_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_scp11_store_ca_id");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "scp11-store-ca-id requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_scp11_store_ca_id(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "stored", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_scp11_store_ca_id_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_scp11_store_ca_id_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 32. install */
cJSON *gpshell3_cmd_install_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "capFile", "Path to CAP file", false);
    gpshell3_schema_add_prop_bool(s, "loadOnly", "Only load", false);
    gpshell3_schema_add_prop_bool(s, "installOnly", "Only install instance", false);
    gpshell3_schema_add_prop_string(s, "loadFile", "Load File AID (hex)", false);
    gpshell3_schema_add_prop_string(s, "module", "Module AID (hex)", false);
    gpshell3_schema_add_prop_string(s, "applet", "Applet instance AID (hex)", false);
    gpshell3_schema_add_prop_string(s, "privileges", "Privileges list", false);
    gpshell3_schema_add_prop_string(s, "params", "Install params (hex)", false);
    gpshell3_schema_add_prop_string(s, "hash", "Load file hash", false);
    gpshell3_schema_add_prop_string(s, "dap", "DAP signature", false);
    gpshell3_schema_add_prop_string(s, "dapSd", "DAP security domain AID", false);
    gpshell3_schema_add_prop_string(s, "loadToken", "Load token", false);
    gpshell3_schema_add_prop_string(s, "installToken", "Install token", false);
    return s;
}
cJSON *gpshell3_cmd_install_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "installed", "True on success", true);
    return s;
}
int gpshell3_cmd_install_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_install");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "install requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_install(session->ctx, session->info, &session->sec, argc, argv, out);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "installed", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_install_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_install_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 33. install-sd */
cJSON *gpshell3_cmd_install_sd_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "instanceAid", "Security Domain instance AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "privileges", "Security Domain privileges", false);
    gpshell3_schema_add_prop_string(s, "loadFile", "Load file AID", false);
    gpshell3_schema_add_prop_string(s, "module", "Module AID", false);
    return s;
}
cJSON *gpshell3_cmd_install_sd_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "installed", "True on success", true);
    return s;
}
int gpshell3_cmd_install_sd_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_install_sd");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "install-sd requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_install_sd(session->ctx, session->info, &session->sec, argc, argv,
                            1, 0, 0, "mac+enc", 0, NULL, NULL, NULL, NULL, 16, NULL, NULL, out);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "installed", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_install_sd_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv_with_operand(args, &argc, "instanceAid");
    int rc = gpshell3_cmd_install_sd_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 34. delete */
cJSON *gpshell3_cmd_delete_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "aid", "Application or Package AID (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_delete_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "deleted", "True on success", true);
    return s;
}
int gpshell3_cmd_delete_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_delete");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "delete requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_delete(session->ctx, session->info, &session->sec, argc, argv, out);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "deleted", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_delete_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_delete_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 35. update-registry */
cJSON *gpshell3_cmd_update_registry_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "aid", "Required. Application AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "sdAid", "Optional. Associated Security Domain AID (hex)", false);
    gpshell3_schema_add_prop_string(s, "privileges", "Optional. New privileges list (comma-separated or hex)", false);
    gpshell3_schema_add_prop_string(s, "token", "Optional. Delegated Management Update Registry Token (hex)", false);
    return s;
}
cJSON *gpshell3_cmd_update_registry_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "updated", "True on success", true);
    return s;
}
int gpshell3_cmd_update_registry_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_update_registry");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "update-registry requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_update_registry(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "updated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_update_registry_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_update_registry_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 36. move */
cJSON *gpshell3_cmd_move_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "aid", "Application AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "newSd", "New Security Domain AID (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_move_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "moved", "True on success", true);
    return s;
}
int gpshell3_cmd_move_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_move");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "move requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_move(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "moved", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_move_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_move_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 37. put-key */
cJSON *gpshell3_cmd_put_key_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "keySetVersion", "Required. Existing Key Set Version to replace, or 0/1 to add a new key set.", true);
    gpshell3_schema_add_prop_int(s, "newKeySetVersion", "Required. New Key Set Version to assign to the key set.", true);
    gpshell3_schema_add_prop_int(s, "keyIndex", "Optional. Key index (default: 0 or 1).", false);
    const char *ktypes[] = {"3des", "aes", "rsa", "ecc", "ecc-private"};
    gpshell3_schema_add_prop_enum(s, "keyType", "Optional. Key type (default: aes).", ktypes, 5, false);
    gpshell3_schema_add_prop_string(s, "key", "Hex key data (required for symmetric and ecc-private keys).", false);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path with optional :passphrase (required for rsa and ecc keys).", false);
    const char *ecc_modes[] = {"explicit", "reference"};
    gpshell3_schema_add_prop_enum(s, "eccCurve", "Optional. ECC curve parameter mode (default: explicit).", ecc_modes, 2, false);
    return s;
}
cJSON *gpshell3_cmd_put_key_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "keysUpdated", "True on success", true);
    return s;
}
int gpshell3_cmd_put_key_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_put_key");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "put-key requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_put_key(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "keysUpdated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_put_key_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_put_key_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 38. put-auth */
cJSON *gpshell3_cmd_put_auth_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "keySetVersion", "Key set version", false);
    gpshell3_schema_add_prop_int(s, "newKeySetVersion", "Destination key version", false);
    gpshell3_schema_add_prop_string(s, "key", "Shared key value (hex), or supply enc, mac and dek", false);
    gpshell3_schema_add_prop_string(s, "enc", "New ENC key in hex", false);
    gpshell3_schema_add_prop_string(s, "mac", "New MAC key in hex", false);
    gpshell3_schema_add_prop_string(s, "dek", "New DEK in hex", false);
    gpshell3_schema_add_prop_string(s, "type", "aes, sm4 (SCP04), or 3des", false);
    gpshell3_schema_add_prop_int(s, "targetScp", "Set to 4 to load SCP04 keys over SCP03 or SCP04", false);
    gpshell3_schema_add_prop_string(s, "targetAid", "Destination Security Domain AID in hex", false);
    gpshell3_schema_add_prop_string(s, "configList", "Replace the SD configuration list with these hex bytes", false);
    gpshell3_schema_add_prop_string(s, "keyConfigs", "Optional configuration IDs for this key set in hex", false);
    return s;
}
cJSON *gpshell3_cmd_put_auth_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "authUpdated", "True on success", true);
    return s;
}
int gpshell3_cmd_put_auth_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_put_auth");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "put-auth requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_put_auth(session->ctx, session->info, &session->sec, argc, argv, out);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "authUpdated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_put_auth_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_put_auth_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 39. put-dm-token */
cJSON *gpshell3_cmd_put_dm_token_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "keySetVersion", "Key set version", true);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path", true);
    gpshell3_schema_add_prop_string(s, "tokenType", "Token key type", false);
    gpshell3_schema_add_prop_int(s, "newKeySetVersion", "Destination key version", false);
    return s;
}
cJSON *gpshell3_cmd_put_dm_token_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "tokenUpdated", "True on success", true);
    return s;
}
int gpshell3_cmd_put_dm_token_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_put_dm_token");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "put-dm-token requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_put_dm_token(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "tokenUpdated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_put_dm_token_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv_with_operand(args, &argc, "pem");
    int rc = gpshell3_cmd_put_dm_token_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 40. put-dm-receipt */
cJSON *gpshell3_cmd_put_dm_receipt_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "keySetVersion", "Key set version", true);
    gpshell3_schema_add_prop_string(s, "key", "Receipt key (hex)", true);
    gpshell3_schema_add_prop_string(s, "receiptType", "Receipt key type", false);
    gpshell3_schema_add_prop_int(s, "newKeySetVersion", "Destination key version", false);
    return s;
}
cJSON *gpshell3_cmd_put_dm_receipt_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "receiptUpdated", "True on success", true);
    return s;
}
int gpshell3_cmd_put_dm_receipt_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_put_dm_receipt");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "put-dm-receipt requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_put_dm_receipt(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "receiptUpdated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_put_dm_receipt_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv_with_operand(args, &argc, "key");
    int rc = gpshell3_cmd_put_dm_receipt_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 41. put-dap-key */
cJSON *gpshell3_cmd_put_dap_key_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "keySetVersion", "Key set version", true);
    gpshell3_schema_add_prop_string(s, "pem", "PEM file path", true);
    gpshell3_schema_add_prop_string(s, "keyType", "DAP key type", false);
    gpshell3_schema_add_prop_int(s, "newKeySetVersion", "Destination key version", false);
    return s;
}
cJSON *gpshell3_cmd_put_dap_key_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "dapKeyUpdated", "True on success", true);
    return s;
}
int gpshell3_cmd_put_dap_key_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_put_dap_key");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "put-dap-key requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_put_dap_key(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "dapKeyUpdated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_put_dap_key_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv_with_operand(args, &argc, "pem");
    int rc = gpshell3_cmd_put_dap_key_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 42. del-key */
cJSON *gpshell3_cmd_del_key_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_int(s, "keySetVersion", "Key set version", true);
    return s;
}
cJSON *gpshell3_cmd_del_key_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "deleted", "True on success", true);
    return s;
}
int gpshell3_cmd_del_key_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_del_key");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "del-key requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_del_key(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "deleted", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_del_key_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_del_key_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 43. apdu */
cJSON *gpshell3_cmd_apdu_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "apdu", "APDU hex string", true);
    return s;
}
cJSON *gpshell3_cmd_apdu_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "response", "Response APDU hex string", true);
    gpshell3_schema_add_prop_string(s, "statusWord", "4-digit hex Status Word (e.g. 9000)", false);
    gpshell3_schema_add_prop_string(s, "data", "Response data hex without status word", false);
    gpshell3_schema_add_prop_array(s, "responses", "Array of APDU responses if multiple sent", "object", false);
    return s;
}
int gpshell3_cmd_apdu_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_apdu");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "apdu requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_apdu(session->ctx, session->info, session->is_authenticated ? &session->sec : NULL, argc, argv, out);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_apdu_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_apdu_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 44. status */
cJSON *gpshell3_cmd_status_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    const char *types[] = {"isd", "sd", "app", "sd-app"};
    gpshell3_schema_add_prop_enum(s, "elementType", "Element type", types, 4, true);
    gpshell3_schema_add_prop_string(s, "aid", "Target AID (hex)", true);
    const char *states[] = {"locked", "terminated", "personalized", "selectable", "unlocked"};
    gpshell3_schema_add_prop_enum(s, "state", "Target life cycle state", states, 5, true);
    return s;
}
cJSON *gpshell3_cmd_status_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "updated", "True on success", true);
    return s;
}
int gpshell3_cmd_status_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_status");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "status requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_status(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "updated", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_status_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    int argc = 0; char **argv = json_to_argv(args, &argc);
    int rc = gpshell3_cmd_status_cli(session, argc, argv, out);
    free_argv(argc, argv);
    return rc;
}

/* 45. store */
cJSON *gpshell3_cmd_store_input_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_string(s, "aid", "Destination application or Security Domain AID (hex)", true);
    gpshell3_schema_add_prop_string(s, "format", "noinfo, dgi, or ber", false);
    gpshell3_schema_add_prop_string(s, "encryption", "noinfo, app, or enc", false);
    gpshell3_schema_add_prop_bool(s, "response", "Request response data", false);
    gpshell3_schema_add_prop_string(s, "data", "Raw data to store (hex)", true);
    return s;
}
cJSON *gpshell3_cmd_store_output_schema(void) {
    cJSON *s = gpshell3_schema_object();
    gpshell3_schema_add_prop_bool(s, "stored", "True on success", true);
    return s;
}
int gpshell3_cmd_store_cli(gpshell3_session_t *session, int argc, char **argv, gpshell3_output_ctx_t *out) {
    gpshell3_output_set_command(out, "gpshell3_store");
    if (!session || !session->is_connected) { gpshell3_report_error(out, "SESSION_REQUIRED", "store requires active session"); return -1; }
    sync_session_globals_to(session);
    int rc = cmd_store(session->ctx, session->info, &session->sec, argc, argv);
    if (rc == 0 && out && out->mode == OUTPUT_FORMAT_JSON) gpshell3_output_add_bool(out, "stored", true);
    sync_session_globals_from(session);
    return rc;
}
int gpshell3_cmd_store_cmd(gpshell3_session_t *session, cJSON *args, gpshell3_output_ctx_t *out) {
    char *argv[8];
    int argc = 0;
    const char *options[] = {"encryption", "format"};
    char *flags[] = {"--encryption", "--format"};
    for (size_t i = 0; i < 2; i++) {
        char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(args, options[i]));
        if (value) {
            argv[argc++] = flags[i];
            argv[argc++] = value;
        }
    }
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(args, "response"))) {
        argv[argc++] = "--response";
        argv[argc++] = "true";
    }
    char *aid = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(args, "aid"));
    char *data = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(args, "data"));
    if (!aid || !data) {
        gpshell3_report_error(out, "INVALID_ARGUMENT", "store requires aid and data");
        return -1;
    }
    argv[argc++] = aid;
    argv[argc++] = data;
    return gpshell3_cmd_store_cli(session, argc, argv, out);
}
