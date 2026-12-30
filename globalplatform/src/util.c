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

#include "util.h"
#include "globalplatform/errorcodes.h"
#include "globalplatform/stringify.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

/**
 * \param b [in] The Le BYTE.
 * \return Value of b.
 */
DWORD convert_byte(BYTE b) {
	return (b == 0) ? 256 : b;
}

/**
 * \param buf [in] The buffer.
 * \param offset [in] The offset in the buffer.
 * \return the unsigned int value.
 */
DWORD get_int(PBYTE buf, DWORD offset) {
	return ((buf[offset] & 0xFF) << 24) | ((buf[offset+1] & 0xFF) << 16) | ((buf[offset+2] & 0xFF) << 8) | (buf[offset+3] & 0xFF);
}

/**
 * \param buf [in] The buffer.
 * \param offset [in] The offset in the buffer.
 * \param numLength The length of the number.
 * \return the unsigned int value.
 */
DWORD get_number(PBYTE buf, DWORD offset, BYTE numLength) {
	if (numLength == 1) {
		return buf[offset];
	}
	if (numLength == 2) {
		return get_short(buf, offset);
	}
	if (numLength == 3) {
		return buf[offset] << 16 | get_short(buf, offset+1);
	}
	if (numLength == 4) {
		return get_int(buf, offset);
	}
	return 0;
}

/**
 * \param buf [in] The buffer.
 * \param offset [in] The offset in the buffer.
 * \return the unsigned short int value.
 */
DWORD get_short(PBYTE buf, DWORD offset) {
	return ((buf[offset] & 0xFF) << 8) | (buf[offset+1] & 0xFF);
}

/**
 * The tag must be coded on at most two octet and the length must be < 65535.
 * \param buffer [in] The buffer.
 * \param length [in] The length of the buffer.
 * \param *tlv [out] the returned TLV struct.
 * \return -1 in case of error, consumed length otherwise.
 */
LONG read_TLV(const BYTE *buffer, DWORD length, TLV *tlv) {
	LONG result;
	DWORD offset = 0;
	DWORD numLengthOctets;
	BYTE l1;
	BYTE tag1, tag2;
	if (length < 1) {
		result = -1;
		goto end;
	}
	tag1 = buffer[offset++];
	// if bit 5 to 1 = 11111 not a single octet
	if ((tag1 & 31) == 31) {
		// we support only tags with two octets, so bit 8 must be not set to
		// mark this octet as last octet
		if (length < offset+1) {
			result = -1;
			goto end;
		}
		tag2 = buffer[offset++];
		if ((tag2 & 0x80) != 0) {
			result = -1;
			goto end;
		}
		tlv->tag = ((tag1 << 8) | tag2);
	} else {
		tlv->tag = tag1;
	}

	if (length < offset+1) {
		result = -1;
		goto end;
	}
	l1 = buffer[offset++];
	if ((l1 & 0x80) != 0) {
		numLengthOctets = l1 & 127;
		// we support only 65535
		if (numLengthOctets < 1 || numLengthOctets > 2 || length - offset < numLengthOctets) {
			result = -1;
			goto end;
		}
		tlv->length = buffer[offset++];
		if (numLengthOctets == 2) {
			tlv->length = (tlv->length << 8) | buffer[offset++];
		}
	} else {
		tlv->length = l1;
	}
	if (tlv->length > length - offset) {
		result = -1;
		goto end;
	}
	if (tlv->length > sizeof(tlv->value)) {
		if (tlv->extendedValue == NULL) {
			result = -1;
			goto end;
		}
		memmove(tlv->extendedValue, buffer+offset, tlv->length);
	} else {
		memmove(tlv->value, buffer+offset, tlv->length);
	}
	offset += tlv->length;
	result = offset;
	tlv->tlvLength = result;
end:
	return result;
}

LONG parse_simple_tlv(const BYTE *buffer, DWORD length, GP_SIMPLE_TLV *tlv) {
	DWORD offset = 0;
	BYTE firstTagOctet;
	BYTE firstLengthOctet;
	DWORD numLengthOctets;
	DWORD valueLength = 0;
	DWORD i;

	if (buffer == NULL || tlv == NULL || length < 2) {
		return -1;
	}

	firstTagOctet = buffer[offset++];
	if ((firstTagOctet & 0x1F) == 0x1F) {
		BYTE secondTagOctet;
		if (length < offset + 1) {
			return -1;
		}
		secondTagOctet = buffer[offset++];
		if ((secondTagOctet & 0x80) != 0) {
			return -1;
		}
		tlv->tag = (USHORT)((firstTagOctet << 8) | secondTagOctet);
	} else {
		tlv->tag = firstTagOctet;
	}

	if (length < offset + 1) {
		return -1;
	}
	firstLengthOctet = buffer[offset++];
	if ((firstLengthOctet & 0x80) != 0) {
		numLengthOctets = firstLengthOctet & 0x7F;
		if (numLengthOctets == 0 || numLengthOctets > 2 || length < offset + numLengthOctets) {
			return -1;
		}
		for (i = 0; i < numLengthOctets; i++) {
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
	tlv->tlvLength = offset + valueLength;
	return (LONG)tlv->tlvLength;
}

OPGP_ERROR_STATUS append_tlv(PBYTE buffer, DWORD bufferSize, PDWORD offset, USHORT tag, const BYTE *value, DWORD valueLength) {
	OPGP_ERROR_STATUS status;
	LONG lengthFieldLength;

	if (buffer == NULL || offset == NULL) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INVALID_RESPONSE_DATA, OPGP_stringify_error(OPGP_ERROR_INVALID_RESPONSE_DATA));
		return status;
	}
	if (valueLength > 0xFFFF) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_COMMAND_TOO_LARGE, OPGP_stringify_error(OPGP_ERROR_COMMAND_TOO_LARGE));
		return status;
	}

	if (tag > 0xFF) {
		if (*offset + 2 > bufferSize) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			return status;
		}
		buffer[(*offset)++] = (BYTE)(tag >> 8);
		buffer[(*offset)++] = (BYTE)(tag & 0xFF);
	} else {
		if (*offset + 1 > bufferSize) {
			OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
			return status;
		}
		buffer[(*offset)++] = (BYTE)tag;
	}

	lengthFieldLength = write_TLV_length(buffer, *offset, bufferSize - *offset, (USHORT)valueLength);
	if (lengthFieldLength < 0) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		return status;
	}
	*offset += (DWORD)lengthFieldLength;

	if (*offset + valueLength > bufferSize) {
		OPGP_ERROR_CREATE_ERROR(status, OPGP_ERROR_INSUFFICIENT_BUFFER, OPGP_stringify_error(OPGP_ERROR_INSUFFICIENT_BUFFER));
		return status;
	}
	if (valueLength > 0 && value != NULL) {
		memcpy(buffer + *offset, value, valueLength);
	}
	*offset += valueLength;

	OPGP_ERROR_CREATE_NO_ERROR(status);
	return status;
}

LONG parse_apdu_case(PBYTE apduCommand, DWORD apduCommandLength, PBYTE caseAPDU, PDWORD lc, PDWORD le) {
	*le = 0;
	*lc = 0;
	// Determine which type of Exchange between the reader
	if (apduCommandLength < 4) {
		return -1;
	}
	if (apduCommandLength == 4) {
		// Case 1 short
		*caseAPDU = 1;
		return 0;
	}
	// Extended APDU
	if (apduCommand[4] == 0 && apduCommandLength >= 7) {
		if (apduCommandLength == 7) {
			// Case 2 extended
			*caseAPDU = 2;
			*le = (apduCommand[5] << 8) | apduCommand[6];
			if (*le == 0) *le = 65536;
		} else {
			*lc = (apduCommand[5] << 8) | apduCommand[6];
			if (*lc + 7 == apduCommandLength) {
				// Case 3 extended
				*caseAPDU = 3;
			} else if (*lc + 7 + 2 == apduCommandLength) {
				// Case 4 extended
				*caseAPDU = 4;
				*le = (apduCommand[apduCommandLength - 2] << 8) | apduCommand[apduCommandLength - 1];
				if (*le == 0) *le = 65536;
			} else {
				return -1;
			}
		}
	} else {
		// Short APDU
		if (apduCommandLength == 5) {
			// Case 2 short
			*caseAPDU = 2;
			*le = apduCommand[4];
			if (*le == 0) *le = 256;
		} else {
			*lc = apduCommand[4];
			if (*lc + 5 == apduCommandLength) {
				// Case 3 short
				*caseAPDU = 3;
			} else if (*lc + 5 + 1 == apduCommandLength) {
				// Case 4 short
				*caseAPDU = 4;
				*le = apduCommand[apduCommandLength - 1];
				if (*le == 0) *le = 256;
			} else {
				return -1;
			}
		}
	}
	return 0;
}

/**
 * Writes a TLV length field following DER BER rules.
 * \param buffer [out] The byte array to write to.
 * \param offset [in] The offset in the buffer.
 * \param lengthLeft [in] The length left in the buffer.
 * \param length [in] The length value to encode (0-65535).
 * \return Number of bytes written, or -1 if insufficient space.
 */
LONG write_TLV_length(PBYTE buffer, DWORD offset, DWORD lengthLeft, USHORT length) {
	if (length < 128) {
		// Short form: 0x00-0x7F (1 byte)
		if (lengthLeft < 1) {
			return -1;
		}
		buffer[offset] = (BYTE)length;
		return 1;
	}
	if (length <= 255) {
		// Long form: 0x81 followed by 1 byte
		if (lengthLeft < 2) {
			return -1;
		}
		buffer[offset] = 0x81;
		buffer[offset + 1] = (BYTE)length;
		return 2;
	}
	{
		// Long form: 0x82 followed by 2 bytes
		if (lengthLeft < 3) {
			return -1;
		}
		buffer[offset] = 0x82;
		buffer[offset + 1] = (BYTE)((length >> 8) & 0xFF);
		buffer[offset + 2] = (BYTE)(length & 0xFF);
		return 3;
	}
}

LONG parse_OID_numeric_string(PBYTE oid, DWORD oidLength, char *out, DWORD outLength) {
	DWORD i;
	unsigned long long value;
	DWORD offset = 0;
	int written;

	if (oid == NULL || out == NULL || oidLength == 0 || outLength == 0) {
		return -1;
	}

	if (oid[0] < 40) {
		written = snprintf(out, outLength, "%u.%u", 0u, (unsigned int)oid[0]);
	} else if (oid[0] < 80) {
		written = snprintf(out, outLength, "%u.%u", 1u, (unsigned int)(oid[0] - 40));
	} else {
		written = snprintf(out, outLength, "%u.%u", 2u, (unsigned int)(oid[0] - 80));
	}
	if (written < 0 || (DWORD)written >= outLength) {
		return -1;
	}
	offset = (DWORD)written;

	for (i = 1; i < oidLength; i++) {
		value = 0;
		for (; i < oidLength; i++) {
			if (value > (ULLONG_MAX >> 7)) {
				return -1;
			}
			value = (value << 7) | (oid[i] & 0x7F);
			if ((oid[i] & 0x80) == 0) {
				break;
			}
		}
		if (i >= oidLength || (oid[i] & 0x80) != 0) {
			return -1;
		}
		written = snprintf(out + offset, outLength - offset, ".%llu", value);
		if (written < 0 || (DWORD)written >= outLength - offset) {
			return -1;
		}
		offset += (DWORD)written;
	}

	return (LONG)offset;
}
