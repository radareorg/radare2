/* radare - LGPL - Copyright 2024 - pancake */

#include <r_util.h>
#include <r_util/r_base32.h>

static const char base32_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char base32_padding = '=';

// Utility function to find index in base32 alphabet
static int base32_char_index(char c) {
	if (c >= 'A' && c <= 'Z') {
		return c - 'A';
	}
	if (c >= '2' && c <= '7') {
		return c - '2' + 26;
	}
	return -1;
}

R_API char *r_base32_encode(const ut8 *data, size_t input_length, size_t *output_length) {
	const size_t encoded_size = (input_length + 4) / 5 * 8;
	char *encoded_data = (char *)malloc (encoded_size + 1);
	if (!encoded_data) {
		return NULL;
	}

	size_t i = 0;
	size_t j = 0;
	while (i < input_length) {
		ut64 block = 0;
		size_t count = 0;
		size_t index;
		for (index = 0; index < 5; index++) {
			block <<= 8;
			if (i < input_length) {
				block |= data[i++];
				count++;
			}
		}
		const size_t chars = (count * 8 + 4) / 5;
		for (index = 0; index < 8; index++) {
			if (index < chars) {
				encoded_data[j++] = base32_alphabet[(block >> (35 - index * 5)) & 0x1f];
			} else {
				encoded_data[j++] = base32_padding;
			}
		}
	}
	encoded_data[j] = '\0';

	if (output_length) {
		*output_length = j;
	}
	return encoded_data;
}

R_API ut8 *r_base32_decode(const char *data, size_t input_length, size_t *output_length) {
	if (input_length % 8 != 0) {
		return NULL;
	}

	ut8 *decoded_data = (ut8 *)malloc (input_length / 8 * 5 + 1);
	if (!decoded_data) {
		return NULL;
	}

	size_t i;
	size_t j = 0;
	for (i = 0; i < input_length; i += 8) {
		ut64 block = 0;
		size_t chars = 0;
		size_t index;
		for (index = 0; index < 8; index++) {
			const char c = data[i + index];
			if (c == base32_padding) {
				// padding is only valid at the end of the last group
				if (i + 8 != input_length || index < 2) {
					free (decoded_data);
					return NULL;
				}
				break;
			}
			const int value = base32_char_index (toupper ((ut8)c));
			if (value == -1) {
				free (decoded_data);
				return NULL;
			}
			block = (block << 5) | value;
			chars++;
		}
		for (index = chars; index < 8; index++) {
			if (data[i + index] != base32_padding) {
				free (decoded_data);
				return NULL;
			}
			block <<= 5;
		}
		size_t bytes;
		switch (chars) {
		case 2: bytes = 1; break;
		case 4: bytes = 2; break;
		case 5: bytes = 3; break;
		case 7: bytes = 4; break;
		case 8: bytes = 5; break;
		default:
			free (decoded_data);
			return NULL;
		}
		for (index = 0; index < bytes; index++) {
			decoded_data[j++] = (block >> (32 - index * 8)) & 0xff;
		}
	}
	decoded_data[j] = 0;

	if (output_length) {
		*output_length = j;
	}
	return decoded_data;
}

R_API char *base32_encode_ut64(ut64 input) {
	size_t encoded_size = 13; // Maximum 13 characters for 64-bit input
	char *encoded_data = (char *)malloc (encoded_size + 1);
	if (!encoded_data) {
		return NULL;
	}

	int i;
	for (i = 12; i >= 0; i--) {
		encoded_data[i] = base32_alphabet[input & 0x1F];
		input >>= 5;
	}
	encoded_data[encoded_size] = '\0';

	return encoded_data;
}

// Decode function for ut64
R_API ut64 base32_decode_ut64(const char *input) {
	ut64 decoded_value = 0;
	int i;
	for (i = 0; i < 13; i++) {
		int index = base32_char_index (toupper (input[i]));
		if (index == -1) {
			return 0;
		}
		decoded_value = (decoded_value << 5) | index;
	}
	return decoded_value;
}
