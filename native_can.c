/*
 * This file is part of the libsigrokdecode project.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Native decode() of the 'can' decoder (decoders/can/pd.py): the same
 * sample point arithmetic, bit (de)stuffing, CAN-FD/XL bit rate switching,
 * outputs and output order. The if/elif structure of pd.py's
 * decode_standard_frame() and decode_extended_frame() is kept as is.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum {
	ANN_DATA, ANN_SOF, ANN_EOF, ANN_ID, ANN_EXT_ID, ANN_FULL_ID, ANN_IDE,
	ANN_RESERVED_BIT, ANN_RTR, ANN_SRR, ANN_DLC, ANN_CRC_SEQUENCE,
	ANN_CRC_DELIMITER, ANN_ACK_SLOT, ANN_ACK_DELIMITER, ANN_STUFF_BIT,
	ANN_WARNING, ANN_BIT, ANN_SBC, ANN_XLF, ANN_RESXL, ANN_ADH, ANN_DH1,
	ANN_DH2, ANN_DL1, ANN_SDT, ANN_SEC, ANN_PCRC, ANN_VCID, ANN_AF, ANN_FCP,
	ANN_DAH, ANN_AH1, ANN_AL1, ANN_AH2,
};

enum frame_type { FT_NONE, FT_STANDARD, FT_EXTENDED };

static const int dlc_len[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24,
	32, 48, 64 };

struct can {
	struct srd_decoder_inst *di;
	struct srd_native_output out_ann, out_python;
	gboolean want_python;
	int64_t samplenum;

	uint64_t samplerate;
	struct rate {
		int64_t bitrate;
		double sample_point; /* % */
	} nominal, fd_rate, xl_rate;
	double bit_width, sample_point;

	gboolean idle;
	enum frame_type frame_type;
	int dlc;              /* -1 for None */
	GArray *rawbits;      /* uint8_t */
	GArray *bits;         /* uint8_t */
	int64_t curbit;
	int64_t last_databit, crc_start;
	int64_t ss_block, ss_bit12, ss_bit32, ss_packet, es_packet;
	GArray *ss_databytebits; /* int64_t */
	GArray *frame_bytes;     /* uint8_t */
	const char *rtr_type;    /* NULL for None */
	gboolean fd, xl, brs, last_bit_was_stuff_bit;
	int rtr;
	int64_t dlc_start;
	int64_t crc_len, dlc_field_len, data_len;
	uint64_t ident, fullid, eid;
	double dom_edge_snum;
	int64_t dom_edge_bcount;
};

#define BIT(c, i) g_array_index((c)->bits, uint8_t, (i))

static void set_bit_rate(struct can *c, const struct rate *rate)
{
	const double prev_bit_remaining = c->bit_width - c->sample_point;

	c->bit_width = (double)c->samplerate / (double)rate->bitrate;
	c->sample_point = (c->bit_width / 100.0) * rate->sample_point;

	if (!c->fd)
		return;
	/* A virtual edge after the bit where the bit rate was switched. */
	if (c->xl) {
		c->dom_edge_bcount = c->curbit;
		c->dom_edge_snum = (double)c->samplenum + prev_bit_remaining;
	} else {
		c->dom_edge_bcount = c->curbit + 1;
		c->dom_edge_snum = (double)c->samplenum + c->bit_width -
			c->sample_point;
	}
}

static void reset_variables(struct can *c)
{
	c->idle = TRUE;
	c->frame_type = FT_NONE;
	c->dlc = -1;
	g_array_set_size(c->rawbits, 0);
	g_array_set_size(c->bits, 0);
	c->curbit = 0;
	c->last_databit = 999;
	c->crc_start = 999;
	g_array_set_size(c->ss_databytebits, 0);
	g_array_set_size(c->frame_bytes, 0);
	c->rtr_type = NULL;
	c->fd = FALSE;
	c->xl = FALSE;
	c->brs = FALSE;
	c->rtr = -1;
	c->last_bit_was_stuff_bit = FALSE;
	c->crc_len = 15;
	c->dlc_field_len = 4;
	c->data_len = 0;
}

/* putg(): ann from ss to es, widened to the bit boundaries. */
static void putg(struct can *c, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	const int64_t left = (int64_t)c->sample_point;
	const int64_t right = (int64_t)(c->bit_width - c->sample_point);
	srd_native_put_anns(&c->out_ann, (uint64_t)(ss - left),
		(uint64_t)(es + right), cls, texts);
}

#define TEXTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

static void putx(struct can *c, int cls, const char *const *texts)
{
	putg(c, c->samplenum, c->samplenum, cls, texts);
}

/* putx_brs(): the current bit, which starts at one rate and ends at another. */
static void putx_brs(struct can *c, const struct rate *from,
		const struct rate *to, int cls, const char *const *texts)
{
	const double from_width = (double)c->samplerate / (double)from->bitrate;
	const double from_sp = (from_width / 100.0) * from->sample_point;
	const double to_width = (double)c->samplerate / (double)to->bitrate;
	const double to_sp = (to_width / 100.0) * to->sample_point;
	const double num_samples = from_sp + to_width - to_sp;
	const int64_t left = (int64_t)from_sp;
	const int64_t right = (int64_t)(num_samples - from_sp);

	srd_native_put_anns(&c->out_ann, (uint64_t)(c->samplenum - left),
		(uint64_t)(c->samplenum + right), cls, texts);
}

static void putb(struct can *c, int cls, const char *const *texts)
{
	putg(c, c->ss_block, c->samplenum, cls, texts);
}

/* bitpack_msb() of bits[from:to] (Python slice bounds). */
static uint64_t pack_msb(const struct can *c, int64_t from, int64_t to)
{
	uint64_t v = 0;
	int64_t i, n = c->bits->len;

	if (to > n)
		to = n;
	for (i = from; i < to; i++)
		v = (v << 1) | BIT(c, i);
	return v;
}

static void dom_edge_seen(struct can *c)
{
	c->dom_edge_snum = (double)c->samplenum;
	c->dom_edge_bcount = c->curbit;
}

static int64_t get_sample_point(const struct can *c, int64_t bitnum)
{
	double samplenum = c->dom_edge_snum;

	samplenum += c->bit_width * (double)(bitnum - c->dom_edge_bcount);
	samplenum += c->sample_point;
	return (int64_t)samplenum;
}

static gboolean is_stuff_bit(struct can *c)
{
	static const uint8_t a[6] = { 0, 0, 0, 0, 0, 1 };
	static const uint8_t b[6] = { 1, 1, 1, 1, 1, 0 };
	const int64_t cur_bit = (int64_t)c->bits->len - 1;
	const gboolean last = c->last_bit_was_stuff_bit;
	const uint8_t *last6;

	c->last_bit_was_stuff_bit = FALSE;

	/* Where a dynamic and a fixed stuff bit meet, only one is inserted. */
	if (last)
		return FALSE;
	/*
	 * No stuffing from the CRC delimiter on. In classic CAN frames, a stuff
	 * bit can still follow the last bit of the CRC sequence.
	 */
	if (cur_bit > c->crc_start + c->crc_len - (c->fd ? 1 : 0))
		return FALSE;

	if (c->xl && cur_bit > 21) {
		/* CAN-XL from DL1 on: a fixed stuff bit after every 10th bit. */
		if ((cur_bit - 20) % 10 != 0)
			return FALSE;
	} else if (!c->xl && c->fd && cur_bit > c->last_databit) {
		/* CAN-FD CRC field: a fixed stuff bit after every 4th bit. */
		if ((cur_bit - c->last_databit - 1) % 4 != 0)
			return FALSE;
	} else {
		if (c->rawbits->len < 6)
			return FALSE;
		last6 = (const uint8_t *)c->rawbits->data + c->rawbits->len - 6;
		if (memcmp(last6, a, 6) && memcmp(last6, b, 6))
			return FALSE;
	}
	g_array_set_size(c->bits, c->bits->len - 1);
	c->last_bit_was_stuff_bit = TRUE;
	return TRUE;
}

/* Announces the stuff bit count field from its Gray code and parity bits. */
static void put_sbc(struct can *c, uint64_t p_gray_sbc, gboolean odd_parity)
{
	const unsigned int gray = (unsigned int)(p_gray_sbc >> 1);
	unsigned int parity = (unsigned int)(p_gray_sbc & 1), sbc = gray, mask;
	char t0[48], t1[24];

	for (mask = gray; mask; mask >>= 1)
		parity ^= mask & 1;
	if (parity != (odd_parity ? 1 : 0))
		putb(c, ANN_WARNING, TEXTS("Parity is invalid"));
	for (mask = gray >> 1; mask; mask >>= 1)
		sbc ^= mask;
	snprintf(t0, sizeof(t0), "Stuff bit count: %u", sbc);
	snprintf(t1, sizeof(t1), "SBC: %u", sbc);
	putb(c, ANN_SBC, TEXTS(t0, t1, "SBC"));
}

/* A one bit field: "<long>: 0", "<name>: 0" and "<name>". */
static void put_bit_field(struct can *c, int cls, const char *longname,
		const char *name, int can_rx)
{
	char t0[80], t1[24];

	snprintf(t0, sizeof(t0), "%s: %d", longname, can_rx);
	snprintf(t1, sizeof(t1), "%s: %d", name, can_rx);
	putx(c, cls, TEXTS(t0, t1, name));
}

static void put_brs_bit(struct can *c, int can_rx)
{
	char t0[32], t1[16];

	snprintf(t0, sizeof(t0), "Bit rate switch: %d", can_rx);
	snprintf(t1, sizeof(t1), "BRS: %d", can_rx);
	if (c->brs)
		putx_brs(c, &c->nominal, &c->fd_rate, ANN_RESERVED_BIT,
			TEXTS(t0, t1, "BRS"));
	else
		putx(c, ANN_RESERVED_BIT, TEXTS(t0, t1, "BRS"));
}

static void put_data_bytes(struct can *c)
{
	char t0[32], t1[32];
	const int64_t first = c->xl ? 97 : c->dlc_start + 4;
	int64_t ss, es, x;
	uint8_t b;
	int i;

	g_array_append_val(c->ss_databytebits, c->samplenum);
	for (i = 0; i < c->data_len; i++) {
		x = first + (8 * i);
		b = (uint8_t)pack_msb(c, x, x + 8);
		g_array_append_val(c->frame_bytes, b);
		ss = g_array_index(c->ss_databytebits, int64_t, i * 8);
		es = g_array_index(c->ss_databytebits, int64_t, ((i + 1) * 8) - 1);
		snprintf(t0, sizeof(t0), "Data byte %d: 0x%02x", i, b);
		snprintf(t1, sizeof(t1), "DB %d: 0x%02x", i, b);
		putg(c, ss, es, ANN_DATA, TEXTS(t0, t1, "DB"));
	}
	g_array_set_size(c->ss_databytebits, 0);
}

static gboolean decode_frame_end(struct can *c, int can_rx, int64_t bitnum)
{
	const int64_t crc_start = c->crc_start, crc_end = crc_start - 1 + c->crc_len;
	char t0[64], t1[64], t2[16];
	PyGILState_STATE gs;
	uint64_t crc;
	guint i;

	if (bitnum == c->last_databit + 1) {
		c->ss_block = c->samplenum;
	} else if (c->fd && !c->xl && bitnum == c->last_databit + 4) {
		put_sbc(c, pack_msb(c, c->last_databit + 1, c->bits->len), FALSE);
	} else if (c->fd && !c->xl && bitnum == c->last_databit + 5) {
		c->ss_block = c->samplenum;
	} else if (bitnum == crc_end) {
		crc = pack_msb(c, crc_start, c->bits->len);
		snprintf(t2, sizeof(t2), "%sCRC-%d", c->xl ? "F" : "", (int)c->crc_len);
		snprintf(t0, sizeof(t0), "%s sequence: 0x%04" PRIx64, t2, crc);
		snprintf(t1, sizeof(t1), "%s: 0x%04" PRIx64, t2, crc);
		putb(c, ANN_CRC_SEQUENCE, TEXTS(t0, t1, t2));
	} else if (c->xl && bitnum == crc_start + 32) {
		c->ss_block = c->samplenum;
	} else if (c->xl && bitnum == crc_start + 35) {
		crc = pack_msb(c, crc_start + 32, c->bits->len);
		snprintf(t0, sizeof(t0), "Format check pattern: 0x%02" PRIX64, crc);
		snprintf(t1, sizeof(t1), "FCP: 0x%02" PRIX64, crc);
		putb(c, ANN_FCP, TEXTS(t0, t1, "FCP"));
	} else if (!c->xl && bitnum == crc_end + 1) {
		snprintf(t0, sizeof(t0), "CRC delimiter: %d", can_rx);
		snprintf(t1, sizeof(t1), "CRC d: %d", can_rx);
		if (c->fd && c->brs)
			putx_brs(c, &c->fd_rate, &c->nominal, ANN_CRC_DELIMITER,
				TEXTS(t0, t1, "CRC d"));
		else
			putx(c, ANN_CRC_DELIMITER, TEXTS(t0, t1, "CRC d"));
		if (can_rx != 1)
			putx(c, ANN_WARNING, TEXTS("CRC delimiter must be a recessive bit"));
	} else if (c->xl && bitnum == crc_start + 36) {
		put_bit_field(c, ANN_DAH, "Data arbitration high", "DAH", can_rx);
	} else if (c->xl && bitnum == crc_start + 37) {
		put_bit_field(c, ANN_AH1, "Arbitration high 1", "AH1", can_rx);
	} else if (c->xl && bitnum == crc_start + 38) {
		put_bit_field(c, ANN_AL1, "Arbitration low 1", "AL1", can_rx);
	} else if (c->xl && bitnum == crc_start + 39) {
		put_bit_field(c, ANN_AH2, "Arbitration high 2", "AH2", can_rx);
	} else if (bitnum == (c->xl ? crc_start + 40 : crc_end + 2)) {
		const char *ack = can_rx == 0 ? "ACK" : "NACK";
		snprintf(t0, sizeof(t0), "ACK slot: %s", ack);
		snprintf(t1, sizeof(t1), "ACK s: %s", ack);
		putx(c, ANN_ACK_SLOT, TEXTS(t0, t1, "ACK s"));
	} else if (bitnum == (c->xl ? crc_start + 41 : crc_end + 3)) {
		snprintf(t0, sizeof(t0), "ACK delimiter: %d", can_rx);
		snprintf(t1, sizeof(t1), "ACK d: %d", can_rx);
		putx(c, ANN_ACK_DELIMITER, TEXTS(t0, t1, "ACK d"));
		if (can_rx != 1)
			putx(c, ANN_WARNING, TEXTS("ACK delimiter must be a recessive bit"));
	} else if (bitnum == (c->xl ? crc_start + 42 : crc_end + 4)) {
		c->ss_block = c->samplenum;
	} else if (bitnum == (c->xl ? crc_start + 48 : crc_end + 10)) {
		gboolean eof_ok = c->rawbits->len >= 7;
		putb(c, ANN_EOF, TEXTS("End of frame", "EOF", "E"));
		for (i = 0; eof_ok && i < 7; i++)
			if (g_array_index(c->rawbits, uint8_t, c->rawbits->len - 7 + i) != 1)
				eof_ok = FALSE;
		if (!eof_ok)
			putb(c, ANN_WARNING,
				TEXTS("End of frame (EOF) must be 7 recessive bits"));
		c->es_packet = c->samplenum;
		if (c->want_python) {
			PyObject *bytes, *rtr;
			gs = PyGILState_Ensure();
			bytes = PyList_New(c->frame_bytes->len);
			for (i = 0; i < c->frame_bytes->len; i++)
				PyList_SetItem(bytes, i, PyLong_FromLong(
					g_array_index(c->frame_bytes, uint8_t, i)));
			if (c->rtr_type)
				rtr = PyUnicode_FromString(c->rtr_type);
			else {
				Py_INCREF(Py_None);
				rtr = Py_None;
			}
			srd_native_put_python(c->di, &c->out_python,
				(uint64_t)c->ss_packet, (uint64_t)c->es_packet,
				Py_BuildValue("(sKNiN)",
					c->frame_type == FT_STANDARD ? "standard" : "extended",
					(unsigned long long)c->fullid, rtr, c->dlc, bytes));
			PyGILState_Release(gs);
		}
		reset_variables(c);
		return TRUE;
	}
	return FALSE;
}

/* The DLC field, which determines where the data, CRC and end fields are. */
static void put_dlc(struct can *c, gboolean check_dlc)
{
	const gboolean remote = !c->fd && c->rtr_type &&
		strcmp(c->rtr_type, "remote") == 0;
	char t0[48], t1[24];

	c->dlc = (int)pack_msb(c, c->dlc_start, c->dlc_start + c->dlc_field_len);
	if (c->xl) {
		c->crc_len = 32;
		c->data_len = c->dlc + 1;
	} else {
		if (c->fd)
			c->crc_len = dlc_len[c->dlc] < 16 ? 17 : 21;
		else
			c->crc_len = 15;
		/* Classic CAN remote frames have no data field (ISO 11898-1). */
		c->data_len = remote ? 0 : dlc_len[c->dlc];
	}
	snprintf(t0, sizeof(t0), "Data length code: %d", c->dlc);
	snprintf(t1, sizeof(t1), "DLC: %d", c->dlc);
	putb(c, ANN_DLC, TEXTS(t0, t1, "DLC"));

	c->last_databit = (c->xl ? 96 : c->dlc_start + c->dlc_field_len - 1) +
		c->data_len * 8;
	c->crc_start = c->last_databit + 1;
	if (c->fd && !c->xl)
		c->crc_start += 4; /* Skip the SBC field. */

	if (check_dlc && c->dlc > 8 && !c->fd)
		putb(c, ANN_WARNING, TEXTS("Data length code (DLC) > 8 is not allowed"));
}

/* The fields between the DLC and the data of a CAN-XL frame. */
static void xl_header_field(struct can *c, int64_t bitnum)
{
	char t0[80], t1[48];
	uint64_t v;

	switch (bitnum) {
	case 41:
	case 44:
	case 57:
	case 65:
		c->ss_block = c->samplenum;
		break;
	case 43:
		put_sbc(c, pack_msb(c, 41, 44), TRUE);
		break;
	case 56:
		v = pack_msb(c, 44, 57);
		snprintf(t0, sizeof(t0), "Preface CRC-13: 0x%04" PRIx64, v);
		snprintf(t1, sizeof(t1), "PCRC-13: 0x%04" PRIx64, v);
		putb(c, ANN_PCRC, TEXTS(t0, t1, "PCRC-13"));
		break;
	case 64:
		v = pack_msb(c, 57, 65);
		snprintf(t0, sizeof(t0), "Virtual CAN network channel identifier: "
			"0x%02" PRIX64 " (%" PRIu64 ")", v, v);
		snprintf(t1, sizeof(t1), "VCID: 0x%02" PRIX64 " (%" PRIu64 ")", v, v);
		putb(c, ANN_VCID, TEXTS(t0, t1, "VCID"));
		break;
	case 96:
		v = pack_msb(c, 65, 97);
		snprintf(t0, sizeof(t0), "Acceptance field: 0x%02" PRIx64
			" (%" PRIu64 ")", v, v);
		snprintf(t1, sizeof(t1), "AF: 0x%02" PRIx64 " (%" PRIu64 ")", v, v);
		putb(c, ANN_AF, TEXTS(t0, t1, "AF"));
		break;
	}
}

/* The data field and what follows it, the same for all frame types. */
static gboolean data_and_end(struct can *c, int can_rx, int64_t bitnum)
{
	if (bitnum >= (c->xl ? 97 : c->dlc_start + 4) && bitnum < c->last_databit)
		g_array_append_val(c->ss_databytebits, c->samplenum);
	else if (bitnum == c->last_databit)
		put_data_bytes(c);
	else if (bitnum > c->last_databit)
		return decode_frame_end(c, can_rx, bitnum);
	return FALSE;
}

static gboolean decode_standard_frame(struct can *c, int can_rx, int64_t bitnum)
{
	char t0[64], t1[48];

	if (bitnum == 14) {
		c->fd = can_rx ? TRUE : FALSE;
		if (c->fd) {
			snprintf(t0, sizeof(t0), "Flexible data format: %d", can_rx);
			snprintf(t1, sizeof(t1), "FDF: %d", can_rx);
			putx(c, ANN_RESERVED_BIT, TEXTS(t0, t1, "FDF"));
		} else {
			snprintf(t0, sizeof(t0), "Reserved bit 0: %d", can_rx);
			snprintf(t1, sizeof(t1), "RB0: %d", can_rx);
			putx(c, ANN_RESERVED_BIT, TEXTS(t0, t1, "RB0"));
		}
		if (c->fd) {
			putg(c, c->ss_bit12, c->ss_bit12, ANN_RTR,
				TEXTS("Substitute remote request", "SRR"));
			c->dlc_start = 18;
		} else {
			const char *rtr = BIT(c, 12) == 1 ? "remote" : "data";
			snprintf(t0, sizeof(t0), "Remote transmission request: %s frame", rtr);
			snprintf(t1, sizeof(t1), "RTR: %s frame", rtr);
			putg(c, c->ss_bit12, c->ss_bit12, ANN_RTR, TEXTS(t0, t1, "RTR"));
			c->rtr_type = rtr;
			c->dlc_start = 15;
		}
	}
	if (bitnum == 15 && c->fd) {
		c->xl = can_rx ? TRUE : FALSE;
		if (c->xl) {
			put_bit_field(c, ANN_XLF, "Extended data length format", "XLF",
				can_rx);
			c->dlc_start = 30;
			c->dlc_field_len = 11;
		} else {
			put_bit_field(c, ANN_RESERVED_BIT, "Reserved", "R0", can_rx);
		}
	}
	if (bitnum == 16 && c->fd) {
		if (c->xl)
			put_bit_field(c, ANN_RESXL, "Reserved bit extended data field "
				"length format", "resXL", can_rx);
		else
			put_brs_bit(c, can_rx);
	}
	if (bitnum == 17 && c->fd) {
		if (c->xl)
			put_bit_field(c, ANN_ADH, "Arbitration to data high", "ADH",
				can_rx);
		else
			put_bit_field(c, ANN_RESERVED_BIT, "Error state indicator",
				"ESI", can_rx);
	}
	if (c->xl) {
		if (bitnum == 18) {
			put_bit_field(c, ANN_DH1, "Data high bit 1", "DH1", can_rx);
		} else if (bitnum == 19) {
			put_bit_field(c, ANN_DH2, "Data high bit 2", "DH2", can_rx);
		} else if (bitnum == 20) {
			put_bit_field(c, ANN_DL1, "Data low bit 1", "DL1", can_rx);
		} else if (bitnum == 21) {
			c->ss_block = c->samplenum;
		} else if (bitnum == 28) {
			const int sdt = (int)pack_msb(c, 21, 29);
			snprintf(t0, sizeof(t0), "Service data unit type: %d", sdt);
			snprintf(t1, sizeof(t1), "SDT: %d", sdt);
			putb(c, ANN_SDT, TEXTS(t0, t1, "SDT"));
		} else if (bitnum == 29) {
			put_bit_field(c, ANN_SEC, "Simple/extended content", "SEC",
				can_rx);
		}
	}

	if (bitnum == c->dlc_start)
		c->ss_block = c->samplenum;
	else if (bitnum == c->dlc_start + c->dlc_field_len - 1)
		put_dlc(c, TRUE);
	if (c->xl)
		xl_header_field(c, bitnum);

	return data_and_end(c, can_rx, bitnum);
}

static gboolean decode_extended_frame(struct can *c, int can_rx, int64_t bitnum)
{
	char t0[80], t1[64], s[48];

	if (bitnum == 14) {
		c->ss_block = c->samplenum;
		c->fd = FALSE;
		c->dlc_start = 35;
	} else if (bitnum == 31) {
		c->eid = pack_msb(c, 14, c->bits->len);
		snprintf(s, sizeof(s), "%" PRIu64 " (0x%" PRIx64 ")", c->eid, c->eid);
		snprintf(t0, sizeof(t0), "Extended Identifier: %s", s);
		snprintf(t1, sizeof(t1), "Extended ID: %s", s);
		putb(c, ANN_EXT_ID, TEXTS(t0, t1, "Extended ID", "EID"));
		c->fullid = c->ident << 18 | c->eid;
		snprintf(s, sizeof(s), "%" PRIu64 " (0x%" PRIx64 ")", c->fullid, c->fullid);
		snprintf(t0, sizeof(t0), "Full Identifier: %s", s);
		snprintf(t1, sizeof(t1), "Full ID: %s", s);
		putb(c, ANN_FULL_ID, TEXTS(t0, t1, "Full ID", "FID"));
		snprintf(t0, sizeof(t0), "Substitute remote request: %d", BIT(c, 12));
		snprintf(t1, sizeof(t1), "SRR: %d", BIT(c, 12));
		putg(c, c->ss_bit12, c->ss_bit12, ANN_SRR, TEXTS(t0, t1, "SRR"));
	}
	if (bitnum == 32) {
		c->ss_bit32 = c->samplenum;
		c->rtr = can_rx;
		if (!c->fd) {
			const char *rtr = can_rx == 1 ? "remote" : "data";
			snprintf(t0, sizeof(t0), "Remote transmission request: %s frame", rtr);
			snprintf(t1, sizeof(t1), "RTR: %s frame", rtr);
			putx(c, ANN_RTR, TEXTS(t0, t1, "RTR"));
			c->rtr_type = rtr;
		}
		return FALSE;
	} else if (bitnum == 33) {
		c->fd = can_rx ? TRUE : FALSE;
		if (c->fd) {
			c->dlc_start = 37;
			snprintf(t0, sizeof(t0), "Flexible data format: %d", can_rx);
			snprintf(t1, sizeof(t1), "FDF: %d", can_rx);
			putx(c, ANN_RESERVED_BIT, TEXTS(t0, t1, "FDF"));
			snprintf(t0, sizeof(t0), "Reserved bit 1: %d", c->rtr);
			snprintf(t1, sizeof(t1), "RB1: %d", c->rtr);
			putg(c, c->ss_bit32, c->ss_bit32, ANN_RESERVED_BIT,
				TEXTS(t0, t1, "RB1"));
		} else {
			snprintf(t0, sizeof(t0), "Reserved bit 1: %d", can_rx);
			snprintf(t1, sizeof(t1), "RB1: %d", can_rx);
			putx(c, ANN_RESERVED_BIT, TEXTS(t0, t1, "RB1"));
		}
		return FALSE;
	} else if (bitnum == 34) {
		snprintf(t0, sizeof(t0), "Reserved bit 0: %d", can_rx);
		snprintf(t1, sizeof(t1), "RB0: %d", can_rx);
		putx(c, ANN_RESERVED_BIT, TEXTS(t0, t1, "RB0"));
		return FALSE;
	} else if (bitnum == 35 && c->fd) {
		put_brs_bit(c, can_rx);
		return FALSE;
	} else if (bitnum == 36 && c->fd) {
		put_bit_field(c, ANN_RESERVED_BIT, "Error state indicator", "ESI",
			can_rx);
		return FALSE;
	} else if (bitnum == c->dlc_start) {
		c->ss_block = c->samplenum;
		return FALSE;
	} else if (bitnum == c->dlc_start + 3) {
		put_dlc(c, FALSE);
		return FALSE;
	}
	return data_and_end(c, can_rx, bitnum);
}

/* The bit after which a CAN-FD frame continues at the higher bit rate. */
static gboolean is_brs_bit(const struct can *c, int can_rx, int64_t bitnum)
{
	return c->fd && can_rx &&
		((bitnum == 16 && c->frame_type == FT_STANDARD) ||
		(bitnum == 35 && c->frame_type == FT_EXTENDED));
}

static void handle_bit(struct can *c, int64_t bitnum, int can_rx)
{
	char t0[64], t1[48], s[32], bit[2] = { 0, 0 };
	const uint8_t v = (uint8_t)can_rx;
	gboolean done;

	g_array_append_val(c->rawbits, v);
	g_array_append_val(c->bits, v);

	bit[0] = '0' + can_rx;
	if (is_stuff_bit(c)) {
		putx(c, ANN_STUFF_BIT, TEXTS(bit));
		c->curbit++;
		return;
	}
	if (is_brs_bit(c, can_rx, bitnum))
		putx_brs(c, &c->nominal, &c->fd_rate, ANN_BIT, TEXTS(bit));
	else if (c->fd && c->brs && bitnum == c->crc_start + c->crc_len)
		putx_brs(c, &c->fd_rate, &c->nominal, ANN_BIT, TEXTS(bit));
	else
		putx(c, ANN_BIT, TEXTS(bit));

	if (bitnum == 0) {
		c->ss_packet = c->samplenum;
		putx(c, ANN_SOF, TEXTS("Start of frame", "SOF", "S"));
		if (can_rx != 0)
			putx(c, ANN_WARNING,
				TEXTS("Start of frame (SOF) must be a dominant bit"));
	} else if (bitnum == 1) {
		c->ss_block = c->samplenum;
	} else if (bitnum == 11) {
		c->ident = pack_msb(c, 1, c->bits->len);
		c->fullid = c->ident;
		snprintf(s, sizeof(s), "%" PRIu64 " (0x%" PRIx64 ")", c->ident, c->ident);
		snprintf(t0, sizeof(t0), "Identifier: %s", s);
		snprintf(t1, sizeof(t1), "ID: %s", s);
		putb(c, ANN_ID, TEXTS(t0, t1, "ID"));
		if ((c->ident & 0x7f0) == 0x7f0)
			putb(c, ANN_WARNING,
				TEXTS("Identifier bits 10..4 must not be all recessive"));
	} else if (bitnum == 12) {
		c->ss_bit12 = c->samplenum;
	} else if (bitnum == 13) {
		const char *ide;
		c->frame_type = can_rx == 0 ? FT_STANDARD : FT_EXTENDED;
		ide = can_rx == 0 ? "standard" : "extended";
		snprintf(t0, sizeof(t0), "Identifier extension bit: %s frame", ide);
		snprintf(t1, sizeof(t1), "IDE: %s frame", ide);
		putx(c, ANN_IDE, TEXTS(t0, t1, "IDE"));
	} else if (bitnum >= 14) {
		if (c->frame_type == FT_STANDARD)
			done = decode_standard_frame(c, can_rx, bitnum);
		else
			done = decode_extended_frame(c, can_rx, bitnum);
		if (done)
			return;
	}
	c->curbit++;
}

static int get_rate(struct srd_decoder_inst *di, const char *bitrate,
		const char *sample_point, struct rate *rate)
{
	if (srd_native_option_int(di, bitrate, &rate->bitrate) != SRD_OK ||
			srd_native_option_double(di, sample_point,
				&rate->sample_point) != SRD_OK)
		return SRD_ERR;
	return rate->bitrate ? SRD_OK : SRD_ERR;
}

static int can_setup(struct can *c)
{
	struct srd_decoder_inst *di = c->di;

	if (di->dec_num_channels != 1)
		return SRD_NATIVE_FALLBACK;
	if (get_rate(di, "nominal_bitrate", "nominal_sample_point", &c->nominal) != SRD_OK ||
			get_rate(di, "fd_bitrate", "fd_sample_point", &c->fd_rate) != SRD_OK ||
			get_rate(di, "xl_bitrate", "xl_sample_point", &c->xl_rate) != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	if (srd_native_output_init(di, &c->out_ann, "out_ann") != SRD_OK ||
			srd_native_output_init(di, &c->out_python, "out_python") != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	c->want_python = srd_native_python_wanted(di, &c->out_python);
	c->samplerate = srd_native_attr_u64(di, "samplerate");
	return SRD_OK;
}

static int can_decode(struct srd_decoder_inst *di)
{
	/* {0: 'l'} */
	static const struct srd_native_cond low = { 1, {
		{ SRD_TERM_LOW, 0, 0 } } };
	struct srd_native_cond conds[2];
	struct srd_native_wait_result res;
	struct can c;
	PyGILState_STATE gs;
	int ret;

	memset(&c, 0, sizeof(c));
	c.di = di;
	c.rawbits = g_array_new(FALSE, FALSE, 1);
	c.bits = g_array_new(FALSE, FALSE, 1);
	c.ss_databytebits = g_array_new(FALSE, FALSE, sizeof(int64_t));
	c.frame_bytes = g_array_new(FALSE, FALSE, 1);
	reset_variables(&c);

	gs = PyGILState_Ensure();
	ret = can_setup(&c);
	PyGILState_Release(gs);
	if (ret != SRD_OK)
		goto out;
	if (!c.samplerate) {
		srd_err("%s: Cannot decode without samplerate.", di->inst_id);
		ret = SRD_ERR;
		goto out;
	}
	set_bit_rate(&c, &c.nominal);

	conds[1].num_terms = 1;
	conds[1].terms[0] = (struct srd_native_term){ SRD_TERM_FALLING_EDGE, 0, 0 };
	while (1) {
		if (c.idle) {
			if (srd_native_wait(di, &low, 1, &res) != SRD_OK)
				break;
			c.samplenum = (int64_t)res.samplenum;
			dom_edge_seen(&c);
			c.idle = FALSE;
		} else {
			const int64_t bitnum = c.bits->len;
			const int64_t pos = get_sample_point(&c, c.curbit);
			int can_rx;
			conds[0].num_terms = 1;
			conds[0].terms[0] = (struct srd_native_term){ SRD_TERM_SKIP, 0,
				pos - c.samplenum };
			if (srd_native_wait(di, conds, 2, &res) != SRD_OK)
				break;
			c.samplenum = (int64_t)res.samplenum;
			if (res.matched & 2)
				dom_edge_seen(&c);
			if (!(res.matched & 1))
				continue;
			can_rx = res.pins[0];
			if (is_brs_bit(&c, can_rx, bitnum)) {
				c.brs = TRUE;
				set_bit_rate(&c, &c.fd_rate);
			} else if (c.fd && c.brs &&
					bitnum == c.crc_start + c.crc_len) {
				set_bit_rate(&c, &c.nominal);
			}
			handle_bit(&c, bitnum, can_rx);
			if (c.xl && bitnum == 17)
				set_bit_rate(&c, &c.xl_rate);
			else if (c.xl && bitnum == c.crc_start + 35)
				set_bit_rate(&c, &c.nominal);
		}
	}
	ret = SRD_OK;

out:
	g_array_free(c.rawbits, TRUE);
	g_array_free(c.bits, TRUE);
	g_array_free(c.ss_databytebits, TRUE);
	g_array_free(c.frame_bytes, TRUE);
	return ret;
}

SRD_PRIV const struct srd_native_decoder srd_native_can = {
	.id = "can",
	.decode = can_decode,
};

/** @endcond */
