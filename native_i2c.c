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
 * Native decode() of the 'i2c' decoder (decoders/i2c/pd.py): same wait()
 * conditions, outputs and output order, including pd.py's handling of
 * None values (is_write, rem_addr_bytes, pdu_start).
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum { CH_SCL, CH_SDA };

enum {
	ANN_START, ANN_START_REPEAT, ANN_STOP, ANN_ACK, ANN_NACK, ANN_BIT,
	ANN_ADDRESS_READ, ANN_ADDRESS_WRITE, ANN_DATA_READ, ANN_DATA_WRITE,
	ANN_WARN,
};

/* Tri-state values of pd.py (None, False/0, True/n). */
#define NONE (-1)

struct bit {
	int val;
	int64_t ss, es;
};

struct i2c {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann, out_binary, out_bitrate;
	gboolean want_python;
	uint64_t samplerate;
	gboolean shifted;

	int64_t samplenum;
	int is_write;          /* NONE, 0, 1 */
	int64_t rem_addr_bytes; /* NONE or count */
	int64_t slave_addr_7;   /* NONE or address */
	int64_t slave_addr_10;  /* NONE or address */
	gboolean is_repeat_start;
	gboolean have_pdu_start;
	int64_t pdu_start;
	int64_t pdu_bits;
	struct bit data_bits[8];
	int num_data_bits;
	int64_t bitwidth;
};

static void putg(struct i2c *s, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&s->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

/* Builds and sends [cmd, value] (value NONE for None) to Python. */
static void putp_cmd(struct i2c *s, int64_t ss, int64_t es, const char *cmd,
		int64_t value)
{
	PyGILState_STATE gs;
	PyObject *v;

	if (!s->want_python)
		return;
	gs = PyGILState_Ensure();
	if (value == NONE) {
		Py_INCREF(Py_None);
		v = Py_None;
	} else {
		v = PyLong_FromLongLong(value);
	}
	srd_native_put_python(s->di, &s->out_python, (uint64_t)ss, (uint64_t)es,
		Py_BuildValue("[sN]", cmd, v));
	PyGILState_Release(gs);
}

static void handle_start(struct i2c *s, int64_t ss, int64_t es)
{
	static const char *const start[] = { "Start", "S", NULL };
	static const char *const repeat[] = { "Start repeat", "Sr", NULL };

	if (s->is_repeat_start) {
		putp_cmd(s, ss, es, "START REPEAT", NONE);
		putg(s, ss, es, ANN_START_REPEAT, repeat);
	} else {
		s->have_pdu_start = TRUE;
		s->pdu_start = ss;
		s->pdu_bits = 0;
		putp_cmd(s, ss, es, "START", NONE);
		putg(s, ss, es, ANN_START, start);
	}
	s->is_repeat_start = TRUE;
	s->is_write = NONE;
	s->slave_addr_7 = NONE;
	s->slave_addr_10 = NONE;
	s->rem_addr_bytes = NONE;
	s->num_data_bits = 0;
	s->bitwidth = 0;
}

static gboolean collects_address(const struct i2c *s)
{
	return s->rem_addr_bytes == NONE || s->rem_addr_bytes != 0;
}

static gboolean collects_byte(const struct i2c *s)
{
	return s->num_data_bits < 8;
}

static void handle_address_or_data(struct i2c *s, int64_t ss, int64_t es,
		int value)
{
	static const char *const cmds[] = { "ADDRESS READ", "ADDRESS WRITE",
		"DATA READ", "DATA WRITE" };
	static const char *const fmts[4][3] = {
		{ "Address read: %02" PRIX64, "AR: %02" PRIX64, "%02" PRIX64 },
		{ "Address write: %02" PRIX64, "AW: %02" PRIX64, "%02" PRIX64 },
		{ "Data read: %02" PRIX64, "DR: %02" PRIX64, "%02" PRIX64 },
		{ "Data write: %02" PRIX64, "DW: %02" PRIX64, "%02" PRIX64 },
	};
	static const int classes[] = { ANN_ADDRESS_READ, ANN_ADDRESS_WRITE,
		ANN_DATA_READ, ANN_DATA_WRITE };
	static const char *const wr[] = { "Write", "Wr", "W", NULL };
	static const char *const rd[] = { "Read", "Rd", "R", NULL };
	static const char *const warn[] = { "Unhandled address byte", NULL };
	struct bit *bits = s->data_bits;
	char text[3][32], bitstr[2];
	const char *texts[4];
	int64_t ss_byte, es_byte, d, addr_byte;
	gboolean is_address, has_rw_bit, is_write_true;
	PyGILState_STATE gs;
	uint8_t byte;
	int kind, bin_class, i;

	s->pdu_bits++;
	if (s->num_data_bits)
		bits[s->num_data_bits - 1].es = ss;
	bits[s->num_data_bits++] = (struct bit){ value, ss, es };
	if (s->num_data_bits < 8)
		return;

	s->bitwidth = bits[6].es - bits[5].es;
	bits[7].es = bits[7].ss + s->bitwidth;

	d = 0;
	for (i = 0; i < 8; i++)
		d = (d << 1) | (bits[i].val ? 1 : 0);
	ss_byte = bits[0].ss;
	es_byte = bits[7].es;

	is_address = collects_address(s);
	has_rw_bit = FALSE;
	if (is_address) {
		addr_byte = d;
		if (s->rem_addr_bytes == NONE) {
			if ((addr_byte & 0xf8) == 0xf0) {
				s->rem_addr_bytes = 2;
				s->slave_addr_7 = NONE;
				s->slave_addr_10 = (addr_byte & 0x06) << 7;
			} else {
				s->rem_addr_bytes = 1;
				s->slave_addr_7 = addr_byte >> 1;
				s->slave_addr_10 = NONE;
			}
		}
		has_rw_bit = s->is_write == NONE;
		if (s->is_write == NONE) {
			const gboolean read_bit = (addr_byte & 1) != 0;
			if (s->shifted)
				d >>= 1;
			s->is_write = read_bit ? 0 : 1;
		} else if (s->slave_addr_10 != NONE) {
			s->slave_addr_10 |= addr_byte;
		} else {
			putg(s, ss_byte, es_byte, ANN_WARN, warn);
		}
	}

	/* 'not is_write' is also true for None. */
	is_write_true = s->is_write == 1;
	kind = (is_address ? 0 : 2) + (is_write_true ? 1 : 0);
	bin_class = (int[]){ 0, 1, 2, 3 }[kind];

	if (s->want_python) {
		PyObject *lsb;
		gs = PyGILState_Ensure();
		lsb = PyList_New(8);
		for (i = 0; i < 8; i++)
			PyList_SetItem(lsb, i, Py_BuildValue("[iLL]", bits[7 - i].val,
				(long long)bits[7 - i].ss, (long long)bits[7 - i].es));
		srd_native_put_python(s->di, &s->out_python, (uint64_t)ss_byte,
			(uint64_t)es_byte, Py_BuildValue("[sN]", "BITS", lsb));
		srd_native_put_python(s->di, &s->out_python, (uint64_t)ss_byte,
			(uint64_t)es_byte, Py_BuildValue("[sL]", cmds[kind], (long long)d));
		PyGILState_Release(gs);
	}

	byte = (uint8_t)d;
	srd_native_put_binary(&s->out_binary, (uint64_t)ss_byte,
		(uint64_t)es_byte, bin_class, &byte, 1);

	bitstr[1] = '\0';
	texts[1] = NULL;
	for (i = 7; i >= 0; i--) {
		bitstr[0] = bits[i].val ? '1' : '0';
		texts[0] = bitstr;
		putg(s, bits[i].ss, bits[i].es, ANN_BIT, texts);
	}

	if (is_address && has_rw_bit) {
		es_byte = bits[6].es;
		putg(s, bits[7].ss, bits[7].es, classes[kind],
			s->is_write == 1 ? wr : rd);
	}

	for (i = 0; i < 3; i++) {
		snprintf(text[i], sizeof(text[i]), fmts[kind][i], d);
		texts[i] = text[i];
	}
	texts[3] = NULL;
	putg(s, ss_byte, es_byte, classes[kind], texts);
}

static void get_ack(struct i2c *s, int64_t ss, int64_t es, int value)
{
	static const char *const ack[] = { "ACK", "A", NULL };
	static const char *const nack[] = { "NACK", "N", NULL };

	if (value == 0) {
		putp_cmd(s, ss, es, "ACK", NONE);
		putg(s, ss, es, ANN_ACK, ack);
	} else {
		putp_cmd(s, ss, es, "NACK", NONE);
		putg(s, ss, es, ANN_NACK, nack);
	}
	if (s->rem_addr_bytes != NONE && s->rem_addr_bytes != 0)
		s->rem_addr_bytes--;
	s->num_data_bits = 0;
}

static void handle_stop(struct i2c *s, int64_t ss, int64_t es)
{
	static const char *const stop[] = { "Stop", "P", NULL };
	double elapsed;

	/* 'if self.samplerate and self.pdu_start': 0 is false too. */
	if (s->samplerate && s->have_pdu_start && s->pdu_start != 0) {
		elapsed = (double)(es - s->pdu_start + 1);
		elapsed /= (double)s->samplerate;
		srd_native_put_meta_int(&s->out_bitrate, (uint64_t)s->pdu_start,
			(uint64_t)es, (int64_t)(1 / elapsed * (double)s->pdu_bits));
		s->have_pdu_start = FALSE;
		s->pdu_bits = 0;
	}
	putp_cmd(s, ss, es, "STOP", NONE);
	putg(s, ss, es, ANN_STOP, stop);
	s->is_repeat_start = FALSE;
	s->is_write = NONE;
	s->num_data_bits = 0;
}

static int i2c_setup(struct i2c *s)
{
	struct srd_decoder_inst *di = s->di;
	char *fmt;

	if (di->dec_num_channels != 2)
		return SRD_NATIVE_FALLBACK;
	fmt = srd_native_option_str(di, "address_format");
	if (!fmt)
		return SRD_NATIVE_FALLBACK;
	s->shifted = strcmp(fmt, "shifted") == 0;
	g_free(fmt);
	s->samplerate = srd_native_attr_u64(di, "samplerate");
	if (srd_native_output_init(di, &s->out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &s->out_ann, "out_ann") != SRD_OK ||
			srd_native_output_init(di, &s->out_binary, "out_binary") != SRD_OK ||
			srd_native_output_init(di, &s->out_bitrate, "out_bitrate") != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	s->want_python = srd_native_python_wanted(di, &s->out_python);
	return SRD_OK;
}

#define TERM(t, ch) ((struct srd_native_term){ (t), (ch), 0 })

static int i2c_decode(struct srd_decoder_inst *di)
{
	/* {0: 'h', 1: 'f'} */
	static const struct srd_native_cond start_cond = { 2, {
		TERM(SRD_TERM_HIGH, CH_SCL), TERM(SRD_TERM_FALLING_EDGE, CH_SDA) } };
	/* {0: 'r'} */
	static const struct srd_native_cond clk_cond = { 1, {
		TERM(SRD_TERM_RISING_EDGE, CH_SCL) } };
	/* [{0: 'r'}, {0: 'h', 1: 'f'}, {0: 'h', 1: 'r'}] */
	static const struct srd_native_cond byte_conds[3] = {
		{ 1, { TERM(SRD_TERM_RISING_EDGE, CH_SCL) } },
		{ 2, { TERM(SRD_TERM_HIGH, CH_SCL), TERM(SRD_TERM_FALLING_EDGE, CH_SDA) } },
		{ 2, { TERM(SRD_TERM_HIGH, CH_SCL), TERM(SRD_TERM_RISING_EDGE, CH_SDA) } },
	};
	struct i2c s;
	struct srd_native_wait_result res;
	PyGILState_STATE gs;
	int ret;

	memset(&s, 0, sizeof(s));
	s.di = di;
	s.is_write = NONE;
	s.rem_addr_bytes = NONE;
	s.slave_addr_7 = NONE;
	s.slave_addr_10 = NONE;

	gs = PyGILState_Ensure();
	ret = i2c_setup(&s);
	PyGILState_Release(gs);
	if (ret != SRD_OK)
		return ret;

	while (1) {
		if (!s.have_pdu_start) {
			if (srd_native_wait(di, &start_cond, 1, &res) != SRD_OK)
				break;
			s.samplenum = (int64_t)res.samplenum;
			handle_start(&s, s.samplenum, s.samplenum);
		} else if (collects_address(&s) && collects_byte(&s)) {
			if (srd_native_wait(di, &clk_cond, 1, &res) != SRD_OK)
				break;
			s.samplenum = (int64_t)res.samplenum;
			handle_address_or_data(&s, s.samplenum,
				s.samplenum + s.bitwidth, res.pins[CH_SDA]);
		} else if (collects_byte(&s)) {
			if (srd_native_wait(di, byte_conds, 3, &res) != SRD_OK)
				break;
			s.samplenum = (int64_t)res.samplenum;
			if (res.matched & 1)
				handle_address_or_data(&s, s.samplenum,
					s.samplenum + s.bitwidth, res.pins[CH_SDA]);
			else if (res.matched & 2)
				handle_start(&s, s.samplenum, s.samplenum);
			else if (res.matched & 4)
				handle_stop(&s, s.samplenum, s.samplenum);
		} else {
			if (srd_native_wait(di, &clk_cond, 1, &res) != SRD_OK)
				break;
			s.samplenum = (int64_t)res.samplenum;
			get_ack(&s, s.samplenum, s.samplenum + s.bitwidth,
				res.pins[CH_SDA]);
		}
	}

	return SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_i2c = {
	.id = "i2c",
	.decode = i2c_decode,
};

/** @endcond */
