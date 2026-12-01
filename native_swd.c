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
 * Native decode() of the 'swd' decoder (decoders/swd/pd.py), with the same
 * outputs in the same order. Where pd.py raises (a line reset before the
 * first request, an annotation without sample history), decoding stops
 * at the same point. The end-anchored regex searches on the bit string
 * are suffix comparisons.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum { CH_SWCLK, CH_SWDIO };
enum { RISING = 1, FALLING = 0 };
enum { ANN_RESET, ANN_ENABLE, ANN_READ, ANN_WRITE, ANN_ACK, ANN_DATA, ANN_PARITY };
enum st { ST_UNKNOWN, ST_REQ, ST_ACK, ST_DATA, ST_DPARITY };

#define ADDR_DP_SELECT 0x8
#define ADDR_DP_CTRLSTAT 0x4

/* bin(0xE79E)[:1:-1]: the JTAG-to-SWD switch sequence, LSB first. */
static const char swd_switch[] = "0111100111100111";

/* Value kinds of pd.py's self.data. */
enum { DATA_NONE, DATA_EMPTY_STR, DATA_INT };

struct swd {
	struct srd_decoder_inst *di;
	struct srd_native_output out_ann, out_python;
	gboolean want_python;
	int64_t samplenum;

	enum st state;
	int sample_edge;
	const char *ack;     /* NULL for None */
	int64_t ss_req;
	int turnaround;
	GString *bits;
	GArray *samplenums;  /* int64_t */
	int64_t linereset_count;
	int data_kind;
	uint32_t data;
	gboolean have_addr;
	int addr;
	char rw;             /* 0 for None, 'R', 'W' */
	gboolean have_apdp;
	gboolean apdp_ap;
	uint32_t ctrlsel, orundetect;
	int dparity;
	gboolean failed;     /* pd.py raised an exception */
};

/* putx(): annotation over the last 'length' sampled bits. */
static void putx(struct swd *s, int ann, int64_t length, const char *text)
{
	const char *texts[2] = { text, NULL };
	const guint n = s->samplenums->len;
	int64_t ss;

	if (n == 0) {
		/* samplenums[0] raises IndexError in pd.py. */
		srd_err("%s: IndexError in putx().", s->di->inst_id);
		s->failed = TRUE;
		return;
	}
	if (length >= 1 && (uint64_t)length <= n)
		ss = g_array_index(s->samplenums, int64_t, n - length);
	else if (length <= 0 && (uint64_t)(-length) < n)
		/* samplenums[-0] is samplenums[0]; negative lengths index forward. */
		ss = g_array_index(s->samplenums, int64_t, (guint)(-length));
	else
		ss = g_array_index(s->samplenums, int64_t, 0);
	if (s->state == ST_REQ)
		s->ss_req = ss;
	srd_native_put_anns(&s->out_ann, (uint64_t)ss, (uint64_t)s->samplenum,
		ann, texts);
}

static void putp(struct swd *s, const char *ptype, PyObject *pdata)
{
	PyGILState_STATE gs;

	if (!s->want_python) {
		Py_XDECREF(pdata);
		return;
	}
	gs = PyGILState_Ensure();
	srd_native_put_python(s->di, &s->out_python, (uint64_t)s->ss_req,
		(uint64_t)s->samplenum, Py_BuildValue("[sN]", ptype, pdata));
	PyGILState_Release(gs);
}

static void put_python_data(struct swd *s)
{
	PyGILState_STATE gs;
	PyObject *addr, *data, *ack;
	const char *ptype;

	if (!s->have_apdp || !s->rw) {
		/* AttributeError (apdp) or KeyError in pd.py. */
		srd_err("%s: No request seen before put_python_data().",
			s->di->inst_id);
		s->failed = TRUE;
		return;
	}
	ptype = s->apdp_ap ? (s->rw == 'R' ? "AP_READ" : "AP_WRITE") :
		(s->rw == 'R' ? "DP_READ" : "DP_WRITE");
	if (!s->want_python)
		return;
	gs = PyGILState_Ensure();
	if (s->have_addr)
		addr = PyLong_FromLong(s->addr);
	else {
		Py_INCREF(Py_None);
		addr = Py_None;
	}
	if (s->data_kind == DATA_INT)
		data = PyLong_FromUnsignedLong(s->data);
	else if (s->data_kind == DATA_EMPTY_STR)
		data = PyUnicode_FromString("");
	else {
		Py_INCREF(Py_None);
		data = Py_None;
	}
	if (s->ack)
		ack = PyUnicode_FromString(s->ack);
	else {
		Py_INCREF(Py_None);
		ack = Py_None;
	}
	srd_native_put_python(s->di, &s->out_python, (uint64_t)s->ss_req,
		(uint64_t)s->samplenum, Py_BuildValue("[s(NNN)]", ptype, addr, data,
			ack));
	PyGILState_Release(gs);
}

static void clear_bits(struct swd *s)
{
	g_string_truncate(s->bits, 0);
	g_array_set_size(s->samplenums, 0);
	s->linereset_count = 0;
}

static void next_state(struct swd *s)
{
	clear_bits(s);
	switch (s->state) {
	case ST_UNKNOWN:
		s->state = ST_REQ;
		s->sample_edge = RISING;
		s->turnaround = 0;
		break;
	case ST_REQ:
		s->state = ST_ACK;
		s->sample_edge = FALLING;
		s->turnaround = 1;
		break;
	case ST_ACK:
		s->state = ST_DATA;
		s->sample_edge = s->rw == 'W' ? RISING : FALLING;
		s->turnaround = s->rw == 'R' ? 0 : 2;
		break;
	case ST_DATA:
		s->state = ST_DPARITY;
		break;
	case ST_DPARITY:
		put_python_data(s);
		if (s->failed)
			return;
		s->state = ST_REQ;
		s->sample_edge = RISING;
		s->turnaround = s->rw == 'R' ? 1 : 0;
		break;
	}
}

static void reset_state(struct swd *s)
{
	if (s->state != ST_REQ) {
		put_python_data(s);
		if (s->failed)
			return;
	}
	clear_bits(s);
	s->turnaround = 0;
	s->sample_edge = RISING;
	s->data_kind = DATA_EMPTY_STR;
	s->ack = NULL;
	s->state = ST_REQ;
}

static gboolean ends_with(const GString *bits, const char *suffix, size_t n)
{
	return bits->len >= n && memcmp(bits->str + bits->len - n, suffix, n) == 0;
}

static const char *address_description(struct swd *s, char *buf, size_t size)
{
	if (!s->apdp_ap) {
		if (s->rw == 'R') {
			switch (s->addr) {
			case 0: return "IDCODE";
			case 0x4: return s->ctrlsel == 0 ? "R CTRL/STAT" : "R DLCR";
			case 0x8: return "RESEND";
			default: return "RDBUFF";
			}
		}
		switch (s->addr) {
		case 0: return "W ABORT";
		case 0x4: return s->ctrlsel == 0 ? "W CTRL/STAT" : "W DLCR";
		case 0x8: return "W SELECT";
		default: return "W RESERVED";
		}
	}
	snprintf(buf, size, "%c AP%x", s->rw, s->addr);
	return buf;
}

static void handle_req_edge(struct swd *s)
{
	const char *b;
	char buf[16];

	if (ends_with(s->bits, swd_switch, 16)) {
		putx(s, ANN_ENABLE, 16, "JTAG->SWD");
		if (!s->failed)
			reset_state(s);
		return;
	}
	/* RE_SWDREQ: '1(apdp)(rw)(addr)(addr)(parity)01$' */
	if (s->bits->len < 8)
		return;
	b = s->bits->str + s->bits->len - 8;
	if (b[0] != '1' || b[6] != '0' || b[7] != '1')
		return;
	s->rw = b[2] == '1' ? 'R' : 'W';
	s->have_apdp = TRUE;
	s->apdp_ap = b[1] == '1';
	/* int(addr[::-1], 2) << 2 */
	s->have_addr = TRUE;
	s->addr = (((b[4] == '1') << 1) | (b[3] == '1')) << 2;
	putx(s, s->rw == 'R' ? ANN_READ : ANN_WRITE, 8,
		address_description(s, buf, sizeof(buf)));
	if (!s->failed)
		next_state(s);
}

static void handle_ack_edge(struct swd *s)
{
	const char *b = s->bits->str;

	if (s->bits->len < 3)
		return;
	if (strcmp(b, "100") == 0) {
		putx(s, ANN_ACK, 3, "OK");
		s->ack = "OK";
		if (!s->failed)
			next_state(s);
	} else if (strcmp(b, "001") == 0 || strcmp(b, "010") == 0) {
		const char *a = b[2] == '1' ? "FAULT" : "WAIT";
		putx(s, ANN_ACK, 3, a);
		s->ack = a;
		if (s->failed)
			return;
		if (s->orundetect == 1)
			next_state(s);
		else
			reset_state(s);
		s->turnaround = 1;
	} else if (strcmp(b, "111") == 0) {
		putx(s, ANN_ACK, 3, "NOREPLY");
		s->ack = "NOREPLY";
		if (!s->failed)
			reset_state(s);
	} else {
		putx(s, ANN_ACK, 3, "ERROR");
		s->ack = "ERROR";
		if (!s->failed)
			reset_state(s);
	}
}

static void handle_data_edge(struct swd *s)
{
	char text[16];
	int x, ones = 0;

	if (s->bits->len < 32)
		return;
	s->data_kind = DATA_INT;
	s->data = 0;
	for (x = 0; x < 32; x++)
		if (s->bits->str[x] == '1') {
			s->data |= 1u << x;
			ones++;
		}
	s->dparity = ones % 2;
	snprintf(text, sizeof(text), "0x%08" PRIx32, s->data);
	putx(s, ANN_DATA, 32, text);
	if (!s->failed)
		next_state(s);
}

static void handle_dparity_edge(struct swd *s)
{
	char text[8];

	/* str(self.dparity) != self.bits */
	if (!(s->bits->len == 1 && s->bits->str[0] == '0' + s->dparity)) {
		snprintf(text, sizeof(text), "%d%s", s->dparity, s->bits->str);
		putx(s, ANN_PARITY, 1, text);
		if (s->failed)
			return;
	} else if (s->rw == 'W' && !s->apdp_ap) {
		if (s->addr == ADDR_DP_SELECT)
			s->ctrlsel = s->data & 1;
		else if (s->addr == ADDR_DP_CTRLSTAT && s->ctrlsel == 0)
			s->orundetect = s->data & 1;
	}
	next_state(s);
}

static int swd_decode(struct srd_decoder_inst *di)
{
	/* {0: 'e'} */
	static const struct srd_native_cond clk_edge = { 1, {
		{ SRD_TERM_EITHER_EDGE, CH_SWCLK, 0 } } };
	struct swd s;
	struct srd_native_wait_result res;
	PyGILState_STATE gs;
	char *strict;
	int ret = SRD_OK, clk, dio;
	char c;

	if (di->dec_num_channels != 2)
		return SRD_NATIVE_FALLBACK;

	memset(&s, 0, sizeof(s));
	s.di = di;
	s.state = ST_UNKNOWN;
	s.sample_edge = RISING;

	gs = PyGILState_Ensure();
	strict = srd_native_option_str(di, "strict_start");
	if (!strict ||
			srd_native_output_init(di, &s.out_ann, "out_ann") != SRD_OK ||
			srd_native_output_init(di, &s.out_python, "out_python") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		s.want_python = srd_native_python_wanted(di, &s.out_python);
	PyGILState_Release(gs);
	if (ret != SRD_OK) {
		g_free(strict);
		return ret;
	}
	if (strcmp(strict, "no") == 0)
		s.state = ST_REQ;
	g_free(strict);

	s.bits = g_string_new(NULL);
	s.samplenums = g_array_new(FALSE, FALSE, sizeof(int64_t));

	while (!s.failed && srd_native_wait(di, &clk_edge, 1, &res) == SRD_OK) {
		s.samplenum = (int64_t)res.samplenum;
		clk = res.pins[CH_SWCLK];
		dio = res.pins[CH_SWDIO];

		if (clk == RISING) {
			if (dio == 1) {
				s.linereset_count++;
			} else {
				if (s.linereset_count >= 50) {
					putx(&s, ANN_RESET, s.linereset_count, "LINERESET");
					if (s.failed)
						break;
					putp(&s, "LINE_RESET", (Py_INCREF(Py_None), Py_None));
					reset_state(&s);
					if (s.failed)
						break;
				}
				s.linereset_count = 0;
			}
		}

		if (clk != s.sample_edge)
			continue;
		if (s.turnaround > 0) {
			s.turnaround--;
			continue;
		}

		/* str(dio): 0, 1 (or 255 for an unconnected channel). */
		if (dio == 0 || dio == 1) {
			c = '0' + dio;
			g_string_append_c(s.bits, c);
		} else {
			g_string_append(s.bits, "255");
		}
		g_array_append_val(s.samplenums, s.samplenum);

		switch (s.state) {
		case ST_UNKNOWN:
			break;
		case ST_REQ:
			handle_req_edge(&s);
			break;
		case ST_ACK:
			handle_ack_edge(&s);
			break;
		case ST_DATA:
			handle_data_edge(&s);
			break;
		case ST_DPARITY:
			handle_dparity_edge(&s);
			break;
		}
	}

	g_string_free(s.bits, TRUE);
	g_array_free(s.samplenums, TRUE);

	return s.failed ? SRD_ERR : SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_swd = {
	.id = "swd",
	.decode = swd_decode,
};

/** @endcond */
