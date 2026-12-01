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
 * Native decode() of the 'uart' decoder (decoders/uart/pd.py): same wait()
 * conditions, state machine, outputs and output order. Inverted lines turn
 * the bit values into Python bools in pd.py ('not signal'); the Python
 * packets reproduce that.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum { RX, TX };

enum {
	ANN_RX_DATA, ANN_TX_DATA, ANN_RX_START, ANN_TX_START,
	ANN_RX_PARITY_OK, ANN_TX_PARITY_OK, ANN_RX_PARITY_ERR, ANN_TX_PARITY_ERR,
	ANN_RX_STOP, ANN_TX_STOP, ANN_RX_WARN, ANN_TX_WARN,
	ANN_RX_DATA_BIT, ANN_TX_DATA_BIT, ANN_RX_BREAK, ANN_TX_BREAK,
	ANN_RX_PACKET, ANN_TX_PACKET,
};

enum { BIN_RX, BIN_TX, BIN_RXTX };

enum state {
	WAIT_FOR_START_BIT, GET_START_BIT, GET_DATA_BITS, GET_PARITY_BIT,
	GET_STOP_BITS,
};

enum parity { PAR_NONE, PAR_ODD, PAR_EVEN, PAR_ZERO, PAR_ONE, PAR_IGNORE };
enum format { FMT_ASCII, FMT_DEC, FMT_HEX, FMT_OCT, FMT_BIN };

#define MAX_DATA_BITS 64

struct bit {
	int val;
	int64_t ss, es;
};

struct line {
	enum state state;
	int64_t frame_start;
	gboolean frame_valid;
	int cur_frame_bit;
	int startbit;
	int cur_data_bit;
	uint64_t datavalue;
	int paritybit;
	int num_stopbits;
	int64_t startsample;
	struct bit databits[MAX_DATA_BITS];
	int num_databits;
	gboolean have_break_start;
	int64_t break_start;
	GArray *packet_cache; /* uint64_t */
	int64_t ss_packet;
	gboolean have_idle_start;
	int64_t idle_start;
	/* Options of this line. */
	gboolean inv;
	int64_t packet_delim, packet_len;
};

struct uart {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_binary, out_ann;
	gboolean want_python;
	int64_t samplenum;
	double bit_width;
	int data_bits, bw;
	enum parity parity;
	double stop_bits;
	gboolean msb_first;
	enum format format;
	int64_t sample_point;
	int64_t frame_len_sample_count, break_min_sample_count;
	struct line line[2];
	GString *text;
};

static int64_t floor_i(double v) { return (int64_t)floor(v); }
static int64_t ceil_i(double v) { return (int64_t)ceil(v); }

/* A bit value as pd.py has it: a bool on inverted lines. */
static PyObject *py_sig(const struct uart *u, int rxtx, int val)
{
	if (u->line[rxtx].inv)
		return PyBool_FromLong(val);
	return PyLong_FromLong(val);
}

static void put_python(struct uart *u, int64_t ss, int64_t es, PyObject *obj)
{
	srd_native_put_python(u->di, &u->out_python, (uint64_t)ss, (uint64_t)es,
		obj);
}

static void put_ann(struct uart *u, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&u->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

/* putg(): around the current sample. */
static void putg(struct uart *u, int cls, const char *const *texts)
{
	const double halfbit = u->bit_width / 2.0;
	put_ann(u, u->samplenum - floor_i(halfbit), u->samplenum + ceil_i(halfbit),
		cls, texts);
}

/* putp(): Python packet around the current sample. Takes obj. */
static void putp(struct uart *u, PyObject *obj)
{
	const double halfbit = u->bit_width / 2.0;
	put_python(u, u->samplenum - floor_i(halfbit),
		u->samplenum + ceil_i(halfbit), obj);
}

/* Builds the [ptype, rxtx, data] packet if Python output is wanted. */
#define PUTP(u, ...) do { \
	if ((u)->want_python) { \
		PyGILState_STATE gs_ = PyGILState_Ensure(); \
		putp((u), Py_BuildValue(__VA_ARGS__)); \
		PyGILState_Release(gs_); \
	} \
} while (0)

static gboolean parity_ok(const struct uart *u, int parity_bit, uint64_t data)
{
	int ones;

	switch (u->parity) {
	case PAR_IGNORE:
		return TRUE;
	case PAR_ZERO:
		return parity_bit == 0;
	case PAR_ONE:
		return parity_bit == 1;
	default:
		break;
	}
	ones = __builtin_popcountll(data) + parity_bit;
	if (u->parity == PAR_ODD)
		return (ones % 2) == 1;
	return (ones % 2) == 0;
}

static void format_value(const struct uart *u, uint64_t v, GString *s)
{
	int digits;

	switch (u->format) {
	case FMT_ASCII:
		if (v >= 32 && v <= 126)
			g_string_append_c(s, (char)v);
		else
			g_string_append_printf(s, u->data_bits <= 8 ? "[%02" PRIX64 "]" :
				"[%03" PRIX64 "]", v);
		break;
	case FMT_DEC:
		g_string_append_printf(s, "%" PRIu64, v);
		break;
	case FMT_HEX:
		digits = (u->data_bits + 4 - 1) / 4;
		g_string_append_printf(s, "%0*" PRIX64, digits, v);
		break;
	case FMT_OCT:
		digits = (u->data_bits + 3 - 1) / 3;
		g_string_append_printf(s, "%0*" PRIo64, digits, v);
		break;
	case FMT_BIN: {
		char buf[MAX_DATA_BITS + 1];
		int n = 0, i, width = u->data_bits;
		uint64_t t = v;
		do {
			buf[n++] = (t & 1) ? '1' : '0';
			t >>= 1;
		} while (t && n < MAX_DATA_BITS);
		for (i = n; i < width; i++)
			g_string_append_c(s, '0');
		while (n)
			g_string_append_c(s, buf[--n]);
		break;
	}
	}
}

static double get_sample_point(const struct uart *u, int rxtx, int bitnum)
{
	double perc, bitpos;
	int64_t p = u->sample_point;

	if (!p || p < 1 || p >= 100)
		p = 50;
	perc = (double)p / 100.0;
	bitpos = (u->bit_width - 1) * perc;
	bitpos += (double)u->line[rxtx].frame_start;
	bitpos += bitnum * u->bit_width;
	return bitpos;
}

static void handle_frame(struct uart *u, int rxtx, int64_t ss, int64_t es)
{
	struct line *l = &u->line[rxtx];
	PyGILState_STATE gs;

	if (!u->want_python)
		return;
	gs = PyGILState_Ensure();
	put_python(u, ss, es, Py_BuildValue("[si(KN)]", "FRAME", rxtx,
		(unsigned long long)l->datavalue, PyBool_FromLong(l->frame_valid)));
	PyGILState_Release(gs);
}

static void advance_state(struct uart *u, int rxtx, gboolean fatal,
		gboolean have_idle, int64_t idle)
{
	struct line *l = &u->line[rxtx];
	const int64_t frame_end = l->frame_start + u->frame_len_sample_count;
	int64_t ss, es;

	if (have_idle) {
		l->have_idle_start = TRUE;
		l->idle_start = idle;
	}
	if (fatal) {
		l->state = WAIT_FOR_START_BIT;
		return;
	}
	if (l->state == WAIT_FOR_START_BIT) {
		l->state = GET_START_BIT;
		return;
	}
	if (l->state == GET_START_BIT) {
		l->state = GET_DATA_BITS;
		return;
	}
	if (l->state == GET_DATA_BITS) {
		l->state = GET_PARITY_BIT;
		if (u->parity != PAR_NONE)
			return;
	}
	if (l->state == GET_PARITY_BIT) {
		l->state = GET_STOP_BITS;
		if (u->stop_bits != 0.0)
			return;
	}
	if (l->state == GET_STOP_BITS) {
		ss = l->frame_start;
		es = u->samplenum + ceil_i(u->bit_width / 2.0);
		handle_frame(u, rxtx, ss, es);
		l->state = WAIT_FOR_START_BIT;
		l->have_idle_start = TRUE;
		l->idle_start = frame_end;
		return;
	}
	l->state = WAIT_FOR_START_BIT;
}

static void wait_for_start_bit(struct uart *u, int rxtx)
{
	struct line *l = &u->line[rxtx];

	l->frame_start = u->samplenum;
	l->frame_valid = TRUE;
	l->cur_frame_bit = 0;
	advance_state(u, rxtx, FALSE, FALSE, 0);
}

static void get_start_bit(struct uart *u, int rxtx, int signal)
{
	static const char *const fe[] = { "Frame error", "Frame err", "FE", NULL };
	static const char *const sb[] = { "Start bit", "Start", "S", NULL };
	struct line *l = &u->line[rxtx];
	PyGILState_STATE gs;
	int64_t es;

	l->startbit = signal;
	l->cur_frame_bit++;

	if (l->startbit != 0) {
		PUTP(u, "[siN]", "INVALID STARTBIT", rxtx, py_sig(u, rxtx, l->startbit));
		putg(u, ANN_RX_WARN + rxtx, fe);
		l->frame_valid = FALSE;
		es = u->samplenum + ceil_i(u->bit_width / 2.0);
		if (u->want_python) {
			gs = PyGILState_Ensure();
			put_python(u, l->frame_start, es, Py_BuildValue("[si(KN)]",
				"FRAME", rxtx, (unsigned long long)l->datavalue,
				PyBool_FromLong(l->frame_valid)));
			PyGILState_Release(gs);
		}
		advance_state(u, rxtx, TRUE, TRUE, es);
		return;
	}

	l->cur_data_bit = 0;
	l->datavalue = 0;
	l->paritybit = -1;
	l->num_stopbits = 0;
	l->startsample = -1;
	l->num_databits = 0;

	PUTP(u, "[siN]", "STARTBIT", rxtx, py_sig(u, rxtx, l->startbit));
	putg(u, ANN_RX_START + rxtx, sb);
	advance_state(u, rxtx, FALSE, FALSE, 0);
}

static void handle_packet(struct uart *u, int rxtx)
{
	struct line *l = &u->line[rxtx];
	const char *texts[2];
	const double halfbit = u->bit_width / 2.0;
	guint i;

	if (l->packet_delim == -1 && l->packet_len == -1)
		return;

	if (l->packet_cache->len == 0)
		l->ss_packet = l->startsample;
	g_array_append_val(l->packet_cache, l->datavalue);
	if ((int64_t)l->datavalue == l->packet_delim ||
			(int64_t)l->packet_cache->len == l->packet_len) {
		g_string_truncate(u->text, 0);
		for (i = 0; i < l->packet_cache->len; i++) {
			format_value(u, g_array_index(l->packet_cache, uint64_t, i),
				u->text);
			if (u->format != FMT_ASCII)
				g_string_append_c(u->text, ' ');
		}
		if (u->format != FMT_ASCII && u->text->len &&
				u->text->str[u->text->len - 1] == ' ')
			g_string_truncate(u->text, u->text->len - 1);
		texts[0] = u->text->str;
		texts[1] = NULL;
		put_ann(u, l->ss_packet - floor_i(halfbit),
			u->samplenum + ceil_i(halfbit), ANN_RX_PACKET + rxtx, texts);
		g_array_set_size(l->packet_cache, 0);
	}
}

static void get_data_bits(struct uart *u, int rxtx, int signal)
{
	struct line *l = &u->line[rxtx];
	const char *texts[2];
	char bitstr[2];
	const double halfbit_f = u->bit_width / 2.0;
	int64_t s, halfbit, ss, es;
	uint8_t bdata[8];
	PyGILState_STATE gs;
	int i;

	if (l->startsample == -1)
		l->startsample = u->samplenum;

	bitstr[0] = signal ? '1' : '0';
	bitstr[1] = '\0';
	texts[0] = bitstr;
	texts[1] = NULL;
	putg(u, ANN_RX_DATA_BIT + rxtx, texts);

	s = u->samplenum;
	halfbit = (int64_t)(u->bit_width / 2); /* int() truncates. */
	l->databits[l->num_databits++] = (struct bit){ signal, s - halfbit,
		s + halfbit };
	l->cur_frame_bit++;

	l->cur_data_bit++;
	if (l->cur_data_bit < u->data_bits)
		return;

	/* bitpack(): first bit is the LSB, reversed for msb-first. */
	l->datavalue = 0;
	for (i = 0; i < l->num_databits; i++) {
		const int b = l->databits[i].val ? 1 : 0;
		const int pos = u->msb_first ? l->num_databits - 1 - i : i;
		l->datavalue |= (uint64_t)b << pos;
	}

	ss = l->startsample - floor_i(halfbit_f);
	es = u->samplenum + ceil_i(halfbit_f);
	if (u->want_python) {
		PyObject *bits;
		gs = PyGILState_Ensure();
		bits = PyList_New(l->num_databits);
		for (i = 0; i < l->num_databits; i++)
			PyList_SetItem(bits, i, Py_BuildValue("[NLL]",
				py_sig(u, rxtx, l->databits[i].val),
				(long long)l->databits[i].ss,
				(long long)l->databits[i].es));
		put_python(u, ss, es, Py_BuildValue("[si(KN)]", "DATA", rxtx,
			(unsigned long long)l->datavalue, bits));
		PyGILState_Release(gs);
	}

	g_string_truncate(u->text, 0);
	format_value(u, l->datavalue, u->text);
	texts[0] = u->text->str;
	put_ann(u, ss, es, rxtx, texts);

	for (i = 0; i < u->bw; i++)
		bdata[i] = (uint8_t)(l->datavalue >> (8 * (u->bw - 1 - i)));
	srd_native_put_binary(&u->out_binary, (uint64_t)ss, (uint64_t)es,
		BIN_RX + rxtx, bdata, u->bw);
	srd_native_put_binary(&u->out_binary, (uint64_t)ss, (uint64_t)es,
		BIN_RXTX, bdata, u->bw);

	handle_packet(u, rxtx);

	l->num_databits = 0;
	advance_state(u, rxtx, FALSE, FALSE, 0);
}

static void get_parity_bit(struct uart *u, int rxtx, int signal)
{
	static const char *const ok[] = { "Parity bit", "Parity", "P", NULL };
	static const char *const err[] = { "Parity error", "Parity err", "PE", NULL };
	struct line *l = &u->line[rxtx];

	l->paritybit = signal;
	l->cur_frame_bit++;
	if (parity_ok(u, l->paritybit, l->datavalue)) {
		PUTP(u, "[siN]", "PARITYBIT", rxtx, py_sig(u, rxtx, l->paritybit));
		putg(u, ANN_RX_PARITY_OK + rxtx, ok);
	} else {
		PUTP(u, "[si(ii)]", "PARITY ERROR", rxtx, 0, 1);
		putg(u, ANN_RX_PARITY_ERR + rxtx, err);
		l->frame_valid = FALSE;
	}
	advance_state(u, rxtx, FALSE, FALSE, 0);
}

static void get_stop_bits(struct uart *u, int rxtx, int signal)
{
	static const char *const fe[] = { "Frame error", "Frame err", "FE", NULL };
	static const char *const st[] = { "Stop bit", "Stop", "T", NULL };
	struct line *l = &u->line[rxtx];

	l->num_stopbits++;
	l->cur_frame_bit++;

	if (signal != 1) {
		PUTP(u, "[siN]", "INVALID STOPBIT", rxtx, py_sig(u, rxtx, signal));
		putg(u, ANN_RX_WARN + rxtx, fe);
		l->frame_valid = FALSE;
	}
	PUTP(u, "[siN]", "STOPBIT", rxtx, py_sig(u, rxtx, signal));
	putg(u, ANN_RX_STOP + rxtx, st);

	if ((double)l->num_stopbits < u->stop_bits)
		return;
	advance_state(u, rxtx, FALSE, FALSE, 0);
}

static void inspect_sample(struct uart *u, int rxtx, int signal)
{
	struct line *l = &u->line[rxtx];

	if (l->inv)
		signal = !signal;
	switch (l->state) {
	case WAIT_FOR_START_BIT:
		wait_for_start_bit(u, rxtx);
		break;
	case GET_START_BIT:
		get_start_bit(u, rxtx, signal);
		break;
	case GET_DATA_BITS:
		get_data_bits(u, rxtx, signal);
		break;
	case GET_PARITY_BIT:
		get_parity_bit(u, rxtx, signal);
		break;
	case GET_STOP_BITS:
		get_stop_bits(u, rxtx, signal);
		break;
	}
}

static void handle_break(struct uart *u, int rxtx, int64_t ss, int64_t es)
{
	static const char *const brk[] = { "Break condition", "Break", "Brk", "B", NULL };
	PyGILState_STATE gs;

	if (u->want_python) {
		gs = PyGILState_Ensure();
		put_python(u, ss, es, Py_BuildValue("[sii]", "BREAK", rxtx, 0));
		PyGILState_Release(gs);
	}
	put_ann(u, ss, es, ANN_RX_BREAK + rxtx, brk);
	u->line[rxtx].state = WAIT_FOR_START_BIT;
}

static void inspect_edge(struct uart *u, int rxtx, int signal)
{
	struct line *l = &u->line[rxtx];
	int64_t diff;

	if (l->inv)
		signal = !signal;
	if (!signal) {
		l->have_break_start = TRUE;
		l->break_start = u->samplenum;
		return;
	}
	if (!l->have_break_start)
		return;
	diff = u->samplenum - l->break_start;
	if (diff >= u->break_min_sample_count)
		handle_break(u, rxtx, l->frame_start, u->samplenum);
	l->have_break_start = FALSE;
}

static void inspect_idle(struct uart *u, int rxtx, int signal)
{
	struct line *l = &u->line[rxtx];
	PyGILState_STATE gs;
	int64_t diff, ss, es;

	if (l->inv)
		signal = !signal;
	if (!signal) {
		l->have_idle_start = FALSE;
		return;
	}
	if (!l->have_idle_start) {
		l->have_idle_start = TRUE;
		l->idle_start = u->samplenum;
	}
	diff = u->samplenum - l->idle_start;
	if (diff < u->frame_len_sample_count)
		return;
	ss = l->idle_start;
	es = u->samplenum;
	if (u->want_python) {
		gs = PyGILState_Ensure();
		put_python(u, ss, es, Py_BuildValue("[sii]", "IDLE", rxtx, 0));
		PyGILState_Release(gs);
	}
	l->idle_start = es;
}

/* get_wait_cond(): start bit edge, or the next bit's sample point. */
static void get_wait_cond(const struct uart *u, int rxtx,
		struct srd_native_cond *c)
{
	const struct line *l = &u->line[rxtx];

	c->num_terms = 1;
	if (l->state == WAIT_FOR_START_BIT) {
		c->terms[0] = (struct srd_native_term){
			l->inv ? SRD_TERM_RISING_EDGE : SRD_TERM_FALLING_EDGE, rxtx, 0 };
		return;
	}
	c->terms[0] = (struct srd_native_term){ SRD_TERM_SKIP, 0,
		ceil_i(get_sample_point(u, rxtx, l->cur_frame_bit)) - u->samplenum };
}

/* get_idle_cond(): end of an idle frame; FALSE for none. */
static gboolean get_idle_cond(const struct uart *u, int rxtx,
		struct srd_native_cond *c)
{
	const struct line *l = &u->line[rxtx];
	int64_t end_of_frame;

	if (!l->have_idle_start)
		return FALSE;
	end_of_frame = l->idle_start + u->frame_len_sample_count;
	if (end_of_frame < u->samplenum)
		return FALSE;
	c->num_terms = 1;
	c->terms[0] = (struct srd_native_term){ SRD_TERM_SKIP, 0,
		end_of_frame - u->samplenum };
	return TRUE;
}

static int str_option(struct srd_decoder_inst *di, const char *name,
		const char *const *values, int *out)
{
	char *s = srd_native_option_str(di, name);
	int i, ret = SRD_NATIVE_FALLBACK;

	if (s)
		for (i = 0; values[i]; i++)
			if (strcmp(s, values[i]) == 0) {
				*out = i;
				ret = SRD_OK;
			}
	g_free(s);
	return ret;
}

static int uart_setup(struct uart *u)
{
	static const char *const parities[] = { "none", "odd", "even", "zero",
		"one", "ignore", NULL };
	static const char *const formats[] = { "ascii", "dec", "hex", "oct",
		"bin", NULL };
	static const char *const orders[] = { "lsb-first", "msb-first", NULL };
	static const char *const yesno[] = { "no", "yes", NULL };
	struct srd_decoder_inst *di = u->di;
	int64_t baudrate, data_bits;
	uint64_t samplerate;
	int parity, format, order, inv_rx, inv_tx;

	if (di->dec_num_channels != 2)
		return SRD_NATIVE_FALLBACK;
	if (srd_native_option_int(di, "baudrate", &baudrate) != SRD_OK ||
			srd_native_option_int(di, "data_bits", &data_bits) != SRD_OK ||
			srd_native_option_double(di, "stop_bits", &u->stop_bits) != SRD_OK ||
			srd_native_option_int(di, "sample_point", &u->sample_point) != SRD_OK ||
			srd_native_option_int(di, "rx_packet_delim", &u->line[RX].packet_delim) != SRD_OK ||
			srd_native_option_int(di, "tx_packet_delim", &u->line[TX].packet_delim) != SRD_OK ||
			srd_native_option_int(di, "rx_packet_len", &u->line[RX].packet_len) != SRD_OK ||
			srd_native_option_int(di, "tx_packet_len", &u->line[TX].packet_len) != SRD_OK ||
			str_option(di, "parity", parities, &parity) != SRD_OK ||
			str_option(di, "format", formats, &format) != SRD_OK ||
			str_option(di, "bit_order", orders, &order) != SRD_OK ||
			str_option(di, "invert_rx", yesno, &inv_rx) != SRD_OK ||
			str_option(di, "invert_tx", yesno, &inv_tx) != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	if (data_bits < 1 || data_bits > MAX_DATA_BITS || baudrate == 0)
		return SRD_NATIVE_FALLBACK;

	u->data_bits = (int)data_bits;
	u->bw = (u->data_bits + 7) / 8;
	u->parity = parity;
	u->format = format;
	u->msb_first = order == 1;
	u->line[RX].inv = inv_rx == 1;
	u->line[TX].inv = inv_tx == 1;

	samplerate = srd_native_attr_u64(di, "samplerate");
	u->bit_width = samplerate ?
		(double)samplerate / (double)baudrate : 0.0;

	if (srd_native_output_init(di, &u->out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &u->out_binary, "out_binary") != SRD_OK ||
			srd_native_output_init(di, &u->out_ann, "out_ann") != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	u->want_python = srd_native_python_wanted(di, &u->out_python);

	return samplerate ? SRD_OK : SRD_ERR_ARG;
}

static int uart_decode(struct srd_decoder_inst *di)
{
	struct uart u;
	struct srd_native_cond conds[6];
	struct srd_native_wait_result res;
	PyGILState_STATE gs;
	gboolean has_pin[2];
	int data_idx[2], edge_idx[2], idle_idx[2];
	int n, rxtx, ret;
	double frame_samples;

	memset(&u, 0, sizeof(u));
	u.di = di;
	for (rxtx = 0; rxtx < 2; rxtx++) {
		u.line[rxtx].state = WAIT_FOR_START_BIT;
		u.line[rxtx].frame_start = -1;
		u.line[rxtx].startbit = -1;
		u.line[rxtx].paritybit = -1;
		u.line[rxtx].startsample = -1;
		u.line[rxtx].packet_cache = g_array_new(FALSE, FALSE, sizeof(uint64_t));
	}
	u.text = g_string_new(NULL);

	gs = PyGILState_Ensure();
	ret = uart_setup(&u);
	PyGILState_Release(gs);
	if (ret == SRD_ERR_ARG) {
		srd_err("%s: Cannot decode without samplerate.", di->inst_id);
		ret = SRD_ERR;
		goto out;
	}
	if (ret != SRD_OK)
		goto out;

	has_pin[RX] = srd_native_has_channel(di, RX);
	has_pin[TX] = srd_native_has_channel(di, TX);
	if (!has_pin[RX] && !has_pin[TX]) {
		srd_err("%s: Need at least one of TX or RX pins.", di->inst_id);
		ret = SRD_ERR;
		goto out;
	}

	frame_samples = 1;
	frame_samples += u.data_bits;
	frame_samples += u.parity == PAR_NONE ? 0 : 1;
	frame_samples += u.stop_bits;
	frame_samples *= u.bit_width;
	u.frame_len_sample_count = ceil_i(frame_samples);
	u.break_min_sample_count = u.frame_len_sample_count;

	while (1) {
		n = 0;
		for (rxtx = 0; rxtx < 2; rxtx++) {
			data_idx[rxtx] = edge_idx[rxtx] = idle_idx[rxtx] = -1;
			if (!has_pin[rxtx])
				continue;
			data_idx[rxtx] = n;
			get_wait_cond(&u, rxtx, &conds[n++]);
			edge_idx[rxtx] = n;
			conds[n].num_terms = 1;
			conds[n++].terms[0] = (struct srd_native_term){
				SRD_TERM_EITHER_EDGE, rxtx, 0 };
			if (get_idle_cond(&u, rxtx, &conds[n]))
				idle_idx[rxtx] = n++;
		}

		ret = srd_native_wait(di, conds, n, &res);
		if (ret != SRD_OK)
			break;
		u.samplenum = (int64_t)res.samplenum;

#define MATCHED(i) ((i) >= 0 && (res.matched & (1u << (i))))
		for (rxtx = 0; rxtx < 2; rxtx++) {
			const int sig = res.pins[rxtx];
			if (MATCHED(data_idx[rxtx]))
				inspect_sample(&u, rxtx, sig);
			if (MATCHED(edge_idx[rxtx])) {
				inspect_edge(&u, rxtx, sig);
				inspect_idle(&u, rxtx, sig);
			}
			if (MATCHED(idle_idx[rxtx]))
				inspect_idle(&u, rxtx, sig);
		}
#undef MATCHED
	}
	ret = SRD_OK;

out:
	for (rxtx = 0; rxtx < 2; rxtx++)
		g_array_free(u.line[rxtx].packet_cache, TRUE);
	g_string_free(u.text, TRUE);
	return ret;
}

SRD_PRIV const struct srd_native_decoder srd_native_uart = {
	.id = "uart",
	.decode = uart_decode,
};

/** @endcond */
