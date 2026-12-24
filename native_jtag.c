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
 * Native decode() of the 'jtag' decoder (decoders/jtag/pd.py): the TAP
 * state machine on rising TCK edges, with the same outputs in the same
 * order. Bitstrings may be longer than 64 bits; their hex value is
 * computed from the bit string.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <string.h>

/** @cond PRIVATE */

enum { CH_TDI, CH_TDO, CH_TCK, CH_TMS };

/* In the order of pd.py's jtag_states (= annotation classes 0..15). */
enum st {
	TEST_LOGIC_RESET, RUN_TEST_IDLE,
	SELECT_DR_SCAN, CAPTURE_DR, UPDATE_DR, PAUSE_DR, SHIFT_DR, EXIT1_DR, EXIT2_DR,
	SELECT_IR_SCAN, CAPTURE_IR, UPDATE_IR, PAUSE_IR, SHIFT_IR, EXIT1_IR, EXIT2_IR,
};

static const char *const state_names[] = {
	"TEST-LOGIC-RESET", "RUN-TEST/IDLE",
	"SELECT-DR-SCAN", "CAPTURE-DR", "UPDATE-DR", "PAUSE-DR", "SHIFT-DR",
	"EXIT1-DR", "EXIT2-DR",
	"SELECT-IR-SCAN", "CAPTURE-IR", "UPDATE-IR", "PAUSE-IR", "SHIFT-IR",
	"EXIT1-IR", "EXIT2-IR",
};

enum { ANN_BIT_TDI = 16, ANN_BIT_TDO, ANN_BITSTRING_TDI, ANN_BITSTRING_TDO };

struct span {
	int64_t ss, es;
};

struct bits {
	GArray *val;  /* char '0'/'1' */
	GArray *pos;  /* struct span */
};

struct jtag {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann;
	gboolean want_python;
	int64_t samplenum;
	enum st state, oldstate, oldoldstate;
	struct bits tdi, tdo;
	int64_t ss_item, es_item, ss_bitstring, es_bitstring;
	gboolean first, first_bit, shift_ended;
	GString *text, *bin;
};

static enum st next_state(enum st s, int tms)
{
	switch (s) {
	case TEST_LOGIC_RESET: return tms ? TEST_LOGIC_RESET : RUN_TEST_IDLE;
	case RUN_TEST_IDLE:    return tms ? SELECT_DR_SCAN : RUN_TEST_IDLE;
	case SELECT_DR_SCAN:   return tms ? SELECT_IR_SCAN : CAPTURE_DR;
	case CAPTURE_DR:       return tms ? EXIT1_DR : SHIFT_DR;
	case SHIFT_DR:         return tms ? EXIT1_DR : SHIFT_DR;
	case EXIT1_DR:         return tms ? UPDATE_DR : PAUSE_DR;
	case PAUSE_DR:         return tms ? EXIT2_DR : PAUSE_DR;
	case EXIT2_DR:         return tms ? UPDATE_DR : SHIFT_DR;
	case UPDATE_DR:        return tms ? SELECT_DR_SCAN : RUN_TEST_IDLE;
	case SELECT_IR_SCAN:   return tms ? TEST_LOGIC_RESET : CAPTURE_IR;
	case CAPTURE_IR:       return tms ? EXIT1_IR : SHIFT_IR;
	case SHIFT_IR:         return tms ? EXIT1_IR : SHIFT_IR;
	case EXIT1_IR:         return tms ? UPDATE_IR : PAUSE_IR;
	case PAUSE_IR:         return tms ? EXIT2_IR : PAUSE_IR;
	case EXIT2_IR:         return tms ? UPDATE_IR : SHIFT_IR;
	case UPDATE_IR:        return tms ? SELECT_DR_SCAN : RUN_TEST_IDLE;
	}
	return s;
}

static gboolean is_shift(enum st s)
{
	return s == SHIFT_DR || s == SHIFT_IR;
}

static gboolean is_exit1(enum st s)
{
	return s == EXIT1_DR || s == EXIT1_IR;
}

static void put_ann(struct jtag *j, int64_t ss, int64_t es, int cls,
		const char *text)
{
	const char *texts[2] = { text, NULL };
	srd_native_put_anns(&j->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

/* Appends the hex value of a '0'/'1' string ('%x' of int(b, 2)). */
static void append_hex(GString *out, const char *b, size_t len)
{
	static const char digits[] = "0123456789abcdef";
	size_t start = 0, first_group, i;
	int v, k;
	gboolean leading = TRUE;

	while (start < len && b[start] == '0')
		start++;
	if (start == len) {
		g_string_append_c(out, '0');
		return;
	}
	/* Groups of 4 bits from the right; the first group may be shorter. */
	first_group = (len - start) % 4;
	if (first_group == 0)
		first_group = 4;
	for (i = start; i < len; ) {
		const size_t n = (i == start) ? first_group : 4;
		v = 0;
		for (k = 0; k < (int)n; k++)
			v = (v << 1) | (b[i + k] == '1');
		if (!(leading && v == 0))
			g_string_append_c(out, digits[v]);
		leading = FALSE;
		i += n;
	}
}

/* Emits the TDI or TDO bitstring at an UPDATE-xR state and resets it. */
static void put_bitstring(struct jtag *j, struct bits *bits, const char *t,
		int cls)
{
	const guint n = bits->val->len;
	guint i, count;
	PyGILState_STATE gs;

	/* pd.py reverses the lists and drops the first item: the last bit. */
	g_string_truncate(j->bin, 0);
	for (i = n; i-- > 1; )
		g_string_append_c(j->bin, g_array_index(bits->val, char, i - 1));
	count = n > 0 ? n - 1 : 0;

	g_string_printf(j->text, "%s: %s (0x", t, j->bin->str);
	append_hex(j->text, j->bin->str, j->bin->len);
	g_string_append_printf(j->text, "), %u bits", count);
	put_ann(j, j->ss_bitstring, j->es_bitstring, cls, j->text->str);

	if (j->want_python) {
		PyObject *spans;
		gs = PyGILState_Ensure();
		spans = PyList_New(count);
		for (i = 0; i < count; i++) {
			const struct span *sp = &g_array_index(bits->pos, struct span,
				n - 2 - i);
			PyList_SetItem(spans, i, Py_BuildValue("[LL]",
				(long long)sp->ss, (long long)sp->es));
		}
		srd_native_put_python(j->di, &j->out_python,
			(uint64_t)j->ss_bitstring, (uint64_t)j->es_bitstring,
			Py_BuildValue("[s[sN]]", t, j->bin->str, spans));
		PyGILState_Release(gs);
	}

	g_array_set_size(bits->val, 0);
	g_array_set_size(bits->pos, 0);
}

static void append_bit(struct jtag *j, struct bits *bits, int val)
{
	const char c = val ? '1' : '0';
	const struct span sp = { j->samplenum, -1 };

	g_array_append_val(bits->val, c);
	g_array_append_val(bits->pos, sp);
}

static void handle_rising_tck_edge(struct jtag *j, const uint8_t *pins)
{
	PyGILState_STATE gs;
	char bit[2] = { 0, 0 };
	const int tdi = pins[CH_TDI], tdo = pins[CH_TDO], tms = pins[CH_TMS];
	const char *name;

	j->oldoldstate = j->oldstate;
	j->oldstate = j->state;
	j->state = next_state(j->state, tms);

	if (j->first) {
		j->ss_item = j->samplenum;
		j->first = FALSE;
	} else {
		j->es_item = j->samplenum;
		put_ann(j, j->ss_item, j->es_item, j->oldstate,
			state_names[j->oldstate]);
		if (j->want_python) {
			gs = PyGILState_Ensure();
			srd_native_put_python(j->di, &j->out_python,
				(uint64_t)j->ss_item, (uint64_t)j->es_item,
				Py_BuildValue("[ss]", "NEW STATE", state_names[j->state]));
			PyGILState_Release(gs);
		}
	}

	/* EXIT1-xR only ends the last bit when it was entered from SHIFT-xR. */
	if (is_shift(j->oldstate) ||
			(is_exit1(j->oldstate) && is_shift(j->oldoldstate))) {
		if (j->first_bit) {
			j->ss_bitstring = j->samplenum;
			j->first_bit = FALSE;
		} else if (j->shift_ended) {
			/*
			 * The scan continues after PAUSE-xR. The value taken in
			 * EXIT1-xR only ended the last bit before the pause.
			 */
			g_array_set_size(j->tdi.val, j->tdi.val->len - 1);
			g_array_set_size(j->tdi.pos, j->tdi.pos->len - 1);
			g_array_set_size(j->tdo.val, j->tdo.val->len - 1);
			g_array_set_size(j->tdo.pos, j->tdo.pos->len - 1);
		} else {
			bit[0] = g_array_index(j->tdi.val, char, j->tdi.val->len - 1);
			put_ann(j, j->ss_item, j->es_item, ANN_BIT_TDI, bit);
			bit[0] = g_array_index(j->tdo.val, char, j->tdo.val->len - 1);
			put_ann(j, j->ss_item, j->es_item, ANN_BIT_TDO, bit);
			g_array_index(j->tdi.pos, struct span, j->tdi.pos->len - 1).es =
				j->samplenum;
			g_array_index(j->tdo.pos, struct span, j->tdo.pos->len - 1).es =
				j->samplenum;
		}
		j->shift_ended = is_exit1(j->oldstate);
		append_bit(j, &j->tdi, tdi);
		append_bit(j, &j->tdo, tdo);
	}

	if (j->state == UPDATE_DR || j->state == UPDATE_IR) {
		name = j->state == UPDATE_DR ? "DR" : "IR";
		j->es_bitstring = j->samplenum;
		if (j->first_bit) /* Nothing was shifted. */
			j->ss_bitstring = j->samplenum;
		put_bitstring(j, &j->tdi, j->state == UPDATE_DR ? "DR TDI" : "IR TDI",
			ANN_BITSTRING_TDI);
		put_bitstring(j, &j->tdo, j->state == UPDATE_DR ? "DR TDO" : "IR TDO",
			ANN_BITSTRING_TDO);
		(void)name;
		j->first_bit = TRUE;
		j->shift_ended = FALSE;
		j->ss_bitstring = j->samplenum;
	}

	j->ss_item = j->samplenum;
}

static int jtag_decode(struct srd_decoder_inst *di)
{
	/* {2: 'r'} */
	static const struct srd_native_cond tck_rise = { 1, {
		{ SRD_TERM_RISING_EDGE, CH_TCK, 0 } } };
	struct jtag j;
	struct srd_native_wait_result res;
	PyGILState_STATE gs;
	int ret = SRD_OK;

	if (di->dec_num_channels != 7)
		return SRD_NATIVE_FALLBACK;

	memset(&j, 0, sizeof(j));
	j.di = di;
	j.state = j.oldstate = RUN_TEST_IDLE;
	j.first = TRUE;
	j.first_bit = TRUE;

	gs = PyGILState_Ensure();
	if (srd_native_output_init(di, &j.out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &j.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		j.want_python = srd_native_python_wanted(di, &j.out_python);
	PyGILState_Release(gs);
	if (ret != SRD_OK)
		return ret;

	j.tdi.val = g_array_new(FALSE, FALSE, sizeof(char));
	j.tdi.pos = g_array_new(FALSE, FALSE, sizeof(struct span));
	j.tdo.val = g_array_new(FALSE, FALSE, sizeof(char));
	j.tdo.pos = g_array_new(FALSE, FALSE, sizeof(struct span));
	j.text = g_string_new(NULL);
	j.bin = g_string_new(NULL);

	while (srd_native_wait(di, &tck_rise, 1, &res) == SRD_OK) {
		j.samplenum = (int64_t)res.samplenum;
		handle_rising_tck_edge(&j, res.pins);
	}

	g_array_free(j.tdi.val, TRUE);
	g_array_free(j.tdi.pos, TRUE);
	g_array_free(j.tdo.val, TRUE);
	g_array_free(j.tdo.pos, TRUE);
	g_string_free(j.text, TRUE);
	g_string_free(j.bin, TRUE);

	return SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_jtag = {
	.id = "jtag",
	.decode = jtag_decode,
};

/** @endcond */
