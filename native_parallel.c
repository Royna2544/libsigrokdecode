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
 * Native decode() of the 'parallel' decoder (decoders/parallel/pd.py),
 * with the same outputs in the same order, including the flush of the
 * pending item at the end of the samples. An item above 255 stops the
 * decoder after its annotation, like pd.py's to_bytes() OverflowError.
 * Words wider than 64 bits use the Python decoder.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

#define NUM_CHANNELS 16
enum { PIN_CLOCK = 0, PIN_DATA_0 = 1, PIN_DATA_N = PIN_DATA_0 + NUM_CHANNELS,
	PIN_RESET = PIN_DATA_N };
enum { ANN_ITEM, ANN_WORD, ANN_WARN };

struct word_item {
	int64_t ss, es;
	uint64_t data;
};

struct par {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_binary, out_ann;
	gboolean want_python;
	int64_t wordsize;
	gboolean big_endian;
	int item_digits, word_digits;
	gboolean have_pend;
	int64_t pend_ss;
	uint64_t pend_data;
	GArray *word_items; /* struct word_item */
	gboolean failed;
};

static void put_ann(struct par *p, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&p->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

static void flush_word(struct par *p, int bus_width)
{
	static const char *const warn[] = { "incomplete word size", "word size",
		"ws", NULL };
	char text[40];
	const char *texts[2] = { text, NULL };
	PyGILState_STATE gs;
	const guint n = p->word_items->len;
	int64_t ss, es;
	uint64_t word = 0;
	guint i;

	if (n == 0)
		return;
	ss = g_array_index(p->word_items, struct word_item, 0).ss;
	es = g_array_index(p->word_items, struct word_item, n - 1).es;
	for (i = 0; i < n; i++) {
		const guint k = p->big_endian ? n - 1 - i : i;
		word |= g_array_index(p->word_items, struct word_item, k).data <<
			(i * bus_width);
	}
	snprintf(text, sizeof(text), "%0*" PRIx64, p->word_digits, word);
	put_ann(p, ss, es, ANN_WORD, texts);
	if (p->want_python) {
		gs = PyGILState_Ensure();
		srd_native_put_python(p->di, &p->out_python, (uint64_t)ss,
			(uint64_t)es, Py_BuildValue("[s(KiL)]", "WORD",
				(unsigned long long)word, bus_width, (long long)p->wordsize));
		PyGILState_Release(gs);
	}
	if ((int64_t)n != p->wordsize)
		put_ann(p, ss, es, ANN_WARN, warn);
	g_array_set_size(p->word_items, 0);
}

static void queue_word(struct par *p, int64_t now, gboolean have_item,
		uint64_t item, int bus_width)
{
	struct word_item w;

	if (!p->wordsize)
		return;
	if (p->word_items->len) {
		g_array_index(p->word_items, struct word_item,
			p->word_items->len - 1).es = now;
		if ((int64_t)p->word_items->len == p->wordsize)
			flush_word(p, bus_width);
	}
	if (have_item) {
		w.ss = now;
		w.es = 0;
		w.data = item;
		g_array_append_val(p->word_items, w);
	}
}

static void handle_bits(struct par *p, int64_t now, gboolean have_item,
		uint64_t item, int bus_width)
{
	char text[24];
	const char *texts[2] = { text, NULL };
	PyGILState_STATE gs;
	uint8_t byte;

	if (p->have_pend) {
		const int64_t ss = p->pend_ss, es = now;
		const uint64_t data = p->pend_data;
		p->have_pend = FALSE;
		snprintf(text, sizeof(text), "%0*" PRIx64, p->item_digits, data);
		put_ann(p, ss, es, ANN_ITEM, texts);
		if (p->want_python) {
			gs = PyGILState_Ensure();
			srd_native_put_python(p->di, &p->out_python, (uint64_t)ss,
				(uint64_t)es, Py_BuildValue("[s(Ki)]", "ITEM",
					(unsigned long long)data, bus_width));
			PyGILState_Release(gs);
		}
		if (data > 255) {
			/* data.to_bytes(1, ...) raises OverflowError in pd.py. */
			srd_err("%s: OverflowError: int too big to convert.",
				p->di->inst_id);
			p->failed = TRUE;
			return;
		}
		byte = (uint8_t)data;
		srd_native_put_binary(&p->out_binary, (uint64_t)ss, (uint64_t)es,
			0, &byte, 1);
	}
	if (have_item) {
		p->have_pend = TRUE;
		p->pend_ss = now;
		p->pend_data = item;
	}
	queue_word(p, now, have_item, item, bus_width);
}

static int setup(struct par *p, int *clock_edge, int *reset_active)
{
	struct srd_decoder_inst *di = p->di;
	char *edge, *pol, *endian;
	int ret = SRD_OK;

	if (di->dec_num_channels != PIN_RESET + 1)
		return SRD_NATIVE_FALLBACK;
	edge = srd_native_option_str(di, "clock_edge");
	pol = srd_native_option_str(di, "reset_polarity");
	endian = srd_native_option_str(di, "endianness");
	if (!edge || !pol || !endian ||
			srd_native_option_int(di, "wordsize", &p->wordsize) != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else {
		if (!strcmp(edge, "rising"))
			*clock_edge = SRD_TERM_RISING_EDGE;
		else if (!strcmp(edge, "falling"))
			*clock_edge = SRD_TERM_FALLING_EDGE;
		else if (!strcmp(edge, "either"))
			*clock_edge = SRD_TERM_EITHER_EDGE;
		else
			ret = SRD_NATIVE_FALLBACK;
		if (!strcmp(pol, "low-active"))
			*reset_active = 0;
		else if (!strcmp(pol, "high-active"))
			*reset_active = 1;
		else
			ret = SRD_NATIVE_FALLBACK;
		p->big_endian = !strcmp(endian, "big");
	}
	g_free(edge);
	g_free(pol);
	g_free(endian);
	if (ret != SRD_OK || p->wordsize < 0)
		return SRD_NATIVE_FALLBACK;
	if (srd_native_output_init(di, &p->out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &p->out_binary, "out_binary") != SRD_OK ||
			srd_native_output_init(di, &p->out_ann, "out_ann") != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	p->want_python = srd_native_python_wanted(di, &p->out_python);
	return SRD_OK;
}

static int parallel_decode(struct srd_decoder_inst *di)
{
	struct srd_native_cond conds[NUM_CHANNELS + 2];
	struct srd_native_wait_result res;
	struct par p;
	PyGILState_STATE gs;
	int has_data[NUM_CHANNELS], num_data = 0, max_connected = -1;
	int clock_edge = 0, reset_active = 0, n = 0, i, ret;
	int idx_clock = -1, idx_data_0 = -1, idx_data_n = -1, idx_reset = -1;
	int num_item_bits;
	gboolean in_reset = FALSE;

	memset(&p, 0, sizeof(p));
	p.di = di;

	gs = PyGILState_Ensure();
	ret = setup(&p, &clock_edge, &reset_active);
	PyGILState_Release(gs);
	if (ret != SRD_OK)
		return ret;

	for (i = PIN_DATA_0; i < PIN_DATA_N; i++)
		if (srd_native_has_channel(di, i)) {
			has_data[num_data++] = i;
			max_connected = i;
		}
	if (!num_data) {
		srd_err("%s: Need at least one data channel.", di->inst_id);
		return SRD_ERR;
	}
	num_item_bits = max_connected + 1 - PIN_DATA_0;
	if (num_item_bits * p.wordsize > 64)
		return SRD_NATIVE_FALLBACK;
	p.item_digits = (num_item_bits + 4 - 1) / 4;
	p.word_digits = (int)((num_item_bits * p.wordsize + 4 - 1) / 4);

	if (srd_native_has_channel(di, PIN_CLOCK)) {
		idx_clock = n;
		conds[n].num_terms = 1;
		conds[n++].terms[0] = (struct srd_native_term){ clock_edge, PIN_CLOCK, 0 };
	} else {
		idx_data_0 = n;
		for (i = 0; i < num_data; i++) {
			conds[n].num_terms = 1;
			conds[n++].terms[0] = (struct srd_native_term){
				SRD_TERM_EITHER_EDGE, has_data[i], 0 };
		}
		idx_data_n = n;
	}
	if (srd_native_has_channel(di, PIN_RESET)) {
		idx_reset = n;
		conds[n].num_terms = 1;
		conds[n++].terms[0] = (struct srd_native_term){ SRD_TERM_EITHER_EDGE,
			PIN_RESET, 0 };
	}

	p.word_items = g_array_new(FALSE, FALSE, sizeof(struct word_item));

	while (!p.failed) {
		gboolean clock_hit, data_hit = FALSE, reset_hit;
		ret = srd_native_wait(di, conds, n, &res);
		if (ret == SRD_NATIVE_EOF) {
			handle_bits(&p, (int64_t)res.samplenum, FALSE, 0, num_item_bits);
			break;
		}
		if (ret != SRD_OK)
			break;

		clock_hit = idx_clock >= 0 && (res.matched & (1u << idx_clock));
		for (i = idx_data_0; idx_data_0 >= 0 && i < idx_data_n; i++)
			if (res.matched & (1u << i))
				data_hit = TRUE;
		reset_hit = idx_reset >= 0 && (res.matched & (1u << idx_reset));

		if (reset_hit) {
			in_reset = res.pins[PIN_RESET] == reset_active;
			if (in_reset) {
				handle_bits(&p, (int64_t)res.samplenum, FALSE, 0, num_item_bits);
				if (p.failed)
					break;
				flush_word(&p, num_item_bits);
			}
		}
		if (in_reset)
			continue;
		if (clock_hit || data_hit) {
			uint64_t item = 0;
			for (i = 0; i < num_item_bits; i++) {
				const int idx = PIN_DATA_0 + i;
				if (srd_native_has_channel(di, idx) && res.pins[idx] == 1)
					item |= (uint64_t)1 << i;
			}
			handle_bits(&p, (int64_t)res.samplenum, TRUE, item, num_item_bits);
		}
	}

	g_array_free(p.word_items, TRUE);
	return p.failed ? SRD_ERR : SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_parallel = {
	.id = "parallel",
	.decode = parallel_decode,
};

/** @endcond */
