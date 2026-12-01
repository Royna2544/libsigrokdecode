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
 * Native decode() of the 'spi' decoder (decoders/spi/pd.py). Produces the
 * same annotations, binary, meta and Python output, in the same order.
 * The descriptor, options, start() and metadata() stay in pd.py.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

/* Decoder channel indices, as in pd.py. */
enum { CH_CLK, CH_MISO, CH_MOSI, CH_CS, NUM_CH };

/* Bits of the packed pin value. */
#define PIN(ch) (1u << (ch))

/* Annotation classes, as in pd.py. */
enum {
	ANN_MISO_DATA, ANN_MOSI_DATA, ANN_MISO_BIT, ANN_MOSI_BIT,
	ANN_WARNING, ANN_MISO_TRANSFER, ANN_MOSI_TRANSFER,
};

/* Checks for termination requests this often while processing a chunk. */
#define TERM_CHECK_SAMPLES (1u << 20)

struct spi_bit {
	int val;
	uint64_t ss, es;
};

struct spi_word {
	uint64_t ss, es, val;
};

struct spi {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann, out_binary, out_bitrate;
	gboolean want_python;
	PyObject *py_data_cls; /* The Data namedtuple of pd.py. */

	/* Channels and options. */
	int map[NUM_CH];
	gboolean have_miso, have_mosi, have_cs;
	gboolean cs_active_low, msb_first;
	int mode, ws, bw;
	uint64_t samplerate;

	/* Decoder state. */
	int bitcount;
	uint64_t misodata, mosidata;
	struct spi_bit *misobits, *mosibits; /* Chronological, ws entries. */
	GArray *misobytes, *mosibytes;       /* struct spi_word */
	uint64_t ss_block;
	int64_t ss_transfer;
	gboolean cs_was_deasserted;
	GString *text;
};

static gboolean cs_asserted(const struct spi *s, int cs)
{
	return s->cs_active_low ? cs == 0 : cs == 1;
}

static void reset_decoder_state(struct spi *s)
{
	s->misodata = s->mosidata = 0;
	s->bitcount = 0;
}

/* Python list [[bit, ss, es], ...], newest bit first, or None. */
static PyObject *py_bits(const struct spi_bit *bits, int n, gboolean have)
{
	PyObject *py_list;
	int i;

	if (!have)
		Py_RETURN_NONE;
	py_list = PyList_New(n);
	for (i = 0; i < n; i++) {
		const struct spi_bit *b = &bits[n - 1 - i];
		PyList_SetItem(py_list, i, Py_BuildValue("[iKK]", b->val,
			(unsigned long long)b->ss, (unsigned long long)b->es));
	}
	return py_list;
}

static PyObject *py_value(uint64_t val, gboolean have)
{
	if (!have)
		Py_RETURN_NONE;
	return PyLong_FromUnsignedLongLong(val);
}

static PyObject *py_words(const struct spi *s, const GArray *words)
{
	PyObject *py_list;
	guint i;

	py_list = PyList_New(words->len);
	for (i = 0; i < words->len; i++) {
		const struct spi_word *w = &g_array_index(words, struct spi_word, i);
		PyList_SetItem(py_list, i, PyObject_CallFunction(s->py_data_cls,
			"KKK", (unsigned long long)w->ss,
			(unsigned long long)w->es, (unsigned long long)w->val));
	}
	return py_list;
}

static void put_binary_word(struct spi *s, uint64_t ss, uint64_t es,
		int bin_class, uint64_t val)
{
	uint8_t bytes[8];
	int i;

	for (i = 0; i < s->bw; i++)
		bytes[i] = (uint8_t)(val >> (8 * (s->bw - 1 - i)));
	srd_native_put_binary(&s->out_binary, ss, es, bin_class, bytes, s->bw);
}

static void put_bits(struct spi *s, const struct spi_bit *bits, int ann_class)
{
	char text[2];
	int i;

	/* pd.py emits the bit list newest first. */
	for (i = s->ws - 1; i >= 0; i--) {
		text[0] = bits[i].val ? '1' : '0';
		text[1] = '\0';
		srd_native_put_ann(&s->out_ann, bits[i].ss, bits[i].es,
			ann_class, text);
	}
}

static void putdata(struct spi *s)
{
	char text[32];
	struct spi_word w;
	PyGILState_STATE gstate;
	uint64_t ss = 0, es = 0;

	if (s->have_miso) {
		ss = s->misobits[0].ss;
		es = s->misobits[s->ws - 1].es;
		put_binary_word(s, ss, es, 0, s->misodata);
	}
	if (s->have_mosi) {
		ss = s->mosibits[0].ss;
		es = s->mosibits[s->ws - 1].es;
		put_binary_word(s, ss, es, 1, s->mosidata);
	}

	if (s->want_python) {
		gstate = PyGILState_Ensure();
		srd_native_put_python(s->di, &s->out_python, ss, es,
			Py_BuildValue("[sNN]", "BITS",
				py_bits(s->mosibits, s->ws, s->have_mosi),
				py_bits(s->misobits, s->ws, s->have_miso)));
		srd_native_put_python(s->di, &s->out_python, ss, es,
			Py_BuildValue("[sNN]", "DATA",
				py_value(s->mosidata, s->have_mosi),
				py_value(s->misodata, s->have_miso)));
		PyGILState_Release(gstate);
	}

	w.ss = ss;
	w.es = es;
	if (s->have_miso) {
		w.val = s->misodata;
		g_array_append_val(s->misobytes, w);
	}
	if (s->have_mosi) {
		w.val = s->mosidata;
		g_array_append_val(s->mosibytes, w);
	}

	if (s->have_miso)
		put_bits(s, s->misobits, ANN_MISO_BIT);
	if (s->have_mosi)
		put_bits(s, s->mosibits, ANN_MOSI_BIT);

	if (s->have_miso) {
		snprintf(text, sizeof(text), "%02" PRIX64, s->misodata);
		srd_native_put_ann(&s->out_ann, ss, es, ANN_MISO_DATA, text);
	}
	if (s->have_mosi) {
		snprintf(text, sizeof(text), "%02" PRIX64, s->mosidata);
		srd_native_put_ann(&s->out_ann, ss, es, ANN_MOSI_DATA, text);
	}
}

static void handle_bit(struct spi *s, uint64_t samplenum, int miso, int mosi,
		int cs)
{
	const struct spi_bit *prev;
	uint64_t es;
	int shift;

	/* If this is the first bit of a dataword, save its sample number. */
	if (s->bitcount == 0) {
		s->ss_block = samplenum;
		s->cs_was_deasserted = s->have_cs ? !cs_asserted(s, cs) : FALSE;
	}

	shift = s->msb_first ? s->ws - 1 - s->bitcount : s->bitcount;
	if (s->have_miso)
		s->misodata |= (uint64_t)miso << shift;
	if (s->have_mosi)
		s->mosidata |= (uint64_t)mosi << shift;

	/* Guesstimate the endsample for this bit (can be overridden below). */
	es = samplenum;
	if (s->bitcount > 0) {
		prev = s->have_miso ? &s->misobits[s->bitcount - 1] :
			&s->mosibits[s->bitcount - 1];
		es += samplenum - prev->ss;
	}

	if (s->have_miso) {
		s->misobits[s->bitcount] = (struct spi_bit){ miso, samplenum, es };
		if (s->bitcount > 0)
			s->misobits[s->bitcount - 1].es = samplenum;
	}
	if (s->have_mosi) {
		s->mosibits[s->bitcount] = (struct spi_bit){ mosi, samplenum, es };
		if (s->bitcount > 0)
			s->mosibits[s->bitcount - 1].es = samplenum;
	}

	s->bitcount++;

	/* Continue to receive if not enough bits were received, yet. */
	if (s->bitcount != s->ws)
		return;

	putdata(s);

	/* Meta bitrate, with the same floating point steps as pd.py. */
	if (s->samplerate) {
		double elapsed = 1 / (double)s->samplerate;
		elapsed *= (double)(samplenum - s->ss_block + 1);
		srd_native_put_meta_int(&s->out_bitrate, s->ss_block, samplenum,
			(int64_t)(1 / elapsed * s->ws));
	}

	if (s->have_cs && s->cs_was_deasserted)
		srd_native_put_ann(&s->out_ann, s->ss_block, samplenum,
			ANN_WARNING, "CS# was deasserted during this data word!");

	reset_decoder_state(s);
}

static void put_transfer_text(struct spi *s, uint64_t es, const GArray *words,
		int ann_class)
{
	guint i;

	g_string_truncate(s->text, 0);
	for (i = 0; i < words->len; i++) {
		if (i)
			g_string_append_c(s->text, ' ');
		g_string_append_printf(s->text, "%02" PRIX64,
			g_array_index(words, struct spi_word, i).val);
	}
	srd_native_put_ann(&s->out_ann, (uint64_t)s->ss_transfer, es,
		ann_class, s->text->str);
}

static void find_clk_edge(struct spi *s, uint64_t samplenum, unsigned int pins,
		gboolean first, gboolean clk_edge, gboolean cs_edge)
{
	PyGILState_STATE gstate;
	int clk = !!(pins & PIN(CH_CLK));
	int miso = !!(pins & PIN(CH_MISO));
	int mosi = !!(pins & PIN(CH_MOSI));
	int cs = !!(pins & PIN(CH_CS));

	if (s->have_cs && (first || cs_edge)) {
		/* Send all CS# pin value changes. */
		if (s->want_python) {
			gstate = PyGILState_Ensure();
			srd_native_put_python(s->di, &s->out_python,
				samplenum, samplenum,
				Py_BuildValue("[sNi]", "CS-CHANGE",
					first ? (Py_INCREF(Py_None), Py_None) :
						PyLong_FromLong(1 - cs), cs));
			PyGILState_Release(gstate);
		}

		if (cs_asserted(s, cs)) {
			s->ss_transfer = (int64_t)samplenum;
			g_array_set_size(s->misobytes, 0);
			g_array_set_size(s->mosibytes, 0);
		} else if (s->ss_transfer != -1) {
			if (s->have_miso)
				put_transfer_text(s, samplenum, s->misobytes,
					ANN_MISO_TRANSFER);
			if (s->have_mosi)
				put_transfer_text(s, samplenum, s->mosibytes,
					ANN_MOSI_TRANSFER);
			if (s->want_python) {
				gstate = PyGILState_Ensure();
				srd_native_put_python(s->di, &s->out_python,
					(uint64_t)s->ss_transfer, samplenum,
					Py_BuildValue("[sNN]", "TRANSFER",
						py_words(s, s->mosibytes),
						py_words(s, s->misobytes)));
				PyGILState_Release(gstate);
			}
		}

		/* Reset decoder state when CS# changes (and the CS# pin is used). */
		reset_decoder_state(s);
	}

	/* We only care about samples if CS# is asserted. */
	if (s->have_cs && !cs_asserted(s, cs))
		return;

	/* Ignore sample if the clock pin hasn't changed. */
	if (first || !clk_edge)
		return;

	/* Sample data on rising (modes 0, 3) or falling (1, 2) clock edge. */
	if ((s->mode == 0 || s->mode == 3) ? clk == 0 : clk == 1)
		return;

	handle_bit(s, samplenum, miso, mosi, cs);
}

/* Reads the options; SRD_NATIVE_FALLBACK for values pd.py would accept but we don't. */
static int spi_setup(struct spi *s)
{
	struct srd_decoder_inst *di = s->di;
	char *cs_pol, *bitorder;
	int64_t cpol, cpha, ws;
	int ret = SRD_OK, i;

	if (di->dec_num_channels != NUM_CH)
		return SRD_NATIVE_FALLBACK;
	for (i = 0; i < NUM_CH; i++)
		s->map[i] = di->dec_channelmap[i];

	cs_pol = srd_native_option_str(di, "cs_polarity");
	bitorder = srd_native_option_str(di, "bitorder");
	if (!cs_pol || !bitorder ||
			srd_native_option_int(di, "cpol", &cpol) != SRD_OK ||
			srd_native_option_int(di, "cpha", &cpha) != SRD_OK ||
			srd_native_option_int(di, "wordsize", &ws) != SRD_OK ||
			ws < 1 || ws > 64 || cpol < 0 || cpol > 1 ||
			cpha < 0 || cpha > 1)
		ret = SRD_NATIVE_FALLBACK;
	else {
		s->cs_active_low = strcmp(cs_pol, "active-low") == 0;
		s->msb_first = strcmp(bitorder, "msb-first") == 0;
		s->mode = (int)(cpol * 2 + cpha);
		s->ws = (int)ws;
		s->bw = (int)((ws + 7) / 8);
	}
	g_free(cs_pol);
	g_free(bitorder);
	if (ret != SRD_OK)
		return ret;

	s->samplerate = srd_native_attr_u64(di, "samplerate");

	if (srd_native_output_init(di, &s->out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &s->out_ann, "out_ann") != SRD_OK ||
			srd_native_output_init(di, &s->out_binary, "out_binary") != SRD_OK ||
			srd_native_output_init(di, &s->out_bitrate, "out_bitrate") != SRD_OK)
		return SRD_NATIVE_FALLBACK;
	s->want_python = srd_native_python_wanted(di, &s->out_python);
	if (s->want_python) {
		s->py_data_cls = PyObject_GetAttrString(di->decoder->py_mod, "Data");
		if (!s->py_data_cls) {
			PyErr_Clear();
			return SRD_NATIVE_FALLBACK;
		}
	}

	return SRD_OK;
}

/* Packs the decoder channels of one sample into PIN() bits. */
static inline unsigned int sample_pins(const struct spi *s, const uint8_t *p)
{
	unsigned int pins = 0;
	int i;

	for (i = 0; i < NUM_CH; i++)
		if (s->map[i] >= 0 && (p[s->map[i] / 8] & (1u << (s->map[i] % 8))))
			pins |= PIN(i);
	return pins;
}

static int spi_decode(struct srd_decoder_inst *di)
{
	struct spi s;
	struct srd_native_chunk chunk;
	PyGILState_STATE gstate;
	uint8_t lut[256];
	gboolean lut_ok, first = TRUE;
	unsigned int pins, prev = 0, changed, wake;
	uint64_t n, i, since_check = 0;
	int ret, b;

	memset(&s, 0, sizeof(s));
	s.di = di;
	s.ss_transfer = -1;

	gstate = PyGILState_Ensure();
	ret = spi_setup(&s);
	PyGILState_Release(gstate);
	if (ret != SRD_OK)
		goto out;

	/* The CLK input is mandatory, and either MISO or MOSI (or both). */
	s.have_miso = s.map[CH_MISO] >= 0;
	s.have_mosi = s.map[CH_MOSI] >= 0;
	s.have_cs = s.map[CH_CS] >= 0;
	if (s.map[CH_CLK] < 0 || (!s.have_miso && !s.have_mosi)) {
		srd_err("%s: Either MISO or MOSI (or both) pins required.",
			di->inst_id);
		ret = SRD_ERR;
		goto out;
	}

	s.misobits = g_new0(struct spi_bit, s.ws);
	s.mosibits = g_new0(struct spi_bit, s.ws);
	s.misobytes = g_array_new(FALSE, FALSE, sizeof(struct spi_word));
	s.mosibytes = g_array_new(FALSE, FALSE, sizeof(struct spi_word));
	s.text = g_string_new(NULL);

	/* Tell stacked decoders when we don't have a CS# signal. */
	if (!s.have_cs && s.want_python) {
		gstate = PyGILState_Ensure();
		srd_native_put_python(di, &s.out_python, 0, 0,
			Py_BuildValue("[sOO]", "CS-CHANGE", Py_None, Py_None));
		PyGILState_Release(gstate);
	}

	/* We want all CLK changes, and all CS# changes if CS# is used. */
	wake = PIN(CH_CLK) | (s.have_cs ? PIN(CH_CS) : 0);

	/* Byte-wide samples with all channels in the first byte: lookup table. */
	lut_ok = TRUE;
	for (i = 0; i < NUM_CH; i++)
		if (s.map[i] >= 8)
			lut_ok = FALSE;
	if (lut_ok)
		for (b = 0; b < 256; b++) {
			uint8_t byte = (uint8_t)b;
			lut[b] = (uint8_t)sample_pins(&s, &byte);
		}

	while (srd_native_chunk_get(di, &chunk)) {
		n = chunk.end - chunk.start;
		for (i = 0; i < n; i++) {
			if (lut_ok && chunk.unitsize == 1) {
				/* Skip samples without a change of CLK or CS#. */
				while (!first && i < n &&
						!((lut[chunk.inbuf[i]] ^ prev) & wake))
					i++;
				if (i == n)
					break;
				pins = lut[chunk.inbuf[i]];
			} else {
				pins = sample_pins(&s, chunk.inbuf + i * chunk.unitsize);
			}

			if (first) {
				/*
				 * Like pd.py: process the very first sample
				 * before checking for edges.
				 */
				find_clk_edge(&s, chunk.start + i, pins, TRUE,
					FALSE, FALSE);
				first = FALSE;
				prev = pins;
				continue;
			}

			changed = (pins ^ prev) & wake;
			prev = pins;
			if (changed)
				find_clk_edge(&s, chunk.start + i, pins, FALSE,
					!!(changed & PIN(CH_CLK)),
					!!(changed & PIN(CH_CS)));

			if (++since_check >= TERM_CHECK_SAMPLES) {
				since_check = 0;
				if (srd_native_terminating(di))
					break;
			}
		}
		/* Samples skipped by the fast path keep 'prev' up to date. */
		if (n && lut_ok && chunk.unitsize == 1 && !first)
			prev = lut[chunk.inbuf[n - 1]];
		srd_native_chunk_done(di);
	}
	ret = SRD_OK;

out:
	g_free(s.misobits);
	g_free(s.mosibits);
	if (s.misobytes)
		g_array_free(s.misobytes, TRUE);
	if (s.mosibytes)
		g_array_free(s.mosibytes, TRUE);
	if (s.text)
		g_string_free(s.text, TRUE);
	if (s.py_data_cls) {
		gstate = PyGILState_Ensure();
		Py_DECREF(s.py_data_cls);
		PyGILState_Release(gstate);
	}

	return ret;
}

SRD_PRIV const struct srd_native_decoder srd_native_spi = {
	.id = "spi",
	.decode = spi_decode,
};

/** @endcond */
