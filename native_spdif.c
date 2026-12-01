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
 * Native decode() of the 'spdif' decoder (decoders/spdif/pd.py), with the
 * same pulse classification, subframe bookkeeping, outputs and output
 * order. Where pd.py raises (no samplerate attribute, short pulses, a
 * long pulse inside the audio bits for int(sam, 2)), decoding stops.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** @cond PRIVATE */

enum { ANN_BITRATE, ANN_PREAMBLE, ANN_BIT, ANN_AUX, ANN_SAMPLE, ANN_VALIDITY,
	ANN_SUBCODE, ANN_CHAN_STAT, ANN_PARITY };

enum st { ST_FIRST, ST_SECOND, ST_THIRD, ST_STREAM, ST_PREAMBLE };

struct entry {
	int pulse;
	int64_t ss, es;
};

struct spdif {
	struct srd_decoder_inst *di;
	struct srd_native_output out_ann;
	uint64_t samplerate;
	int64_t samplenum;

	enum st state;
	int64_t ss_edge;
	int64_t samplenum_prev_edge;
	int64_t pulse_width;
	int64_t clocks[3];
	int num_clocks;
	double range1, range2;
	int preamble_state;
	int preamble[8];
	int num_preamble;
	gboolean seen_preamble;
	int64_t bitrate_message_start, bitrate_message_end;
	int64_t frame_counter, frame_start, frame_length;
	gboolean first_one;
	GArray *subframe;   /* struct entry */
	int64_t bitcount;
	gboolean failed;
};

#define TEXTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

static void putx(struct spdif *s, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&s->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

static void puty(struct spdif *s, int cls, const char *const *texts)
{
	putx(s, s->ss_edge, s->samplenum, cls, texts);
}

static int get_pulse_type(const struct spdif *s)
{
	if ((double)s->pulse_width >= s->range2)
		return 2;
	if ((double)s->pulse_width >= s->range1)
		return 0;
	return 1;
}

static int wait_edge(struct spdif *s)
{
	static const struct srd_native_cond e = { 1, { { SRD_TERM_EITHER_EDGE, 0, 0 } } };
	struct srd_native_wait_result res;
	int ret = srd_native_wait(s->di, &e, 1, &res);

	if (ret == SRD_OK)
		s->samplenum = (int64_t)res.samplenum;
	return ret;
}

static gboolean outside(int64_t w, int64_t clock)
{
	return (double)w > (double)clock * 1.3 || (double)w <= (double)clock * 0.75;
}

static int cmp_i64(const void *a, const void *b)
{
	const int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
	return (x > y) - (x < y);
}

/* Returns FALSE when decoding ends (EOF, termination or an exception). */
static gboolean find_third_pulse_width(struct spdif *s)
{
	char t0[40], t1[24];

	snprintf(t1, sizeof(t1), "%lld", (long long)s->pulse_width);
	if (!(outside(s->pulse_width, s->clocks[0]) &&
			outside(s->pulse_width, s->clocks[1]))) {
		snprintf(t0, sizeof(t0), "Search width 3: %lld", (long long)s->pulse_width);
		snprintf(t1, sizeof(t1), "SW3: %lld", (long long)s->pulse_width);
		puty(s, ANN_BIT, TEXTS(t0, t1));
		s->ss_edge = s->samplenum;
		return TRUE;
	}
	snprintf(t0, sizeof(t0), "Found width 3: %lld", (long long)s->pulse_width);
	snprintf(t1, sizeof(t1), "W3: %lld", (long long)s->pulse_width);
	puty(s, ANN_BIT, TEXTS(t0, t1));
	s->ss_edge = s->samplenum;
	s->bitrate_message_start = s->samplenum;

	s->clocks[s->num_clocks++] = s->pulse_width;
	qsort(s->clocks, 3, sizeof(int64_t), cmp_i64);
	s->range1 = (double)(s->clocks[0] + s->clocks[1]) / 2;
	s->range2 = (double)(s->clocks[1] + s->clocks[2]) / 2;
	if (s->clocks[0] <= 3) {
		putx(s, 0, s->samplenum, ANN_BITRATE,
			TEXTS("Short pulses detected. Increase sample rate!"));
		srd_err("%s: SamplerateError: Short pulses detected", s->di->inst_id);
		s->failed = TRUE;
		return FALSE;
	}
	putx(s, 0, s->samplenum, ANN_BITRATE, TEXTS("Synchronisation"));
	s->ss_edge = 0;
	if (wait_edge(s) != SRD_OK)
		return FALSE;
	s->pulse_width = s->samplenum - s->samplenum_prev_edge;
	s->samplenum_prev_edge = s->samplenum;
	s->state = ST_STREAM;
	return TRUE;
}

/* int(digits, 2) where digits are pulse types 0..2; FALSE on ValueError. */
static gboolean bits_value(const struct spdif *s, int from, int to,
		gboolean reversed, uint64_t *out)
{
	uint64_t v = 0;
	int i;

	for (i = from; i < to; i++) {
		const int p = g_array_index(s->subframe, struct entry, i).pulse;
		if (p > 1)
			return FALSE;
		if (reversed)
			v |= (uint64_t)p << (i - from);
		else
			v = (v << 1) | (uint64_t)p;
	}
	*out = v;
	return TRUE;
}

#define E(i) (&g_array_index(s->subframe, struct entry, (i)))

static void finish_subframe(struct spdif *s)
{
	char t0[32], t1[24];
	uint64_t sam, sam_rot;

	/* sam: the pulse digits of entries 0..23; sam_rot: the same reversed. */
	if (!bits_value(s, 0, 24, FALSE, &sam) || !bits_value(s, 0, 24, TRUE, &sam_rot)) {
		srd_err("%s: ValueError: invalid literal for int() with base 2.",
			s->di->inst_id);
		s->failed = TRUE;
		return;
	}
	snprintf(t0, sizeof(t0), "Aux 0x%llx", (unsigned long long)sam);
	snprintf(t1, sizeof(t1), "0x%llx", (unsigned long long)sam);
	putx(s, E(0)->ss, E(3)->es, ANN_AUX, TEXTS(t0, t1));
	snprintf(t0, sizeof(t0), "Sample 0x%llx", (unsigned long long)sam);
	putx(s, E(4)->ss, E(23)->es, ANN_AUX, TEXTS(t0, t1));
	snprintf(t0, sizeof(t0), "Audio 0x%llx", (unsigned long long)sam_rot);
	snprintf(t1, sizeof(t1), "0x%llx", (unsigned long long)sam_rot);
	putx(s, E(0)->ss, E(23)->es, ANN_SAMPLE, TEXTS(t0, t1));
	putx(s, E(24)->ss, E(24)->es, ANN_VALIDITY,
		E(24)->pulse == 0 ? TEXTS("V") : TEXTS("E"));
	snprintf(t0, sizeof(t0), "S: %d", E(25)->pulse);
	putx(s, E(25)->ss, E(25)->es, ANN_SUBCODE, TEXTS(t0));
	snprintf(t0, sizeof(t0), "C: %d", E(26)->pulse);
	putx(s, E(26)->ss, E(26)->es, ANN_CHAN_STAT, TEXTS(t0));
	snprintf(t0, sizeof(t0), "P: %d", E(27)->pulse);
	putx(s, E(27)->ss, E(27)->es, ANN_PARITY, TEXTS(t0));
	g_array_set_size(s->subframe, 0);
	s->seen_preamble = FALSE;
	s->bitcount = 0;
}

static void decode_stream(struct spdif *s)
{
	char t0[96];
	const int pulse = get_pulse_type(s);
	struct entry e;

	if (!s->seen_preamble) {
		if (pulse == 2) {
			s->preamble[s->num_preamble++] = get_pulse_type(s);
			s->state = ST_PREAMBLE;
			s->ss_edge = s->samplenum - s->pulse_width;
			if (s->frame_counter == 0) {
				s->frame_start = s->samplenum;
				s->bitrate_message_end = s->ss_edge;
			} else if (s->frame_counter == 10) {
				s->frame_length = s->samplenum - s->frame_start;
				if (s->samplerate) {
					snprintf(t0, sizeof(t0),
						"Audio samplingrate: %6.2f kHz; Bit rate: %6.3f MBit/s",
						((double)s->samplerate / 200 / (double)s->frame_length),
						((double)s->samplerate / 200 * 64 / 1000 / (double)s->frame_length));
					putx(s, s->bitrate_message_start, s->bitrate_message_end,
						ANN_BITRATE, TEXTS(t0));
				} else {
					putx(s, s->bitrate_message_start, s->bitrate_message_end,
						ANN_BITRATE, TEXTS("No sample rate given"));
				}
			}
			s->frame_counter++;
		}
		return;
	}

	if (pulse == 1 && s->first_one) {
		s->first_one = FALSE;
		e = (struct entry){ pulse, s->samplenum - s->pulse_width, s->samplenum };
		g_array_append_val(s->subframe, e);
	} else if (pulse == 1 && !s->first_one) {
		/* subframe[-1] (IndexError when empty is impossible here). */
		E(s->subframe->len - 1)->es = s->samplenum;
		putx(s, E(s->subframe->len - 1)->ss, s->samplenum, ANN_BIT, TEXTS("1"));
		s->bitcount++;
		s->first_one = TRUE;
	} else {
		e = (struct entry){ pulse, s->samplenum - s->pulse_width, s->samplenum };
		g_array_append_val(s->subframe, e);
		putx(s, s->samplenum - s->pulse_width, s->samplenum, ANN_BIT, TEXTS("0"));
		s->bitcount++;
	}
	if (s->bitcount == 28)
		finish_subframe(s);
}

static void decode_preamble(struct spdif *s)
{
	static const int W[4] = { 2, 0, 1, 0 }, M[4] = { 2, 2, 1, 1 },
		B[4] = { 2, 1, 1, 2 };

	if (s->preamble_state == 0) {
		s->preamble[s->num_preamble++] = get_pulse_type(s);
		s->preamble_state = 1;
	} else if (s->preamble_state == 1) {
		s->preamble[s->num_preamble++] = get_pulse_type(s);
		s->preamble_state = 2;
	} else if (s->preamble_state == 2) {
		s->preamble[s->num_preamble++] = get_pulse_type(s);
		s->preamble_state = 0;
		s->state = ST_STREAM;
		if (s->num_preamble == 4 && !memcmp(s->preamble, W, sizeof(W)))
			puty(s, ANN_PREAMBLE, TEXTS("Preamble W", "W"));
		else if (s->num_preamble == 4 && !memcmp(s->preamble, M, sizeof(M)))
			puty(s, ANN_PREAMBLE, TEXTS("Preamble M", "M"));
		else if (s->num_preamble == 4 && !memcmp(s->preamble, B, sizeof(B)))
			puty(s, ANN_PREAMBLE, TEXTS("Preamble B", "B"));
		else
			puty(s, ANN_PREAMBLE, TEXTS("Unknown Preamble", "Unknown Prea.", "U"));
		s->num_preamble = 0;
		s->seen_preamble = TRUE;
		s->bitcount = 0;
		s->first_one = TRUE;
	}
}

static int spdif_decode(struct srd_decoder_inst *di)
{
	struct spdif s;
	PyGILState_STATE gs;
	char t0[40], t1[24];
	gboolean has_samplerate;
	int ret = SRD_OK;

	if (di->dec_num_channels != 1)
		return SRD_NATIVE_FALLBACK;

	memset(&s, 0, sizeof(s));
	s.di = di;
	s.state = ST_FIRST;
	s.first_one = TRUE;

	gs = PyGILState_Ensure();
	if (srd_native_output_init(di, &s.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	/* pd.py's reset() does not create self.samplerate; metadata() does. */
	has_samplerate = PyObject_HasAttrString(di->py_inst, "samplerate");
	s.samplerate = srd_native_attr_u64(di, "samplerate");
	PyGILState_Release(gs);
	if (ret != SRD_OK)
		return ret;
	if (!has_samplerate) {
		srd_err("%s: AttributeError: 'Decoder' object has no attribute "
			"'samplerate'", di->inst_id);
		return SRD_ERR;
	}

	s.subframe = g_array_new(FALSE, FALSE, sizeof(struct entry));

	if (wait_edge(&s) != SRD_OK || wait_edge(&s) != SRD_OK)
		goto out;
	s.ss_edge = 0;
	puty(&s, ANN_BIT, TEXTS("Skip"));
	s.ss_edge = s.samplenum;
	s.samplenum_prev_edge = s.samplenum;

	while (!s.failed && wait_edge(&s) == SRD_OK) {
		s.pulse_width = s.samplenum - s.samplenum_prev_edge;
		s.samplenum_prev_edge = s.samplenum;
		switch (s.state) {
		case ST_FIRST:
			if (s.pulse_width != 0) {
				s.clocks[s.num_clocks++] = s.pulse_width;
				s.state = ST_SECOND;
				snprintf(t0, sizeof(t0), "Found width 1: %lld", (long long)s.pulse_width);
				snprintf(t1, sizeof(t1), "W1: %lld", (long long)s.pulse_width);
				puty(&s, ANN_BIT, TEXTS(t0, t1));
				s.ss_edge = s.samplenum;
			}
			break;
		case ST_SECOND:
			if (outside(s.pulse_width, s.clocks[0])) {
				snprintf(t0, sizeof(t0), "Found width 2: %lld", (long long)s.pulse_width);
				snprintf(t1, sizeof(t1), "W2: %lld", (long long)s.pulse_width);
				puty(&s, ANN_BIT, TEXTS(t0, t1));
				s.clocks[s.num_clocks++] = s.pulse_width;
				s.state = ST_THIRD;
			} else {
				snprintf(t0, sizeof(t0), "Search width 2: %lld", (long long)s.pulse_width);
				snprintf(t1, sizeof(t1), "SW2: %lld", (long long)s.pulse_width);
				puty(&s, ANN_BIT, TEXTS(t0, t1));
			}
			s.ss_edge = s.samplenum;
			break;
		case ST_THIRD:
			if (!find_third_pulse_width(&s))
				goto out;
			break;
		case ST_STREAM:
			decode_stream(&s);
			break;
		case ST_PREAMBLE:
			decode_preamble(&s);
			break;
		}
	}

out:
	g_array_free(s.subframe, TRUE);
	return s.failed ? SRD_ERR : SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_spdif = {
	.id = "spdif",
	.decode = spdif_decode,
};

/** @endcond */
