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
 * Native decode() of the 'i2s' decoder (decoders/i2s/pd.py), with the
 * same outputs in the same order. The word value is unbounded in pd.py;
 * here the word's bits are kept, so long words print like '%08x' of a
 * Python int. A word of 2^32 or more stops the decoder after its
 * annotation, like pd.py's struct.pack('<I') error.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum { CH_SCK, CH_WS, CH_SD };
enum { ANN_LEFT, ANN_RIGHT, ANN_WARNINGS };

static const uint8_t wav_header[44] = {
	'R', 'I', 'F', 'F', 0x24, 0x80, 0x00, 0x00, 'W', 'A', 'V', 'E',
	'f', 'm', 't', ' ', 0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
	0x80, 0x3e, 0x00, 0x00, 0x00, 0xfa, 0x00, 0x00, 0x04, 0x00, 0x20, 0x00,
	'd', 'a', 't', 'a', 0xff, 0xff, 0xff, 0xff,
};

struct i2s {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_binary, out_ann;
	gboolean want_python;
	int64_t samplenum;
	int oldws;
	int64_t bitcount;
	GString *bits;        /* the word's bits, MSB first */
	int64_t samplesreceived;
	gboolean have_ss_block, have_first_sample;
	int64_t ss_block, first_sample;
	int64_t wordlength;
	gboolean wrote_wav_header;
};

/* Hex of the word without leading zeros (Python '%x'). */
static void word_hex(const GString *bits, GString *out)
{
	static const char digits[] = "0123456789abcdef";
	size_t start = 0, len = bits->len, first, i;
	int v, k;

	g_string_truncate(out, 0);
	while (start < len && bits->str[start] == '0')
		start++;
	if (start == len) {
		g_string_append_c(out, '0');
		return;
	}
	first = (len - start) % 4;
	if (first == 0)
		first = 4;
	for (i = start; i < len; ) {
		const size_t n = (i == start) ? first : 4;
		v = 0;
		for (k = 0; k < (int)n; k++)
			v = (v << 1) | (bits->str[i + k] == '1');
		g_string_append_c(out, digits[v]);
		i += n;
	}
}

static int wait1(struct i2s *s, int type, struct srd_native_wait_result *res)
{
	const struct srd_native_cond c = { 1, { { type, CH_SCK, 0 } } };
	int ret = srd_native_wait(s->di, &c, 1, res);

	if (ret == SRD_OK)
		s->samplenum = (int64_t)res->samplenum;
	return ret;
}

static int i2s_decode(struct srd_decoder_inst *di)
{
	struct srd_native_wait_result res;
	struct i2s s;
	GString *hex, *v;
	PyGILState_STATE gs;
	char t[4][80], warn[96];
	int ret = SRD_OK, ws, sd;

	if (di->dec_num_channels != 3)
		return SRD_NATIVE_FALLBACK;

	memset(&s, 0, sizeof(s));
	s.di = di;
	s.oldws = 1;
	s.wordlength = -1;

	gs = PyGILState_Ensure();
	if (srd_native_output_init(di, &s.out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &s.out_binary, "out_binary") != SRD_OK ||
			srd_native_output_init(di, &s.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		s.want_python = srd_native_python_wanted(di, &s.out_python);
	PyGILState_Release(gs);
	if (ret != SRD_OK)
		return ret;

	s.bits = g_string_new(NULL);
	hex = g_string_new(NULL);
	v = g_string_new(NULL);

	while (wait1(&s, SRD_TERM_RISING_EDGE, &res) == SRD_OK) {
		ws = res.pins[CH_WS];
		sd = res.pins[CH_SD];
		/* data = (data << 1) | sd; sd may be 0xff if not connected. */
		if (sd == 0 || sd == 1) {
			g_string_append_c(s.bits, '0' + sd);
		} else {
			/* OR with 0xff sets the low 8 bits. */
			int k;
			g_string_append_c(s.bits, '0');
			for (k = 0; k < 8 && (gsize)k < s.bits->len; k++)
				s.bits->str[s.bits->len - 1 - k] = '1';
		}
		s.bitcount++;
		if (ws == s.oldws)
			continue;

		if (s.have_ss_block) {
			const int right = s.oldws != 0;
			const char *c1 = right ? "Right channel" : "Left channel";
			const char *c2 = right ? "Right" : "Left";
			const char *c3 = right ? "R" : "L";
			const char *texts[5];
			gboolean too_big;
			uint8_t sample[4];
			uint32_t val32 = 0;
			gsize i;

			if (!s.wrote_wav_header) {
				srd_native_put_binary(&s.out_binary, 0, 0, 0, wav_header,
					sizeof(wav_header));
				s.wrote_wav_header = TRUE;
			}
			s.samplesreceived++;
			if (wait1(&s, SRD_TERM_FALLING_EDGE, &res) != SRD_OK)
				break;

			/* '%08x' % data */
			word_hex(s.bits, hex);
			g_string_truncate(v, 0);
			for (i = hex->len; i < 8; i++)
				g_string_append_c(v, '0');
			g_string_append(v, hex->str);

			if (s.want_python) {
				gs = PyGILState_Ensure();
				srd_native_put_python(di, &s.out_python, (uint64_t)s.ss_block,
					(uint64_t)s.samplenum, Py_BuildValue("[s[sN]]", "DATA", c3,
						PyLong_FromString(hex->str, NULL, 16)));
				PyGILState_Release(gs);
			}
			g_snprintf(t[0], sizeof(t[0]), "%s: %s", c1, v->str);
			g_snprintf(t[1], sizeof(t[1]), "%s: %s", c2, v->str);
			g_snprintf(t[2], sizeof(t[2]), "%s: %s", c3, v->str);
			texts[0] = t[0];
			texts[1] = t[1];
			texts[2] = t[2];
			texts[3] = c3;
			texts[4] = NULL;
			srd_native_put_anns(&s.out_ann, (uint64_t)s.ss_block,
				(uint64_t)s.samplenum, right ? ANN_RIGHT : ANN_LEFT, texts);

			/* struct.pack('<I', data) fails for 2^32 and above. */
			too_big = hex->len > 8;
			if (too_big) {
				srd_err("%s: struct.error: argument out of range.", di->inst_id);
				ret = SRD_ERR;
				break;
			}
			for (i = 0; i < hex->len; i++)
				val32 = (val32 << 4) | (uint32_t)g_ascii_xdigit_value(hex->str[i]);
			sample[0] = val32 & 0xff;
			sample[1] = (val32 >> 8) & 0xff;
			sample[2] = (val32 >> 16) & 0xff;
			sample[3] = (val32 >> 24) & 0xff;
			srd_native_put_binary(&s.out_binary, (uint64_t)s.ss_block,
				(uint64_t)s.samplenum, 0, sample, 4);

			if (s.wordlength != -1 && s.wordlength != s.bitcount) {
				g_snprintf(warn, sizeof(warn),
					"Received %lld-bit word, expected %lld-bit word",
					(long long)s.bitcount, (long long)s.wordlength);
				texts[0] = warn;
				texts[1] = NULL;
				srd_native_put_anns(&s.out_ann, (uint64_t)s.ss_block,
					(uint64_t)s.samplenum, ANN_WARNINGS, texts);
			}
			s.wordlength = s.bitcount;
		} else {
			if (wait1(&s, SRD_TERM_FALLING_EDGE, &res) != SRD_OK)
				break;
		}
		g_string_truncate(s.bits, 0);
		s.bitcount = 0;
		s.have_ss_block = TRUE;
		s.ss_block = s.samplenum;
		if (!s.have_first_sample) {
			s.have_first_sample = TRUE;
			s.first_sample = s.samplenum;
		}
		s.oldws = ws;
	}

	g_string_free(s.bits, TRUE);
	g_string_free(hex, TRUE);
	g_string_free(v, TRUE);
	return ret;
}

SRD_PRIV const struct srd_native_decoder srd_native_i2s = {
	.id = "i2s",
	.decode = i2s_decode,
};

/** @endcond */
