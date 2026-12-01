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
 * Native decode() of the 'mdio' decoder (decoders/mdio/pd.py), with the
 * same outputs in the same order. pd.py keeps the bits newest first
 * (mdiobits[0] is the newest); here they are stored oldest first and
 * MB(k) maps pd.py's index k. Where pd.py would raise IndexError, the
 * decoder stops.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** @cond PRIVATE */

enum { CH_MDC, CH_MDIO };
enum { ANN_BIT_VAL, ANN_BIT_NUM, ANN_FRAME, ANN_FRAME_IDLE, ANN_FRAME_ERROR,
	ANN_DECODE };
enum st { ST_PRE, ST_ST, ST_OP, ST_PRTAD, ST_DEVAD, ST_TA, ST_DATA };

struct mbit {
	int val;
	int64_t ss, es;
};

struct mdio {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann;
	gboolean want_python;
	gboolean show_debug_bits;
	int64_t samplenum;

	gboolean illegal_bus;
	int64_t ss_illegal;
	int64_t clause45_addr;

	GArray *mdiobits;   /* struct mbit, oldest first */
	int64_t bitcount;
	int opcode;
	int clause45;
	int64_t ss_frame, ss_frame_field;
	int64_t preamble_len;
	int ta_invalid_set;       /* ta_invalid != -1 */
	const char *ta_invalid;   /* '' or text */
	const char *op_invalid;   /* '' or text */
	int64_t portad; int portad_bits;
	int64_t devad; int devad_bits;
	int64_t data; int data_bits;
	enum st state;
	gboolean failed;
};

#define TEXTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

/* pd.py's mdiobits[k] (newest first); NULL where pd.py raises IndexError. */
static struct mbit *MB(struct mdio *m, int64_t k)
{
	const int64_t n = m->mdiobits->len;

	if (k < 0)
		k += n;
	if (k < 0 || k >= n) {
		srd_err("%s: IndexError: list index out of range.", m->di->inst_id);
		m->failed = TRUE;
		return NULL;
	}
	return &g_array_index(m->mdiobits, struct mbit, n - 1 - k);
}

static void put_ann(struct mdio *m, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&m->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

static void putff(struct mdio *m, int cls, const char *const *texts)
{
	put_ann(m, m->ss_frame_field, m->samplenum, cls, texts);
}

static void putbit(struct mdio *m, int val, int64_t ss, int64_t es)
{
	char v[4], n0[24], n1[4];

	snprintf(v, sizeof(v), "%d", val);
	put_ann(m, ss, es, ANN_BIT_VAL, TEXTS(v));
	if (m->show_debug_bits) {
		snprintf(n0, sizeof(n0), "%lld", (long long)(m->bitcount - 1));
		snprintf(n1, sizeof(n1), "%lld", (long long)(((m->bitcount - 1) % 10 + 10) % 10));
		put_ann(m, ss, es, ANN_BIT_NUM, TEXTS(n0, n1));
	}
}

static void reset_decoder_state(struct mdio *m)
{
	g_array_set_size(m->mdiobits, 0);
	m->bitcount = -1;
	m->opcode = -1;
	m->clause45 = 0;
	m->ss_frame = -1;
	m->ss_frame_field = -1;
	m->preamble_len = 0;
	m->ta_invalid_set = 0;
	m->ta_invalid = "";
	m->op_invalid = "";
	m->portad = -1;
	m->portad_bits = 5;
	m->devad = -1;
	m->devad_bits = 5;
	m->data = -1;
	m->data_bits = 16;
	m->state = ST_PRE;
}

static int cmp_i64(const void *a, const void *b)
{
	const int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
	return (x > y) - (x < y);
}

static gboolean quartile_cycle_length(struct mdio *m, int64_t *out)
{
	int64_t bitlen[48];
	struct mbit *b;
	int i;

	for (i = 1; i < 49; i++) {
		if (!(b = MB(m, i)))
			return FALSE;
		bitlen[i - 1] = b->es - b->ss;
	}
	qsort(bitlen, 48, sizeof(int64_t), cmp_i64);
	*out = bitlen[12];
	return TRUE;
}

static void putdata(struct mdio *m)
{
	char t0[32], dmin[48], dext[48], full[96];
	PyGILState_STATE gs;
	struct mbit *b0 = MB(m, 0);
	int is_read;

	snprintf(t0, sizeof(t0), "DATA: %04llX", (long long)m->data);
	put_ann(m, m->ss_frame_field, b0->es, ANN_FRAME, TEXTS(t0, "DATA", "D"));
	if (m->clause45 && m->opcode == 0)
		m->clause45_addr = m->data;
	if (m->opcode > 0 || !m->clause45) {
		dmin[0] = '\0';
		if (m->clause45 && m->clause45_addr != -1)
			snprintf(dmin, sizeof(dmin), "ADDR: %04llX ", (long long)m->clause45_addr);
		else if (m->clause45)
			snprintf(dmin, sizeof(dmin), "ADDR: UKWN ");
		if ((m->clause45 && m->opcode > 1) || (!m->clause45 && m->opcode)) {
			snprintf(dmin + strlen(dmin), sizeof(dmin) - strlen(dmin),
				"READ:  %04llX", (long long)m->data);
			is_read = 1;
		} else {
			snprintf(dmin + strlen(dmin), sizeof(dmin) - strlen(dmin),
				"WRITE: %04llX", (long long)m->data);
			is_read = 0;
		}
		snprintf(dext, sizeof(dext), " %s: %02lld %s: %02lld%s",
			m->clause45 ? "PRTAD" : "PHYAD", (long long)m->portad,
			m->clause45 ? "DEVAD" : "REGAD", (long long)m->devad,
			(*m->ta_invalid || *m->op_invalid) ? " ERROR" : "");
		snprintf(full, sizeof(full), "%s%s", dmin, dext);
		put_ann(m, m->ss_frame, b0->es, ANN_DECODE, TEXTS(full, dmin));
		if (m->want_python) {
			gs = PyGILState_Ensure();
			srd_native_put_python(m->di, &m->out_python, (uint64_t)m->ss_frame,
				(uint64_t)b0->es, Py_BuildValue("[(NLNLLL)]",
					PyBool_FromLong(m->clause45), (long long)m->clause45_addr,
					PyBool_FromLong(is_read), (long long)m->portad,
					(long long)m->devad, (long long)m->data));
			PyGILState_Release(gs);
		}
	}
	if (m->clause45 && m->opcode == 2 && m->clause45_addr != -1)
		m->clause45_addr++;
}

static void state_pre(struct mdio *m, int mdio)
{
	char t0[32];
	struct mbit *b;

	if (m->illegal_bus) {
		if (mdio == 0)
			return;
		m->illegal_bus = FALSE;
		put_ann(m, m->ss_illegal, m->samplenum, ANN_FRAME_ERROR,
			TEXTS("ILLEGAL BUS STATE", "ILL"));
		m->ss_frame = m->samplenum;
	}
	if (m->ss_frame == -1)
		m->ss_frame = m->samplenum;
	if (mdio == 1)
		m->preamble_len++;
	if (m->preamble_len > 16) {
		if (m->preamble_len >= 10000 + 32) {
			const int64_t n = m->mdiobits->len;
			if (!(b = MB(m, 32)))
				return;
			snprintf(t0, sizeof(t0), "IDLE #%lld", (long long)(m->preamble_len - 32));
			put_ann(m, m->ss_frame, b->ss, ANN_FRAME_IDLE, TEXTS(t0, "IDLE", "I"));
			m->ss_frame = b->ss;
			m->preamble_len = 32;
			/* del mdiobits[33:-1]: keep the 33 newest and the oldest. */
			if (n > 34) {
				struct mbit *arr = (struct mbit *)m->mdiobits->data;
				memmove(arr + 1, arr + n - 33, 33 * sizeof(struct mbit));
				g_array_set_size(m->mdiobits, 34);
			}
		}
		if (mdio == 0) {
			if (m->preamble_len < 32) {
				if (!(b = MB(m, m->preamble_len)))
					return;
				m->ss_frame = b->ss;
				put_ann(m, m->ss_frame, m->samplenum, ANN_FRAME_ERROR,
					TEXTS("SHORT PREAMBLE", "SHRT PRE"));
			} else if (m->preamble_len > 32) {
				struct mbit *b32, *bp;
				if (!(b32 = MB(m, 32)))
					return;
				m->ss_frame = b32->ss;
				if (!(bp = MB(m, m->preamble_len)))
					return;
				snprintf(t0, sizeof(t0), "IDLE #%lld", (long long)(m->preamble_len - 32));
				put_ann(m, bp->ss, b32->ss, ANN_FRAME_IDLE, TEXTS(t0, "IDLE", "I"));
				m->preamble_len = 32;
			} else {
				if (!(b = MB(m, 32)))
					return;
				m->ss_frame = b->ss;
			}
			snprintf(t0, sizeof(t0), "PRE #%lld", (long long)m->preamble_len);
			put_ann(m, m->ss_frame, m->samplenum, ANN_FRAME, TEXTS(t0, "PRE", "P"));
			m->ss_frame_field = m->samplenum;
			m->state = ST_ST;
		}
	} else if (mdio == 0) {
		m->ss_illegal = m->ss_frame;
		m->illegal_bus = TRUE;
	}
}

static void state_op(struct mdio *m, int mdio)
{
	if (m->opcode == -1) {
		if (m->clause45)
			putff(m, ANN_FRAME, TEXTS("ST (Clause 45)", "ST 45", "ST", "S"));
		else
			putff(m, ANN_FRAME, TEXTS("ST (Clause 22)", "ST 22", "ST", "S"));
		m->ss_frame_field = m->samplenum;
		m->opcode = mdio ? 2 : 0;
	} else {
		if (m->clause45) {
			m->state = ST_PRTAD;
			m->opcode += mdio;
		} else {
			if (mdio == m->opcode)
				m->op_invalid = "invalid for Clause 22";
			m->state = ST_PRTAD;
		}
	}
}

static void state_prtad(struct mdio *m, int mdio)
{
	char t0[40];

	if (m->portad == -1) {
		m->portad = 0;
		if (m->clause45) {
			static const char *const ops[4][2] = {
				{ "OP: ADDR", "OP: A" }, { "OP: WRITE", "OP: W" },
				{ "OP: READINC", "OP: RI" }, { "OP: READ", "OP: R" } };
			putff(m, ANN_FRAME, TEXTS(ops[m->opcode][0], ops[m->opcode][1],
				"OP", "O"));
		} else if (m->opcode) {
			putff(m, ANN_FRAME, TEXTS("OP: READ", "OP: R", "OP", "O"));
		} else {
			putff(m, ANN_FRAME, TEXTS("OP: WRITE", "OP: W", "OP", "O"));
		}
		if (*m->op_invalid) {
			snprintf(t0, sizeof(t0), "OP %s", m->op_invalid);
			putff(m, ANN_FRAME_ERROR, TEXTS(t0, "OP", "O"));
		}
		m->ss_frame_field = m->samplenum;
	}
	m->portad_bits--;
	m->portad |= (int64_t)mdio << m->portad_bits;
	if (!m->portad_bits)
		m->state = ST_DEVAD;
}

static void state_devad(struct mdio *m, int mdio)
{
	char t0[24];

	if (m->devad == -1) {
		m->devad = 0;
		if (m->clause45) {
			snprintf(t0, sizeof(t0), "PRTAD: %02lld", (long long)m->portad);
			putff(m, ANN_FRAME, TEXTS(t0, "PRT", "P"));
		} else {
			snprintf(t0, sizeof(t0), "PHYAD: %02lld", (long long)m->portad);
			putff(m, ANN_FRAME, TEXTS(t0, "PHY", "P"));
		}
		m->ss_frame_field = m->samplenum;
	}
	m->devad_bits--;
	m->devad |= (int64_t)mdio << m->devad_bits;
	if (!m->devad_bits)
		m->state = ST_TA;
}

static void state_ta(struct mdio *m, int mdio)
{
	char t0[24];

	if (!m->ta_invalid_set) {
		m->ta_invalid_set = 1;
		m->ta_invalid = "";
		if (m->clause45) {
			snprintf(t0, sizeof(t0), "DEVAD: %02lld", (long long)m->devad);
			putff(m, ANN_FRAME, TEXTS(t0, "DEV", "D"));
		} else {
			snprintf(t0, sizeof(t0), "REGAD: %02lld", (long long)m->devad);
			putff(m, ANN_FRAME, TEXTS(t0, "REG", "R"));
		}
		m->ss_frame_field = m->samplenum;
		if (mdio != 1 && ((m->clause45 && m->opcode < 2) ||
				(!m->clause45 && m->opcode == 0)))
			m->ta_invalid = " invalid (bit1)";
	} else {
		if (mdio != 0)
			m->ta_invalid = *m->ta_invalid ? " invalid (bit1 and bit2)" :
				" invalid (bit2)";
		m->state = ST_DATA;
	}
}

static void state_data(struct mdio *m, int mdio)
{
	char t0[40];
	struct mbit *b0;
	int64_t q;

	if (m->data == -1) {
		m->data = 0;
		putff(m, ANN_FRAME, TEXTS("TA", "T"));
		if (*m->ta_invalid) {
			snprintf(t0, sizeof(t0), "TA%s", m->ta_invalid);
			putff(m, ANN_FRAME_ERROR, TEXTS(t0, "TA", "T"));
		}
		m->ss_frame_field = m->samplenum;
	}
	m->data_bits--;
	m->data |= (int64_t)mdio << m->data_bits;
	if (!m->data_bits) {
		if (!(b0 = MB(m, 0)) || !quartile_cycle_length(m, &q))
			return;
		b0->es = b0->ss + q;
		m->bitcount++;
		putbit(m, b0->val, b0->ss, b0->es);
		putdata(m);
		reset_decoder_state(m);
	}
}

static void handle_bit(struct mdio *m, int mdio)
{
	struct mbit b = { mdio, m->samplenum, -1 }, *b1;

	m->bitcount++;
	g_array_append_val(m->mdiobits, b);
	if (m->bitcount > 0) {
		if (!(b1 = MB(m, 1)))
			return;
		b1->es = m->samplenum;
		putbit(m, b1->val, b1->ss, b1->es);
	}
	switch (m->state) {
	case ST_PRE: state_pre(m, mdio); break;
	case ST_ST:
		if (mdio == 0)
			m->clause45 = 1;
		m->state = ST_OP;
		break;
	case ST_OP: state_op(m, mdio); break;
	case ST_PRTAD: state_prtad(m, mdio); break;
	case ST_DEVAD: state_devad(m, mdio); break;
	case ST_TA: state_ta(m, mdio); break;
	case ST_DATA: state_data(m, mdio); break;
	}
}

static int mdio_decode(struct srd_decoder_inst *di)
{
	/* {0: 'r'} */
	static const struct srd_native_cond mdc_rise = { 1, {
		{ SRD_TERM_RISING_EDGE, CH_MDC, 0 } } };
	struct srd_native_wait_result res;
	struct mdio m;
	PyGILState_STATE gs;
	char *dbg;
	int ret = SRD_OK;

	if (di->dec_num_channels != 2)
		return SRD_NATIVE_FALLBACK;

	memset(&m, 0, sizeof(m));
	m.di = di;
	m.clause45_addr = -1;
	m.mdiobits = g_array_new(FALSE, FALSE, sizeof(struct mbit));
	reset_decoder_state(&m);

	gs = PyGILState_Ensure();
	dbg = srd_native_option_str(di, "show_debug_bits");
	if (!dbg || srd_native_output_init(di, &m.out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &m.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		m.want_python = srd_native_python_wanted(di, &m.out_python);
	PyGILState_Release(gs);
	if (ret == SRD_OK) {
		m.show_debug_bits = strcmp(dbg, "yes") == 0;
		while (!m.failed && srd_native_wait(di, &mdc_rise, 1, &res) == SRD_OK) {
			m.samplenum = (int64_t)res.samplenum;
			handle_bit(&m, res.pins[CH_MDIO]);
		}
		ret = m.failed ? SRD_ERR : SRD_OK;
	}
	g_free(dbg);
	g_array_free(m.mdiobits, TRUE);
	return ret;
}

SRD_PRIV const struct srd_native_decoder srd_native_mdio = {
	.id = "mdio",
	.decode = mdio_decode,
};

/** @endcond */
