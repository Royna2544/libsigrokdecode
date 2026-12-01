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
 * Native decode() of the 'usb_signalling' decoder
 * (decoders/usb_signalling/pd.py): the same float bit timing with drift
 * correction, speed detection, wait() conditions, outputs and output
 * order.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <string.h>

/** @cond PRIVATE */

enum { CH_DP, CH_DM };

enum { ANN_SYM_J, ANN_SYM_K, ANN_SYM_SE0, ANN_SYM_SE1, ANN_SOP, ANN_EOP,
	ANN_BIT, ANN_STUFFBIT, ANN_ERROR, ANN_KEEP_ALIVE, ANN_RESET };

enum sig { SIG_LOW_SPEED, SIG_FULL_SPEED, SIG_AUTOMATIC, SIG_LOW_SPEED_RP };
enum sym { SYM_SE0, SYM_J, SYM_K, SYM_SE1, SYM_FS_J, SYM_LS_J };
enum st { ST_IDLE, ST_GET_BIT, ST_GET_EOP, ST_WAIT_IDLE };

static const char *const sym_names[] = { "SE0", "J", "K", "SE1", "FS_J", "LS_J" };

/* symbols[signalling][(dp, dm)], index dp + 2 * dm. */
static const enum sym symbols[4][4] = {
	[SIG_LOW_SPEED]    = { SYM_SE0, SYM_K, SYM_J, SYM_SE1 },
	[SIG_FULL_SPEED]   = { SYM_SE0, SYM_J, SYM_K, SYM_SE1 },
	[SIG_AUTOMATIC]    = { SYM_SE0, SYM_FS_J, SYM_LS_J, SYM_SE1 },
	[SIG_LOW_SPEED_RP] = { SYM_SE0, SYM_J, SYM_K, SYM_SE1 },
};

static const double bitrates[4] = {
	[SIG_LOW_SPEED] = 1500000, [SIG_FULL_SPEED] = 12000000,
	[SIG_AUTOMATIC] = 0, [SIG_LOW_SPEED_RP] = 1500000,
};

struct usb {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann;
	gboolean want_python;
	uint64_t samplerate;
	enum sig opt_signalling, signalling;
	int64_t samplenum;

	enum sym oldsym;
	int64_t ss_block;
	double bitwidth;
	double samplepos;
	int64_t samplenum_target, samplenum_edge, samplenum_lastedge;
	int edgepins[2];
	int consecutive_ones;
	char bits[18];
	int num_bits;
	enum st state;
	gboolean failed;
};

#define TEXTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

static enum sym lookup(enum sig sig, int dp, int dm)
{
	return symbols[sig][(dp & 1) + 2 * (dm & 1)];
}

static void put_ann(struct usb *u, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&u->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

/* [ptype, None] or [ptype, str] */
static void put_py(struct usb *u, int64_t ss, int64_t es, const char *ptype,
		const char *str)
{
	PyGILState_STATE gs;

	if (!u->want_python)
		return;
	gs = PyGILState_Ensure();
	if (str)
		srd_native_put_python(u->di, &u->out_python, (uint64_t)ss,
			(uint64_t)es, Py_BuildValue("[ss]", ptype, str));
	else
		srd_native_put_python(u->di, &u->out_python, (uint64_t)ss,
			(uint64_t)es, Py_BuildValue("[sO]", ptype, Py_None));
	PyGILState_Release(gs);
}

static gboolean update_bitrate(struct usb *u)
{
	if (u->signalling == SIG_AUTOMATIC) {
		/* float(None) in pd.py */
		srd_err("%s: TypeError: float() argument must be a number, not "
			"'NoneType'", u->di->inst_id);
		u->failed = TRUE;
		return FALSE;
	}
	u->bitwidth = (double)u->samplerate / bitrates[u->signalling];
	return TRUE;
}

static void set_new_target_samplenum(struct usb *u)
{
	u->samplepos += u->bitwidth;
	u->samplenum_target = (int64_t)u->samplepos;
	u->samplenum_lastedge = u->samplenum_edge;
	u->samplenum_edge = (int64_t)(u->samplepos - (u->bitwidth / 2));
}

/* sym_annotation[sym]; FALSE (KeyError) for FS_J/LS_J. */
static gboolean put_sym(struct usb *u, enum sym sym)
{
	const int64_t s = u->samplenum_lastedge, e = u->samplenum_edge;

	put_py(u, s, e, "SYM", sym_names[sym]);
	switch (sym) {
	case SYM_J: put_ann(u, s, e, ANN_SYM_J, TEXTS("J")); break;
	case SYM_K: put_ann(u, s, e, ANN_SYM_K, TEXTS("K")); break;
	case SYM_SE0: put_ann(u, s, e, ANN_SYM_SE0, TEXTS("SE0", "0")); break;
	case SYM_SE1: put_ann(u, s, e, ANN_SYM_SE1, TEXTS("SE1", "1")); break;
	default:
		srd_err("%s: KeyError: '%s'", u->di->inst_id, sym_names[sym]);
		u->failed = TRUE;
		return FALSE;
	}
	return TRUE;
}

static void wait_for_sop(struct usb *u, enum sym sym)
{
	if (sym != SYM_K || u->oldsym != SYM_J)
		return;
	u->consecutive_ones = 0;
	u->num_bits = 0;
	if (!update_bitrate(u))
		return;
	u->samplepos = (double)u->samplenum - (u->bitwidth / 2) + 0.5;
	set_new_target_samplenum(u);
	put_py(u, u->samplenum_edge, u->samplenum_edge, "SOP", NULL);
	put_ann(u, u->samplenum_edge, u->samplenum_edge, ANN_SOP, TEXTS("SOP", "S"));
	u->state = ST_GET_BIT;
}

static void handle_bit(struct usb *u, char b)
{
	const int64_t s = u->samplenum_lastedge, e = u->samplenum_edge;
	const char bs[2] = { b, 0 };

	if (u->consecutive_ones == 6) {
		if (b == '0') {
			put_py(u, s, e, "STUFF BIT", NULL);
			put_ann(u, s, e, ANN_STUFFBIT, TEXTS("Stuff bit: 0", "SB: 0", "0"));
			u->consecutive_ones = 0;
		} else {
			put_py(u, s, e, "ERR", NULL);
			put_ann(u, s, e, ANN_ERROR, TEXTS("Bit stuff error", "BS ERR", "B"));
			u->state = ST_IDLE;
		}
	} else {
		put_py(u, s, e, "BIT", bs);
		put_ann(u, s, e, ANN_BIT, TEXTS(bs));
		if (b == '1')
			u->consecutive_ones++;
		else
			u->consecutive_ones = 0;
	}
}

static void get_eop(struct usb *u, enum sym sym)
{
	set_new_target_samplenum(u);
	if (!put_sym(u, sym))
		return;
	u->oldsym = sym;
	if (sym == SYM_SE0)
		return;
	if (sym == SYM_J) {
		put_py(u, u->ss_block, u->samplenum_edge, "EOP", NULL);
		put_ann(u, u->ss_block, u->samplenum_edge, ANN_EOP, TEXTS("EOP", "E"));
		u->state = ST_WAIT_IDLE;
	} else {
		put_py(u, u->ss_block, u->samplenum_edge, "ERR", NULL);
		put_ann(u, u->ss_block, u->samplenum_edge, ANN_ERROR,
			TEXTS("EOP Error", "EErr", "E"));
		u->state = ST_IDLE;
	}
}

static void get_bit(struct usb *u, enum sym sym)
{
	enum sym edgesym;
	char b;

	set_new_target_samplenum(u);
	b = u->oldsym != sym ? '0' : '1';
	u->oldsym = sym;
	if (sym == SYM_SE0) {
		u->state = ST_GET_EOP;
		u->ss_block = u->samplenum_lastedge;
	} else {
		handle_bit(u, b);
	}
	if (!put_sym(u, sym))
		return;
	if (u->num_bits <= 16)
		u->bits[u->num_bits++] = b;
	if (u->num_bits == 16 && !memcmp(u->bits, "0000000100111100", 16)) {
		put_py(u, u->samplenum_edge, u->samplenum_edge, "EOP", NULL);
		u->state = ST_IDLE;
		u->signalling = SIG_LOW_SPEED_RP;
		if (!update_bitrate(u))
			return;
		u->oldsym = SYM_J;
	}
	if (b == '0') {
		edgesym = lookup(u->signalling, u->edgepins[0], u->edgepins[1]);
		if (edgesym != SYM_SE0 && edgesym != SYM_SE1) {
			if (edgesym == sym) {
				u->bitwidth = u->bitwidth - (0.001 * u->bitwidth);
				u->samplepos = u->samplepos - (0.01 * u->bitwidth);
			} else {
				u->bitwidth = u->bitwidth + (0.001 * u->bitwidth);
				u->samplepos = u->samplepos + (0.01 * u->bitwidth);
			}
		}
	}
}

static void handle_idle(struct usb *u, enum sym sym)
{
	double se0_length;

	u->samplenum_edge = u->samplenum;
	se0_length = (double)(u->samplenum - u->samplenum_lastedge) /
		(double)u->samplerate;
	if (se0_length > 2.5e-6) {
		put_py(u, u->samplenum_lastedge, u->samplenum_edge, "RESET", NULL);
		put_ann(u, u->samplenum_lastedge, u->samplenum_edge, ANN_RESET,
			TEXTS("Reset", "Res", "R"));
		u->signalling = u->opt_signalling;
	} else if (se0_length > 1.2e-6 && u->signalling == SIG_LOW_SPEED) {
		put_py(u, u->samplenum_lastedge, u->samplenum_edge, "KEEP ALIVE", NULL);
		put_ann(u, u->samplenum_lastedge, u->samplenum_edge, ANN_KEEP_ALIVE,
			TEXTS("Keep-alive", "KA", "A"));
	}
	if (sym == SYM_FS_J) {
		u->signalling = SIG_FULL_SPEED;
		if (!update_bitrate(u))
			return;
	} else if (sym == SYM_LS_J) {
		u->signalling = SIG_LOW_SPEED;
		if (!update_bitrate(u))
			return;
	}
	u->oldsym = SYM_J;
	u->state = ST_IDLE;
}

static int do_wait(struct usb *u, const struct srd_native_cond *c, int n,
		struct srd_native_wait_result *res)
{
	int ret = srd_native_wait(u->di, c, n, res);

	if (ret == SRD_OK)
		u->samplenum = (int64_t)res->samplenum;
	return ret;
}

static int skip_to(struct usb *u, int64_t target, struct srd_native_wait_result *res)
{
	const struct srd_native_cond c = { 1, { { SRD_TERM_SKIP, 0,
		target - u->samplenum } } };
	return do_wait(u, &c, 1, res);
}

static int usb_decode(struct srd_decoder_inst *di)
{
	static const struct srd_native_cond edges[2] = {
		{ 1, { { SRD_TERM_EITHER_EDGE, CH_DP, 0 } } },
		{ 1, { { SRD_TERM_EITHER_EDGE, CH_DM, 0 } } },
	};
	static const struct srd_native_cond highs[2] = {
		{ 1, { { SRD_TERM_HIGH, CH_DP, 0 } } },
		{ 1, { { SRD_TERM_HIGH, CH_DM, 0 } } },
	};
	struct srd_native_wait_result res;
	struct usb u;
	PyGILState_STATE gs;
	char *opt;
	int ret = SRD_OK, dp, dm;
	enum sym sym;

	if (di->dec_num_channels != 2)
		return SRD_NATIVE_FALLBACK;

	memset(&u, 0, sizeof(u));
	u.di = di;
	u.oldsym = SYM_J;
	u.state = ST_IDLE;

	gs = PyGILState_Ensure();
	opt = srd_native_option_str(di, "signalling");
	if (!opt || srd_native_output_init(di, &u.out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &u.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		u.want_python = srd_native_python_wanted(di, &u.out_python);
	u.samplerate = srd_native_attr_u64(di, "samplerate");
	PyGILState_Release(gs);
	if (ret == SRD_OK) {
		if (!strcmp(opt, "automatic"))
			u.opt_signalling = SIG_AUTOMATIC;
		else if (!strcmp(opt, "full-speed"))
			u.opt_signalling = SIG_FULL_SPEED;
		else if (!strcmp(opt, "low-speed"))
			u.opt_signalling = SIG_LOW_SPEED;
		else
			ret = SRD_NATIVE_FALLBACK;
	}
	g_free(opt);
	if (ret != SRD_OK)
		return ret;
	if (!u.samplerate) {
		srd_err("%s: Cannot decode without samplerate.", di->inst_id);
		return SRD_ERR;
	}
	/* metadata(): self.signalling, and the bit rate unless automatic. */
	u.signalling = u.opt_signalling;
	if (u.signalling != SIG_AUTOMATIC)
		update_bitrate(&u);

	if (do_wait(&u, NULL, 0, &res) != SRD_OK)
		return SRD_OK;
	handle_idle(&u, lookup(u.opt_signalling, res.pins[CH_DP], res.pins[CH_DM]));

	while (!u.failed) {
		if (u.state == ST_IDLE) {
			if (do_wait(&u, edges, 2, &res) != SRD_OK)
				break;
			dp = res.pins[CH_DP];
			dm = res.pins[CH_DM];
			sym = lookup(u.signalling, dp, dm);
			if (sym == SYM_SE0) {
				u.samplenum_lastedge = u.samplenum;
				u.state = ST_WAIT_IDLE;
			} else {
				wait_for_sop(&u, sym);
			}
			u.edgepins[0] = dp;
			u.edgepins[1] = dm;
		} else if (u.state == ST_GET_BIT || u.state == ST_GET_EOP) {
			if (skip_to(&u, u.samplenum_edge, &res) != SRD_OK)
				break;
			u.edgepins[0] = res.pins[CH_DP];
			u.edgepins[1] = res.pins[CH_DM];
			if (skip_to(&u, u.samplenum_target, &res) != SRD_OK)
				break;
			sym = lookup(u.signalling, res.pins[CH_DP], res.pins[CH_DM]);
			if (u.state == ST_GET_BIT)
				get_bit(&u, sym);
			else
				get_eop(&u, sym);
		} else {
			if (do_wait(&u, NULL, 0, &res) != SRD_OK)
				break;
			dp = res.pins[CH_DP];
			dm = res.pins[CH_DM];
			while (!dp && !dm) {
				if (do_wait(&u, highs, 2, &res) != SRD_OK)
					goto out;
				dp = res.pins[CH_DP];
				dm = res.pins[CH_DM];
			}
			if (u.samplenum - u.samplenum_lastedge > 1)
				handle_idle(&u, lookup(u.opt_signalling, dp, dm));
			else
				wait_for_sop(&u, lookup(u.signalling, dp, dm));
			u.edgepins[0] = dp;
			u.edgepins[1] = dm;
		}
	}
out:
	return u.failed ? SRD_ERR : SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_usb_signalling = {
	.id = "usb_signalling",
	.decode = usb_decode,
};

/** @endcond */
