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
 * Native decode() of the 'onewire_link' decoder
 * (decoders/onewire_link/pd.py): the same timing checks, states, outputs
 * and output order, including texts as pd.py builds them (the joined
 * 'Recovery time not long enoughRecovery too short' literal, str() of
 * the float limits).
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum { ANN_BIT, ANN_WARNING, ANN_RESET, ANN_PRESENCE, ANN_OVERDRIVE };

enum st { ST_INITIAL, ST_IDLE, ST_LOW, ST_PDH, ST_PDL, ST_SLOT, ST_PD };

/* timing[...][overdrive] in microseconds, as in pd.py. */
static const double RSTL_MIN[2] = { 480.0, 48.0 }, RSTL_MAX[2] = { 960.0, 80.0 };
static const double RSTH_MIN[2] = { 480.0, 48.0 };
static const double PDH_MIN[2] = { 15.0, 2.0 }, PDH_MAX[2] = { 60.0, 6.0 };
static const double PDL_MIN[2] = { 60.0, 8.0 }, PDL_MAX[2] = { 240.0, 24.0 };
static const double SLOT_MIN[2] = { 60.0, 6.0 }, SLOT_MAX[2] = { 120.0, 16.0 };
static const double REC_MIN[2] = { 1.0, 1.0 };
static const double LOWR_MIN[2] = { 1.0, 1.0 }, LOWR_MAX[2] = { 15.0, 2.0 };

struct ow {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann;
	gboolean want_python;
	uint64_t samplerate;
	gboolean opt_overdrive;
	int64_t samplenum;
	enum st state;
	int bit;
	int bit_count;
	int64_t command;
	int od;   /* self.overdrive: 0 or 1 */
	int64_t fall, rise;
	uint32_t matched;
};

#define TEXTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

static void put_ann(struct ow *o, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&o->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

static void put_py(struct ow *o, int64_t ss, int64_t es, const char *type,
		PyObject *(*mk)(long), long v)
{
	PyGILState_STATE gs;

	if (!o->want_python)
		return;
	gs = PyGILState_Ensure();
	srd_native_put_python(o->di, &o->out_python, (uint64_t)ss, (uint64_t)es,
		Py_BuildValue("[sN]", type, mk(v)));
	PyGILState_Release(gs);
}

static double usec(const struct ow *o, int64_t a, int64_t b)
{
	return ((double)(a - b) / (double)o->samplerate) * 1000000.0;
}

/* 'X < ' + str(limit) */
static const char *limit_text(char *buf, size_t size, const char *what,
		const char *op, double limit)
{
	snprintf(buf, size, "%s %s %.1f", what, op, limit);
	return buf;
}

static int wait1(struct ow *o, int type)
{
	struct srd_native_cond c = { 1, { { type, 0, 0 } } };
	struct srd_native_wait_result res;
	int ret = srd_native_wait(o->di, &c, 1, &res);

	if (ret == SRD_OK) {
		o->samplenum = (int64_t)res.samplenum;
		o->matched = res.matched;
	}
	return ret;
}

static int wait_falling_timeout(struct ow *o, int64_t start, const double *t)
{
	struct srd_native_cond c[2];
	struct srd_native_wait_result res;
	const int64_t cnt = (int64_t)((t[o->od] / 1000000.0) * (double)o->samplerate);
	int64_t skip = (start + cnt) - o->samplenum;
	int ret;

	if (skip < 0)
		skip = 0;
	c[0].num_terms = 1;
	c[0].terms[0] = (struct srd_native_term){ SRD_TERM_FALLING_EDGE, 0, 0 };
	c[1].num_terms = 1;
	c[1].terms[0] = (struct srd_native_term){ SRD_TERM_SKIP, 0, skip };
	ret = srd_native_wait(o->di, c, 2, &res);
	if (ret == SRD_OK) {
		o->samplenum = (int64_t)res.samplenum;
		o->matched = res.matched;
	}
	return ret;
}

static void checks(struct ow *o)
{
	if (o->opt_overdrive) {
		if (o->samplerate < 2000000)
			put_ann(o, 0, 0, ANN_WARNING, TEXTS("Sampling rate is too low. "
				"Must be above 2MHz for proper overdrive mode decoding."));
		else if (o->samplerate < 5000000)
			put_ann(o, 0, 0, ANN_WARNING, TEXTS("Sampling rate is suggested "
				"to be above 5MHz for proper overdrive mode decoding."));
	} else {
		if (o->samplerate < 400000)
			put_ann(o, 0, 0, ANN_WARNING, TEXTS("Sampling rate is too low. "
				"Must be above 400kHz for proper normal mode decoding."));
		else if (o->samplerate < 1000000)
			put_ann(o, 0, 0, ANN_WARNING, TEXTS("Sampling rate is suggested "
				"to be above 1MHz for proper normal mode decoding."));
	}
}

#define M0(o) ((o)->matched & 1)
#define M1(o) ((o)->matched & 2)

static int run(struct ow *o)
{
	char lim[32], bit0[16], bit1[4];
	double time;

	while (1) {
		if (o->state == ST_INITIAL) {
			if (wait1(o, SRD_TERM_HIGH) != SRD_OK)
				return SRD_OK;
			o->rise = o->samplenum;
			o->state = ST_IDLE;
		} else if (o->state == ST_IDLE) {
			if (wait1(o, SRD_TERM_FALLING_EDGE) != SRD_OK)
				return SRD_OK;
			o->fall = o->samplenum;
			time = usec(o, o->fall, o->rise);
			if (o->rise > 0 && time < REC_MIN[o->od])
				put_ann(o, o->fall, o->rise, ANN_WARNING, TEXTS(
					"Recovery time not long enoughRecovery too short",
					limit_text(lim, sizeof(lim), "REC", "<", REC_MIN[o->od])));
			o->state = ST_LOW;
		} else if (o->state == ST_LOW) {
			if (wait1(o, SRD_TERM_RISING_EDGE) != SRD_OK)
				return SRD_OK;
			o->rise = o->samplenum;
			time = usec(o, o->rise, o->fall);
			if (time >= RSTL_MIN[0]) {
				if (time > RSTL_MAX[0])
					put_ann(o, o->fall, o->rise, ANN_WARNING, TEXTS(
						"Too long reset pulse might mask interrupt signalling by other devices",
						"Reset pulse too long",
						limit_text(lim, sizeof(lim), "RST", ">", RSTL_MAX[0])));
				if (o->od)
					put_ann(o, o->fall, o->rise, ANN_OVERDRIVE,
						TEXTS("Exiting overdrive mode", "Overdrive off"));
				o->od = 0;
				put_ann(o, o->fall, o->rise, ANN_RESET, TEXTS("Reset", "Rst", "R"));
				o->state = ST_PDH;
			} else if (o->od == 1 && time >= RSTL_MIN[1] && time < RSTL_MAX[1]) {
				put_ann(o, o->fall, o->rise, ANN_RESET, TEXTS("Reset", "Rst", "R"));
				o->state = ST_PDH;
			} else if (time < SLOT_MAX[o->od]) {
				if (time < LOWR_MIN[o->od])
					put_ann(o, o->fall, o->rise, ANN_WARNING, TEXTS(
						"Low signal not long enough", "Low too short",
						limit_text(lim, sizeof(lim), "LOW", "<", LOWR_MIN[o->od])));
				o->bit = time < LOWR_MAX[o->od] ? 1 : 0;
				o->state = ST_SLOT;
			} else {
				put_ann(o, o->fall, o->rise, ANN_WARNING,
					TEXTS("Erroneous signal", "Error", "Err", "E"));
				o->state = ST_IDLE;
			}
		} else if (o->state == ST_PDH) {
			if (wait_falling_timeout(o, o->rise, PDH_MAX) != SRD_OK)
				return SRD_OK;
			time = usec(o, o->samplenum, o->rise);
			if (M0(o) && !M1(o)) {
				if (time < PDH_MIN[o->od])
					put_ann(o, o->rise, o->samplenum, ANN_WARNING, TEXTS(
						"Presence detect signal is too early",
						"Presence detect too early",
						limit_text(lim, sizeof(lim), "PDH", "<", PDH_MIN[o->od])));
				o->fall = o->samplenum;
				o->state = ST_PDL;
			} else {
				put_ann(o, o->rise, o->samplenum, ANN_PRESENCE,
					TEXTS("Presence: false", "Presence", "Pres", "P"));
				put_py(o, o->rise, o->samplenum, "RESET/PRESENCE",
					PyBool_FromLong, 0);
				o->state = ST_IDLE;
			}
		} else if (o->state == ST_PDL) {
			if (wait1(o, SRD_TERM_RISING_EDGE) != SRD_OK)
				return SRD_OK;
			time = usec(o, o->samplenum, o->fall);
			if (time < PDL_MIN[o->od])
				put_ann(o, o->fall, o->samplenum, ANN_WARNING, TEXTS(
					"Presence detect signal is too short",
					"Presence detect too short",
					limit_text(lim, sizeof(lim), "PDL", "<", PDL_MIN[o->od])));
			else if (time > PDL_MAX[o->od])
				put_ann(o, o->fall, o->samplenum, ANN_WARNING, TEXTS(
					"Presence detect signal is too long",
					"Presence detect too long",
					limit_text(lim, sizeof(lim), "PDL", ">", PDL_MAX[o->od])));
			if (time > RSTH_MIN[o->od])
				o->rise = o->samplenum;
			o->state = ST_PD;
		}

		if (o->state == ST_SLOT) {
			if (wait_falling_timeout(o, o->fall, SLOT_MIN) != SRD_OK)
				return SRD_OK;
			if (M0(o) && !M1(o)) {
				put_ann(o, o->fall, o->samplenum, ANN_WARNING, TEXTS(
					"Time slot not long enough", "Slot too short",
					limit_text(lim, sizeof(lim), "SLOT", "<", SLOT_MIN[o->od])));
				o->fall = o->samplenum;
				o->state = ST_LOW;
			} else {
				snprintf(bit0, sizeof(bit0), "Bit: %d", o->bit);
				snprintf(bit1, sizeof(bit1), "%d", o->bit);
				put_ann(o, o->fall, o->samplenum, ANN_BIT, TEXTS(bit0, bit1));
				put_py(o, o->fall, o->samplenum, "BIT", PyLong_FromLong, o->bit);
				if (o->bit_count >= 0) {
					o->command += ((int64_t)o->bit << o->bit_count);
					o->bit_count++;
				}
				if (o->bit_count >= 8) {
					if (o->command == 0x3c || o->command == 0x69) {
						o->od = 1;
						put_ann(o, o->samplenum, o->samplenum, ANN_OVERDRIVE,
							TEXTS("Entering overdrive mode", "Overdrive on"));
					}
					o->bit_count = -1;
				}
				o->state = ST_IDLE;
			}
		}

		if (o->state == ST_PD) {
			if (wait_falling_timeout(o, o->rise, RSTH_MIN) != SRD_OK)
				return SRD_OK;
			if (M0(o) && !M1(o)) {
				put_ann(o, o->fall, o->samplenum, ANN_WARNING, TEXTS(
					"Presence detect not long enough",
					"Presence detect too short",
					limit_text(lim, sizeof(lim), "RTSH", "<", RSTH_MIN[o->od])));
				put_ann(o, o->rise, o->samplenum, ANN_PRESENCE, TEXTS(
					"Slave presence detected", "Slave present", "Present", "P"));
				put_py(o, o->rise, o->samplenum, "RESET/PRESENCE",
					PyBool_FromLong, 1);
				o->fall = o->samplenum;
				o->state = ST_LOW;
			} else {
				put_ann(o, o->rise, o->samplenum, ANN_PRESENCE,
					TEXTS("Presence: true", "Presence", "Pres", "P"));
				put_py(o, o->rise, o->samplenum, "RESET/PRESENCE",
					PyBool_FromLong, 1);
				o->rise = o->samplenum;
				o->bit_count = 0;
				o->command = 0;
				o->state = ST_IDLE;
			}
		}
	}
}

static int onewire_link_decode(struct srd_decoder_inst *di)
{
	struct ow o;
	PyGILState_STATE gs;
	char *od;
	int ret = SRD_OK;

	if (di->dec_num_channels != 1)
		return SRD_NATIVE_FALLBACK;

	memset(&o, 0, sizeof(o));
	o.di = di;
	o.state = ST_INITIAL;
	o.bit_count = -1;

	gs = PyGILState_Ensure();
	od = srd_native_option_str(di, "overdrive");
	if (!od || srd_native_output_init(di, &o.out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &o.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		o.want_python = srd_native_python_wanted(di, &o.out_python);
	o.samplerate = srd_native_attr_u64(di, "samplerate");
	PyGILState_Release(gs);
	if (ret != SRD_OK) {
		g_free(od);
		return ret;
	}
	o.opt_overdrive = strcmp(od, "yes") == 0;
	o.od = o.opt_overdrive ? 1 : 0;
	g_free(od);

	if (!o.samplerate) {
		srd_err("%s: Cannot decode without samplerate.", di->inst_id);
		return SRD_ERR;
	}
	checks(&o);
	return run(&o);
}

SRD_PRIV const struct srd_native_decoder srd_native_onewire_link = {
	.id = "onewire_link",
	.decode = onewire_link_decode,
};

/** @endcond */
