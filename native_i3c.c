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
 * Native decode() of the 'i3c' decoder (decoders/i3c/pd.py), with the same
 * states, outputs and output order. Address lists in the i2c_addresses
 * option other than plain or 0x-prefixed hex use the Python decoder.
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <stdio.h>
#include <string.h>

/** @cond PRIVATE */

enum { CH_SCL, CH_SDA };

enum {
	ANN_START, ANN_START_REPEAT, ANN_STOP, ANN_ACK, ANN_NACK, ANN_BIT,
	ANN_ADDRESS_READ, ANN_ADDRESS_WRITE, ANN_CCC, ANN_DATA_READ,
	ANN_DATA_WRITE, ANN_T_BIT, ANN_DAA, ANN_HDR, ANN_WARN,
};

enum st {
	ST_IDLE, ST_ADDR, ST_ADDR_ACK, ST_CCC, ST_CCC_T, ST_DATA, ST_DATA_T,
	ST_I2C_DATA, ST_I2C_ACK, ST_DAA_ID, ST_DAA_ADDR, ST_DAA_ACK, ST_WAIT,
	ST_HDR,
};

static const int field_bits[] = {
	[ST_ADDR] = 8, [ST_ADDR_ACK] = 1, [ST_CCC] = 8, [ST_CCC_T] = 1,
	[ST_DATA] = 8, [ST_DATA_T] = 1, [ST_I2C_DATA] = 8, [ST_I2C_ACK] = 1,
	[ST_DAA_ID] = 64, [ST_DAA_ADDR] = 8, [ST_DAA_ACK] = 1,
};

#define BROADCAST 0x7e
#define CCC_ENTDAA 0x07

static const char *ccc_name(int code)
{
	switch (code) {
	case 0x00: case 0x80: return "ENEC";
	case 0x01: case 0x81: return "DISEC";
	case 0x02: case 0x82: return "ENTAS0";
	case 0x03: case 0x83: return "ENTAS1";
	case 0x04: case 0x84: return "ENTAS2";
	case 0x05: case 0x85: return "ENTAS3";
	case 0x06: return "RSTDAA";
	case 0x07: return "ENTDAA";
	case 0x08: return "DEFTGTS";
	case 0x09: case 0x89: return "SETMWL";
	case 0x0a: case 0x8a: return "SETMRL";
	case 0x0b: return "ENTTM";
	case 0x12: case 0x92: return "ENDXFER";
	case 0x20: return "ENTHDR0";
	case 0x21: return "ENTHDR1";
	case 0x22: return "ENTHDR2";
	case 0x23: return "ENTHDR3";
	case 0x24: return "ENTHDR4";
	case 0x25: return "ENTHDR5";
	case 0x26: return "ENTHDR6";
	case 0x27: return "ENTHDR7";
	case 0x28: case 0x98: return "SETXTIME";
	case 0x29: return "SETAASA";
	case 0x2a: case 0x9a: return "RSTACT";
	case 0x87: return "SETDASA";
	case 0x88: return "SETNEWDA";
	case 0x8b: return "GETMWL";
	case 0x8c: return "GETMRL";
	case 0x8d: return "GETPID";
	case 0x8e: return "GETBCR";
	case 0x8f: return "GETDCR";
	case 0x90: return "GETSTATUS";
	case 0x91: return "GETACCCR";
	case 0x94: return "GETMXDS";
	case 0x95: return "GETCAPS";
	case 0x99: return "GETXTIME";
	}
	return NULL;
}

struct bit {
	int val;
	int64_t ss;
};

struct i3c {
	struct srd_decoder_inst *di;
	struct srd_native_output out_python, out_ann;
	gboolean want_python;
	gboolean legacy[128];
	int64_t samplenum;

	enum st state;
	struct bit bits[64];
	int num_bits;
	int64_t field_ss;
	gboolean have_last_rise;
	int64_t last_rise;
	int64_t bitwidth;
	int addr, rnw;
	gboolean daa;
	int ccc;           /* -1 for None */
	uint64_t pid;
	int bcr, dcr, byte;
	int64_t hdr_ss;
	int hdr_count;
};

#define TEXTS(...) ((const char *const[]){ __VA_ARGS__, NULL })

static void putg(struct i3c *c, int64_t ss, int64_t es, int cls,
		const char *const *texts)
{
	srd_native_put_anns(&c->out_ann, (uint64_t)ss, (uint64_t)es, cls, texts);
}

/* [ptype, None] (value < 0) or [ptype, value] */
static void putp(struct i3c *c, int64_t ss, int64_t es, const char *ptype,
		int64_t value)
{
	PyGILState_STATE gs;

	if (!c->want_python)
		return;
	gs = PyGILState_Ensure();
	if (value < 0)
		srd_native_put_python(c->di, &c->out_python, (uint64_t)ss,
			(uint64_t)es, Py_BuildValue("[sO]", ptype, Py_None));
	else
		srd_native_put_python(c->di, &c->out_python, (uint64_t)ss,
			(uint64_t)es, Py_BuildValue("[sL]", ptype, (long long)value));
	PyGILState_Release(gs);
}

static gboolean odd_parity_ok(uint64_t value, int parity_bit)
{
	return (__builtin_popcountll(value) + parity_bit) % 2 == 1;
}

static uint64_t field_value(const struct i3c *c, int first, int count)
{
	uint64_t v = 0;
	int i;

	for (i = first; i < first + count && i < c->num_bits; i++)
		v = (v << 1) | (uint64_t)c->bits[i].val;
	return v;
}

static void handle_start(struct i3c *c, gboolean repeated)
{
	const int64_t s = c->samplenum;

	if (repeated) {
		putp(c, s, s, "START REPEAT", -1);
		putg(c, s, s, ANN_START_REPEAT, TEXTS("Start repeat", "Sr"));
	} else {
		putp(c, s, s, "START", -1);
		putg(c, s, s, ANN_START, TEXTS("Start", "S"));
		c->daa = FALSE;
	}
	c->ccc = -1;
	c->num_bits = 0;
	c->have_last_rise = FALSE;
	c->state = ST_ADDR;
}

static void handle_stop(struct i3c *c)
{
	const int64_t s = c->samplenum;

	putp(c, s, s, "STOP", -1);
	putg(c, s, s, ANN_STOP, TEXTS("Stop", "P"));
	c->daa = FALSE;
	c->ccc = -1;
	c->num_bits = 0;
	c->have_last_rise = FALSE;
	c->state = ST_IDLE;
}

static void put_ack(struct i3c *c, int64_t ss, int64_t es, int value)
{
	if (value == 0) {
		putp(c, ss, es, "ACK", -1);
		putg(c, ss, es, ANN_ACK, TEXTS("ACK", "A"));
	} else {
		putp(c, ss, es, "NACK", -1);
		putg(c, ss, es, ANN_NACK, TEXTS("NACK", "N"));
	}
}

static void put_byte(struct i3c *c, int64_t ss, int64_t es, int rnw, int value)
{
	char t0[24], t1[12], t2[4];

	snprintf(t2, sizeof(t2), "%02X", value);
	if (rnw) {
		putp(c, ss, es, "DATA READ", value);
		snprintf(t0, sizeof(t0), "Data read: %02X", value);
		snprintf(t1, sizeof(t1), "DR: %02X", value);
		putg(c, ss, es, ANN_DATA_READ, TEXTS(t0, t1, t2));
	} else {
		putp(c, ss, es, "DATA WRITE", value);
		snprintf(t0, sizeof(t0), "Data write: %02X", value);
		snprintf(t1, sizeof(t1), "DW: %02X", value);
		putg(c, ss, es, ANN_DATA_WRITE, TEXTS(t0, t1, t2));
	}
}

static void put_parity(struct i3c *c, int64_t ss, int64_t es, int value, int t)
{
	if (odd_parity_ok((uint64_t)value, t)) {
		putg(c, ss, es, ANN_T_BIT, TEXTS("T: parity OK", "T"));
	} else {
		putg(c, ss, es, ANN_T_BIT, TEXTS("T: parity error", "T: err", "T"));
		putg(c, ss, es, ANN_WARN, TEXTS("Parity error"));
	}
}

static void handle_field(struct i3c *c)
{
	char t0[48], t1[24], t2[16];
	const int64_t ss = c->field_ss, es = c->samplenum + c->bitwidth;
	const uint64_t value = field_value(c, 0, c->num_bits);
	PyGILState_STATE gs;

	switch (c->state) {
	case ST_ADDR: {
		const char *rw;
		int cls;
		c->addr = (int)(value >> 1);
		c->rnw = (int)(value & 1);
		rw = c->rnw ? "read" : "write";
		cls = c->rnw ? ANN_ADDRESS_READ : ANN_ADDRESS_WRITE;
		putp(c, ss, es, c->rnw ? "ADDRESS READ" : "ADDRESS WRITE", c->addr);
		if (c->addr == BROADCAST) {
			snprintf(t0, sizeof(t0), "Broadcast address %s: 7E", rw);
			snprintf(t1, sizeof(t1), "A%c: 7E", c->rnw ? 'R' : 'W');
			putg(c, ss, es, cls, TEXTS(t0, t1, "7E"));
		} else {
			snprintf(t0, sizeof(t0), "Address %s: %02X", rw, c->addr);
			snprintf(t1, sizeof(t1), "A%c: %02X", c->rnw ? 'R' : 'W', c->addr);
			snprintf(t2, sizeof(t2), "%02X", c->addr);
			putg(c, ss, es, cls, TEXTS(t0, t1, t2));
		}
		c->state = ST_ADDR_ACK;
		break;
	}
	case ST_ADDR_ACK:
		put_ack(c, ss, es, (int)value);
		if (value != 0) {
			if (c->daa && c->addr == BROADCAST && c->rnw) {
				putg(c, ss, es, ANN_DAA, TEXTS("No more targets", "End"));
				c->daa = FALSE;
			}
			c->state = ST_WAIT;
		} else if (c->addr == BROADCAST && !c->rnw) {
			c->state = ST_CCC;
		} else if (c->addr == BROADCAST) {
			c->state = c->daa ? ST_DAA_ID : ST_WAIT;
		} else if (c->legacy[c->addr]) {
			c->state = ST_I2C_DATA;
		} else {
			c->state = ST_DATA;
		}
		break;
	case ST_CCC: {
		const char *name = ccc_name((int)value), *kind;
		char hexname[8];
		c->ccc = (int)value;
		kind = value >= 0x80 ? "Direct" : "Broadcast";
		if (!name) {
			snprintf(hexname, sizeof(hexname), "0x%02X", (int)value);
			name = hexname;
		}
		putp(c, ss, es, "CCC", (int64_t)value);
		snprintf(t0, sizeof(t0), "%s CCC: %s (%02X)", kind, name, (int)value);
		snprintf(t1, sizeof(t1), "CCC: %s", name);
		putg(c, ss, es, ANN_CCC, TEXTS(t0, t1, name));
		c->state = ST_CCC_T;
		break;
	}
	case ST_CCC_T:
		put_parity(c, ss, es, c->ccc, (int)value);
		if (c->ccc == CCC_ENTDAA) {
			c->daa = TRUE;
			c->state = ST_WAIT;
		} else if (c->ccc >= 0x20 && c->ccc <= 0x27) {
			static const char *const hdr_names[] = { "HDR-DDR", "HDR-TSP",
				"HDR-TSL", "HDR-BT" };
			const int mode = c->ccc - 0x20;
			char name[8];
			if (mode < 4)
				snprintf(name, sizeof(name), "%s", hdr_names[mode]);
			else
				snprintf(name, sizeof(name), "HDR%d", mode);
			putp(c, ss, es, "HDR", mode);
			snprintf(t0, sizeof(t0), "Enter %s mode", name);
			putg(c, ss, es, ANN_HDR, TEXTS(t0, name, "HDR"));
			c->hdr_ss = c->samplenum;
			c->hdr_count = 0;
			c->state = ST_HDR;
		} else {
			c->rnw = 0;
			c->state = ST_DATA;
		}
		break;
	case ST_DATA:
		c->byte = (int)value;
		put_byte(c, ss, es, c->rnw, (int)value);
		c->state = ST_DATA_T;
		break;
	case ST_DATA_T:
		if (!c->rnw) {
			put_parity(c, ss, es, c->byte, (int)value);
			c->state = ST_DATA;
		} else if (value) {
			putg(c, ss, es, ANN_T_BIT, TEXTS("T: more data", "T: more", "T"));
			c->state = ST_DATA;
		} else {
			putg(c, ss, es, ANN_T_BIT, TEXTS("T: end of data", "T: end", "T"));
			c->state = ST_WAIT;
		}
		break;
	case ST_I2C_DATA:
		put_byte(c, ss, es, c->rnw, (int)value);
		c->state = ST_I2C_ACK;
		break;
	case ST_I2C_ACK:
		put_ack(c, ss, es, (int)value);
		c->state = value == 0 ? ST_I2C_DATA : ST_WAIT;
		break;
	case ST_DAA_ID:
		c->pid = field_value(c, 0, 48);
		c->bcr = (int)field_value(c, 48, 8);
		c->dcr = (int)field_value(c, 56, 8);
		snprintf(t0, sizeof(t0), "PID: %012llX", (unsigned long long)c->pid);
		putg(c, c->bits[0].ss, c->bits[48].ss, ANN_DAA, TEXTS(t0, "PID", "P"));
		snprintf(t0, sizeof(t0), "BCR: %02X", c->bcr);
		putg(c, c->bits[48].ss, c->bits[56].ss, ANN_DAA, TEXTS(t0, "BCR", "B"));
		snprintf(t0, sizeof(t0), "DCR: %02X", c->dcr);
		putg(c, c->bits[56].ss, es, ANN_DAA, TEXTS(t0, "DCR", "D"));
		c->state = ST_DAA_ADDR;
		break;
	case ST_DAA_ADDR: {
		const int da = (int)(value >> 1), par = (int)(value & 1);
		if (c->want_python) {
			gs = PyGILState_Ensure();
			srd_native_put_python(c->di, &c->out_python, (uint64_t)ss,
				(uint64_t)es, Py_BuildValue("[s(Kiii)]", "DAA",
					(unsigned long long)c->pid, c->bcr, c->dcr, da));
			PyGILState_Release(gs);
		}
		snprintf(t0, sizeof(t0), "Dynamic address: %02X", da);
		snprintf(t1, sizeof(t1), "DA: %02X", da);
		snprintf(t2, sizeof(t2), "%02X", da);
		putg(c, ss, es, ANN_DAA, TEXTS(t0, t1, t2));
		if (!odd_parity_ok((uint64_t)da, par))
			putg(c, ss, es, ANN_WARN, TEXTS("Dynamic address parity error"));
		c->state = ST_DAA_ACK;
		break;
	}
	case ST_DAA_ACK:
		put_ack(c, ss, es, (int)value);
		c->state = ST_WAIT;
		break;
	default:
		break;
	}
	c->num_bits = 0;
}

static void handle_bit(struct i3c *c, int sda)
{
	char b[4];

	if (c->have_last_rise)
		c->bitwidth = c->samplenum - c->last_rise;
	c->have_last_rise = TRUE;
	c->last_rise = c->samplenum;
	if (c->state == ST_WAIT)
		return;
	if (!c->num_bits)
		c->field_ss = c->samplenum;
	c->bits[c->num_bits++] = (struct bit){ sda, c->samplenum };
	snprintf(b, sizeof(b), "%d", sda);
	putg(c, c->samplenum, c->samplenum + c->bitwidth, ANN_BIT, TEXTS(b));
	if (c->num_bits == field_bits[c->state])
		handle_field(c);
}

/* parse_addresses(): plain or 0x-prefixed hex tokens; FALSE otherwise. */
static gboolean parse_addresses(struct i3c *c, const char *text)
{
	gchar *copy = g_strdup(text), **toks;
	gboolean ok = TRUE;
	int i;

	g_strdelimit(copy, ",", ' ');
	toks = g_strsplit_set(copy, " \t\n\r\v\f", 0);
	for (i = 0; toks[i]; i++) {
		const char *t = toks[i];
		guint64 v;
		if (!*t)
			continue;
		if (t[0] == '0' && (t[1] == 'x' || t[1] == 'X') && t[2])
			t += 2;
		if (strspn(t, "0123456789abcdefABCDEF") != strlen(t)) {
			ok = FALSE; /* Python's int() rules: leave to pd.py */
			break;
		}
		if (strlen(t) > 8) {
			ok = FALSE;
			break;
		}
		v = g_ascii_strtoull(t, NULL, 16);
		if (v < 128)
			c->legacy[v] = TRUE;
	}
	g_strfreev(toks);
	g_free(copy);
	return ok;
}

static int i3c_decode(struct srd_decoder_inst *di)
{
	static const struct srd_native_cond start_cond = { 2, {
		{ SRD_TERM_HIGH, CH_SCL, 0 }, { SRD_TERM_FALLING_EDGE, CH_SDA, 0 } } };
	static const struct srd_native_cond bit_conds[3] = {
		{ 1, { { SRD_TERM_RISING_EDGE, CH_SCL, 0 } } },
		{ 2, { { SRD_TERM_HIGH, CH_SCL, 0 }, { SRD_TERM_FALLING_EDGE, CH_SDA, 0 } } },
		{ 2, { { SRD_TERM_HIGH, CH_SCL, 0 }, { SRD_TERM_RISING_EDGE, CH_SDA, 0 } } },
	};
	static const struct srd_native_cond hdr_conds[2] = {
		{ 2, { { SRD_TERM_LOW, CH_SCL, 0 }, { SRD_TERM_FALLING_EDGE, CH_SDA, 0 } } },
		{ 1, { { SRD_TERM_EITHER_EDGE, CH_SCL, 0 } } },
	};
	struct srd_native_wait_result res;
	struct i3c c;
	PyGILState_STATE gs;
	char *addrs;
	int ret = SRD_OK;

	if (di->dec_num_channels != 2)
		return SRD_NATIVE_FALLBACK;

	memset(&c, 0, sizeof(c));
	c.di = di;
	c.state = ST_IDLE;
	c.ccc = -1;

	gs = PyGILState_Ensure();
	addrs = srd_native_option_str(di, "i2c_addresses");
	if (!addrs || !parse_addresses(&c, addrs) ||
			srd_native_output_init(di, &c.out_python, "out_python") != SRD_OK ||
			srd_native_output_init(di, &c.out_ann, "out_ann") != SRD_OK)
		ret = SRD_NATIVE_FALLBACK;
	else
		c.want_python = srd_native_python_wanted(di, &c.out_python);
	PyGILState_Release(gs);
	g_free(addrs);
	if (ret != SRD_OK)
		return ret;

	while (1) {
		if (c.state == ST_IDLE) {
			if (srd_native_wait(di, &start_cond, 1, &res) != SRD_OK)
				break;
			c.samplenum = (int64_t)res.samplenum;
			handle_start(&c, FALSE);
		} else if (c.state == ST_HDR) {
			if (srd_native_wait(di, hdr_conds, 2, &res) != SRD_OK)
				break;
			c.samplenum = (int64_t)res.samplenum;
			if (res.matched & 2) {
				c.hdr_count = 0;
				continue;
			}
			if (++c.hdr_count < 4)
				continue;
			putp(&c, c.hdr_ss, c.samplenum, "HDR EXIT", -1);
			putg(&c, c.hdr_ss, c.samplenum, ANN_HDR,
				TEXTS("HDR exit pattern", "HDR exit", "X"));
			c.num_bits = 0;
			c.have_last_rise = FALSE;
			c.state = ST_WAIT;
		} else {
			if (srd_native_wait(di, bit_conds, 3, &res) != SRD_OK)
				break;
			c.samplenum = (int64_t)res.samplenum;
			if (res.matched & 1)
				handle_bit(&c, res.pins[CH_SDA]);
			else if (res.matched & 2)
				handle_start(&c, TRUE);
			else if (res.matched & 4)
				handle_stop(&c);
		}
	}

	return SRD_OK;
}

SRD_PRIV const struct srd_native_decoder srd_native_i3c = {
	.id = "i3c",
	.decode = i3c_decode,
};

/** @endcond */
