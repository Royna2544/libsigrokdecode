/*
 * This file is part of the libsigrokdecode project.
 *
 * Copyright (C) 2011 Uwe Hermann <uwe@hermann-uwe.de>
 * Copyright (C) 2012 Bert Vermeulen <bert@biot.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#ifndef LIBSIGROKDECODE_LIBSIGROKDECODE_INTERNAL_H
#define LIBSIGROKDECODE_LIBSIGROKDECODE_INTERNAL_H

/* Use the stable ABI subset as per PEP 384. */
#define Py_LIMITED_API 0x03020000

#include <Python.h> /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"

/*
 * Static definition of tables ending with an all-zero sentinel entry
 * may raise warnings when compiling with -Wmissing-field-initializers.
 * GCC suppresses the warning only with { 0 }, clang wants { } instead.
 */
#ifdef __clang__
#  define ALL_ZERO { }
#else
#  define ALL_ZERO { 0 }
#endif

enum {
	SRD_TERM_ALWAYS_FALSE,
	SRD_TERM_HIGH,
	SRD_TERM_LOW,
	SRD_TERM_RISING_EDGE,
	SRD_TERM_FALLING_EDGE,
	SRD_TERM_EITHER_EDGE,
	SRD_TERM_NO_EDGE,
	SRD_TERM_SKIP,
};

struct srd_term {
	int type;
	int channel;
	uint64_t num_samples_to_skip;
	uint64_t num_samples_already_skipped;
};

/* Custom Python types: */

typedef struct {
	PyObject_HEAD
	struct srd_decoder_inst *di;
	uint64_t abs_start_samplenum;
	unsigned int itercnt;
	uint8_t *inbuf;
	uint64_t inbuflen;
	PyObject *sample;
} srd_logic;

struct srd_session {
	int session_id;

	/* List of decoder instances. */
	GSList *di_list;

	/* List of frontend callbacks to receive decoder output. */
	GSList *callbacks;

	/* EOF must finish before reset or destruction can join/free its workers. */
	GMutex eof_mutex;
};

/* srd.c */
SRD_PRIV int srd_decoder_searchpath_add(const char *path);

/* session.c */
SRD_PRIV struct srd_pd_callback *srd_pd_output_callback_find(struct srd_session *sess,
		int output_type);

/* instance.c */
SRD_PRIV int srd_inst_start(struct srd_decoder_inst *di);
SRD_PRIV void match_array_free(struct srd_decoder_inst *di);
SRD_PRIV void condition_list_free(struct srd_decoder_inst *di);
SRD_PRIV int srd_inst_decode(struct srd_decoder_inst *di,
		uint64_t abs_start_samplenum, uint64_t abs_end_samplenum,
		const uint8_t *inbuf, uint64_t inbuflen, uint64_t unitsize);
SRD_PRIV int process_samples_until_condition_match(struct srd_decoder_inst *di, gboolean *found_match);
SRD_PRIV int srd_inst_flush(struct srd_decoder_inst *di);
SRD_PRIV int srd_inst_send_eof(struct srd_decoder_inst *di);
SRD_PRIV int srd_inst_terminate_reset(struct srd_decoder_inst *di);
SRD_PRIV void srd_inst_free(struct srd_decoder_inst *di);
SRD_PRIV void srd_inst_free_all(struct srd_session *sess);

/* log.c */
#if defined(G_OS_WIN32) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 4))
/*
 * On MinGW, we need to specify the gnu_printf format flavor or GCC
 * will assume non-standard Microsoft printf syntax.
 */
SRD_PRIV int srd_log(int loglevel, const char *format, ...)
		__attribute__((__format__ (__gnu_printf__, 2, 3)));
#else
SRD_PRIV int srd_log(int loglevel, const char *format, ...) G_GNUC_PRINTF(2, 3);
#endif

#define srd_spew(...)	srd_log(SRD_LOG_SPEW, __VA_ARGS__)
#define srd_dbg(...)	srd_log(SRD_LOG_DBG,  __VA_ARGS__)
#define srd_info(...)	srd_log(SRD_LOG_INFO, __VA_ARGS__)
#define srd_warn(...)	srd_log(SRD_LOG_WARN, __VA_ARGS__)
#define srd_err(...)	srd_log(SRD_LOG_ERR,  __VA_ARGS__)

/* decoder.c */
SRD_PRIV long srd_decoder_apiver(const struct srd_decoder *d);

/* type_decoder.c */
SRD_PRIV PyObject *srd_Decoder_type_new(void);
SRD_PRIV const char *output_type_name(unsigned int idx);

/* type_logic.c */
SRD_PRIV PyObject *srd_logic_type_new(void);

/* module_sigrokdecode.c */
PyMODINIT_FUNC PyInit_sigrokdecode(void);

/* util.c */
SRD_PRIV PyObject *py_import_by_name(const char *name);
SRD_PRIV int py_attr_as_str(PyObject *py_obj, const char *attr, char **outstr);
SRD_PRIV int py_attr_as_strlist(PyObject *py_obj, const char *attr, GSList **outstrlist);
SRD_PRIV int py_dictitem_as_str(PyObject *py_obj, const char *key, char **outstr);
SRD_PRIV int py_listitem_as_str(PyObject *py_obj, Py_ssize_t idx, char **outstr);
SRD_PRIV int py_pydictitem_as_str(PyObject *py_obj, PyObject *py_key, char **outstr);
SRD_PRIV int py_pydictitem_as_long(PyObject *py_obj, PyObject *py_key, int64_t *out);
SRD_PRIV int py_str_as_str(PyObject *py_str, char **outstr);
SRD_PRIV int py_strseq_to_char(PyObject *py_strseq, char ***out_strv);
SRD_PRIV GVariant *py_obj_to_variant(PyObject *py_obj);

/* native.c */

/** Native decode() return value: use the Python decode() instead. */
#define SRD_NATIVE_FALLBACK 1

/** A native (C) implementation of a decoder's decode() method. */
struct srd_native_decoder {
	/** ID of the Python decoder whose decode() this replaces. */
	const char *id;
	/**
	 * Runs on the instance's worker thread, without the GIL, until EOF
	 * or termination. Returns SRD_OK, SRD_NATIVE_FALLBACK to run the Python
	 * decode() instead (unsupported options; before consuming samples),
	 * or another error.
	 */
	int (*decode)(struct srd_decoder_inst *di);
};

/** A chunk of samples, see srd_native_chunk_get(). */
struct srd_native_chunk {
	const uint8_t *inbuf;
	uint64_t start; /* Absolute sample number of inbuf[0]. */
	uint64_t end;   /* Absolute sample number after the last sample. */
	int unitsize;
};

/** An output registered by the decoder's start() method. */
struct srd_native_output {
	struct srd_pd_output *pdo;
	struct srd_pd_callback *cb; /* Frontend callback, or NULL. */
};

SRD_PRIV extern const struct srd_native_decoder srd_native_spi;
SRD_PRIV extern const struct srd_native_decoder srd_native_uart;
SRD_PRIV extern const struct srd_native_decoder srd_native_i2c;
SRD_PRIV extern const struct srd_native_decoder srd_native_jtag;
SRD_PRIV extern const struct srd_native_decoder srd_native_swd;
SRD_PRIV extern const struct srd_native_decoder srd_native_can;
SRD_PRIV extern const struct srd_native_decoder srd_native_parallel;
SRD_PRIV extern const struct srd_native_decoder srd_native_onewire_link;
SRD_PRIV extern const struct srd_native_decoder srd_native_mdio;
SRD_PRIV extern const struct srd_native_decoder srd_native_i2s;
SRD_PRIV extern const struct srd_native_decoder srd_native_spdif;
SRD_PRIV extern const struct srd_native_decoder srd_native_usb_signalling;
SRD_PRIV extern const struct srd_native_decoder srd_native_i3c;

SRD_PRIV const struct srd_native_decoder *srd_native_find(
		const struct srd_decoder *dec);
SRD_PRIV gboolean srd_native_chunk_get(struct srd_decoder_inst *di,
		struct srd_native_chunk *chunk);
SRD_PRIV void srd_native_chunk_done(struct srd_decoder_inst *di);
SRD_PRIV gboolean srd_native_terminating(struct srd_decoder_inst *di);
SRD_PRIV int srd_native_output_init(struct srd_decoder_inst *di,
		struct srd_native_output *out, const char *attr);
SRD_PRIV void srd_native_put_ann(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int ann_class, const char *text);
SRD_PRIV void srd_native_put_binary(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int bin_class,
		const uint8_t *data, uint64_t size);
SRD_PRIV void srd_native_put_meta_int(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int64_t value);
SRD_PRIV gboolean srd_native_python_wanted(const struct srd_decoder_inst *di,
		const struct srd_native_output *out);
SRD_PRIV void srd_native_put_python(struct srd_decoder_inst *di,
		const struct srd_native_output *out,
		uint64_t ss, uint64_t es, PyObject *py_data);
SRD_PRIV int srd_native_option_int(struct srd_decoder_inst *di,
		const char *name, int64_t *value);
SRD_PRIV char *srd_native_option_str(struct srd_decoder_inst *di,
		const char *name);
SRD_PRIV uint64_t srd_native_attr_u64(struct srd_decoder_inst *di,
		const char *name);
SRD_PRIV int srd_native_option_double(struct srd_decoder_inst *di,
		const char *name, double *value);
SRD_PRIV void srd_native_put_anns(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int ann_class, const char *const *texts);

/** One term of a native wait() condition, like one dict item in Python. */
struct srd_native_term {
	int type;        /* SRD_TERM_HIGH ... SRD_TERM_SKIP */
	int channel;     /* Decoder channel index (pin terms). */
	int64_t skip;    /* Samples to skip (SRD_TERM_SKIP); < 0 never matches. */
};

/** A native wait() condition: all terms must match (one dict in Python). */
#define SRD_NATIVE_MAX_TERMS 8
struct srd_native_cond {
	int num_terms;
	struct srd_native_term terms[SRD_NATIVE_MAX_TERMS];
};

#define SRD_NATIVE_MAX_CHANNELS 32

/** Result of srd_native_wait(), like self.samplenum and self.matched. */
struct srd_native_wait_result {
	uint64_t samplenum;
	uint32_t matched;  /* Bit i: condition i matched. */
	gboolean have_matched; /* FALSE where Python's self.matched is None. */
	/* Pin values per decoder channel: 0, 1, or 0xff (not connected). */
	uint8_t pins[SRD_NATIVE_MAX_CHANNELS];
};

/* srd_native_wait() return values besides SRD_OK. */
#define SRD_NATIVE_EOF 2 /* Python: EOFError from wait() */

SRD_PRIV int srd_native_wait(struct srd_decoder_inst *di,
		const struct srd_native_cond *conds, int num_conds,
		struct srd_native_wait_result *res);
SRD_PRIV gboolean srd_native_has_channel(const struct srd_decoder_inst *di,
		int channel);

/* exception.c */
#if defined(G_OS_WIN32) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 4))
/*
 * On MinGW, we need to specify the gnu_printf format flavor or GCC
 * will assume non-standard Microsoft printf syntax.
 */
SRD_PRIV void srd_exception_catch(const char *format, ...)
		__attribute__((__format__ (__gnu_printf__, 1, 2)));
#else
SRD_PRIV void srd_exception_catch(const char *format, ...) G_GNUC_PRINTF(1, 2);
#endif

#endif
