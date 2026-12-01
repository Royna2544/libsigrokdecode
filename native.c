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
 * Native (C) implementations of the decode() method of protocol decoders.
 *
 * The decoder itself is still loaded from its Python module: its
 * descriptor (channels, options, annotation classes, rows) and its
 * start(), metadata() and reset() methods stay in Python, so frontends see
 * no difference. Only the per-sample decode() loop runs in C, on the
 * instance's worker thread and without the GIL. Output that goes to
 * frontends (annotations, binary, meta) is passed to the callbacks
 * directly; Python objects are only built for stacked decoders.
 *
 * Set the environment variable SRD_NATIVE_DECODERS=0 to run the Python
 * decode() methods instead (e.g. to compare outputs).
 */

#include <config.h>
#include "libsigrokdecode-internal.h" /* First, so we avoid a _POSIX_C_SOURCE warning. */
#include "libsigrokdecode.h"
#include <string.h>

/** @cond PRIVATE */

static const struct srd_native_decoder *native_decoders[] = {
	&srd_native_spi,
	NULL,
};

SRD_PRIV const struct srd_native_decoder *srd_native_find(
		const struct srd_decoder *dec)
{
	const char *env;
	int i;

	if (!dec || !dec->id)
		return NULL;
	env = g_getenv("SRD_NATIVE_DECODERS");
	if (env && strcmp(env, "0") == 0)
		return NULL;
	for (i = 0; native_decoders[i]; i++)
		if (strcmp(native_decoders[i]->id, dec->id) == 0)
			return native_decoders[i];
	return NULL;
}

/*
 * Chunk handshake with srd_inst_decode() and srd_inst_send_eof(), the same
 * as Decoder.wait() does it (see type_decoder.c).
 */
SRD_PRIV gboolean srd_native_chunk_get(struct srd_decoder_inst *di,
		struct srd_native_chunk *chunk)
{
	g_mutex_lock(&di->data_mutex);
	while (!di->got_new_samples && !di->want_wait_terminate)
		g_cond_wait(&di->got_new_samples_cond, &di->data_mutex);

	if (di->want_wait_terminate) {
		/* EOF or termination request: nothing to process. */
		di->got_new_samples = FALSE;
		di->handled_all_samples = TRUE;
		di->abs_start_samplenum = 0;
		di->abs_end_samplenum = 0;
		di->inbuf = NULL;
		di->inbuflen = 0;
		g_cond_signal(&di->handled_all_samples_cond);
		g_mutex_unlock(&di->data_mutex);
		return FALSE;
	}

	/*
	 * The caller of srd_inst_decode() keeps the buffer until we report
	 * it handled, so it can be read without holding the mutex.
	 */
	chunk->inbuf = di->inbuf;
	chunk->start = di->abs_start_samplenum;
	chunk->end = di->abs_end_samplenum;
	chunk->unitsize = di->data_unitsize;
	g_mutex_unlock(&di->data_mutex);

	return TRUE;
}

SRD_PRIV void srd_native_chunk_done(struct srd_decoder_inst *di)
{
	g_mutex_lock(&di->data_mutex);
	di->abs_cur_samplenum = di->abs_end_samplenum;
	di->got_new_samples = FALSE;
	di->handled_all_samples = TRUE;
	di->abs_start_samplenum = 0;
	di->abs_end_samplenum = 0;
	di->inbuf = NULL;
	di->inbuflen = 0;
	g_cond_signal(&di->handled_all_samples_cond);
	g_mutex_unlock(&di->data_mutex);
}

SRD_PRIV gboolean srd_native_terminating(struct srd_decoder_inst *di)
{
	gboolean term;

	g_mutex_lock(&di->data_mutex);
	term = di->want_wait_terminate;
	g_mutex_unlock(&di->data_mutex);

	return term;
}

/* Output helpers. */

SRD_PRIV int srd_native_output_init(struct srd_decoder_inst *di,
		struct srd_native_output *out, const char *attr)
{
	PyGILState_STATE gstate;
	PyObject *py_id;
	long id;

	memset(out, 0, sizeof(*out));
	gstate = PyGILState_Ensure();
	py_id = PyObject_GetAttrString(di->py_inst, attr);
	id = py_id ? PyLong_AsLong(py_id) : -1;
	Py_XDECREF(py_id);
	PyErr_Clear();
	PyGILState_Release(gstate);

	if (id < 0 || !(out->pdo = g_slist_nth_data(di->pd_output, id))) {
		srd_err("%s: native decode: output '%s' was not registered.",
			di->inst_id, attr);
		return SRD_ERR;
	}
	out->cb = srd_pd_output_callback_find(di->sess, out->pdo->output_type);

	return SRD_OK;
}

SRD_PRIV void srd_native_put_ann(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int ann_class, const char *text)
{
	struct srd_proto_data pdata;
	struct srd_proto_data_annotation pda;
	char *texts[2];

	if (!out->cb)
		return;
	texts[0] = (char *)text;
	texts[1] = NULL;
	pda.ann_class = ann_class;
	pda.ann_text = texts;
	pdata.start_sample = ss;
	pdata.end_sample = es;
	pdata.pdo = out->pdo;
	pdata.data = &pda;
	out->cb->cb(&pdata, out->cb->cb_data);
}

SRD_PRIV void srd_native_put_binary(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int bin_class,
		const uint8_t *data, uint64_t size)
{
	struct srd_proto_data pdata;
	struct srd_proto_data_binary pdb;

	if (!out->cb)
		return;
	pdb.bin_class = bin_class;
	pdb.size = size;
	pdb.data = data;
	pdata.start_sample = ss;
	pdata.end_sample = es;
	pdata.pdo = out->pdo;
	pdata.data = &pdb;
	out->cb->cb(&pdata, out->cb->cb_data);
}

SRD_PRIV void srd_native_put_meta_int(const struct srd_native_output *out,
		uint64_t ss, uint64_t es, int64_t value)
{
	struct srd_proto_data pdata;
	GVariant *gvar;

	if (!out->cb)
		return;
	gvar = g_variant_ref_sink(g_variant_new_int64(value));
	pdata.start_sample = ss;
	pdata.end_sample = es;
	pdata.pdo = out->pdo;
	pdata.data = gvar;
	out->cb->cb(&pdata, out->cb->cb_data);
	g_variant_unref(gvar);
}

SRD_PRIV gboolean srd_native_python_wanted(const struct srd_decoder_inst *di,
		const struct srd_native_output *out)
{
	return di->next_di != NULL || out->cb != NULL;
}

/* Takes the reference to py_data. Must be called with the GIL held. */
SRD_PRIV void srd_native_put_python(struct srd_decoder_inst *di,
		const struct srd_native_output *out,
		uint64_t ss, uint64_t es, PyObject *py_data)
{
	struct srd_proto_data pdata;
	struct srd_decoder_inst *next_di;
	PyObject *py_res;
	GSList *l;

	if (!py_data) {
		srd_exception_catch("%s: native decode: building Python output",
			di->inst_id);
		return;
	}
	for (l = di->next_di; l; l = l->next) {
		next_di = l->data;
		py_res = PyObject_CallMethod(next_di->py_inst, "decode",
			"KKO", (unsigned long long)ss, (unsigned long long)es,
			py_data);
		if (!py_res)
			srd_exception_catch("Calling %s decode() failed",
				next_di->inst_id);
		Py_XDECREF(py_res);
	}
	if (out->cb) {
		pdata.start_sample = ss;
		pdata.end_sample = es;
		pdata.pdo = out->pdo;
		pdata.data = py_data;
		out->cb->cb(&pdata, out->cb->cb_data);
	}
	Py_DECREF(py_data);
}

/* Option and attribute access, at decode start. GIL must be held. */

SRD_PRIV int srd_native_option_int(struct srd_decoder_inst *di,
		const char *name, int64_t *value)
{
	PyObject *py_opts, *py_val;
	int ret = SRD_ERR;

	py_opts = PyObject_GetAttrString(di->py_inst, "options");
	if (py_opts && PyDict_Check(py_opts)) {
		py_val = PyDict_GetItemString(py_opts, name); /* Borrowed. */
		if (py_val && PyLong_Check(py_val)) {
			*value = PyLong_AsLongLong(py_val);
			ret = PyErr_Occurred() ? SRD_ERR : SRD_OK;
		}
	}
	Py_XDECREF(py_opts);
	PyErr_Clear();

	return ret;
}

/* Returns a newly allocated string, or NULL. */
SRD_PRIV char *srd_native_option_str(struct srd_decoder_inst *di,
		const char *name)
{
	PyObject *py_opts, *py_val;
	char *str = NULL;

	py_opts = PyObject_GetAttrString(di->py_inst, "options");
	if (py_opts && PyDict_Check(py_opts)) {
		py_val = PyDict_GetItemString(py_opts, name); /* Borrowed. */
		if (py_val && PyUnicode_Check(py_val))
			py_str_as_str(py_val, &str);
	}
	Py_XDECREF(py_opts);
	PyErr_Clear();

	return str;
}

/* Value of an integer attribute of the instance, 0 when unset or None. */
SRD_PRIV uint64_t srd_native_attr_u64(struct srd_decoder_inst *di,
		const char *name)
{
	PyObject *py_val;
	uint64_t value = 0;

	py_val = PyObject_GetAttrString(di->py_inst, name);
	if (py_val && PyLong_Check(py_val))
		value = PyLong_AsUnsignedLongLong(py_val);
	Py_XDECREF(py_val);
	PyErr_Clear();

	return value;
}

/** @endcond */
