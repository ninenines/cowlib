/* See LICENSE for licensing information. */

#include <erl_nif.h>
#include <stdint.h>
#include <string.h>

/*
 * 256 KiB per timeslice keeps each normal-scheduler call well under 1 ms.
 * Must be a multiple of 4 so xor_range/5 stays aligned with the 4-byte key.
 */
#define SLICE_BYTES ((size_t) 262144)

typedef char slice_bytes_must_be_mult_of_4[(SLICE_BYTES % 4 == 0) ? 1 : -1];

typedef struct {
	size_t data_size;
	size_t offset;
	size_t acc_size;
	uint32_t key;
	ErlNifBinary out;
} Job;

static ErlNifResourceType *job_type;

static void
key_bytes(uint32_t key, unsigned char *k)
{
	k[0] = (unsigned char) (key >> 24);
	k[1] = (unsigned char) (key >> 16);
	k[2] = (unsigned char) (key >> 8);
	k[3] = (unsigned char) key;
}

static void
xor_range(unsigned char *d, const unsigned char *s,
		size_t from, size_t until, const unsigned char *k)
{
	size_t i = from;

	while (i + 16 <= until) {
		d[i] = s[i] ^ k[0];
		d[i + 1] = s[i + 1] ^ k[1];
		d[i + 2] = s[i + 2] ^ k[2];
		d[i + 3] = s[i + 3] ^ k[3];
		d[i + 4] = s[i + 4] ^ k[0];
		d[i + 5] = s[i + 5] ^ k[1];
		d[i + 6] = s[i + 6] ^ k[2];
		d[i + 7] = s[i + 7] ^ k[3];
		d[i + 8] = s[i + 8] ^ k[0];
		d[i + 9] = s[i + 9] ^ k[1];
		d[i + 10] = s[i + 10] ^ k[2];
		d[i + 11] = s[i + 11] ^ k[3];
		d[i + 12] = s[i + 12] ^ k[0];
		d[i + 13] = s[i + 13] ^ k[1];
		d[i + 14] = s[i + 14] ^ k[2];
		d[i + 15] = s[i + 15] ^ k[3];
		i += 16;
	}
	while (i < until) {
		d[i] = s[i] ^ k[i & 3];
		i++;
	}
}

static void
consume_slice(ErlNifEnv *env, size_t n)
{
	size_t p;

	if (n >= SLICE_BYTES) {
		(void) enif_consume_timeslice(env, 100);
		return;
	}
	p = (n * 100) / SLICE_BYTES;
	if (p >= 1)
		(void) enif_consume_timeslice(env, (int) p);
}

static void
job_dtor(ErlNifEnv *env, void *obj)
{
	Job *job = obj;

	(void) env;
	if (job->out.data != NULL)
		enif_release_binary(&job->out);
}

static int
load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info)
{
	(void) priv;
	(void) info;
	job_type = enif_open_resource_type(env, NULL, "cow_ws_mask",
			job_dtor, ERL_NIF_RT_CREATE, NULL);
	if (job_type == NULL)
		return -1;
	return 0;
}

static ERL_NIF_TERM
mask_one(ErlNifEnv *env, const ErlNifBinary *data,
		const ErlNifBinary *acc, uint32_t key)
{
	ErlNifBinary out;
	unsigned char k[4];

	if (data->size > SIZE_MAX - acc->size)
		return enif_make_badarg(env);
	if (!enif_alloc_binary(acc->size + data->size, &out))
		return enif_make_badarg(env);
	if (acc->size > 0)
		memcpy(out.data, acc->data, acc->size);
	key_bytes(key, k);
	xor_range(out.data + acc->size, data->data, 0, data->size, k);
	consume_slice(env, data->size);
	return enif_make_binary(env, &out);
}

static ERL_NIF_TERM
mask_cont(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
	Job *job;
	ErlNifBinary data;
	unsigned char k[4];
	size_t start, end, n;
	ERL_NIF_TERM term;

	(void) argc;
	if (!enif_get_resource(env, argv[0], job_type, (void **) &job) ||
			!enif_inspect_binary(env, argv[1], &data) ||
			data.size != job->data_size)
		return enif_make_badarg(env);
	start = job->offset;
	end = start + SLICE_BYTES;
	if (end > job->data_size)
		end = job->data_size;
	key_bytes(job->key, k);
	xor_range(job->out.data + job->acc_size, data.data, start, end, k);
	job->offset = end;
	n = end - start;
	if (job->offset < job->data_size) {
		(void) enif_consume_timeslice(env, 100);
		return enif_schedule_nif(env, "mask_cont", 0, mask_cont, 2, argv);
	}
	consume_slice(env, n);
	term = enif_make_binary(env, &job->out);
	job->out.data = NULL;
	job->out.size = 0;
	return term;
}

static ERL_NIF_TERM
mask_start(ErlNifEnv *env, ERL_NIF_TERM data_term,
		const ErlNifBinary *data, const ErlNifBinary *acc, uint32_t key)
{
	Job *job;
	ERL_NIF_TERM rterm, next[2];
	unsigned char k[4];

	if (data->size > SIZE_MAX - acc->size)
		return enif_make_badarg(env);
	job = enif_alloc_resource(job_type, sizeof(Job));
	if (job == NULL)
		return enif_make_badarg(env);
	memset(job, 0, sizeof(Job));
	if (!enif_alloc_binary(acc->size + data->size, &job->out)) {
		enif_release_resource(job);
		return enif_make_badarg(env);
	}
	if (acc->size > 0)
		memcpy(job->out.data, acc->data, acc->size);
	job->data_size = data->size;
	job->offset = SLICE_BYTES;
	job->acc_size = acc->size;
	job->key = key;
	key_bytes(key, k);
	xor_range(job->out.data + acc->size, data->data, 0, SLICE_BYTES, k);
	rterm = enif_make_resource(env, job);
	enif_release_resource(job);
	next[0] = rterm;
	next[1] = data_term;
	(void) enif_consume_timeslice(env, 100);
	return enif_schedule_nif(env, "mask_cont", 0, mask_cont, 2, next);
}

static ERL_NIF_TERM
mask(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
	ErlNifBinary data, acc;
	ErlNifUInt64 key64;
	uint32_t key;

	(void) argc;
	/*
	 * unmask/3 rotates the key with bsl, so the integer is wider than
	 * 32 bits. The Erlang clauses keep the low 32.
	 */
	if (!enif_inspect_binary(env, argv[0], &data) ||
			!enif_get_uint64(env, argv[1], &key64) ||
			!enif_inspect_binary(env, argv[2], &acc))
		return enif_make_badarg(env);
	key = (uint32_t) key64;
	if (data.size == 0)
		return argv[2];
	if (data.size <= SLICE_BYTES)
		return mask_one(env, &data, &acc, key);
	return mask_start(env, argv[0], &data, &acc, key);
}

static ErlNifFunc nif_funcs[] = {
	{"mask", 3, mask, 0}
};

ERL_NIF_INIT(cow_ws, nif_funcs, load, NULL, NULL, NULL)
