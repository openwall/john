/*
 * This file is part of John the Ripper password cracker,
 *
 * OpenVMS Purdy ($V$) OpenCL format added by Giuseppe Marco Randazzo
 * <gmrandazzo@gmail.com> in 2026, no rights reserved.
 *
 * GPU port of vms_fmt_plug.c (which see for the CPU implementation and
 * history). The device code lives in run/opencl/vms_kernel.cl and was
 * validated bit-exact against the unmodified uaf_hash.c reference via a
 * standalone harness (3 published vectors + random fuzzing, all three
 * algorithm variants) before being wired into this format.
 *
 * This file is hereby released to the general public under the following
 * terms: Redistribution and use in source and binary forms, with or without
 * modification, are permitted.
 */
#ifdef HAVE_OPENCL

#if !AC_BUILT
#if __GNUC__ && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define ARCH_LITTLE_ENDIAN 1
#endif
#endif
#include "arch.h"
#if ARCH_LITTLE_ENDIAN

#if FMT_EXTERNS_H
extern struct fmt_main fmt_opencl_VMS;
#elif FMT_REGISTERS_H
john_register_one(&fmt_opencl_VMS);
#else

#include <stdint.h>
#include <string.h>

#include "arch.h"
#include "formats.h"
#include "common.h"
#include "misc.h"
#include "vms_std.h"
#include "opencl_common.h"
#include "options.h"

#ifdef VMS
#include <ssdef.h>
#define UAIsM_PWDMIX UAI$M_PWDMIX
#else
#define UAIsM_PWDMIX 0x2000000
#endif

#define FORMAT_LABEL		"vms-opencl"
#define FORMAT_NAME		"OpenVMS Purdy"
#define KERNEL_NAME		"vms_crypt"

#define ALGORITHM_NAME		"Purdy OpenCL"

#define BENCHMARK_COMMENT	""
#define BENCHMARK_LENGTH	7

#define PLAINTEXT_LENGTH	32

#define BINARY_SIZE		8
#define BINARY_ALIGN		8
#define SALT_SIZE		sizeof(struct uaf_hash_info)
#define SALT_ALIGN		sizeof(uaf_qword)

#define MIN_KEYS_PER_CRYPT	1 /* These will change in init() */
#define MAX_KEYS_PER_CRYPT	1

#define STEP			0
#define SEED			1024

/* candidate record: password bytes + length, mirrors vms_pw_t in the kernel */
typedef struct {
	unsigned char v[PLAINTEXT_LENGTH];
	unsigned char length;
} vms_pw;

/* per-salt parameters, packed for by-value kernel arguments */
typedef struct {
	unsigned short salt;
	unsigned char alg;
	unsigned char pwdmix;
	unsigned char unlen;
	unsigned char uname[16];
} vms_salt;

static const char *warn[] = {
	"pass xfer: ", ", crypt: ", ", result xfer: "
};

// This file contains auto-tuning routine(s). Has to be included after formats definitions.
#include "opencl_autotune.h"

/* ------- Helper functions ------- */
static size_t get_task_max_work_group_size()
{
	return autotune_get_task_max_work_group_size(FALSE, 0, crypt_kernel);
}

static vms_pw *inbuffer;	/* plaintext candidates */
static uint64_t *outbuffer;	/* calculated hashes */
static vms_salt cur_salt;	/* current salt, packed */
static uint64_t cur_uname[2];	/* current username, packed little-endian */
static int new_keys;
static int initialized;
static struct fmt_main *self;

// OpenCL variables:
static cl_mem mem_in;
static cl_mem pinned_in;
static cl_mem mem_out;
static cl_mem pinned_out;

#define insize (sizeof(vms_pw) * global_work_size)
#define outsize (sizeof(uint64_t) * global_work_size)

static struct fmt_tests tests[] = {
/*
 * The following two test vectors: "USER" and "service" are case-insensitive
 */
	{"$V$9AYXUd5LfDy-aj48Vj54P-----", "USER"},
	{"$V$p1UQjRZKulr-Z25g5lJ-------", "service"},
/*
 * The following one test vector: "President#44" is case-sensitive
 */
	{"$V$S44zI913bBx-UJrcFSC------D", "President#44"},
/*
 * The three vectors above all happen to use algorithm 3 ("Hickory"); the
 * two below cover algorithm 1 ("Purdy") and algorithm 2 ("Purdy_V"), the
 * other two variants this format accepts, so --test exercises all three
 * on the GPU path and not just the one the inherited CPU vectors use.
 */
	{"$V$JgJ9fAu0mH4-RTPHvhL-------", "fred"},
	{"$V$DnNRfRq4CQk-jX6rN---------", "wilma"},
	{NULL}
};

static void release_clobj(void);

static void create_clobj(size_t gws, struct fmt_main *self)
{
	release_clobj();

	pinned_in = clCreateBuffer(context[gpu_id], CL_MEM_READ_ONLY | CL_MEM_ALLOC_HOST_PTR, insize, NULL, &ret_code);
	HANDLE_CLERROR(ret_code, "Error while allocating pinned memory for passwords");
	mem_in = clCreateBuffer(context[gpu_id], CL_MEM_READ_ONLY, insize, NULL, &ret_code);
	HANDLE_CLERROR(ret_code, "Error while allocating GPU memory for passwords");
	inbuffer = clEnqueueMapBuffer(queue[gpu_id], pinned_in, CL_TRUE, CL_MAP_READ | CL_MAP_WRITE, 0, insize, 0, NULL, NULL, &ret_code);
	HANDLE_CLERROR(ret_code, "Error mapping password buffer");

	pinned_out = clCreateBuffer(context[gpu_id], CL_MEM_WRITE_ONLY | CL_MEM_ALLOC_HOST_PTR, outsize, NULL, &ret_code);
	HANDLE_CLERROR(ret_code, "Error while allocating pinned memory for hashes");
	mem_out = clCreateBuffer(context[gpu_id], CL_MEM_WRITE_ONLY, outsize, NULL, &ret_code);
	HANDLE_CLERROR(ret_code, "Error while allocating GPU memory for hashes");
	outbuffer = clEnqueueMapBuffer(queue[gpu_id], pinned_out, CL_TRUE, CL_MAP_READ | CL_MAP_WRITE, 0, outsize, 0, NULL, NULL, &ret_code);
	HANDLE_CLERROR(ret_code, "Error mapping results buffer");

	HANDLE_CLERROR(clSetKernelArg(crypt_kernel, 0, sizeof(mem_in), &mem_in), "Error while setting mem_in kernel argument");
	HANDLE_CLERROR(clSetKernelArg(crypt_kernel, 1, sizeof(mem_out), &mem_out), "Error while setting mem_out kernel argument");

	memset(inbuffer, 0, insize);
}

static void release_clobj(void)
{
	if (mem_out) {
		HANDLE_CLERROR(clEnqueueUnmapMemObject(queue[gpu_id], pinned_in, inbuffer, 0, NULL, NULL), "Error Unmapping inbuffer");
		HANDLE_CLERROR(clEnqueueUnmapMemObject(queue[gpu_id], pinned_out, outbuffer, 0, NULL, NULL), "Error Unmapping outbuffer");
		HANDLE_CLERROR(clFinish(queue[gpu_id]), "Error releasing memory mappings");

		HANDLE_CLERROR(clReleaseMemObject(pinned_in), "Release pinned_in");
		HANDLE_CLERROR(clReleaseMemObject(mem_in), "Release mem_in");
		HANDLE_CLERROR(clReleaseMemObject(pinned_out), "Release pinned_out");
		HANDLE_CLERROR(clReleaseMemObject(mem_out), "Release mem_out");

		mem_out = NULL;
	}
}

static void done(void)
{
	if (program[gpu_id]) {
		release_clobj();

		HANDLE_CLERROR(clReleaseKernel(crypt_kernel), "Release kernel");
		HANDLE_CLERROR(clReleaseProgram(program[gpu_id]), "Release Program");

		program[gpu_id] = NULL;
	}
}

/*
 * See if signature of ciphertext (from passwd file) matches the hack
 * produced by the uaf_encode routine (starts with $V$). Mirrors the CPU
 * format's valid().
 */
static int valid(char *ciphertext, struct fmt_main *self)
{
	struct uaf_hash_info pwd;

	/*
	 * The loader probes valid() before init() runs, and uaf_hash_decode
	 * needs uaf_init() statics - same lazy pattern as the CPU format.
	 */
	if (!initialized) {
		uaf_init();
		initialized = 1;
	}

	if (strncmp(ciphertext, "$V$", 3))
		return 0;

	if (strlen(ciphertext) < (UAF_ENCODE_SIZE - 1))
		return 0;

	if (!uaf_hash_decode(ciphertext, &pwd))
		return 0;

	if (pwd.alg < 1 || pwd.alg > 3)
		return 0;

	return 1;
}

static void *get_binary(char *ciphertext)
{
	static union {
		struct uaf_hash_info pwd;
		unsigned char b[64];
	} out;

	uaf_hash_decode(ciphertext, &out.pwd);

	return out.b;
}

static void *get_salt(char *ciphertext)
{
	static struct uaf_hash_info pwd;

	memset(&pwd, 0, sizeof(pwd));
	uaf_hash_decode(ciphertext, &pwd);

	return (void *)&pwd;
}

static void set_salt(void *salt)
{
	struct uaf_hash_info *info = salt;
	unsigned char uname[16];
	int i;
	int unlen;

	memset(&cur_salt, 0, sizeof(cur_salt));
	cur_salt.salt = info->salt;
	cur_salt.alg = info->alg;
	cur_salt.pwdmix = (info->flags & UAIsM_PWDMIX) != 0;

	/*
	 * Purdy_V/Purdy_S ignore trailing blanks in the username; the kernel
	 * receives the stripped length (alg 1 blank-pads to 12 in-kernel).
	 */
	memset(uname, 0, sizeof(uname));
	/* info->username.s is always NUL-terminated by uaf_hash_decode; strnlen
	 * bounds the scan to its own size as a second line of defense. */
	unlen = strnlen(info->username.s, sizeof(info->username.s));
	if (unlen > (int)sizeof(uname))
		unlen = sizeof(uname);
	for (i = 0; i < unlen; i++)
		uname[i] = info->username.s[i];
	if (info->alg != 1)
		while (unlen > 0 && uname[unlen - 1] == ' ')
			unlen--;
	cur_salt.unlen = unlen;
	memcpy(cur_salt.uname, uname, sizeof(cur_salt.uname));
	memcpy(cur_uname, uname, sizeof(cur_uname));
}

static void set_key(char *key, int index)
{
	/* The loader always NUL-terminates candidate keys; strnlen bounds the
	 * scan itself to PLAINTEXT_LENGTH rather than truncating after an
	 * unbounded strlen. */
	uint32_t len = strnlen(key, PLAINTEXT_LENGTH);
	inbuffer[index].length = len;
	memcpy(inbuffer[index].v, key, len);
	new_keys = 1;
}

static char *get_key(int index)
{
	static char ret[PLAINTEXT_LENGTH + 1];

	memcpy(ret, inbuffer[index].v, PLAINTEXT_LENGTH);
	ret[inbuffer[index].length] = '\0';
	return ret;
}

static void init(struct fmt_main *_self)
{
	self = _self;
	if (!initialized) {
		uaf_init();
		initialized = 1;
	}
	opencl_prepare_dev(gpu_id);
}

static void reset(struct db_main *db)
{
	if (!program[gpu_id]) {
		opencl_init("$JOHN/opencl/vms_kernel.cl", gpu_id, NULL);

		crypt_kernel = clCreateKernel(program[gpu_id], KERNEL_NAME, &ret_code);
		HANDLE_CLERROR(ret_code, "Error while creating kernel");
	}

	// Initialize openCL tuning (library) for this format.
	opencl_init_auto_setup(SEED, 0, NULL, warn, 1, self,
	                       create_clobj, release_clobj,
	                       sizeof(vms_pw), 0, db);

	// Auto tune execution from shared/included code.
	autotune_run(self, 1, 0, 200);
}

static int crypt_all(int *pcount, struct db_salt *salt)
{
	const int count = *pcount;
	size_t *lws = local_work_size ? &local_work_size : NULL;
	uint64_t sfi;

	global_work_size = GET_NEXT_MULTIPLE(count, local_work_size);

	/* salt, algorithm, pwdmix and username length as one by-value arg */
	sfi = (uint64_t)cur_salt.salt |
	      ((uint64_t)cur_salt.alg << 16) |
	      ((uint64_t)cur_salt.pwdmix << 24) |
	      ((uint64_t)cur_salt.unlen << 32);
	HANDLE_CLERROR(clSetKernelArg(crypt_kernel, 2, sizeof(sfi), &sfi),
	               "Error while setting salt kernel argument");
	HANDLE_CLERROR(clSetKernelArg(crypt_kernel, 3, sizeof(cur_uname[0]), &cur_uname[0]),
	               "Error while setting uname_lo kernel argument");
	HANDLE_CLERROR(clSetKernelArg(crypt_kernel, 4, sizeof(cur_uname[1]), &cur_uname[1]),
	               "Error while setting uname_hi kernel argument");

	// Copy data to GPU memory
	if (new_keys) {
		WAIT_INIT(global_work_size)
		BENCH_CLERROR(clEnqueueWriteBuffer(queue[gpu_id], mem_in, CL_FALSE,
			0, insize, inbuffer, 0, NULL, multi_profilingEvent[0]),
			"Copy memin");
		BENCH_CLERROR(clFlush(queue[gpu_id]), "clFlush error");
		WAIT_SLEEP
		BENCH_CLERROR(clFinish(queue[gpu_id]), "clFinish error");
		WAIT_UPDATE
		WAIT_DONE
	}

	// Run kernel
	BENCH_CLERROR(clEnqueueNDRangeKernel(queue[gpu_id], crypt_kernel, 1,
		NULL, &global_work_size, lws, 0, NULL, multi_profilingEvent[1]),
		"Set ND range");

	// Read results
	BENCH_CLERROR(clEnqueueReadBuffer(queue[gpu_id], mem_out, CL_FALSE,
		0, outsize, outbuffer, 0, NULL, multi_profilingEvent[2]),
		"Copy data back");

	// Await completion of kernel + result transfer
	WAIT_INIT(global_work_size)
	BENCH_CLERROR(clFlush(queue[gpu_id]), "clFlush error");
	WAIT_SLEEP
	BENCH_CLERROR(clFinish(queue[gpu_id]), "clFinish error");
	WAIT_UPDATE
	WAIT_DONE

	new_keys = 0;
	return count;
}

static int get_hash_0(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_0;
}

static int get_hash_1(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_1;
}

static int get_hash_2(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_2;
}

static int get_hash_3(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_3;
}

static int get_hash_4(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_4;
}

static int get_hash_5(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_5;
}

static int get_hash_6(int index)
{
	return ((uint32_t *)&outbuffer[index])[0] & PH_MASK_6;
}

static int cmp_all(void *binary, int count)
{
	uint32_t b = ((uint32_t *)binary)[0];

	for (uint32_t i = 0; i < count; i++)
		if (b == ((uint32_t *)&outbuffer[i])[0])
			return 1;
	return 0;
}

static int cmp_one(void *binary, int index)
{
	return !memcmp(binary, &outbuffer[index], BINARY_SIZE);
}

static int cmp_exact(char *source, int index)
{
	/* cmp_one already gives an exact 64-bit match (BINARY_SIZE); no further
	 * check is possible or needed. source/index are required by the fixed
	 * fmt_main cmp_exact signature but unused here. */
	(void)source;
	(void)index;
	return 1;
}

struct fmt_main fmt_opencl_VMS = {
	{
		FORMAT_LABEL,
		FORMAT_NAME,
		ALGORITHM_NAME,
		BENCHMARK_COMMENT,
		BENCHMARK_LENGTH,
		0,
		PLAINTEXT_LENGTH,
		BINARY_SIZE,
		BINARY_ALIGN,
		SALT_SIZE,
		SALT_ALIGN,
		MIN_KEYS_PER_CRYPT,
		MAX_KEYS_PER_CRYPT,
/*
 * This format supports both case-sensitive and case-insensitive passwords,
 * so this format should set FMT_CASE (same as the CPU format)
 */
		FMT_CASE | FMT_8_BIT,
		{ NULL },
		{ "$V$" },
		tests
	}, {
		init,
		done,
		reset,
		fmt_default_prepare,
		valid,
		fmt_default_split,
		get_binary,
		get_salt,
		{ NULL },
		fmt_default_source,
		{
			fmt_default_binary_hash_0,
			fmt_default_binary_hash_1,
			fmt_default_binary_hash_2,
			fmt_default_binary_hash_3,
			fmt_default_binary_hash_4,
			fmt_default_binary_hash_5,
			fmt_default_binary_hash_6
		},
		fmt_default_salt_hash,
		NULL,
		set_salt,
		set_key,
		get_key,
		fmt_default_clear_keys,
		crypt_all,
		{
			get_hash_0,
			get_hash_1,
			get_hash_2,
			get_hash_3,
			get_hash_4,
			get_hash_5,
			get_hash_6
		},
		cmp_all,
		cmp_one,
		cmp_exact
	}
};

#endif /* plugin stanza */

#endif /* ARCH_LITTLE_ENDIAN */

#endif /* HAVE_OPENCL */
