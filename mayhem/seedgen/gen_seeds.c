/* gen_seeds: writes the small LMDB seed files committed under mayhem/<target>/testsuite.
 *
 * Not part of the build; regenerate with
 *   cc -I libraries/liblmdb mayhem/seedgen/gen_seeds.c libraries/liblmdb/{mdb,midl}.c -pthread -o /tmp/gen
 *   /tmp/gen <outdir>
 *
 * Why small: the fuzzer does not get inputs larger than its max length, and LMDB rejects a
 * data file that is cut short (the 20-80 KB mtest DBs were truncated, and only the mdb_env_open
 * error path was covered).  Using 256- and 512-byte pages keeps each data file under 4 KB while it
 * still holds branch pages, overflow pages, DUPSORT sub-pages and sub-DBs, DUPFIXED/INTEGERKEY DBs
 * and a freelist.
 *
 * <outdir>/env/<name>.mdb   data files (fuzz_env_read, fuzz_env_copy; fuzz_env_write adds a byte)
 * <outdir>/incr/<name>.bin  mdb_env_incr_dump streams of 512-byte-page DBs (fuzz_incr_load)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lmdb.h"

#define CHK(x) do { int rc_ = (x); if (rc_) { fprintf(stderr, "%s:%d %s: %s\n", __FILE__, __LINE__, #x, mdb_strerror(rc_)); exit(1); } } while (0)

static const char *out;

static MDB_env *open_env(const char *path, int psize)
{
	MDB_env *env;
	unlink(path);
	CHK(mdb_env_create(&env));
	CHK(mdb_env_set_maxdbs(env, 8));
	CHK(mdb_env_set_mapsize(env, 1 << 20));
	CHK(mdb_env_set_pagesize(env, psize));
	CHK(mdb_env_open(env, path, MDB_NOSUBDIR | MDB_NOLOCK, 0644));
	return env;
}

static void put(MDB_txn *txn, MDB_dbi dbi, const void *k, size_t kl, const void *v, size_t vl)
{
	MDB_val key = { kl, (void *)k }, val = { vl, (void *)v };
	CHK(mdb_put(txn, dbi, &key, &val, 0));
}

static void puts_(MDB_txn *txn, MDB_dbi dbi, const char *k, const char *v)
{
	put(txn, dbi, k, strlen(k), v, strlen(v));
}

/* Main DB only: a few records and one overflow value. */
static void fill_small(MDB_env *env, int psize)
{
	MDB_txn *txn;
	MDB_dbi dbi;
	char big[700];
	memset(big, 'O', sizeof(big));
	CHK(mdb_txn_begin(env, NULL, 0, &txn));
	CHK(mdb_dbi_open(txn, NULL, 0, &dbi));
	puts_(txn, dbi, "alpha", "one");
	puts_(txn, dbi, "beta", "two");
	puts_(txn, dbi, "gamma", "three");
	put(txn, dbi, "overflow", 8, big, (size_t)psize + 100);
	CHK(mdb_txn_commit(txn));
}

/* Main DB deep enough for branch pages. */
static void fill_tree(MDB_env *env, int n)
{
	MDB_txn *txn;
	MDB_dbi dbi;
	char k[16], v[16];
	int i;
	CHK(mdb_txn_begin(env, NULL, 0, &txn));
	CHK(mdb_dbi_open(txn, NULL, 0, &dbi));
	for (i = 0; i < n; i++) {
		snprintf(k, sizeof(k), "k%03d", i);
		snprintf(v, sizeof(v), "v%d", i * 7);
		puts_(txn, dbi, k, v);
	}
	CHK(mdb_txn_commit(txn));
}

/* Named sub-DBs: DUPSORT (sub-page and sub-DB), DUPFIXED|INTEGERDUP, INTEGERKEY. */
static void fill_subdbs(MDB_env *env, int ndup)
{
	MDB_txn *txn;
	MDB_dbi d, f, n, m;
	char v[16];
	size_t ik;
	unsigned u;
	int i;
	CHK(mdb_txn_begin(env, NULL, 0, &txn));
	CHK(mdb_dbi_open(txn, NULL, 0, &m));
	puts_(txn, m, "plain", "record");
	CHK(mdb_dbi_open(txn, "dups", MDB_CREATE | MDB_DUPSORT, &d));
	for (i = 0; i < 4; i++) {
		snprintf(v, sizeof(v), "d%d", i);
		puts_(txn, d, "few", v);
	}
	for (i = 0; i < ndup; i++) {
		snprintf(v, sizeof(v), "dup%03d", i);
		puts_(txn, d, "many", v);
	}
	CHK(mdb_dbi_open(txn, "fixed", MDB_CREATE | MDB_DUPSORT | MDB_DUPFIXED | MDB_INTEGERDUP, &f));
	for (u = 0; u < 12; u++)
		put(txn, f, "f", 1, &u, sizeof(u));
	CHK(mdb_dbi_open(txn, "ints", MDB_CREATE | MDB_INTEGERKEY, &n));
	for (ik = 1; ik < 6; ik++)
		put(txn, n, &ik, sizeof(ik), "i", 1);
	CHK(mdb_txn_commit(txn));
}

/* Records added then mostly deleted in a later txn: leaves a freelist. */
static void fill_free(MDB_env *env)
{
	MDB_txn *txn;
	MDB_dbi dbi;
	char k[16];
	int i;
	fill_tree(env, 30);
	CHK(mdb_txn_begin(env, NULL, 0, &txn));
	CHK(mdb_dbi_open(txn, NULL, 0, &dbi));
	for (i = 0; i < 24; i++) {
		MDB_val key;
		snprintf(k, sizeof(k), "k%03d", i);
		key.mv_size = strlen(k);
		key.mv_data = k;
		CHK(mdb_del(txn, dbi, &key, NULL));
	}
	CHK(mdb_txn_commit(txn));
	/* one more txn so the freed pages are recorded under an older txnid */
	CHK(mdb_txn_begin(env, NULL, 0, &txn));
	CHK(mdb_dbi_open(txn, NULL, 0, &dbi));
	puts_(txn, dbi, "after", "free");
	CHK(mdb_txn_commit(txn));
}

static void report(const char *path)
{
	struct stat st;
	if (stat(path, &st) == 0)
		printf("%6lld %s\n", (long long)st.st_size, path);
}

/* mdb_env_copy2() opens with O_DIRECT, which some filesystems refuse; use a plain fd. */
static int lastfd = -1;
static int wfd(const char *p)
{
	lastfd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (lastfd < 0) {
		perror(p);
		exit(1);
	}
	return lastfd;
}

/* Write the env as a compacted data file (or a plain copy), and its incremental dump. */
static void emit(MDB_env *env, const char *name, int compact, int incr)
{
	char p[4096];
	snprintf(p, sizeof(p), "%s/env/%s.mdb", out, name);
	CHK(mdb_env_copyfd2(env, wfd(p), compact ? MDB_CP_COMPACT : 0));
	close(lastfd);
	report(p);
	if (incr) {
		snprintf(p, sizeof(p), "%s/incr/%s.bin", out, name);
		CHK(mdb_env_incr_dumpfd(env, wfd(p), 0));
		close(lastfd); /* 0: every page, a full stream */
		report(p);
	}
}

int main(int argc, char **argv)
{
	char p[4096], tmp[4096];
	MDB_env *env;
	if (argc != 2) {
		fprintf(stderr, "usage: %s <outdir>\n", argv[0]);
		return 2;
	}
	out = argv[1];
	snprintf(p, sizeof(p), "%s/env", out);
	mkdir(out, 0755);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/incr", out);
	mkdir(p, 0755);
	snprintf(tmp, sizeof(tmp), "%s/work.mdb", out);

	env = open_env(tmp, 256); fill_small(env, 256); emit(env, "small256", 1, 0); mdb_env_close(env);
	env = open_env(tmp, 256); fill_tree(env, 40);   emit(env, "tree256", 1, 0); mdb_env_close(env);
	env = open_env(tmp, 256); fill_subdbs(env, 30); emit(env, "subdb256", 1, 0); mdb_env_close(env);
	env = open_env(tmp, 256); fill_free(env);       emit(env, "free256", 0, 0); mdb_env_close(env);
	env = open_env(tmp, 512); fill_small(env, 512); emit(env, "small512", 1, 1); mdb_env_close(env);
	env = open_env(tmp, 512); fill_tree(env, 60);   emit(env, "tree512", 1, 1); mdb_env_close(env);
	env = open_env(tmp, 512); fill_subdbs(env, 20); emit(env, "subdb512", 1, 1); mdb_env_close(env);
	env = open_env(tmp, 512); fill_free(env);       emit(env, "free512", 0, 1); mdb_env_close(env);
	unlink(tmp);
	return 0;
}
