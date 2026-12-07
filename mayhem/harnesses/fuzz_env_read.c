/* fuzz_env_read: the fuzz input is an LMDB data file (data.mdb).
 *
 * Opens it read-only the way mdb_stat/mdb_dump do (mdb_env_open ->
 * meta page selection and the env-open sanity checks), then reads
 * everything reachable: env stat/info, every record of the main DB
 * forwards and backwards, every named sub-DB the main DB lists, the
 * freelist (FREE_DBI, like `mdb_stat -f`), and point lookups.
 */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char path[4096];
	MDB_env *env = NULL;
	MDB_txn *txn = NULL;
	MDB_dbi dbi;
	MDB_stat st;
	MDB_envinfo info;
	MDB_cursor *cur;
	MDB_val k, v;
	unsigned int dbflags = 0;
	int rc, n;

	if (fz_write_file(path, sizeof(path), data, size))
		return 0;
	if (mdb_env_create(&env))
		goto out;
	mdb_env_set_maxdbs(env, 16);
	mdb_env_set_mapsize(env, FZ_MAPSIZE);
	if (mdb_env_open(env, path, MDB_NOSUBDIR | MDB_RDONLY | MDB_NOLOCK, 0600))
		goto out;
	mdb_env_stat(env, &st);
	mdb_env_info(env, &info);
	if (mdb_txn_begin(env, NULL, MDB_RDONLY, &txn))
		goto out;

	/* Freelist, as mdb_stat -f does. */
	fz_walk(txn, 0, 0);

	if (mdb_dbi_open(txn, NULL, 0, &dbi))
		goto out;
	mdb_dbi_flags(txn, dbi, &dbflags);
	mdb_stat(txn, dbi, &st);
	fz_walk(txn, dbi, dbflags);

	/* Point lookups with a key taken from the input tail. */
	if (size > 8) {
		k.mv_size = 8;
		k.mv_data = (void *)(data + size - 8);
		mdb_get(txn, dbi, &k, &v);
		if (!mdb_cursor_open(txn, dbi, &cur)) {
			MDB_val k2 = k;
			mdb_cursor_get(cur, &k2, &v, MDB_SET_RANGE);
			mdb_cursor_close(cur);
		}
	}

	/* Every key of the main DB may name a sub-DB (mdb_dump -a). */
	if (!mdb_cursor_open(txn, dbi, &cur)) {
		for (rc = mdb_cursor_get(cur, &k, NULL, MDB_FIRST), n = 0;
		     rc == 0 && n < 32; rc = mdb_cursor_get(cur, &k, NULL, MDB_NEXT_NODUP), n++) {
			char name[512];
			MDB_dbi sub;
			unsigned int subflags = 0;
			if (k.mv_size == 0 || k.mv_size >= sizeof(name) ||
			    memchr(k.mv_data, '\0', k.mv_size))
				continue;
			memcpy(name, k.mv_data, k.mv_size);
			name[k.mv_size] = '\0';
			if (mdb_dbi_open(txn, name, 0, &sub))
				continue;
			mdb_dbi_flags(txn, sub, &subflags);
			mdb_stat(txn, sub, &st);
			fz_walk(txn, sub, subflags);
		}
		mdb_cursor_close(cur);
	}

out:
	if (txn)
		mdb_txn_abort(txn);
	if (env)
		mdb_env_close(env);
	fz_cleanup(path);
	return 0;
}
