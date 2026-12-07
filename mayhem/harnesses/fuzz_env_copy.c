/* fuzz_env_copy: the fuzz input is an LMDB data file (data.mdb).
 *
 * Opens it read-only and copies it like `mdb_copy` and `mdb_copy -c`:
 * mdb_env_copyfd2() plain and with MDB_CP_COMPACT, whose compacting tree
 * walker (mdb_env_cwalk) follows every branch/leaf/overflow page and
 * sub-DB of the fuzzed file.  The compact copy is then opened and walked.
 */
#include "fuzz_common.h"

static void walk_copy(const char *path)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	unsigned int f = 0;

	if (mdb_env_create(&env))
		return;
	mdb_env_set_mapsize(env, FZ_MAPSIZE);
	if (!mdb_env_open(env, path, MDB_NOSUBDIR | MDB_RDONLY | MDB_NOLOCK, 0600) &&
	    !mdb_txn_begin(env, NULL, MDB_RDONLY, &txn)) {
		if (!mdb_dbi_open(txn, NULL, 0, &dbi)) {
			mdb_dbi_flags(txn, dbi, &f);
			fz_walk(txn, dbi, f);
		}
		mdb_txn_abort(txn);
	}
	mdb_env_close(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char path[4096], cpath[4096];
	MDB_env *env = NULL;
	int fd;

	if (fz_write_file(path, sizeof(path), data, size))
		return 0;
	if (mdb_env_create(&env))
		goto out;
	mdb_env_set_maxdbs(env, 16);
	mdb_env_set_mapsize(env, FZ_MAPSIZE);
	if (mdb_env_open(env, path, MDB_NOSUBDIR | MDB_RDONLY | MDB_NOLOCK, 0600))
		goto out;

	/* Plain copy. */
	fd = fz_mkstemp(cpath, sizeof(cpath));
	if (fd >= 0) {
		mdb_env_copyfd2(env, fd, 0);
		close(fd);
		unlink(cpath);
	}
	/* Compacting copy, then read the result back. */
	fd = fz_mkstemp(cpath, sizeof(cpath));
	if (fd >= 0) {
		int rc = mdb_env_copyfd2(env, fd, MDB_CP_COMPACT);
		close(fd);
		if (rc == 0)
			walk_copy(cpath);
		fz_cleanup(cpath);
	}

out:
	if (env)
		mdb_env_close(env);
	fz_cleanup(path);
	return 0;
}
