/* fuzz_env_write: the fuzz input is an LMDB data file (data.mdb); its last
 * byte picks options.
 *
 * Opens the file read-write (optionally with MDB_PREVSNAPSHOT, i.e. the
 * older meta page), then runs write transactions over whatever tree the
 * file holds: puts that split and touch pages, cursor deletes of existing
 * records (rebalance/merge), freelist reuse on commit, and finally
 * mdb_drop() of the main DB (tree walk + freelist save).
 */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char path[4096];
	MDB_env *env = NULL;
	MDB_txn *txn = NULL;
	MDB_cursor *cur;
	MDB_dbi dbi;
	MDB_val k, v;
	unsigned int envflags = MDB_NOSUBDIR | MDB_NOLOCK | MDB_NOSYNC;
	unsigned int dbflags = 0;
	uint8_t opt;
	char kbuf[32], vbuf[600];
	int i, rc;

	if (size < 1)
		return 0;
	opt = data[size - 1];
	if (opt & 1)
		envflags |= MDB_PREVSNAPSHOT;
	if (fz_write_file(path, sizeof(path), data, size - 1))
		return 0;
	if (mdb_env_create(&env))
		goto out;
	mdb_env_set_maxdbs(env, 4);
	mdb_env_set_mapsize(env, FZ_MAPSIZE);
	if (mdb_env_open(env, path, envflags, 0600))
		goto out;

	/* 1: delete some existing records, add new ones, commit. */
	if (mdb_txn_begin(env, NULL, 0, &txn))
		goto out;
	if (mdb_dbi_open(txn, NULL, 0, &dbi))
		goto out;
	mdb_dbi_flags(txn, dbi, &dbflags);
	if (!mdb_cursor_open(txn, dbi, &cur)) {
		int ndel = 1 + ((opt >> 1) & 7);
		for (i = 0, rc = mdb_cursor_get(cur, &k, &v, MDB_FIRST); rc == 0 && i < ndel; i++) {
			if (mdb_cursor_del(cur, (opt & 0x10) && (dbflags & MDB_DUPSORT) ? MDB_NODUPDATA : 0))
				break;
			rc = mdb_cursor_get(cur, &k, &v, MDB_GET_CURRENT);
			if (rc)
				rc = mdb_cursor_get(cur, &k, &v, MDB_FIRST);
		}
		mdb_cursor_close(cur);
	}
	/* Fixed-size key/data DBs (INTEGERKEY, DUPFIXED, INTEGERDUP) require every
	 * key/datum to have the size the DB already uses (lmdb.h); only variable
	 * sized DBs get new records. */
	memset(vbuf, 'v', sizeof(vbuf));
	for (i = 0; i < 24 && !(dbflags & (MDB_INTEGERKEY | MDB_DUPFIXED | MDB_INTEGERDUP)); i++) {
		k.mv_size = (size_t)snprintf(kbuf, sizeof(kbuf), "fz-key-%03d", i);
		k.mv_data = kbuf;
		v.mv_size = (i % 6 == 5) ? sizeof(vbuf) : 8 + (size_t)i;
		v.mv_data = vbuf;
		rc = mdb_put(txn, dbi, &k, &v, 0);
		if (rc && rc != MDB_KEYEXIST && rc != MDB_BAD_VALSIZE)
			break;
	}
	rc = mdb_txn_commit(txn);
	txn = NULL;
	if (rc)
		goto out;

	/* 2: drop (empty) the main DB and commit. */
	if (mdb_txn_begin(env, NULL, 0, &txn))
		goto out;
	if (mdb_dbi_open(txn, NULL, 0, &dbi))
		goto out;
	mdb_drop(txn, dbi, 0);
	rc = mdb_txn_commit(txn);
	txn = NULL;

out:
	if (txn)
		mdb_txn_abort(txn);
	if (env)
		mdb_env_close(env);
	fz_cleanup(path);
	return 0;
}
