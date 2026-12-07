/* fuzz_incr_load: the fuzz input is an LMDB incremental-dump stream, the
 * binary format `mdb_dump -i` writes and `mdb_load -i` reads back
 * (mdb_env_incr_loadfd: page headers, page numbers, overflow page counts,
 * then the pages are written into the environment's data file).
 *
 * Each input gets a fresh environment in its own mkstemp file, opened the
 * way lmdb.h requires for mdb_env_incr_loadfd ("must have already been
 * opened successfully, using MDB_WRITEMAP"), plus MDB_NOSUBDIR|MDB_NOLOCK.
 * The stream is read from a scratch file holding the input.  The env is
 * then closed and the loaded file reopened read-only and walked (main DB
 * and the named sub-DBs it lists), as mdb_dump would after a restore.
 *
 * Page size is fixed at 512 bytes; the seeds are dumps of 512-byte-page
 * databases (mayhem/seedgen/gen_seeds.c).
 *
 * Note: mdb_env_incr_loadfd() keeps calling read() when it returns 0 in the
 * middle of a page, so a stream that ends inside a page never returns.
 * That is an upstream bug; the harness does not guard it (it is a finding).
 * Reproducer: mayhem/fuzz_incr_load/repro/hang-midpage-eof.bin (the first
 * 700 bytes of the small512.bin seed; it hangs in read() at mdb.c:12057).
 * Most length-changing mutations hit it, so the Mayhemfile uses a 1 s
 * per-exec timeout (a seed runs in ~16 ms including process start).
 */
#include "fuzz_common.h"

#define FZ_INCR_PSIZE 512

static void walk_loaded(const char *path)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_cursor *cur;
	MDB_dbi dbi;
	MDB_val k;
	unsigned int f = 0;
	int rc, n;

	if (mdb_env_create(&env))
		return;
	mdb_env_set_maxdbs(env, 8);
	mdb_env_set_mapsize(env, FZ_MAPSIZE);
	if (!mdb_env_open(env, path, MDB_NOSUBDIR | MDB_RDONLY | MDB_NOLOCK, 0600) &&
	    !mdb_txn_begin(env, NULL, MDB_RDONLY, &txn)) {
		fz_walk(txn, 0, 0); /* freelist */
		if (!mdb_dbi_open(txn, NULL, 0, &dbi)) {
			mdb_dbi_flags(txn, dbi, &f);
			fz_walk(txn, dbi, f);
			if (!mdb_cursor_open(txn, dbi, &cur)) {
				for (rc = mdb_cursor_get(cur, &k, NULL, MDB_FIRST), n = 0;
				     rc == 0 && n < 16; rc = mdb_cursor_get(cur, &k, NULL, MDB_NEXT_NODUP), n++) {
					char name[256];
					MDB_dbi sub;
					unsigned int sf = 0;
					if (k.mv_size == 0 || k.mv_size >= sizeof(name) ||
					    memchr(k.mv_data, '\0', k.mv_size))
						continue;
					memcpy(name, k.mv_data, k.mv_size);
					name[k.mv_size] = '\0';
					if (mdb_dbi_open(txn, name, 0, &sub))
						continue;
					mdb_dbi_flags(txn, sub, &sf);
					fz_walk(txn, sub, sf);
				}
				mdb_cursor_close(cur);
			}
		}
		mdb_txn_abort(txn);
	}
	mdb_env_close(env);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char path[4096], spath[4096];
	MDB_env *env = NULL;
	int fd, sfd = -1, rc = -1;

	spath[0] = '\0';
	fd = fz_mkstemp(path, sizeof(path));
	if (fd < 0)
		return 0;
	close(fd);
	unlink(path);
	if (fz_write_file(spath, sizeof(spath), data, size)) {
		spath[0] = '\0';
		goto out;
	}
	sfd = open(spath, O_RDONLY);
	if (sfd < 0)
		goto out;
	if (mdb_env_create(&env))
		goto out;
	mdb_env_set_maxdbs(env, 8);
	mdb_env_set_mapsize(env, FZ_MAPSIZE);
	mdb_env_set_pagesize(env, FZ_INCR_PSIZE);
	if (mdb_env_open(env, path, MDB_NOSUBDIR | MDB_NOLOCK | MDB_WRITEMAP | MDB_NOSYNC, 0600))
		goto out;
	rc = mdb_env_incr_loadfd(env, sfd);

out:
	if (env)
		mdb_env_close(env);
	if (rc == 0)
		walk_loaded(path);
	if (sfd >= 0)
		close(sfd);
	if (spath[0])
		unlink(spath);
	fz_cleanup(path);
	return 0;
}
