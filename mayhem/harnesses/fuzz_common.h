/* Shared helpers for the LMDB fuzz harnesses.
 *
 * Every harness works on a private scratch file created per input with
 * mkstemp() under $TMPDIR (fallback /tmp) and removed before returning, so
 * no state survives from one input to the next.  The environments are opened
 * with MDB_NOSUBDIR (the path is the data file itself) and MDB_NOLOCK (no
 * lock file, no shared reader table), so the fuzzed bytes are the only state.
 */
#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lmdb.h"

static const char *fz_tmpdir(void)
{
	const char *t = getenv("TMPDIR");
	return (t && *t) ? t : "/tmp";
}

/* Create an empty scratch file; returns its fd and fills path (>= 4096). */
static int fz_mkstemp(char *path, size_t len)
{
	snprintf(path, len, "%s/lmdbfz-XXXXXX", fz_tmpdir());
	return mkstemp(path);
}

static int fz_write_all(int fd, const uint8_t *data, size_t size)
{
	while (size) {
		ssize_t n = write(fd, data, size);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		data += n;
		size -= (size_t)n;
	}
	return 0;
}

/* Write the bytes to a fresh scratch file; returns 0 on success. */
static int fz_write_file(char *path, size_t len, const uint8_t *data, size_t size)
{
	int fd = fz_mkstemp(path, len);
	if (fd < 0)
		return -1;
	if (fz_write_all(fd, data, size)) {
		close(fd);
		unlink(path);
		return -1;
	}
	close(fd);
	return 0;
}

/* Remove the env file and any lock file LMDB might have made next to it. */
static void fz_cleanup(const char *path)
{
	char lock[4200];
	unlink(path);
	snprintf(lock, sizeof(lock), "%s-lock", path);
	unlink(lock);
}

/* Small map so a fuzzed meta page cannot make the map huge by itself. */
#define FZ_MAPSIZE (8u << 20)

/* Walk every record of an open DB with a cursor, reading keys and data
 * (touches overflow pages and DUPSORT sub-pages / sub-DBs). */
static unsigned long fz_walk(MDB_txn *txn, MDB_dbi dbi, unsigned int dbflags)
{
	MDB_cursor *cur;
	MDB_val k, v;
	unsigned long n = 0, sum = 0;
	int rc;

	if (mdb_cursor_open(txn, dbi, &cur))
		return 0;
	for (rc = mdb_cursor_get(cur, &k, &v, MDB_FIRST); rc == 0 && n < 100000;
	     rc = mdb_cursor_get(cur, &k, &v, MDB_NEXT), n++) {
		if (k.mv_size)
			sum += ((const uint8_t *)k.mv_data)[k.mv_size - 1];
		if (v.mv_size)
			sum += ((const uint8_t *)v.mv_data)[v.mv_size - 1];
		if (dbflags & MDB_DUPSORT) {
			mdb_size_t cnt;
			mdb_cursor_count(cur, &cnt);
			sum += cnt;
		}
	}
	/* And backwards, which takes the other sibling links. */
	for (rc = mdb_cursor_get(cur, &k, &v, MDB_LAST); rc == 0 && n < 200000;
	     rc = mdb_cursor_get(cur, &k, &v, MDB_PREV), n++)
		sum += k.mv_size + v.mv_size;
	mdb_cursor_close(cur);
	return sum + n;
}

#endif
