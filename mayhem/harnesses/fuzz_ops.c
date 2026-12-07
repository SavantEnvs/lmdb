/* fuzz_ops: the fuzz input is a program of LMDB API calls run against a
 * fresh environment (bytecode interpreter).
 *
 * Header: byte 0 = DB flags (DUPSORT, DUPFIXED, INTEGERKEY, INTEGERDUP,
 * REVERSEKEY, REVERSEDUP), byte 1 = page size and fixed datum size.
 * Then one opcode byte per operation: mdb_put / mdb_del / mdb_cursor_put
 * (incl. MDB_MULTIPLE, MDB_RESERVE, MDB_APPEND(DUP), MDB_CURRENT,
 * MDB_NODUPDATA, MDB_NOOVERWRITE) / mdb_cursor_get (every cursor op) /
 * mdb_cursor_del / mdb_cursor_count / nested txns / commit / abort /
 * mdb_drop / large (overflow page) values / closing and reopening the env.
 *
 * Built twice: plain, and with -DFZ_ENC (page encryption + checksums via
 * mdb_env_set_encrypt / mdb_env_set_checksum, as mtest_enc.c does).
 *
 * The harness keeps these preconditions of lmdb.h: keys of INTEGERKEY DBs
 * are size_t, data of DUPFIXED/INTEGERDUP DBs all have one fixed size,
 * MDB_RESERVE is not used with DUPSORT, and MDB_CURRENT is only passed with
 * the cursor's current key (lmdb.h mdb_cursor_put: "The key parameter must
 * still be provided, and must match it") and, on DUPSORT DBs, the current
 * datum ("the data item must still sort into the same place").  mdb.c does
 * not check either, so a fuzzed key/datum there would be harness misuse.
 * Everything else is fuzzed.
 *
 * State: kbuf/vbuf/mbuf are scratch buffers that every op fully rewrites
 * before LMDB reads them; the env file is a fresh mkstemp path per input.
 */
#include "fuzz_common.h"

typedef struct {
	const uint8_t *p, *end;
} rd_t;

static unsigned rd8(rd_t *r) { return r->p < r->end ? *r->p++ : 0; }
static unsigned rd16(rd_t *r) { unsigned a = rd8(r); return a | (rd8(r) << 8); }

#ifdef FZ_ENC
/* Length-preserving stream "cipher": XOR with key and IV bytes. */
static int fz_enc(const MDB_val *src, MDB_val *dst, const MDB_val *key, int encdec)
{
	const uint8_t *s = src->mv_data, *k = key[0].mv_data, *iv = key[1].mv_data;
	uint8_t *d = dst->mv_data;
	size_t i, kl = key[0].mv_size, il = key[1].mv_size;
	(void)encdec;
	for (i = 0; i < src->mv_size; i++)
		d[i] = s[i] ^ k[i % kl] ^ (il ? iv[i % il] : 0) ^ (uint8_t)(i * 131);
	return 0;
}

/* 8-byte FNV-1a checksum keyed with key[0]. */
static void fz_sum(const MDB_val *src, MDB_val *dst, const MDB_val *key)
{
	uint64_t h = 1469598103934665603ULL;
	const uint8_t *s = src->mv_data;
	size_t i;
	if (key && key->mv_data)
		for (i = 0; i < key->mv_size; i++)
			h = (h ^ ((const uint8_t *)key->mv_data)[i]) * 1099511628211ULL;
	for (i = 0; i < src->mv_size; i++)
		h = (h ^ s[i]) * 1099511628211ULL;
	memcpy(dst->mv_data, &h, dst->mv_size < 8 ? dst->mv_size : 8);
}
#endif

typedef struct {
	char path[4096];
	MDB_env *env;
	MDB_txn *txn;      /* innermost open write txn (or NULL) */
	MDB_cursor *cur;   /* cursor on txn (or NULL) */
	MDB_dbi dbi;
	unsigned dbflags;
	unsigned psize;
	size_t dsize;      /* fixed datum size for DUPFIXED/INTEGERDUP */
	int depth;         /* nesting depth of txn */
	MDB_txn *stack[4];
} st_t;

static int env_open(st_t *s)
{
	if (mdb_env_create(&s->env))
		return -1;
	mdb_env_set_maxdbs(s->env, 4);
	mdb_env_set_mapsize(s->env, FZ_MAPSIZE);
	if (s->psize)
		mdb_env_set_pagesize(s->env, (int)s->psize);
#ifdef FZ_ENC
	{
		static char ekey[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
			17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
		MDB_val k = { sizeof(ekey), ekey };
		if (mdb_env_set_encrypt(s->env, fz_enc, &k, 0) ||
		    mdb_env_set_checksum(s->env, fz_sum, 8))
			return -1;
	}
#endif
	if (mdb_env_open(s->env, s->path, MDB_NOSUBDIR | MDB_NOLOCK | MDB_NOSYNC, 0600))
		return -1;
	return 0;
}

static void cur_close(st_t *s)
{
	if (s->cur) {
		mdb_cursor_close(s->cur);
		s->cur = NULL;
	}
}

/* (Re)attach dbi + cursor to the innermost txn. */
static void attach(st_t *s)
{
	if (!s->txn)
		return;
	if (mdb_dbi_open(s->txn, "fz", MDB_CREATE | s->dbflags, &s->dbi) == 0)
		mdb_cursor_open(s->txn, s->dbi, &s->cur);
}

/* Begin a txn (child of parent, or top-level).  On failure the previous
 * innermost txn stays current and -1 is returned. */
static int txn_begin(st_t *s, MDB_txn *parent)
{
	MDB_txn *t;
	cur_close(s);
	if (mdb_txn_begin(s->env, parent, 0, &t)) {
		attach(s);
		return -1;
	}
	s->stack[s->depth++] = t;
	s->txn = t;
	attach(s);
	return 0;
}

/* End the innermost txn (commit or abort); return -1 if none or failed. */
static int txn_end(st_t *s, int commit)
{
	MDB_txn *t;
	int rc = 0;
	if (!s->depth)
		return -1;
	cur_close(s);
	t = s->stack[--s->depth];
	if (commit)
		rc = mdb_txn_commit(t); /* frees t even on failure */
	else
		mdb_txn_abort(t);
	s->txn = s->depth ? s->stack[s->depth - 1] : NULL;
	attach(s);
	return rc ? -1 : 0;
}

static void read_key(st_t *s, rd_t *r, MDB_val *k, uint8_t *buf, size_t *ival)
{
	if (s->dbflags & MDB_INTEGERKEY) {
		*ival = rd8(r) | (rd8(r) << 8);
		k->mv_size = sizeof(*ival);
		k->mv_data = ival;
		return;
	}
	k->mv_size = rd8(r);
	if (k->mv_size == 255)
		k->mv_size = 255 + rd16(r) % 600; /* past the max key size too */
	memset(buf, 'k', k->mv_size);
	{
		size_t n = (size_t)(r->end - r->p) < k->mv_size ? (size_t)(r->end - r->p) : k->mv_size;
		memcpy(buf, r->p, n);
		r->p += n;
	}
	k->mv_data = buf;
}

static void read_val(st_t *s, rd_t *r, MDB_val *v, uint8_t *buf, size_t bufsz)
{
	size_t n, len;
	if (s->dbflags & (MDB_DUPFIXED | MDB_INTEGERDUP))
		len = s->dsize;
	else {
		len = rd8(r);
		if (len >= 0xf0) /* large values -> overflow pages */
			len = (len - 0xf0 + 1) * (s->psize ? s->psize : 4096) / 2 + rd8(r);
		if (len > bufsz)
			len = bufsz;
	}
	memset(buf, 'd', len);
	n = (size_t)(r->end - r->p) < len ? (size_t)(r->end - r->p) : len;
	if (n > 16)
		n = 16; /* only the head comes from the input; keeps programs short */
	memcpy(buf, r->p, n);
	r->p += n;
	v->mv_size = len;
	v->mv_data = buf;
}

static const unsigned put_flag_bits[] = {
	MDB_NOOVERWRITE, MDB_NODUPDATA, MDB_CURRENT, MDB_RESERVE, MDB_APPEND, MDB_APPENDDUP,
};

static unsigned put_flags(st_t *s, unsigned b, int cursor)
{
	unsigned f = 0, i;
	for (i = 0; i < sizeof(put_flag_bits) / sizeof(put_flag_bits[0]); i++)
		if (b & (1u << i))
			f |= put_flag_bits[i];
	if (!cursor)
		f &= ~MDB_CURRENT;
	if (s->dbflags & MDB_DUPSORT)
		f &= ~MDB_RESERVE; /* lmdb.h: MDB_RESERVE must not be used with MDB_DUPSORT */
	return f;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static uint8_t kbuf[1024], vbuf[64 * 1024], mbuf[64 * 64];
	static const unsigned flagbits[] = {
		MDB_DUPSORT, MDB_DUPFIXED, MDB_INTEGERKEY, MDB_INTEGERDUP, MDB_REVERSEKEY, MDB_REVERSEDUP,
	};
	static const unsigned psizes[] = { 0, 256, 512, 1024, 2048, 4096, 8192, 16384 };
	rd_t r = { data, data + size };
	st_t s;
	unsigned b0, b1, i;
	int fd, steps = 0;
	size_t ik;
	MDB_val k, v;

	if (size < 2)
		return 0;
	memset(&s, 0, sizeof(s));
	b0 = rd8(&r);
	b1 = rd8(&r);
	for (i = 0; i < 6; i++)
		if (b0 & (1u << i))
			s.dbflags |= flagbits[i];
	if (s.dbflags & (MDB_DUPFIXED | MDB_INTEGERDUP | MDB_REVERSEDUP))
		s.dbflags |= MDB_DUPSORT; /* these only exist on DUPSORT DBs */
	s.psize = psizes[b1 & 7];
	s.dsize = (s.dbflags & MDB_INTEGERDUP) ? ((b1 & 8) ? sizeof(size_t) : sizeof(unsigned))
					       : 1 + ((b1 >> 3) & 31);

	fd = fz_mkstemp(s.path, sizeof(s.path));
	if (fd < 0)
		return 0;
	close(fd);
	unlink(s.path);
	if (env_open(&s) || txn_begin(&s, NULL))
		goto out;

	while (r.p < r.end && steps++ < 512) {
		unsigned op = rd8(&r);
		int rc;
		if (!s.txn && op % 16 != 9 && op % 16 != 13) {
			if (txn_begin(&s, NULL) || !s.cur)
				goto out;
		}
		switch (op % 16) {
		case 0: /* mdb_put */
		case 1:
			read_key(&s, &r, &k, kbuf, &ik);
			read_val(&s, &r, &v, vbuf, sizeof(vbuf));
			{
				unsigned f = put_flags(&s, rd8(&r), 0);
				size_t want = v.mv_size;
				rc = mdb_put(s.txn, s.dbi, &k, &v, f);
				if (rc == 0 && (f & MDB_RESERVE) && v.mv_size == want)
					memset(v.mv_data, 'r', v.mv_size);
			}
			break;
		case 2: /* mdb_del (key, or key+datum) */
			read_key(&s, &r, &k, kbuf, &ik);
			if (rd8(&r) & 1) {
				read_val(&s, &r, &v, vbuf, sizeof(vbuf));
				mdb_del(s.txn, s.dbi, &k, &v);
			} else
				mdb_del(s.txn, s.dbi, &k, NULL);
			break;
		case 3: /* mdb_cursor_put */
			if (!s.cur)
				break;
			read_key(&s, &r, &k, kbuf, &ik);
			read_val(&s, &r, &v, vbuf, sizeof(vbuf));
			{
				unsigned f = put_flags(&s, rd8(&r), 1);
				size_t want;
				if (f & MDB_CURRENT) {
					/* lmdb.h: with MDB_CURRENT the key must match the current
					 * one and, for DUPSORT, the datum must sort into the same
					 * place.  Use copies: they must not alias the page. */
					MDB_val ck, cv;
					if (mdb_cursor_get(s.cur, &ck, &cv, MDB_GET_CURRENT) ||
					    ck.mv_size > sizeof(kbuf) || cv.mv_size > sizeof(vbuf))
						break;
					memcpy(kbuf, ck.mv_data, ck.mv_size);
					k.mv_size = ck.mv_size;
					k.mv_data = kbuf;
					if (s.dbflags & MDB_DUPSORT) {
						memcpy(vbuf, cv.mv_data, cv.mv_size);
						v.mv_size = cv.mv_size;
						v.mv_data = vbuf;
					}
				}
				want = v.mv_size;
				rc = mdb_cursor_put(s.cur, &k, &v, f);
				if (rc == 0 && (f & MDB_RESERVE) && v.mv_size == want)
					memset(v.mv_data, 'r', v.mv_size);
			}
			break;
		case 4: /* mdb_cursor_put MDB_MULTIPLE (DUPFIXED), count may be 0 */
		case 5:
			if (!s.cur || !(s.dbflags & MDB_DUPFIXED))
				break;
			read_key(&s, &r, &k, kbuf, &ik);
			{
				MDB_val m[2];
				size_t cnt = rd8(&r) % 64, j;
				if (cnt * s.dsize > sizeof(mbuf))
					cnt = sizeof(mbuf) / s.dsize;
				for (j = 0; j < cnt * s.dsize; j++)
					mbuf[j] = (uint8_t)(rd8(&r) + j);
				m[0].mv_size = s.dsize;
				m[0].mv_data = mbuf;
				m[1].mv_size = cnt;
				m[1].mv_data = NULL;
				mdb_cursor_put(s.cur, &k, m, MDB_MULTIPLE | (put_flags(&s, rd8(&r), 1) & (MDB_NOOVERWRITE | MDB_NODUPDATA | MDB_APPEND | MDB_APPENDDUP)));
			}
			break;
		case 6: /* mdb_cursor_get, every op */
		case 7:
			if (!s.cur)
				break;
			read_key(&s, &r, &k, kbuf, &ik);
			read_val(&s, &r, &v, vbuf, sizeof(vbuf));
			{
				MDB_cursor_op cop = (MDB_cursor_op)(rd8(&r) % (MDB_PREV_MULTIPLE + 1));
				rc = mdb_cursor_get(s.cur, &k, &v, cop);
				if (rc == 0) {
					volatile uint8_t sink = 0;
					if (k.mv_size && k.mv_data)
						sink ^= ((uint8_t *)k.mv_data)[k.mv_size - 1];
					if (v.mv_size && v.mv_data)
						sink ^= ((uint8_t *)v.mv_data)[v.mv_size - 1];
					(void)sink;
				}
			}
			break;
		case 8: /* mdb_cursor_del / count */
			if (!s.cur)
				break;
			{
				unsigned b = rd8(&r);
				if (b & 2) {
					mdb_size_t cnt;
					mdb_cursor_count(s.cur, &cnt);
				} else
					mdb_cursor_del(s.cur, (b & 1) && (s.dbflags & MDB_DUPSORT) ? MDB_NODUPDATA : 0);
			}
			break;
		case 9: /* commit innermost */
			if (s.txn)
				txn_end(&s, 1);
			break;
		case 10: /* abort innermost */
			txn_end(&s, 0);
			break;
		case 11: /* begin nested txn */
			if (s.depth < 4)
				txn_begin(&s, s.txn);
			break;
		case 12: /* mdb_drop: empty (0) or delete (1) the DB */
			{
				unsigned del = rd8(&r) & 1;
				cur_close(&s);
				rc = mdb_drop(s.txn, s.dbi, del);
				(void)rc; /* a deleted DB is recreated by attach() */
				attach(&s);
			}
			break;
		case 13: /* commit everything, close and reopen the env */
			while (s.depth)
				txn_end(&s, 1);
			mdb_env_close(s.env);
			s.env = NULL;
			if (env_open(&s))
				goto out;
			break;
		case 14: /* read-only check of the whole DB inside the txn */
			fz_walk(s.txn, s.dbi, s.dbflags);
			break;
		case 15: /* mdb_get */
			read_key(&s, &r, &k, kbuf, &ik);
			mdb_get(s.txn, s.dbi, &k, &v);
			break;
		}
	}
	while (s.depth)
		txn_end(&s, 1);
	/* Read everything back from a fresh env (decrypt/verify for FZ_ENC). */
	if (s.env) {
		mdb_env_close(s.env);
		s.env = NULL;
	}
	if (!env_open(&s)) {
		MDB_txn *t;
		if (!mdb_txn_begin(s.env, NULL, MDB_RDONLY, &t)) {
			MDB_dbi d;
			if (!mdb_dbi_open(t, "fz", 0, &d))
				fz_walk(t, d, s.dbflags);
			mdb_txn_abort(t);
		}
	}

out:
	cur_close(&s);
	while (s.depth) {
		s.depth--;
		mdb_txn_abort(s.stack[s.depth]);
	}
	if (s.env)
		mdb_env_close(s.env);
	fz_cleanup(s.path);
	return 0;
}
