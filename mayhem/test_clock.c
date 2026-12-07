/* Fixed clock for upstream's mtest*.c self-tests: they seed rand() with srand(time(NULL)), and
 * about 1 in 20 seeds legitimately deletes every record, which made mayhem/test.sh flaky.
 * build.sh compiles those tests with -Dtime=lmdb_test_time so they all use this seed. */
#include <time.h>
time_t lmdb_test_time(time_t *t) { time_t v = 1; if (t) *t = v; return v; }
