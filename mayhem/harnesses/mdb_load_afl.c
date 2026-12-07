/* mdb_load_afl: runs upstream's mdb_load tool on the fuzz input file
 * (`mdb_load -n -L -f <input> <fresh env>`), i.e. its text dump parser
 * (readhdr: VERSION/format/database/type/mapsize/db_pagesize/flags lines;
 * readline/unhex for the records) and the puts into a fresh environment.
 *
 * mdb_load.c is compiled unchanged with its main renamed to mdb_load_main.
 * mdb_load exit()s on malformed input, so this is a file-input (AFL) target:
 * one process per input.  The fresh env lives in a private mkdtemp() dir
 * that an atexit() handler removes, so every input starts from nothing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int mdb_load_main(int argc, char *argv[]);

static char dir[4096], env[4200], lock[4300];

static void cleanup(void)
{
	unlink(env);
	unlink(lock);
	rmdir(dir);
}

int main(int argc, char *argv[])
{
	const char *t = getenv("TMPDIR");
	char *args[7];

	if (argc != 2) {
		fprintf(stderr, "usage: %s <dump file>\n", argv[0]);
		return 2;
	}
	snprintf(dir, sizeof(dir), "%s/mdbload-XXXXXX", (t && *t) ? t : "/tmp");
	if (!mkdtemp(dir))
		return 2;
	snprintf(env, sizeof(env), "%s/data.mdb", dir);
	snprintf(lock, sizeof(lock), "%s-lock", env);
	atexit(cleanup);
	args[0] = "mdb_load";
	args[1] = "-n";
	args[2] = "-L";
	args[3] = "-f";
	args[4] = argv[1];
	args[5] = env;
	args[6] = NULL;
	return mdb_load_main(6, args);
}
