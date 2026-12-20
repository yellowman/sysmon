/*
 * savestate_test.c - the checkpoint that carries check state across a
 * restart.
 *
 * This file is written by the daemon and read by the daemon, in a
 * directory it owns, so it is not exposed the way the trap decoder is.
 * What it is exposed to is a disk that filled up mid-write, a machine
 * that lost power, and a version of sysmond that is not the one that
 * wrote it - and the consequence of getting any of those wrong is a
 * monitoring daemon that comes back believing something false about
 * whether it has already paged somebody.
 *
 * So the cases here are all about a file that is not what was expected:
 * truncated, from the future, too old, garbage, or missing fields.
 */

#include "config.h"

/* Daemon stand-ins. Kept short on purpose. */
bool debug = 0;
struct all_elements_list *currenthead = NULL;

void print_err(int a, const char *fmt, ...) { (void)a; (void)fmt; }
void *MALLOC(size_t n, char *why) { (void)why; return malloc(n); }
void FREE(void *p) { free(p); }
void *STRDUP(char *s, char *why) { (void)why; return strdup(s); }

static int failures = 0;

static void check(int cond, const char *what)
{
	if (!cond)
	{
		fprintf(stderr, "FAIL: %s\n", what);
		failures++;
	}
}

/* ------------------------------------------------------------------ */

static char statepath[512];

/* Build a tree of named objects, all with clean state. */
static void make_tree(const char **names, int n)
{
	int i;

	currenthead = NULL;
	for (i = n - 1; i >= 0; i--)
	{
		struct all_elements_list *e = calloc(1, sizeof(*e));
		struct graph_elements *g = calloc(1, sizeof(*g));
		struct hostinfo *h = calloc(1, sizeof(*h));

		h->hostname = (unsigned char *)"localhost";
		h->type = SYSM_TYPE_TCP;
		h->port = 80;
		g->data = h;
		g->unique_name = (unsigned char *)strdup(names[i]);
		e->value = g;
		e->next = currenthead;
		currenthead = e;
	}
}

static struct hostinfo *find(const char *name)
{
	struct all_elements_list *e;

	for (e = currenthead; e != NULL; e = e->next)
	{
		if (strcmp((char *)e->value->unique_name, name) == 0)
			return e->value->data;
	}
	return NULL;
}

static void free_tree_local(void)
{
	struct all_elements_list *e = currenthead, *n;

	while (e != NULL)
	{
		n = e->next;
		free(e->value->unique_name);
		free(e->value->data);
		free(e->value);
		free(e);
		e = n;
	}
	currenthead = NULL;
}

static void writefile(const char *body)
{
	FILE *fh = fopen(statepath, "w");

	if (fh == NULL)
	{
		fprintf(stderr, "FAIL: cannot write %s\n", statepath);
		failures++;
		return;
	}
	fputs(body, fh);
	fclose(fh);
}

static void header(char *out, size_t outlen, int version, long age, int count)
{
	snprintf(out, outlen, "sysmon-state %d %lld %d\n", version,
		(long long)(time(NULL) - age), count);
}

/* ------------------------------------------------------------------ */

/* The whole point: a restart must not forget that it already paged. */
static void test_round_trip(void)
{
	static const char *names[] = { "core", "leaf" };
	char body[1024], hdr[128];
	struct hostinfo *h;

	make_tree(names, 2);
	find("core")->downct = 7;
	find("core")->contacted = TRUE;
	find("core")->deathtime = 1700000000;
	find("core")->totaldown = 3;
	find("leaf")->upct = 99;
	save_state(statepath);
	free_tree_local();

	/* A fresh tree, as a restart would produce it. */
	make_tree(names, 2);
	check(find("core")->downct == 0, "a fresh tree starts clean");
	load_state(statepath);

	h = find("core");
	check(h->downct == 7, "downct came back");
	check(h->contacted == TRUE, "the already-paged flag came back");
	check(h->deathtime == 1700000000, "deathtime came back");
	check(h->totaldown == 3, "totaldown came back");
	check(find("leaf")->upct == 99, "the second object came back too");
	free_tree_local();

	(void)body; (void)hdr;
}

/* An object name may contain a space; nothing else on the line may. */
static void test_name_with_spaces(void)
{
	static const char *names[] = { "core router eth1/1" };
	struct hostinfo *h;

	make_tree(names, 1);
	find("core router eth1/1")->downct = 4;
	save_state(statepath);
	free_tree_local();

	make_tree(names, 1);
	load_state(statepath);
	h = find("core router eth1/1");
	check(h != NULL && h->downct == 4, "a name with spaces round-trips");
	free_tree_local();
}

/*
 * Fields the writer did not write, and fields the reader does not know.
 * Both have to be survivable, because that is what lets one version of
 * this daemon read another's file.
 */
static void test_partial_and_unknown_fields(void)
{
	static const char *names[] = { "core" };
	char body[512], hdr[128];
	struct hostinfo *h;

	header(hdr, sizeof(hdr), 2, 60, 1);
	snprintf(body, sizeof(body),
		"%starget=1:80:localhost downct=5 somethingnew=12345 name=core\n", hdr);
	writefile(body);

	make_tree(names, 1);
	find("core")->upct = 42;   /* not in the file: must be left alone */
	load_state(statepath);
	h = find("core");
	check(h->downct == 5, "a field that is present is restored");
	check(h->upct == 42, "a field the file omits is left as the config had it");
	check(h->contacted == FALSE, "an omitted flag is not invented");
	free_tree_local();
}

/* Every way the file can be wrong must end in "start clean", never in
   half-applied state. */
static void test_rejections(void)
{
	static const char *names[] = { "core" };
	char body[512], hdr[128];

	/* not a state file at all */
	writefile("this is not a state file at all\ndowct=1 name=core\n");
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 0, "garbage is ignored");
	free_tree_local();

	/* Name-only state cannot identify the monitored endpoint. */
	header(hdr, sizeof(hdr), 1, 60, 1);
	snprintf(body, sizeof(body), "%sdownct=9 acked=1 name=core\n", hdr);
	writefile(body);
	make_tree(names, 1);
	load_state(statepath);
	check(!find("core")->acked && !find("core")->downct, "skip v1 state");
	free_tree_local();

	/* a version this daemon does not write */
	header(hdr, sizeof(hdr), 99, 60, 1);
	snprintf(body, sizeof(body), "%starget=1:80:localhost downct=5 name=core\n", hdr);
	writefile(body);
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 0, "a future version is ignored");
	free_tree_local();

	/* older than the daemon is willing to believe */
	header(hdr, sizeof(hdr), 2, 48 * 60 * 60, 1);
	snprintf(body, sizeof(body), "%starget=1:80:localhost downct=5 name=core\n", hdr);
	writefile(body);
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 0, "a stale checkpoint is ignored");
	free_tree_local();

	/* truncated mid-line, as a full disk would leave it */
	header(hdr, sizeof(hdr), 2, 60, 2);
	snprintf(body, sizeof(body), "%starget=1:80:localhost downct=5 name=core\ndownct=9 upc", hdr);
	writefile(body);
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 5,
		"a complete line before the truncation is still used");
	free_tree_local();

	/* a line with no name is not attributable to anything */
	header(hdr, sizeof(hdr), 2, 60, 1);
	snprintf(body, sizeof(body), "%starget=1:80:localhost downct=5 upct=2\n", hdr);
	writefile(body);
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 0, "a nameless line is dropped");
	free_tree_local();

	/* no file at all - a first start */
	unlink(statepath);
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 0, "a missing checkpoint is not an error");
	free_tree_local();
}

/*
 * An object in the config that the checkpoint has never heard of - newly
 * added, or renamed - must start clean rather than inherit somebody
 * else's state.
 */
static void test_unknown_object(void)
{
	static const char *before[] = { "core" };
	static const char *after[] = { "core", "brandnew" };

	make_tree(before, 1);
	find("core")->downct = 6;
	save_state(statepath);
	free_tree_local();

	make_tree(after, 2);
	load_state(statepath);
	check(find("core")->downct == 6, "the known object is restored");
	check(find("brandnew")->downct == 0, "a new object starts clean");
	free_tree_local();
}

static void test_legacy_upgrade(void)
{
	const char *names[] = { "same host", "replaced" };
	char hdr[128], body[1024], map[600];
	struct hostinfo *h;

	snprintf(map, sizeof(map), "%s.targets", statepath);
	make_tree(names, 2);
	check(prepare_state_upgrade(statepath) == 2, "snapshot both old targets");
	free_tree_local();

	/* The old daemon writes its final counters after the map is made. */
	header(hdr, sizeof(hdr), 1, 0, 2);
	snprintf(body, sizeof(body), "%slastcheck=4 downct=12 acked=1 contacted=1 "
	    "deathtime=12345 lastcontacted=12500 name=same host\n"
	    "lastcheck=1 downct=9 acked=1 contacted=1 name=replaced\n", hdr);
	writefile(body);
	make_tree(names, 2);
	find("replaced")->port = 443;
	load_state(statepath);
	h = find("same host");
	check(h->lastcheck == 4 && h->downct == 12 && h->acked && h->contacted &&
	    h->deathtime == 12345 && h->lastcontacted == 12500,
	    "preserve legacy outage and notification history");
	h = find("replaced");
	check(!h->acked && !h->contacted && !h->downct, "do not transfer a legacy outage");
	save_state(statepath);
	check(access(map, F_OK) != 0, "retire the map after successful v2 save");
	free_tree_local();

	make_tree(names, 2);
	load_state(statepath);
	check(find("same host")->deathtime == 12345 && find("same host")->acked,
	    "second restart needs no map");
	free_tree_local();
}

static void test_replaced_target(void)
{
	const char *names[] = { "port", "address", "type", "same" };
	int i;

	make_tree(names, 4);
	for (i = 0; i < 4; i++) {
		struct hostinfo *h = find(names[i]);
		h->acked = h->contacted = TRUE;
		h->downct = 9;
	}
	save_state(statepath);
	free_tree_local();
	make_tree(names, 4);
	find("port")->port = 8080;
	find("address")->hostname = (unsigned char *)"127.0.0.2";
	find("type")->type = SYSM_TYPE_UDP;
	load_state(statepath);
	for (i = 0; i < 3; i++) {
		struct hostinfo *h = find(names[i]);
		check(!h->acked && !h->contacted && !h->downct, "new target starts clean");
	}
	check(find("same")->acked && find("same")->contacted &&
	    find("same")->downct == 9, "unchanged target keeps its outage");
	free_tree_local();
}

/*
 * The periodic checkpoint must pace itself: nothing on the first pass
 * (load_state only just read the file), nothing inside the interval,
 * a write once the interval has elapsed, and a clock that steps
 * backwards re-arms rather than stalling forever or writing wildly.
 */
static void test_checkpoint_pacing(void)
{
	static const char *names[] = { "core" };
	time_t t0 = 1700000000;

	make_tree(names, 1);
	find("core")->downct = 5;
	unlink(statepath);

	checkpoint_state(t0, statepath);
	check(access(statepath, F_OK) != 0, "the first pass arms, never writes");

	checkpoint_state(t0 + 599, statepath);
	check(access(statepath, F_OK) != 0, "inside the interval nothing is written");

	checkpoint_state(t0 + 600, statepath);
	check(access(statepath, F_OK) == 0, "the interval elapsing writes the checkpoint");

	/* The checkpoint is a real one: a fresh tree can read it back. */
	free_tree_local();
	make_tree(names, 1);
	load_state(statepath);
	check(find("core")->downct == 5, "the checkpoint round-trips");

	/* Clock steps backwards: re-arm, then honour the interval again. */
	unlink(statepath);
	checkpoint_state(t0 - 5000, statepath);
	check(access(statepath, F_OK) != 0, "a backwards clock re-arms instead of writing");
	checkpoint_state(t0 - 5000 + 600, statepath);
	check(access(statepath, F_OK) == 0, "the re-armed interval writes again");

	free_tree_local();
}

int main(void)
{
	char dir[] = "/tmp/sysmon-savestate-XXXXXX";

	if (mkdtemp(dir) == NULL)
	{
		fprintf(stderr, "cannot make a temp dir\n");
		return 1;
	}
	snprintf(statepath, sizeof(statepath), "%s/sysmond.state", dir);

	test_round_trip();
	test_name_with_spaces();
	test_partial_and_unknown_fields();
	test_rejections();
	test_unknown_object();
	test_replaced_target();
	test_legacy_upgrade();
	test_checkpoint_pacing();

	unlink(statepath);
	rmdir(dir);

	if (failures != 0)
	{
		fprintf(stderr, "savestate: %d check(s) failed\n", failures);
		return 1;
	}
	printf("savestate: all checks passed\n");
	return 0;
}
