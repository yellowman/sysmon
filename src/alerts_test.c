/* Exercise the real check handler without sending any notifications. */
#define main daemon_entry
#define page_someone record_page
#include "syswatch.c"
#undef main
#undef page_someone
#include <assert.h>

static int pages;

void record_page(struct hostinfo *host, int state, time_t now)
{
	assert(state == SYSM_CONTACT_DOWN);
	pages++;
	host->contacted = TRUE;
	host->lastcontacted = now;
}

static void test_outage(int alternate)
{
	struct hostinfo host = {0};
	struct monitorent check = {0};
	int i;

	check.checkent = &host;
	check.unique_name = "test";
	host.max_down = 4;
	host.contact_when = SYSM_CONTACT_DOWN;
	pages = 0;
	for (i = 0; i < 8; i++) {
		check.retval = alternate && i % 2 ? SYSM_CONNREF : SYSM_TIMEDOUT;
		handle_retval(&check, 100 + i);
		assert(host.lastcheck == check.retval);
		assert(host.deathtime == 100);
		assert(host.downct == i + 1 && host.totaldown == i + 1);
		assert(pages == (i >= 3));
	}
	check.retval = SYSM_OK;
	handle_retval(&check, 110);
	assert(host.downct == 0 && !host.contacted && host.last_recovery == 110);
	check.retval = SYSM_TIMEDOUT;
	handle_retval(&check, 111);
	assert(host.downct == 1 && host.deathtime == 111 && pages == 1);
	check.retval = SYSM_OK;
	handle_retval(&check, 112);
	assert(host.last_recovery == 112 && host.totaldown == 9);
}

static void test_reload(void)
{
	const char *valid = "root = \"a\";\nobject a {\n ip \"127.0.0.1\";\n"
	    " type tcp;\n port 1;\n desc \"updated\";\n};\n";
	const char *invalid[] = {
		NULL, "", "root = \"missing\";\n",
		"root = \"missing\";\nobject a {\n ip \"127.0.0.1\";\n type ping;\n};\n",
		"object b {\n ip \"127.0.0.1\";\n type ping;\n};\n",
		"object b {\n type tcp;\n};\n",
		"object b {\n ip \"127.0.0.1\";\n};\n",
		"object b {\n ip \"127.0.0.1\";\n type ping;\n queuetime 0;\n};\n",
		"object b {\n ip \"127.0.0.1\";\n type ping;\n contact_on typo;\n};\n",
		"object b {\n",
		"include \"/nonexistent/sysmon-missing-include\";\n"
	};
	struct graph_elements *root = configed_root;
	struct hostinfo *a = root->data;
	char path[] = "/tmp/sysmon-reload.XXXXXXXX";
	char original[PATH_MAX];
	int fd = mkstemp(path);
	size_t i;
	FILE *file;

	assert(fd >= 0);
	close(fd);
	unlink(path);
	snprintf(original, sizeof(original), "%s", confset_path(0));
	a->acked = TRUE;
	a->downct = 7;
	/* Keep one pending check while trying each rejected configuration. */
	queue_check(a, root->unique_name);
	assert(numqueued == 1);
	for (i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++) {
		if (invalid[i]) {
			file = fopen(path, "w");
			assert(file);
			if (i >= 5) fputs(valid, file);
			fputs(invalid[i], file);
			assert(fclose(file) == 0);
		}
		struct all_elements_list *result = sync_after_sighup(currenthead, path);
		assert(result == currenthead && badconfig);
		assert(parser_head == currenthead && configed_root == root);
		assert(find_object_by_name("a")->data == a);
		assert(a->acked && a->downct == 7 && a->queued && numqueued == 1);
		assert(confset_count() == 1 && !strcmp(confset_path(0), original));
	}
	file = fopen(path, "w");
	assert(file);
	fputs(valid, file);
	assert(fclose(file) == 0);
	currenthead = sync_after_sighup(currenthead, path);
	unlink(path);
	assert(!badconfig && numqueued == 0 && parser_head == currenthead);
	a = configed_root->data;
	assert(!strcmp((char *)a->message, "updated"));
	assert(a->acked && a->downct == 7);
	assert(a->queuetime == DEFAULT_QUEUETIME && a->pageinterval == -1);
}

static void test_options(void)
{
	char path[] = "/tmp/sysmon-options.XXXXXXXX";
	int fd = mkstemp(path);
	FILE *file;
	struct hostinfo *a, *b, *c;

	assert(fd >= 0);
	file = fdopen(fd, "w");
	assert(file != NULL);
	fputs("root = \"a\";\nconfig queuetime 60;\nconfig numfailures 5;\nconfig pageinterval 60;\n"
	    "object a {\n ip \"127.0.0.1\";\n type tcp;\n port 1;\n desc \"a\";\n"
	    " contact_on up;\n queuetime 20;\n group \"first\";\n numfailures 2;\n pageinterval 15;\n};\n"
	    "object b {\n ip \"127.0.0.1\";\n type tcp;\n port 2;\n desc \"b\";\n"
	    " dep \"a\";\n contact_on \"down\";\n config queuetime 30;\n config numfailures 3;\n config pageinterval 0;\n};\n"
	    "object c {\n ip \"127.0.0.1\";\n type tcp;\n port 3;\n desc \"c\";\n"
	    " dep \"a\";\n};\n", file);
	assert(fclose(file) == 0);
	currenthead = loadconfig(path);
	unlink(path);
	assert(!badconfig && currenthead);
	update_globs_from_parser();
	a = find_object_by_name("a")->data;
	b = find_object_by_name("b")->data;
	c = find_object_by_name("c")->data;
	assert(a->contact_when == SYSM_CONTACT_UP && a->queuetime == 20);
	assert(b->contact_when == SYSM_CONTACT_DOWN && b->queuetime == 30);
	assert(c->contact_when == (SYSM_CONTACT_UP | SYSM_CONTACT_DOWN));
	assert(c->queuetime == 60 && queuetime == 60);
	assert(a->group && !b->group && !c->group);
	assert(a->max_down == 2 && a->pageinterval == 15);
	assert(b->max_down == 3 && b->pageinterval == 0);
	assert(c->max_down == 5 && c->pageinterval == -1 && pageinterval == 60);

	pages = 0;
	b->lastcheck = SYSM_TIMEDOUT;
	b->contacted = TRUE;
	b->lastcontacted = 100;
	periodic_page(4000);
	assert(pages == 0);
	pageinterval = 0;
	a->lastcheck = SYSM_TIMEDOUT;
	a->contacted = TRUE;
	a->lastcontacted = 100;
	do_tree_periodic(999);
	assert(pages == 0);
	do_tree_periodic(1000);
	assert(pages == 1);
	test_reload();
	free_tree(currenthead);
}

int main(void)
{
	myname = "alerts-test";
	do_syslog = FALSE;
	set_defaults();
	test_outage(0);
	test_outage(1);
	test_options();
	puts("alerts: all checks passed");
	return 0;
}
