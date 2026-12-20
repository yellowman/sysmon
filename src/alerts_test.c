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

int main(void)
{
	test_outage(0);
	test_outage(1);
	puts("alerts: all checks passed");
	return 0;
}
