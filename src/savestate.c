/*
 * savestate.c - carry check state across a restart.
 *
 * Written at shutdown and checkpointed every few minutes in between,
 * so an unclean death (crash, OOM, power) costs minutes of state, not
 * everything since the last clean stop.
 *
 * A restart used to lose everything the daemon had learned: how long a
 * host had been down, how many consecutive failures it was at, and - the
 * one that gets somebody out of bed - whether anyone had already been
 * paged about it. A sysmond restarted during an outage would page again
 * for something it had already reported, which is exactly the moment when
 * a duplicate page is least welcome.
 *
 * WHAT IS SAVED
 *
 * Only the runtime state, and only the fields hard_copy() already carries
 * across a SIGHUP reload - that list is the existing answer to "what must
 * survive when the config is reloaded underneath us", and a restart is the
 * same question with a gap in the middle.
 *
 * The configured hostname, check type and port identify the target.
 * They are used only to match records. The config remains authoritative.
 * Version 1 recorded only a name, so it cannot distinguish replacements.
 *
 * WHY NOT XML
 *
 * sysmond emits XML and has never parsed any - there is no XML parser in
 * this daemon, and the state dump was write-only, so nothing needed one.
 * Reusing the XML would mean writing that parser, in C, to read a file
 * this daemon wrote itself. A line of "key=value" pairs needs strtoul()
 * and strchr(), tolerates fields being added or removed in either
 * direction, and cannot be got wrong in an interesting way.
 *
 * FORMAT
 *
 *   sysmon-state 2 <written> <objects>
 *   target=1:80:router.example lastcheck=0 downct=0 upct=42 ... name=core router
 *
 * The name comes last and takes the rest of the line, because an object
 * name may contain spaces and nothing else on the line may. Unknown keys
 * are skipped and missing keys are left at whatever the config gave them,
 * so an older daemon can read a newer file and the other way round.
 */

#include "config.h"

#define STATE_MAGIC	"sysmon-state"
#define STATE_VERSION	2
#define TARGET_MAGIC	"sysmon-targets"

/*
 * How old a checkpoint may be and still be worth having.
 *
 * "Down since Tuesday, already paged" is worth restoring on a box that
 * was rebooted for an upgrade. The same record a week later describes a
 * network that has since been rebuilt twice, and consecutive-failure
 * counts from then mean nothing at all. Twelve hours covers a planned
 * restart and a long night; beyond that the daemon starts clean and says
 * so rather than acting on stale beliefs.
 */
#define STATE_MAX_AGE	(12 * 60 * 60)

/* How often the watch loop checkpoints. Ten minutes bounds what an
   unclean death can forget to ten minutes of state changes. */
#define STATE_CHECKPOINT_SECS	(10 * 60)

/*
 * Which fields the line actually carried. A checkpoint written by another
 * version of this daemon may be missing some, and "missing" has to mean
 * "leave it as the config had it" rather than "set it to zero" - the
 * second is how a forward-compatible format quietly loses data.
 */
#define SEEN_LASTCHECK		(1u << 0)
#define SEEN_DOWNCT		(1u << 1)
#define SEEN_UPCT		(1u << 2)
#define SEEN_TOTALCHECKED	(1u << 3)
#define SEEN_TOTALDOWN		(1u << 4)
#define SEEN_CONTACTED		(1u << 5)
#define SEEN_ACKED		(1u << 6)
#define SEEN_LASTCONTACTED	(1u << 7)
#define SEEN_DEATHTIME		(1u << 8)
#define SEEN_LAST_UP		(1u << 9)
#define SEEN_LAST_RECOVERY	(1u << 10)

struct saved_state {
	unsigned int seen;
	char *name;
	char *target;
	unsigned int lastcheck;
	unsigned long downct;
	unsigned long upct;
	unsigned long totalchecked;
	unsigned long totaldown;
	bool contacted;
	bool acked;
	time_t lastcontacted;
	time_t deathtime;
	time_t last_up;
	time_t last_recovery;
	struct saved_state *next;
};

/* ------------------------------------------------------------------ */
/* Writing                                                              */
/* ------------------------------------------------------------------ */

/*
 * Write the checkpoint, atomically. A restart that reads a half-written
 * file would be worse than one that reads none, and a daemon being shut
 * down is exactly when a write is most likely to be interrupted.
 *
 * Returns the number of objects written, or -1 when nothing was written
 * (no path, or the write failed - which complains on its own). Quiet on
 * success: this also runs every few minutes from the watch loop, and a
 * routine checkpoint is not news.
 */
static long write_snapshot(const char *path, bool targets)
{
	char tmp[PATH_MAX + 16];
	int fd;
	FILE *fh;
	struct all_elements_list *here;
	unsigned long count = 0;

	if (path == NULL || *path == '\0')
		return -1;

	for (here = currenthead; here != NULL; here = here->next)
		count++;

	snprintf(tmp, sizeof(tmp), "%s.XXXXXXXX", path);
	fd = mkstemp(tmp);
	if (fd < 0 || (fh = fdopen(fd, "w")) == NULL)
	{
		if (fd >= 0) {
			int saved = errno;
			close(fd);
			unlink(tmp);
			errno = saved;
		}
		print_err(1, "save_state: cannot write %s: %s", tmp, strerror(errno));
		return -1;
	}

	fprintf(fh, "%s %d %lld %lu\n", targets ? TARGET_MAGIC : STATE_MAGIC,
		STATE_VERSION, (long long)time(NULL), count);

	for (here = currenthead; here != NULL; here = here->next)
	{
		struct hostinfo *d;

		if (here->value == NULL || here->value->data == NULL ||
			here->value->unique_name == NULL || here->value->data->hostname == NULL)
			continue;
		d = here->value->data;

		fprintf(fh, "target=%u:%u:%s ", d->type, d->port, d->hostname);
		if (targets) {
			fprintf(fh, "name=%s\n", here->value->unique_name);
			continue;
		}
		fprintf(fh, "lastcheck=%u downct=%lu upct=%lu totalchecked=%lu "
			"totaldown=%lu contacted=%d acked=%d lastcontacted=%lld "
			"deathtime=%lld last_up=%lld last_recovery=%lld name=%s\n",
			d->lastcheck, d->downct, d->upct, d->totalchecked,
			d->totaldown, d->contacted ? 1 : 0, d->acked ? 1 : 0,
			(long long)d->lastcontacted, (long long)d->deathtime,
			(long long)d->last_up, (long long)d->last_recovery,
			here->value->unique_name);
	}

	int failed = ferror(fh);
	if (fclose(fh) != 0 || failed)
	{
		print_err(1, "save_state: cannot finish writing %s", tmp);
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) == -1)
	{
		print_err(1, "save_state: cannot move %s into place: %s",
			path, strerror(errno));
		unlink(tmp);
		return -1;
	}
	return (long)count;
}

/* Capture identities only. The running old daemon still owns the
 * checkpoint and will save its final counters at graceful shutdown. */
long prepare_state_upgrade(const char *path)
{
	char targets[PATH_MAX];

	if (!path || !currenthead ||
	    snprintf(targets, sizeof(targets), "%s.targets", path) >= sizeof(targets))
		return -1;
	return write_snapshot(targets, TRUE);
}

static long write_state(const char *path)
{
	char targets[PATH_MAX];
	long count = write_snapshot(path, FALSE);

	/* Keep the map until a complete version 2 checkpoint is in place,
	 * including across a crash during the first ten minutes. */
	if (count >= 0 && snprintf(targets, sizeof(targets), "%s.targets", path) < sizeof(targets))
		unlink(targets);
	return count;
}

/*
 * The shutdown save: the same write, but announced - a stopping daemon
 * saying what it preserved is worth one syslog line.
 */
void save_state(const char *path)
{
	long count = write_state(path);

	if (count >= 0)
		print_err(0, "save_state: wrote %ld objects to %s", count, path);
}

/*
 * The periodic checkpoint. Shutdown-only saving meant a crash or power
 * loss lost everything since the last clean stop - and an unclean death
 * is exactly when the next start most needs to know who was already
 * paged. Called from the watch loop every pass; writes at most once per
 * STATE_CHECKPOINT_SECS, silently (failures still complain).
 */
void checkpoint_state(time_t now, const char *path)
{
	static time_t last = 0;

	if (path == NULL || *path == '\0')
		return;
	if (last == 0 || now < last)
	{
		/* First pass after start - load_state only just read this
		   file, so there is nothing new to write - or the clock
		   stepped backwards. Either way: (re)arm, wait a full
		   interval. */
		last = now;
		return;
	}
	if (now - last < STATE_CHECKPOINT_SECS)
		return;
	last = now;
	write_state(path);
}

/* ------------------------------------------------------------------ */
/* Reading                                                              */
/* ------------------------------------------------------------------ */

static void free_saved(struct saved_state *head)
{
	struct saved_state *next;

	while (head != NULL)
	{
		next = head->next;
		if (head->name != NULL)
			FREE(head->name);
		if (head->target != NULL)
			FREE(head->target);
		FREE(head);
		head = next;
	}
}

/*
 * Pull "key=value" out of a line, one pair at a time. Returns a pointer
 * past the pair, or NULL at the end of the line.
 */
static char *next_pair(char *p, char **key, char **val)
{
	char *eq, *sp;

	while (*p == ' ' || *p == '\t')
		p++;
	if (*p == '\0')
		return NULL;

	eq = strchr(p, '=');
	if (eq == NULL)
		return NULL;
	*eq = '\0';
	*key = p;

	/* "name" takes the rest of the line: an object name may contain a
	   space, and nothing else on the line may. */
	if (strcmp(p, "name") == 0)
	{
		*val = eq + 1;
		return NULL;
	}

	sp = strchr(eq + 1, ' ');
	if (sp != NULL)
		*sp = '\0';
	*val = eq + 1;
	return (sp != NULL) ? sp + 1 : NULL;
}

static struct saved_state *read_state(const char *path, time_t now, bool identities)
{
	FILE *fh;
	char line[LARGE_TEMPBUF_SIZE];
	struct saved_state *head = NULL, *targets = NULL;
	char magic[32];
	unsigned long rows = 0;
	int version = 0;
	long long written = 0;
	unsigned long claimed = 0;

	fh = fopen(path, "r");
	if (fh == NULL)
		return NULL; /* no checkpoint is normal - a first start */

	if (fgets(line, sizeof(line), fh) == NULL ||
		sscanf(line, "%31s %d %lld %lu",
			magic, &version, &written, &claimed) != 4 ||
		strcmp(magic, identities ? TARGET_MAGIC : STATE_MAGIC) != 0)
	{
		print_err(1, "load_state: %s is not a state file; ignoring it", path);
		fclose(fh);
		return NULL;
	}
	if (version != STATE_VERSION && (identities || version != 1))
	{
		print_err(1, "load_state: %s is version %d, this daemon writes %d; "
			"starting clean", path, version, STATE_VERSION);
		fclose(fh);
		return NULL;
	}
	if (written > now || written < (long long)now - STATE_MAX_AGE)
	{
		print_err(1, "load_state: %s is %lld hours old; starting clean rather "
			"than acting on it", path,
			(long long)((now - (time_t)written) / 3600));
		fclose(fh);
		return NULL;
	}

	if (version == 1) {
		char map[PATH_MAX];
		/* An identity map must predate the final legacy checkpoint. */
		if (snprintf(map, sizeof(map), "%s.targets", path) < sizeof(map))
			targets = read_state(map, (time_t)written, TRUE);
		if (targets == NULL) {
			print_err(1, "load_state: no usable pre-upgrade target map for %s", path);
			fclose(fh);
			return NULL;
		}
	}

	while (fgets(line, sizeof(line), fh) != NULL)
	{
		struct saved_state *s;
		char *p, *key, *val;
		char *nl = strchr(line, '\n');

		if (nl == NULL) {
			/* Never restore a truncated name or the tail of a long row. */
			int ch;
			while ((ch = fgetc(fh)) != EOF && ch != '\n')
				;
			continue;
		}
		*nl = '\0';
		if (line[0] == '\0')
			continue;

		s = MALLOC(sizeof(struct saved_state), "savestate:entry");
		if (s == NULL)
			break;
		memset(s, 0, sizeof(*s));

		p = line;
		while (p != NULL)
		{
			p = next_pair(p, &key, &val);
			if (key == NULL || val == NULL)
				break;

			/* Unknown keys fall through untouched, which is what lets
			   this file be read by a daemon older or newer than the one
			   that wrote it. */
			if (strcmp(key, "name") == 0)
				s->name = STRDUP((unsigned char *)val, "savestate:name");
			else if (version == STATE_VERSION && strcmp(key, "target") == 0 && s->target == NULL)
				s->target = STRDUP(val, "savestate:target");
			else if (strcmp(key, "lastcheck") == 0)
			{
				s->lastcheck = (unsigned int)strtoul(val, NULL, 10);
				s->seen |= SEEN_LASTCHECK;
			}
			else if (strcmp(key, "downct") == 0)
			{
				s->downct = strtoul(val, NULL, 10);
				s->seen |= SEEN_DOWNCT;
			}
			else if (strcmp(key, "upct") == 0)
			{
				s->upct = strtoul(val, NULL, 10);
				s->seen |= SEEN_UPCT;
			}
			else if (strcmp(key, "totalchecked") == 0)
			{
				s->totalchecked = strtoul(val, NULL, 10);
				s->seen |= SEEN_TOTALCHECKED;
			}
			else if (strcmp(key, "totaldown") == 0)
			{
				s->totaldown = strtoul(val, NULL, 10);
				s->seen |= SEEN_TOTALDOWN;
			}
			else if (strcmp(key, "contacted") == 0)
			{
				s->contacted = (strtol(val, NULL, 10) != 0);
				s->seen |= SEEN_CONTACTED;
			}
			else if (strcmp(key, "acked") == 0)
			{
				s->acked = (strtol(val, NULL, 10) != 0);
				s->seen |= SEEN_ACKED;
			}
			else if (strcmp(key, "lastcontacted") == 0)
			{
				s->lastcontacted = (time_t)strtoll(val, NULL, 10);
				s->seen |= SEEN_LASTCONTACTED;
			}
			else if (strcmp(key, "deathtime") == 0)
			{
				s->deathtime = (time_t)strtoll(val, NULL, 10);
				s->seen |= SEEN_DEATHTIME;
			}
			else if (strcmp(key, "last_up") == 0)
			{
				s->last_up = (time_t)strtoll(val, NULL, 10);
				s->seen |= SEEN_LAST_UP;
			}
			else if (strcmp(key, "last_recovery") == 0)
			{
				s->last_recovery = (time_t)strtoll(val, NULL, 10);
				s->seen |= SEEN_LAST_RECOVERY;
			}
		}

		if (s->name && targets) {
			struct saved_state *id;
			for (id = targets; id; id = id->next) {
				if (strcmp(s->name, id->name) == 0) {
					s->target = STRDUP(id->target, "savestate:legacy target");
					break;
				}
			}
		}
		if (s->name == NULL || s->target == NULL)
		{
			free_saved(s);
			continue;
		}
		s->next = head;
		head = s;
		rows++;
	}
	free_saved(targets);
	if (ferror(fh) || ((identities || version == 1) && rows != claimed)) {
		print_err(1, "load_state: incomplete upgrade input %s", path);
		free_saved(head);
		head = NULL;
	}
	fclose(fh);
	return head;
}

/*
 * Put the saved state back onto a freshly loaded tree.
 *
 * Use the same identity as find_match() during a reload. An object
 * name can be reused for a different service between restarts.
 */
static bool same_target(const char *target, const struct hostinfo *host)
{
	char prefix[64];
	int n = snprintf(prefix, sizeof(prefix), "%u:%u:", host->type, host->port);
	return n > 0 && (size_t)n < sizeof(prefix) &&
	    strncmp(target, prefix, n) == 0 &&
	    strcmp(target + n, (const char *)host->hostname) == 0;
}

void load_state(const char *path)
{
	struct saved_state *saved, *s;
	struct all_elements_list *here;
	unsigned long restored = 0, missing = 0;
	time_t now = time(NULL);

	if (path == NULL || *path == '\0' || currenthead == NULL)
		return;

	saved = read_state(path, now, FALSE);
	if (saved == NULL)
		return;

	for (here = currenthead; here != NULL; here = here->next)
	{
		if (here->value == NULL || here->value->data == NULL ||
			here->value->unique_name == NULL || here->value->data->hostname == NULL)
			continue;

		for (s = saved; s != NULL; s = s->next)
		{
			if (strcmp(s->name, (char *)here->value->unique_name) != 0 ||
			    !same_target(s->target, here->value->data))
				continue;

			/* Only what the line actually carried. */
			if (s->seen & SEEN_LASTCHECK)
				here->value->data->lastcheck = s->lastcheck;
			if (s->seen & SEEN_DOWNCT)
				here->value->data->downct = s->downct;
			if (s->seen & SEEN_UPCT)
				here->value->data->upct = s->upct;
			if (s->seen & SEEN_TOTALCHECKED)
				here->value->data->totalchecked = s->totalchecked;
			if (s->seen & SEEN_TOTALDOWN)
				here->value->data->totaldown = s->totaldown;
			if (s->seen & SEEN_CONTACTED)
				here->value->data->contacted = s->contacted;
			if (s->seen & SEEN_ACKED)
				here->value->data->acked = s->acked;
			if (s->seen & SEEN_LASTCONTACTED)
				here->value->data->lastcontacted = s->lastcontacted;
			if (s->seen & SEEN_DEATHTIME)
				here->value->data->deathtime = s->deathtime;
			if (s->seen & SEEN_LAST_UP)
				here->value->data->last_up = s->last_up;
			if (s->seen & SEEN_LAST_RECOVERY)
				here->value->data->last_recovery = s->last_recovery;
			restored++;
			break;
		}
		if (s == NULL)
			missing++;
	}

	free_saved(saved);
	print_err(1, "load_state: restored %lu objects from %s (%lu had no saved "
		"state and start clean)", restored, path, missing);
}
