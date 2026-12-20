/* fix solaris lex issues we hope */
%option noyywrap
%e 6500
%p 6500
%n 6500
%{

#define YY_DECL int sysmon_conf_yylex(void)


/* include our config header.  nothing else should be #included here */
#include "config.h"

/* All options for the object currently being read. A new object starts
 * from these defaults even after a rejected object or a config reload. */
static struct object_options {
	char *name;
	char *pmesg;
	char *ip;
	char *type;
	int i_type;
	char *port;
	int i_port;
	int i_numfailures;
	char *desc;
	char *group;
	char *dns_query;
	bool dns_aa;
	bool dns_recursion;
	char *spawn;
	char *contact;
	int when;
	char *child;
	bool reverse;
	bool snmp_octets;
	bool trap_alert;
	char *rtt_threshold;
	int i_rtt_threshold;
	char *pktloss_tolerance;
	int i_pktloss_tolerance;
	char *jitter_threshold;
	int i_jitter_threshold;
	char *rtt_samples;
	int i_rtt_samples;
	char *rtt_interval;
	int i_rtt_interval;
	struct nei_list *dep;
	struct nei_list *dep_tmp;
	char *page;
	char *also;
	char *secret;
	char *username;
	char *community;
	char *oid;
	char *snmp_oid_sec;
	char *snmp_type;
	int snmp_version;
	int i_snmp_type;
	char *snmp_low;
	char *snmp_high;
	char *snmp_exact;
	char *snmp_rate;
	unsigned long i_snmp_low;
	unsigned long i_snmp_high;
	unsigned long i_snmp_exact;
	unsigned long i_snmp_rate;
	char *password;
	char *url;
	char *urltext;
	int i_queuetime;
	int i_pageinterval;
} obj;

static const struct object_options object_defaults = {
	.i_type = -1,
	.i_numfailures = -1,
	.when = SYSM_CONTACT_DOWN | SYSM_CONTACT_UP,
	.i_rtt_threshold = RTT_DEFAULT_THRESHOLD_MS,
	.i_pktloss_tolerance = -1,
	.i_rtt_samples = 5,
	.i_rtt_interval = RTT_DEFAULT_INTERVAL_MS,
	.snmp_version = SNMP_VERSION_2C,
	.i_snmp_type = -1,
	.i_queuetime = -1,
	.i_pageinterval = -1,
};

/* parser global variables required */
char *parser_pos1, *parser_pos2;
char *parser_pmesg = NULL;
char *parser_root = NULL;
int parser_i_numfailures = -1;
char *parser_minnumfailures = NULL;
int parser_i_minnumfailures = -1;
char *parser_flaptime = NULL;
int parser_i_flaptime = -1;
int parser_html_refresh = 60;
bool parser_catch_snmptrap = FALSE;
char *parser_sender = NULL;
char *parser_subject = NULL;
char *parser_upcolor = NULL;
char *parser_downcolor = NULL;
char *parser_recentcolor = NULL;
char *parser_replyto = NULL;
char *parser_errorsto = NULL;
char *parser_header = NULL;
char *parser_authkey = NULL;
char *parser_sitename = NULL;
char *parser_aggregator = NULL;
char *parser_agg_token = NULL;
char *parser_agg_ca = NULL;
char *parser_statedir = NULL;
int parser_listenport = -1;   /* -1 = not configured; 0 = explicitly off */
char *parser_sitedesc = NULL;
char *parser_savestate = NULL;
char *parser_statusfile = NULL;
char *parser_statustempdir = NULL;
char *parser_cssfile = NULL;
char *parser_pidfile = NULL;
char *parser_logging = NULL;
int parser_logging_fac;
int parser_statusfile_type;
char *parser_dateformat = NULL;
char *parser_include = NULL;
char *parser_value = NULL;
char *parser_eq = NULL;
int parser_i_queuetime = -1;
int parser_i_dnsexpire;
char *parser_dnsexpire = NULL;
int parser_i_dnslog;
char *parser_dnslog = NULL;
int parser_i_pageinterval = -1;
int parser_i_maxqueued;
char *parser_maxqueued = NULL;
int parser_showupalso; /*  */
int parser_nologconnects;
int parser_nosubject;
int temp_int;
int line_no;
char *temp_char;
char *current_parsing_filename;

/* Spawn command definitions tracking */
bool parser_in_spawns_block = FALSE;
char *parser_spawn_name = NULL;
char *parser_spawn_command = NULL;

/* end parser global variables */

/* Function definitions that are found later in the program */
static void reset_object(void);
void add_object();
void open_new_file(char *, FILE *);
void free_struct_nei_list(struct nei_list *);
void fixup_lineno();
void parser_error(char *file_name, int line, char *msg);

/* end function predefs */

/* external variables not found in config.h */

extern struct all_elements_list *parser_head;

/* end external declarations not found in config.h */


%}

WS	[\t ]

%%

[;#].*\n	{ if (debug) print_err(1, "ignoring line %d - comments", line_no); line_no++; }	/* Ignore comments */

[\t ]+       /* ignore whitespace */


[\n]    { 
	if (debug) 
		print_err(1, "ignoring line %d - newline", line_no); 
	line_no++;
}   /* ignore newlines */


set[\t ]+[^;]+{WS}*;       {

  /* Search for extra newlines that are not being counted */
  fixup_lineno();
  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1 = parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_eq != NULL)
  {
        FREE(parser_eq);
  }
  parser_eq = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_eq");
  strncpy( parser_eq, parser_pos1, parser_pos2 - parser_pos1 );

  parser_eq[ parser_pos2 - parser_pos1 ] = '\0';


  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ' ' );
  if (parser_value != NULL)
  {
        FREE(parser_value);
  }
  parser_value = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_value");
  strncpy( parser_value, parser_pos1, parser_pos2 - parser_pos1 );

  parser_value[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug) 
    print_err(0, "value equals : \"%s\" = \"%s\"", parser_value, parser_eq); 

  /* Set the variable */
  do_set(parser_value, parser_eq);
}

include\ [^;]+{WS}*;          {

  /* Search for extra newlines that are not being counted */
  fixup_lineno();
  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (parser_include != NULL)
  {
        FREE(parser_include);
  }
  parser_include = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_include");

  strncpy( parser_include, parser_pos1, parser_pos2 - parser_pos1 );
  parser_include[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "parser.l:including file : %s", parser_include); 
  open_new_file(parser_include, yyin);
}

reverse{WS}*;	{
	if (obj.name == NULL)
		print_err(1, "Warning, reverse specified when not inside an object %d", line_no);
	obj.reverse = TRUE;

}

trap_alert{WS}*;	{
	if (obj.name == NULL)
		print_err(1, "Warning, trap_alert specified when not inside an object at line %d", line_no);
	obj.trap_alert = TRUE;
	if (debug)
		print_err(0, "parser.l: enabling trap alerts for this object");
}

snmp-octets{WS}*;   {
        if (obj.name == NULL)
                print_err(1, "Warning, snmp-octets specified when not inside an object %d", line_no);
        obj.snmp_octets = TRUE;

}


config{WS}snmp-trap{WS}*;	{
	parser_catch_snmptrap = TRUE;
	if (debug)
		print_err(0, "parser.l:enabling catching snmp traps");
}

config\ showupalso{WS}*;	{
	parser_showupalso = TRUE;
}

config\ nologconnects{WS}*;	{
	parser_nologconnects = TRUE;
}

config{WS}noheartbeat{WS}*;	{
	heartbeat = FALSE;
}

config{WS}nosubject{WS}*;	{
	parser_nosubject = TRUE;
}

config{WS}statusfile{WS}html{WS}[^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();
  parser_pos1 = strchr(yytext, '"' );
  if (parser_pos1 == NULL)
  {
    print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
    break;
  } else {
    parser_pos1=parser_pos1+1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
   if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (parser_statusfile != NULL)
  {
        FREE(parser_statusfile);
  }
  parser_statusfile = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_statusfile");
  strncpy( parser_statusfile, parser_pos1, parser_pos2 - parser_pos1 );

  parser_statusfile[ parser_pos2 - parser_pos1 ] = '\0';
  parser_statusfile_type = 1;

  if (debug)
    print_err(0, "statusfile : %s", parser_statusfile); 
}

config\ statusfile\ text\ [^;]+{WS}*;       {
  parser_pos1 = strchr( yytext, '"' );

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  } else {
    parser_pos1=parser_pos1+1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_statusfile != NULL)
  {
        FREE(parser_statusfile);
  }
  parser_statusfile = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_statusfile");
  strncpy( parser_statusfile, parser_pos1, parser_pos2 - parser_pos1 );

  parser_statusfile[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "statusfile : %s", parser_statusfile);
}

config{WS}statustempdir{WS}[^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();
  parser_pos1 = strchr(yytext, '"' );
  if (parser_pos1 == NULL)
  {
    print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
    break;
  } else {
    parser_pos1=parser_pos1+1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
    print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
    break;
  }
  *parser_pos2 = '\0';
  print_err(1, "config statustempdir is no longer used (%s line %d); "
    "the status page is built in the state directory, not %s",
    current_parsing_filename, line_no, parser_pos1);
}

config{WS}cssfile{WS}[^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();
  parser_pos1 = strchr(yytext, '"' );
  if (parser_pos1 == NULL)
  {
    print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
    break;
  } else {
    parser_pos1=parser_pos1+1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
   if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (parser_cssfile != NULL)
  {
        FREE(parser_cssfile);
  }
  parser_cssfile = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_cssfile");
  strncpy( parser_cssfile, parser_pos1, parser_pos2 - parser_pos1 );

  parser_cssfile[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "cssfile : %s", parser_cssfile); 
}

config\ logging\ file{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  /* Log to a file rather than syslog. Which file is not a question any
     more - it is sysmond.log in the state directory. */
  parser_logging_fac = -3;
  /* Only the facility, not the path. Which file this is depends on the
     state directory, and "config statedir" is usually further down the
     file - opening one here would name it from whatever the default was
     at line 2 and write the log somewhere the operator did not ask for.
     loadconfig() sets log_file once the whole file has been read, when
     the answer is settled. Until then syslogmsg() sees no path and says
     nothing; parse-time messages still reach stderr, which is where
     someone running "sysmond -t" is looking anyway. */
  if (not_started_yet == TRUE)
	facility = -3;

};

config\ logging\ file\ [^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  } else {
	parser_pos1 = parser_pos1+1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';
  print_err(1, "config logging file no longer takes a path (%s line %d); "
	"the log is sysmond.log in the state directory, not %s. "
	"Write \"config logging file;\".",
	current_parsing_filename, line_no, parser_pos1);

  /* Deprecated spelling, same effect as the bare form above - and it
     takes the same path, which is the whole fix here. It used to call
     use_logging_now(), whose -3 branch read parser_logging: a syslog
     facility name that nothing sets on this route, so it was NULL, so
     this line segfaulted sysmond at startup. The crash was on the exact
     directive every pre-statedir install has, while printing the notice
     telling the operator to change it. */
  parser_logging_fac = -3;
  if (not_started_yet == TRUE)
	facility = -3;
}

config\ logging\ syslog\ [^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  } else {
	parser_pos1 = parser_pos1 +1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_logging != NULL)
  {
        FREE(parser_logging);
  }
  parser_logging = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_logging");
  strncpy( parser_logging, parser_pos1, parser_pos2 - parser_pos1 );

  parser_logging[ parser_pos2 - parser_pos1 ] = '\0';
  if (debug)
    print_err(0, "logging : %s", parser_logging); 

  parser_logging_fac = match_facility(parser_logging);
  if (parser_logging_fac == -1)
  {
	print_err(0, "invalid facility %s specified", parser_logging);
	FREE(parser_logging);
	parser_logging = NULL;
	parser_logging_fac = 0;   /* 0 = the config said nothing about logging */
  }
  if (not_started_yet == TRUE)
	use_logging_now();
}

config\ pidfile\ [^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d (pidfile) in %s", line_no, current_parsing_filename);
	break;
  } else {
	parser_pos1 = parser_pos1 +1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d (pidfile) in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';
  /* Worth a real warning rather than a debug line: a service manager holds
     this path from outside sysmon.conf, so somebody has a unit file or an
     rc script to update as well. */
  print_err(1, "config pidfile is no longer used (%s line %d); the pidfile "
    "is sysmond.pid in the state directory, not %s - update any systemd "
    "PIDFile= or rc script that refers to it",
    current_parsing_filename, line_no, parser_pos1); 
}

config\ date\ [^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d (pidfile) in %s", line_no, current_parsing_filename);
	break;
  } else {
	parser_pos1 = parser_pos1 +1;
  }
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d (pidfile) in %s", line_no);
	break;
  }
  if (parser_dateformat != NULL)
  {
        FREE(parser_dateformat);
  }
  parser_dateformat = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_logging");
  strncpy( parser_dateformat, parser_pos1, parser_pos2 - parser_pos1 );

  parser_dateformat[ parser_pos2 - parser_pos1 ] = '\0';
  if (! strcmp (parser_dateformat, "ISO")) {
  	FREE(parser_dateformat);
	parser_dateformat = STRDUP("%F %T", "date format");
  }
  if (! strcmp (parser_dateformat, "DEC")) {
  	FREE(parser_dateformat);
	parser_dateformat = STRDUP("%T %d-%b-%Y", "date format");
  }
  if (debug)
    print_err(0, "date format : %s", parser_dateformat); 
}

root*[^;]+{WS}*;       {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "No quotes on line %d, some are needed to enclose root name", line_no);
	break;
  }
  parser_pos1 = parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
    print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
    break;
  }

  if (parser_root != NULL)
  {
	print_err(1, "WARNING: More than one configured root, %s (was our old configured root)", parser_root);
        FREE(parser_root);
  }
  parser_root = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_root");
  strncpy( parser_root, parser_pos1, parser_pos2 - parser_pos1 );

  parser_root[ parser_pos2 - parser_pos1 ] = '\0';

  temp_char = do_set_replace(parser_root);
  if (temp_char != NULL)
  {
        FREE(parser_root);
        parser_root = temp_char;
  }

  if (debug)
  {
    print_err(0, "root : %s", parser_root);
  }
}

spawns{WS}+\{	{
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_in_spawns_block = TRUE;

  if (debug)
    print_err(0, "spawns {");
}

[a-zA-Z0-9_]+{WS}+\"[^\"]+\"{WS}*\n	{
  /* Parse spawn command definition inside spawns {} block */
  /* Only active when parser_in_spawns_block is TRUE */
  if (!parser_in_spawns_block)
  {
	print_err(1, "spawn definition outside of spawns block at line %d", line_no);
	break;
  }

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  /* Find the name (everything before the first space) */
  parser_pos1 = yytext;
  parser_pos2 = yytext;
  while (*parser_pos2 && !isspace(*parser_pos2))
	parser_pos2++;

  if (parser_spawn_name != NULL)
	FREE(parser_spawn_name);
  parser_spawn_name = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_spawn_name");
  strncpy(parser_spawn_name, parser_pos1, parser_pos2 - parser_pos1);
  parser_spawn_name[parser_pos2 - parser_pos1] = '\0';

  /* Find the command (everything between quotes) */
  parser_pos1 = strchr(yytext, '"');
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on spawn command at line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1 = parser_pos1 + 1;
  parser_pos2 = strchr(parser_pos1, '"');
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on spawn command at line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (parser_spawn_command != NULL)
	FREE(parser_spawn_command);
  parser_spawn_command = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_spawn_command");
  strncpy(parser_spawn_command, parser_pos1, parser_pos2 - parser_pos1);
  parser_spawn_command[parser_pos2 - parser_pos1] = '\0';

  /* Add spawn definition to global list */
  add_spawn_def(parser_spawn_name, parser_spawn_command);

  if (debug)
	print_err(0, "spawn def: %s = %s", parser_spawn_name, parser_spawn_command);

  line_no++;
}

object[^\{]+{WS}+\{	{
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  if (obj.name != NULL) {
    print_err(1, "Unclosed object in %s line %d", current_parsing_filename, line_no);
    badconfig = TRUE;
  }
  reset_object();
  for (temp_int=6;strlen(yytext)> temp_int;temp_int++)
  {
	if (!isspace(yytext[temp_int]))
		break;
  }
  parser_pos1 = yytext + temp_int;
  for (;strlen(yytext)> temp_int;temp_int++)
  {
	if (isspace(yytext[temp_int]))
		break;
  }
  parser_pos2 = yytext + temp_int;
 
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  obj.name = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.name");
  strncpy( obj.name, parser_pos1, parser_pos2 - parser_pos1 );
  obj.name[parser_pos2 - parser_pos1] = '\0';
  if (debug)
    print_err(0, "object : %s {", obj.name);

}

ip\ [^;]+{WS}*;	{
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  if (obj.name == NULL)
	print_err(1, "WARNING: ip specified when not inside an object in line %d", line_no);


  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (obj.ip != NULL)
  {
        FREE(obj.ip);
  }
  obj.ip = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.ip");

  strncpy( obj.ip, parser_pos1, parser_pos2 - parser_pos1 );
  obj.ip[ parser_pos2 - parser_pos1 ] = '\0';

  if (index(obj.ip, ' ') != NULL)
  {
	print_err(1, "WARNING: hostname contains whitespace in %s:%d", current_parsing_filename, line_no);
  }
  /* FIXME: Check IP to verify it is valid */

  if (debug)  
    print_err(0, "ip : %s", obj.ip);
};


type\ [^;]+{WS}*;          {

  if (obj.name == NULL)
	print_err(1, "WARNING: type specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.type != NULL)
  {
        FREE(obj.type);
	obj.i_type = -1;
  }
  obj.type = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.type");

  strncpy( obj.type, parser_pos1, parser_pos2 - parser_pos1 );
  obj.type[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_type = name_to_type(obj.type);
  if (obj.i_type == -1)
  {
	print_err(1, "Invalid type specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "type : %s/%d ", obj.type, obj.i_type);

};

config\ html\ refresh\ [^;]+{WS}*;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strrchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing semicolon on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  parser_html_refresh = atol(parser_pos1);
  if (parser_html_refresh < 1)
  {
	print_err(1, "Invalid HTML refresh time specified in %s line %d", 
		current_parsing_filename, line_no);
	parser_html_refresh = 60;
  }
  if (debug)
    print_err(0, "HTML refresh : %d ", parser_html_refresh);
};

config\ dnsexpire\ [^;]+{WS}*;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strrchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (parser_dnsexpire != NULL)
  {
        FREE(parser_dnsexpire);
	parser_i_dnsexpire = -1;
  }
  parser_dnsexpire = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_dnsexpire");

  strncpy( parser_dnsexpire, parser_pos1, parser_pos2 - parser_pos1 );
  parser_dnsexpire[ parser_pos2 - parser_pos1 ] = '\0';

  parser_i_dnsexpire = atol(parser_dnsexpire);
  if (parser_i_dnsexpire == -1)
  {
	print_err(1, "Invalid dnsexpire specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "dnsexpire : %s/%d ", parser_dnsexpire, parser_i_dnsexpire); 
};


config\ dnslog\ [^;]+{WS}*;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strrchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (parser_dnslog != NULL)
  {
        FREE(parser_dnslog);
	parser_i_dnslog = -1;
  }
  parser_dnslog = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_dnslog");

  strncpy( parser_dnslog, parser_pos1, parser_pos2 - parser_pos1 );
  parser_dnslog[ parser_pos2 - parser_pos1 ] = '\0';

  parser_i_dnslog = atol(parser_dnslog);
  if (parser_i_dnslog == -1)
  {
	print_err(1, "Invalid dnslog specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "dnslog : %s/%d ", parser_dnslog, parser_i_dnslog); 
};

(config[ \t]+)?(pageinterval|numfailures|queuetime)[ \t]+[^;]*; {
  /* The web UI writes bare object options. Older files also put
     "config" inside objects. Neither form changes the global defaults. */
  char *key = yytext;
  int prefixed = strncmp(key, "config", 6) == 0;
  char *start, *end;
  long value;
  const char *option;
  int *destination;

  fixup_lineno();
  if (prefixed)
    key += 6 + strspn(key + 6, " \t");
  if (strncmp(key, "pageinterval", 12) == 0) {
    option = "pageinterval";
    destination = obj.name ? &obj.i_pageinterval : &parser_i_pageinterval;
  } else if (strncmp(key, "queuetime", 9) == 0) {
    option = "queuetime";
    destination = obj.name ? &obj.i_queuetime : &parser_i_queuetime;
  } else {
    option = "numfailures";
    destination = obj.name ? &obj.i_numfailures : &parser_i_numfailures;
  }
  start = key + strcspn(key, " \t");
  errno = 0;
  value = strtol(start, &end, 10);
  if (end == start || errno == ERANGE || value > INT_MAX ||
      value < (strcmp(option, "pageinterval") == 0 ? 0 : 1) || end[strspn(end, " \t")] != ';' ||
      (!prefixed && obj.name == NULL))
  {
    print_err(1, "Invalid %s in %s line %d", option, current_parsing_filename, line_no);
    badconfig = TRUE;
  }
  else
    *destination = (int)value;
};

config\ maxqueued\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strrchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (parser_maxqueued != NULL)
  {
        FREE(parser_maxqueued);
	parser_i_maxqueued = -1;
  }
  parser_maxqueued = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_maxqueued");

  strncpy( parser_maxqueued, parser_pos1, parser_pos2 - parser_pos1 );
  parser_maxqueued[ parser_pos2 - parser_pos1 ] = '\0';

  parser_i_maxqueued = atol(parser_maxqueued);
  if (parser_i_maxqueued == -1)
  {
	print_err(1, "Invalid maxqueued specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "maxqueued : %s/%d ", parser_maxqueued, parser_i_maxqueued); 
};

config\ minnumfailures\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strrchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (parser_minnumfailures != NULL)
  {
        FREE(parser_minnumfailures);
	parser_i_minnumfailures = -1;
  }
  parser_minnumfailures = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_minnumfailures");

  strncpy( parser_minnumfailures, parser_pos1, parser_pos2 - parser_pos1 );
  parser_minnumfailures[ parser_pos2 - parser_pos1 ] = '\0';

  parser_i_minnumfailures = atol(parser_minnumfailures);
  if (parser_i_minnumfailures < 1)
  {
	print_err(1, "Invalid minnumfailures specified in %s line %d (must be >= 1)",
		current_parsing_filename, line_no);
	parser_i_minnumfailures = 1;
  }
  if (debug)
    print_err(0, "minnumfailures : %s/%d ", parser_minnumfailures, parser_i_minnumfailures);

};

config\ flaptime\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strrchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (parser_flaptime != NULL)
  {
        FREE(parser_flaptime);
	parser_i_flaptime = -1;
  }
  parser_flaptime = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_flaptime");

  strncpy( parser_flaptime, parser_pos1, parser_pos2 - parser_pos1 );
  parser_flaptime[ parser_pos2 - parser_pos1 ] = '\0';

  parser_i_flaptime = atol(parser_flaptime);
  if (parser_i_flaptime < 0)
  {
	print_err(1, "Invalid flaptime specified in %s line %d (must be >= 0)",
		current_parsing_filename, line_no);
	parser_i_flaptime = 0;
  }
  if (debug)
    print_err(0, "flaptime : %s/%d ", parser_flaptime, parser_i_flaptime);

};

 /*
  * push-* directives used to be parsed-and-ignored here so they could
  * coexist with sysmond. They've moved to the sysmon-web settings store
  * (bbolt); sysmond has no business knowing about them and will report
  * any leftover "config push-*" lines as unknown directives. Configure
  * push notifications in the admin UI instead.
  *
  * (Indented one column deliberately: flex treats column-0 text in the
  * rules section as a rule, so a flush-left comment breaks the build.)
  */

config\ pmesg\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
   if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (parser_pmesg != NULL)
  {
        FREE(parser_pmesg);
  }
  parser_pmesg = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_pmesg");

  strncpy( parser_pmesg, parser_pos1, parser_pos2 - parser_pos1 );
  parser_pmesg[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "global_pmesg : %s", parser_pmesg); 

};

pmesg\ [^;]+;          {
  /* per object pmesg comes after to prevent duplicate match */
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
        print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
   if (parser_pos2 == NULL)
  {
        print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
 if (obj.pmesg != NULL)
  {
        FREE(obj.pmesg);
  }
  obj.pmesg = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.pmesg");

  strncpy( obj.pmesg, parser_pos1, parser_pos2 - parser_pos1 );
  obj.pmesg[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "obj_pmesg : %s", obj.pmesg);

};

config\ (from|sender)\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
   if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (parser_sender != NULL)
  {
        FREE(parser_sender);
  }
  parser_sender = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_sender");

  strncpy( parser_sender, parser_pos1, parser_pos2 - parser_pos1 );
  parser_sender[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "sender : %s", parser_sender); 

};

config\ subject\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_subject != NULL)
  {
        FREE(parser_subject);
  }
  parser_subject = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_subject");

  strncpy( parser_subject, parser_pos1, parser_pos2 - parser_pos1 );
  parser_subject[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "subject : %s", parser_subject); 

};

config\ upcolor\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_upcolor != NULL)
  {
        FREE(parser_upcolor);
  }
  parser_upcolor = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_upcolor");

  strncpy( parser_upcolor, parser_pos1, parser_pos2 - parser_pos1 );
  parser_upcolor[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "upcolor : %s", parser_upcolor); 

};


config\ downcolor\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_downcolor != NULL)
  {
        FREE(parser_downcolor);
  }
  parser_downcolor = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_downcolor");

  strncpy( parser_downcolor, parser_pos1, parser_pos2 - parser_pos1 );
  parser_downcolor[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "downcolor : %s", parser_downcolor); 

};


config\ recentcolor\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_recentcolor != NULL)
  {
        FREE(parser_recentcolor);
  }
  parser_recentcolor = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_recentcolor");

  strncpy( parser_recentcolor, parser_pos1, parser_pos2 - parser_pos1 );
  parser_recentcolor[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "recentcolor : %s", parser_recentcolor); 

}

config\ replyto\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_replyto != NULL)
  {
        FREE(parser_replyto);
  }
  parser_replyto = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_replyto");

  strncpy( parser_replyto, parser_pos1, parser_pos2 - parser_pos1 );
  parser_replyto[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "replyto : %s", parser_replyto); 

};

config\ errorsto\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_errorsto != NULL)
  {
        FREE(parser_errorsto);
  }
  parser_errorsto = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_errorsto");

  strncpy( parser_errorsto, parser_pos1, parser_pos2 - parser_pos1 );
  parser_errorsto[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "errorsto : %s", parser_errorsto); 

};

config\ header\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_header != NULL)
  {
        FREE(parser_header);
  }
  parser_header = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_header");

  strncpy( parser_header, parser_pos1, parser_pos2 - parser_pos1 );
  parser_header[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "header : %s", parser_header); 

};

config\ aggregator\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /* host:port of the sysmon-web to dial out to */
  if (parser_aggregator != NULL)
  {
	FREE(parser_aggregator);
  }
  parser_aggregator = STRDUP(parser_pos1, "parser.l:parser_aggregator");

};

config\ aggregator-token\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /* bearer token proving this daemon to the aggregator */
  if (parser_agg_token != NULL)
  {
	FREE(parser_agg_token);
  }
  parser_agg_token = STRDUP(parser_pos1, "parser.l:parser_agg_token");

};

config\ listen\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  parser_pos1 = strchr( parser_pos1+1, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "config listen needs a port or \"off\" on line %d in %s",
		line_no, current_parsing_filename);
	break;
  }
  parser_pos1++;
  while (*parser_pos1 == ' ' || *parser_pos1 == '\t' || *parser_pos1 == '"')
	parser_pos1++;

  /*
   * The client socket is opt-in. sysmond spent most of its life listening
   * on 1345 as root, and that socket has been its largest attack surface
   * for as long as it has existed. A daemon that dials out to a sysmon-web
   * does not need it at all, so it is only opened when a config or a -p
   * asks for it - which is also what says "I am using the sysmon client
   * against this box directly".
   */
  if (strncmp(parser_pos1, "off", 3) == 0 || strncmp(parser_pos1, "no", 2) == 0)
	parser_listenport = 0;
  else
	parser_listenport = atoi(parser_pos1);

  if (debug)
    print_err(0, "listen : %d", parser_listenport);

};

config\ statedir\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /*
   * One directory for everything this daemon writes: the pidfile, the log
   * if it logs to a file, the shutdown state dump, the scratch file the
   * status page is built in, and the config generations a sysmon-web
   * delivers. There used to be a directive per file, which meant a
   * delivered config could aim any of them anywhere the daemon could
   * write - and meant five paths to get right instead of one.
   */
  if (parser_statedir != NULL)
  {
	FREE(parser_statedir);
  }
  parser_statedir = STRDUP(parser_pos1, "parser.l:parser_statedir");

};

config\ generation-dir\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /* The old name for "config statedir", from when generations were the
     only thing kept there. Still honoured - it means the same directory. */
  if (parser_statedir != NULL)
  {
	FREE(parser_statedir);
  }
  parser_statedir = STRDUP(parser_pos1, "parser.l:parser_statedir");
  print_err(1, "config generation-dir is now called \"config statedir\" "
	"(%s line %d); it holds the pidfile, the log and the state dump too",
	current_parsing_filename, line_no);

};

config\ aggregator-ca\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /* The CA that signs the aggregator's certificate is now a file in the
     state directory - aggregator-ca.pem - because it is something the
     operator copies onto the box, and a known name is one less thing to
     agree on between the two ends. */
  print_err(1, "config aggregator-ca is no longer used (%s line %d); put "
	"the certificate at aggregator-ca.pem in the state directory, not %s",
	current_parsing_filename, line_no, parser_pos1);

};

config\ sitename\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /*
   * This name is the key half of every "site:object" a client stores, so
   * a colon in it would make the qualified name ambiguous to split. Say
   * so here rather than let it become an unaddressable daemon.
   */
  if (!valid_sitename(parser_pos1))
  {
	print_err(1, "config sitename \"%s\" in %s line %d: only letters, digits, - and _ are allowed",
		parser_pos1, current_parsing_filename, line_no);
	badconfig = TRUE;
	break;
  }

  if (parser_sitename != NULL)
  {
	FREE(parser_sitename);
  }
  parser_sitename = STRDUP(parser_pos1, "parser.l:parser_sitename");

  if (debug)
    print_err(0, "sitename : %s", parser_sitename);

};

config\ sitedesc\ [^;]+;        {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /* Free text: nothing keys on it, so nothing to validate. */
  if (parser_sitedesc != NULL)
  {
	FREE(parser_sitedesc);
  }
  parser_sitedesc = STRDUP(parser_pos1, "parser.l:parser_sitedesc");

  if (debug)
    print_err(0, "sitedesc : %s", parser_sitedesc);

};

config\ authkey\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_authkey != NULL)
  {
        FREE(parser_authkey);
  }
  parser_authkey = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:parser_authkey");

  strncpy( parser_authkey, parser_pos1, parser_pos2 - parser_pos1 );
  parser_authkey[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "authkey : %s", parser_authkey); 

};

config\ savestate\ [^;]+;          {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
        print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
        print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  if (parser_savestate != NULL)
  {
        FREE(parser_savestate);
  }
  *parser_pos2 = '\0';
  print_err(1, "config savestate no longer takes a path (%s line %d); "
    "the state dump is state.xml in the state directory, not %s",
    current_parsing_filename, line_no, parser_pos1);

};


port\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: port specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.port != NULL)
  {
        FREE(obj.port);
	obj.i_port = -1;
  }
  obj.port = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.port");

  strncpy( obj.port, parser_pos1, parser_pos2 - parser_pos1 );
  obj.port[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_port = atol(obj.port);
  if (obj.i_port == -1)
  {
	print_err(1, "Invalid port specified in %s line %d",
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "port : %s/%d ", obj.port, obj.i_port);

}

pktloss_tolerance\ [^;]+;      {
  if (obj.name == NULL)
	print_err(1, "WARNING: pktloss_tolerance specified when not inside an object at line %d", line_no);
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing semicolon on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.pktloss_tolerance != NULL)
  {
        FREE(obj.pktloss_tolerance);
  }
  obj.pktloss_tolerance = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.pktloss_tolerance");

  strncpy( obj.pktloss_tolerance, parser_pos1, parser_pos2 - parser_pos1 );
  obj.pktloss_tolerance[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_pktloss_tolerance = atol(obj.pktloss_tolerance);
  if (obj.i_pktloss_tolerance < 0)
  {
	print_err(1, "Invalid pktloss_tolerance (must be >= 0) in %s line %d",
		current_parsing_filename, line_no);
	obj.i_pktloss_tolerance = 0;
  }
  if (debug)
    print_err(0, "pktloss_tolerance : %s/%d ", obj.pktloss_tolerance, obj.i_pktloss_tolerance);

}

rtt_threshold\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: rtt_threshold specified when not inside an object at line %d", line_no);
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing semicolon on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.rtt_threshold != NULL)
  {
        FREE(obj.rtt_threshold);
  }
  obj.rtt_threshold = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.rtt_threshold");

  strncpy( obj.rtt_threshold, parser_pos1, parser_pos2 - parser_pos1 );
  obj.rtt_threshold[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_rtt_threshold = atol(obj.rtt_threshold);
  if (obj.i_rtt_threshold < 0)
  {
	print_err(1, "Invalid rtt_threshold (must be >= 0) in %s line %d",
		current_parsing_filename, line_no);
	obj.i_rtt_threshold = RTT_DEFAULT_THRESHOLD_MS;
  }
  if (debug)
    print_err(0, "rtt_threshold : %s/%d ", obj.rtt_threshold, obj.i_rtt_threshold);

}

jitter_threshold\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: jitter_threshold specified when not inside an object at line %d", line_no);
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing semicolon on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.jitter_threshold != NULL)
  {
        FREE(obj.jitter_threshold);
  }
  obj.jitter_threshold = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.jitter_threshold");

  strncpy( obj.jitter_threshold, parser_pos1, parser_pos2 - parser_pos1 );
  obj.jitter_threshold[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_jitter_threshold = atol(obj.jitter_threshold);
  if (debug)
    print_err(0, "jitter_threshold : %s/%d ", obj.jitter_threshold, obj.i_jitter_threshold);

}

rtt_samples\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: rtt_samples specified when not inside an object at line %d", line_no);
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing semicolon on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.rtt_samples != NULL)
  {
        FREE(obj.rtt_samples);
  }
  obj.rtt_samples = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.rtt_samples");

  strncpy( obj.rtt_samples, parser_pos1, parser_pos2 - parser_pos1 );
  obj.rtt_samples[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_rtt_samples = atol(obj.rtt_samples);
  if (obj.i_rtt_samples < 1)
  {
	print_err(1, "Invalid rtt_samples (must be >= 1) in %s line %d",
		current_parsing_filename, line_no);
	obj.i_rtt_samples = 5;  /* Default to 5 */
  }
  if (debug)
    print_err(0, "rtt_samples : %s/%d ", obj.rtt_samples, obj.i_rtt_samples);

}

rtt_interval\ [^;]+;         {
  if (obj.name == NULL)
	print_err(1, "WARNING: rtt_interval specified when not inside an object at line %d", line_no);
  fixup_lineno();

  parser_pos1 = strchr( yytext, ' ' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "missing semicolon on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.rtt_interval != NULL)
  {
        FREE(obj.rtt_interval);
  }
  obj.rtt_interval = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.rtt_interval");

  strncpy( obj.rtt_interval, parser_pos1, parser_pos2 - parser_pos1 );
  obj.rtt_interval[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_rtt_interval = atol(obj.rtt_interval);
  /* Spacing the probes is the point of the knob, so refuse a value that
     removes the spacing. The ceiling keeps one check from occupying a
     queue slot for minutes: rtt_samples * rtt_interval is how long the
     check takes, and the queue is finite. */
  if (obj.i_rtt_interval < RTT_MIN_INTERVAL_MS ||
      obj.i_rtt_interval > RTT_MAX_INTERVAL_MS)
  {
	print_err(1, "Invalid rtt_interval (must be %d-%d ms) in %s line %d",
		RTT_MIN_INTERVAL_MS, RTT_MAX_INTERVAL_MS,
		current_parsing_filename, line_no);
	obj.i_rtt_interval = RTT_DEFAULT_INTERVAL_MS;
  }
  if (debug)
    print_err(0, "rtt_interval : %s/%d ", obj.rtt_interval, obj.i_rtt_interval);

}

desc\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: description specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.desc != NULL)
  {
        FREE(obj.desc);
  }
  obj.desc = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.desc");

  strncpy( obj.desc, parser_pos1, parser_pos2 - parser_pos1 );
  obj.desc[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "desc : %s", obj.desc);

}

group\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: group specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
        print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
        print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }

  if (obj.group != NULL)
  {
        FREE(obj.group);
  }
  obj.group = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.group");

  strncpy( obj.group, parser_pos1, parser_pos2 - parser_pos1 );
  obj.group[ parser_pos2 - parser_pos1 ] = '\0';


#warning Need to add and store group
	
#ifdef DEBUG
  if (debug)
    print_err(0, "group : %s", obj.group);
#endif /*DEBUG */

}


dns-query\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: dns-query specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
        print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
        print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  if (obj.dns_query != NULL)
  {
        FREE(obj.dns_query);
  }
  obj.dns_query = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.dns_query");

  strncpy( obj.dns_query, parser_pos1, parser_pos2 - parser_pos1 );
  obj.dns_query[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "dns_query : %s", obj.dns_query);

}

dns-aa{WS}*;	{
  if (obj.name == NULL)
    print_err(1, "WARNING: dns-aa specified when not inside an object at line %d", line_no);
  obj.dns_aa = TRUE;
  if (debug)
    print_err(0, "dns_aa : TRUE");
}

dns-recursion{WS}*;	{
  if (obj.name == NULL)
    print_err(1, "WARNING: dns-recursion specified when not inside an object at line %d", line_no);
  obj.dns_recursion = TRUE;
  if (debug)
    print_err(0, "dns_recursion : TRUE");
}


secret\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: radius secret specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.secret != NULL)
  {
        FREE(obj.secret);
  }
  obj.secret = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.secret");

  strncpy( obj.secret, parser_pos1, parser_pos2 - parser_pos1 );
  obj.secret[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "radius-secret: %s", obj.secret);

}

url\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: url specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.url != NULL)
  {
        FREE(obj.url);
  }
  obj.url = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.url");

  strncpy( obj.url, parser_pos1, parser_pos2 - parser_pos1 );
  obj.url[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "url : %s", obj.url);

}

urltext\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: urltext specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.urltext != NULL)
  {
        FREE(obj.urltext);
  }
  obj.urltext = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.urltext");

  strncpy( obj.urltext, parser_pos1, parser_pos2 - parser_pos1 );
  obj.urltext[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "urltext : %s", obj.urltext);

}

password\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: password specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.password != NULL)
  {
        FREE(obj.password);
  }
  obj.password = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.password");

  strncpy( obj.password, parser_pos1, parser_pos2 - parser_pos1 );
  obj.password[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "password : %s", obj.password);

}

username\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: username specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.username != NULL)
  {
        FREE(obj.username);
  }
  obj.username = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.username");

  strncpy( obj.username, parser_pos1, parser_pos2 - parser_pos1 );
  obj.username[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "username : %s", obj.username);

}

community\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: community specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.community != NULL)
  {
        FREE(obj.community);
  }
  obj.community = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.community");

  strncpy( obj.community, parser_pos1, parser_pos2 - parser_pos1 );
  obj.community[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "community : %s", obj.community);

}

oid\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: oid specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.oid != NULL)
  {
        FREE(obj.oid);
  }
  obj.oid = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.oid");

  strncpy( obj.oid, parser_pos1, parser_pos2 - parser_pos1 );
  obj.oid[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "oid : %s", obj.oid);

}

snmp-oid-sec\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: snmp-oid-sec specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.snmp_oid_sec != NULL)
  {
        FREE(obj.snmp_oid_sec);
  }
  obj.snmp_oid_sec = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.snmp_oid_sec");

  strncpy( obj.snmp_oid_sec, parser_pos1, parser_pos2 - parser_pos1 );
  obj.snmp_oid_sec[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "snmp_oid_sec : %s", obj.snmp_oid_sec);

}

snmp-version\ [^;]+;       {
  if (obj.name == NULL)
	print_err(1, "WARNING: snmp-version specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  *parser_pos2 = '\0';

  /* "1"/"v1" and "2c"/"v2c"/"2" are all things people write */
  if (strcasecmp(parser_pos1, "1") == 0 || strcasecmp(parser_pos1, "v1") == 0)
  {
	obj.snmp_version = SNMP_VERSION_1;
  } else if (strcasecmp(parser_pos1, "2c") == 0 ||
	strcasecmp(parser_pos1, "v2c") == 0 || strcasecmp(parser_pos1, "2") == 0) {
	obj.snmp_version = SNMP_VERSION_2C;
  } else {
	print_err(1, "snmp-version \"%s\" in %s line %d is not 1 or 2c - using 2c",
		parser_pos1, current_parsing_filename, line_no);
	obj.snmp_version = SNMP_VERSION_2C;
  }

  if (debug)
    print_err(0, "snmp-version : %s", parser_pos1);
}

snmp-type\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: snmp-type specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.snmp_type != NULL)
  {
        FREE(obj.snmp_type);
  }
  obj.snmp_type = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.snmp_type");

  strncpy( obj.snmp_type, parser_pos1, parser_pos2 - parser_pos1 );
  obj.snmp_type[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_snmp_type = name_to_snmp_type(obj.snmp_type);
  if (obj.i_snmp_type == -1)
  {
        print_err(1, "Invalid type specified in %s line %d",
                current_parsing_filename, line_no);
  }

  if (debug)
    print_err(0, "snmp-type : %s/%d", obj.snmp_type, obj.i_snmp_type);
}

snmp-high\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: snmp_high specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.snmp_high != NULL)
  {
        FREE(obj.snmp_high);
	obj.i_snmp_high = -1;
  }
  obj.snmp_high = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.snmp_high");

  strncpy( obj.snmp_high, parser_pos1, parser_pos2 - parser_pos1 );
  obj.snmp_high[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_snmp_high = atol(obj.snmp_high);
  if (obj.i_snmp_high == -1)
  {
	print_err(1, "Invalid snmp_high specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "snmp_high : %s/%d ", obj.snmp_high, obj.i_snmp_high);

}

snmp-low\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: snmp_low specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
        print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
        print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
        break;
  }

  if (obj.snmp_low != NULL)
  {
        FREE(obj.snmp_low);
        obj.i_snmp_low = -1;
  }
  obj.snmp_low = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.snmp_low");

  strncpy( obj.snmp_low, parser_pos1, parser_pos2 - parser_pos1 );
  obj.snmp_low[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_snmp_low = atol(obj.snmp_low);
  if (obj.i_snmp_low == -1)
  {
        print_err(1, "Invalid snmp-low specified in %s line %d",
                current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "snmp-low : %s/%d ", obj.snmp_low, obj.i_snmp_low);

}

snmp-rate\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: snmp_rate specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.snmp_rate != NULL)
  {
        FREE(obj.snmp_rate);
	obj.i_snmp_rate = -1;
  }
  obj.snmp_rate = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.snmp_rate");

  strncpy( obj.snmp_rate, parser_pos1, parser_pos2 - parser_pos1 );
  obj.snmp_rate[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_snmp_rate = atol(obj.snmp_rate);
  if (obj.i_snmp_rate == -1)
  {
	print_err(1, "Invalid snmp-low specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "snmp-rate : %s/%d ", obj.snmp_rate, obj.i_snmp_rate);

}

snmp-exact\ [^;]+;          {
  if (obj.name == NULL)
	print_err(1, "WARNING: snmp_exact specified when not inside an object at line %d", line_no);
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing space/value on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, ';' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }

  if (obj.snmp_exact != NULL)
  {
        FREE(obj.snmp_exact);
	obj.i_snmp_exact = -1;
  }
  obj.snmp_exact = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.snmp_exact");

  strncpy( obj.snmp_exact, parser_pos1, parser_pos2 - parser_pos1 );
  obj.snmp_exact[ parser_pos2 - parser_pos1 ] = '\0';

  obj.i_snmp_exact = atol(obj.snmp_exact);
  if (obj.i_snmp_exact == -1)
  {
	print_err(1, "Invalid snmp_exact specified in %s line %d", 
		current_parsing_filename, line_no);
  }
  if (debug)
    print_err(0, "snmp_exact : %s/%d ", obj.snmp_exact, obj.i_snmp_exact);
}

spawn\ [^;]+;         {
  if (obj.name == NULL)
        print_err(1, "WARNING: spawn specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  /* Check if this is a quoted command (old format) or a name reference (new format) */
  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 != NULL)
  {
	/* Old format: spawn "command"; */
	parser_pos1=parser_pos1+1;
	parser_pos2 = strchr( parser_pos1, '"' );
	if (parser_pos2 == NULL)
	{
		print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
		break;
	}
	if (obj.spawn != NULL)
	{
		FREE(obj.spawn);
	}
	obj.spawn = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.spawn");
	strncpy( obj.spawn, parser_pos1, parser_pos2 - parser_pos1 );
	obj.spawn[ parser_pos2 - parser_pos1 ] = '\0';

	if (debug)
		print_err(0, "spawn (direct): %s", obj.spawn);
  }
  else
  {
	/* New format: spawn name; - look up command from spawns block */
	/* Find the name (skip "spawn " prefix) */
	parser_pos1 = yytext + 6; /* Skip "spawn " */
	while (*parser_pos1 && isspace(*parser_pos1))
		parser_pos1++;
	parser_pos2 = parser_pos1;
	while (*parser_pos2 && !isspace(*parser_pos2) && *parser_pos2 != ';')
		parser_pos2++;

	/* Extract the name */
	temp_char = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:spawn_name_lookup");
	strncpy(temp_char, parser_pos1, parser_pos2 - parser_pos1);
	temp_char[parser_pos2 - parser_pos1] = '\0';

	/* Look up the command */
	char *spawn_cmd = lookup_spawn_command(temp_char);
	if (spawn_cmd == NULL)
	{
		print_err(1, "ERROR: spawn command '%s' not found in spawns block at line %d in %s",
			temp_char, line_no, current_parsing_filename);
		FREE(temp_char);
		break;
	}

	if (obj.spawn != NULL)
	{
		FREE(obj.spawn);
	}
	obj.spawn = STRDUP(spawn_cmd, "parse.l:obj.spawn");

	if (debug)
		print_err(0, "spawn (from %s): %s", temp_char, obj.spawn);

	FREE(temp_char);
  }
}

contact_on{WS}+[^;]*; {
  char *value = yytext + strlen("contact_on");
  char *end = yytext + yyleng - 1;
  fixup_lineno();
  value += strspn(value, " \t");
  while (end > value && isspace((unsigned char)end[-1]))
    end--;
  if (end - value >= 2 && *value == '"' && end[-1] == '"') {
    value++;
    end--;
  }
  *end = '\0';
  if (obj.name == NULL) {
    print_err(1, "contact_on outside an object in %s line %d", current_parsing_filename, line_no);
    badconfig = TRUE;
  } else if (!strcasecmp(value, "up") || !strcasecmp(value, "recover"))
    obj.when = SYSM_CONTACT_UP;
  else if (!strcasecmp(value, "down") || !strcasecmp(value, "fail"))
    obj.when = SYSM_CONTACT_DOWN;
  else if (!strcasecmp(value, "both") || !strcasecmp(value, "all"))
    obj.when = SYSM_CONTACT_DOWN | SYSM_CONTACT_UP;
  else {
    print_err(1, "Invalid contact_on in %s line %d", current_parsing_filename, line_no);
    badconfig = TRUE;
  }
}

contact\ [^;]+;       {
  if (obj.name == NULL)
        print_err(1, "WARNING: contact specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.contact != NULL)
  {
        FREE(obj.contact);
  }
  obj.contact = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.contact");
  strncpy( obj.contact, parser_pos1, parser_pos2 - parser_pos1 );

  obj.contact[ parser_pos2 - parser_pos1 ] = '\0';
  temp_char = do_set_replace(obj.contact);
  if (temp_char != NULL)
  {
	FREE(obj.contact);
	obj.contact = temp_char;
  }

  if (debug)
    print_err(0, "contact : %s", obj.contact);
}

child\ [^;]+;         {
  if (obj.name == NULL)
        print_err(1, "WARNING: child specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.child != NULL)
  {
        FREE(obj.child);
  }
  obj.child = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.child");

  strncpy( obj.child, parser_pos1, parser_pos2 - parser_pos1 );
  obj.child[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "child : %s", obj.child);
#warning child does not do anything
}


(dep|parent)\ [^;]+;           {
  if (obj.name == NULL)
        print_err(1, "WARNING: dep/parent specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quote on line %d in %s", line_no, current_parsing_filename);
        break;
  }
  parser_pos1 = parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
        print_err(1, "missing close quote on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  obj.dep_tmp = MALLOC(sizeof(struct nei_list), "parser.l:obj.dep");

  /* Extract the textual name and save it */
  obj.dep_tmp->nei_name = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.dep");

  strncpy( obj.dep_tmp->nei_name, parser_pos1, parser_pos2 - parser_pos1 );
  obj.dep_tmp->nei_name[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "dep : %s", obj.dep_tmp->nei_name);

  /* Link it in with other elements */
  obj.dep_tmp->next = obj.dep;

  /* move head */
  obj.dep = obj.dep_tmp;
}


page\ [^;]+;          {
  if (obj.name == NULL)
        print_err(1, "WARNING: page specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  if (obj.page != NULL)
  {
        FREE(obj.page);
  }
  obj.page = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.page");

  strncpy( obj.page, parser_pos1, parser_pos2 - parser_pos1 );
  obj.page[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "page : %s", obj.page);
}

also-notify\ [^;]+;   {
  if (obj.name == NULL)
        print_err(1, "WARNING: also-notify specified when not inside an object at line %d", line_no);

  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  parser_pos1 = strchr( yytext, '"' );
  if (parser_pos1 == NULL)
  {
	print_err(1, "missing quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
  parser_pos1=parser_pos1+1;
  parser_pos2 = strchr( parser_pos1, '"' );
  if (parser_pos2 == NULL)
  {
	print_err(1, "misbalanced quotes on line %d in %s", line_no, current_parsing_filename);
	break;
  }
 if (obj.also != NULL)
  {
        FREE(obj.also);
  }
  obj.also = MALLOC((parser_pos2-parser_pos1)+1, "parse.l:obj.name");

  strncpy( obj.also, parser_pos1, parser_pos2 - parser_pos1 );
  obj.also[ parser_pos2 - parser_pos1 ] = '\0';

  if (debug)
    print_err(0, "also-notify : %s", obj.also);
}


\}{WS}*;                   {
  /* Search for extra newlines that are not being counted */
  fixup_lineno();

  if (parser_in_spawns_block)
  {
	/* Close spawns block */
	parser_in_spawns_block = FALSE;
	if (debug)
		print_err(0, "close spawns block");
  }
  else
  {
	/* Close object block */
	if (debug)
		print_err(0, "close object: %s", yytext);
	add_object();
	reset_object();
  }

}

.            {
	badconfig = TRUE;
	print_err(1, "Unknown information %c found in line %s:%d", yytext[0], current_parsing_filename, line_no);
}


%%

/*
 * Log parser error messages for unified format
 */
void parser_error(char *file_name, int cfg_line_no, char *msg)
{
	print_err(1, "%s:%d %s", file_name, cfg_line_no, msg);
}

void open_new_file(char *filename, FILE *current_file)
{
	FILE *local_save;
	FILE *new_file;
	char *save_current_parsing_filename;
	YY_BUFFER_STATE include_stack;
	int templn;
	
	local_save = current_file;
	save_current_parsing_filename = current_parsing_filename;
	include_stack = YY_CURRENT_BUFFER;

	char sibling[PATH_MAX];
	const char *include_name = filename;

	/*
	 * An include is opened exactly as written, first, always. A config
	 * that resolves today resolves the same way after this - nothing here
	 * can change which file a working config opens, and that is the whole
	 * design of it. Absolute paths are what a config is expected to use
	 * and they never touch anything below.
	 *
	 * A relative include is ambiguous, because it resolves against the
	 * working directory and sysmond does not set one - it inherits
	 * whatever started it, which differs between a shell, systemd
	 * (defaults to /) and an rc.d script. When that ambiguity has gone
	 * wrong the include does not resolve at all, and *that* case gets one
	 * repair: try the config file's own directory before giving up.
	 *
	 * It is a fallback and not a redirect, which is the distinction that
	 * makes it safe: it can only turn an include that was silently
	 * missing into one that loads. It says so when it fires, because a
	 * repair nobody can see is the kind that is confusing years later.
	 */
	if (confgen_is_managed_file(save_current_parsing_filename))
	{
		/*
		 * The managed directory, which is not a repair at all: these
		 * files are copies this daemon wrote into one flat directory it
		 * owns, so a bare filename names a member of the set that was
		 * validated and anything else names something outside it.
		 */
		char *slash;

		if (strchr(filename, '/') != NULL)
		{
			print_err(1, "parser.l: include \"%s\" in a managed config names a "
				"path; only plain filenames are read from %s",
				filename, confgen_statedir());
			badconfig = TRUE;
			return;
		}
		snprintf(sibling, sizeof(sibling), "%s", save_current_parsing_filename);
		slash = strrchr(sibling, '/');
		if (slash == NULL) {
			badconfig = TRUE;
			return;
		}
		snprintf(slash + 1, sizeof(sibling) - (size_t)(slash + 1 - sibling),
			"%s", filename);
		new_file = fopen(sibling, "r");
		if (new_file != NULL)
			filename = sibling;
	}
	else
	{
		new_file = fopen(filename, "r");

		if (new_file == NULL && filename[0] != '/')
		{
			char *slash;

			snprintf(sibling, sizeof(sibling), "%s", configfile);
			slash = strrchr(sibling, '/');
			if (slash != NULL)
			{
				snprintf(slash + 1,
					sizeof(sibling) - (size_t)(slash + 1 - sibling),
					"%s", filename);
				new_file = fopen(sibling, "r");
				if (new_file != NULL)
				{
					print_err(1, "include \"%s\" did not resolve from the "
						"working directory; using %s. Write it as an "
						"absolute path to say which you meant.",
						filename, sibling);
					filename = sibling;
				}
			}
		}
	}

	if (new_file == NULL)
	{
		badconfig = TRUE;
                perror(filename);
                return;
	}
	/* Record it only once it opened: a missing include is not part of
	   the config, and hashing a file that is not there is not possible.
	   The name recorded is the string the config used, not where it was
	   found - that is the identity a delivery names, and it has to mean
	   the same thing on a box whose seed lives somewhere else. */
	confset_record(include_name, filename);
	yyin = new_file;
	yy_switch_to_buffer(yy_create_buffer( yyin, YY_BUF_SIZE ) );
/* 	yyrestart(new_file); */
	templn = line_no;
	line_no = 1;

	/*
	 * Take a copy the frame owns before recording the name.
	 *
	 * "filename" can be the global parser_include buffer, and the
	 * include rule FREE()s that the moment it reads the next include.
	 * So an include inside an include frees the name this frame is
	 * parsing under, and restoring it below would hand the rest of this
	 * file a dangling pointer - every error message after the inner
	 * include reads freed memory.
	 *
	 * sibling[] is this frame's own storage and lives until we return,
	 * which is exactly as long as any frame beneath us can run. It has
	 * done its job by now (the file is open and recorded), so it can
	 * hold the name.
	 */
	if (filename != sibling)
		snprintf(sibling, sizeof(sibling), "%s", filename);
	current_parsing_filename = sibling;

	sysmon_conf_yylex();

	/* Put the name back. It was saved and never restored, so every parse
	   error after an include used to be reported against the include
	   rather than the file it was really in - and now that the name can
	   point at a buffer in this frame, leaving it set would outlive it.
	   The saved pointer is the caller's own sibling[] (or the top-level
	   config path), so it is still alive to go back to. */
	current_parsing_filename = save_current_parsing_filename;

	line_no = templn;
	fclose(new_file);
	yy_delete_buffer( YY_CURRENT_BUFFER );

	yyin = local_save;
	yy_switch_to_buffer(include_stack);

	return;
}

/*
 * Fix line number if there is an embedded newline
 *
 */
void fixup_lineno()
{
  int fixup;
  /* Search for extra newlines that are not being counted */

  fixup = str_cnt(yytext, '\n');
  if (fixup)
    print_err(1, "WARNING: Possible missing ; in object between lines %d and %d", line_no, line_no+fixup);

  line_no=line_no+fixup;

}


void add_object()
{
	int valid_obj = 1;
	struct all_elements_list *new_ele = NULL;
	struct my_hostent *hp = NULL;

	if (obj.name == NULL)
	{
		print_err(1, "ending object that was never begun? %d ", 
			line_no);
		badconfig = TRUE;
		return;
	}
	if (find_object_by_name(obj.name) != NULL)
	{
		print_err(1, "Duplicate object %s", obj.name);
		valid_obj = 0;
	}

	if (obj.ip == NULL)
	{
		print_err(1, "no ip/dns name specified for object %s", 
			obj.name);
		valid_obj = 0;
	}
	if (obj.ip != NULL)
		hp = my_gethostbyname(obj.ip, -1);
	if (obj.ip != NULL && hp == NULL)
	{
		print_err(1, "%s is not a valid dns name, not monitoring", obj.ip);
		valid_obj = 0;
	}

	if (obj.i_type == -1)
	{
		print_err(1, "unable to determine check type for object %s", 
			obj.name);
		valid_obj = 0;
	}
	if (obj.port == NULL)
	{
		if (obj.i_type == SYSM_TYPE_RADIUS)
		{
			obj.i_port = RADIUS_PORTNUM;
		} else {
			obj.i_port = 0;
		}
	}

	if (obj.i_type == SYSM_TYPE_WWW)
	{
		if (obj.url == NULL || obj.urltext == NULL)
		{
			print_err(1, "No url or URLText specified for http check of %s object", obj.name);
			valid_obj=0;
		}
		/* Set default port, unless specified */
		if (obj.port == NULL)
		{
			obj.i_port = 80;
		}
	}
	if ( (obj.i_type == SYSM_TYPE_IMAP) ||
		(obj.i_type == SYSM_TYPE_POP3) ||
		(obj.i_type == SYSM_TYPE_POP2) ||
		(obj.i_type == SYSM_TYPE_RADIUS) )
	{
		if (obj.username == NULL)
		{
			print_err(1, "no username specified for object %s\n",
				obj.name);
			valid_obj = 0;
		}
		if (obj.password == NULL)
		{
			print_err(1, "no password specified for object %s\n",
				obj.name);
			valid_obj = 0;
		}
		if (obj.secret == NULL &&
			obj.i_type == SYSM_TYPE_RADIUS)
		{
			print_err(1, "no radius secret specified for object %s\n",
				obj.name);
			valid_obj = 0;
		}
	}
	if (obj.i_type == SYSM_TYPE_DNS)
	{
		if (obj.dns_query == NULL)
		{
			print_err(1, "no dns-query specified for object %s\n",
				obj.name);
			valid_obj =0;
		}
	}

	if (obj.i_type == SYSM_TYPE_SNMP)
	{
		if (obj.oid == NULL)
		{
			if (obj.i_snmp_type != SYSM_SNMP_TYPE_REBOOT)
			{
	                        print_err(1, "no oid specified for object %s\n",
					obj.name);
				valid_obj = 0;
			}
		}
		if (obj.i_snmp_type == -1)
		{
			print_err(1, "no (valid) snmp-type for object %s\n", 
				obj.name);
			valid_obj = 0;
		}
		if (obj.community == NULL)
		{
                        print_err(1, "no community specified for object %s\n",
                                obj.name);
                        valid_obj = 0;
		}
	}

	/* should we require a description?  if so, uncomment this:
	if (obj.desc == NULL)
	{
		print_err(1, "no description specified for object %s", 
			obj.name);
		valid_obj = 0;
	}
	 */

	/* not required arguments:
		obj.spawn, obj.contact, obj.dep, obj.page,
		obj.also
	 */

	if (valid_obj)
	{
		if (debug)
		{
		  print_err(0, "valid object, so ADDING OBJECT: %s", 
		    obj.name);
		}
		new_ele = MALLOC(sizeof(struct all_elements_list), "parser.l:new_ele");
		new_ele->next = NULL;
		new_ele->value = MALLOC(sizeof(struct graph_elements), "parser.l:new_ele->value");

		/* NULL this out, otherwise we will FREE it above */
		new_ele->value->unique_name = obj.name;
		new_ele->value->tot_nei = 0;
		new_ele->value->num_dep = 0;
		obj.name = NULL;

		new_ele->value->data = MALLOC(sizeof(struct hostinfo), "parser.l:new_ele->value->data");

		/* LOAD DATA into structure */
		new_ele->value->data->hostname = STRDUP(obj.ip, "hostname");

		/*
		 * Keep what the name resolved to, not just the name.
		 *
		 * hp is the lookup done above to decide this object is worth
		 * monitoring at all, so the address is already in hand and
		 * costs nothing to record. Anything that later arrives with an
		 * address and needs the object it belongs to - an snmp trap -
		 * can then match on it directly, instead of resolving every
		 * object in the config to find out. get_ip() hands back a
		 * static buffer, so copy it now.
		 */
		new_ele->value->data->ipv4_str = NULL;
		if (hp != NULL && hp->my_h_addr_v4 != NULL)
		{
			char *dotted = get_ip(hp);

			if (dotted != NULL)
				new_ele->value->data->ipv4_str =
					STRDUP(dotted, "parser.l:ipv4_str");
		}
		new_ele->value->data->type = obj.i_type;
		new_ele->value->data->port = obj.i_port;
		new_ele->value->data->reverse = obj.reverse;
		new_ele->value->data->snmp_octets = obj.snmp_octets;
		new_ele->value->data->trap_alert = obj.trap_alert;
		new_ele->value->data->rtt_threshold = obj.i_rtt_threshold;
		new_ele->value->data->jitter_threshold = obj.i_jitter_threshold;
		new_ele->value->data->rtt_samples = obj.i_rtt_samples;
		new_ele->value->data->rtt_interval = obj.i_rtt_interval;
		new_ele->value->data->max_wakeup_retries = 0;  /* 0 = use DEFAULT_MAX_WAKEUP_RETRIES */
		new_ele->value->data->contact_when = obj.when;
		new_ele->value->data->unique_id = gen_unique_id();
		if (obj.desc == NULL)
		{
			print_err(1, "WARNING: object has no descripton near line %d", line_no);
			new_ele->value->data->message = NULL;
		}
		else
			new_ele->value->data->message = STRDUP(obj.desc,"message");
                if (obj.group == NULL)
                {
                        new_ele->value->data->group = NULL;
                }
                else
                        new_ele->value->data->group = STRDUP(obj.group,"group");
		new_ele->value->data->snmp_community = NULL;
		new_ele->value->data->snmp_oid = NULL;
		new_ele->value->data->snmp_oid_sec = NULL;
		new_ele->value->data->snmp_up_msg = NULL;
		new_ele->value->data->snmp_down_msg = NULL;
		if (obj.pmesg != NULL)
		{
			new_ele->value->data->pmesg = STRDUP(obj.pmesg, "obj_pmesg");
		} else {
			new_ele->value->data->pmesg = NULL;
		}
		new_ele->value->data->hdrval = NULL;
		new_ele->value->data->hdr = NULL;
		new_ele->value->data->lastmsgid = NULL;
		new_ele->value->data->lastcheck = 0;
		new_ele->value->data->totaldown = 0;
		new_ele->value->data->totalchecked = 0;
		new_ele->value->data->downct = 0;
		new_ele->value->data->upct = 0;
		new_ele->value->data->next_queuetime = 0;
		new_ele->value->data->contacted = FALSE;
		new_ele->value->data->queued = FALSE;
		new_ele->value->data->trace = FALSE;
		new_ele->value->data->queuetime = obj.i_queuetime >= 0 ?
			obj.i_queuetime :
			(parser_i_queuetime >= 0 ? parser_i_queuetime : DEFAULT_QUEUETIME);
		if (debug)
		{
			print_err(1, "%s : obj->queuetime = %d / dflt %d",
				new_ele->value->unique_name,
				new_ele->value->data->queuetime, queuetime);
		}

		/* Set per-object pageinterval: use per-object value if set, otherwise -1 to indicate "use global" */
		if (obj.i_pageinterval != -1)
		{
			new_ele->value->data->pageinterval = obj.i_pageinterval;
		} else {
			new_ele->value->data->pageinterval = -1; /* Use global at runtime */
		}
		if (debug)
		{
			print_err(1, "%s : obj->pageinterval = %d / global %d",
				new_ele->value->unique_name,
				new_ele->value->data->pageinterval, pageinterval);
		}

		new_ele->value->data->lastcontacted = 0;
		new_ele->value->data->send_pings = MAX_TRIES;
		new_ele->value->data->min_pings = MIN_PING_RESP;
		new_ele->value->data->lchecktime = 0;
		new_ele->value->data->check_start = 0;
		new_ele->value->data->deathtime = 0;
		new_ele->value->data->last_up = 0;
		new_ele->value->data->last_recovery = 0;
		new_ele->value->data->system_uptime = 0;

		if (obj.contact != NULL)
		{
			new_ele->value->data->contact = STRDUP(obj.contact,"contact");
			FREE(obj.contact);
			obj.contact = NULL;
		} else {
			new_ele->value->data->contact = NULL;
		}
		if (obj.i_type ==SYSM_TYPE_RADIUS && (obj.secret != NULL))
		{
			new_ele->value->data->secret = STRDUP(obj.secret,"secret");
			FREE(obj.secret);
			obj.secret = NULL;
		} else {
			new_ele->value->data->secret = NULL;
		}
		if (obj.i_type == SYSM_TYPE_PKTLOSS)
		{
			/* Initialize packet loss defaults */
			/* Alert on any loss unless the object said otherwise. */
			new_ele->value->data->pktloss_tolerance =
				(obj.i_pktloss_tolerance >= 0) ?
					(unsigned int)obj.i_pktloss_tolerance : 0;
			new_ele->value->data->pktloss_history_hours = PKTLOSS_DEFAULT_HISTORY;
			new_ele->value->data->pktloss_last_check = 0;
		}
		new_ele->value->data->max_down = obj.i_numfailures >= 0 ?
			obj.i_numfailures :
			(parser_i_numfailures >= 0 ? parser_i_numfailures : numfailures);

		/* If snmp test and configured oid, use it */
		if ((obj.i_type == SYSM_TYPE_SNMP) && (obj.oid != NULL))
		{
			new_ele->value->data->snmp_oid = STRDUP(obj.oid, "OID");
                        FREE(obj.oid);
                        obj.oid = NULL;
		} else {
			new_ele->value->data->snmp_oid = NULL;
		}

		/* If snmp secondary oid configured, use it */
		if ((obj.i_type == SYSM_TYPE_SNMP) && (obj.snmp_oid_sec != NULL))
		{
			new_ele->value->data->snmp_oid_sec = STRDUP(obj.snmp_oid_sec, "OID_SEC");
                        FREE(obj.snmp_oid_sec);
                        obj.snmp_oid_sec = NULL;
		} else {
			new_ele->value->data->snmp_oid_sec = NULL;
		}

		if (obj.snmp_type != NULL)
		{
			new_ele->value->data->snmp_test_type = obj.i_snmp_type;
		}

		new_ele->value->data->snmp_version = obj.snmp_version;

		if (obj.i_snmp_type == SYSM_SNMP_TYPE_REBOOT)
		{
			if (new_ele->value->data->snmp_oid != NULL)
				FREE(new_ele->value->data->snmp_oid);
			new_ele->value->data->snmp_oid = STRDUP(SNMP_SYSTEM_SYSUPTIME, "uptime oid");
			new_ele->value->data->max_down = 1;
		}
		if (obj.snmp_high != NULL)
		{
			new_ele->value->data->snmp_high = obj.i_snmp_high;
		}
		if (obj.snmp_low != NULL)
		{
			new_ele->value->data->snmp_low = obj.i_snmp_low;
		}
		if (obj.snmp_exact != NULL)
		{
			new_ele->value->data->snmp_exact = obj.i_snmp_exact;
		}
		if (obj.snmp_rate != NULL)
		{
			new_ele->value->data->snmp_rate = obj.i_snmp_rate;
		}


		if (obj.community != NULL)
		{
			new_ele->value->data->snmp_community = STRDUP(obj.community,"community");
                        FREE(obj.community);
                        obj.community = NULL;

		} else {
			new_ele->value->data->snmp_community = NULL;
		}

		if (obj.dns_query != NULL)
		{
			new_ele->value->data->dns_query = STRDUP(obj.dns_query, "new_ele:dns_query");
                        FREE(obj.dns_query);
                        obj.dns_query = NULL;
		} else {
			new_ele->value->data->dns_query = NULL;
		}

		/* Copy DNS flags */
		new_ele->value->data->dns_aa = obj.dns_aa;
		new_ele->value->data->dns_recursion = obj.dns_recursion;

		if (obj.username != NULL)
		{
			new_ele->value->data->username = STRDUP(obj.username,"username");
		} else {
			new_ele->value->data->username = NULL;
		}
		if (obj.password != NULL)
		{
			new_ele->value->data->password = STRDUP(obj.password,"password");
                        FREE(obj.password);
                        obj.password = NULL;
		} else {
			new_ele->value->data->password = NULL;
		}
		if (obj.url != NULL)
		{
			new_ele->value->data->url = STRDUP(obj.url,"URL");
			FREE(obj.url);
			obj.url = NULL;
		} else {
			new_ele->value->data->url = NULL;
		}
		if (obj.urltext != NULL)
		{
			new_ele->value->data->url_text = STRDUP(obj.urltext,"URL text");
			FREE(obj.urltext);
			obj.urltext = NULL;
		} else {
			new_ele->value->data->url_text = NULL;
		}
		if (obj.spawn != NULL)
		{
			new_ele->value->data->command = STRDUP(obj.spawn,"spawn command");
			FREE(obj.spawn);
			obj.spawn = NULL;
		} else {
			new_ele->value->data->command = NULL;
		}
		/* Done Loading data */

		/* Count dependencies */
		new_ele->value->num_dep = 0; /* init */
		for (obj.dep_tmp = obj.dep;
			obj.dep_tmp != NULL;
			obj.dep_tmp = obj.dep_tmp->next )
		{
			new_ele->value->num_dep++;
		}

		temp_int = 0;
		if (new_ele->value->num_dep)
		{
			/* XXX/BUG: leaking */
			new_ele->value->dep_txt_name = MALLOC(sizeof(char *) * new_ele->value->num_dep, "nei_txt_name[]");

			for (obj.dep_tmp = obj.dep;
	                        obj.dep_tmp != NULL;
	                        obj.dep_tmp = obj.dep_tmp->next )
	                {
	                        new_ele->value->dep_txt_name[temp_int] = STRDUP(obj.dep_tmp->nei_name,"NEI name");
				temp_int++;
	                }
		}

		new_ele->value->neighbors = NULL;

		new_ele->value->visit = FALSE;

		/* Perform an insert-new-at-top-addition */
		if (parser_head == NULL)
		{
			parser_head = new_ele;
		} else {
			new_ele->next = parser_head;
			parser_head = new_ele;
		}

	} else {
		badconfig = TRUE;
		print_err(1, "did not add object %s as it was not valid", obj.name);
	}

}

void free_struct_nei_list(struct nei_list *freethis)
{
	struct nei_list *last = NULL;
	struct nei_list *here = NULL;
	
	here = freethis;
	
	while (here != NULL)
	{
		if (last != NULL)
		{
			if (last->nei_name != NULL)
				FREE(last->nei_name);
			FREE(last);
			last = NULL;
		}
		last = here;
		here=here->next;
	}
	if (last != NULL)
	{
		if (last->nei_name != NULL)
			FREE(last->nei_name);
		FREE(last);
	}
}

static void reset_object(void)
{
	if (obj.dep != NULL)
		free_struct_nei_list(obj.dep);
	if (obj.name != NULL) FREE(obj.name);
	if (obj.pmesg != NULL) FREE(obj.pmesg);
	if (obj.ip != NULL) FREE(obj.ip);
	if (obj.type != NULL) FREE(obj.type);
	if (obj.port != NULL) FREE(obj.port);
	if (obj.desc != NULL) FREE(obj.desc);
	if (obj.group != NULL) FREE(obj.group);
	if (obj.dns_query != NULL) FREE(obj.dns_query);
	if (obj.spawn != NULL) FREE(obj.spawn);
	if (obj.contact != NULL) FREE(obj.contact);
	if (obj.child != NULL) FREE(obj.child);
	if (obj.rtt_threshold != NULL) FREE(obj.rtt_threshold);
	if (obj.pktloss_tolerance != NULL) FREE(obj.pktloss_tolerance);
	if (obj.jitter_threshold != NULL) FREE(obj.jitter_threshold);
	if (obj.rtt_samples != NULL) FREE(obj.rtt_samples);
	if (obj.rtt_interval != NULL) FREE(obj.rtt_interval);
	if (obj.page != NULL) FREE(obj.page);
	if (obj.also != NULL) FREE(obj.also);
	if (obj.secret != NULL) FREE(obj.secret);
	if (obj.username != NULL) FREE(obj.username);
	if (obj.community != NULL) FREE(obj.community);
	if (obj.oid != NULL) FREE(obj.oid);
	if (obj.snmp_oid_sec != NULL) FREE(obj.snmp_oid_sec);
	if (obj.snmp_type != NULL) FREE(obj.snmp_type);
	if (obj.snmp_low != NULL) FREE(obj.snmp_low);
	if (obj.snmp_high != NULL) FREE(obj.snmp_high);
	if (obj.snmp_exact != NULL) FREE(obj.snmp_exact);
	if (obj.snmp_rate != NULL) FREE(obj.snmp_rate);
	if (obj.password != NULL) FREE(obj.password);
	if (obj.url != NULL) FREE(obj.url);
	if (obj.urltext != NULL) FREE(obj.urltext);
	obj = object_defaults;
}

int parser_block_open(void)
{
	return obj.name != NULL || parser_in_spawns_block;
}

void initalize_parser()
{
	reset_object();
	parser_in_spawns_block = FALSE;
	parser_logging_fac = 0;
	parser_statusfile_type = 0;
	if (parser_cssfile != NULL) FREE(parser_cssfile);
	parser_cssfile = NULL;
	if (parser_minnumfailures != NULL) FREE(parser_minnumfailures);
	parser_minnumfailures = NULL;
	if (parser_flaptime != NULL) FREE(parser_flaptime);
	parser_flaptime = NULL;
	if (parser_sitename != NULL) FREE(parser_sitename);
	if (parser_sitedesc != NULL) FREE(parser_sitedesc);
	if (parser_aggregator != NULL) FREE(parser_aggregator);
	if (parser_agg_token != NULL) FREE(parser_agg_token);
	if (parser_pmesg != NULL)
		FREE(parser_pmesg);
	if (parser_root != NULL)
		FREE(parser_root);
	if (parser_sender != NULL)
		FREE(parser_sender);
	if (parser_subject != NULL)
		FREE(parser_subject);
	if (parser_upcolor != NULL)
		FREE(parser_upcolor);
	if (parser_downcolor != NULL)
		FREE(parser_downcolor);
	if (parser_recentcolor != NULL)
		FREE(parser_recentcolor);
	if (parser_replyto != NULL)
		FREE(parser_replyto);
	if (parser_errorsto != NULL)
		FREE(parser_errorsto);
	if (parser_header != NULL)
		FREE(parser_header);
	if (parser_authkey != NULL)
		FREE(parser_authkey);
	if (parser_savestate != NULL)
		FREE(parser_savestate);
	if (parser_pidfile != NULL)
		FREE(parser_pidfile);
	if (parser_statusfile != NULL)
		FREE(parser_statusfile);
	if (parser_statedir != NULL)
		FREE(parser_statedir);
	if (parser_statustempdir != NULL)
		FREE(parser_statustempdir);
	if (parser_logging != NULL)
		FREE(parser_logging);
	if (parser_include != NULL)
		FREE(parser_include);
	if (parser_dnsexpire != NULL)
		FREE(parser_dnsexpire);
	if (parser_dnslog != NULL)
		FREE(parser_dnslog);
	if (parser_maxqueued != NULL)
		FREE(parser_maxqueued);
	if (parser_eq != NULL)
		FREE(parser_eq);
	if (parser_value != NULL)
		FREE(parser_value);
	if (parser_dateformat != NULL)
		FREE(parser_dateformat);

/* null stuff out */
	parser_value = NULL;
	parser_eq = NULL;
	parser_pmesg = NULL;
	parser_root = NULL;
	parser_i_numfailures = -1;
	parser_sender = NULL;
	parser_subject = NULL;
	parser_upcolor = NULL;
	parser_downcolor = NULL;
	parser_recentcolor = NULL;
	parser_replyto = NULL;
	parser_errorsto = NULL;
	parser_header = NULL;
	parser_authkey = NULL;
	parser_sitename = NULL;
	parser_aggregator = NULL;
	parser_agg_token = NULL;
	parser_agg_ca = NULL;
	parser_sitedesc = NULL;
	parser_savestate = NULL;
	parser_statusfile = NULL;
	parser_statedir = NULL;
	parser_listenport = -1;
	parser_statustempdir = NULL;
	parser_pidfile = STRDUP (PIDFILE, "default PID file name");
	parser_logging = NULL;
	parser_include = NULL;
	parser_i_queuetime = -1;
	parser_dnsexpire = NULL;
	parser_dnslog = NULL;
	parser_i_pageinterval = -1;
	parser_maxqueued = NULL;
	parser_showupalso = FALSE;
	parser_nologconnects = FALSE;
	parser_nosubject = FALSE;
	parser_catch_snmptrap = 0;
	parser_html_refresh = 60;
	parser_dateformat = NULL;
}

void cleanup_after_parser()
{
	/* Same as initalizing the parser currently */

	initalize_parser();
}


/*
 * Start logging to the syslog facility the config just named, rather
 * than waiting for the parse to finish - what print_err() has to say
 * about a config file is said while that file is being read.
 *
 * The -3 branch is file logging, and it is not reached from here any
 * more: both "config logging file" rules set the facility themselves,
 * because the file's name depends on a state directory the parse has
 * probably not seen yet. It is kept correct rather than deleted, since
 * the branch is one line and a wrong one is a crash.
 *
 * A wrong one was a crash. It read parser_logging, which holds a SYSLOG
 * FACILITY NAME set by the "config logging syslog" rule; nothing wrote
 * it on the file route, so it was NULL and this was STRDUP(NULL). The
 * caller that got here with -3 was "config logging file "path";" - the
 * exact directive every pre-statedir install has - so sysmond
 * segfaulted at startup while printing the notice telling the operator
 * to change it. The upgrade path was the crash path.
 */
void use_logging_now()
{
	facility = parser_logging_fac;
	if (facility == -3)
	{
		if (log_file != NULL)
			FREE(log_file);
		log_file = STRDUP((char *)sysmon_logfile(), "log file name");
	}
}

