### Unreleased

- fix(store): read MySQL databases created before 2019-10

### 2.20261230

#### Security

- fix(validate): a malformed From evaded the domain's policy (CWE-290)
  - From is now parsed strictly; if malformed, it can never pass, and
    the strictest policy of any domain in it applies
- fix(validate): an empty SPF or DKIM domain aligned with any From (CWE-290)
- fix(policy): domain= in a DMARC record replaced its domain (CWE-20)
  - its policy and reports were attributed to the domain it named
- fix(http): /dmarc/json/validate could call any method (CWE-470)
  - without a login, such as to have the server read a file
- fix(receive): the IMAP server's certificate was not checked (CWE-295)
  - this exposed the mailbox password. For a server with a self signed
    certificate, trust its CA or set SSL_verify_mode = 0
- fix(validate): limit the DNS queries a message can cause (CWE-770)

#### Other

- doc(SECURITY): added
- fix(validate): parse From with Email::Address::XS
- fix(validate): permerror, not fail, when From has no usable domain
- fix(validate): permerror, not pass, when From is malformed
- fix(validate): reject a From header with more than 5 domains
- fix(validate): temperror, not pass, if a lookup for alignment fails
- fix(validate): a rua override replaces only its own destination
- fix(base): refuse domains over 253 octets, accept underscores
- fix(http): log report store errors, not send them to clients
- fix(http): limit report lists to the newest 1000, rows to 5000
- fix(uri): a mailto rua must name one address, and is decoded
- fix(uri): a bad rua entry no longer stops the others
- fix(receive): read each DKIM and SPF result, not the first again
- fix(receive): leave IMAP mail unread when its report is not stored
- fix(receive): one bad message no longer stops an IMAP or mbox run
- fix(sender): keep a report for 5 runs after a temporary failure
- fix(sender): a refused smarthost login no longer drops reports
- fix(sender): limit time per recipient and report, and MX hosts
- fix(sender): a 5xx refusal no longer deletes a report twice
- fix(sender): a report's size was overstated against rua limits
- fix: no control characters in log entries
- fix(report): escape every value in the XML, encode it as UTF-8
- fix(store): keep received reports apart from outgoing ones
- fix(store): keep a record for each From and envelope domain
- fix(store): make every value fit its column before it is stored
- fix(store): store a report whole, or not at all
- fix(store): long rua lists, run share/mail_dmarc_rua_text.*
- fix(store): replace a lost database connection
- fix(psl): verify the suffix list's source and content
- fix(install_deps): use https, keep an existing CPAN config

### 2.20261229

- fix(uri): rua scheme memory leak, remote DoS (CVE-2026-161961)
- fix(uri): use at most 10 rua URIs per record, to limit DNS queries (CWE-770)
- fix(validate): save reports only for mailto rua, not http(s)

### 2.20261227

- ci: cache the installed Perl modules, refreshed monthly
- test(validate): t/04 tests non-existent domains with real NXDOMAIN
- test(sql): test MySQL and PostgreSQL only on request, in a test db
- test: give each test file its own database, so prove -j works
- test(validate): t/30 runs the real DNS lookups against a mock zone
- fix(receive): never load external DTDs or entities from a report
- fix: print the PSL path, MX lookups and subjects only when verbose
- fix(validate): warn when auto_save fails, not drop it silently
- fix(base): has_dns_rr no longer dies on types like CNAME
- fix(sender): name the error when Mail::DKIM won't load
- refactor(sender): parse options in dmarc_send_reports, not in run()
- fix(store): sort the report list on PostgreSQL
- refactor(store): write the SQL once, in a grammar base class
- fix(store): store a redelivered report once, not once per delivery
- fix(store): save and delete each report in one transaction
- fix(store): skip, with a warning, a record the database refuses
- fix(store): delete a report of any size, not past the bind limit
- fix(store): a failed query croaks with the database error, no warning
- test(sql): t/12 empties its tables first, and skips with skip()
- feat(sender): mark report emails Auto-Submitted: auto-generated
- ci: install modules with the cpanm in the perl image
- ci: test the PostgreSQL and MySQL stores
- chore(release): publish the GitHub release after the CPAN upload

### 2.20261225

- fix(base): warn once per process when mail-dmarc.ini is not found
- chore(sender): drop http(s) rua delivery
- fix(receive): cap decompressed report size (CWE-409)

### 2.20261213

- fix(dist): include t/fixtures in the CPAN release #326
- fix(view_reports): --geoip works with a GeoLite2-Country database
- fix(view_reports): --geoip skips IPs the database does not list
- doc(view_reports): drop --geoip field selection, not supported
- chore(deps): replace deprecated GeoIP2 w/IP::Geolocation::MMDB #325
- test: run the test suite from the built distribution

### 2.20261212

- feat(sender): POST reports to http and https rua URIs
- fix(receive): store uncompressed text/xml report attachments
- fix(receive): read mbox files, dmarc_receive --mbox takes a file
- fix(idn): punycode UTF-8 byte From domains as characters
- fix(receive): envelope_to from RFC filename, else reporter email
- fix(receive): store each attachment of an email as its own report
- fix(receive): read attachment names from Content-Disposition
- fix(receive): store fo=0 from policy_published, it was dropped
- fix(sqlite): store source_ip as a BLOB
- fix(sender): refuse http rua on private addresses, no redirects
- fix(sender): bound HTTP response bodies
- fix(sender): http rua ignores proxy environment variables
- doc(receive): from_mbox reads mboxrd
- chore(deps): recommend IO::Socket::SSL for https rua and IMAP
- test: receive by email, RFC 9990 namespace, IDN From, httpd routes

### 2.20261110

- fix: declare Perl 5.36 everywhere, the minimum the code needs #319

### 2.20261030

- fix(tree_walk): policy from author, org, or PSD domain only
- fix(tree_walk): skip duplicate records, keep walking
- fix(tree_walk): query an org domain the 8-label shortcut skips
- fix(validate): check every From mailbox domain, ignore Sender, permerror past 5
- fix(validate): apply np to missing domains under a PSD
- fix(validate): temperror when the policy lookup fails
- fix(policy): invalid p, sp or np with a valid rua means p=none
- fix(report): drop external rua when its override leaves the host
- fix(report): RFC 9990 schema: testing, one error, mfrom only
- fix(report): Subject Report-ID matches report_id
- feat(store): save np, fo, testing, discovery_method; run share/mail_dmarc_rfc9990.*
- feat(store): warn once when the DB lacks an upgrade, with the command
- feat(report): policy_test_mode reason, DKIM ordered and capped at 100
- fix(report): ignore historic ri, check external name length
- fix(policy): accept quoted records, a comma after v=DMARC1, bare rua addresses (#39)
- fix(policy): drop malformed tags quietly instead of warning
- fix(policy): lowercase tag values, drop invalid adkim, aspf and fo
- fix(report): lowercase results, one MAIL FROM spf, for rows already stored
- chore: ship the RFC 9990 XSD, test reports against it with XML::LibXML

### 2.20260827

- feat(dmarc_httpd): post_max setting, defaults to 10MB
- perf: lazy load the reporting stack, 40% faster startup
- chore(deps): drop Regexp::Common, CGI
- chore(deps): drop Socket6, Net::IP, LWP, Net::SSLeay, Net::SMTPS, CPAN
- chore(deps): optional IO::Socket::SSL for imap_fetch
- fix(Build.PL): smtp_sending, imap_fetch missing requires
- feat(dmarc_httpd): rebuild the viewer, drop jquery and DataTables
- feat(dmarc_httpd): add overview, sources and reports views
- feat(store): aggregate queries for volume, alignment and sources
- fix(dmarc_httpd): reject path traversal in serve_file
- perf(store): index report.begin and report_record.source_ip
- fix(sender): try a smart host on 25, 587, then cleartext
- fix(sender): try every MX encrypted, then in the clear
- fix(sender): never offer credentials over opportunistic TLS
- fix(sender): stop the ladder when the report alarm fires
- fix(sender): retire reports failing with non-Failure errors
- fix(sender): keep only the smart host route that worked
- fix(sender): record send errors from every route tried
- feat(sender): add smtp.smartport and smtp.smartssl
- doc(dmarc_send_reports): document smart host routing
- chore: require Email::Sender::Simple 2.000
- feat(dmarc_httpd): opt-in reverse DNS hostnames beneath source IPs #309

### 2.20260724

- add <prefix>/etc/mail to search path
- warn when mail-dmarc.ini not found
- chore: bump minimum supported Perl to 5.40.2

### 2.20260621

- doc(README): updated RFCs and fixed CPAN links #305
- chore: bump minimum supported Perl to 5.34.3 #303
- refactor: use perl 5.20+ subroutine signatures
- refactor: replace scalar array count checks with modern idioms

### 1.20260621

- feat: implement RFC 9990, aggrement reporting by @bigio #301
- fix: SQL replace_into bug

### 1.20260612

- feat: implement RFC 9989 DMARC, by @bigio in #297
- chore(ci): update install-with-cpan to v2, #299

### 1.20260325

- feat: handle multiple From addresses, RFC §5.6.1
- feat: added IDN U-label → A-label conversion to from_dom
- feat(dmarc_view_reports): better CLI viewing alignment #294
- feat(psl): add exception support #293
- fix: external_reporting was broken for HTTP/HTTPS URIs
- fix: filter out SPF scope => 'helo' results before alignment checking.
- fix(report): in XML, only emit <comment> when it's defined.
- fix: validate the whitelist reason type
- test: t/12: report_id autoincrements between test runs #289

### 1.20260306

- dmarc_sqlite_to_mysql: added new script
- mysql: enable SSL for newer MySQL. Fix schema for new import.
- dmarc_receive: eval un(g)zip, so imperfect archives don't interrupt loop
- dmarc_view_reports: --geoip fixed
- dmarc_view_reports: add --limit and --sort options

### 1.20260301

- dmarc_receive: support gzip, zip, and XML files #277
- dmarc_view_reports: add --rid filter #276
- dmarc_view_reports: add negation support in filters #275
- fix(sp): base effective policy on request domain #273

### 1.20260226

- feat: replace jqGrid with DataTables in web UI #269
- doc: remove invalid reference to evalated #267
- doc: bump copyright to 2026
- updated PSL

### 1.20250805

- if XML declares a namespace, remove it
- silence warnings for text/html parts
- silence most "Unknown message part" warnings

### 1.20250610

- Fix end of line characters in message-id for reports

### 1.20250203

- consider localhost as invalid domain #255
- add a stringify method to the Policy class #253
- lower case domains passed to is_valid_domain #252
- lower case match from and envelope-from domains #249
- Change validation result for RFC7489 6.6.3 step 6.2 #248
- point README links to search.cpan.org #240
- sender: set options when creating new sender object #239
- permit storage of UTF-8 chars in MySQL DB #238
- load report_store modules using Module::Load #237
- create an email message with a proper Message-ID #236
- imap: only use port 143 if requested #235
- find_psl_file: fix duplicate share in path #232

### 1.20240313

- Fix error email sent when reports are too large
- Delete reports after sending error emails
- Make sending of error emails optional

### 1.20240214

- feat: add imap option to specify port #195
- feat: add configurable DNS retrans option #214
- ignore empty/wrong lines on whitelist_dmarc file #219
- test: mock DNS during testing #213
- ci: restore CI tests to working order
- Force lower case for SPF domain input #212

### 1.20230215

- Fix error when logging a report which was skipped for size

### 1.20211209

- Properly delete sent reports when the database does not support cascade

### 1.20210927

- Fix reporting for selectors whose name evaluates to false
- Use maybestarttls for opportunistic encryption when sending reports using Email::Sender v2.0 or greater
- Remove dead domain dmarc-qa.com from tests
- Print full syntax guide with "--help" option (Jeremiah Morris)

### 1.20210427

- Fix report sending issues with SSL/TLS

### 1.20210220

- Fix db connection cache
- use Email::Sender for report sending

### 1.20200214

- move HTTP::Tiny into deps (used for PSL updates)

### 1.20200116

- skip HTTP tests when optional JSON not installed #171

### 1.20200114

- skip HTTP tests when optional deps not installed #171
- update PSL
- auto update PSL as part of release

### 1.20200113

- lazy load Net::SMTPS #168

### 1.20200108

- NEW FEATURE: Postgres support #150
- removed dist::zilla
- additional tests enabled
- html UI: use https URLS everywhere
- SPF: don't warn when scope is missing from reports
- receive: permit other MIME types that have xml.gz filename
- DKIM: when message has no result, add "none"
- sqlite: add default current_timestamp
- bin/install_deps.pl: apt improvements

### 1.20191004

- updated PSL
- update jQuery, jQuery grid
- empty ENV FROM when missing #144

### 1.20190831

- improve aggregate report docs #142
- added dmarc_whitelist hosts #119

### 1.20190308

- Lower memory usage when sending reports

### 1.20181001

- Check author when saving a new report record
- Fix bug in RUA filtering when recipient had a size filter
- Fix TLS fails for report sending to certain domains
- Fix report sending loop problem

### 1.20180125

- Allow domains listed in the public suffix list to align.

### 1.20170911

- STARTTLS workaround for Net::SMTPS issue.

### 1.20170906

- Ignore the case of tag keys when parsing DMARC records

### 1.20170222

- Ensure entities in XML agg reports are properly escaped #104
- geoip v6 support and field selection #103
- use a larger integer type for report_record.count #102
- improved apt package lookups in install_deps.pl #98

### 1.20160612

- fix aggregrate schema test #96
- Do not reject NXDOMAIN as per rfc #94
- added none result for no policy #93
- avoid deadlock with some invalid rua data #92
- avoid loop when sending reports via http #92

### 1.20150908

- Optionally log sending of reports to syslog

### 1.20150527

- check for an updated PSL file and load if necessary
- handle domains with missing rua/ruf
- add timeout to sending script

### 1.20150317

- squash subdomains w/o DMARC records into parent report (#59)
- add batch reporting (suppress throttling until...)
- align reports with hour/UTC day
- swap git contributors plugin

### 1.20150310

- lower case domain names at entry points (resolves #53)
- tolerate substitution of = with : in DMARC DNS rec

### 1.20150228

- fix the policy_evaluated fields in outbound reports
- accommodate a common DMARC error substiting = with :
- initialized config file first (was non-deterministic)
- tolerate missing SPF auth type scope

### 1.20150222

- remove ./mail-dmarc.ini (sample in share/mail-dmarc.ini)
- load PSL before dmarc_httpd forks, so we only load it once
- quieter report sending output unless --verbose

### 1.20150211

- optionally DKIM sign sent reports
- warn when DMARC record format is invalid
- accept callbacks (lazy eval) for SPF & DKIM results
- make the report record building consistent for eval and reporting
- rewrite DKIM result invalid -> temperror
- capture test warnings, so 'make test' is prettier

### 1.20150123

- enable lazy evaluation of SPF & DKIM (Ricardo Signes)
- check ShareDir for mail-dmarc.ini, if not in a standard location
- map DKIM status=invalid to status->temperror
- add config arg to dmarc_update_public_suffix_list (Ricardo Signes)
- Send only a single cc email (Marc Bradshaw)
- DMARC: update docs to show SPF one-shot syntax
- PurePerl: one shot accepts a Mail::DKIM::Verifier
- trap errors thrown by is_dkim_aligned
- INSTALL: added 'install mail-dmarc.ini' step
- Show "new record" output only in verbose mode. (Marc Bradshaw)
- require DBIx::Simple 1.35 (was any)

### 1.20141230

- Add script to update the public suffix list file (Marc Bradshaw)

### 1.20141206

- Delete reports with no valid rua (Marc Bradshaw)
- Ignore DomainKeys signatures (Marc Bradshaw)
- allow configurable delay between sending emails (Marc Bradshaw)
- permit absolute paths for public suffix list file location (Marc Bradshaw)
- fix lookup for *.foo entries (Marc Bradshaw)

### 1.20141119

- added auto_save option for validation reports
- updated bin/install_deps.pl

### 1.20141030

- percent policy logic wasn't being applied correctly
- fix for reasons not stored in SQL

### 1.20140711

- Store/SQL: use full sql name in WHERE clause
- DMARC/HTTP: added error handling and tests
- removed excess comma in mail_dmarc_schema.mysql
- added quotes around ($commit || ''), just in case
- try IMAP fetch without SORT if no results, for IMAP servers like Gmail that don't support SORT
- warn but still pass test if DNS query fails

### 1.20140623

- updated tests to accomodate the cached PSL

### 1.20140622

- load PSL into hash to speed subsequent lookups (esp for daemon)
- uncommented Net::Server in Prereqs/Recommended section
- added INSTALL
- updated dmarc_httpd description to note validation feature
- updated public_suffix_list

### 1.20140210

- NEW FEATURE: added HTTP validation service (see dmarc_httpd)
- install_deps: install optional prereqs by default
- added Best Current Practices link on main page
- minor tweaks to Pod (Ricardo Signes)
- PurePerl: added comments about Sender header when message has multiple-address format used in the From header
- updated public_suffix_list

### 1.20130906

- handle errors encountered when reporting address is illegal
- delete reports that return a SMTP 5XX code for the recipient
- delete reports after encountering 12 errors
- added 'too big' notices when report size exceeds limit
- updated install_deps.pl

### 1.20130625

- added a bunch of tests from http://dmarc-qa.com
- URI: supress undef error if URI scheme not defined
- policy->parse: properly parse records with unnecessary trailing ;
- reporting is 'external' based on Org Domain (was email domain)

### 1.20130616

- combined update/replace SQL methods
- dmarc_view_reports: fix duplicated variable name

### 1.20130615

- bug fixes and purge unused classes

### 1.20130614

- Added whitelist feature
- SMTP: remove Subject: Report-ID <braces>
- SMTP: more types of SMTP errors are stored and reported
- dmarc_send_reports: added verbose option
- dmarc_view_reports: fix for searches with MySQL backend

### 1.20130612

-  dmarc_view_reports: improve gentoo support by adding /usr to search path for GeoIP DBs on gentoo - Benny Pedersen

### 1.20130610

- tolerate receiving reports with no records (ahem, hotmail.com)
- simplify SMTP flow-of-control, additional SMTP tests
- avoid the join/split of binip in SQL::populate_agg_records
- replace carp with warn in several places (more legible warning)
- added RUA validity checks to dmarc_lookup

### 1.20130605

- in aggregate reports, group by IP and auth results (was only IP)
- refactored SQL::retrieve_todo into 3 methods, added tests
- SQL: added unique constraint on domain.domain

### 1.20130604

- main branches are master (devel) and releases (more obvious)
- added mailing list impact FAQ
- SQL: removed record.rcpt_dom
- corrected a XML schema error
- index.html
    - widened disposition column
    - only show rcpt domain in record (subgrid)
    - corrected subgrid row_id
- additional validation of aggregate reports

### 1.20130601

- make sure a report record exists when fetching SMTP todo
- added insecure SMTP fallback if STARTTLS fails
- added color coded results to HTTP grid

### 1.20130531

- added gzip support to HTTP server, compressed JS files
- reason is internally an arrayref of hashrefs (was a single hashref)
- documentation additions
- removed unused JS files
- add validation and fixup of SPF result for incoming reports
- normalized domain columns in spf & dkim tables

### 1.20130528

- bump major version to 1
- normalized domain columns in report_record
- fixups to handle reports with invalid formatting
- improved handling for IMAP SSL connections
- made internal represention of Mail::DMARC::dkim & spf consistent with their aggregate report representation

### 0.20130528

- updated Send/SMTP to use report::aggregate
- switched back to gzip reports (instead of zip)
- dmarc_view_reports, added filtering ability, GeoIP location

### 0.20130524

- added bin/dmarc_httpd
- added bin/dmarc_view_reports
- renamed: dmarc_report -> dmarc_send_reports

### 0.20130521

- check for report_record existence before insertion
- SQL: added report_record.count column
- subclassed aggregreate reports into Report::Aggregate
    - consolidates two agg. rep. generation methods to one
- SQL: added table report_error
- updated SQLite schema with native column types

### 0.20130520

- added bin/dmarc_receive (via IMAP, mbox, or message file)
- added report retrieval via IMAP
- extract sender domain from subject or MIME metadata
- SQL: added author.extra_contact
- SQL: removed 'NOT NULL' requirements for values often missing from incoming reports.

### 0.20130517

- send reports with zip until 7/1, gzip after
- replace Socket 2 with Socket6 (better Windows compatibility)
- added parsing of incoming email reports
- added author and domain tables
- added three related columns from/rcpt/author ids to report table
- add email hostname to MX list when attempting SMTP delivery
- during report delivery, check report URI max size

### 0.20130515

- use File::ShareDir to access share/*
- added external reporting verification

### 0.20130514

- moved DNS settings into config file
- fixed a case where disposition was not set
- added bin/dmarc_report
    - sends email reports with Email::MIME & Net::SMTPS
- deletes reports after successful delivery
- required Socket 2 (correct IPv6 handling)
- several SQL schema changes
- has_valid_reporting_uri does validation now

### 0.20130510

### 0.20130507

- added sql and MySQL schema
- added bin/dmarc_lookup
- replaced Regexp::Common IP validation with Net::IP (perl 5.8 compat)
- added Results.pm tests
- added full section numbers to Draft quotes

### 0.20130506

- added Result and Result/Evaluated.pm
- consolidated DNS functions into DNS.pm
    - uses Regexp::Common, requiring perl 5.10.
- Mail::DMARC::Policy is well defined and tested
- setting up package
