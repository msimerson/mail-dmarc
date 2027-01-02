use strict;
use warnings;
use feature 'try';
no warnings 'experimental::try';  ## no critic (ProhibitNoWarnings)

use Data::Dumper;
use Test::More;
use Test::Output;
use Test::Exception;
$Data::Dumper::Sortkeys = 1;

use lib 'lib';
use lib 't/lib';
use Mail::DMARC::Test::Store qw( $TEST_DB test_ini );

# must precede the requires below, which would mask a missing load in Store::SQL
require Mail::DMARC::Report::Store::SQL;
ok( Mail::DMARC::Policy->can('new'),
    'Store::SQL loads Mail::DMARC::Policy' );
ok( Mail::DMARC::Report::Aggregate::Record->can('new'),
    'Store::SQL loads Mail::DMARC::Report::Aggregate::Record' );

require Mail::DMARC::Report;
require Mail::DMARC::Policy;
require Mail::DMARC::Report::Aggregate::Record;

my ($report_id, $rr_id, $policy, $reasons);
my $begin = time - 10000;
my $end = time - 100;

my $test_domain = 'example.com';
my $dkim = [
    {
        domain       => 'from.com',
        selector     => 'blah1',
        result       => 'pass',
        human_result => 'yay'
    },
    {
        domain       => 'example.com',
        selector     => 'blah2',
        result       => 'pass',
        human_result => undef,
    },
    {
        domain       => 'example.com',
        selector     => 'blah3',
        result       => 'pass',
    },
];
my $spf = [
    { 'domain' => 'from.com',    'result' => 'pass', 'scope' => 'helo'  },
    { 'domain' => 'from.com',    'result' => 'pass', 'scope' => 'mfrom' },
    { 'domain' => 'example.com', 'result' => 'fail', 'scope' => 'mfrom' }
];

my $mod = 'Mail::DMARC::Report::Store::SQL';
use_ok($mod);
my $sql = $mod->new;
isa_ok( $sql, $mod );

my $backend_dir = './t/backends';
opendir( my $dir, $backend_dir ) || die "Unable to view backends in $backend_dir";
# The general gist of the tests is:
#  test query mechanisms
#  build and store an aggregate report, as it would happen In Real Life
#  retrieve an aggregate report, as if reporting it
#  validate the consistency of what was stored and retrieved
# We need to run the tests for every back-end type.
#  This includes all Grammars for SQL, but it also could mean other backends
#  that aren't currently supported.
while ( my $file = readdir( $dir ) ) {
    my ($provider) = $file =~ /mail-dmarc\.sql\.(\w+)\.ini/i;
    if ( ! $provider ) {
        next;
    }
    # These tests empty every table they reach. A server's database must
    # never be one of them, so only a run that asks for it gets past SQLite.
    if ( $provider ne 'SQLite' && !$ENV{MAIL_DMARC_TEST_DB} ) {
        SKIP: { skip "$provider: set MAIL_DMARC_TEST_DB=1 to test against dmarc_report_test", 1 }
        next;
    }
    eval "use DBD::$provider";
    if ($@) {
        SKIP: { skip "DBD::$provider not available", 1 }
        next;
    }
    $sql->config( test_ini("$backend_dir/$file") );
    if ( $provider eq 'Pg' )    { $provider = 'PostgreSQL'; }
    if ( $provider eq 'mysql' ) { $provider = 'MySQL';      }

    test_db_connect( $provider ) or do {
        SKIP: { skip "unable to connect to $provider", 1 }
        next;
    };
    empty_tables();
    test_grammar_loaded( $provider );
    test_insert_error( $provider );

    test_query_update();
    test_query_delete();
    test_query();
    test_query_any();

    test_get_report_id();   # creates a test report
    # we need to run get_report_id before ip_store_and_fetch
    #  so that ip_store_and_fetch has a report to work with.
    test_ip_store_and_fetch();

    test_insert_policy_published();
    test_get_report_policy_published();
    test_insert_rr();
    test_insert_rr_spf();
    test_insert_rr_dkim();
    test_insert_rr_reason();

    test_retrieve();
    test_retrieve_todo();
    test_get_author_id(3);
    test_get_report();
    test_get_report_sorted_and_paged($provider);
    test_get_row_reason();
    test_get_row_spf();
    test_get_row_dkim();
    test_populate_agg_metadata();
    test_populate_agg_records();

    test_aggregates();
    test_save_aggregate_redelivered($provider);
    test_save_aggregate_skips_bad_record($provider);
    test_save_aggregate_fails_on_transient_error($provider);
    test_save_aggregate_skips_refused_domain($provider);
    test_save_aggregate_resolves_ids_first($provider);
    test_retrieve_sorted_by_end($provider);
    test_delete_large_report($provider);
    test_sqlite_ip_blob();
    test_policy_published_rfc9990();
    test_warn_if_schema_outdated($provider);
    test_overlong_values($provider);
    test_reconnect($provider);
    test_reconnect_after_lost_transaction($provider);
    test_remote_text($provider);
    test_reports_without_id($provider);
    test_huge_values($provider);
    test_is_available($provider);
    test_older_charsets($provider);
    test_older_columns($provider);
    test_child_tables_without_id($provider);
    test_octets_of_config($provider);
    test_octets_of_domains($provider);
    test_any_value_is_storable($provider);
    test_domain_added_by_another_process($provider);
    test_widths_after_reconnect($provider);

    test_cleanup( $provider );
}
closedir( $dir );
undef $sql;    # DBD::SQLite can crash if a reopened handle lives until perl exits
done_testing();
exit;

sub test_insert_error {
    my ($provider) = @_;
    my %db_error = (
        SQLite     => [ qr/no such table: reporting/, qr/no column named domin/ ],
        MySQL      => [ qr/Table '\w+\.reporting' doesn't exist/, qr/Unknown column 'domin'/ ],
        PostgreSQL => [
            qr/relation "reporting" does not exist/,
            qr/column "domin" of relation "report" does not exist/
        ],
    );
    my ( $bad_table, $bad_column ) = @{ $db_error{$provider} };

    stderr_is {
        throws_ok {
            $sql->query( $sql->grammar->insert_into( 'reporting', [ 'domain', 'begin', 'end' ] ),
                [ 'a.example', 1, 2 ] );
        } $bad_table, "query error names the missing table ($provider)";
        throws_ok {
            $sql->query( $sql->grammar->insert_into( 'report', [ 'domin', 'begin', 'end' ] ),
                [ 'a.example', 1, 2 ] );
        } $bad_column, "query error names the missing column ($provider)";
    } '', "query errors are not also printed ($provider)";
}

sub received_aggregate {
    my ( $report_id, @records ) = @_;
    my $begin = ref $records[0] eq 'HASH' ? shift(@records)->{begin} : 1700000000;
    my $agg = Mail::DMARC::Report::Aggregate->new;
    $agg->metadata->org_name('Redelivery Test Co');
    $agg->metadata->email('dmarc@redelivery.example');
    $agg->metadata->report_id($report_id);
    $agg->metadata->uuid($report_id);
    $agg->metadata->begin($begin);
    $agg->metadata->end( $begin + 86399 );
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->domain('redelivery.example');
    $agg->policy_published($pol);

    foreach my $r (@records) {
        my ( $ip, $header_from ) = @$r;
        my $rec = Mail::DMARC::Report::Aggregate::Record->new;
        $rec->identifiers( header_from => $header_from );
        $rec->row(
            source_ip        => $ip,
            count            => 1,
            policy_evaluated => { disposition => 'none', dkim => 'pass', spf => 'pass' },
        );
        $agg->record($rec);
    }
    return $agg;
}

sub reports_stored {
    return $sql->query('SELECT COUNT(*) AS n FROM report')->[0]{n};
}

sub test_save_aggregate_fails_on_transient_error {
    my ($provider) = @_;
    my ( $err, $state ) = @{
        {   MySQL      => [ 1205, 'HY000' ],
            PostgreSQL => [ 7,    '55P03' ],
            SQLite     => [ 5,    'HY000' ],
        }->{$provider}
    };
    my $before = reports_stored();
    my $query  = \&DBIx::Simple::query;
    {
        no warnings 'redefine';
        local *DBIx::Simple::query = sub {
            my ( $db, $statement ) = @_;
            $db->dbh->set_err( $err, 'lock wait timeout', $state )
                if $statement =~ /^\s*INSERT INTO "?report_record\b/;
            return $query->(@_);
        };
        throws_ok {
            $sql->save_aggregate(
                received_aggregate( "transient-$provider", [ '192.0.2.10', 'one.example' ] ) );
        } qr/lock wait timeout/, "save_aggregate, a lock timeout fails the report ($provider)";
    }
    is( reports_stored(), $before, "save_aggregate, and stores none of it ($provider)" );

}

sub test_save_aggregate_skips_refused_domain {
    my ($provider) = @_;
    my $rid;
    stderr_like {
        $rid = $sql->save_aggregate( received_aggregate( "refused-domain-$provider",
            [ '192.0.2.10', 'x' x 254 ], [ '192.0.2.11', 'two.example' ] ) );
    } qr/skipped a record from 192\.0\.2\.10/,
        "save_aggregate, a record whose domain cannot be stored is skipped ($provider)";
    is_deeply( stored_rows($rid), ['two.example'], "save_aggregate, and the rest stored ($provider)" );
}

sub test_domain_added_by_another_process {
    my ($provider) = @_;
    my $domain = lc "raced-$provider.example";
    my $query  = \&Mail::DMARC::Report::Store::SQL::query;
    my $raced;
    no warnings 'redefine';
    local *Mail::DMARC::Report::Store::SQL::query = sub {
        my ( $self, $statement, @args ) = @_;
        $raced //= $query->( $self, 'INSERT INTO domain (domain) VALUES (?)', [$domain] )
            if $statement =~ /^INSERT INTO domain/;
        return $query->( $self, $statement, @args );
    };
    my $id = eval { $sql->get_domain_id($domain) };
    ok( $id && $id == $raced, "a domain another process has just added is found ($provider)" ) or diag $@;
}

# Concurrent saves of the same new domain collide if its INSERT waits inside
# a transaction, so none may run in one.
sub test_save_aggregate_resolves_ids_first {
    my ($provider) = @_;
    my @in_transaction;
    my $query = \&Mail::DMARC::Report::Store::SQL::query;
    {
        no warnings 'redefine';
        local *Mail::DMARC::Report::Store::SQL::query = sub {
            my ( $self, $statement ) = @_;
            push @in_transaction, $statement
                if $statement =~ /^INSERT INTO "?(?:domain|author)\b/ && !$self->dbix->dbh->{AutoCommit};
            return $query->(@_);
        };
        $sql->save_aggregate( received_aggregate( "new-domain-$provider",
            [ '192.0.2.12', "new-$provider.example" ] ) );
    }
    is_deeply( \@in_transaction, [],
        "save_aggregate, adds new domains and authors before its transaction ($provider)" );
}

sub test_retrieve_sorted_by_end {
    my ($provider) = @_;
    my $reports = $sql->retrieve( sort_by => 'end', sort_order => 'ASC' );
    my @ends = map { $_->{end} } @$reports;
    cmp_ok( scalar @ends, '>', 1, "retrieve, sort_by end, several reports ($provider)" );
    is_deeply( \@ends, [ sort @ends ], "retrieve, sort_by end, in order ($provider)" );
}

sub stored_rows {
    my ($rid) = @_;
    return [ sort map { $_->{header_from} } @{ $sql->get_rr( rid => $rid )->{data} } ];
}

sub test_save_aggregate_redelivered {
    my ($provider) = @_;
    my @records = ( [ '192.0.2.9', 'one.example' ], [ '192.0.2.9', 'two.example' ] );

    my $rid = $sql->save_aggregate( received_aggregate( "redelivered-$provider", @records ) );
    is_deeply( stored_rows($rid), [ 'one.example', 'two.example' ],
        "save_aggregate, records sharing an IP and count are all stored ($provider)" );

    is( $sql->save_aggregate( received_aggregate( "redelivered-$provider", @records ) ),
        $rid, "save_aggregate, a redelivered report keeps its id ($provider)" );
    is_deeply( stored_rows($rid), [ 'one.example', 'two.example' ],
        "save_aggregate, a redelivered report adds no records ($provider)" );

    my $other = $sql->save_aggregate(
        received_aggregate( "redelivered-$provider", { begin => 1700086400 }, @records ) );
    isnt( $other, $rid, "save_aggregate, a report reusing the ID for other dates is its own ($provider)" );
    is_deeply( stored_rows($other), [ 'one.example', 'two.example' ],
        "save_aggregate, and its records are stored ($provider)" );
}

# one bind parameter per record would pass SQLite's limit of 32766
sub test_delete_large_report {
    my ($provider) = @_;
    return if $provider ne 'SQLite';

    my $rid = $sql->save_aggregate( received_aggregate( 'large', [ '192.0.2.11', 'one.example' ] ) );
    my $dbh = $sql->dbix->dbh;
    $dbh->do( 'WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 40000)
        INSERT INTO report_record (report_id, source_ip, count, header_from_did, disposition, dkim, spf)
        SELECT ?, CAST(X\'C000020B\' AS BLOB), i, (SELECT MIN(id) FROM domain), \'none\', \'pass\', \'pass\' FROM n',
        undef, $rid );
    cmp_ok( scalar @{ $sql->query( 'SELECT id FROM report_record WHERE report_id=?', [$rid] ) },
        '>', 40000, 'delete_report, a report with 40001 records' );

    ok( $sql->delete_report($rid), 'delete_report, deletes it' );
    is( scalar @{ $sql->query( 'SELECT id FROM report_record WHERE report_id=?', [$rid] ) },
        0, 'delete_report, and every record' );
}

sub test_save_aggregate_skips_bad_record {
    my ($provider) = @_;
    my $rid;
    stderr_like {
        $rid = $sql->save_aggregate(
            received_aggregate( "bad-record-$provider",
                [ 'not-an-ip', 'one.example' ], [ '192.0.2.10', 'two.example' ] )
        );
    } qr/skipped a record from not-an-ip:/,
        "save_aggregate, warns of a record it cannot store ($provider)";
    is_deeply( stored_rows($rid), ['two.example'],
        "save_aggregate, stores the report's other records ($provider)" );
}

sub test_aggregates {
    my $org   = 'Aggregate Test Co';
    my $begin = 1700000000 - ( 1700000000 % 86400 );
    my $end   = $begin + 86399;

    my $report = Mail::DMARC::Report->new();
    $report->aggregate->metadata->org_name($org);
    $report->aggregate->metadata->email('dmarc@aggregate.example');
    $report->aggregate->metadata->begin($begin);
    $report->aggregate->metadata->end($end);
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->apply_defaults;
    $pol->domain('agg.example.com');
    $pol->rua('mailto:dmarc@aggregate.example');
    $report->aggregate->policy_published($pol);

    my $agg_rid = $sql->get_report_id( $report->aggregate );
    ok( $agg_rid, "test_aggregates, report created, $agg_rid" );

    # ip, count, disposition, dkim, spf, reasons, auth rows?
    my @records = (
        [ '10.0.0.1', 100, 'none',       'pass', 'pass', [],               1 ],
        [ '10.0.0.2',  40, 'none',       'pass', 'fail', ['forwarded'],    1 ],
        [ '10.0.0.3',  25, 'quarantine', 'fail', 'fail', [],               1 ],
        [ '10.0.0.3',   5, 'reject',     'fail', 'fail', [],               1 ],
        [ '10.0.0.4',  12, 'none',       'fail', 'fail', ['mailing_list'], 0 ],
        [ '10.0.0.5', 995, 'none',       'pass', 'pass', [],               1 ],
        [ '10.0.0.5',   5, 'reject',     'fail', 'fail', [],               1 ],
        [ '10.0.0.6', 890, 'none',       'pass', 'pass', [],               1 ],
        [ '10.0.0.6', 100, 'reject',     'fail', 'fail', [],               1 ],
        [ '10.0.0.7',  10, 'none',       'fail', 'fail', ['forwarded'],    1 ],
        [ '10.0.0.7',   8, 'reject',     'fail', 'fail', [],               1 ],
    );

    foreach my $r (@records) {
        my ( $ip, $count, $disp, $dkim, $spf, $reasons, $with_auth ) = @$r;
        my $rec = Mail::DMARC::Report::Aggregate::Record->new;
        $rec->identifiers(
            header_from   => 'agg.example.com',
            envelope_to   => 'rcpt.example.com',
            envelope_from => 'agg.example.com',
        );
        $rec->row(
            source_ip        => $ip,
            count            => $count,
            policy_evaluated =>
                { disposition => $disp, dkim => $dkim, spf => $spf },
        );
        my $rr_id = $sql->insert_rr( $agg_rid, $rec );
        $sql->insert_rr_reason( $rr_id, $_, 'test' ) foreach @$reasons;
        next if !$with_auth;
        $sql->insert_rr_dkim( $rr_id,
            { domain => 'agg.example.com', selector => 'sel1', result => $dkim } );
        $sql->insert_rr_spf( $rr_id,
            { domain => 'agg.example.com', scope => 'mfrom', result => $spf } );
    }

    # org_name scopes every assertion to this report alone
    my %window = ( author => $org, since => $begin - 1, until => $begin + 1 );

    test_get_timeseries( \%window, $begin );
    test_get_summary( \%window );
    test_get_sources( \%window );
    test_get_source_detail( \%window );
    test_get_report_domains();
    test_get_report_window( \%window, $begin );
    test_report_summaries( $begin );
    test_arc_override();
    test_origin_filter();
    test_reason_accounting();
}

sub test_sqlite_ip_blob {
    return if $sql->grammar->language ne 'sqlite';

    my $org   = 'Perl Compat';
    my $begin = 1600000000 - ( 1600000000 % 86400 );
    my $report = Mail::DMARC::Report->new();
    $report->aggregate->metadata->org_name($org);
    $report->aggregate->metadata->email('compat@example.com');
    $report->aggregate->metadata->begin($begin);
    $report->aggregate->metadata->end( $begin + 86399 );
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->apply_defaults;
    $pol->domain('compat.example');
    $report->aggregate->policy_published($pol);
    my $rid = $sql->get_report_id( $report->aggregate );

    # 49.0.200.250 packs to "1\0\xc8\xfa", which SQLite 3.53+ stores as the
    # integer 1 when it arrives as TEXT
    foreach ( [ '66.200.51.250', 3 ], [ '2001:db8::c8fa', 2 ], [ '49.0.200.250', 1 ] ) {
        my $rec = Mail::DMARC::Report::Aggregate::Record->new;
        $rec->identifiers( header_from => 'compat.example' );
        $rec->row(
            source_ip        => $_->[0],
            count            => $_->[1],
            policy_evaluated => { disposition => 'none', dkim => 'pass', spf => 'pass' },
        );
        $sql->insert_rr( $rid, $rec );
    }

    my $stored = $sql->query(
        'SELECT typeof(source_ip) AS type, hex(source_ip) AS hex FROM report_record WHERE report_id=? ORDER BY id',
        [$rid] );
    is_deeply(
        $stored,
        [   { type => 'blob', hex => '42C833FA' },
            { type => 'blob', hex => '20010DB800000000000000000000C8FA' },
            { type => 'blob', hex => '3100C8FA' },
        ],
        'source_ip stored as BLOB'
    );

    # as earlier releases wrote it
    my $did = $sql->get_domain_id('compat.example');
    $sql->query(
        'INSERT INTO report_record (report_id, source_ip, count, header_from_did, disposition, dkim, spf) VALUES (?,?,?,?,?,?,?)',
        [ $rid, $sql->any_inet_pton('66.200.51.250'), 4, $did, 'none', 'pass', 'pass' ] );
    is( $sql->query( 'SELECT typeof(source_ip) AS type FROM report_record WHERE report_id=? AND count=4', [$rid] )->[0]{type},
        'text', 'legacy row stored as TEXT' );

    is_deeply(
        [ map { $_->{source_ip} } @{ $sql->get_rr( rid => $rid )->{data} } ],
        [ '66.200.51.250', '2001:db8::c8fa', '49.0.200.250', '66.200.51.250' ],
        'get_rr, BLOB and TEXT rows'
    );

    my %window = ( author => $org, since => $begin - 1, until => $begin + 1 );
    my $detail = $sql->get_source_detail( %window, source_ip => '66.200.51.250' );
    my $messages = 0;
    $messages += $_->{messages} for @{ $detail->{records} };
    cmp_ok( $messages, '==', 7, 'get_source_detail, matches BLOB and TEXT rows' );

    my @mine = grep { $_->{source_ip} eq '66.200.51.250' }
        @{ $sql->get_sources(%window)->{data} };
    cmp_ok( scalar @mine, '==', 1, 'get_sources, one IP groups together, however stored' );
    cmp_ok( $mine[0]{messages}, '==', 7, 'get_sources, its messages summed' );

    stderr_like { $sql->upgrade_sqlite_source_ip('ip-upgrade-test') }
        qr/converted 1 source_ip values from TEXT to BLOB/,
        'upgrade_sqlite_source_ip, converts TEXT rows';
    is_deeply( $sql->query( 'SELECT typeof(source_ip) AS type, hex(source_ip) AS hex FROM report_record WHERE report_id=? AND count=4', [$rid] )->[0],
        { type => 'blob', hex => '42C833FA' }, 'upgrade_sqlite_source_ip, same bytes as a BLOB' );
    stderr_is { is( $sql->upgrade_sqlite_source_ip('ip-upgrade-test'), undef, 'upgrade_sqlite_source_ip, once per database' ) } '',
        'upgrade_sqlite_source_ip, silent the second time';
    stderr_is { is( $sql->upgrade_sqlite_source_ip('ip-upgrade-test-2'), 0, 'upgrade_sqlite_source_ip, nothing left to convert' ) } '',
        'upgrade_sqlite_source_ip, silent with nothing to convert';

    $sql->delete_report($rid);
}

# Reasons ride on passing records too, and one record may carry several. Both
# used to inflate the volume treated as explained by forwarding.
sub test_reason_accounting {
    my $org   = 'Reason Test Co';
    my $begin = 1670000000 - ( 1670000000 % 86400 );

    my $report = Mail::DMARC::Report->new();
    $report->aggregate->metadata->org_name($org);
    $report->aggregate->metadata->email('dmarc@reason.example');
    $report->aggregate->metadata->begin($begin);
    $report->aggregate->metadata->end( $begin + 86399 );
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->apply_defaults;
    $pol->domain('reason.example.com');
    $pol->rua('mailto:dmarc@reason.example');
    $report->aggregate->policy_published($pol);

    my $rid = $sql->get_report_id( $report->aggregate );
    ok( $rid, 'test_reason_accounting, report created' );

    # ip, count, dkim, spf, [reasons], present auth
    my @records = (
        [ '10.3.0.1', 100, 'pass', 'pass', ['forwarded'],                 1 ],
        [ '10.3.0.1',  20, 'fail', 'fail', [],                            1 ],
        [ '10.3.0.2',  30, 'fail', 'fail', [ 'forwarded', 'mailing_list' ], 0 ],
        [ '10.3.0.2',  70, 'fail', 'fail', [],                            0 ],
        [ '10.3.0.3', 100, 'pass', 'pass', [],                            1 ],
        [ '10.3.0.3',  50, 'fail', 'fail', [],                            0 ],
    );

    foreach my $r (@records) {
        my ( $ip, $count, $dkim, $spf, $reasons, $auth ) = @$r;
        my $rec = Mail::DMARC::Report::Aggregate::Record->new;
        $rec->identifiers(
            header_from   => 'reason.example.com',
            envelope_to   => 'rcpt.example.com',
            envelope_from => 'reason.example.com',
        );
        $rec->row(
            source_ip        => $ip,
            count            => $count,
            policy_evaluated =>
                { disposition => 'none', dkim => $dkim, spf => $spf },
        );
        my $rr_id = $sql->insert_rr( $rid, $rec );
        $sql->insert_rr_reason( $rr_id, $_, undef ) foreach @$reasons;
        next if !$auth;
        $sql->insert_rr_dkim( $rr_id,
            { domain => 'reason.example.com', selector => 's1', result => $dkim } );
        $sql->insert_rr_spf( $rr_id,
            { domain => 'reason.example.com', scope => 'mfrom', result => $spf } );
    }

    my %window = ( author => $org, since => $begin, until => $begin );
    my %by_ip  = map { $_->{source_ip} => $_ }
        @{ $sql->get_sources(%window)->{data} };

    # 100 forwarded messages passed; only 20 failed, and none were forwarded
    is( $by_ip{'10.3.0.1'}{bucket}, 'failing',
        'a reason on a passing record does not explain a failure' );

    # 30 of 100 failing carry two reasons; summing them reaches 60 and would
    # clear the half-of-failures bar that 30 alone does not
    is( $by_ip{'10.3.0.2'}{bucket}, 'failing',
        'two reasons on one record are not counted twice' );

    # authentication belongs to the passing records only
    my $detail = $sql->get_source_detail( %window, source_ip => '10.3.0.3' );
    is( $detail->{bucket}, 'unauthenticated',
        'auth on passing records does not make failures look broken' );
}

# Reports this host authored are its outgoing queue, about other people's
# domains. They are a different population from reports others sent us, so the
# aggregate views leave them out unless asked. Also covers a NULL count, which
# the local path writes for a single not yet aggregated message.
sub test_origin_filter {
    my $org   = $sql->config->{organization}{org_name};
    my $begin = 1680000000 - ( 1680000000 % 86400 );

    my $report = Mail::DMARC::Report->new();
    $report->aggregate->metadata->org_name($org);
    $report->aggregate->metadata->email('dmarc@outgoing.example');
    $report->aggregate->metadata->begin($begin);
    $report->aggregate->metadata->end( $begin + 86399 );
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->apply_defaults;
    $pol->domain('outgoing.example.com');
    $pol->rua('mailto:dmarc@outgoing.example');
    $report->aggregate->policy_published($pol);

    my $rid = $sql->get_report_id( $report->aggregate );
    ok( $rid, "test_origin_filter, outgoing report created" );

    foreach my $count ( 7, undef ) {
        my $rec = Mail::DMARC::Report::Aggregate::Record->new;
        $rec->identifiers(
            header_from   => 'outgoing.example.com',
            envelope_to   => 'rcpt.example.com',
            envelope_from => 'outgoing.example.com',
        );
        $rec->row(
            source_ip        => '10.2.0.1',
            count            => $count,
            policy_evaluated =>
                { disposition => 'none', dkim => 'pass', spf => 'pass' },
        );
        ok( $sql->insert_rr( $rid, $rec ), 'test_origin_filter, record stored' );
    }

    my %window = ( since => $begin, until => $begin );

    cmp_ok( $sql->get_summary(%window)->{current}{messages}, '==', 0,
        'get_summary, outgoing reports excluded by default' );

    # 7 from the counted record, 1 from the NULL one: the local path writes a
    # row per message and fills the count in when the report is aggregated
    cmp_ok( $sql->get_summary( %window, reports => 'outgoing' )->{current}{messages},
        '==', 8, 'get_summary, outgoing counts a NULL count as one message' );
    cmp_ok( $sql->get_summary( %window, reports => 'all' )->{current}{messages},
        '==', 8, 'get_summary, reports=all includes outgoing' );

    my $sources = $sql->get_sources( %window, reports => 'outgoing' );
    cmp_ok( $sources->{recordsTotal}, '==', 1, 'get_sources, outgoing source' );
    cmp_ok( $sources->{data}[0]{messages}, '==', 8,
        'get_sources, NULL count included' );

    cmp_ok( scalar @{ $sql->get_sources(%window)->{data} }, '==', 0,
        'get_sources, outgoing excluded by default' );

    my %domains = map { $_->{domain} => $_ }
        @{ $sql->get_report_domains->{data} };
    ok( !$domains{'outgoing.example.com'},
        'get_report_domains, outgoing domain not offered by default' );

    my %all = map { $_->{domain} => $_ }
        @{ $sql->get_report_domains( reports => 'all' )->{data} };
    ok( $all{'outgoing.example.com'},
        'get_report_domains, reports=all offers it' );

    # the report list is an audit trail, so it shows both unless asked
    my $listed = $sql->get_report( search_domain => 'outgoing.example.com' );
    cmp_ok( $listed->{recordsFiltered}, '==', 1,
        'get_report, lists outgoing by default' );
    cmp_ok(
        $sql->get_report( search_domain => 'outgoing.example.com',
            reports => 'received' )->{recordsFiltered},
        '==', 0, 'get_report, reports=received hides outgoing' );
}

# ARC carries authentication across a forwarding hop. A receiver that overrode
# its policy on a passing chain reports local_policy with the result in free
# text, so those failures are explained and not the operator's to chase.
sub test_arc_override {
    my $org   = 'ARC Test Co';
    my $begin = 1690000000 - ( 1690000000 % 86400 );

    my $report = Mail::DMARC::Report->new();
    $report->aggregate->metadata->org_name($org);
    $report->aggregate->metadata->email('dmarc@arc.example');
    $report->aggregate->metadata->begin($begin);
    $report->aggregate->metadata->end( $begin + 86399 );
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->apply_defaults;
    $pol->domain('arc.example.com');
    $pol->rua('mailto:dmarc@arc.example');
    $report->aggregate->policy_published($pol);

    my $rid = $sql->get_report_id( $report->aggregate );
    ok( $rid, "test_arc_override, report created" );

    my @records = (
        [ '10.1.0.1', 20, 'arc=pass' ],
        [ '10.1.0.2', 20, 'arc=fail' ],
        [ '10.1.0.3', 20, undef ],
        [ '10.1.0.4', 20, 'arc=pass as[1].d=example.org as[1].s=sel' ],
    );

    foreach my $r (@records) {
        my ( $ip, $count, $comment ) = @$r;
        my $rec = Mail::DMARC::Report::Aggregate::Record->new;
        $rec->identifiers(
            header_from   => 'arc.example.com',
            envelope_to   => 'rcpt.example.com',
            envelope_from => 'arc.example.com',
        );
        $rec->row(
            source_ip        => $ip,
            count            => $count,
            policy_evaluated =>
                { disposition => 'none', dkim => 'fail', spf => 'fail' },
        );
        my $rr_id = $sql->insert_rr( $rid, $rec );
        $sql->insert_rr_reason( $rr_id, 'local_policy', $comment );
    }

    my $sources = $sql->get_sources( author => $org,
        since => $begin, until => $begin );
    my %by_ip = map { $_->{source_ip} => $_ } @{ $sources->{data} };

    is( $by_ip{'10.1.0.1'}{bucket}, 'forwarded',
        'arc=pass explains the failures' );
    is( $by_ip{'10.1.0.4'}{bucket}, 'forwarded',
        'arc=pass with chain detail explains the failures' );
    is( $by_ip{'10.1.0.2'}{bucket}, 'failing',
        'arc=fail does not explain the failures' );
    is( $by_ip{'10.1.0.3'}{bucket}, 'failing',
        'local_policy with no comment does not explain the failures' );

    is( $by_ip{'10.1.0.1'}{reasons}[0]{comment}, 'arc=pass',
        'reason comment is carried through' );
}

sub test_report_summaries {
    my ($begin) = @_;

    my $plain = $sql->get_report( search_author => 'Aggregate Test Co',
        since => $begin, until => $begin );
    ok( !exists $plain->{data}[0]{summary},
        'get_report, no summary unless asked' );

    my $r = $sql->get_report( search_author => 'Aggregate Test Co',
        since => $begin, until => $begin, summary => 1 );
    my $summary = $r->{data}[0]{summary};

    ok( $summary, 'get_report, summary attached' ) or return;
    cmp_ok( $summary->{messages}, '==', 2190, 'report summary, messages' );
    cmp_ok( $summary->{aligned_both}, '==', 1985, 'report summary, aligned_both' );
    cmp_ok( $summary->{aligned_none}, '==', 165,  'report summary, aligned_none' );
    cmp_ok(
        $summary->{aligned_both} + $summary->{aligned_dkim}
            + $summary->{aligned_spf} + $summary->{aligned_none},
        '==', $summary->{messages},
        'report summary, buckets partition the report'
    );

    # the domain sets are assembled in Perl, because the three engines spell
    # string aggregation differently
    is_deeply( $summary->{header_from}, ['agg.example.com'],
        'report summary, From domains' );
    is_deeply( $summary->{envelope_to}, ['rcpt.example.com'],
        'report summary, To domains' );
}

sub test_get_report_window {
    my ( $window, $begin ) = @_;

    my $inside = $sql->get_report( search_author => 'Aggregate Test Co',
        since => $begin, until => $begin );
    cmp_ok( $inside->{recordsFiltered}, '==', 1,
        'get_report, window includes a report beginning in it' );

    my $before = $sql->get_report( search_author => 'Aggregate Test Co',
        since => $begin + 1, until => $begin + 86400 );
    cmp_ok( $before->{recordsFiltered}, '==', 0,
        'get_report, window excludes a report beginning before it' );

    # A junk bound is dropped rather than silently matching nothing, so a
    # hand-edited query string cannot make the list look empty.
    my $junk = $sql->get_report( search_author => 'Aggregate Test Co',
        since => 'yesterday' );
    cmp_ok( $junk->{recordsFiltered}, '==', 1,
        'get_report, non-numeric window bound ignored' );
}

sub test_get_timeseries {
    my ( $window, $begin ) = @_;
    my $days = $sql->get_timeseries(%$window)->{data};

    cmp_ok( scalar @$days, '==', 1, 'get_timeseries, one day bucket' );
    cmp_ok( $days->[0]{day}, '==', $begin, "get_timeseries, day is $begin" );
    cmp_ok( $days->[0]{messages}, '==', 2190, 'get_timeseries, 2190 messages' );
}

sub test_get_summary {
    my ($window) = @_;
    my $summary = $sql->get_summary(%$window);
    my $now     = $summary->{current};

    my %expect = (
        messages        => 2190,
        aligned_both    => 1985,
        aligned_dkim    => 40,
        aligned_spf     => 0,
        aligned_none    => 165,
        disp_none       => 2047,
        disp_quarantine => 25,
        disp_reject     => 118,
        dmarc_pass      => 2025,
        days            => 1,
    );
    foreach my $field ( sort keys %expect ) {
        cmp_ok( $now->{$field}, '==', $expect{$field},
            "get_summary, $field is $expect{$field}" );
    }

    # the buckets partition the volume; a NULL slipping into a comparison
    # would silently drop messages from all four
    cmp_ok(
        $now->{aligned_both} + $now->{aligned_dkim}
            + $now->{aligned_spf} + $now->{aligned_none},
        '==', $now->{messages}, 'get_summary, alignment buckets partition volume'
    );
    cmp_ok(
        $now->{disp_none} + $now->{disp_quarantine} + $now->{disp_reject},
        '==', $now->{messages}, 'get_summary, dispositions partition volume'
    );

    ok( $summary->{previous}, 'get_summary, previous window present' );
    cmp_ok( $summary->{previous}{messages}, '==', 0,
        'get_summary, previous window is empty' );

    my $unbounded = $sql->get_summary( author => 'Aggregate Test Co' );
    ok( !$unbounded->{previous},
        'get_summary, no previous window without both bounds' );
}

sub test_get_sources {
    my ($window) = @_;
    my $sources = $sql->get_sources(%$window);

    cmp_ok( $sources->{recordsTotal}, '==', 7, 'get_sources, 7 sources' );
    cmp_ok( $sources->{messagesTotal}, '==', 2190,
        'get_sources, messagesTotal covers the window' );

    my @ips = map { $_->{source_ip} } @{ $sources->{data} };
    is_deeply( \@ips, [ '10.0.0.6', '10.0.0.3', '10.0.0.7', '10.0.0.4',
            '10.0.0.5', '10.0.0.1', '10.0.0.2' ],
        'get_sources, ranked by failing volume' )
        or diag "got: @ips";

    my %by_ip = map { $_->{source_ip} => $_ } @{ $sources->{data} };

    cmp_ok( $by_ip{'10.0.0.3'}{messages}, '==', 30,
        'get_sources, two records for one IP are summed' );
    cmp_ok( $by_ip{'10.0.0.3'}{reporters}, '==', 1, 'get_sources, reporters' );

    is( $by_ip{'10.0.0.1'}{bucket}, 'aligned',   'get_sources, bucket aligned' );
    is( $by_ip{'10.0.0.2'}{bucket}, 'aligned',
        'get_sources, DKIM-only pass is aligned' );
    is( $by_ip{'10.0.0.3'}{bucket}, 'failing',   'get_sources, bucket failing' );
    is( $by_ip{'10.0.0.4'}{bucket}, 'forwarded',
        'get_sources, failures explained by forwarding' );

    # 5 of 1000 fail: under the tolerance, so not worth an operator's attention
    is( $by_ip{'10.0.0.5'}{bucket}, 'aligned',
        'get_sources, failures under tolerance stay aligned' );
    cmp_ok( $by_ip{'10.0.0.5'}{aligned_none}, '==', 5,
        'get_sources, tolerated failures are still counted' );

    # 100 of 1000 fail: over the tolerance
    is( $by_ip{'10.0.0.6'}{bucket}, 'failing',
        'get_sources, failures over tolerance are failing' );

    # forwarding explains 10 of 18 failures, the bulk but not all of them
    is( $by_ip{'10.0.0.7'}{bucket}, 'forwarded',
        'get_sources, forwarding need only explain the bulk' );

    is_deeply( $by_ip{'10.0.0.4'}{reasons},
        [ { type => 'mailing_list', comment => 'test', messages => 12 } ],
        'get_sources, reasons attached' );

    my $by_volume = $sql->get_sources( %$window, sort_col => 'messages' );
    my @ranked = map { $_->{source_ip} } @{ $by_volume->{data} };
    is_deeply( \@ranked, [ '10.0.0.5', '10.0.0.6', '10.0.0.1', '10.0.0.2',
            '10.0.0.3', '10.0.0.7', '10.0.0.4' ],
        'get_sources, sort_col messages' )
        or diag "got: @ranked";

    my $page = $sql->get_sources( %$window, start => 1, length => 2 );
    cmp_ok( $page->{recordsTotal}, '==', 7,
        'get_sources, recordsTotal ignores paging' );
    cmp_ok( $page->{messagesTotal}, '==', 2190,
        'get_sources, messagesTotal ignores paging' );
    cmp_ok( scalar @{ $page->{data} }, '==', 2, 'get_sources, page of 2' );
    is( $page->{data}[0]{source_ip}, '10.0.0.3', 'get_sources, paging offset' );
}

sub test_get_source_detail {
    my ($window) = @_;

    my $broken = $sql->get_source_detail( %$window, source_ip => '10.0.0.3' );
    is( $broken->{bucket}, 'broken',
        'get_source_detail, presented auth that failed is broken' );
    cmp_ok( scalar @{ $broken->{records} }, '==', 2,
        'get_source_detail, one row per disposition' );
    cmp_ok( $broken->{records}[0]{messages}, '==', 25,
        'get_source_detail, records ranked by volume' );
    is( $broken->{dkim}[0]{selector}, 'sel1',
        'get_source_detail, DKIM selector' );
    cmp_ok( $broken->{dkim}[0]{messages}, '==', 30,
        'get_source_detail, DKIM volume summed' );
    is( $broken->{spf}[0]{scope}, 'mfrom', 'get_source_detail, SPF scope' );

    my $spoof = $sql->get_source_detail( %$window, source_ip => '10.0.0.4' );
    is( $spoof->{bucket}, 'unauthenticated',
        'get_source_detail, no auth presented is unauthenticated' );
    cmp_ok( scalar @{ $spoof->{dkim} }, '==', 0, 'get_source_detail, no DKIM' );

    my $clean = $sql->get_source_detail( %$window, source_ip => '10.0.0.1' );
    is( $clean->{bucket}, 'aligned', 'get_source_detail, bucket aligned' );

    throws_ok { $sql->get_source_detail(%$window) } qr/missing source_ip/,
        'get_source_detail, source_ip required';
    throws_ok { $sql->get_timeseries( 'odd' ) } qr/invalid parameters/,
        'get_timeseries, odd parameter list';
}

sub test_get_report_domains {
    my $domains = $sql->get_report_domains->{data};

    ok( @$domains, 'get_report_domains, ' . scalar(@$domains) . ' domains' );
    my ($agg) = grep { 'agg.example.com' eq $_->{domain} } @$domains;
    ok( $agg, 'get_report_domains, includes agg.example.com' );
    cmp_ok( $agg->{reports}, '>=', 1, 'get_report_domains, report count' );
    cmp_ok( $agg->{first_seen}, '>', 0, 'get_report_domains, first_seen' );
}

# rows left by an earlier run collide with the ones these tests insert
sub empty_tables {
    $sql->dbix->dbh->do("DELETE FROM $_")
        for qw/ report_record_spf report_record_dkim report_record_reason
        report_error report_policy_published report_record report author domain /;
}

sub test_cleanup {
    my ($provider) = @_;

    if ( $provider eq 'PostgreSQL' ) {
        # query() refuses a statement that affects no rows, and a TRUNCATE
        # reports none
        ok( $sql->dbix->dbh->do(
            'TRUNCATE author, domain, report,
                report_error, report_policy_published,
                report_record, report_record_dkim, report_record_reason,
                report_record_spf RESTART IDENTITY;'
        ), 'truncate_testing_pg_database' );
        return;
    }

    my $reports = $sql->get_report()->{data};
    foreach my $report (@$reports) {
        # print Dumper($report);
        $sql->delete_report($report->{rid});
    }
    $reports = $sql->get_report()->{data};
    if (@$reports) {
        # print Dumper($reports);
        die "failed to delete reports!\n";
    }

    if ($provider eq 'SQLite') {
        unlink $TEST_DB;
    }
}

sub test_populate_agg_records {
    my $agg = Mail::DMARC::Report::Aggregate->new();

    my $r = $sql->populate_agg_records( \$agg, $report_id );
    ok( $r, "populate_agg_records");

    # human result is returned undef from SQL, but absent during insertion
    # delete $r->[0]{auth_results}{dkim}[2]{human_result};
    my $expected = Mail::DMARC::Report::Aggregate::Record->new(
            auth_results => {
                'dkim' => $dkim,
                'spf'  => $spf,
            },
            identifiers => {
                header_from   => 'from.com',
                envelope_to   => 'to.com',
                envelope_from => 'from.com',
            },
            row => {
                'count' => 1,
                'policy_evaluated' => {
                    disposition => 'none',
                    dkim        => 'pass',
                    spf         => 'pass',
                    reason      => $reasons,
                },
                'source_ip' => '192.1.1.1'
            },
        );
    $expected->auth_results->dkim->[2]{human_result} = undef;
    is_deeply( $r, [$expected], "populate_agg_records, deeply")
        or diag Dumper($r, [$expected]);
}

sub test_populate_agg_metadata {
    my $report = $sql->query( 'SELECT r.id AS rid, r.begin, r.end FROM report r WHERE r.id=?',
        [$report_id] )->[0];

    my $agg = Mail::DMARC::Report::Aggregate->new();
    ok( $sql->populate_agg_metadata( \$agg, \$report ), "populate_agg_metadata");
    is_deeply(
        $agg->metadata,
        {
            'config_file' => 'mail-dmarc.ini',
            'date_range' => {
                                'begin' => $report->{begin},
                                'end'   => $report->{end},
                            },
            'email' => 'noreply@example.com',
            'extra_contact_info' => 'http://www.example.com/dmarc-policy/',
            'org_name' => 'My Great Company',
            'report_id' => $report_id,
        },
        "populate_agg_metadata, deeply" ) or diag Dumper($agg);
}

sub test_get_report_policy_published {
    my $pp = $sql->get_report_policy_published( $report_id );
    $pp->apply_defaults;
    $pp->domain('recip.example.com');
    foreach ( qw/ sp pct / ) {
        delete $pp->{$_} if ! defined $pp->$_;
    };
    delete $pp->{report_id};
    delete $policy->{uri};
    delete $pp->{id};
    ok( $pp, "get_report_policy_published");
    is_deeply( $pp, $policy, "get_report_policy_published, deeply" )
        or diag Dumper( $pp, $policy );
}

sub test_retrieve {
    my $r = $sql->retrieve;
    ok( @$r, "retrieve, " . @$r );

    my %tests = (
        rid         => $report_id,
        author      => 'Test Company',
        from_domain => 'recip.example.com',
        begin       => $begin,
        end         => $end,
    );

    foreach ( keys %tests ) {
        my $r = $sql->retrieve( $_ => $tests{$_} );
        ok( @$r, "retrieve, $_, " . @$r );
    };

    # Test negation with '!' prefix
    my $r_neg_author = $sql->retrieve( author => '!NonExistentAuthor' );
    ok( @$r_neg_author >= @$r, "retrieve, negate author excludes nothing when non-matching" );

    my $r_neg_domain = $sql->retrieve( from_domain => '!nonexistent.example.com' );
    ok( @$r_neg_domain >= @$r, "retrieve, negate from_domain excludes nothing when non-matching" );

    my $r_excl_author = $sql->retrieve( author => '!Test Company' );
    ok( @$r_excl_author < @$r || @$r_excl_author == 0,
        "retrieve, negate author excludes matching records" );

    my $r_sorted = $sql->retrieve( sort_by => 'author', sort_order => 'ASC', limit => 1 );
    ok( ref($r_sorted) eq 'ARRAY' && @$r_sorted <= 1,
        'retrieve supports sort and limit' );

    my $r_fallback = $sql->retrieve( sort_by => 'bogus', sort_order => 'invalid', limit => 1 );
    ok( ref($r_fallback) eq 'ARRAY',
        'retrieve falls back to default sort options for invalid values' );

    throws_ok { $sql->retrieve( limit => 0 ) } qr/limit must be a positive integer/i,
        'retrieve croaks when limit is zero';

    throws_ok { $sql->retrieve( limit => 'abc' ) } qr/limit must be a positive integer/i,
        'retrieve croaks when limit is non-numeric';
}

sub test_retrieve_todo {
    my $r = $sql->retrieve_todo();
    ok( $r, "retrieve_todo");
    for ( 1 .. @$r ) {
        ok( $sql->next_todo(), 'next_todo returns cached report' );
    }
    ok( !defined $sql->next_todo(), 'next_todo returns undef when cached list is exhausted' );
    ok( !exists $sql->{_todo_list}, 'next_todo clears exhausted cache' );
    # warn Dumper($r);
    # die $r->as_xml;
}

sub test_get_row_reason {
    ok( $sql->get_row_reason( $rr_id ), 'get_row_reason');
}

sub test_get_row_spf {
    ok( $sql->get_row_spf( $rr_id ), 'get_row_spf');
}

sub test_get_row_dkim {
    ok( $sql->get_row_dkim( $rr_id ), 'get_row_dkim');
}

sub test_get_report {
    my $reports = $sql->get_report( rid => $report_id )->{data};

    ok( @$reports, "get_report, no limits, " . @$reports );

    my $limit = 10;
    my $r = $sql->get_report( length => $limit )->{data};
    if ( ! $r || ! @$r || @$r < $limit ) {
        ok( 1, "skipping author tests" );
        return;
    };

    cmp_ok( @$reports, '==', $limit, "get_report, limit $limit" );

    my @queries = (
            author      => 'The Art Farm',
            author      => 'google.com',
            from_domain => 'theartfarm.com',
            recipient   => 'google.com',
            recipient   => 'yahoo.com',
            );

    while ( my $key = shift @queries ) {
        my $val = shift @queries;
        $r = $sql->get_report( $key => $val );
        $reports = $r->{data};
        ok( @$reports, "get_report, $key, $val, " . @$reports );
    };
    $reports = $sql->get_report( length => 1, sort_dir => 'desc', sort_col => 'r.id' );
    ok( $reports->{data}, "get_report, multisearch");
}

sub test_get_report_sorted_and_paged {
    my ($provider) = @_;
    my @rids = sort { $b <=> $a } map { $_->{id} } @{ $sql->query('SELECT id FROM report') };
    SKIP: {
        skip "fewer than 3 reports", 2 if @rids < 3;
        my $page = $sql->get_report( sort_col => 'r.id', sort_dir => 'desc', length => 2, start => 1 );
        is_deeply( [ map { $_->{rid} } @{ $page->{data} } ], [ @rids[ 1, 2 ] ],
            "get_report, sorted by r.id desc, second page of 2 ($provider)" );
        is( $page->{recordsTotal}, scalar @rids, "get_report, counts every report ($provider)" );
    }
}

sub test_get_author_id {
    my $times = shift or return;
    my %meta = (
        org_name           => "Test $times Company",
        email              => 'dmarc-reporter@example.com',
        extra_contact_info => undef,
        report_id          => undef,
        begin              => time,
        end                => time + 10,
    );

    my $report = Mail::DMARC::Report->new();
    foreach ( keys %meta ) {
        next if ! defined $_;
        next if ! defined $meta{$_};
        ok( $report->aggregate->metadata->$_( $meta{$_} ), "meta, $_, set" );
    }

    my $policy = Mail::DMARC::Policy->new("v=DMARC1; p=reject");
    ok( $policy->rua( 'mailto:' . $sql->config->{organization}{email} ), "policy, rua, set");
    ok( $policy->domain( 'recip.example.com'), "policy, domain, set");
    ok( $report->aggregate->policy_published( $policy ), "policy published, set");

    # find a matching report, or create a new one
    my $rid = $sql->get_report_id( $report->aggregate );
    ok( $rid, "get_report_id, $rid" );

    my $authors = $sql->get_author_id( $report->aggregate->metadata );
    test_get_author_id($times - 1);
}

sub test_get_report_id {
    my %meta = (
        org_name  => 'Test Company',
        email     => 'dmarc-reporter@example.com',
        begin     => $begin,
        end       => $end,
    );
    my $report = Mail::DMARC::Report->new();
    foreach ( keys %meta ) {
        ok( $report->aggregate->metadata->$_( $meta{$_} ), "meta, $_, set" );
    }
    $policy = Mail::DMARC::Policy->new("v=DMARC1; p=reject");
    $policy->apply_defaults;
    ok( $policy->rua( 'mailto:' . $sql->config->{organization}{email} ), "policy, rua, set");
    ok( $policy->domain( 'recip.example.com'), "policy, domain, set");
    ok( $report->aggregate->policy_published( $policy ), "policy published, set");

    # find a matching report, or create a new one
    $report_id = $sql->get_report_id( $report->aggregate );
    ok( $report_id, "get_report_id, $report_id" );
}

sub test_insert_rr_reason {
    ok ( $rr_id, "at_test_insert_rr_reason with $rr_id");
    my @reasons = qw/ forwarded local_policy mailing_list other sampled_out trusted_forwarder /;
    $reasons = undef;
    foreach my $r ( @reasons) {
        push @$reasons, bless { type => $r, comment => "test $r comment" }, 'Mail::DMARC';
        my $rrid = $sql->insert_rr_reason( $rr_id, $r, "test $r comment" );
        ok($rrid , "insert_rr_reason, $r" ) or diag Dumper($rrid);
    }
}

sub test_insert_rr_dkim {
    ok ( $rr_id, "at_test_insert_rr_dkim with $rr_id");
    ok( $sql->insert_rr_dkim( $rr_id, $dkim->[0] ), 'insert_rr_dkim' );
    ok( $sql->insert_rr_dkim( $rr_id, $dkim->[1] ), 'insert_rr_dkim' );
    ok( $sql->insert_rr_dkim( $rr_id, $dkim->[2] ), 'insert_rr_dkim' );
}

sub test_insert_rr_spf {
    ok ( $rr_id, "at_test_insert_rr_spf with $rr_id");
    foreach ( @$spf ) {
        ok( $sql->insert_rr_spf( $rr_id, $_ ), 'insert_rr_spf' );
    };
}

sub test_insert_rr {
    my $record = Mail::DMARC::Report::Aggregate::Record->new;

    $record->identifiers(
            header_from   => 'from.com',
            envelope_to   => 'to.com',
            envelope_from => 'from.com',
        );

    $record->row(
            source_ip        => '192.1.1.1',
            policy_evaluated => {
                disposition => 'none',
                dkim        => 'pass',
                spf         => 'pass',
            }
        );

    $rr_id = $sql->insert_rr( $report_id, $record );
    ok( $rr_id, "insert_rr, $rr_id" );
}

sub test_insert_policy_published {
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $pol->apply_defaults;
    $pol->rua( 'mailto:' . $sql->config->{organization}{email} );
    # warn Dumper($policy);
    my $r = $sql->insert_policy_published( $report_id, $pol );
    ok( $r, 'insert_policy_published' );
}

sub test_ip_store_and_fetch {
    my @test_ips = (
        '1.1.1.1',                            '10.0.1.1',
        '2002:4c79:6240::1610:9fff:fee5:fb5', '2607:f060:b008:feed::6',
    );

    foreach my $ip (@test_ips) {
        my $ipbin = $ip;
        if ( $sql->grammar->language ne 'postgresql' ) {
            $ipbin = $sql->any_inet_pton($ip);
            ok( $ipbin, "any_inet_pton, $ip" );

            my $pres = $sql->any_inet_ntop($ipbin);
            ok( $pres, "any_inet_ntop, $ip" );

            compare_any_inet_round_trip( $ip, $pres );
        }

        my $r_id = $sql->query(
            $sql->grammar->insert_into( 'report_record', [ 'report_id', 'source_ip', 'disposition', 'dkim', 'spf', 'header_from_did' ] ),
            [ $report_id, $ipbin, 'none', 'pass', 'pass', 1 ]
        ) or die "failed to insert?";

        my $rr_ref = $sql->query(
            'SELECT id, source_ip FROM report_record WHERE id=?',
            [ $r_id ]
        );
        ok( @$rr_ref, 'records_retrieved' );
        if ( $sql->grammar->language eq 'postgresql' ) {
            compare_any_inet_round_trip( $ip, $rr_ref->[0]{source_ip} );
        } else {
            compare_any_inet_round_trip( $ip,
                $sql->any_inet_ntop( $rr_ref->[0]{source_ip} ),
            );
        }

        $sql->query( 'DELETE FROM report_record WHERE id=?', [$r_id] );
    }
}

sub test_query {
    is( ref $sql->query('SELECT id FROM report'), 'ARRAY', 'query, a SELECT returns an array ref' );
    my @in_list = $sql->query('SELECT id FROM report');
    is( scalar @in_list, 1, 'query, the same array ref in list context' );
}

sub test_query_update {
    my $victims = $sql->query( 'SELECT id FROM report' . $sql->grammar->limit );
    foreach my $v (@$victims) {
        my $r = $sql->query(
            'UPDATE report SET ' . $sql->grammar->end_column . '=? WHERE id=?', [ time, $v->{id} ] );
        ok( $r, "query_update, $r" );

        dies_ok { $sql->query( 'UPDATE report SET ed=? WHERE id=?', [ time, $v->{id} ] ) }
            "query_update, neg";
    }
}

sub test_query_delete {

    my $victims = $sql->query( 'SELECT id FROM report' . $sql->grammar->limit(1) );
    foreach my $v (@$victims) {
        # print "test_query_delete victim: $v->{id}\n";
        try {
            my $r = $sql->delete_report($v->{id});
            ok( $r, "query_delete $v->{id}" );
        }
        catch ($error) {
            warn $error;
        }
    }

    # neg
    dies_ok { $sql->query( 'DELETE FROM repor WHERE id=?', [1] ) } "delete, negative";
}

sub test_query_any {

    foreach my $table (qw/ report author domain report_record /) {
        my $r = $sql->query("SELECT id FROM $table LIMIT 1");
        ok( $r, "query, select, $table" );
    }

    # negative
    dies_ok { $sql->query("SELECT id FROM rep0rt LIMIT 1") }
        "query, select, negative";
}

sub test_db_connect {
    my ($grammar) = @_;
    my $dbh;
    my $error = '';
    try {
        $dbh = $sql->db_connect();
    }
    catch ($e) {
        $error = $e;
    }
    if ($error) {
        warn $error;
        return 0;
    }

    ok( $dbh, "db_connect: $grammar" );
    isa_ok( $dbh, "DBIx::Simple" );
    return 1;
}

sub test_grammar_loaded {
    my ($grammarName) = @_;
    isa_ok( $sql->grammar(), "Mail::DMARC::Report::Store::SQL::Grammars::$grammarName" );
}

sub compare_any_inet_round_trip {
    my ($ip, $pres) = @_;

    if ( $pres eq $ip ) {
        cmp_ok( $pres, 'eq', $ip, "any_inet_ntop, round_trip, $ip" );
    }
    else {
        # on some systems, a :: pattern gets a zero inserted. Mimic that
        my $zero_filled = $ip;
        $zero_filled =~ s/::/:0:/g;
        cmp_ok( $pres, 'eq', $zero_filled,
            "any_inet_ntop, round_trip, zero-pad, $ip" )
            or diag "presentation: $zero_filled\nresult: $pres";
    }
}

sub test_policy_published_rfc9990 {
    my $table = 'report_policy_published';
    $sql->query( "DELETE FROM $table WHERE report_id=?", [$report_id] );
    my $pol = Mail::DMARC::Policy->new('v=DMARC1; p=reject; np=quarantine; t=y; fo=1');
    $pol->discovery_method('treewalk');
    ok( $sql->insert_policy_published( $report_id, $pol ), 'insert_policy_published, RFC 9990 fields' );
    my $pp = $sql->get_report_policy_published($report_id);
    is( $pp->{$_->[0]}, $_->[1], "get_report_policy_published, $_->[0]" )
        for [ np => 'quarantine' ], [ t => 'y' ], [ fo => '1' ], [ discovery_method => 'treewalk' ];

    # a database not yet upgraded by share/mail_dmarc_rfc9990.*
    my @all = $sql->table_columns($table);
    local $sql->{_columns}{$table} = [ grep { !/^(?:np|fo|testing|discovery_method)$/ } @all ];
    ok( $sql->insert_policy_published( $report_id, $pol ), 'insert_policy_published, legacy columns' );

    my %known = %{ $sql->known_reason_types || {} };
    delete $known{policy_test_mode};
    local $sql->{_reason_types} = \%known;
    ok( $sql->insert_rr_reason( $rr_id, 'policy_test_mode', undef ), 'insert_rr_reason, unknown type' );
    my $stored = $sql->query( $sql->grammar->select_report_reason, [$rr_id] );
    ok( ( grep { $_->{type} eq 'other' && $_->{comment} eq 'policy_test_mode' } @$stored ),
        'insert_rr_reason, unknown type stored as other' );
}

sub test_overlong_values {
    my ($provider) = @_;
    my $agg = received_aggregate("overlong-$provider");
    $agg->policy_published->{rua} = join ',', map { "mailto:$_" . ( 'x' x 80 ) . '@long.example' } 1 .. 4;
    my $rec = Mail::DMARC::Report::Aggregate::Record->new(
        identifiers  => { header_from => 'long.example' },
        auth_results => {
            spf  => [ { domain => '', result => 'pass', scope => 'mfrom' } ],
            dkim => [
                { domain => 'x' x 300,      selector => 's', result => 'fail' },
                { domain => 'long.example', selector => 's' x 300, result => 'fail',
                    human_result => "caf\x{e9}\0" . ( 'h' x 300 ) },
            ],
        },
        row => { source_ip => '192.0.2.77', count => 1, policy_evaluated => {
            disposition => 'none', dkim => 'fail', spf => 'fail',
            reason => [ { type => 'other', comment => 'c' x 1000 } ] } },
    );
    $agg->record($rec);

    my $rid;
    stderr_is { $rid = $sql->save_aggregate($agg) } '', "overlong values are stored without a warning ($provider)";
    my $rows = $sql->query( 'SELECT id FROM report_record WHERE report_id=?', [$rid] );
    is( scalar @$rows, 1, "a record with overlong values is kept ($provider)" ) or return;
    my $dkim = $sql->get_row_dkim( $rows->[0]{id} );
    is_deeply( [ map { $_->{domain} } @$dkim ], ['long.example'],
        "only the signature whose domain cannot be stored is dropped ($provider)" );
    like( $dkim->[0]{human_result}, qr/\Acaf\?\?hhh/, "text is made storable ($provider)" );

    my $rua = $sql->get_report_policy_published($rid)->rua;
    is( scalar( split /,/, $rua ), 4, "a long rua list is stored whole ($provider)" );
    {
        local $sql->{_column_info}{report_policy_published} = { rua => { width => 255 } };
        is( $sql->_storable( report_policy_published => rua => $agg->policy_published->{rua} ),
            join( ',', ( split /,/, $rua )[ 0, 1 ] ), "or whole URIs of it, in an older schema ($provider)" );
    }
    $sql->delete_report($rid);
}

sub test_reconnect_after_lost_transaction {
    my ($provider) = @_;
    return if $provider ne 'MySQL';

    my $kill = sub { lose_connection($provider) };
    dies_ok { $sql->in_transaction( sub { $kill->(); $sql->query('SELECT id FROM report') } ) }
        'a connection lost in a transaction fails it';
    lives_ok { $sql->in_transaction( sub { $sql->query('SELECT id FROM report') } ) }
        'and is replaced for the next';
    $kill->();
    dies_ok { $sql->in_transaction( sub { 1 } ) } 'a connection lost before a transaction fails it';
    lives_ok { $sql->in_transaction( sub { $sql->query('SELECT id FROM report') } ) }
        'and is replaced for the next';

}

sub test_remote_text {
    my ($provider) = @_;
    my $agg = received_aggregate( 'i' x 300 . "\x{e9}-$provider" );
    $agg->metadata->org_name( 'o' x 300 . $provider );
    $agg->metadata->extra_contact_info( 'e' x 300 );
    my $rid;
    lives_ok { $rid = $sql->save_aggregate($agg) } "an overlong reporter and ID are stored ($provider)" or return;
    is( $sql->save_aggregate($agg), $rid, "and recognised when redelivered ($provider)" );

    lives_ok { $sql->insert_error( $rid, "r\xE9essayez plus tard" ) } "an SMTP reply of any bytes is stored ($provider)";
    is( $sql->delivery_failures($rid), 1, "and counted ($provider)" );
    $sql->delete_report($rid);
}

sub test_widths_after_reconnect {
    my ($provider) = @_;
    no warnings 'redefine';
    my $class = ref $sql->grammar;
    no strict 'refs';
    local *{"${class}::select_columns"} = sub { "SELECT 'error' AS name, 10 AS width WHERE ? <> ''" };
    delete $sql->{_column_info};
    $sql->dbix->dbh->disconnect;
    $sql->{_used_at} = 0;
    is( length $sql->_storable( report_error => error => 'x' x 20 ), 10,
        "column widths outlive a reconnect ($provider)" );
    delete $sql->{_column_info};
}

sub test_huge_values {
    my ($provider) = @_;
    my $huge = '"' x 40_000_000;
    my $rid;
    local $SIG{__WARN__} = sub { };
    lives_ok {
        $rid = $sql->save_aggregate(
            received_aggregate( "huge-$provider", [ '192.0.2.1', $huge ], [ '192.0.2.2', 'ok.example' ] ) )
    } "a huge value does not fail the report ($provider)" or return;
    my $rows = $sql->query( 'SELECT id FROM report_record WHERE report_id=?', [$rid] );
    is( scalar @$rows, 1, "only its own record is skipped ($provider)" );
    $sql->delete_report($rid);
}

# those of the MySQL schema before 2024
sub test_older_charsets {
    my ($provider) = @_;
    $sql->_column_width( $_ => 'id' ) foreach qw/ author domain report_record_reason /;
    local $sql->{_column_info}{author} = { org_name => { width => 253, charset => 'ascii' } };
    local $sql->{_column_info}{domain} = { domain   => { width => 253, charset => 'ascii' } };
    local $sql->{_column_info}{report_record_reason} = { comment => { width => 255, charset => 'utf8mb3' } };
    my $agg = received_aggregate( "charset-$provider", [ '192.0.2.1', "b\xFCcher.example" ] );
    $agg->metadata->org_name("Soci\xE9t\xE9 $provider");
    $agg->record->[0]->row->policy_evaluated->{reason} = [ { type => 'other', comment => "\xE9\x{1F4E7}" } ];
    my $rid = $sql->save_aggregate($agg);
    is_deeply( stored_rows($rid), ['xn--bcher-kva.example'], "an IDN is stored in an ASCII column ($provider)" );
    is( $sql->query( 'SELECT a.org_name FROM report r JOIN author a ON a.id=r.author_id WHERE r.id=?', [$rid] )->[0]{org_name},
        "Soci?t? $provider", "and a name ($provider)" );
    is( $sql->_storable( report_record_reason => comment => "\xE9\x{1F4E7}" ), "\xE9?", "and a comment in a 3 byte one ($provider)" );
    $sql->delete_report($rid);
}

sub test_older_columns {
    my ($provider) = @_;
    $sql->_column_width( report_record => 'count' );
    {
        local $sql->{_column_info}{report_record}{count} = { type => 'tinyint(3) unsigned' };
        stderr_like { is( $sql->_storable( report_record => count => 300 ), 255, "a count fits its column ($provider)" ) }
            qr/count.* 300 .*255/, "which is told ($provider)";
    }

    delete $sql->{_reason_types};
    my $query = \&Mail::DMARC::Report::Store::SQL::query;
    no warnings 'redefine';
    local *Mail::DMARC::Report::Store::SQL::query = sub {
        die "no such table\n" if $_[1] =~ /fk_disposition_reason/;
        return $query->(@_);
    };
    my $agg = received_aggregate( "no-fk-$provider", [ '192.0.2.1', 'ok.example' ] );
    $agg->record->[0]->row->policy_evaluated->{reason} = [ { type => 'other', comment => '' } ];
    my $rid;
    lives_ok { $rid = $sql->save_aggregate($agg) } "a database without fk_disposition_reason is usable ($provider)";
    $sql->delete_report($rid) if $rid;
    delete $sql->{_reason_types};
}

sub test_child_tables_without_id {
    my ($provider) = @_;

    foreach my $name (qw/ MySQL PostgreSQL /) {
        my $grammar = "Mail::DMARC::Report::Store::SQL::Grammars::$name"->new;
        foreach my $method (qw/ select_row_spf select_row_dkim /) {
            like( $grammar->$method( [qw/ id result /] ), qr/ORDER BY \w\.id/, "$name $method, ordered by id" );
            unlike( $grammar->$method( ['result'] ), qr/ORDER BY/, "$name $method, no id to order by" );
        }
    }
    return if $provider ne 'MySQL';

    my @tables = qw/ report_record_spf report_record_dkim /;
    my $dbh    = $sql->db_connect->dbh;
    $dbh->do("ALTER TABLE $_ DROP COLUMN id") for @tables;
    delete $sql->{_columns};
    lives_ok {
        is( scalar @{ $sql->get_row_spf($rr_id) },  scalar @$spf,  'get_row_spf without an id column' );
        is( scalar @{ $sql->get_row_dkim($rr_id) }, scalar @$dkim, 'get_row_dkim without an id column' );
    }
    'tables without an id are readable';
    $dbh->do("ALTER TABLE $_ ADD COLUMN id int unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY FIRST") for @tables;
    delete $sql->{_columns};
}

sub test_octets_of_config {
    my ($provider) = @_;
    my $name = "M\xC3\xBCller $provider";    # Config::Tiny does not decode the file
    local $sql->config->{organization}{org_name} = $name;
    my $agg = received_aggregate( "octets-$provider", [ '192.0.2.1', 'ok.example' ] );
    $agg->metadata->org_name($name);
    my $rid = $sql->save_aggregate($agg);
    my $id  = $sql->get_author_id( $agg->metadata );
    $agg->metadata->org_name("M\xFCller $provider");
    is( $sql->get_author_id( $agg->metadata ), $id, "UTF-8 octets are the same name as its characters ($provider)" );
    is( scalar @{ $sql->get_report( reports => 'outgoing' )->{data} }, 1, "and known as our own ($provider)" );
    $sql->delete_report($rid);
}

sub test_octets_of_domains {
    my ($provider) = @_;
    my $octets = "voil\xC3\xA0.example";
    my $agg    = received_aggregate( "idn-octets-$provider", [ '192.0.2.1', 'ok.example' ] );
    my $rec    = $agg->record->[0];
    $rec->identifiers->envelope_from($octets);
    $rec->auth_results->spf( { domain => $octets, scope => 'mfrom', result => 'pass' } );
    $rec->auth_results->dkim( { domain => $octets, selector => 's', result => 'pass' } );
    my $rid = $sql->save_aggregate($agg);
    my $row = $sql->query( 'SELECT id,envelope_from_did FROM report_record WHERE report_id=?', [$rid] )->[0];
    ok( $row->{envelope_from_did}, "an IDN in octets is a known envelope_from ($provider)" );
    is( scalar @{ $sql->get_row_spf( $row->{id} ) }, 1, "has its SPF result ($provider)" );
    is( scalar @{ $sql->get_row_dkim( $row->{id} ) }, 1, "and its DKIM result ($provider)" );
    $sql->delete_report($rid);
}

sub test_is_available {
    my ($provider) = @_;
    ok( $sql->is_available, "the store is available ($provider)" );
    local $sql->config->{report_store}{dsn} = 'dbi:NoSuchDriver:mysql,SQLite,Pg';
    local $sql->{dbix};
    delete $sql->{dbix};
    ok( !$sql->is_available, "and is known not to be in an outage ($provider)" );
}

# The database must never refuse a value, as its errors are taken for outages
sub test_any_value_is_storable {
    my ($provider) = @_;
    my @hostile = (
        undef, '', ' ', '0', -1, 'NaN', '1e9', 300, 70_000, 2_147_483_647, 99999999999, "caf\xE9", "\x{1F4E7}", "\x{D800}", "\x{FFFF}",
        "\xED\xA1\xA1.com", "\xF4\x90\x80\x80.com", "\xC3\xA0.com", "\0", "a\0b", "\e[2J", "\xFF\xFE", "'\"\\;--", 'x' x 70_000, "\x{1F4E7}" x 70_000,
    );
    my @refused;
    my $save = sub {
        my ( $where, $change ) = @_;
        my $agg = received_aggregate( "hostile-$provider", [ '192.0.2.1', 'ok.example' ] );
        my $rec = $agg->record->[0];
        $rec->{auth_results} = Mail::DMARC::Report::Aggregate::Record::Auth_Results->new;
        $rec->{auth_results}{spf}  = [ { domain => 'ok.example', scope => 'mfrom', result => 'pass' } ];
        $rec->{auth_results}{dkim} = [ { domain => 'ok.example', selector => 's', result => 'pass', human_result => 'h' } ];
        $rec->row->policy_evaluated->{reason} = [ { type => 'other', comment => 'c' } ];
        $change->( $agg, $rec );
        local $SIG{__WARN__} = sub { };
        return if !eval { $sql->check_aggregate($agg); 1 };
        my $rid = eval { $sql->save_aggregate($agg) };
        push @refused, "$where: " . substr( $@, 0, 300 ) if !$rid;
        $sql->delete_report($rid) if $rid;
    };
    foreach my $i ( 0 .. $#hostile ) {
        my $v = $hostile[$i];
        foreach my $f (qw/ org_name email extra_contact_info uuid begin end /) {
            $save->( "metadata $f $i", sub { $_[0]->metadata->{$f} = $v } );
        }
        foreach my $f (qw/ domain adkim aspf p sp np pct rua fo t discovery_method /) {
            $save->( "policy $f $i", sub { $_[0]->policy_published->{$f} = $v } );
        }
        $save->( "row $i", sub { $_[1]->row->{count} = $v } );
        $save->( "ip $i",  sub { $_[1]->row->{source_ip} = $v } );
        foreach my $f (qw/ header_from envelope_to envelope_from /) {
            $save->( "identifier $f $i", sub { $_[1]->identifiers->{$f} = $v } );
        }
        $save->( "evaluated $i", sub { my $e = $_[1]->row->policy_evaluated; $e->{$_} = $v foreach qw/ disposition dkim spf / } );
        $save->( "reason $i", sub { $_[1]->row->policy_evaluated->{reason} = [ { type => $v, comment => $v } ] } );
        foreach my $kind (qw/ spf dkim /) {
            foreach my $f (qw/ domain scope result selector human_result /) {
                $save->( "$kind $f $i", sub { $_[1]->{auth_results}{$kind}[0]{$f} = $v } );
            }
        }
    }
    is_deeply( \@refused, [], "a report that passes check_aggregate is never refused ($provider)" );
}

sub test_reports_without_id {
    my ($provider) = @_;
    my @rids = map { $sql->save_aggregate( received_aggregate('') ) } 1 .. 2;
    isnt( $rids[0], $rids[1], "reports without an ID are not taken for each other ($provider)" );
    $sql->delete_report($_) foreach @rids;
}

# DBD::mysql 4 reopens a handle that was closed by disconnect
sub lose_connection {
    my ($provider) = @_;
    my $dbh = $sql->dbix->dbh;
    return $dbh->disconnect if $provider ne 'MySQL';
    return $dbh->clone->do("KILL $dbh->{mysql_thread_id}");
}

sub test_reconnect {
    my ($provider) = @_;
    lose_connection($provider);
    dies_ok { $sql->query('SELECT id FROM report') } "a lost connection fails one query ($provider)";
    lives_ok { $sql->query('SELECT id FROM report') } "and is replaced for the next ($provider)";

    lose_connection($provider);
    $sql->{_used_at} = 0;
    lives_ok { $sql->query('SELECT id FROM report') } "an idle connection is checked before use ($provider)";
}

sub test_warn_if_schema_outdated {
    my ($provider) = @_;
    my $table = 'report_policy_published';
    my @all   = $sql->table_columns($table);
    {
        local $sql->{_columns}{$table} = [ grep { !/^(?:np|fo|testing|discovery_method)$/ } @all ];
        stderr_like { $sql->warn_if_schema_outdated("legacy-$provider") }
            qr/lacks the RFC 9990 columns np fo testing discovery_method\. Upgrade with:\n\t\S+ .*mail_dmarc_rfc9990\./,
            'warn_if_schema_outdated, names the upgrade file';
        stderr_is { $sql->warn_if_schema_outdated("legacy-$provider") } '',
            'warn_if_schema_outdated, once per database';
    }
    stderr_unlike { $sql->warn_if_schema_outdated("current-$provider") } qr/RFC 9990/,
        'warn_if_schema_outdated, silent once upgraded';
}
