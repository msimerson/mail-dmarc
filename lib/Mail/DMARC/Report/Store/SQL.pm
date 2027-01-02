package Mail::DMARC::Report::Store::SQL;
our $VERSION = '2.20261230';
use strict;
use warnings;
use feature 'signatures';
use feature 'try';
no warnings 'experimental::try';    ## no critic (ProhibitNoWarnings)

use Carp;
use Data::Dumper;
use DBIx::Simple;
use Digest::MD5 qw(md5_hex);
use Encode ();
use File::ShareDir;

use Mail::DMARC::Report::Store::SQL::Grammars::MySQL;
use Mail::DMARC::Report::Store::SQL::Grammars::SQLite;
use Mail::DMARC::Report::Store::SQL::Grammars::PostgreSQL;
require Mail::DMARC::Result::Reason;

use parent 'Mail::DMARC::Base';
use Mail::DMARC::Report::Aggregate;
use Mail::DMARC::Report::Aggregate::Record;
use Mail::DMARC::Policy;

my @AGG_FIELDS = qw/ messages aligned_both aligned_dkim aligned_spf aligned_none
    disp_none disp_quarantine disp_reject /;

my %FORWARDING_REASON
    = map { $_ => 1 } qw/ forwarded mailing_list trusted_forwarder /;

# A source is called aligned while its failures stay under this share of its
# own volume. Requiring exactly zero would label almost every real source as
# failing: retries, odd forwarders and low volume abuse of your domain put a
# few failures behind nearly everyone, and a bucket that catches everything
# sorts nothing.
my $FAILING_TOLERANCE = 0.02;

# Forwarding rarely accounts for every failure at a source that also has other
# problems, so the reasons only have to explain the bulk of them.
my $FORWARDING_SHARE = 0.5;

# ARC exists to carry authentication across a forwarding hop, so a receiver
# that overrode its policy on a passing ARC chain is telling you the mail was
# legitimately forwarded. The aggregate format has no field for that, so
# receivers report it as local_policy with the result in free text.
my $ARC_PASS = qr/\barc = pass\b/xi;

sub _explains_forwarding($reason) {
    return 1 if $FORWARDING_REASON{ $reason->{type} // '' };
    return 1
        if 'local_policy' eq ( $reason->{type} // '' )
        && defined $reason->{comment}
        && $reason->{comment} =~ $ARC_PASS;
    return 0;
}

# After a failed save: whether another report could be stored now
sub is_available($self) {
    my $is_available = 0;
    try { $is_available = 1 if $self->dbix->dbh->ping }
    catch ($e) { };
    return $is_available;
}

# Croaks if the report itself cannot be stored, without using the database. So
# when this passes and save_aggregate fails, saving the report again may work.
sub check_aggregate( $self, $agg ) {
    croak "policy_published must be a Mail::DMARC::Policy object"
        if 'Mail::DMARC::Policy' ne ref $agg->policy_published;

    foreach my $f (qw/ org_name email begin end /) {
        croak "meta field $f required" if !$agg->metadata->$f;
    }
    foreach my $f (qw/ begin end /) {
        croak "meta field $f is not a time" if !defined _whole_number( $agg->metadata->$f );
    }
    croak "invalid policy domain" if !_is_storable_domain( $agg->policy_published->domain );
    return;
}

sub _check_record( $self, $rec ) {
    $self->any_inet_pton( $rec->row->source_ip );
    croak "invalid count"
        if defined $rec->row->{count} && !defined _whole_number( $rec->row->{count} );
    croak "invalid header_from" if !_is_storable_domain( $rec->identifiers->header_from );
    return;
}

sub save_aggregate( $self, $agg ) {
    $self->check_aggregate($agg);
    $self->db_connect();

    my @records;
    foreach my $rec ( @{ $agg->record || [] } ) {
        try {
            $self->_check_record($rec);
            push @records, $rec;
        }
        catch ($e) {
            $self->warn_line( 'skipped a record from ' . ( $rec->row->source_ip // '' ) . ": $e" );
        }
    }

    local $self->{_resolved} = $self->_resolve_ids( $agg, \@records );
    return $self->in_transaction(
        sub {
            my ( $rid, $stored ) = $self->_report_id($agg);
            $rid or croak "failed to create report!";

            # a reporter's report ID names one report, so a second delivery of
            # it would count every message twice
            return $rid if $stored && length( $agg->metadata->uuid // '' );

            # on 6/8/2013, Microsoft spat out a bunch of reports with zero records.
            $self->warn_line('a report with ZERO records! Illegal.') if !$agg->record;

            $self->insert_agg_record( $rid, $_ ) foreach @records;
            return $rid;
        }
    );
}

# Found or created before the save's transaction. Inside it, a second process
# adding the same new domain would wait for this one, then fail on the unique
# key. A save that later fails leaves its new domains behind, which is harmless.
sub _resolve_ids( $self, $agg, $records ) {
    my %domain_id;
    foreach my $domain ( $agg->policy_published->domain, _record_domains($records) ) {
        $domain_id{$domain} //= $self->get_domain_id($domain);
    }
    return { author_id => $self->get_author_id( $agg->metadata ), domain_id => \%domain_id };
}

sub _record_domains($records) {
    my @domains;
    foreach my $rec (@$records) {
        push @domains, map { $rec->identifiers->$_ } qw/ header_from envelope_to envelope_from /;
        push @domains, map { $_->{domain} } @{ $rec->auth_results->spf || [] },
            grep {$_} @{ $rec->auth_results->dkim || [] };
    }
    return grep { _is_storable_domain($_) } @domains;
}

# A report is saved or deleted whole, so a failure partway leaves no fragment
# of it behind. Inside a transaction already open, $code joins it.
sub in_transaction( $self, $code ) {
    my $dbix = $self->dbix;
    return $code->() if !$dbix->dbh->{AutoCommit};

    my $result;
    try {
        $dbix->begin_work;
        $result = $code->();
        $dbix->commit;
    }
    catch ($e) {
        try { $dbix->rollback } catch ($ignored) { };
        delete $self->{dbix} if !_is_usable( $dbix->dbh );
        die $e;    ## no critic (Carp)
    }
    return $result;
}

sub retrieve( $self, @args ) {
    my %args = @args;

    my $query = $self->grammar->select_report_query;
    my @params;

    if ( $args{rid} ) {
        $query .= $self->grammar->and_arg('r.id');
        push @params, $args{rid};
    }
    if ( $args{begin} ) {
        $query .= $self->grammar->and_arg( 'r.begin', '>=' );
        push @params, $args{begin};
    }
    if ( $args{end} ) {
        $query .= $self->grammar->and_arg( 'r.end', '<=' );
        push @params, $args{end};
    }
    if ( $args{author} ) {
        my ( $op, $val ) = $self->_negate_arg( $args{author} );
        $query .= $self->grammar->and_arg( 'a.org_name', $op );
        push @params, $val;
    }
    if ( $args{from_domain} ) {
        my ( $op, $val ) = $self->_negate_arg( $args{from_domain} );
        $query .= $self->grammar->and_arg( 'fd.domain', $op );
        push @params, $val;
    }

    my $sort_by = lc( $args{sort_by} || 'rid' );
    $sort_by = 'rid' if $sort_by eq 'id';

    my %allowed_sort = map { $_ => 1 } qw( rid author from_domain begin end );
    $sort_by = 'rid' if !$allowed_sort{$sort_by};

    my $sort_order = uc( $args{sort_order} || 'DESC' );
    $sort_order = 'DESC' if $sort_order ne 'ASC' && $sort_order ne 'DESC';

    $query .= $self->grammar->order_by( $sort_by, $sort_order );

    if ( defined $args{limit} ) {
        croak "limit must be a positive integer"
            if $args{limit} !~ /^\d+$/ || $args{limit} < 1;
        $query .= $self->grammar->limit( $args{limit} );
    }

    my $reports = $self->query( $query, \@params );

    foreach (@$reports) {
        $_->{begin} = join( " ", split( /T/, $self->epoch_to_iso( $_->{begin} ) ) );
        $_->{end}   = join( " ", split( /T/, $self->epoch_to_iso( $_->{end} ) ) );
    }
    return $reports;
}

sub _negate_arg( $self, $val ) {
    if ( substr( $val, 0, 1 ) eq '!' ) {
        return ( '!=', substr( $val, 1 ) );
    }
    return ( '=', $val );
}

sub next_todo($self) {

    if ( !exists $self->{_todo_list} ) {
        $self->{_todo_list}
            = $self->query( $self->grammar->select_todo_query, [ $self->time ] );
        return if !$self->{_todo_list};
    }

    my $next_todo = shift @{ $self->{_todo_list} };
    if ( !$next_todo ) {
        delete $self->{_todo_list};
        return;
    }
    return $self->_todo_aggregate($next_todo);
}

sub retrieve_todo( $self, @args ) {
    my $reports
        = $self->query( $self->grammar->select_todo_query, [ $self->time ] );
    return [ map { $self->_todo_aggregate($_) } @$reports ];
}

sub _todo_aggregate( $self, $report ) {
    my $agg = Mail::DMARC::Report::Aggregate->new();
    $self->populate_agg_metadata( \$agg, \$report );

    my $pp = $self->get_report_policy_published( $report->{rid} );
    $pp->{domain} = $report->{from_domain};
    $agg->policy_published( Mail::DMARC::Policy->new(%$pp) );

    $self->populate_agg_records( \$agg, $report->{rid} );
    return $agg;
}

sub delete_report( $self, $report_id = undef ) {
    $report_id or croak "missing report ID";
    $self->progress("deleting report $report_id");

    return $self->in_transaction(
        sub {
            # SQLite does not cascade deletes through its FKs, so clean each
            # table. A subquery, not a list of row ids, so a report of any
            # size stays under the database's limit on bind parameters.
            foreach my $table (qw/ report_record_spf report_record_dkim report_record_reason /) {
                $self->query( $self->grammar->delete_from_where_report_record($table),
                    [$report_id] );
            }
            foreach my $table (qw/ report_policy_published report_record report_error /) {
                $self->query( $self->grammar->delete_from_where_report($table),
                    [$report_id] );
            }

            $self->query( $self->grammar->delete_report, [$report_id] )
                or croak "no report $report_id to delete";
            return 1;
        }
    );
}

sub get_domain_id( $self, $domain ) {
    croak "missing domain calling " . ( caller(0) )[3] if !length( $domain // '' );
    my $resolved = $self->{_resolved};
    return $resolved->{domain_id}{$domain} if $resolved && $resolved->{domain_id}{$domain};
    return $self->_find_or_insert( $self->grammar->select_domain_id,
        domain => 'domain', { domain => $domain } );
}

sub get_author_id( $self, $meta ) {
    croak "missing author name" if !$meta->org_name;
    return $self->{_resolved}{author_id} if $self->{_resolved};
    return $self->_find_or_insert(
        $self->grammar->select_author_id,
        author => 'org_name',
        {   org_name      => $meta->org_name,
            email         => $meta->email,
            extra_contact => $meta->extra_contact_info,
        }
    );
}

sub _find_or_insert( $self, $select, $table, $key, $row ) {
    my $value = $self->_storable( $table, $key, $row->{$key} );
    my $find  = sub { my $found = $self->query( $select, [$value] ); return @$found ? $found->[0]{id} : undef };
    my $id    = $find->();
    return $id if $id;
    try { $id = $self->_insert( $table, $row ) }
    catch ($e) {
        $id = $find->() or die $e;    ## no critic (Carp) another process may have just added it
    }
    return $id;
}

sub get_report_id( $self, $aggr ) {
    my ($rid) = $self->_report_id($aggr);
    return $rid;
}

# The column is 253 ASCII characters. The digest keeps IDs apart that differ
# only in what was replaced or cut off.
sub _storable_uuid($uuid) {
    return $uuid if $uuid =~ /\A[\x20-\x7E]{0,253}\z/;
    my $digest = md5_hex( Encode::encode_utf8($uuid) );
    return ( substr( $uuid, 0, 200 ) =~ s/[^\x20-\x7E]/?/gr ) . "-$digest";
}

# the report's id, and whether it was already stored
sub _report_id( $self, $aggr ) {

    my $meta = $aggr->metadata;
    my $pol  = $aggr->policy_published;

    # check if report exists
    my $author_id   = $self->get_author_id($meta)          or croak;
    my $from_dom_id = $self->get_domain_id( $pol->domain ) or croak;

    my $uuid = $self->_storable( report => uuid => $meta->uuid );
    my ( $begin, $end ) = map { scalar _whole_number( $meta->$_ ) } qw/ begin end /;
    my $ids  = [];
    if ($uuid) {

        # received reports are stored under their uuid. The domain and dates
        # must match as well, so a forged report reusing a reporter's ID is
        # not taken for its redelivery.
        $ids = $self->query( $self->grammar->select_report_id,
            [ $uuid, $author_id, $from_dom_id, $begin, $end ] );
    }
    elsif ( !defined $uuid ) {
        # Reports submitted by our local MTA will not have a report ID
        # They aggregate on the From domain, where the DMARC policy was discovered
        $ids = $self->query(
            $self->grammar->select_id_with_end,
            [ $from_dom_id, $self->time, $author_id ]
        );
    }

    if (@$ids) {
        return ( $self->{report_id} = $ids->[0]{id}, 1 );
    }

    my $rid = $self->{report_id} = $self->_insert(
        report => {
            from_domain_id => $from_dom_id,
            begin          => $begin,
            end            => $end,
            author_id      => $author_id,
            uuid           => $uuid,
        }
    ) or return;

    $self->insert_policy_published( $rid, $pol );
    return ( $rid, 0 );
}

sub get_report( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;

    my @known = qw/ r.id a.org_name fd.domain r.begin r.end /;
    my %known = map { $_ => 1 } @known;

    my $where = '';
    my @where_params;

    # Optional reporting window, so a caller can scope the list the same way
    # the aggregate views are scoped. Compared against begin, matching how
    # those views attribute a report to a day.
    for my $pair ( [ since => 'r.begin', '>=' ], [ until => 'r.begin', '<=' ] ) {
        my ( $param, $column, $op ) = @$pair;
        next if !defined $args{$param};
        next if $args{$param} !~ /\A-?[0-9]+\z/x;
        $where .= $self->grammar->and_arg( $column, $op );
        push @where_params, $args{$param};
    }

    my ( $origin, $origin_params )
        = $self->_origin_filter( $args{reports} // 'all' );
    $where .= $origin;
    push @where_params, @$origin_params;

    # Per-column LIKE searches
    for my $pair ( [ search_domain => 'fd.domain' ],
        [ search_author => 'a.org_name' ] )
    {
        my ( $param, $col_name ) = @$pair;
        next unless $args{$param};
        my $safe = $args{$param};
        $safe =~ s/([%_!])/!$1/g;    # escape LIKE metacharacters using !
        $where .= " AND $col_name LIKE ? ESCAPE '!'";
        push @where_params, '%' . $safe . '%';
    }

    foreach my $known (@known) {
        next if !defined $args{$known};
        $where .= $self->grammar->and_arg($known);
        push @where_params, $args{$known};
    }

    my $total_recs    = $self->dbix->query( $self->grammar->count_reports )->list;
    my $filtered_recs = $total_recs;
    if ($where) {
        $filtered_recs
            = $self->dbix->query(
            $self->grammar->count_filtered_report_query . $where,
            @where_params )->list;
    }

    my $order = '';
    if ( $args{sort_col} && $known{ $args{sort_col} } ) {
        if ( $args{sort_dir} ) {
            $order = $self->grammar->order_by( $args{sort_col},
                $args{sort_dir} eq 'desc' ? ' DESC' : ' ASC' );
        }
    }

    my $query  = $self->grammar->select_report_query . $where . $order;
    my @params = @where_params;
    if ( $args{length} ) {
        my $start = $args{start} || 0;
        $start = 0 if $start < 0;
        $query .= $self->grammar->limit_offset;
        push @params, $args{length}, $start;
    }

    # warn "query: $query\n" . join(", ", @params) . "\n";
    my $reports = $self->query( $query, \@params );
    foreach (@$reports) {
        $_->{begin} = $self->epoch_to_iso( $_->{begin} );
        $_->{end}   = $self->epoch_to_iso( $_->{end} );
    }

    $self->attach_report_summaries($reports) if $args{summary};

    return {
        recordsTotal    => $total_recs,
        recordsFiltered => $filtered_recs,
        data            => $reports,
    };
}

# What each report contains, so a viewer has less reason to expand every row.
# Opt in from get_report: the callers that only want the report envelope should
# not pay for a second query.
sub attach_report_summaries( $self, $reports ) {
    my @rids = map { $_->{rid} } @$reports;
    return if !@rids;

    my $rows = $self->query( $self->grammar->select_report_summary_query, \@rids );

    my %by_rid;
    foreach my $row (@$rows) {
        my $summary = $by_rid{ $row->{rid} } ||= {
            ( map { $_ => 0 } @AGG_FIELDS ),
            header_from => {},
            envelope_to => {},
        };
        $summary->{$_} += $row->{$_} || 0 foreach @AGG_FIELDS;

        # A report names one domain per record; the set is usually a single
        # entry, occasionally a handful.
        foreach my $field (qw/ header_from envelope_to /) {
            next if !defined $row->{$field} || '' eq $row->{$field};
            $summary->{$field}{ $row->{$field} } = 1;
        }
    }

    foreach my $report (@$reports) {
        my $found = $by_rid{ $report->{rid} };
        if ( !$found ) {
            $report->{summary}
                = { ( map { $_ => 0 } @AGG_FIELDS ),
                    header_from => [], envelope_to => [] };
            next;
        }
        my %summary = map { $_ => $found->{$_} + 0 } @AGG_FIELDS;
        $summary{$_} = [ sort keys %{ $found->{$_} } ]
            foreach qw/ header_from envelope_to /;
        $report->{summary} = \%summary;
    }
    return;
}

sub get_report_policy_published( $self, $rid ) {
    my $pp = $self->query( $self->grammar->select_report_policy_published, [$rid] )
        ->[0];
    $pp->{p} ||= 'none';
    $pp->{t} = delete $pp->{testing};
    delete @$pp{ grep { !defined $pp->{$_} } keys %$pp };
    $pp = Mail::DMARC::Policy->new( v => 'DMARC1', %$pp );
    return $pp;
}

sub get_rr( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;

    # warn Dumper(\%args);
    croak "missing report ID (rid)!" if !defined $args{rid};

    my $query = $self->grammar->select_rr_query;
    $query .= $self->grammar->limit( $args{limit} + 1 ) if $args{limit};
    my $rows = $self->query( $query, [ $args{rid} ] );
    my $truncated = $args{limit} && @$rows > $args{limit};
    pop @$rows if $truncated;
    foreach (@$rows) {
        $_->{source_ip} = $self->any_inet_ntop( $_->{source_ip} )
            if $self->grammar->language ne 'postgresql';
        $_->{reasons}
            = $self->query( $self->grammar->select_report_reason, [ $_->{id} ] );
    }
    return { data => $rows, ( $truncated ? ( truncated => 1 ) : () ) };
}

sub populate_agg_metadata( $self, $agg_ref, $report_ref ) {

    $$agg_ref->metadata->report_id( $$report_ref->{rid} );

    foreach my $f (qw/ org_name email extra_contact_info /) {
        $$agg_ref->metadata->$f( $self->config->{organization}{$f} );
    }
    foreach my $f (qw/ begin end /) {
        $$agg_ref->metadata->$f( $$report_ref->{$f} );
    }

    # report_error logs our delivery failures, not report content (RFC 9990 3.1.5)
    return 1;
}

sub populate_agg_records( $self, $agg_ref, $rid ) {

    my $recs = $self->query( $self->grammar->select_rr_query, [$rid] );

    my ( %ips, %uniq, %pe, %auth, %ident, %reasons, %other );
    foreach my $rec (@$recs) {
        my $ip = $rec->{source_ip};
        $ip = $self->any_inet_ntop( $rec->{source_ip} )
            if $self->grammar->language ne 'postgresql';
        my $key = join ',', map { $_ // '' } $ip,
            @$rec{qw/ disposition dkim spf header_from envelope_from envelope_to /};
        $uniq{$key}++;
        $ips{$key} = $rec->{source_ip};
        $ident{$key}{header_from}   ||= $rec->{header_from};
        $ident{$key}{envelope_from} ||= $rec->{envelope_from};
        $ident{$key}{envelope_to}   ||= $rec->{envelope_to};

        $pe{$key}{disposition} ||= $rec->{disposition};
        $pe{$key}{dkim}        ||= $rec->{dkim};
        $pe{$key}{spf}         ||= $rec->{spf};

        $auth{$key}{spf}  ||= $self->get_row_spf( $rec->{id} );
        $auth{$key}{dkim} ||= $self->get_row_dkim( $rec->{id} );

        my $reasons = $self->get_row_reason( $rec->{id} );
        foreach my $reason (@$reasons) {
            my $type = $reason->{type} or next;
            $reasons{$key}{$type} = $reason->{comment};    # flatten reasons
        }
    }

    foreach my $u ( keys %uniq ) {
        my $record = Mail::DMARC::Report::Aggregate::Record->new(
            identifiers  => $ident{$u},
            auth_results => $auth{$u},
            row          => {
                source_ip => $self->grammar->language eq 'postgresql' ? $ips{$u}
                : $self->any_inet_ntop( $ips{$u} ),
                count            => $uniq{$u},
                policy_evaluated => {
                    %{ $pe{$u} },
                    $reasons{$u}
                    ? ( reason => [
                            map { { type => $_, comment => $reasons{$u}{$_} } }
                            sort keys %{ $reasons{$u} }
                        ]
                        )
                    : (),
                },
            }
        );
        $$agg_ref->record($record);
    }
    return $$agg_ref->record;
}

sub insert_agg_record( $self, $report_id, $rec ) {

    my $row_id = $self->insert_rr( $report_id, $rec )
        or croak "failed to insert report row";

    foreach my $reason ( @{ $rec->row->policy_evaluated->reason || [] } ) {
        next if !$reason || !$reason->{type};
        $self->insert_rr_reason( $row_id, $reason->{type}, $reason->{comment} );
    }
    foreach my $spf ( @{ $rec->auth_results->spf || [] } ) {
        $self->insert_rr_spf( $row_id, $spf ) if _is_storable_domain( $spf->{domain} );
    }
    foreach my $sig ( @{ $rec->auth_results->dkim || [] } ) {
        $self->insert_rr_dkim( $row_id, $sig ) if $sig && _is_storable_domain( $sig->{domain} );
    }
    return 1;
}

sub insert_error( $self, $rid, $error ) {
    return $self->_insert( report_error => { report_id => $rid, error => $error } );
}

sub delivery_failures( $self, $rid ) {
    return $self->query( $self->grammar->count_errors, [$rid] )->[0]{failures};
}

# Senders and reporters choose most of what is stored. Every INSERT is made
# here, from values the column can hold, so a database error is never about a
# value: it is the database's own, and saving again later may work.
sub _insert( $self, $table, $row ) {
    my @columns = sort keys %$row;
    return $self->query( $self->grammar->insert_into( $table, \@columns ),
        [ map { scalar $self->_storable( $table, $_, $row->{$_} ) } @columns ] );
}

my %ALLOWED = (
    'report_record.disposition' => [ none      => qw/ none quarantine reject / ],
    'report_record.dkim'        => [ fail      => qw/ pass fail / ],
    'report_record.spf'         => [ fail      => qw/ pass fail / ],
    'report_record_spf.scope'   => [ undef, qw/ helo mfrom / ],
    'report_record_spf.result'  =>
        [ temperror => qw/ fail neutral none pass permerror softfail temperror / ],
    'report_record_dkim.result' =>
        [ temperror => qw/ fail neutral none pass permerror policy temperror / ],
);
my %IS_NUMBER    = map { $_ => 1 } qw/ begin end count pct /;
my %MAX_NUMBER   = ( pct => 100 );
my %HOLDS_UTF8   = map { $_ => 1 } qw/ author domain report_error report_record_reason /;

my $NOT_UNICODE = qr/[^\x{0}-\x{D7FF}\x{E000}-\x{10FFFF}]/;
my $NOT_BMP     = qr/[^\x{0}-\x{D7FF}\x{E000}-\x{FFFF}]/;
my %REFUSED_BY  = (
    ascii => qr/[^\x20-\x7E]/,
    ( map { $_ => $NOT_BMP } qw/ utf8 utf8mb3 / ),
    ( map { $_ => $NOT_UNICODE } qw/ utf8mb4 pg_utf8 pg_sql_ascii / ),
);

sub _storable( $self, $table, $column, $value ) {
    if ( my $allowed = $ALLOWED{"$table.$column"} ) {
        my ( $default, @values ) = @$allowed;
        my $given = lc( $value // '' );
        return ( grep { $_ eq $given } @values ) ? $given : $default;
    }
    return if !defined $value;
    return $value if 'source_ip' eq $column || $column =~ /id\z/ && 'uuid' ne $column;
    return $self->_storable_number( $table, $column, $value ) if $IS_NUMBER{$column};
    return _storable_uuid($value)                        if 'uuid' eq $column;

    $value = _decode_octets($value);

    # databases made by an older schema hold less
    my $charset = $HOLDS_UTF8{$table} ? $self->_column( $table, $column )->{charset} // 'utf8mb4' : 'ascii';
    my $refused = $REFUSED_BY{ lc $charset } // $REFUSED_BY{ascii};
    if ( 'domain' eq $table ) {
        croak "invalid domain" if !_is_domain($value);
        $value = $self->to_ascii_domain($value) // $value if $value =~ $refused;
    }
    elsif ( $HOLDS_UTF8{$table} ) {
        $value =~ s/[\x00-\x1F\x7F-\x9F]/ /g;
    }
    $value =~ s/$refused/?/g;
    utf8::upgrade($value);    # drivers send the bytes of a string that is not
    return $self->_fit_rua($value) if 'rua' eq $column;
    my $width = $self->_column_width( $table, $column );
    return $width ? substr( $value, 0, $width ) : $value;
}

my %BYTES = ( tinyint => 1, smallint => 2, mediumint => 3 );

sub _storable_number( $self, $table, $column, $value ) {
    my $number = _whole_number( $value, $MAX_NUMBER{$column} );
    my $type   = $self->_column( $table, $column )->{type} // '';
    my ($size) = $type =~ /\A(\w+)/;
    my $bytes  = $BYTES{ $size // '' };
    return $number if !defined $number || !$bytes;

    my $max = 2**( 8 * $bytes - ( $type =~ /unsigned/ ? 0 : 1 ) ) - 1;
    return $number if $number <= $max;
    $self->warn_line("$table.$column is a $type, so $number is stored as $max. Change it to an int.");
    return $max;
}

# PostgreSQL's int is the narrowest of the integer columns
sub _whole_number( $value, $max = 2_147_483_647 ) {
    my ($number) = $value =~ /\A\s*([0-9]{1,10})(?:\.[0-9]*)?\s*\z/ or return;
    return $number <= ( $max // 2_147_483_647 ) ? 0 + $number : undef;
}

# A config file and SMTPUTF8 mail give UTF-8 as octets
sub _decode_octets($text) {
    return $text if $text !~ /[\x80-\xFF]/ || $text =~ /[^\x00-\xFF]/;
    utf8::downgrade( my $octets = $text );
    return utf8::decode($octets) && $octets !~ $NOT_UNICODE ? $octets : $text;
}

# judged as _storable will store it
sub _is_storable_domain($domain) {
    return _is_domain( _decode_octets( $domain // '' ) );
}

sub _is_domain($domain) {
    return $domain =~ /\A[^\s\p{Cc}\p{Cs}\x{110000}-\x{7FFFFFFF}]{1,253}\z/ ? 1 : 0;
}

sub _column_width( $self, $table, $column ) {
    return $self->_column( $table, $column )->{width};
}

sub _column( $self, $table, $column ) {
    if ( !$self->{_column_info}{$table} ) {
        my $select = $self->grammar->select_columns;
        my $rows   = $select ? $self->query( $select, [$table] ) : [];

        # only now, as the query can reconnect, which empties the cache
        $self->{_column_info}{$table} = { map { $_->{name} => $_ } @$rows };
    }
    return $self->{_column_info}{$table}{$column} // {};
}

# as many whole URIs as the column holds: varchar(255) before the
# share/mail_dmarc_rua_text.* upgrade
sub _fit_rua( $self, $rua ) {
    my $width = $self->_column_width( report_policy_published => 'rua' ) or return $rua;
    while ( length $rua > $width ) {
        return if $rua !~ s/,[^,]*\z//;
    }
    return $rua;
}

sub insert_rr_reason( $self, $row_id, $type, $comment ) {

    # MySQL enforces fk_disposition_reason, which other reporters and
    # un-upgraded databases don't always match
    my $known = $self->known_reason_types;
    ( $type, $comment )
        = Mail::DMARC::Result::Reason::as_known_type( $type, $comment, $known )
        if $known;
    return $self->_insert( report_record_reason =>
            { report_record_id => $row_id, type => $type, comment => $comment || '' } );
}

sub known_reason_types($self) {
    return $self->{_reason_types} if exists $self->{_reason_types};
    my %known;
    if ( $self->grammar->language ne 'postgresql' ) {    # it has no fk_disposition_reason
        try {
            %known = map { $_->{type} => 1 } @{ $self->query('SELECT type FROM fk_disposition_reason') };
        }
        catch ($e) {
            die $e if !$self->is_available;    ## no critic (Carp)
            return;                            # a customized database may lack it
        }
    }
    return $self->{_reason_types} = %known ? \%known : undef;
}

sub insert_rr_dkim( $self, $row_id, $dkim ) {
    $self->_insert(
        report_record_dkim => {
            report_record_id => $row_id,
            domain_id        => $self->get_domain_id( $dkim->{domain} ),
            map { $_ => $dkim->{$_} } qw/ selector result human_result /
        }
    );
    return 1;
}

sub insert_rr_spf( $self, $row_id, $spf ) {
    $self->_insert(
        report_record_spf => {
            report_record_id => $row_id,
            domain_id        => $self->get_domain_id( $spf->{domain} ),
            map { $_ => $spf->{$_} } qw/ scope result /
        }
    );
    return 1;
}

sub insert_rr( $self, $report_id, $rec ) {
    $report_id or croak "report ID required?!";

    my $ip = $rec->row->source_ip;
    $ip = $self->any_inet_pton($ip) if $self->grammar->language ne 'postgresql';

    my %domain_id;
    foreach my $f (qw/ header_from envelope_to envelope_from /) {
        my $domain = $rec->identifiers->$f;
        $domain_id{"${f}_did"} = _is_storable_domain($domain) ? $self->get_domain_id($domain) : undef;
    }
    return $self->{report_row_id} = $self->_insert(
        report_record => {
            report_id => $report_id,
            source_ip => $ip,
            count     => $rec->{row}{count},
            %domain_id,
            map { $_ => $rec->row->policy_evaluated->$_ } qw/ disposition dkim spf /
        }
    ) || croak "failed to insert report row";
}

my @rfc9990_columns = qw/ np fo testing discovery_method /;

sub insert_policy_published( $self, $id, $pub ) {
    my %value = ( %$pub, testing => $pub->{t} );

    # un-upgraded databases lack the RFC 9990 columns
    my %has = map { $_ => 1 } $self->table_columns('report_policy_published');
    my @fields = grep { $has{$_} }
        ( qw/ adkim aspf p sp pct rua /, @rfc9990_columns );

    $self->_insert( report_policy_published => { report_id => $id, map { $_ => $value{$_} } @fields } );
    return 1;
}

sub table_columns( $self, $table ) {
    $self->{_columns}{$table} //=
        [ $self->db_connect->query("SELECT * FROM $table WHERE 1=0")->columns ];
    return @{ $self->{_columns}{$table} };
}

my $PING_AFTER_IDLE = 5;

# A server restart or an idle timeout leaves a handle that fails every query.
# One in a transaction is left for its rollback.
sub _drop_lost_connection($self) {
    my $dbh = $self->{dbix} ? $self->{dbix}->dbh : return;
    return if $dbh->{Active} && ( !$dbh->{AutoCommit} || $dbh->ping );
    delete $self->{dbix};
    return;
}

sub _is_usable($dbh) {
    return $dbh->{Active} && $dbh->{AutoCommit} && $dbh->ping;
}

sub db_connect($self) {

    my $dsn  = $self->config->{report_store}{dsn} or croak;
    my $user = $self->config->{report_store}{user};
    my $pass = $self->config->{report_store}{pass};

    # cacheing
    if ( $self->{grammar} && $self->{dbix} ) {
        my $cached_grammar_type = $self->{grammar}->dsn;
        if ( $dsn =~ /$cached_grammar_type/ ) {
            my $idle = CORE::time() - ( $self->{_used_at} // 0 );
            $self->_drop_lost_connection if $idle > $PING_AFTER_IDLE;
            $self->{_used_at} = CORE::time();
            return $self->{dbix} if $self->{dbix};    # caching
        }
    }

    my $needs_tables;

    $self->{grammar} = undef;
    delete @$self{qw/ _columns _reason_types _column_info /};
    $self->{_used_at} = CORE::time();
    my %opts;

    if ( $dsn =~ /sqlite/i ) {
        my ($db) = ( split /=/, $dsn )[-1];
        if ( !$db || $db eq ':memory:' || !-e $db ) {
            my $schema = 'mail_dmarc_schema.sqlite';
            $needs_tables = $self->get_db_schema($schema)
                or croak
                "can't locate DB $db AND can't find $schema! Create $db manually.\n";
        }
        $self->{grammar} = Mail::DMARC::Report::Store::SQL::Grammars::SQLite->new();
    }
    elsif ( $dsn =~ /mysql/i ) {
        $opts{'mysql_enable_utf8mb4'} = 1;
        $self->{grammar} = Mail::DMARC::Report::Store::SQL::Grammars::MySQL->new();
    }
    elsif ( $dsn =~ /pg/i ) {
        $self->{grammar}
            = Mail::DMARC::Report::Store::SQL::Grammars::PostgreSQL->new();
    }
    else {
        croak "can't determine database type, so unable to load grammar.\n";
    }

    try {
        $self->{dbix} = DBIx::Simple->connect( $dsn, $user, $pass,
            { %opts, RaiseError => 1, PrintError => 0 } )
            or die DBIx::Simple->error . "\n";
    }
    catch ($e) {
        delete $self->{dbix};
        croak $e;
    }

    if ($needs_tables) {
        $self->apply_db_schema($needs_tables);
    }
    else {
        $self->warn_if_schema_outdated($dsn);
        $self->upgrade_sqlite_source_ip($dsn);
    }

    return $self->{dbix};
}

my %schema_checked;
my %engine_suffix   = ( sqlite => 'sqlite', mysql => 'mysql', postgresql => 'pgsql' );
my %engine_client   = ( sqlite => 'sqlite3', mysql => 'mysql', postgresql => 'psql' );

# nothing fails without the share/ upgrades, so say so once per database
sub warn_if_schema_outdated( $self, $dsn ) {
    return if $schema_checked{$dsn}++;

    my $language = $self->grammar->language;
    my $suffix   = $engine_suffix{$language};
    my @outdated;

    try {
        my %has = map { $_ => 1 } $self->table_columns('report_policy_published');
        my @missing = grep { !$has{$_} } @rfc9990_columns;
        push @outdated, [ "mail_dmarc_rfc9990.$suffix",
            "report_policy_published lacks the RFC 9990 columns @missing" ]
            if @missing;
    }
    catch ($e) { };

    try {
        my $width = $self->_column_width( report_policy_published => 'rua' );
        push @outdated, [ "mail_dmarc_rua_text.$suffix",
            "report_policy_published.rua holds only $width characters" ]
            if $width && $width < 1000;
    }
    catch ($e) { };

    try {
        my $file = $self->get_db_schema("mail_dmarc_indexes.$suffix");
        my @want = $self->slurp($file)
            =~ /(?:CREATE INDEX IF NOT EXISTS |mail_dmarc_add_index\('\w+', ')(\w+)/g;
        my %have = map { $_->{name} => 1 }
            $self->{dbix}->query( $self->grammar->select_index_names )->hashes;
        my $missing = grep { !$have{$_} } @want;
        push @outdated, [ "mail_dmarc_indexes.$suffix",
            "$missing of the indexes dmarc_httpd needs are missing" ]
            if $missing;
    }
    catch ($e) { };

    my ($db) = $dsn =~ /(?:dbname|database|db)=([^;]+)/i;
    foreach (@outdated) {
        my ( $file, $why ) = @$_;
        my $path = $self->get_db_schema($file);
        $self->warn_line( "Mail::DMARC: $why. Upgrade with:",
            "$engine_client{$language} " . ( $db // '<database>' ) . " < $path" );
    }
    return scalar @outdated;
}

my %source_ip_upgraded;

# Earlier releases stored packed IPs as TEXT, which SQLite 3.53+ can turn into
# integers on a later write; BLOBs are safe. Probing first keeps a store that
# needs nothing from taking a write lock, or failing when it's read-only.
sub upgrade_sqlite_source_ip( $self, $dsn ) {
    return if $self->grammar->language ne 'sqlite';
    return if $source_ip_upgraded{$dsn}++;

    my $dbix = $self->{dbix};
    my $converted = 0;
    try {
        if ( $dbix->query( $self->grammar->select_text_source_ip )->hashes->@* ) {
            $converted = $dbix->query( $self->grammar->upgrade_text_source_ip )->rows;
            $self->warn_line("Mail::DMARC: converted $converted source_ip values from TEXT to BLOB");
        }
    }
    catch ($e) {
        $self->warn_line("Mail::DMARC: could not convert source_ip values to BLOB: $e");
    };
    return $converted;
}

sub dbix($self) {
    return $self->db_connect();
}

sub apply_db_schema( $self, $file ) {
    my $setup = $self->slurp($file);
    foreach ( split /;/, $setup ) {
        next if !/\S/;
        $self->dbix->query($_);
    }
    return;
}

sub get_db_schema( $self, $file ) {
    return "share/$file" if -f "share/$file";                   # when testing
    return File::ShareDir::dist_file( 'Mail-DMARC', $file );    # when installed
}

sub query( $self, $query, $params = undef, @extra ) {
    croak "too many arguments to exec_query!" if @extra;

    my @params = !defined $params ? () : ref $params eq 'ARRAY' ? @$params : ($params);

    my $result;
    try {
        $result = $self->db_connect->query( $query, @params );
    }
    catch ($e) {
        $self->_drop_lost_connection;
        my @c = caller;
        no warnings 'uninitialized';    ## no critic (NoWarnings)
        croak "query called by $c[0], $c[2] failed: $e\t$query\n\t" . join( ', ', @params );
    }

    return $self->_last_insert_id($query) if $query =~ /^INSERT/ix;
    return 1 if $query =~ /^UPDATE/ix;
    return $result->rows if $query =~ /^(?:DELETE|TRUNCATE)/ix;
    return scalar $result->hashes;
}

# If the table has no autoincrement field, last_insert_id is zero
sub _last_insert_id( $self, $query ) {
    my ( undef, undef, $table ) = split /\s+/, $query;
    ($table) = split( /\(/, $table ) if $table =~ /\(/;
    $table =~ s/^"|"$//g;
    croak "unable to determine table in query: $query" if !$table;
    return $self->dbix->last_insert_id( undef, undef, $table, undef );
}

sub get_row_spf( $self, $rowid ) {
    my @columns = $self->table_columns('report_record_spf');
    return $self->query( $self->grammar->select_row_spf( \@columns ), [$rowid] );
}

sub get_row_dkim( $self, $rowid ) {
    my @columns = $self->table_columns('report_record_dkim');
    return $self->query( $self->grammar->select_row_dkim( \@columns ), [$rowid] );
}

sub get_row_reason( $self, $rowid ) {
    return $self->query( $self->grammar->select_row_reason, [$rowid] );
}

# A store doubles as the queue for reports this installation is preparing to
# send, and those are about other people's domains as seen by us. Reports about
# our domains as seen by others are a different population, and blending the
# two makes the headline pass rate answer neither question. They are told apart
# by who authored the report, which is the only signal the schema carries; an
# installation that has changed its org_name will read its older outgoing
# reports as received.
sub _origin_filter( $self, $kind ) {
    return ( '', [] ) if 'all' eq ( $kind // '' );

    my $org = $self->_storable( author => org_name => $self->config->{organization}{org_name} );
    return ( '', [] ) if !$org;

    my $op = 'outgoing' eq ( $kind // '' ) ? '=' : '<>';
    return ( $self->grammar->and_arg( 'a.org_name', $op ), [$org] );
}

# Reports are attributed to the day their window begins, matching the day
# bucketing in the grammar, so a window filter compares against begin alone.
sub _agg_where( $self, $args ) {
    my ( $where, @params ) = ('');

    my @filters = (
        [ since       => 'r.begin',     '>=' ],
        [ until       => 'r.begin',     '<=' ],
        [ from_domain => 'fd.domain',   '=' ],
        [ author      => 'a.org_name',  '=' ],
    );

    foreach my $filter (@filters) {
        my ( $arg, $column, $op ) = @$filter;
        next if !defined $args->{$arg};
        $where .= $self->grammar->and_arg( $column, $op );
        push @params, $args->{$arg};
    }

    if ( defined $args->{source_ip} ) {
        $where .= $self->grammar->and_ip_arg('rr.source_ip');
        push @params,
            $self->grammar->language eq 'postgresql'
            ? $args->{source_ip}
            : $self->any_inet_pton( $args->{source_ip} );
    }

    $where .= $self->grammar->and_failing if $args->{failing_only};

    my ( $origin, $origin_params )
        = $self->_origin_filter( $args->{reports} // 'received' );
    $where .= $origin;
    push @params, @$origin_params;

    return ( $where, \@params );
}

# DBI hands back aggregates as strings; the JSON views need numbers.
sub _agg_numify($rows) {
    foreach my $row (@$rows) {
        foreach my $field ( @AGG_FIELDS,
            qw/ day reporters first_seen last_seen reports / )
        {
            $row->{$field} += 0 if defined $row->{$field};
        }
    }
    return $rows;
}

sub _agg_ips_to_text( $self, $rows ) {
    return $rows if $self->grammar->language eq 'postgresql';
    foreach my $row (@$rows) {
        $row->{source_ip} = $self->any_inet_ntop( $row->{source_ip} )
            if $row->{source_ip};
    }
    return $rows;
}

sub get_timeseries( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;

    my ( $where, $params ) = $self->_agg_where( \%args );
    my $rows
        = $self->query( $self->grammar->select_timeseries_query($where), $params );

    return { data => _agg_numify($rows) };
}

# Totals are summed from the daily buckets rather than queried separately, so
# the tiles and the chart can never disagree.
sub _sum_timeseries( $self, %args ) {
    my $days = $self->get_timeseries(%args)->{data};

    my %totals = map { $_ => 0 } @AGG_FIELDS;
    foreach my $day (@$days) {
        $totals{$_} += $day->{$_} || 0 for @AGG_FIELDS;
    }
    $totals{dmarc_pass} = $totals{messages} - $totals{aligned_none};
    $totals{days}       = scalar @$days;

    return \%totals;
}

sub get_summary( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;

    my %summary = ( current => $self->_sum_timeseries(%args) );

    # An equal-length window immediately before this one, for the deltas.
    if ( defined $args{since} && defined $args{until} ) {
        my $span = $args{until} - $args{since};
        $summary{previous} = $self->_sum_timeseries( %args,
            since => $args{since} - $span - 1,
            until => $args{since} - 1,
        );
    }

    return \%summary;
}

sub get_sources( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;

    my ( $where, $params ) = $self->_agg_where( \%args );
    my $sources
        = $self->query( $self->grammar->select_sources_query($where), $params );
    my ( $fwhere, $fparams )
        = $self->_agg_where( { %args, failing_only => 1 } );
    my $reasons = $self->query(
        $self->grammar->select_source_reasons_query($fwhere), $fparams );

    $self->_agg_ips_to_text($sources);
    $self->_agg_ips_to_text($reasons);
    _agg_numify($sources);

    my %by_ip;
    foreach my $reason (@$reasons) {
        push @{ $by_ip{ $reason->{source_ip} } },
            {
            type     => $reason->{type},
            comment  => $reason->{comment},
            messages => ( $reason->{messages} || 0 ) + 0,
            };
    }

    foreach my $source (@$sources) {
        $source->{reasons} = $by_ip{ $source->{source_ip} } || [];
        $source->{bucket}  = _classify_source($source);
    }

    my $sort = $args{sort_col} && $args{sort_col} eq 'messages'
        ? sub { $b->{messages} <=> $a->{messages} }
        : sub { $b->{aligned_none} <=> $a->{aligned_none}
                    || $b->{messages} <=> $a->{messages} };
    my @sorted = sort $sort @$sources;

    my $total = scalar @sorted;

    # Summed before paging: a caller showing each source's share of the window
    # cannot derive the denominator from one page.
    my $messages = 0;
    $messages += $_->{messages} || 0 foreach @sorted;

    if ( $args{length} ) {
        my $start = $args{start} || 0;
        $start = 0 if $start < 0;
        @sorted = splice @sorted, $start, $args{length};
    }

    return {
        recordsTotal  => $total,
        messagesTotal => $messages,
        data          => \@sorted,
    };
}

# Ranks a source by whether it needs attention. Telling a misconfigured sender
# apart from an unauthenticated one needs the auth detail tables, which the
# list query does not join; get_source_detail makes that distinction.
sub _classify_source($source) {
    my $failing = $source->{aligned_none} || 0;
    my $total   = $source->{messages}     || 0;

    return 'aligned' if !$failing;
    return 'aligned' if $total && ( $failing / $total ) < $FAILING_TOLERANCE;

    # The largest single reason, not their sum: one record may carry several,
    # and each row already counts that record's whole volume.
    my $forwarded = 0;
    foreach my $reason ( @{ $source->{reasons} } ) {
        next if !_explains_forwarding($reason);
        $forwarded = $reason->{messages} if $reason->{messages} > $forwarded;
    }
    return 'forwarded' if $forwarded >= $failing * $FORWARDING_SHARE;

    return 'failing';
}

sub get_source_detail( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;
    croak "missing source_ip" if !defined $args{source_ip};

    my ( $where, $params ) = $self->_agg_where( \%args );

    my $records
        = $self->query( $self->grammar->select_source_detail_query($where), $params );
    my $dkim
        = $self->query( $self->grammar->select_source_dkim_query($where), $params );
    my $spf
        = $self->query( $self->grammar->select_source_spf_query($where), $params );

    _agg_numify($_) for $records, $dkim, $spf;

    my $failing = 0;
    $failing += $_->{messages}
        foreach grep { 'pass' ne ( $_->{dkim} // '' ) && 'pass' ne ( $_->{spf} // '' ) }
        @$records;

    my ( $fwhere, $fparams )
        = $self->_agg_where( { %args, failing_only => 1 } );
    my $failing_auth
        = @{ $self->query( $self->grammar->select_source_dkim_query($fwhere),
            $fparams ) }
        || @{ $self->query( $self->grammar->select_source_spf_query($fwhere),
            $fparams ) };

    my $bucket
        = !$failing      ? 'aligned'
        : $failing_auth  ? 'broken'
        :                  'unauthenticated';

    return {
        source_ip => $args{source_ip},
        bucket    => $bucket,
        records   => $records,
        dkim      => $dkim,
        spf       => $spf,
    };
}

sub get_report_domains( $self, @args ) {
    croak "invalid parameters" if @args % 2;
    my %args = @args;

    my ( $where, $params )
        = $self->_origin_filter( $args{reports} // 'received' );
    my $rows
        = $self->query( $self->grammar->select_report_domains_query($where),
        $params );

    return { data => _agg_numify($rows) };
}

sub grammar($self) {
    $self->db_connect();
    return $self->{grammar};
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Report::Store::SQL - store and retrieve reports from a SQL RDBMS

=head1 VERSION

version 2.20261230

=head1 DESCRIPTION

Uses ANSI SQL syntax, keeping the SQL as portable as possible.

DB engine specific features are to be avoided.

=head1 SYPNOSIS

Store and retrieve DMARC reports from SQL data store.

Tested with SQLite, MySQL and PostgreSQL.

=head1 UPGRADING

Databases created by Mail::DMARC 2.20260827 or earlier lack the RFC 9990
report fields (np, fo, testing, discovery_method) and the policy_test_mode
reason. F<share/mail_dmarc_rfc9990.*> adds them, one file per engine. Until
then, reports are stored without those fields and unknown reasons are stored
as I<other>.

Databases created before Mail::DMARC 2.2 also lack the indexes dmarc_httpd
needs, which F<share/mail_dmarc_indexes.*> adds.

On first connecting to an existing database, the store checks for both and
warns once per process with the command that applies each missing upgrade.

=head1 AUTHORS

=over 4

=item *

Matt Simerson <msimerson@cpan.org>

=item *

Davide Migliavacca <shari@cpan.org>

=item *

Marc Bradshaw <marc@marcbradshaw.net>

=back

=head1 COPYRIGHT AND LICENSE

This software is copyright (c) 2026 by Matt Simerson.

This is free software; you can redistribute it and/or modify it under
the same terms as the Perl 5 programming language system itself.

=cut
