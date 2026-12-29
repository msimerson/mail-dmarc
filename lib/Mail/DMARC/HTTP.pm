package Mail::DMARC::HTTP;
our $VERSION = '2.20261229';
use strict;
use warnings;
use feature 'signatures';
use feature 'try';
no warnings 'experimental::try';    ## no critic (ProhibitNoWarnings)

use parent 'Net::Server::HTTP';

use File::ShareDir;
use IO::Uncompress::Gunzip;
use JSON -convert_blessed_universally;
use URI;

our $report;
use Mail::DMARC::PurePerl;

my %mimes = (
    css  => 'text/css',
    html => 'text/html',
    js   => 'application/javascript',
    json => 'application/json',
);

sub new($class) {
    return bless {}, $class;
}

sub dmarc_httpd( $self, $http_report ) {
    $report = $http_report;

    my $port   = $report->config->{http}{port} || 8080;
    my $ports  = $report->config->{https}{port};
    my $sslkey = $report->config->{https}{ssl_key};
    my $sslcrt = $report->config->{https}{ssl_crt};

    warn_unusable_post_max();

    Net::Server::HTTP->run(
        app  => sub {&dmarc_dispatch},
        port => [ $port, ( ( $ports && $sslkey && $sslcrt ) ? "$ports/ssl" : () ) ],
        ipv  => '*',    # IPv6 if available
        ( $sslkey ? ( SSL_key_file  => $sslkey ) : () ),
        ( $sslcrt ? ( SSL_cert_file => $sslcrt ) : () ),
        log_file        => 'Sys::Syslog',
        syslog_ident    => 'mail_dmarc',
        syslog_facility => 'MAIL',
    );
    return;
}

sub dmarc_dispatch($self) {
    my $path = $self->{request_info}{request_path};
    if ($path) {
        Mail::DMARC::Base->warn_line("path: $path");

        # Parse QUERY_STRING once here via URI (not CGI->new->Vars) to avoid
        # CGI.pm state issues in persistent Net::Server::HTTP processes.
        my %vars
            = URI->new( 'http://x/?' . ( $ENV{QUERY_STRING} // '' ) )->query_form;
        return report_json_report( \%vars ) if $path eq '/dmarc/json/report';
        return report_json_rr( \%vars )     if $path eq '/dmarc/json/row';
        return report_json_domains( \%vars ) if $path eq '/dmarc/json/domains';
        return serve_validator()            if $path eq '/dmarc/json/validate';

        my %agg = (
            '/dmarc/json/summary'    => 'get_summary',
            '/dmarc/json/timeseries' => 'get_timeseries',
            '/dmarc/json/sources'    => 'get_sources',
            '/dmarc/json/source'     => 'get_source_detail',
        );
        return report_json_agg( $agg{$path}, \%vars ) if $agg{$path};
        return serve_file($path)            if $path =~ /\.(?:js|css|html|gz)$/x;
    }

    return serve_file('/dmarc/index.html');
}

sub serve_pretty_error( $error = undef ) {
    $error ||= 'Sorry, that operation is not supported.';
    return print <<"EO_ERROR"
Content-Type: text/html

<p>$error</p>

EO_ERROR
        ;
}

sub return_json_error($err) {

    #warn $err;
    print JSON->new->utf8->encode( { err => $err } );    # to HTTP client
    print "\n";
    return $err;                                         # to caller
}

my $POST_MAX_DEFAULT = 10 * 1024 * 1024;
my $BYTE_COUNT       = qr/^[1-9][0-9]*$/;

# 0 is not a way to lift the cap; say so rather than quietly using the default
sub warn_unusable_post_max() {
    my $max = $report->config->{http}{post_max};
    return if !defined $max || $max eq '' || $max =~ $BYTE_COUNT;
    Mail::DMARC::Base->warn_line( "post_max '$max' is not a byte count; using " . post_max() );
    return;
}

sub post_max() {
    my $max = $report ? $report->config->{http}{post_max} : undef;
    return defined $max && $max =~ $BYTE_COUNT ? $max : $POST_MAX_DEFAULT;
}

# The client is still sending when we refuse an oversized body. Closing with
# its bytes unread makes the kernel answer RST, which discards the error we
# just queued, so read them off the wire and drop them. Only up to post_max
# again: past that the caller is not worth the bandwidth and gets the reset.
sub discard_post_body($len) {
    my $max = post_max();
    return if $len > 2 * $max;

    my $seen = 0;
    while ( $seen < $len ) {
        my $want = $len - $seen;
        my $got = read STDIN, my $chunk, $want < 65536 ? $want : 65536;
        last if !$got;
        $seen += $got;
    }
    return;
}

# '' when there is no body, undef when it is larger than post_max
sub read_post_body() {
    my ($len) = ( $ENV{CONTENT_LENGTH} // '' ) =~ /^([0-9]+)$/ or return '';
    if ( $len > post_max() ) {
        discard_post_body($len);
        return;
    }

    # a short read would truncate the JSON and leave the rest of the body to be
    # parsed as the next request on a keep-alive connection
    my $body = '';
    while ( length $body < $len ) {
        my $got = read STDIN, my $chunk, $len - length $body;
        last if !$got;
        $body .= $chunk;
    }
    return $body;
}

my @VALIDATOR_FIELDS = qw/ source_ip envelope_to envelope_from header_from
    header_from_raw dkim spf /;

sub serve_validator( $post = undef, $resolver = undef ) {
    my $too_large;
    if ( !defined $post ) {    # passed in for testing
        $post      = read_post_body();
        $too_large = !defined $post;
    }
    my $json = JSON->new->utf8;

    print "Content-Type: application/json\n\n";

    if ($too_large) {
        return return_json_error(
            'POST data larger than post_max of ' . post_max() . ' bytes' );
    }
    if ( !$post ) { return return_json_error("missing POST data"); }

    my ( $input, $dmpp, $res );
    try {
        $input = $json->decode($post);
    }
    catch ($error) {
        return return_json_error($error);
    }

    if ( 'HASH' ne ref $input ) {
        return return_json_error("invalid request $post");
    }

    try {
        $dmpp = Mail::DMARC::PurePerl->new( map { $_ => $input->{$_} }
                grep { exists $input->{$_} } @VALIDATOR_FIELDS );
    }
    catch ($error) {
        return return_json_error($error);
    }

    $dmpp->set_resolver($resolver) if $resolver;

    try {
        $res = $dmpp->validate();
    }
    catch ($error) {
        return return_json_error($error);
    }

    my $return = $json->allow_blessed->convert_blessed->encode($res);
    print "$return\n";
    return $return;
}

# The viewer's assets are a known set of plain names, so each path segment is
# matched against what is allowed rather than checked for what is not. A
# blacklist of traversal sequences has to anticipate every encoding that
# survives the request parser; requiring a leading alphanumeric rejects '.',
# '..' and dotfiles outright, and leaves no way to name a directory above the
# share directory.
my $SAFE_SEGMENT = qr/\A[A-Za-z0-9][A-Za-z0-9._-]*\z/x;

sub serve_file($path) {
    my @bits = split /\//, $path;
    shift @bits;
    return serve_pretty_error("file not found")
        if ( !$bits[0] || 'dmarc' ne $bits[0] );
    shift @bits;

    return serve_pretty_error("no such file") if !@bits;
    foreach my $bit (@bits) {
        return serve_pretty_error("no such file") if $bit !~ $SAFE_SEGMENT;
    }

    $path = join '/', @bits;
    my $file = $bits[-1];

    my ($extension) = ( split /\./, $file )[-1];
    return serve_pretty_error("$extension not recognized") if !$mimes{$extension};

    my $dir = "share/html";    # distribution dir
    if ( !-d $dir ) {
        $dir = File::ShareDir::dist_dir('Mail-DMARC');    # installed loc.
        $dir .= "/html";
    }
    return serve_pretty_error("no such path") if !$dir;
    return serve_gzip("$dir/$path.gz")        if -f "$dir/$path.gz";
    return serve_pretty_error("no such file") if !-f "$dir/$path";

    open my $FH, '<', "$dir/$path"
        or return serve_pretty_error("unable to read $dir/$path: $!");
    print "Content-Type: $mimes{$extension}\n\n";
    print <$FH>;
    close $FH;
    return 1;
}

sub serve_gzip($file) {
    open my $FH, '<', "$file"
        or return serve_pretty_error("unable to read $file: $!");
    my $contents = do { local $/; <$FH> };    ## no critic (Local)
    close $FH;

    my $decomp = substr( $file, 0, -3 );             # remove .gz suffix
    my ($extension) = ( split /\./, $decomp )[-1];

    # browser accepts gz encoding, serve compressed
    if ( grep {/gzip/} $ENV{HTTP_ACCEPT_ENCODING} ) {
        my $length = length $contents;
        return print <<"EO_GZ"
Content-Length: $length
Content-Type: $mimes{$extension}
Content-Encoding: gzip

$contents
EO_GZ
            ;
    }

    # browser doesn't support gzip, decompress and serve
    my $out;
    IO::Uncompress::Gunzip::gunzip( \$contents => \$out )
        or return serve_pretty_error("unable to decompress");
    my $length = length $out;

    return print <<"EO_UNGZ"
Content-Length: $length
Content-Type: $mimes{$extension}

$out
EO_UNGZ
        ;
}

my @AGG_INT_PARAMS = qw/ since until start length /;
my @AGG_STR_PARAMS = qw/ from_domain author source_ip sort_col /;

# Which reports to count: those others sent us about our domains, those this
# host is preparing to send about other people's, or both.
my %AGG_REPORT_KINDS = map { $_ => 1 } qw/ received outgoing all /;

my $AGG_DEFAULT_DAYS = 30;

sub agg_params($vars) {
    my %args;

    foreach my $param (@AGG_INT_PARAMS) {
        next if !defined $vars->{$param};
        next if $vars->{$param} !~ /\A-?[0-9]{1,12}\z/x;
        $args{$param} = 0 + $vars->{$param};
    }

    foreach my $param (@AGG_STR_PARAMS) {
        next if !defined $vars->{$param} || '' eq $vars->{$param};
        next if length $vars->{$param} > 253;
        $args{$param} = $vars->{$param};
    }

    $args{reports} = $vars->{reports}
        if defined $vars->{reports} && $AGG_REPORT_KINDS{ $vars->{reports} };

    # Without a default window an unparameterized request would aggregate the
    # entire report history.
    $args{until} //= time;
    $args{since} //= $args{until} - ( $AGG_DEFAULT_DAYS * 86400 );

    return %args;
}

sub serve_json($data) {
    print "Content-Type: application/json\n\n";
    print encode_json $data;
    return;
}

sub report_json_agg( $method, $vars ) {
    my $backend = $report->store->backend;
    if ( !$backend->can($method) ) {
        print "Content-Type: application/json\n\n";
        return return_json_error("report store does not support $method");
    }

    return serve_store_json( sub ($store) { $store->$method( agg_params($vars) ) } );
}

sub report_json_domains($vars) {
    my @args;
    push @args, reports => $vars->{reports}
        if defined $vars->{reports} && $AGG_REPORT_KINDS{ $vars->{reports} };
    return serve_store_json( sub ($store) { $store->get_report_domains(@args) } );
}

my $MAX_REPORTS     = 1000;
my $MAX_REPORT_ROWS = 5000;

my @REPORT_INT_PARAMS = qw/ since until start length summary /;
my @REPORT_STR_PARAMS = qw/ search_domain search_author sort_col sort_dir
    r.id a.org_name fd.domain r.begin r.end /;

my %IS_SORT_COL = map { $_ => 1 } qw/ r.id a.org_name fd.domain r.begin r.end /;

sub report_params($vars) {
    my %args;
    foreach my $param (@REPORT_INT_PARAMS) {
        next if ( $vars->{$param} // '' ) !~ /\A-?[0-9]{1,12}\z/x;
        $args{$param} = 0 + $vars->{$param};
    }
    foreach my $param (@REPORT_STR_PARAMS) {
        next if !defined $vars->{$param} || length $vars->{$param} > 253;
        $args{$param} = $vars->{$param};
    }
    $args{reports} = $vars->{reports}
        if defined $vars->{reports} && $AGG_REPORT_KINDS{ $vars->{reports} };

    $args{start} = 0 if defined $args{start} && $args{start} < 0;
    $args{length} = $MAX_REPORTS
        if !$args{length} || $args{length} < 0 || $args{length} > $MAX_REPORTS;
    @args{qw/ sort_col sort_dir /} = qw/ r.id desc / if !$IS_SORT_COL{ $args{sort_col} // '' };
    $args{sort_dir} = 'asc' eq lc( $args{sort_dir} // '' ) ? 'asc' : 'desc';
    return %args;
}

sub serve_store_json($get) {
    my $data;
    try {
        $data = $get->( $report->store->backend );
    }
    catch ($error) {
        print "Content-Type: application/json\n\n";

        # a database error can hold its DSN, user and paths
        my ($bad_request) = $error =~ /\A((?:missing|invalid)[ ][\w ]+)/;
        $report->warn_line("report store: $error") if !$bad_request;
        return return_json_error( $bad_request // 'report store unavailable' );
    }
    return serve_json($data);
}

sub report_json_report($vars) {
    return serve_store_json( sub ($store) { $store->get_report( report_params($vars) ) } );
}

sub report_json_rr($vars) {
    return serve_store_json(
        sub ($store) {
            die "invalid report ID\n" if ( $vars->{rid} // '' ) !~ /\A[0-9]{1,18}\z/;    ## no critic (Carp)
            $store->get_rr( rid => $vars->{rid}, limit => $MAX_REPORT_ROWS );
        }
    );
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::HTTP - view stored reports via HTTP

=head1 VERSION

version 2.20261229

=head1 SYNOPSIS

See the POD docs / man page for L<dmarc_httpd>.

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
