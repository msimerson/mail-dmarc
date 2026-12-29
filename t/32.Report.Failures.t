use strict;
use warnings;

use Email::Sender::Transport::Test;
use File::Temp;
use IO::Uncompress::Gunzip;
use Test::Exception;
use Test::More;
use Test::File::ShareDir -share => { -dist => { 'Mail-DMARC' => 'share' } };
use XML::LibXML;

use lib 'lib', 't/lib';

my $dir;

BEGIN {
    $dir = File::Temp->newdir;
    open my $ini, '>', "$dir/mail-dmarc.ini" or die $!;
    print {$ini} <<"EO_INI";
[organization]
domain   = us.example
org_name = Us
email    = dmarc\@us.example

[report_store]
backend = SQL
dsn     = dbi:SQLite:dbname=$dir/reports.sqlite

[dns]
public_suffix_list = $dir/psl

[smtp]
hostname = mail.us.example
cc       = copy\@us.example

[imap]
server = imap.us.example
folder = INBOX
user   = u
pass   = p
EO_INI
    close $ini or die $!;
    $ENV{MAIL_DMARC_CONFIG_FILE} = "$dir/mail-dmarc.ini";
    system 'cp', 'share/public_suffix_list', "$dir/psl";
    chmod 0644, "$dir/psl";    # a packaged one is read only
}

# stands in for the optional module, recording how it is used
{

    package Net::IMAP::Simple;
    our ( %opts, @messages, @unseen );
    BEGIN { $INC{'Net/IMAP/Simple.pm'} = __FILE__ }
    sub new             { my $class = shift; my $server = shift; %opts = @_; return bless {}, $class }
    sub login           {1}
    sub select          {1}
    sub expunge_mailbox {1}
    sub search          { my @ids = ( 1 .. scalar @messages ); return @ids }
    sub seen            {0}
    sub get             { return $messages[ $_[1] - 1 ] }
    sub add_flags       {1}
    sub unsee           { push @unseen, $_[1]; return 1 }
    sub quit            {1}
}

{

    package Mail::DMARC::Test::Transport::Script;
    use Moo;
    with 'Email::Sender::Transport';
    has code => ( is => 'ro' );

    sub send_email {
        my ( $self, undef, $envelope ) = @_;
        return $self->code->( $envelope->{to}[0] ) || Email::Sender::Success->new;
    }
}

use Mail::DMARC::PurePerl;
use Mail::DMARC::Report::Aggregate;
use Mail::DMARC::Report::Receive;
use Mail::DMARC::Report::Sender;
use Mail::DMARC::Report::Send::SMTP;
use Mail::DMARC::Test::Resolver;

my $resolver = Mail::DMARC::Test::Resolver->new;
$resolver->zonefile_parse(
    join "\n",
    'one.com.           600 MX  10 mail.one.com.',
    '_dmarc.one.com.    600 TXT "v=DMARC1; p=none; rua=mailto:a@one.com,mailto:b@one.com"',
    'ten.com.           600 MX  10 mail.ten.com.',
    '_dmarc.ten.com.    600 TXT "v=DMARC1; p=none; rua=' . join( ',', map {"mailto:a$_\@ten.com"} 1 .. 10 ) . '"',
    'multi.com.         600 MX  10 mail.multi.com.',
    '_dmarc.multi.com.  600 TXT "v=DMARC1; p=none; rua=mailto:a@x.com,mailto:b@y.com,mailto:c@multi.com"',
    'multi.com._report._dmarc.x.com. 600 TXT "v=DMARC1; rua=mailto:z@x.com"',
    'multi.com._report._dmarc.y.com. 600 TXT "v=DMARC1"',
    ( map {"mx.com. 600 MX $_ mail$_.mx.com."} 1 .. 40 ),
    '',
);

sub backend { return Mail::DMARC::Report->new->store->backend }

sub queue {
    my ( $domain, @from ) = @_;
    my $dmarc = Mail::DMARC::PurePerl->new;
    $dmarc->set_resolver($resolver);
    $dmarc->set_fake_time( time - 2 * 86400 );
    foreach my $from ( @from ? @from : $domain ) {
        $dmarc->init;
        $dmarc->source_ip('192.0.2.1');
        $dmarc->envelope_to('us.example.com');
        $dmarc->header_from($from);
        $dmarc->dkim( [] );
        $dmarc->spf( [ { domain => 'other.net', scope => 'mfrom', result => 'pass' } ] );
        $dmarc->validate;
        $dmarc->save_aggregate;
    }
    $dmarc->set_fake_time(undef);
    return $dmarc;
}

sub send_with {
    my ( $code, %args ) = @_;
    my $sender = Mail::DMARC::Report::Sender->new( { delay => 0, %args } );
    my $transport = Mail::DMARC::Test::Transport::Script->new( code => $code );
    $sender->set_transports_method( sub { return ($transport) } );
    my $output = '';
    {
        local *STDOUT;
        open STDOUT, '>', \$output or die $!;
        $sender->{verbose} = 1;
        $sender->run;
    }
    return $output;
}

sub fail_with {
    my ($code) = @_;
    return sub { Email::Sender::Failure->throw( { message => "code $code", code => $code } ) };
}

sub queued { return scalar @{ backend()->get_report->{data} } }

subtest 'a report within the size limit is sent' => sub {
    queue('one.com');
    no warnings 'redefine';
    my $compressed = join '', map { chr( 128 + $_ % 128 ) } 1 .. 1000;
    local *Mail::DMARC::Report::compress = sub {$compressed};
    my @sizes;
    local *Mail::DMARC::Report::Sender::log_output = sub { push @sizes, ref $_[1] ? $_[1]{info} // () : () };
    my $uris = \&Mail::DMARC::Report::URI::parse;
    local *Mail::DMARC::Report::URI::parse = sub {
        my $list = $uris->(@_);
        $_->{max_bytes} = 1000 foreach @$list;
        return $list;
    };
    send_with( sub { return } );
    is_deeply( [ grep {/larger than/} @sizes ], [], 'its size is not counted twice' );
    is( queued(), 0, 'and it leaves the queue' );
};

subtest 'a temporary failure keeps the report for a later run' => sub {
    queue('one.com');
    my ($before) = @{ backend()->get_report->{data} };
    send_with( fail_with(451) );
    is( queued(), 1, 'kept' );
    my ($after) = @{ backend()->get_report->{data} };
    is( $after->{end}, $before->{end}, 'covering the same period' );

    my @to;
    send_with( sub { push @to, shift; return } );
    is_deeply( [ sort @to ], [qw/ a@one.com b@one.com copy@us.example /], 'then sent to all, once' );
    is( queued(), 0, 'and removed' );
};

subtest 'retries are limited' => sub {
    queue('one.com');
    my $runs = 0;
    my $copies = 0;
    while ( queued() && $runs < 20 ) {
        send_with( sub { $copies++ if $_[0] =~ /^copy/; return fail_with(451)->() } );
        $runs++;
    }
    is( $runs, 5, 'given up after 5 runs' );
    is( $copies, 1, 'the cc address is not sent a copy per attempt' );
};

subtest 'a permanent refusal removes the report without an error' => sub {
    queue('one.com');
    my $output = send_with( fail_with(550) );
    is( queued(), 0, 'removed' );
    unlike( $output, qr/no report|error sending/, 'without an error' );
};

subtest 'a refused login keeps the report' => sub {
    queue('one.com');
    send_with( fail_with(535) );
    is( queued(), 1, 'since it says nothing about the recipient' );
    backend()->delete_report( backend()->get_report->{data}[0]{rid} );
};

subtest 'a stalled MX lookup ends the attempt' => sub {
    no warnings 'redefine';
    local *Mail::DMARC::Base::get_resolver = sub { die "timeout\n" };
    throws_ok { Mail::DMARC::Report::Send::SMTP->new->get_domain_mx('one.com') } qr/\Atimeout\n\z/, 'at its time limit';
};

subtest 'a remote server cannot forge log lines' => sub {
    queue('one.com');
    my $output = send_with( sub {
        Email::Sender::Failure->throw( { message => "busy\ndeliver_to=x", code => 451 } ) } );
    unlike( $output, qr/^deliver_to=x/m, 'with a newline in its reply' );
    backend()->delete_report( backend()->get_report->{data}[0]{rid} );
};

subtest 'a report is compressed as UTF-8' => sub {
    my $xml        = "<a>M\x{fc}ller \x{20ac}</a>";
    my $compressed = Mail::DMARC::Report->new->compress( \$xml );
    IO::Uncompress::Gunzip::gunzip( \$compressed, \my $bytes );
    is( $bytes, "<a>M\xC3\xBCller \xE2\x82\xAC</a>", 'whatever its characters' );
};

subtest 'each recipient has its own time limit' => sub {
    queue('one.com');
    my $sent = 0;
    my $started = time;
    send_with( sub { select undef, undef, undef, 4 if $_[0] ne 'copy@us.example'; $sent++; return },
        timeout => 1 );
    cmp_ok( time - $started, '<', 7, 'neither slow recipient stalls the run' );
    is( queued(), 1, 'the report is kept' );
    backend()->delete_report( backend()->get_report->{data}[0]{rid} );
    is( alarm(0), 0, 'no alarm is left running' );
};

subtest 'each report has a time limit' => sub {
    queue('ten.com');
    my $started = time;
    send_with( sub { select undef, undef, undef, 4; return }, timeout => 1 );
    cmp_ok( time - $started, '<', 5, 'however many recipients stall' );
    is( queued(), 1, 'and is kept' );
    backend()->delete_report( backend()->get_report->{data}[0]{rid} );
};

subtest 'MX hosts are limited' => sub {
    my $smtp = Mail::DMARC::Report::Send::SMTP->new;
    $smtp->set_resolver($resolver);
    my @hosts = $smtp->get_smtp_hosts('a@mx.com');
    cmp_ok( scalar @hosts, '<=', 11, 'to 10 and the domain' );
    is( $hosts[0], 'mail1.mx.com', 'the most preferred first' );
};

subtest 'a rua override replaces only its own destination' => sub {
    my $dmarc = queue('multi.com');
    is( $dmarc->result->published->rua, 'mailto:z@x.com,mailto:b@y.com,mailto:c@multi.com', 'others stay' );
    backend()->delete_report( backend()->get_report->{data}[0]{rid} );
};

subtest 'each From domain has its own record' => sub {
    queue( 'one.com', 'a.one.com', 'a.one.com', 'b.one.com' );
    my $todo = backend()->retrieve_todo;
    my %count = map { $_->identifiers->header_from => $_->row->count } @{ $todo->[0]->record };
    is_deeply( \%count, { 'a.one.com' => 2, 'b.one.com' => 1 }, 'with its own count' );
    backend()->delete_report( backend()->get_report->{data}[0]{rid} );
};

subtest 'report XML is always well formed' => sub {
    my $agg = Mail::DMARC::Report::Aggregate->new;
    $agg->metadata->org_name("A & B\x01");
    $agg->metadata->begin(1);
    $agg->metadata->end(2);
    my $policy = Mail::DMARC::Policy->new('v=DMARC1; p=none');
    $policy->domain('a&b.com</domain><p>reject</p>');
    $agg->policy_published($policy);
    my $dom = eval { XML::LibXML->load_xml( string => $agg->as_xml ) };
    ok( $dom, 'parses' ) or return diag $@;
    my $xpath = XML::LibXML::XPathContext->new($dom);
    $xpath->registerNs( d => 'urn:ietf:params:xml:ns:dmarc-2.0' );
    is( $xpath->findvalue('//d:policy_published/d:domain'), 'a&b.com</domain><p>reject</p>', 'domain' );
    is( $xpath->findvalue('//d:org_name'), 'A & B', 'control characters are dropped' );
};

subtest 'IMAP' => sub {
    plan( skip_all => 'IO::Socket::SSL not available' ) if !eval { require IO::Socket::SSL; 1 };
    my $recv = Mail::DMARC::Report::Receive->new;
    my $quiet = sub {
        my ($code) = @_;
        local *STDOUT;
        open STDOUT, '>', \my $out or die $!;
        local $SIG{__WARN__} = sub { };
        return eval { $code->(); 1 };
    };
    $quiet->( sub { $recv->from_imap } );
    my %ssl = @{ $Net::IMAP::Simple::opts{ssl_options} // [] };
    is( $ssl{SSL_verify_mode}, 1, 'the certificate is checked' );
    is( $ssl{SSL_verifycn_name}, 'imap.us.example', 'against the server name' );

    $recv->config->{imap}{SSL_verify_mode} = '';
    $quiet->( sub { $recv->from_imap } );
    %ssl = @{ $Net::IMAP::Simple::opts{ssl_options} // [] };
    is( $ssl{SSL_verify_mode}, 1, 'also when SSL_verify_mode is blank' );

    $recv->config->{imap}{SSL_verify_mode} = 0;
    $quiet->( sub { $recv->from_imap } );
    %ssl = @{ $Net::IMAP::Simple::opts{ssl_options} // [] };
    is( $ssl{SSL_verify_mode}, 0, 'unless SSL_verify_mode is 0' );

    my $report = <<'EO_MAIL';
Subject: Report Domain: a.com Submitter: b.com Report-ID: <1>
MIME-Version: 1.0
Content-Type: application/xml; name="b.com!a.com!1!2.xml"
Content-Disposition: attachment; filename="b.com!a.com!1!2.xml"

<feedback><report_metadata><org_name>B</org_name><email>x@b.com</email><report_id>1</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>a.com</domain><p>none</p></policy_published><record><row><source_ip>192.0.2.1</source_ip><count>1</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row><identifiers><header_from>a.com</header_from></identifiers><auth_results/></record></feedback>
EO_MAIL
    @Net::IMAP::Simple::messages = ( $report =~ s/<feedback>.*/garbage/sr, $report, $report );
    {
        my $store = $recv->report->store->backend;
        local $store->config->{report_store}{dsn} = 'dbi:SQLite:dbname=/nonexistent/x/y.sqlite';
        local $store->{dbix};
        delete $store->{dbix};
        ok( !$quiet->( sub { $recv->from_imap } ), 'a store that is down stops the run' );
        is_deeply( \@Net::IMAP::Simple::unseen, [2], 'its report is left for the next run, garbage is not' );
        delete $store->{dbix};
    }
    @Net::IMAP::Simple::unseen = ();
    ok( $quiet->( sub { $recv->from_imap } ), 'which succeeds' );
    is( queued(), 1, 'and stores it' );
    is_deeply( \@Net::IMAP::Simple::unseen, [], 'leaving nothing unread' );

    my $too_many_parts = "Subject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"
        . "--b\n\nx\n" x 150 . "--b--\n";
    @Net::IMAP::Simple::messages = ( $too_many_parts, $report =~ s/\ASubject.*\n//r );
    ok( $quiet->( sub { $recv->from_imap } ), 'a message that cannot be read does not stop the run' );
    is_deeply( \@Net::IMAP::Simple::unseen, [], 'or come up again in the next' );

    ( my $second = $report ) =~ s{<report_id>1<}{<report_id>2<};
    $second =~ s{Report-ID: <1>}{Report-ID: <2>};
    $second =~ s{<auth_results/>}{<auth_results><spf><domain>a.com</domain><scope>helo</scope></spf></auth_results>};
    @Net::IMAP::Simple::messages = ($second);
    backend()->dbix->dbh->sqlite_busy_timeout(100);
    $recv->report->store->backend->dbix->dbh->sqlite_busy_timeout(100);
    my $other = DBI->connect( "dbi:SQLite:dbname=$dir/reports.sqlite", '', '', { RaiseError => 1 } );
    $other->do('BEGIN EXCLUSIVE');
    ok( !$quiet->( sub { $recv->from_imap } ), 'a report that a locked store refuses fails the run' );
    is_deeply( \@Net::IMAP::Simple::unseen, [1], 'leaving its report for the next run' );
    $other->do('ROLLBACK');
    ok( $quiet->( sub { $recv->from_imap } ), 'which succeeds' );
    is( queued(), 2, 'and stores a report with an SPF element that has no result' );

    my $anonymous = $report =~ s{<report_id>1</report_id>}{}r =~ s{\ASubject.*\n}{}r =~ s{(<header_from>)(a\.com)}{$1\n  $2 }r;
    foreach ( 1, 2 ) {
        my $mbox = "From x\n$anonymous\n";
        open my $fh, '<', \$mbox or die $!;
        $quiet->( sub { $recv->_receive_mbox($fh) } );
        is( queued(), 3, "a report without an ID, read $_ times, is stored once" );
    }
    my ($newest) = sort { $b->{rid} <=> $a->{rid} } @{ backend()->get_report->{data} };
    my $stored = backend()->query(
        'SELECT d.domain FROM report_record rr JOIN domain d ON d.id=rr.header_from_did WHERE rr.report_id=?', [ $newest->{rid} ] );
    is_deeply( $stored, [ { domain => 'a.com' } ], 'and space around its values is dropped' );
    backend()->delete_report( $newest->{rid} );

    my @more = map { ( my $r = $report ) =~ s{<report_id>1<}{<report_id>$_<}; $r =~ s{Report-ID: <1>}{Report-ID: <$_>}r } 3 .. 5;
    my $save = \&Mail::DMARC::Report::Store::SQL::save_aggregate;
    no warnings 'redefine';
    local *Mail::DMARC::Report::Store::SQL::save_aggregate = sub {
        die "any database error\n" if $_[1]->metadata->uuid eq '4';
        return $save->(@_);
    };
    @Net::IMAP::Simple::messages = @more;
    @Net::IMAP::Simple::unseen   = ();
    ok( !$quiet->( sub { $recv->from_imap } ), 'a report that is not stored fails the run' );
    is_deeply( \@Net::IMAP::Simple::unseen, [2], 'only its message is left unread' );
    is( queued(), 4, 'and the messages after it are read' );

    my $mbox = join '', map {"From x\n$_\n"} $too_many_parts, $more[1], $report =~ s{Report-ID: <1>}{Report-ID: <6>}r;
    open my $fh, '<', \$mbox or die $!;
    ok( !$quiet->( sub { $recv->_receive_mbox($fh) } ), 'an mbox import tells of it too' );
    is( queued(), 5, 'after reading the messages that follow it and a broken one' );
};

subtest 'the report list is bounded' => sub {
    plan( skip_all => 'JSON or Net::Server::HTTP not available' ) if !eval { require Mail::DMARC::HTTP; 1 };
    my %got;
    no warnings 'redefine';
    local *Mail::DMARC::Report::Store::SQL::get_report = sub { my $self = shift; %got = @_; return {} };
    local $Mail::DMARC::HTTP::report = Mail::DMARC::Report->new;
    my $request = sub {
        local *STDOUT;
        open STDOUT, '>', \my $out or die $!;
        Mail::DMARC::HTTP::report_json_report( {@_} );
        return $out;
    };
    $request->( summary => 1 );
    is_deeply( \%got, { summary => 1, length => 1000, sort_col => 'r.id', sort_dir => 'desc' },
        'to the newest, without a length' );
    $request->( length => 1_000_000, start => -5, junk => 1, 'fd.domain' => 'a.com' );
    is_deeply( \%got, { length => 1000, start => 0, 'fd.domain' => 'a.com', sort_col => 'r.id', sort_dir => 'desc' }, 'or with a large one' );
    foreach ( [ sort_col => 'r.id' ], [ sort_col => 'x', sort_dir => 'asc' ], [ sort_dir => 'DESC' ] ) {
        $request->(@$_);
        is_deeply( [ @got{qw/ sort_col sort_dir /} ], [qw/ r.id desc /], "newest first with @$_" );
    }
    $request->( length => 50, start => 100, sort_col => 'r.id', sort_dir => 'desc' );
    is_deeply( \%got, { length => 50, start => 100, sort_col => 'r.id', sort_dir => 'desc' }, 'paging works' );

    local *Mail::DMARC::Report::Store::SQL::get_report = sub { die "store is down\nforged\n" };
    my $warning = '';
    local $SIG{__WARN__} = sub { $warning .= shift };
    my $response = eval { $request->() } // '';
    like( $response, qr/"err":"report store unavailable"/, 'an error is returned as JSON' );
    unlike( $response, qr/store is down/, 'without its details' );
    like( $warning, qr/store is down/, 'which are logged' );
    unlike( $warning, qr/^forged/m, 'on one line' );

    open my $fh, '>', \my $out or die $!;
    { local *STDOUT = $fh; Mail::DMARC::HTTP::report_json_rr( { rid => "1\nx" } ); }
    like( $out, qr/"err":"invalid report ID"/, 'a report ID is a number' );
};

subtest 'only a real suffix list is installed' => sub {
    my $good = do { local ( @ARGV, $/ ) = "$dir/psl"; <> };
    my ( $content, %http );
    no warnings 'redefine';
    local *HTTP::Tiny::new    = sub { my $class = shift; %http = @_; return bless {}, $class };
    local *HTTP::Tiny::mirror = sub {
        my ( undef, undef, $file ) = @_;
        open my $fh, '>', $file or die $!;
        print {$fh} $content;
        close $fh;
        return { success => 1, status => 200, content => '' };
    };
    my $dmarc  = Mail::DMARC::PurePerl->new;
    my $update = sub {
        local *STDOUT;
        open STDOUT, '>', \my $out or die $!;
        return eval { $dmarc->update_psl_file; 1 };
    };
    my $current = sub { local ( @ARGV, $/ ) = "$dir/psl"; return <> };

    foreach ( $good =~ s/\n/\r\n/gr, '', '<html>Sign in</html>', "// ===BEGIN ICANN DOMAINS===\ncom\n" ) {
        $content = $_;
        ok( !$update->(), 'refused: ' . substr $content, 0, 10 );
        ok( $current->() eq $good, 'and the list is unchanged' );
    }
    ok( $http{verify_SSL}, 'the certificate is checked' );
    $content = "// new\n$good";
    ok( $update->(), 'a full list is accepted' );
    ok( $current->() eq $content, 'and installed' );
    is_deeply( [ glob "$dir/psl?*" ], [], 'no temporary file is left' );
};

done_testing();
