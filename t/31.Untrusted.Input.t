use strict;
use warnings;

use File::Temp;
use File::Find;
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
public_suffix_list = share/public_suffix_list

[smtp]
hostname = mail.us.example
EO_INI
    close $ini or die $!;
    $ENV{MAIL_DMARC_CONFIG_FILE} = "$dir/mail-dmarc.ini";
}

use Mail::DMARC::PurePerl;
use Mail::DMARC::Report::Aggregate::Record;
use Mail::DMARC::Report::Receive;
use Mail::DMARC::Report::Sender;
use Mail::DMARC::Report::URI;
use Mail::DMARC::Test::Resolver;

{

    package CountingResolver;
    our @ISA     = 'Mail::DMARC::Test::Resolver';
    our $queries = 0;
    sub send {
        my $self = shift;
        $queries++;
        return if length $_[0] > 253;    # as real DNS
        return $self->SUPER::send(@_);
    }
}

my $deep     = 'a.b.c.d.e.f';
my @ext      = map {"$deep.ext$_.com"} 0 .. 9;
my $resolver = CountingResolver->new;
$resolver->zonefile_parse(
    join "\n",
    'evil.com.          600 MX  10 mail.evil.com.',
    '_dmarc.evil.com.   600 TXT "v=DMARC1;p=none;domain=victim.com;uri=x;rua=mailto:a@evil.com"',
    'victim.com._report._dmarc.evil.com. 600 TXT "v=DMARC1"',
    'bank.com.          600 MX  10 mail.bank.com.',
    '_dmarc.bank.com.   600 TXT "v=DMARC1; p=reject"',
    'third.com.         600 MX  10 mail.third.com.',
    ( map {"_dmarc.a$_.com. 600 TXT \"v=DMARC1; p=none\""} 1 .. 5 ),
    '_dmarc.vip.com.    600 TXT "v=DMARC1; p=reject; sp=none; rua=mailto:d@agg.net"',
    'vip.com._report._dmarc.agg.net. 600 TXT "v=DMARC1"',
    '_dmarc.0evil.com.  600 TXT "v=DMARC1; p=none; rua=' . join( ',', map {"mailto:a\@a$_.b.c.d.e.f.0evil.com"} 0 .. 9 ) . '"',
    '_dmarc.xn--collegi-xma.cat. 600 TXT "v=DMARC1; p=reject"',
    '_dmarc.legi.cat. 600 TXT "v=DMARC1; p=reject"',
    '_dmarc.sub.corp.com. 600 TXT "v=DMARC1; p=reject"',
    '_dmarc.sub.bank.com. 600 TXT "v=DMARC1; p=none; psd=n"',
    '_dmarc.third.com.  600 TXT "v=DMARC1; p=none; rua=mailto:d@third.com"',
    'many.com.          600 MX  10 mail.many.com.',
    '_dmarc.many.com.   600 TXT "v=DMARC1; p=reject; rua='
        . join( ',', map {"mailto:a\@$_"} @ext ) . '"',
    ( map {"many.com._report._dmarc.$_. 600 TXT \"v=DMARC1\""} @ext ),
    '',
);

sub message {
    my %args  = @_;
    my $dmarc = Mail::DMARC::PurePerl->new;
    $dmarc->init;    # as when one object serves many messages
    $dmarc->set_resolver($resolver);
    $dmarc->source_ip('192.0.2.1');
    $dmarc->envelope_to('us.example.com');
    $dmarc->header_from_raw( $args{from} );
    $dmarc->dkim( $args{dkim} // [] );
    $dmarc->spf( $args{spf}
            // [ { domain => 'other.net', scope => 'mfrom', result => 'pass' } ] );
    return $dmarc;
}

subtest 'a DMARC record cannot set internal policy fields' => sub {
    my $dmarc = message( from => 'a@evil.com' );
    is( $dmarc->validate->published->domain, 'evil.com', 'domain= does not rename the policy' );

    my $policy = $dmarc->policy->parse(
        'v=DMARC1; p=none; domain=x.com; uri=x; discoverymethod=x; unknown=x');
    is_deeply( {%$policy}, { v => 'DMARC1', p => 'none' }, 'only DMARC tags are kept' );
};

subtest 'malformed From headers do not evade p=reject' => sub {
    foreach my $from (
        'ceo@bank.com',
        'Team: ceo@bank.com;',
        'Team: ceo@bank.com, x@other.net;',
        'ceo@bank.com (x',
        '"x ceo@bank.com <a@other.net>',
        'ceo@bank.com foo',
        'ceo@bank.com!',
        'ceo@bank.com <>',
        'x <a@other.net> <ceo@bank.com>',
        'x <a@other.net> ceo@bank.com',
        'ceo@a_b.bank.com',
        ( map {"ceo\@bank.com$_"} '..', '-', '_', "\xC2\xA0", "\xE2\x80\x8B", "\x{200B}", "\xE2\x80\xA6" ),
        "ceo\@bank\xE3\x80\x82com",
        "ceo\xEF\xBC\xA0bank.com",
        "ceo\@b\xC2\xADank.com",
        'ceo@bank..com',
        "ceo\@bank.com\xCA\xBC",
        "ceo\@bank.com\xE2\x80, a\@other.net",
        'a@other.net, =?unknown-8bit?q?ceo=40bank.com?=',
        'a@other.net, =?x-unknown*en?b?Y2VvQGJhbmsuY29t?=',
        "ceo\@\xE2\xA0\x80bank.com",
        "ceo\@\xE2\x80\x9Cbank.com\xE2\x80\x9D",
        'ceo@!bank.com',
        'ceo@<bank.com>',
        'ceo@[bank.com]',
        'ceo@bank.com@other.net',
        '=?utf-8?q?ceo=40bank.com?=',
        'a@other.net, =?utf-8?b?Y2VvQGJhbmsuY29t?=',
        'ceo@=?utf-8?q?bank.com?=',
        '=?utf-8?q?ceo=40ba?= =?utf-8?q?nk.com?=',
        'ceo@x-.bank.com',
        'ceo@' . ( 'x' x 64 ) . '.bank.com',
        'ceo@' . ( 'x.' x 200 ) . 'bank.com',
        'ceo@' . ( 'x.' x 121 ) . 'bank.com',
        "ceo\@bank.com\xE2\x80\x9D",
        "ceo\@bank.com\xF0\x9F\x94\x92, x\@other.net",
        "ceo\@bank.com\xE3\x80\x81 x\@other.net",
        "\xE9 <a\@other.net>, ceo\@bank.com\xE2\x80\x8B",
        'ceo@bank . com',
        'ceo@bank (x) . com',
        'ceo@bank(x).com foo',
        '"ceo@bank.com"',
        'x <"ceo@bank.com">',
        'x <"ceo@bank.com"> <a@other.net>',
        '"ceo@bank.com", a@other.net',
        '"ceo@bank.com"foo',
        'ceo@"bank.com"',
        'ceo@bank."com"',
        'ceo@bank\.com',
        '(ceo@bank.com)',
        join( ',', 'ceo@bank.com', map {"a\@$_.com"} 1 .. 9 ),
        )
    {
        is( message( from => "From: $from" )->validate->disposition, 'reject', $from );
    }

    my $dkim = [ { domain => 'other.net', selector => 's', result => 'pass' } ];
    foreach my $from (
        'Team: x@other.net <ceo@bank.com>',
        ':x@other.net <ceo@bank.com>',
        'Team: x@other.net; <ceo@bank.com>',
        ':x@other.net ceo@bank.com',
        'ceo@bank.com .other.net',
        'ceo@bank.com (x) .other.net',
        "ceo\@bank.com\r\n .other.net",
        '=?utf-8?q?ceo=40bank.com=00?=@other.net',
        '=?utf-8?b?Y2VvQGJhbmsuY29t?=@other.net',
        '"ceo@bank.com"@other.net',
        'ceo@bank.com .other.net (@bank.com.other.net)',
        '"@bank.com.other.net" <ceo@bank.com .other.net>',
        '"<ceo@bank.com.other.net> (" <ceo@bank.com .other.net> (x)',
        'a@bank.com.other.net, ceo@bank.com .other.net',
        'ceo@bank.com(@bank.com.other.net).other.net',
        "ceo\xEF\xBC\xA0bank.com\@other.net",
        '=?utf-8?q?ceo=EF=BC=A0bank.com?=@other.net',
        '=?utf-16?b?YwBlAG8AQABiAGEAbgBrAC4AYwBvAG0A?=@other.net',
        '=?utf-16?b?YwBlAG8AQABiAGEAbgBrAC4AYwBvAG0A?=, <a@other.net>',
        '"ceo@bank.com, x <x@other.net>',
        '=?gb18030?q?ceo=40ba=81=36=A4=37nk.com?=, <a@other.net>',
        '=?csgb2312?q?ceo=40bank=A3=AEcom?=, <a@other.net>',
        '=?csiso2022jp?b?Y2VvQGJhGyhCbmsuY29t?=, <a@other.net>',
        '=?utf-7?q?ceo+AEA-bank.com?=@other.net',
        '=?gb18030?b?Y2VvQGJhbmujrmNvbQ==?=, a@other.net',
        '=?utf-8?q?ceo=40ba=E2=80?= =?utf-8?q?=8Bnk.com?=, <a@other.net>',
        '=?utf-8?b?Y2VvQGJh4oA=?= =?utf-8?b?i25rLmNvbQ==?=@other.net',
        '=?utf-8?q?ceo=40ba?= =?iso-8859-1?q?nk.com?=, <a@other.net>',
        '"ceo@bank.com", x <x@other.net>',
        '"( " ceo@bank.com, ")" <x@other.net>',
        '=?utf-8?q?=28?= ceo@bank.com, =?utf-8?q?=29?= <x@other.net>',
        )
    {
        is( message( from => "From: $from", dkim => $dkim )->validate->disposition,
            'reject', "not a pass: $from" );
    }
    foreach my $end ( '..', '-', "\xC2\xA0", "\xE2\x80\x8B", "\xE2\x80\x9D", "\xF0\x9F\x94\x92" ) {
        is( message( from => "From: a\@other.net, ceo\@bank.com$end", dkim => $dkim )->validate->disposition,
            'reject', 'nor does another address hide one' );
    }
    foreach my $from (
        "\xEF\xBC\x88 <ceo\@bank.com>, \xEF\xBC\x89 <x\@other.net>",
        "\xEF\xBC\x82 <ceo\@bank.com>, \xEF\xBC\x82 <x\@other.net>",
        "\"a\xEF\xBC\xBC\" <ceo\@bank.com>, \"b\"\" <x\@other.net>",
        )
    {
        is( message( from => "From: $from", dkim => $dkim )->validate->disposition,
            'reject', 'nor do full width delimiters' );
    }

    foreach my $from ( 'ceo', 'ceo@[192.0.2.1]' ) {
        is( message( from => "From: $from" )->validate->result, 'permerror', "permerror: $from" );
    }
    is( message( from => 'From: ceo@bank.com via list <x@third.com>' )->validate->published->domain,
        'third.com', 'an address in the display name is not the author' );
    is( message( from => 'From: "ceo@bank.com via list" <x@third.com>,' )->validate->published->domain,
        'third.com', 'nor is one in a quoted display name' );
};

subtest 'a long From header is read quickly' => sub {
    local $SIG{ALRM} = sub { die "too slow\n" };
    my $limit = $INC{'Devel/Cover.pm'} ? 60 : 10;    # it takes several times as long to measure coverage
    my %from = (
        encoded => 'ceo@bank.com, a@x=?' . 'a' x 100_000 . ' ?q?x?=.y',
        spaces  => 'ceo@bank.com, a@x' . ' ' x 100_000 . '.y',
        gap     => '"a' . ' ' x 100_000 . 'b" ceo@bank.com, a@x.y',
        repeats => 'ceo@bank.com, a@x' . ".com\xCC\x81, a\@b" x 25_000 . '.y',
    );
    foreach my $name ( sort keys %from ) {
        alarm $limit;
        my $result = eval { message( from => "From: $from{$name}" )->validate };
        alarm 0;
        is( $result && $result->disposition, 'reject', "$name, and still evaluated" ) or diag $@;
    }
};

subtest 'only a well formed From can pass' => sub {
    my $dkim = [ { domain => 'third.com', selector => 's', result => 'pass' } ];
    my %expect = (
        'x@third.com'                                  => 'pass',
        'Doe, John <x@third.com>'                      => 'pass',
        '=?utf-8?q?Doe,_John?= <x@third.com>'          => 'pass',
        '=?utf-8?q?ceo=40bank.com?= <x@third.com>'     => 'pass',
        '"ceo@bank.com" <x@third.com> (ceo@bank.com),' => 'pass',
        'x@third.com <x@third.com>'                    => 'pass',
        "J\xC3\xBCrgen\xE2\x80\x99s <x\@third.com>"    => 'pass',
        'Smith, John (Bank.com) <x@third.com>'         => 'pass',
        'Doe, John (jdoe@bank.com) <x@third.com>'      => 'pass',
        '[Ticket #5] J: (jdoe@bank.com) <x@third.com>' => 'pass',
        'Bank.com :) <x@third.com>'                    => 'pass',
        'Bank.com, "news" <x@third.com>'               => 'pass',
        'x@third.com (Joe @ home)'                     => 'pass',
        '"Doe, J" <x@third.com> (work)'                => 'pass',
        '"john..doe"@third.com'                        => 'pass',
        "\xE2\x80\xAEmoc.knab\@third.com"              => 'permerror',
        '=?utf-8?q?=E2=80=AEmoc.knab?=@third.com'      => 'permerror',
        'x@third.com!'                                 => 'permerror',
        'x <x@third.com> y'                            => 'permerror',
        'x@third.com, "y"'                             => 'permerror',
    );
    foreach my $from ( sort keys %expect ) {
        my $result = message( from => "From: $from", dkim => $dkim )->validate;
        is( $result->result,      $expect{$from}, "$expect{$from}: $from" );
        is( $result->disposition, 'none',         'not refused' );
    }
};

subtest 'every charset has an encoding' => sub {
    my %charset = Mail::DMARC::PurePerl::mail_charsets();
    ok( Encode::find_encoding( $charset{$_} ), "$_: $charset{$_}" ) foreach sort keys %charset;
};

subtest 'charset names do not accumulate in memory' => sub {
    my $known = sub { scalar keys %Encode::Alias::Alias };
    my $parse = sub { message( from => "From: Doe, J =?$_[0]?q?x?= <a\@third.com>" )->validate };
    $parse->('utf-8');
    my $before = $known->();
    $parse->("x-$_") foreach 1 .. 50;
    $parse->($_) foreach qw/ UTF-8 Utf-8 uTf-8 utF-8 /;
    is( $known->(), $before, 'in Encode' );
};

subtest 'a middle dot is part of a Catalan or Japanese domain' => sub {
    my $dmarc = message( from => "From: Bob <a\@col\xC2\xB7legi.cat>",
        dkim => [ { domain => 'xn--collegi-xma.cat', selector => 's', result => 'pass' } ] );
    is( $dmarc->validate->result, 'pass', 'and does not end it' );
    is( $dmarc->header_from, 'xn--collegi-xma.cat', 'Catalan' );
    $dmarc = message( from => "From: a\@\xE3\x82\xA2\xE3\x83\xBB\xE3\x82\xA4.com" );
    $dmarc->validate;
    like( $dmarc->header_from, qr/\Axn--[^.]+\.com\z/, 'Japanese' );
};

subtest 'one From domain cannot spend the DNS limits of another' => sub {
    foreach my $reuse ( 0, 1 ) {
        my $dmarc = message( from => 'x@0evil.com, b@a.vip.com, c@vip.com' );
        $dmarc->config->{report_store}{auto_save} = 1;
        is( $dmarc->validate->disposition, 'reject', 'its policy applies' );
        $dmarc->config->{report_store}{auto_save} = 0;
        my $store = $dmarc->report->store->backend;
        my $saved = $store->query( 'SELECT r.id FROM report r JOIN domain d ON d.id=r.from_domain_id WHERE d.domain=?', ['vip.com'] );
        is( scalar @$saved, 1, 'its report is saved' );
    }
};

subtest 'an empty domain never aligns' => sub {
    local $SIG{__WARN__} = sub { };
    my $spf = [ { domain => '', scope => 'mfrom', result => 'pass' } ];
    is( message( from => 'a@bank.com', spf => $spf )->validate->result, 'fail', 'SPF' );
    my $dkim = [ { domain => '', selector => 's', result => 'pass' } ];
    is( message( from => 'a@bank.com', dkim => $dkim )->validate->result, 'fail', 'DKIM' );
};

subtest 'a tree walk that did not finish proves no alignment' => sub {
    my @dkim = map { { domain => "a.b.c.d.e.f$_.sub.bank.com", selector => 's', result => 'pass' } } 1 .. 20;
    foreach my $count ( 1, 20 ) {
        my $result = message( from => 'a@bank.com', dkim => [ @dkim[ 0 .. $count - 1 ] ] )->validate;
        is( $result->result,      'fail',   "$count signatures of a separate organization" );
        is( $result->disposition, 'reject', 'are rejected' );
    }

    my $dmarc = message( from => 'a@bank.com', dkim => [ $dkim[0] ] );
    my $send  = $resolver->can('send');
    no strict 'refs';
    no warnings 'redefine';
    local *{ ref($resolver) . '::send' } = sub {
        my ( $self, @args ) = @_;
        return if $args[0] =~ /\A_dmarc\.(?:.*sub\.bank|mail\.sub\.corp)\.com/;
        return $self->$send(@args);
    };
    is( $dmarc->validate->result, 'temperror', 'a DNS error is neither pass nor fail' );
    $dmarc = message( from => 'a@bank.com',
        dkim => [ $dkim[0], { domain => 'bank.com', selector => 's', result => 'pass' } ] );
    is( $dmarc->validate->result, 'pass', 'unless another signature aligns' );
    $dmarc = message( from => 'a@sub.corp.com',
        dkim => [ { domain => 'mail.sub.corp.com', selector => 's', result => 'pass' } ] );
    is( $dmarc->validate->result, 'temperror', 'also when the suffix list has another organization' );
};

subtest 'a DNS error of one From domain does not excuse another' => sub {
    no strict 'refs';
    no warnings 'redefine';
    my $send = $resolver->can('send');
    local *{ ref($resolver) . '::send' } = sub {
        my ( $self, @args ) = @_;
        return if $args[0] =~ /broken\.com/;
        return $self->$send(@args);
    };
    foreach my $domain (qw/ a-broken.com z-broken.com /) {
        my $result = message( from => "x\@$domain, ceo\@bank.com",
            dkim => [ { domain => $domain, selector => 's', result => 'pass' } ] )->validate;
        is( $result->disposition, 'reject', "with $domain" );
    }
};

subtest 'slow DNS is not a failure to align' => sub {
    my $now = time;
    no strict 'refs';
    no warnings 'redefine';
    my $send = $resolver->can('send');
    local *{ ref($resolver) . '::send' } = sub { $now += 11; my $self = shift; return $self->$send(@_) };
    local *Mail::DMARC::PurePerl::_clock = sub { return $now };
    my $dkim = [ { domain => 'mail.eu.bank.com', selector => 's', result => 'pass' } ];
    is( message( from => 'a@bank.com', dkim => $dkim )->validate->result, 'temperror', 'but a temporary error' );
};

subtest 'a DNS error does not make a report address external' => sub {
    no strict 'refs';
    no warnings 'redefine';
    my $send = $resolver->can('send');
    local *{ ref($resolver) . '::send' } = sub {
        my ( $self, @args ) = @_;
        return if $args[0] eq '_dmarc.reports.bank.com';
        return $self->$send(@args);
    };
    my $dmarc = message( from => 'a@bank.com' );
    $dmarc->validate;
    is( scalar( $dmarc->get_valid_reporting_uri('mailto:d@reports.bank.com') ), 1, 'of the same organization' );
};

subtest 'the DNS limits are shared by all From domains' => sub {
    my @dkim = map {
        my $org = $_;
        map { { domain => "s$_.sub.$org", selector => 's', result => 'pass' } } 1 .. 40
    } map {"a$_.com"} 1 .. 5;
    $CountingResolver::queries = 0;
    message( from => join( ',', map {"x\@a$_.com"} 1 .. 5 ), dkim => \@dkim )->validate;
    cmp_ok( $CountingResolver::queries, '<', 100, 'of one message' );
};

subtest 'untrusted keys are not method names' => sub {
    plan( skip_all => 'JSON or Net::Server::HTTP not available' ) if !eval { require Mail::DMARC::HTTP; 1 };
    my @called;
    no warnings 'redefine';
    local *Mail::DMARC::Base::slurp         = sub { push @called, 'slurp';         return '' };
    local *Mail::DMARC::Base::set_fake_time = sub { push @called, 'set_fake_time'; return };
    local *Mail::DMARC::Base::config        = sub { push @called, 'config' if @_ > 1; return {} };

    my $out = '';
    foreach my $json (
        '{"header_from":"bank.com","slurp":"/x","set_fake_time":1,"config":"/x","resolver":"X"}',
        '{"header_from":"bank.com","spf":[{"slurp":"/x","domain":"a.com","result":"pass"}]}',
        '{"header_from":"bank.com","dkim":[{"new":"/x","domain":"a.com","result":"pass"}]}',
        '["slurp","/x"]',
        )
    {
        open my $fh, '>', \$out or die $!;
        my $old = select $fh;    ## no critic (ProhibitOneArgSelect)
        Mail::DMARC::HTTP::serve_validator( $json, $resolver );
        select $old;             ## no critic (ProhibitOneArgSelect)
    }
    is_deeply( \@called, [], 'serve_validator calls only field setters' );

    foreach my $class (qw/ SPF DKIM /) {
        my $module = "Mail::DMARC::Report::Aggregate::Record::Auth_Results::$class";
        ok( !eval { $module->new( { domain => 'a.com', result => 'pass', is_valid => 1 } ); 1 },
            "$class->new refuses an unknown field" );
    }
    ok( !eval { Mail::DMARC::PurePerl->new( slurp => '/x' ); 1 },
        'PurePerl->new refuses a method that is not a field' );
};

subtest 'a report goes only to the address that was authorized' => sub {
    my $uri = Mail::DMARC::Report::URI->new;
    foreach my $bad ( 'mailto:a@frag.com#:b@victim.com', 'mailto:a@x.com:b@victim.com',
        'mailto:a@x.com@victim.com', 'mailto:nobody', 'mailto:' )
    {
        is_deeply( $uri->parse($bad), [], "ignored: $bad" );
    }
    is( $uri->parse('MAILTO:a@x.com?cc=b@victim.com!5m')->[0]{address},
        'a@x.com', 'only the address is used' );
};

subtest 'domain names are bounded' => sub {
    my $long  = ( 'a.' x 8000 ) . 'com';
    my $dmarc = Mail::DMARC::PurePerl->new;
    ok( $dmarc->is_valid_domain( ( 'a.' x 125 ) . 'com' ),  '253 octets is valid' );
    ok( !$dmarc->is_valid_domain( ( 'a.' x 126 ) . 'com' ), '255 octets is not' );

    my $lookups = 0;
    my $orig    = \&Mail::DMARC::Base::is_public_suffix;
    no warnings 'redefine';
    local *Mail::DMARC::Base::is_public_suffix = sub { $lookups++; return $orig->(@_) };
    message( from => "x\@$long" )->validate;
    $dmarc->_psl_organizational_domain($long);
    cmp_ok( $lookups, '<', 300, 'the suffix search of a long name is bounded' );
};

subtest 'only the methods that clean text write warnings and messages' => sub {
    my @bypass;
    find(
        { no_chdir => 1, wanted => sub {
            return if !/\.pm\z/;
            open my $fh, '<', $_ or die "$_: $!";
            while ( my $line = <$fh> ) {
                last if $line =~ /^__END__/;
                push @bypass, "$_:$. $line"
                    if $line =~ /\b(?:warn|carp|cluck)\b(?!ings)/ && $line !~ /^\s*(?:no |use )?warnings|^\s*#|sub /
                    || $line =~ /\bprint\b.*verbose/;
            }
        } }, 'lib' );
    my @allowed = grep { m{^lib/Mail/DMARC/Base\.pm:\d+\s+(?:warn join|carp \$self->one_line|print \$self->one_line)} } @bypass;
    is( scalar @allowed, 3, 'those of Mail::DMARC::Base' );
    my %is_allowed = map { $_ => 1 } @allowed;
    is_deeply( [ grep { !$is_allowed{$_} && !/Sender\.pm:/ } @bypass ], [], 'and no others' );
};

subtest 'only one method inserts, so no value avoids its checks' => sub {
    my @inserts;
    find( { no_chdir => 1, wanted => sub {
        return if !/\.pm\z/;
        open my $fh, '<', $_ or die "$_: $!";
        while ( my $line = <$fh> ) { push @inserts, "$_ $line" if $line =~ /INSERT INTO|insert_into\(/ }
    } }, 'lib/Mail/DMARC/Report/Store' );
    is( scalar( grep { !/sub insert_into/ } @inserts ), 2, 'built once and used once' ) or diag @inserts;
};

subtest 'a request path cannot forge log entries' => sub {
    plan( skip_all => 'JSON or Net::Server::HTTP not available' ) if !eval { require Mail::DMARC::HTTP; 1 };
    my $warning = '';
    local $SIG{__WARN__} = sub { $warning .= shift };
    open my $fh, '>', \my $out or die $!;
    {
        local *STDOUT = $fh;
        my $request = { request_info => { request_path => "/dmarc/x\r\e[2Kforged" } };
        eval { Mail::DMARC::HTTP::dmarc_dispatch($request) };
    }
    like( $warning, qr/forged/, 'which is logged' );
    unlike( $warning, qr/[\r\e]/, 'with control characters' );
};

subtest 'a received report cannot forge log lines' => sub {
    my $warning = '';
    local $SIG{__WARN__} = sub { $warning .= shift };
    my $dom = XML::LibXML->load_xml( string => '<record><auth_results>'
        . "<dkim><domain>a.com</domain><result>x\nforged 1</result></dkim>"
        . "<spf><domain>a.com</domain><scope>x\nforged 2</scope><result>x\nforged 3</result></spf>"
        . '</auth_results></record>' );
    my $rec = Mail::DMARC::Report::Aggregate::Record->new;
    Mail::DMARC::Report::Receive->new->do_node_record_auth( \$rec, $dom->documentElement );
    like( $warning, qr/forged $_/, "value $_ is logged" ) foreach 1 .. 3;
    unlike( $warning, qr/^forged/m, 'but starts no line' );
};

subtest 'each auth result of a received record is read' => sub {
    local $SIG{__WARN__} = sub { };
    my $xml = '<record><auth_results>'
        . join( '', map {"<dkim><domain>$_</domain><result>pass</result></dkim>"} qw/ d1.com d2.com / )
        . '<dkim><domain>d3.com</domain><result>bogus</result></dkim>'
        . join( '', map {"<spf><domain>$_</domain><result>pass</result></spf>"} qw/ s1.com s2.com / )
        . '</auth_results></record>';
    my $row = Mail::DMARC::Report::Aggregate::Record->new;
    Mail::DMARC::Report::Receive->new->do_node_record_auth( \$row,
        XML::LibXML->load_xml( string => $xml )->documentElement );
    is_deeply( [ map { $_->domain . ' ' . $_->result } @{ $row->auth_results->dkim } ],
        [ 'd1.com pass', 'd2.com pass', 'd3.com temperror' ], 'DKIM' );
    is_deeply( [ map { $_->domain } @{ $row->auth_results->spf } ], [qw/ s1.com s2.com /], 'SPF' );
};

subtest 'a failed lookup of the From domain does not help a signer' => sub {
    my $policy = Mail::DMARC::Policy->new('v=DMARC1; p=reject');
    $policy->domain('bank.com');
    my $send = \&CountingResolver::send;
    no warnings 'redefine';
    local *CountingResolver::send = sub { return if $_[1] eq '_dmarc.a.bank.com'; return $send->(@_) };
    my $sig = { domain => 'bank.com', selector => 's', result => 'pass' };
    is( message( from => 'x@a.bank.com', dkim => [$sig] )->validate($policy)->result, 'temperror', 'of its parent, with DKIM' );
    is( message( from => 'x@a.bank.com', spf => [ { domain => 'bank.com', scope => 'mfrom', result => 'pass' } ] )
            ->validate($policy)->result, 'temperror', 'or SPF' );
    is( message( from => 'x@a.bank.com', dkim => [ { %$sig, domain => 'a.bank.com' } ] )->validate($policy)->result,
        'pass', 'its own signature passes' );
    is( message( from => 'x@a.bank.com', dkim => [ { %$sig, domain => 'other.net' } ] )->validate($policy)->disposition,
        'reject', 'and an unrelated one does not evade the policy' );
};

subtest "a caller's own time limit is not taken for a DNS result" => sub {
    foreach my $limit ( "timeout\n", bless( { Type => 'Timeout' }, 'Caller::Exception' ), { error => 'mine' } ) {
        my $dmarc = message( from => 'a@bank.com' );
        no warnings 'redefine';
        local *CountingResolver::send = sub { die $limit };
        ok( !eval { $dmarc->validate; 1 }, 'validate dies' );
        is( $@, $limit, 'with the exception of the caller' );
    }
};

subtest 'one message causes a bounded number of DNS queries' => sub {
    my $dmarc = message( from => 'a@many.com' );
    $CountingResolver::queries = 0;
    $dmarc->validate;
    ok( $dmarc->save_aggregate, 'report saved' );
    is( scalar( split /,/, $dmarc->result->published->rua ), 10, 'to all 10 destinations' );
    cmp_ok( $CountingResolver::queries, '<=', 30, "$CountingResolver::queries queries" );

    my @sigs = map { { domain => "s$_.$deep.many.com", selector => 's', result => 'pass' } } 1 .. 200;
    $dmarc = message( from => 'a@x.bank.com', dkim => [@sigs] );
    $CountingResolver::queries = 0;
    is( $dmarc->validate->disposition, 'reject', 'unrelated signatures do not evade the policy' );
    cmp_ok( $CountingResolver::queries, '<=', 15, "$CountingResolver::queries queries" );

    @sigs  = map { { domain => "s$_.$deep.third.com", selector => 's', result => 'pass' } } 1 .. 200;
    $dmarc = message( from => 'a@third.com', dkim => [@sigs] );
    $CountingResolver::queries = 0;
    is( $dmarc->validate->result, 'pass', 'signatures by its own subdomains align' );
    ok( $dmarc->save_aggregate, 'and its report is saved' );
    cmp_ok( $CountingResolver::queries, '>=', 60, 'the query budget is spent' );
    cmp_ok( $CountingResolver::queries, '<=', 80, "$CountingResolver::queries queries" );
};

subtest 'a received report cannot capture an outgoing one' => sub {
    foreach my $id ( 'forged', '' ) {
        my $agg = Mail::DMARC::Report::Aggregate->new;
        $agg->metadata->org_name('Us');
        $agg->metadata->email('dmarc@us.example');
        $agg->metadata->uuid($id);
        $agg->metadata->begin( time - 86400 );
        $agg->metadata->end(2_000_000_000);
        my $policy = Mail::DMARC::Policy->new('v=DMARC1; p=none');
        $policy->domain('third.com');
        $agg->policy_published($policy);
        my $rec = Mail::DMARC::Report::Aggregate::Record->new(
            identifiers  => { header_from => 'third.com', envelope_to => 'us.example' },
            auth_results => { spf => [], dkim => [] },
            row => { source_ip => '192.0.2.9', count => 1,
                policy_evaluated => { disposition => 'none', dkim => 'pass', spf => 'pass' } },
        );
        $agg->record($rec);
        my $store  = Mail::DMARC::Report->new->store->backend;
        my $forged = $store->save_aggregate($agg);

        my $dmarc = message( from => 'a@third.com' );
        $dmarc->validate;
        my $ours = $dmarc->save_aggregate;
        ok( $forged && $ours, 'both are stored' );
        my $rows = $store->query( 'SELECT COUNT(*) AS n FROM report_record WHERE report_id=?', [$forged] );
        is( $rows->[0]{n}, 1, "nothing is added to the received report (id '$id')" );
    }

    my $dmarc = Mail::DMARC::PurePerl->new;
    $dmarc->set_fake_time( time + 2 * 86400 );
    my $todo = Mail::DMARC::Report->new->store->backend->retrieve_todo;
    $dmarc->set_fake_time(undef);
    is( scalar( grep { $_->policy_published->domain eq 'third.com' } @$todo ), 1, 'our report comes due' );
};

subtest 'a bad rua entry costs only itself' => sub {
    my $uri   = Mail::DMARC::Report::URI->new;
    my $parse = sub { [ map { $_->{address} } @{ $uri->parse( $_[0] ) } ] };
    is_deeply( $parse->('https:foo,mailto:a@own.com!10x,mailto:b@own.com'), ['b@own.com'], 'others stay' );
    is_deeply( $parse->('mailto:dmarc%2Br@b.com'), ['dmarc+r@b.com'], 'an address is decoded' );
    is_deeply( $parse->( join ',', map {"mailto:a$_\@b.com"} qw/ %40c %0Ac %3Cc %20c %00 %E9 %2Cc / ),
        [], 'unless that makes it another one' );
};

done_testing();
