use strict;
use warnings;
use feature 'try';
no warnings 'experimental::try';  ## no critic (ProhibitNoWarnings)

use Cwd;
use Data::Dumper;
use File::Path qw(make_path);
use File::Temp qw(tempdir);
use Net::DNS::Resolver::Mock;
use Test::Output;
use Test::More;
use Test::Exception;

use Test::File::ShareDir
  -share => { -dist => { 'Mail-DMARC' => 'share' } };

use lib 'lib';

my $mod = 'Mail::DMARC::Base';
use_ok($mod);
my $base = $mod->new;
isa_ok( $base,                 $mod );
isa_ok( $base->config,         'Config::Tiny' );
isa_ok( $base->get_resolver(), 'Net::DNS::Resolver' );

# invalid config file
$base = $mod->new( config_file => 'no such config' );
dies_ok { $base->config } "invalid config file";

# alternate config file
$base = $mod->new();
lives_ok { $base->config('t/mail-dmarc.ini') } "alternate config file";

my $resolver = new Net::DNS::Resolver::Mock();
$base->set_resolver($resolver);

__any_inet_to();
__is_public_suffix();
__has_dns_rr();
__has_dns_rr_any_type();
__find_psl_file_is_quiet();
__find_psl_file_ignores_cwd();
__is_valid_ip();
__is_valid_domain();
__to_ascii_domain();
__epoch_to_iso();
__get_prefix();
__get_config_etc_mail();
__get_config_fallback_warns();
__get_sharefile();
__psl_cached();
__psl_cached_reload();

done_testing();
exit;

#warn Dumper($base);

sub __epoch_to_iso {
    my $iso = $base->epoch_to_iso(time);
    ok( $iso, "epoch_to_iso, $iso" );
};

sub __any_inet_to {

    my @test_ips = (
        '1.1.1.1',                            '10.0.1.1',
        '2002:4c79:6240::1610:9fff:fee5:fb5', '2607:f060:b008:feed::6',
    );

    foreach my $ip (@test_ips) {
        my $bin = $base->any_inet_pton($ip);
        ok( $bin, "any_inet_pton, $ip" );
        my $pres = $base->any_inet_ntop($bin);
        ok( $pres, "any_inet_ntop, $ip" );
        if ( $pres eq $ip ) {
            cmp_ok( $pres, 'eq', $ip, "any_inet_ntop, $ip" );
        }
        else {
            # on some systems, a :: pattern gets a zero inserted. Mimic that
            my $zero_filled = $ip;
            $zero_filled =~ s/::/:0:/g;
            cmp_ok( $pres, 'eq', $zero_filled, "any_inet_ntop, $ip" )
                or diag "presentation: $zero_filled\nresult: $pres";
        }
    }
}

sub __is_valid_ip {

    # positive tests
    foreach (qw/ 0.0.0.0 1.1.1.1 255.255.255.255 2607:f060:b008:feed::2 /) {
        ok( $base->is_valid_ip($_), "is_valid_ip, $_" );
    }

    # negative tests
    foreach (qw/ 256.1.1.1 a 1.1.1.256 1.1.1 /) {
        ok( !$base->is_valid_ip($_), "is_valid_ip, neg, $_" );
    }
}

sub __is_valid_domain {

    # positive tests
    foreach (qw/ test.sch.uk example.com bbc.co.uk 3.am /) {
        ok( $base->is_valid_domain($_), "is_valid_domain, $_" );
    }

    # negative tests
    foreach (qw/ example.m bbc.co.k 3.a /) {
        ok( !$base->is_valid_domain($_), "is_valid_domain, $_" );
    }

}

sub __to_ascii_domain {
    my %cases = (
        'example.com'              => 'example.com',
        'xn--bcher-kva.example'    => 'xn--bcher-kva.example',
        "b\x{fc}cher.example"      => 'xn--bcher-kva.example',
        "b\xc3\xbccher.example"    => 'xn--bcher-kva.example',
        "\x{4f8b}\x{3048}.example" => 'xn--r8jz45g.example',
        "\xe4\xbe\x8b\xe3\x81\x88.example" => 'xn--r8jz45g.example',
    );
    for my $domain ( sort keys %cases ) {
        ( my $shown = $domain ) =~ s/([^\x20-\x7e])/sprintf '\\x{%x}', ord $1/ge;
        is( $base->to_ascii_domain($domain), $cases{$domain}, "to_ascii_domain, $shown" );

        my $upgraded = $domain;
        utf8::upgrade($upgraded);
        is( $base->to_ascii_domain($upgraded), $cases{$domain},
            "to_ascii_domain, $shown, stored as UTF-8 internally" );
    }
}

sub __has_dns_rr {

    my %tests = (
        'NS:tnpi.net'                 => 1,
        'NS:fake.mail-dmarc.tnpi.net' => 0,
        'A:www.tnpi.net'              => 1,
        'MX:tnpi.net'                 => 1,
        'MX:gmail.com'                => 1,
    );

    foreach my $dom ( keys %tests ) {
        my $r = $base->has_dns_rr( split /:/, $dom );

      # no need to raise test errors for CPAN test systems with unreliable DNS
        next if !$r && $tests{$dom};
        ok( $r >= $tests{$dom}, "has_dns_rr, $dom" );
    }
}

sub __has_dns_rr_any_type {
    my $res = Net::DNS::Resolver::Mock->new;
    $res->zonefile_parse("alias.example. 3600 IN CNAME target.example.\n");
    my $b = $mod->new;
    $b->set_resolver($res);
    is_deeply( [ $b->has_dns_rr( 'CNAME', 'alias.example' ) ], ['target.example.'],
        'has_dns_rr, a type without its own accessor' );
}

sub __find_psl_file_is_quiet {
    my $b = $mod->new;
    $b->config('t/mail-dmarc.ini');
    stdout_is { $b->find_psl_file } '', 'find_psl_file, prints nothing unless verbose';
}

sub __find_psl_file_ignores_cwd {
    my $b = $mod->new;
    $b->config('t/mail-dmarc.ini');
    my $dir = File::Temp->newdir;
    mkdir "$dir/share" or die "mkdir: $!";
    open my $fh, '>', "$dir/share/public_suffix_list" or die "open: $!";
    print {$fh} "com\n";
    close $fh;

    my $cwd = Cwd::getcwd();
    chdir $dir or die "chdir: $!";
    my $path = $b->find_psl_file;
    my $used = Cwd::abs_path($path);
    my $here = Cwd::abs_path("$dir");
    chdir $cwd or die "chdir: $!";

    unlike( $used, qr/^\Q$here\E/,
        'find_psl_file, a share/ in the working directory is not used' );
}

sub __is_public_suffix {
    my %tests = (
        'www.tnpi.net' => 0,
        'tnpi.net'     => 0,
        'net'          => 1,
        'com'          => 1,
        'co.uk'        => 1,
        '*.uk'         => 0,
        'google.com'   => 0,
        'a'            => 0,
        'z'            => 0,
        'test.sch.uk'  => 1,
        'sch.uk'       => 0,
    );

    foreach my $dom ( keys %tests ) {
        my $t = $tests{$dom} == 0 ? 'neg' : 'pos';
        cmp_ok(
            $tests{$dom}, '==',
            $base->is_public_suffix($dom),
            "is_public_suffix, $t, $dom"
        );
    }
}

sub __get_prefix {
    is_deeply(
        [ $base->get_prefix() ],
        [ '/usr/local/', '/opt/local/', '/', './' ],
        "get_prefix: /usr/local/, /opt/local/, /, ./",
    );

    is_deeply(
        [ $base->get_prefix('etc') ],
        [ '/usr/local/etc', '/opt/local/etc', '/etc', './etc' ],
        "get_prefix(etc): /usr/local/etc, /opt/local/etc, /etc, ./etc",
    );

    is_deeply(
        [ $base->get_prefix('share') ],
        [ '/usr/local/share', '/opt/local/share', '/share', './share' ],
        "get_prefix(share): /usr/local/share, /opt/local/share, /share, ./share",
    );
}

sub __get_config_etc_mail {
    # mail daemons (and FreeBSD ports) install to <prefix>/etc/mail/, which
    # get_config must search in addition to <prefix>/etc/ (github #296)
    my $cwd = getcwd();
    my $dir = tempdir( CLEANUP => 1 );
    make_path("$dir/etc/mail");
    my $dsn = 'dbi:SQLite:dbname=/var/db/dmarc/reports.sqlite';
    open my $fh, '>', "$dir/etc/mail/mail-dmarc.ini" or die $!;
    print {$fh} "[report_store]\ndsn = $dsn\n";
    close $fh;

    chdir $dir or die $!;
    my $config = $mod->new->get_config('mail-dmarc.ini');
    chdir $cwd or die $!;

    is( $config->{report_store}{dsn},
        $dsn, "get_config finds mail-dmarc.ini in etc/mail/" );
}

sub __get_config_fallback_warns {
    my @warns;
    local $SIG{__WARN__} = sub { push @warns, @_ };
    local $Mail::DMARC::Base::_warned_no_ini = 0;
    $mod->new->get_config('mail-dmarc.ini') for 1 .. 2;
    is( scalar( grep {/using bundled defaults/} @warns ),
        1, "get_config warns once when falling back to bundled defaults" );
    like( $warns[0], qr/\Ano mail-dmarc\.ini found; using bundled defaults at \S+ line \d+\.\n\z/,
        'the warning is one line, ending with its location' );
}

sub __get_sharefile {
    # throws an exception until after 'make install' has been run
    my $r;
    my $error = '';
    try {
        $r = $base->get_sharefile('mail-dmarc.ini');
    }
    catch ($e) {
        $error = $e;
    }

    SKIP: {
        skip '"make install" not yet run', 1 if $error;

        ok($r, "get_sharefile: $r");
    };
}

sub __psl_cached {
    no warnings 'once';
    cmp_ok($Mail::DMARC::psl_loads, '==', 1, 'Public Suffix List cached');
}

sub __psl_cached_reload {
    no warnings 'once';
    cmp_ok($Mail::DMARC::psl_loads, '==', 1, 'Public Suffix List loaded');

    my $file = $base->find_psl_file();
    my $future = time() + 3600;
    utime ( $future, $future, $file );

    my $check = $base->check_public_suffix_list();
    cmp_ok($Mail::DMARC::psl_loads, '==', 2, 'Public Suffix List reloaded');
    cmp_ok($check, '==', 1, 'Public Suffix List reloaded true return');

    $check = $base->check_public_suffix_list();
    cmp_ok($check, '==', 0, 'Public Suffix List reloaded false return');
}

