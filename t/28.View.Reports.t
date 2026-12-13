use strict;
use warnings;

use File::Temp ();
use Test::More;
use Test::Output;

use lib 'lib';
use Mail::DMARC::Report;
use Test::File::ShareDir
  -share => { -dist => { 'Mail-DMARC' => 'share' } };

eval "use DBD::SQLite 1.31";
plan( skip_all => 'DBD::SQLite not available' ) if $@;

BEGIN {
    *CORE::GLOBAL::exit = sub { die "script exited\n" };
}

my $tmp = File::Temp->newdir;
our @geoip_dirs;

load_script('--geoip');
@geoip_dirs = ("$tmp");

test_geoip_module_missing();
install_fake_mmdb();
test_geoip_no_database();
test_geoip_country_database();
test_geoip_details();

done_testing();

sub load_script {
    local @ARGV = @_;

    my $ini = "$tmp/mail-dmarc.ini";
    open my $fh, '>', $ini or die "open $ini: $!";
    print {$fh} "[report_store]\nbackend = SQL\ndsn = dbi:SQLite:dbname=$tmp/reports.sqlite\n";
    close $fh;
    local $ENV{MAIL_DMARC_CONFIG_FILE} = $ini;

    stdout_like { do './bin/dmarc_view_reports' } qr/Report-Start/, 'dmarc_view_reports --geoip runs';
    is( $@, "script exited\n", 'and reaches the end' );
}

sub test_geoip_module_missing {
    local @INC = ( sub { die "blocked\n" if $_[1] eq 'IP/Geolocation/MMDB.pm'; return }, @INC );
    my $details;
    stderr_like { $details = get_geoip_details('192.0.2.1') } qr/unable to load IP::Geolocation::MMDB/,
        'warns when IP::Geolocation::MMDB is not installed';
    is( $details, undef, 'and has no details' );
}

my ( $opened, %location );

sub install_fake_mmdb {
    no warnings 'once';
    delete $INC{'IP/Geolocation/MMDB.pm'};
    $INC{'IP/Geolocation/MMDB.pm'} = __FILE__;
    *IP::Geolocation::MMDB::new = sub { my ( $class, %arg ) = @_; $opened = $arg{file}; return bless {}, $class; };
    *IP::Geolocation::MMDB::get = sub { return $location{ $_[1] } };
}

sub test_geoip_no_database {
    is( get_geoip_details('192.0.2.1'), undef, 'no details without a database' );
}

sub test_geoip_country_database {
    my $db = "$tmp/GeoLite2-Country.mmdb";
    open my $fh, '>', $db or die "open $db: $!";
    close $fh;

    $location{'192.0.2.1'} = { continent => { code => 'EU' }, country => { iso_code => 'DE' } };
    is( get_geoip_details('192.0.2.1'), 'EU, DE', 'a country record has no subdivision or city' );
    is( $opened, $db, 'falls back to GeoLite2-Country' );
}

sub test_geoip_details {
    $location{'192.0.2.2'} = {
        continent    => { code     => 'EU' },
        country      => { iso_code => 'GB' },
        subdivisions => [ { names => { en => 'England' } }, { names => { en => 'Oxfordshire' } } ],
        city         => { names => { en => 'Oxford', de => 'Oxford (de)' } },
    };
    is( get_geoip_details('192.0.2.2'), 'EU, GB, Oxfordshire, Oxford', 'shows the most specific subdivision' );

    $location{'2001:db8::1'} = { country => { iso_code => 'US' } };
    is( get_geoip_details('2001:db8::1'), 'US', 'no separator for an absent continent' );

    is( get_geoip_details('10.0.0.1'), '', 'empty for an IP the database does not list' );
}
