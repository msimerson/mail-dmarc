use strict;
use warnings;
use feature 'try';
no warnings 'experimental::try';  ## no critic (ProhibitNoWarnings)

use Data::Dumper;
use Net::DNS::Resolver::Mock;
use Test::More;
use Test::Exception;
use Test::Output;
use URI;

use Test::File::ShareDir
  -share => { -dist => { 'Mail-DMARC' => 'share' } };

use lib 'lib';
use_ok('Mail::DMARC::PurePerl');

my $resolver = new Net::DNS::Resolver::Mock();
$resolver->zonefile_parse(join("\n",
'_dmarc.mail-dmarc.tnpi.net.                        600 TXT "v=DMARC1; p=reject; rua=mailto:invalid@theartfarm.com; ruf=mailto:invalid@theartfarm.com; pct=90"',
'_dmarc.tnpi.net.                                   600 TXT "v=DMARC1; p=reject; rua=mailto:dmarc-feedback@theartfarm.com; ruf=mailto:dmarc-feedback@theartfarm.com; pct=100"    ',
'tnpi.net.                                          600 MX  10 mail.theartfarm.com.',
'tnpi.net._report._dmarc.theartfarm.com.            600 TXT "v=DMARC1"',
'cadillac.net._report._dmarc.theartfarm.com.        600 TXT "v=DMARC1"',
'mail-dmarc.tnpi.net._report._dmarc.theartfarm.com. 600 TXT "v=DMARC1; rua=mailto:invalid-test@theartfarm.com;"',

'invalid-sp-and-with-rua.example.com.               600 MX  10 mail.example.com.',
'invalid-sp-and-without-rua.example.com.            600 MX  10 mail.example.com.',
'_dmarc.invalid-sp-and-with-rua.example.com.        600 TXT "v=DMARC1; p=reject; sp=invalid; rua=mailto:rua@example.com"',
'_dmarc.invalid-sp-and-without-rua.example.com.     600 TXT "v=DMARC1; p=reject; sp=invalid"',
# example.com acts as the org-domain anchor for all *.example.com tests
'example.com.                                       600 MX  10 mail.example.com.',
'_dmarc.example.com.                                600 TXT "v=DMARC1; p=none; psd=n; rua=mailto:dmarc@example.com"',

# DMARCbis tree walk test fixtures
# anchor.dmarctest.net: psd=n → lucky anchor (org domain = anchor.dmarctest.net)
'anchor.dmarctest.net.                          600 MX  10 mail.anchor.dmarctest.net.',
'_dmarc.anchor.dmarctest.net.                   600 TXT "v=DMARC1; p=none; psd=n; rua=mailto:dmarc@anchor.dmarctest.net"',
'sub.anchor.dmarctest.net.                      600 MX  10 mail.anchor.dmarctest.net.',

# psd.dmarctest.net: psd=y → PSD; org domain is one label below (sub.psd.dmarctest.net)
'_dmarc.psd.dmarctest.net.                      600 TXT "v=DMARC1; psd=y"',
'sub.psd.dmarctest.net.                         600 MX  10 mail.sub.psd.dmarctest.net.',
# deep author under the same PSD: org domain is the child of the PSD, not the author
'deep.sub.psd.dmarctest.net.                    600 MX  10 mail.sub.psd.dmarctest.net.',

# intermediate record below the PSD
'_dmarc.x.sub.psd.dmarctest.net.                600 TXT "v=DMARC1; p=none"',

# 7-label PSD; the >=8-label shortcut skips its Organizational Domain
'_dmarc.deeppsd.e.d.c.b.dmarctest.net.          600 TXT "v=DMARC1; psd=y"',
'_dmarc.y.deeppsd.e.d.c.b.dmarctest.net.        600 TXT "v=DMARC1; p=reject"',

# np on a PSD applies to non-existent domains registered under it
'_dmarc.nppsd.dmarctest.net.                    600 TXT "v=DMARC1; psd=y; p=none; np=reject"',

# invalid p rescued by a valid rua
'_dmarc.badp.dmarctest.net.                     600 TXT "v=DMARC1; p=bogus; rua=mailto:dmarc@badp.dmarctest.net"',
'badp.dmarctest.net.                            600 MX  10 mail.badp.dmarctest.net.',

# quoted TXT data (#39)
'_dmarc.quoted.dmarctest.net.                   600 TXT "\"v=DMARC1; p=reject\""',
'quoted.dmarctest.net.                          600 MX  10 mail.quoted.dmarctest.net.',

# RFC 8616 6: bücher.dmarctest.net, looked up by its A-label
'_dmarc.xn--bcher-kva.dmarctest.net.            600 TXT "v=DMARC1; p=reject"',
'xn--bcher-kva.dmarctest.net.                   600 MX  10 mail.xn--bcher-kva.dmarctest.net.',

# multiple RFC5322.From domains
'_dmarc.mfbank.dmarctest.net.                   600 TXT "v=DMARC1; p=reject"',
'mfbank.dmarctest.net.                          600 MX  10 mail.mfbank.dmarctest.net.',
'mfother.dmarctest.net.                         600 MX  10 mail.mfother.dmarctest.net.',

# external reporting override that points at another host
'_dmarc.extov.dmarctest.net.                    600 TXT "v=DMARC1; p=none; rua=mailto:r@reports.example.org"',
'extov.dmarctest.net._report._dmarc.reports.example.org. 600 TXT "v=DMARC1; rua=mailto:x@elsewhere.example.net"',

# GHSA-265h-g3hh-fcwq
# tw1: weaker intermediate record
'_dmarc.tw1.dmarctest.net.                      600 TXT "v=DMARC1; p=reject"',
'_dmarc.mail.tw1.dmarctest.net.                 600 TXT "v=DMARC1; p=none"',
'tw1.dmarctest.net.                             600 MX  10 mail.tw1.dmarctest.net.',

# tw2: duplicate intermediate records
'_dmarc.tw2.dmarctest.net.                      600 TXT "v=DMARC1; p=reject"',
'_dmarc.mail.tw2.dmarctest.net.                 600 TXT "v=DMARC1; p=none"',
'_dmarc.mail.tw2.dmarctest.net.                 600 TXT "v=DMARC1; p=quarantine"',
'tw2.dmarctest.net.                             600 MX  10 mail.tw2.dmarctest.net.',

# tw3: duplicate records above the author
'_dmarc.a.tw3.dmarctest.net.                    600 TXT "v=DMARC1; p=reject"',
'_dmarc.tw3.dmarctest.net.                      600 TXT "v=DMARC1; p=reject"',
'_dmarc.tw3.dmarctest.net.                      600 TXT "v=DMARC1; p=none"',
'a.tw3.dmarctest.net.                           600 MX  10 mail.tw3.dmarctest.net.',

# tw4: psd=n anchor above a weaker intermediate record
'_dmarc.tw4.dmarctest.net.                      600 TXT "v=DMARC1; p=reject; psd=n"',
'_dmarc.mail.tw4.dmarctest.net.                 600 TXT "v=DMARC1; p=none"',
'tw4.dmarctest.net.                             600 MX  10 mail.tw4.dmarctest.net.',

# t=y testing mode: reject policy should be downgraded to quarantine
'_dmarc.ttest.dmarctest.net.                    600 TXT "v=DMARC1; p=reject; t=y; rua=mailto:dmarc@ttest.dmarctest.net"',
'ttest.dmarctest.net.                           600 MX  10 mail.ttest.dmarctest.net.',

# org domain publishing only TXT: no A/AAAA/MX/NS anywhere in its tree, so
# exists_in_dns() has nothing but the NOERROR/NODATA rcode to go on
'_dmarc.txtonly.dmarctest.net.                  600 TXT "v=DMARC1; p=reject; rua=mailto:dmarc@txtonly.dmarctest.net"',
'txtonly.dmarctest.net.                         600 TXT "v=spf1 -all"',

# np tag: sub exists but ghost.np.dmarctest.net is NXDOMAIN
'_dmarc.np.dmarctest.net.                       600 TXT "v=DMARC1; p=none; np=reject; rua=mailto:dmarc@np.dmarctest.net"',
'np.dmarctest.net.                              600 MX  10 mail.np.dmarctest.net.',
'real.np.dmarctest.net.                         600 MX  10 mail.np.dmarctest.net.',
'txtonly.np.dmarctest.net.                      600 TXT "v=SPF1 -all"',

# np absent, sp=quarantine: ghost subdomain falls back to sp (no np tag)
'_dmarc.npnosp.dmarctest.net.                   600 TXT "v=DMARC1; p=none; sp=quarantine; rua=mailto:dmarc@npnosp.dmarctest.net"',
'npnosp.dmarctest.net.                          600 MX  10 mail.npnosp.dmarctest.net.',

# np=none: ghost subdomain, np=none, no enforcement despite p=reject
'_dmarc.npnone.dmarctest.net.                   600 TXT "v=DMARC1; p=reject; np=none; rua=mailto:dmarc@npnone.dmarctest.net"',
'npnone.dmarctest.net.                          600 MX  10 mail.npnone.dmarctest.net.',

# np=reject + t=y: ghost subdomain, reject downgraded to quarantine
'_dmarc.npttest2.dmarctest.net.                 600 TXT "v=DMARC1; p=none; np=reject; t=y; rua=mailto:dmarc@npttest2.dmarctest.net"',
'npttest2.dmarctest.net.                        600 MX  10 mail.npttest2.dmarctest.net.',
''));

my @test_policy = (
    'v', 'DMARC1',    # Section 6.2, Formal Definition
    'p', 'reject',    # the v(ersion) and request(p) are ordered
    'rua', 'mailto:invalid@theartfarm.com',
    'ruf', 'mailto:invalid@theartfarm.com',
    'pct', 90,
);
my %test_policy = @test_policy;

my $n;
my $test_rec = join( '; ',
    map  { $_ . '=' . $test_policy{$_} }
    grep { !( $n++ % 2 ) } @test_policy );  # extract keys

my $dmarc = Mail::DMARC::PurePerl->new;
$dmarc->config('t/mail-dmarc.ini');
 $dmarc->set_resolver($resolver);

isa_ok( $dmarc, 'Mail::DMARC::PurePerl' );

test_get_from_dom();
test_fetch_dmarc_record();
test_get_organizational_domain();
test_tree_walk();
test_exists_in_dns();
test_is_spf_aligned();
test_is_dkim_aligned();
test_is_aligned();
test_is_whitelisted();
test_discover_policy();
test_validate();
test_validate_auto_save_failure();
test_validate_t_tag();
test_validate_invalid_sp();
test_validate_psd_y();
test_validate_np_tag();
test_validate_rfc9989();
test_validate_idn();
test_has_valid_reporting_uri();
test_external_report();
test_verify_external_reporting( 'tnpi.net',            'theartfarm.com', 1 );
test_verify_external_reporting( 'cadillac.net',        'theartfarm.com', 1 );
test_verify_external_reporting( 'mail-dmarc.tnpi.net', 'theartfarm.com', 1 );
_test_reason();

done_testing();
exit;

sub _test_reason {
    $dmarc->init();
    $dmarc->source_ip('66.128.51.165');
    $dmarc->envelope_to('recipient.example.com');
    $dmarc->envelope_from('dmarc-nonexist.tnpi.net');
    $dmarc->header_from('mail-dmarc.tnpi.net');
    $dmarc->dkim([
            {
            domain      => 'tnpi.net',
            selector    => 'jan2015',
            result      => 'fail',
            human_result=> 'fail (body has been altered)',
        }
    ]);
    $dmarc->spf([
            {   domain => 'tnpi.net',
                scope  => 'mfrom',
                result => 'pass',
            },
            {
                scope  => 'helo',
                domain => 'mail.tnpi.net',
                result => 'fail',
            },
        ]);

    my $policy = $dmarc->discover_policy;
    ok( $policy, "discover_policy" );
    my $result = $dmarc->validate($policy);
    ok( ref $result, "result is a ref");
    ok( $result->{result} eq 'pass', "result=pass");
    ok( $result->{spf} eq 'pass', "spf=pass");
    ok( $result->{disposition} eq 'none', "disposition=none");

    $result->disposition('reject');
    ok( $result->{disposition} eq 'reject', "disposition changed to reject");

    ok( $result->reason( type => 'local_policy' ), "added reason" );
    ok( $result->reason( type => 'local_policy', comment => 'testing' ), "added reason 2" );
    #warn Data::Dumper::Dumper($result->reason);

    ok( $dmarc->save_aggregate(), "save aggregate");
}

sub test_verify_external_reporting {
    my ($dmarc_dom, $dest_dom, $outcome) = @_;
    my $ver = 'verify_external_reporting';

    my $policy = $dmarc->policy->parse(
        "v=DMARC1; p=none; rua=mailto:dmarc-feedback\@$dest_dom");
    $policy->{domain} = $dmarc_dom;
    ok( $policy, "new policy" );
    $dmarc->result->published($policy);

    my $uri = URI->new("mailto:test\@$dest_dom");
    cmp_ok( $outcome, 'eq', $dmarc->$ver( { uri => $uri } ), "$ver, $dmarc_dom, $dest_dom" );

    # a DMARC record with a RUA override
    return if $dmarc_dom ne 'mail-dmarc.tnpi.net';
    my $uri_should_be = $dmarc->report->uri->parse(
        URI->new("mailto:invalid-test\@theartfarm.com") );
    my $uri_via_net
        = $dmarc->report->uri->parse( $dmarc->result->published->rua );
    is_deeply( $uri_via_net->[0], $uri_should_be->[0], "$ver, override rua" );
}

sub test_external_report {

    my @test_doms = qw/ example.com silly.com /;
    foreach my $dom (@test_doms) {

        my $policy = $dmarc->policy->parse('v=DMARC1');
        $policy->{domain} = $dom;
        ok( $policy, "new policy" );
        $dmarc->result->published($policy);

        my $uri = URI->new("mailto:test\@$dom");

        # warn "path: " . $uri->path;
        ok( $uri, "new URI" );
        ok( !$dmarc->external_report($uri),
            "external_report, $uri for $dom" );
    }

    foreach my $dom (@test_doms) {
        my $policy = $dmarc->policy->parse('v=DMARC1');
        $policy->{domain} = "$dom.com";
        ok( $policy, "new policy" );
        $dmarc->result->published($policy);

        my $uri = URI->new("mailto:test\@$dom");

        # warn "path: " . $uri->path;
        ok( $uri, "new URI" );
        ok( $dmarc->external_report($uri), "external_report, $uri for $dom.com" );
    }
}

sub test_has_valid_reporting_uri {
    my @valid = (
        'mailto:dmarc@example.com',    # canonical example
        'mailto:dmarc@example.com,http://example.com/dmarc',    # two matches
        'ftp://dmarc.example.com,http://example.com/dmarc',     # http only
    );

    $dmarc->result->published->{domain} = 'example.com';
    foreach my $v (@valid) {
        my $r_ref = $dmarc->has_valid_reporting_uri($v);
        ok( $r_ref, "has_valid_reporting_uri, $v" );
    }

    my $uris;

    $uris = $dmarc->has_valid_reporting_uri(
        'mailto:invalid@no-premission.example.com' );
    ok( 1 == $uris, "has_valid_reporting_uri, single filtered");

    # invalid tests
    my @invalid = (
        'ftp://ftp.example.com',          # invalid schemes
        'gopher://www.example.com/dmarc',
        'scp://secure.example.com',
        'http://www.example.com/dmarc',   # host doesn't match
    );
    $dmarc->result->published->{domain} = 'example.com';
    foreach my $v (@invalid) {
        my $r = $dmarc->has_valid_reporting_uri($v);
        ok( !$r, "has_valid_reporting_uri, neg, $v" )
            or diag Dumper($r);
    }

    my %real = (); # real life tests

    foreach my $dom ( keys %real ) {
        $dmarc->result->published->{domain} = $dom;
        my $r_ref = $dmarc->has_valid_reporting_uri($real{$dom});
        ok( $r_ref, "has_valid_reporting_uri, $dom" );
    };
}

sub test_discover_policy {
    $dmarc->init();
    $dmarc->header_from('mail-dmarc.tnpi.net');
    my $policy = $dmarc->discover_policy;
    ok( $policy, "discover_policy" )
        or return diag Data::Dumper::Dumper($dmarc);
    $policy->apply_defaults;
    # DMARCbis: rf and ri are deprecated; apply_defaults no longer sets them
    my $expected = { %test_policy,
        aspf  => 'r',
        adkim => 'r',
        fo    => 0,
        domain => 'mail-dmarc.tnpi.net',
        discovery_method => 'treewalk',
    };
    is_deeply( $policy, $expected, 'discover_policy, deeply' );
    is( $dmarc->is_subdomain(), 1, "discover_policy, is_subdomain" );

    $dmarc->init();
    $dmarc->header_from('tnpi.net');
    $policy = $dmarc->discover_policy;
    is( $dmarc->is_subdomain(), 0, "fetch_dmarc_record, is_subdomain" );
}

sub get_test_headers {
    return (
        'From: Sample User <user@example.com>'          => 'example.com',
        'From: Sample Middle User <user@example.com>'   => 'example.com',
        'From: "Sample User" <user@example.com>'        => 'example.com',
        'From: "Sample Middle User" <user@example.com>' => 'example.com',
        'Sample User <user@example.com>'                => 'example.com',
        'user@example.com'                              => 'example.com',
        '<user@example.com>'                            => 'example.com',
        ' <user@example.com > '                         => 'example.com',
        # multiple From domains: validate() checks each
        'Sample User <user@example.com>,Sample2<user@example2.com>' => '',
        'From: "Test 1.1.5"'                            => '',
    );
}

sub test_is_spf_aligned {

    ok( $dmarc->header_from('example.com'), "spf, set header_from" );
    ok( $dmarc->spf(
            domain => 'example.COM',
            scope  => 'mfrom',
            result => 'pass'
        ),
        'spf, set spf'
    );
    ok( $dmarc->is_spf_aligned(),              "is_spf_aligned" );
    ok( 'strict' eq $dmarc->result->spf_align, "is_spf_aligned, strict" )
        or diag Dumper( $dmarc->result );

    $dmarc->header_from('mail.example.com');
    ok( $dmarc->spf(
            domain => 'example.com',
            scope  => 'mfrom',
            result => 'pass'
        ),
        'spf, set spf'
    );
    ok( $dmarc->policy->aspf('r'),              "spf alignment->r" );
    ok( $dmarc->is_spf_aligned(),               "is_spf_aligned, relaxed" );
    ok( 'relaxed' eq $dmarc->result->spf_align, "is_spf_aligned, relaxed" );

    $dmarc->header_from('mail.exUmple.com');
    ok( $dmarc->spf(
            domain => 'example.com',
            scope  => 'mfrom',
            result => 'pass'
        ),
        'spf, set spf'
    );
    ok( !$dmarc->is_spf_aligned(), "is_spf_aligned, neg" );
}

sub test_is_dkim_aligned {

    ok( $dmarc->header_from('example.com'), "dkim, set header_from" );
    ok( $dmarc->dkim(
            [   {   domain       => 'mailing-list.com',
                    selector     => 'apr2013',
                    result       => 'fail',
                    human_result => 'fail (body has been altered)',
                },
                {   domain       => 'example.com',
                    selector     => 'apr2013',
                    result       => 'pass',
                    human_result => 'pass',
                },
            ]
        ),
        "dkim, setup"
    );

    ok( $dmarc->is_dkim_aligned(), "is_dkim_aligned, strict" );

    ok( $dmarc->header_from('mail.example.com'), "dkim, set header_from" );
    ok( $dmarc->is_dkim_aligned(),               "is_dkim_aligned, relaxed" );

    # negative test
    ok( $dmarc->header_from('mail.exaNple.com'), "dkim, set header_from" );
    ok( !$dmarc->is_dkim_aligned(),              "is_dkim_aligned, miss" );

    # no DKIM signatures
    ok( $dmarc->dkim( [] ), "dkim, no signatures" );
    ok( !$dmarc->is_dkim_aligned(), "is_dkim_aligned, empty" );

    # PSL listed domains

    ok( $dmarc->dkim(
            [   {   domain       => 'net',
                    selector     => 'apr2013',
                    result       => 'pass',
                    human_result => 'pass',
                },
            ]
        ),
        "dkim, setup"
    );

    ok( $dmarc->header_from('net'), "dkim, set header_from" );
    ok( $dmarc->is_dkim_aligned(),               "is_dkim_aligned, relaxed" );

    # negative test
    ok( $dmarc->header_from('example.net'), "dkim, set header_from" );
    ok( !$dmarc->is_dkim_aligned(),              "is_dkim_aligned, miss" );

}

sub test_is_aligned {
    $dmarc->result->spf('pass');
    $dmarc->result->dkim('pass');
    ok( $dmarc->is_aligned(), "is_aligned, both" );

    $dmarc->result->dkim('fail');
    ok( $dmarc->is_aligned(), "is_aligned, spf" );

    $dmarc->result->dkim('pass');
    $dmarc->result->spf('fail');
    ok( $dmarc->is_aligned(), "is_aligned, dkim" );

    $dmarc->result->dkim('fail');
    ok( !$dmarc->is_aligned(), "is_aligned, none" )
        or diag Data::Dumper::Dumper( $dmarc->is_aligned() );
}

sub test_is_whitelisted {
    my %good = (
            '127.0.0.1' => 'local_policy',
            '127.0.0.3' => 'trusted_forwarder',
        );
    foreach ( keys %good ) {
        cmp_ok( $dmarc->is_whitelisted($_), 'eq', $good{$_}, "is_whitelisted, $_, $good{$_}");
    };

    my @bad = qw/ 127.0.0.2 10.0.0.0 /;
    foreach ( @bad ) {
        ok( ! $dmarc->is_whitelisted($_), "is_whitelisted, neg, $_");
    };
};

sub sample_dmarc {
    return (
        config_file   => 'mail-dmarc.ini',
        source_ip     => '192.0.1.1',
        envelope_to   => 'example.com',
        envelope_from => 'cars4you.info',
        dkim          => [],
        spf           => [ { domain => 'unrelated.example.com', scope => 'mfrom', result => 'pass' } ],
        @_,
    );
}

sub test_validate_auto_save_failure {
    my $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from => 'tnpi.net',
        spf         => [ { domain => 'tnpi.net', scope => 'mfrom', result => 'pass' } ],
    ) );
    $dmarc->set_resolver($resolver);
    local $dmarc->config->{report_store}{auto_save} = 1;
    no warnings 'redefine';
    local *Mail::DMARC::PurePerl::save_aggregate = sub { die "store is down\n" };

    my $result;
    stderr_like { $result = $dmarc->validate } qr/auto_save failed: store is down/,
        'validate, warns when auto_save fails';
    is( $result->result, 'pass', 'validate, and still returns its result' );
}

sub test_validate {

    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from => 'tnpi.net',
        dkim        => [
            {   domain       => 'example.com',
                selector     => 'apr2013',
                result       => 'fail',
                human_result => 'fail (body has been altered)',
            }
        ],
        spf => [ { domain => 'tnpi.net', scope => 'mfrom', result => 'pass' } ],
    ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    #print Dumper($dmarc->result);
    ok($dmarc->is_spf_aligned(), "validate, one-shot, is_spf_aligned, yes" );
    ok(!$dmarc->is_dkim_aligned(), "validate, one-shot, is_dkim_aligned, no" );
}

sub test_tree_walk {
    # Lucky anchor: psd=n stops the walk; that domain is the org domain
    $dmarc->init;
    $dmarc->header_from('anchor.dmarctest.net');
    my ($rec, $org, $at) = $dmarc->tree_walk('anchor.dmarctest.net');
    ok( $rec, "tree_walk, psd=n anchor: record found" );
    is( $org, 'anchor.dmarctest.net', "tree_walk, psd=n: org = anchor domain" );
    is( $at,  'anchor.dmarctest.net', "tree_walk, psd=n: at = anchor domain" );

    # Subdomain of anchor domain
    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('sub.anchor.dmarctest.net');
    ok( $rec, "tree_walk, psd=n anchor: record found for subdomain" );
    is( $org, 'anchor.dmarctest.net', "tree_walk, subdomain walks to anchor" );

    # PSD: psd=y, org domain is one label below
    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('sub.psd.dmarctest.net');
    ok( $rec, "tree_walk, psd=y: record found" );
    is( $org, 'sub.psd.dmarctest.net', "tree_walk, psd=y: org = domain below PSD" );

    # PSD with a deeper author: org domain is the PSD's child, not the author
    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('deep.sub.psd.dmarctest.net');
    is( $org, 'sub.psd.dmarctest.net',
        "tree_walk, psd=y: deep author resolves org to PSD child" );

    # neither Author nor Organizational Domain has a record
    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('a.x.sub.psd.dmarctest.net');
    is( $org, 'sub.psd.dmarctest.net', "tree_walk, psd=y: org is PSD child" );
    is( $at,  'psd.dmarctest.net',     "tree_walk, psd=y: policy from PSD" );

    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('x.y.deeppsd.e.d.c.b.dmarctest.net');
    is( $org, 'y.deeppsd.e.d.c.b.dmarctest.net',
        "tree_walk, psd=y after shortcut: org is PSD child" );
    is( $at, 'y.deeppsd.e.d.c.b.dmarctest.net',
        "tree_walk, psd=y after shortcut: org record queried" );

    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('MAIL.TW1.dmarctest.net.');
    is( $at, 'mail.tw1.dmarctest.net', "tree_walk, trailing dot: author record" );

    my %policy_domain = (
        'a.mail.tw1.dmarctest.net' => 'tw1.dmarctest.net',
        'a.mail.tw2.dmarctest.net' => 'tw2.dmarctest.net',
        'a.tw3.dmarctest.net'      => 'a.tw3.dmarctest.net',
        'a.mail.tw4.dmarctest.net' => 'tw4.dmarctest.net',
    );
    for my $from ( sort keys %policy_domain ) {
        $dmarc->init;
        ($rec, $org, $at) = $dmarc->tree_walk($from);
        is( $org, $policy_domain{$from}, "tree_walk, $from: org" );
        is( $at,  $policy_domain{$from}, "tree_walk, $from: policy domain" );

        my $v = Mail::DMARC::PurePerl->new( sample_dmarc( header_from => $from ) );
        $v->set_resolver($resolver);
        $v->validate();
        is( $v->result->disposition, 'reject', "validate $from: reject" )
            or diag Dumper( $v->result );
    }

    # No DMARC records at all, tree_walk returns undef (get_organizational_domain
    # falls back to PSL for the org domain)
    $dmarc->init;
    ($rec, $org, $at) = $dmarc->tree_walk('bbc.co.uk');
    ok( !$rec, "tree_walk, no records: record is undef" );
    ok( !defined $org, "tree_walk, no records: org is undef (PSL fallback in get_org_dom)" );

    # Caching: second call returns same result without extra DNS queries
    $dmarc->init;
    $dmarc->tree_walk('tnpi.net');
    ok( $dmarc->{_tw_cache}{'tnpi.net'}, "tree_walk, cache populated" );
    ($rec, $org, $at) = $dmarc->tree_walk('tnpi.net');
    is( $org, 'tnpi.net', "tree_walk, cached result correct" );
}

sub test_validate_t_tag {
    # t=y: reject policy should be downgraded to quarantine
    $dmarc->init;
    $dmarc->config('t/mail-dmarc.ini');
    $dmarc->source_ip('192.0.1.1');
    $dmarc->envelope_to('example.com');
    $dmarc->envelope_from('cars4you.info');
    $dmarc->header_from('ttest.dmarctest.net');
    $dmarc->dkim([]);
    $dmarc->spf([{
        domain => 'unrelated.example.com',
        scope  => 'mfrom',
        result => 'pass',
    }]);
    lives_ok { $dmarc->validate() } "validate t=y, validate() did not die";
    my $result = $dmarc->result;
    ok( $result, "validate t=y, result exists" );
    is( $result->disposition, 'quarantine',
        "validate t=y, disposition downgraded from reject to quarantine" );
    is( $result->reason->[0]->type, 'policy_test_mode', "validate t=y, reason policy_test_mode" );
}

sub test_validate_invalid_sp {
    my %subtests = (
        'invalid-sp-and-with-rua.example.com'    => 'pass',
        'invalid-sp-and-without-rua.example.com' => 'none',
    );
    while (my ($header_from, $expected_result) = each %subtests) {
        $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
            header_from => $header_from,
            spf         => [ { domain => $header_from, scope => 'mfrom', result => 'pass' } ],
        ) );
        $dmarc->set_resolver($resolver);
        $dmarc->validate();
        is($dmarc->result->result, $expected_result, "DMARC result is ${expected_result}") or diag Dumper($dmarc->result);
    }
}

sub test_validate_psd_y {
    # psd=y record with no p= tag: $effective_p must default to 'none', no warnings
    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from => 'sub.psd.dmarctest.net',
    ) );
    $dmarc->set_resolver($resolver);
    $dmarc->config;    # warm cache so the one-time no-ini warning fires outside the trap
    my @warns;
    local $SIG{__WARN__} = sub { push @warns, @_ };
    $dmarc->validate();
    my $result = $dmarc->result;
    is( $result->result,      'fail', 'psd=y: result is fail (alignment failed)' );
    is( $result->disposition, 'none', 'psd=y: disposition is none (no p= → default none)' );
    is( $result->published->p, 'none',
        'psd=y: published policy has p=none after discover_policy' );
    ok( !@warns, 'psd=y: no uninitialized-value warnings' )
        or diag "warnings: @warns";
}

sub test_validate_rfc9989 {
    {
        no warnings 'redefine';
        local *Mail::DMARC::PurePerl::_author_domain_exists = sub { 0 };
        _run_np_subtests(
            [ 'ghost.nppsd.dmarctest.net', 'reject', 'np on PSD: non-existent registered domain' ],
        );
    }

    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc( header_from => 'badp.dmarctest.net' ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    is( $dmarc->result->result, 'fail', 'invalid p with rua: DMARC still applies' );
    is( eval { $dmarc->result->published->p }, 'none', 'invalid p with rua: treated as p=none' );

    # Sender is forgeable (RFC 9989 A.3)
    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from_raw => 'ceo@mfbank.dmarctest.net, x@mfother.dmarctest.net',
        sender          => 'mfother.dmarctest.net',
        spf => [ { domain => 'mfother.dmarctest.net', scope => 'mfrom', result => 'pass' } ],
    ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    is( $dmarc->header_from,         'mfbank.dmarctest.net', 'multiple From: strictest domain kept' );
    is( $dmarc->result->disposition, 'reject',               'multiple From: reject applied' );

    # display names and comments hold no author, e.g. a list's From rewrite
    for my $raw ( '"ceo@mfbank.dmarctest.net via List" <x@mfother.dmarctest.net>',
        '(ceo@mfbank.dmarctest.net) x@mfother.dmarctest.net',
        '"Joe@corp" <x@mfother.dmarctest.net>' ) {
        $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc( header_from_raw => $raw ) );
        $dmarc->set_resolver($resolver);
        $dmarc->validate();
        is( $dmarc->header_from, 'mfother.dmarctest.net', "From mailbox only: $raw" );
    }

    for my $raw ( 'ceo@mfbank.dmarctest.net (note\)text), x@mfother.dmarctest.net',
        'x@mfother.dmarctest.net ("), ceo@mfbank.dmarctest.net (")',
        'x@mfother.dmarctest.net (, ceo@mfbank.dmarctest.net' ) {
        $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
            header_from_raw => $raw,
            spf => [ { domain => 'mfother.dmarctest.net', scope => 'mfrom', result => 'pass' } ],
        ) );
        $dmarc->set_resolver($resolver);
        $dmarc->validate();
        is( $dmarc->result->disposition, 'reject', "From author kept: $raw" );
    }

    my $strict = Mail::DMARC::Policy->new('v=DMARC1; p=reject; adkim=s');
    $strict->domain('example.com');
    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from_raw => 'x@a.example.com, y@b.example.com',
        dkim => [ { domain => 'example.com', selector => 's', result => 'pass' } ],
        spf  => [],
    ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate($strict);
    is( $dmarc->result->result,      'fail',   'supplied policy, multiple From: adkim=s applied' );
    is( $dmarc->result->disposition, 'reject', 'supplied policy, multiple From: p=reject applied' );

    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from_raw => join ', ', map {"x\@d$_.example.com"} 1 .. 5, 'mfbank.dmarctest.net' ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    is( $dmarc->result->result, 'permerror', 'From domains over the limit: permerror' );

    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc( header_from => 'tnpi.net' ) );
    $dmarc->set_resolver($resolver);
    {
        no warnings 'redefine';
        my $send = \&Net::DNS::Resolver::Mock::send;
        local *Net::DNS::Resolver::Mock::send = sub {
            return if $_[1] eq '_dmarc.tnpi.net';
            return $send->(@_);
        };
        $dmarc->validate();
    }
    is( $dmarc->result->result,      'temperror', 'DNS failure: temperror' );
    is( $dmarc->result->disposition, 'none',      'DNS failure: no policy applied' );

    for my $txt ( 'v=DMARC1; p=none', 'v=dmarc1;p=none', '"v=DMARC1; p=none"',
        ' v = DMARC1 ;p=none', 'v=DMARC1, p=none', 'v=DMARC1' ) {
        ok( Mail::DMARC::PurePerl::_is_dmarc_record($txt), "DMARC record: $txt" );
    }
    for my $txt ( 'v=DMARC10; p=none', 'v=spf1 -all', 'p=none; v=DMARC1' ) {
        ok( !Mail::DMARC::PurePerl::_is_dmarc_record($txt), "not a DMARC record: $txt" );
    }

    _run_np_subtests( [ 'quoted.dmarctest.net', 'reject', 'quoted TXT record (#39)' ] );

    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from => 'tnpi.net',
        dkim        => [
            { domain => 'other.example.com', selector => 's', result => 'pass' },
            { domain => 'tnpi.net',          selector => 's', result => 'fail' },
            { domain => 'www.tnpi.net',      selector => 's', result => 'pass' },
            { domain => 'tnpi.net',          selector => 's', result => 'pass' },
        ],
    ) );
    $dmarc->set_resolver($resolver);
    is_deeply( [ map { "$_->{domain} $_->{result}" } @{ $dmarc->dkim_for_report } ],
        [ 'tnpi.net pass', 'www.tnpi.net pass', 'other.example.com pass', 'tnpi.net fail' ],
        'dkim_for_report: RFC 9990 3.1.3 order' );

    $dmarc->init;
    my $policy = $dmarc->policy->parse('v=DMARC1; p=none; rua=mailto:r@reports.example.org');
    $policy->{domain} = 'extov.dmarctest.net';
    $dmarc->result->published($policy);
    ok( !$dmarc->verify_external_reporting( { uri => URI->new('mailto:r@reports.example.org') } ),
        'external override to another host: not authorized' );

    $policy->{domain} = join( '.', ('a' x 60) x 4 ) . '.example.com';
    ok( !$dmarc->verify_external_reporting( { uri => URI->new('mailto:r@reports.example.org') } ),
        'external verification name over 253 octets: not authorized' );
}

sub _run_np_subtests {
    my @subtests = @_;
    for my $t (@subtests) {
        my ($header_from, $expected_disp, $label) = @$t;
        $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc( header_from => $header_from ) );
        $dmarc->set_resolver($resolver);
        $dmarc->validate();
        is( $dmarc->result->disposition, $expected_disp, $label )
            or diag Dumper($dmarc->result);
    }
}

sub test_validate_np_tag {
    # Tests that use the real _author_domain_exists: the mock resolver returns
    # NOERROR/NODATA for names in the zone that lack the queried record type, which
    # is enough to exercise the NODATA-handling fix.
    _run_np_subtests(
        # existing subdomain (has MX in mock): p=none applies
        [ 'real.np.dmarctest.net',    'none', 'np tag: existing subdomain uses p=none' ],
        # TXT-only subdomain: NOERROR/NODATA for A/AAAA/MX/NS → name exists → np= must NOT apply
        [ 'txtonly.np.dmarctest.net', 'none', 'np tag: TXT-only subdomain treated as existing (p=none, not np=reject)' ],
    );

    # Ghost-subdomain tests: Net::DNS::Resolver::Mock returns NOERROR/NODATA for
    # unknown names, whereas real DNS returns NXDOMAIN.
    {
        no warnings 'redefine';
        local *Mail::DMARC::PurePerl::_author_domain_exists = sub { 0 };
        _run_np_subtests(
            [ 'ghost.np.dmarctest.net',       'reject',     'np tag: non-existent subdomain uses np=reject' ],
            [ 'ghost.npnosp.dmarctest.net',   'quarantine', 'np absent: NXDOMAIN subdomain uses sp=quarantine' ],
            [ 'ghost.npnone.dmarctest.net',   'none',       'np=none: NXDOMAIN subdomain disposition is none' ],
            [ 'ghost.npttest2.dmarctest.net', 'quarantine', 'np+t=y: NXDOMAIN subdomain reject downgraded by t=y' ],
        );
    }
}

sub test_exists_in_dns {
    # RFC 9989 3.2.13 makes NXDOMAIN the only signal for non-existence, and
    # Net::DNS::Resolver::Mock always answers NOERROR, so every name reachable
    # through the mock resolver exists.
    my %exists = (
        'tnpi.net'                 => 1,
        'fake.mail-dmarc.tnpi.net' => 1,    # organizational name exists
        # TXT-only, and its organizational domain has no A/AAAA/MX/NS either:
        # NOERROR/NODATA means the name exists, it just doesn't publish those
        # record types
        'txtonly.dmarctest.net' => 1,
    );

    foreach my $dom ( sort keys %exists ) {
        $dmarc->init;
        my $r = $dmarc->exists_in_dns($dom);
        is( $r ? 1 : 0, $exists{$dom}, "exists_in_dns, $dom" );
    }

    # The mock resolver cannot synthesize NXDOMAIN, so drive the non-existent
    # case through _dns_name_exists directly.
    no warnings 'redefine';    ## no critic (ProhibitNoWarnings)
    local *Mail::DMARC::PurePerl::_dns_name_exists = sub { 0 };
    my $gone = 'no-such-made-up-name-should-exist.com.uk.nonsense';
    $dmarc->init;
    ok( !$dmarc->exists_in_dns($gone), "exists_in_dns, $gone" );
    is( $dmarc->result->result,      'none', "$gone, result none" );
    is( $dmarc->result->disposition, 'none', "$gone, disposition none" );
    like( $dmarc->result->reason->[0]->comment,
        qr/not in DNS/, "$gone, reason not in DNS" );
}

sub test_get_organizational_domain {
    # DMARCbis: org domain is determined by DNS Tree Walk, not PSL.
    # Domains with a DMARC record in their tree anchor the org domain.
    # When no DMARC records exist in the DNS tree, get_organizational_domain()
    # falls back to the PSL.
    my %domains = (
        # record at _dmarc.tnpi.net (psd=u default): org = tnpi.net
        'tnpi.net'              => 'tnpi.net',
        'www.tnpi.net'          => 'tnpi.net',
        'mail-dmarc.tnpi.net'   => 'tnpi.net',

        # record at _dmarc.anchor.dmarctest.net with psd=n: lucky anchor
        'anchor.dmarctest.net'     => 'anchor.dmarctest.net',
        'sub.anchor.dmarctest.net' => 'anchor.dmarctest.net',

        # no DMARC records anywhere: org domain = from domain
        'bbc.co.uk'             => 'bbc.co.uk',
    );

    foreach ( keys %domains ) {
        $dmarc->init;
        cmp_ok(
            $domains{$_}, 'eq',
            $dmarc->get_organizational_domain($_),
            "get_organizational_domain, $_"
        );
    }
}

sub test_fetch_dmarc_record {
    my ($matches) = $dmarc->fetch_dmarc_record('mail-dmark.tnpi.net');
    is_deeply( $matches, [], 'fetch_dmarc_record, non-exist' );

    #warn Dumper($matches);

    ($matches) = $dmarc->fetch_dmarc_record('mail-dmarc.tnpi.net');
    is_deeply( $matches, [$test_rec], 'fetch_dmarc_record' );

    ($matches) = $dmarc->fetch_dmarc_record('com');
    is_deeply( $matches, [], 'fetch_dmarc_record, 1.2.4 TLD lookup not allowed' );
}

sub test_get_from_dom {

    my %froms = get_test_headers();
    foreach my $h ( keys %froms ) {
        $dmarc->init;
        $dmarc->header_from_raw($h);
        my $s;
        my $error = '';
        try {
            $s = $dmarc->get_from_dom();
        }
        catch ($e) {
            $error = $e;
        }
        if ( $froms{$h} ) {
            ok( $s eq $froms{$h}, "get_from_dom, $s eq $froms{$h}" );
        }
        else {
            chomp $error;
            ok( 1, "get_from_dom, $h, $error" );
        };
    }
}


sub test_validate_idn {
    my $u_label = "b\x{fc}cher.dmarctest.net";
    my $a_label = 'xn--bcher-kva.dmarctest.net';

    $dmarc = Mail::DMARC::PurePerl->new(
        sample_dmarc( header_from_raw => "ceo\@$u_label" ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    is( eval { $dmarc->result->published->domain },
        $a_label, 'IDN From: policy found at the A-label' );
    is( $dmarc->result->disposition, 'reject', 'IDN From: its p=reject applies' );

    my $utf8_bytes = "b\xc3\xbccher.dmarctest.net";
    $dmarc = Mail::DMARC::PurePerl->new(
        sample_dmarc( header_from_raw => "ceo\@$utf8_bytes" ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    is( eval { $dmarc->result->published->domain },
        $a_label, 'IDN From as UTF-8 bytes: policy found at the A-label' );
    is( $dmarc->result->disposition, 'reject', 'IDN From as UTF-8 bytes: its p=reject applies' );

    $dmarc = Mail::DMARC::PurePerl->new( sample_dmarc(
        header_from_raw => "ceo\@$u_label",
        spf => [ { domain => $a_label, scope => 'mfrom', result => 'pass' } ],
    ) );
    $dmarc->set_resolver($resolver);
    $dmarc->validate();
    is( $dmarc->result->result, 'pass', 'IDN From: aligns with an A-label SPF domain' );
}
