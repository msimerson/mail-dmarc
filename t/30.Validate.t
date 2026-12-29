use strict;
use warnings;
use lib 'lib';
use lib 't/lib';
use File::Temp ();
use Test::More;
use Mail::DMARC::PurePerl;
use Mail::DMARC::Test::Resolver;

use Test::File::ShareDir
  -share => { -dist => { 'Mail-DMARC' => 'share' } };

my $dmarc = Mail::DMARC::PurePerl->new();

sub use_zone {
    my $resolver = Mail::DMARC::Test::Resolver->new;
    $resolver->zonefile_parse( join "\n", @_, '' ) if @_;
    $dmarc->set_resolver($resolver);
    return;
}

my @example_reject = (
    'example.com.        600 MX  10 mail.example.com.',
    '_dmarc.example.com. 600 TXT "v=DMARC1; p=reject;"',
);

sub subdomain_zone {
    my ($policy) = @_;
    return (
        'sub.example.com.    600 A   192.0.2.1',
        'example.com.        600 NS  ns.example.com.',
        qq{_dmarc.example.com. 600 TXT "$policy"},
    );
}

subtest 'Basic Pass' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->dkim({ domain => 'example.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'example.com', scope => 'mfrom', result => 'pass' });
    use_zone(@example_reject);

    my $result = $dmarc->validate;
    is($result->result, 'pass', 'Result is pass');
    is($result->disposition, 'none', 'Disposition is none');
};

subtest 'Non-existent domain without a policy' => sub {
    $dmarc->init;
    $dmarc->header_from('no-such-domain.com');
    $dmarc->dkim({ domain => 'no-such-domain.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'no-such-domain.com', scope => 'mfrom', result => 'pass' });
    use_zone();

    my $result = $dmarc->validate;
    is($result->result, 'none', 'Result is none');
    is($result->disposition, 'none', 'Disposition is none');
    like($result->reason->[0]->comment, qr/no policy/, 'Reason is no policy');
};

subtest 'SPF helo scope should not satisfy DMARC alignment' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->spf([
        {
            domain => 'other.com',
            scope  => 'mfrom',
            result => 'pass',   # mfrom pass but domain doesn't align
        },
        {
            domain => 'example.com',
            scope  => 'helo',
            result => 'pass',   # helo aligns but RFC 7489 §4.3.2 says only mfrom counts
        }
    ]);
    my $policy = Mail::DMARC::Policy->new(v => 'DMARC1', p => 'reject');
    $dmarc->{policy} = $policy;

    $dmarc->is_spf_aligned;

    is($dmarc->result->spf, 'fail', "helo-scoped SPF should not satisfy DMARC alignment");
};

subtest 'SPF should pass if at least one pass is aligned' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->spf([
        {
            domain => 'other.com',
            scope  => 'mfrom',
            result => 'pass',
        },
        {
            domain => 'example.com',
            scope  => 'mfrom',
            result => 'pass',
        }
    ]);
    my $policy = Mail::DMARC::Policy->new(v => 'DMARC1', p => 'reject');
    $dmarc->{policy} = $policy;

    $dmarc->is_spf_aligned;

    is($dmarc->result->spf, 'pass', "SPF should pass if at least one pass is aligned");
    is($dmarc->result->spf_align, 'strict', "SPF should be strictly aligned");
};

subtest 'SPF Fail, DKIM Pass' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->dkim({ domain => 'example.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'other.com', scope => 'mfrom', result => 'pass' }); # Unaligned
    use_zone(@example_reject);

    my $result = $dmarc->validate;
    is($result->result, 'pass', 'Result is pass (via DKIM)');
    is($result->disposition, 'none', 'Disposition is none');
};

subtest 'Both Fail, Policy Reject' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->dkim({ domain => 'other.com', result => 'pass', selector => 's1' }); # Unaligned
    $dmarc->spf({ domain => 'other.com', scope => 'mfrom', result => 'pass' }); # Unaligned
    use_zone(@example_reject);

    my $result = $dmarc->validate;
    is($result->result, 'fail', 'Result is fail');
    is($result->disposition, 'reject', 'Disposition is reject');
};

subtest 'Both Fail, Policy Quarantine' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->dkim({ domain => 'other.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'other.com', scope => 'mfrom', result => 'pass' });
    use_zone(
        'example.com.        600 MX  10 mail.example.com.',
        '_dmarc.example.com. 600 TXT "v=DMARC1; p=quarantine;"',
    );

    my $result = $dmarc->validate;
    is($result->result, 'fail', 'Result is fail');
    is($result->disposition, 'quarantine', 'Disposition is quarantine');
};

subtest 'Subdomain Policy' => sub {
    $dmarc->init;
    $dmarc->header_from('sub.example.com');
    $dmarc->dkim({ domain => 'other.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'other.com', scope => 'mfrom', result => 'pass' });
    use_zone( subdomain_zone('v=DMARC1; p=none; sp=reject;') );

    my $result = $dmarc->validate;
    is($result->result, 'fail', 'Result is fail');
    is($result->disposition, 'reject', 'Disposition is reject (via sp)');
};

subtest 'Relaxed Alignment' => sub {
    $dmarc->init;
    $dmarc->header_from('sub.example.com');
    $dmarc->dkim({ domain => 'example.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'other.example.com', scope => 'mfrom', result => 'pass' });
    use_zone( subdomain_zone('v=DMARC1; p=reject; adkim=r; aspf=r;') );

    my $result = $dmarc->validate;
    is($result->result, 'pass', 'Result is pass (via relaxed alignment)');
    is($result->dkim_align, 'relaxed', 'DKIM alignment is relaxed');
    is($result->spf_align, 'relaxed', 'SPF alignment is relaxed');
};

subtest 'Strict Alignment (Fail)' => sub {
    $dmarc->init;
    $dmarc->header_from('sub.example.com');
    $dmarc->dkim({ domain => 'example.com', result => 'pass', selector => 's1' });
    $dmarc->spf({ domain => 'example.com', scope => 'mfrom', result => 'pass' });
    use_zone( subdomain_zone('v=DMARC1; p=reject; adkim=s; aspf=s;') );

    my $result = $dmarc->validate;
    is($result->result, 'fail', 'Result is fail (strict alignment requested)');
};

subtest 'No Policy' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    use_zone('example.com. 600 MX 10 mail.example.com.');

    my $result = $dmarc->validate;
    is($result->result, 'none', 'Result is none when no policy found');
};

subtest 'PSL Exception (!www.ck)' => sub {
    $dmarc->init;

    no warnings 'redefine';
    local *Mail::DMARC::Base::get_public_suffix_list = sub {
        return {
            'ck' => 1,
            '*.ck' => 1,
            '!www.ck' => 1,
        };
    };

    # Rule: *.ck is public suffix. foo.ck matches *.ck.
    # foo.ck is a public suffix (x=2 labels).
    # Org dom of bar.foo.ck is (x+1) = 3 labels -> bar.foo.ck.

    # Rule: !www.ck is exception. matches ck (x=1 label).
    # Org dom of bar.www.ck is (x+1) = 2 labels -> www.ck.

    is($dmarc->get_organizational_domain('bar.foo.ck'), 'bar.foo.ck', 'bar.foo.ck is org dom (foo.ck is public suffix)');
    is($dmarc->get_organizational_domain('bar.www.ck'), 'www.ck', 'www.ck is org dom (www.ck is NOT public suffix)');
};

subtest 'Whitelisting' => sub {
    $dmarc->init;
    $dmarc->header_from('example.com');
    $dmarc->source_ip('1.2.3.4');

    my $white = File::Temp->new;
    print {$white} "1.2.3.4 local_policy Whitelisted IP\n";
    close $white;

    local $dmarc->config->{smtp}{whitelist} = $white->filename;
    delete $dmarc->{_whitelist}; # Clear cache

    # Both fail, but should be whitelisted to 'none'
    $dmarc->dkim({ domain => 'other.com', result => 'pass' });
    $dmarc->spf({ domain => 'other.com', scope => 'mfrom', result => 'pass' });
    use_zone(@example_reject);

    my $result = $dmarc->validate;
    is($result->result, 'fail', 'Result is still fail');
    is($result->disposition, 'none', 'Disposition is none due to whitelist');
    is($result->reason->[0]{type}, 'local_policy', 'Reason type is local_policy');
    is($result->reason->[0]{comment}, 'Whitelisted IP', 'Reason comment matches');
    delete $dmarc->{_whitelist};
};

subtest 'External Reporting Verification' => sub {
    my @zone = (
        'example.com.        600 MX  10 mail.example.com.',
        '_dmarc.example.com. 600 TXT "v=DMARC1; p=none; rua=mailto:dmarc@other.com"',
        'other.com.          600 MX  10 mail.other.com.',
    );

    no warnings 'redefine';
    local *Mail::DMARC::save_aggregate = sub { return 1 };    # no store needed

    $dmarc->init;
    $dmarc->header_from('example.com');
    use_zone( @zone, 'example.com._report._dmarc.other.com. 600 TXT "v=DMARC1"' );

    my $result = $dmarc->validate;
    my $rua = $result->published->rua;
    is($rua, 'mailto:dmarc@other.com', 'RUA is preserved if verified');

    my $res = $dmarc->save_aggregate();
    is($res, 1, 'save_aggregate succeeds if verified');

    $dmarc->init;
    $dmarc->header_from('example.com');
    use_zone(@zone);
    $result = $dmarc->validate;

    $res = $dmarc->save_aggregate();
    is($res, undef, 'save_aggregate returns undef if NOT verified');
};

subtest 'Only mailto report URIs are saved' => sub {
    no warnings 'redefine';
    local *Mail::DMARC::save_aggregate = sub { return 1 };    # no store needed

    my %saved = (
        'https://example.com/r'                             => undef,
        'https://example.com/r,mailto:dmarc@example.com!5k' => 'mailto:dmarc@example.com!5120',
    );
    foreach my $rua ( sort keys %saved ) {
        $dmarc->init;
        $dmarc->header_from('example.com');
        use_zone(
            'example.com.        600 MX  10 mail.example.com.',
            qq{_dmarc.example.com. 600 TXT "v=DMARC1; p=none; rua=$rua"},
        );
        my $result = $dmarc->validate;
        is( $dmarc->save_aggregate, $saved{$rua} && 1, "save_aggregate, $rua" );
        is( $result->published->rua, $saved{$rua}, 'and the published rua is mailto only' )
            if $saved{$rua};
    }
};

done_testing();
