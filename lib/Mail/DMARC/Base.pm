package Mail::DMARC::Base;
use strict;
use warnings;
use feature 'signatures';
no warnings 'experimental::args_array_with_signatures';    ## no critic (ProhibitNoWarnings)

our $VERSION = '2.20261229';

use Carp;
use Config::Tiny;
use File::ShareDir;
use HTTP::Tiny;
use IO::File;
use Net::DNS::Resolver;
use Socket;
require URI::_idna;
use XML::LibXML;

sub new( $class, @args ) {
    croak "invalid args" if @args % 2 != 0;
    return bless {
        config_file => 'mail-dmarc.ini',
        @args,    # this may override config_file
    }, $class;
}

my $fake_time;

sub time ($self) {    ## no critic (BuiltinHomonyms)
    return $fake_time // CORE::time;
}

sub set_fake_time ( $self, $time ) {
    $fake_time = $time;
    return;
}

sub config( $self, $file = undef, @too_many ) {
    croak "invalid args"   if @too_many;
    return $self->{config} if ref $self->{config} && !$file;
    return $self->{config} = $self->get_config($file);
}

sub get_prefix( $self, $subdir = undef ) {
    return
        map { $_ . ( $subdir ? $subdir : '' ) } qw[ /usr/local/ /opt/local/ / ./ ];
}

sub get_sharefile( $self, $file ) {
    my $match = File::ShareDir::dist_file( 'Mail-DMARC', $file );
    $self->progress("using $match for $file");
    return $match;
}

sub get_config( $self, $file = undef ) {
    $file ||= $ENV{MAIL_DMARC_CONFIG_FILE} || $self->{config_file};
    croak                            if !$file;
    return Config::Tiny->read($file) if -r $file;    # fully qualified

    # search <prefix>/etc and the mail/ subdir where mail daemons (and
    # FreeBSD ports, e.g. authentication_milter) conventionally install it
    foreach my $d ( map { ( $_, "$_/mail" ) } $self->get_prefix('etc') ) {
        next                              if !-d $d;
        next                              if !-e "$d/$file";
        croak "unreadable file: $d/$file" if !-r "$d/$file";
        return Config::Tiny->read("$d/$file");
    }

    if ( $file ne 'mail-dmarc.ini' ) {
        croak "unable to find requested config file $file\n";
    }

    # once per process: a mail filter that makes a new object for each
    # message would otherwise log this for every message
    $self->carp_line('no mail-dmarc.ini found; using bundled defaults')
        if !$Mail::DMARC::Base::_warned_no_ini++;
    return Config::Tiny->read( $self->get_sharefile('mail-dmarc.ini') );
}

sub any_inet_ntop( $self, $ip_bin ) {
    $ip_bin or croak "missing IP in request";

    if ( length $ip_bin == 16 ) {
        return Socket::inet_ntop( AF_INET6, $ip_bin );
    }

    return Socket::inet_ntop( AF_INET, $ip_bin );
}

sub any_inet_pton( $self, $ip_txt ) {
    $ip_txt or croak "missing IP in request";

    if ( $ip_txt =~ /:/ ) {
        return Socket::inet_pton( AF_INET6, $ip_txt )
            || croak "invalid IPv6: $ip_txt";
    }

    return Socket::inet_pton( AF_INET, $ip_txt )
        || croak "invalid IPv4: $ip_txt";
}

{
    my $public_suffixes;
    my $public_suffixes_stamp;

    sub get_public_suffix_list($self) {
        if ($public_suffixes) { return $public_suffixes; }
        no warnings 'once';    ## no critic
        $Mail::DMARC::psl_loads++;
        my $file = $self->find_psl_file();
        $public_suffixes_stamp = ( stat($file) )[9];

        open my $fh, '<:encoding(UTF-8)', $file
            or croak "unable to open $file for read: $!\n";

        # load PSL into hash for fast lookups, esp. for long running daemons
        my %psl = map { $_ => 1 }
            grep { $_ !~ /^[\/\s]/ }    # weed out comments & whitespace
            map  { chomp($_); $_ }      ## no critic, remove line endings
            <$fh>;
        close $fh;
        return $public_suffixes = \%psl;
    }

    sub check_public_suffix_list($self) {
        my $file                      = $self->find_psl_file();
        my $new_public_suffixes_stamp = ( stat($file) )[9];
        if ( $new_public_suffixes_stamp != $public_suffixes_stamp ) {
            $public_suffixes = undef;
            $self->get_public_suffix_list();
            return 1;
        }
        return 0;
    }
}

sub is_public_suffix( $self, $zone ) {
    croak "missing zone name!" if !$zone;

    my $public_suffixes = $self->get_public_suffix_list();

    $zone = URI::_idna::decode( $zone, 0 ) // $zone if $zone =~ /xn--/;

    # Check for exception rules
    return 0 if $public_suffixes->{"!$zone"};

    # Check for direct match
    return 1 if $public_suffixes->{$zone};

    # Check for wildcard match
    my @labels = split /\./, $zone;
    if ( @labels > 1 ) {
        my $wildcard = join '.', '*', (@labels)[ 1 .. scalar(@labels) - 1 ];
        return 1 if $public_suffixes->{$wildcard};
    }

    return 0;
}

sub update_psl_file( $self, $dryrun = undef ) {
    my $psl_file = $self->find_psl_file();

    die "No Public Suffix List file found\n"                  if ( !$psl_file );
    die "Public suffix list file $psl_file not found\n"       if ( !-f $psl_file );
    die "Cannot write to Public Suffix List file $psl_file\n" if ( !-w $psl_file );

    my $url = 'https://publicsuffix.org/list/effective_tld_names.dat';
    if ($dryrun) {
        print
            "Will attempt to update the Public Suffix List file at $psl_file (dryrun mode)\n";
        return;
    }

    # mirror() asks for a newer list than the file it is given, by its mtime
    my $new = "$psl_file.new";
    open my $fh, '>', $new or die "Cannot write $new: $!\n";
    close $fh;
    my $mtime = ( stat $psl_file )[9];
    utime $mtime, $mtime, $new;

    my $response = HTTP::Tiny->new( verify_SSL => 1 )->mirror( $url, $new );
    my $content  = $response->{'content'};
    if ( $response->{'success'} && $response->{'status'} ne '304' ) {
        if ( !$self->is_suffix_list( $self->slurp($new) ) ) {
            unlink $new;
            die "The download from $url is not a Public Suffix List\n";
        }
        rename $new, $psl_file or die "Cannot replace $psl_file: $!\n";
    }
    unlink $new;
    if ( !$response->{'success'} ) {
        my $status = $response->{'status'};
        die
            "HTTP Request for Public Suffix List file failed with error $status ($content)\n";
    }
    else {
        if ( $response->{'status'} eq '304' ) {
            print "Public Suffix List file $psl_file not modified\n";
        }
        else {
            print "Public Suffix List file $psl_file updated\n";
        }
    }
    return;
}

# A captive portal's page or a cut off download would make every domain invalid
sub is_suffix_list( $self, $text ) {
    return 0 if $text !~ /^\/\/ ===BEGIN ICANN DOMAINS===/m;
    return 0 if $text !~ /^\/\/ ===END ICANN DOMAINS===/m;
    return 0 if $text !~ /^com$/m;
    my $entries = () = $text =~ /^[^\/\s]/mg;
    return $entries > 1000 ? 1 : 0;
}

sub find_psl_file($self) {
    my $file
        = $self->config->{dns}{public_suffix_list} || 'share/public_suffix_list';
    if ( $file =~ /^\// && -f $file && -r $file ) {
        $self->progress("using $file for Public Suffix List");
        return $file;
    }

    foreach my $path ( $self->get_prefix($file) ) {
        if ( -f $path && -r $path ) {
            $self->progress("using $path for Public Suffix List");
            return $path;
        }
    }

    # Fallback to included suffic list
    return $self->get_sharefile('public_suffix_list');
}

my %rdata_method = (
    A    => 'address',
    AAAA => 'address',
    MX   => 'exchange',
    NS   => 'nsdname',
    PTR  => 'ptrdname',
    SPF  => 'txtdata',
    TXT  => 'txtdata',
);

sub has_dns_rr( $self, $type, $domain ) {
    my @matches;
    my $res   = $self->get_resolver();
    my $query = $res->query( $domain, $type ) or do {
        return 0 if !wantarray;
        return @matches;
    };
    my $rdata = $rdata_method{$type} // 'rdstring';
    for my $rr ( $query->answer ) {
        next if $rr->type ne $type;
        push @matches, $rr->$rdata;
    }
    return scalar @matches if !wantarray;
    return @matches;
}

sub epoch_to_iso( $self, $epoch ) {
    my @fields = localtime($epoch);

    my $ss = sprintf( "%02i", $fields[0] );    # seconds
    my $mn = sprintf( "%02i", $fields[1] );    # minutes
    my $hh = sprintf( "%02i", $fields[2] );    # hours (24 hour clock)

    my $dd = sprintf( "%02i", $fields[3] );        # day of month
    my $mm = sprintf( "%02i", $fields[4] + 1 );    # month
    my $yy = ( $fields[5] + 1900 );                # year

    return "$yy-$mm-$dd" . 'T' . "$hh:$mn:$ss";
}

sub get_resolver( $self, $timeout = undef, $retrans = undef ) {
    $timeout ||= $self->config->{dns}{timeout} || 5;
    $retrans ||= $self->config->{dns}{retrans} || 5;
    return $self->{resolver} if defined $self->{resolver};
    $self->{resolver} = Net::DNS::Resolver->new( dnsrch => 0 );
    $self->{resolver}->tcp_timeout($timeout);
    $self->{resolver}->udp_timeout($timeout);
    $self->{resolver}->retrans($retrans);
    return $self->{resolver};
}

sub set_resolver( $self, $resolver ) {
    $self->{resolver} = $resolver;
    return;
}

sub normalize_domain( $self, $domain ) {
    ( my $normal = lc $domain ) =~ s/\.$//;
    return $normal;
}

sub to_ascii_domain( $self, $domain ) {
    return $domain unless $domain =~ /[^\x00-\x7F]/;

    # RFC 6532 headers are UTF-8 octets; punycode must encode code points, not
    # bytes. Judge by content, not the internal UTF-8 flag, so equal strings
    # map to the same domain however Perl stores them.
    if ( $domain !~ /[^\x00-\xFF]/ ) {
        my $octets = $domain;
        utf8::downgrade($octets);
        $domain = $octets if utf8::decode($octets);
    }

    # RFC 8616 §6: U-labels become A-labels
    my @ascii_labels = map {
        if ( /[^\x00-\x7F]/ && length $_ <= 63 ) {
            my $ascii = eval { URI::_idna::encode($_) };
            $ascii // $_;
        }
        else {
            $_;
        }
    } split /\./, $domain;
    return join '.', @ascii_labels;
}

sub is_valid_ip( $self, $ip ) {
    return 0 if !defined $ip;

    my $family = $ip =~ /:/ ? AF_INET6 : AF_INET;
    return defined Socket::inet_pton( $family, $ip ) ? 1 : 0;
}

# RFC 1101
my $dotted_quad = qr/(?:25[0-5]|2[0-4][0-9]|[0-1]?[0-9]{1,2})/;
my $not_an_ip   = qr/(?!(?:$dotted_quad[.]$dotted_quad[.]$dotted_quad[.]$dotted_quad)(?:[.]|$))/;
my $host_label  = qr/$not_an_ip[A-Za-z0-9_](?:[-A-Za-z0-9_]{0,61}[A-Za-z0-9_])?/;

sub is_valid_domain( $self, $domain ) {
    return 0 if length $domain > 253;
    return 0 if $domain !~ /^$host_label(?:\.$host_label)*$/x;
    my $tld = ( split /\./, $domain )[-1];
    return 1 if $self->is_public_suffix($tld);
    return 0 if $domain eq 'localhost';
    return 0 if $tld eq 'localdomain';
    return 0 if -1 == index( $domain, '.' );
    $tld = join( '.', ( split /\./, $domain )[ -2, -1 ] );
    return 1 if $self->is_public_suffix($tld);
    return 0;
}

sub is_valid_spf_scope( $self, $scope ) {
    return           if !defined $scope;
    return lc $scope if grep { lc $scope eq $_ } qw/ mfrom helo /;
    $self->carp_line("$scope is not a valid SPF scope");
    return;
}

sub is_valid_spf_result( $self, $result ) {
    return if !defined $result;
    return 1
        if grep { lc $result eq $_ }
        qw/ fail neutral none pass permerror softfail temperror /;
    $self->carp_line("$result is not a valid SPF result");
    return;
}

sub slurp( $self, $file ) {
    open my $FH, '<', $file or croak "unable to read $file: $!";
    my $contents = do { local $/; <$FH> };    ## no critic (Local)
    close $FH;
    return $contents;
}

# Untrusted text must not start a log line of its own
sub one_line( $self, $text ) {
    $text =~ s/(?<!\s)\s+\z//;
    $text =~ tr/\x00-\x1F\x7F-\x9F/ /;
    return $text;
}

# Every warning is made by these two, and every progress message by the third,
# as nearly all of them can quote a message, a report or a remote server.
sub warn_line( $self, @lines ) {
    warn join( "\n\t", map { $self->one_line($_) } @lines ) . "\n";    ## no critic (Carp)
    return;
}

sub carp_line( $self, $text ) {
    carp $self->one_line($text);
    return;
}

sub progress( $self, $text ) {
    print $self->one_line($text) . "\n" if $self->verbose;
    return;
}

# Drops the control characters that XML cannot represent even when escaped
sub xml_element( $self, $name, $text ) {
    $text =~ s/[^\x09\x0A\x0D\x20-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]//g;
    return "<$name>" . XML::LibXML::Text->new($text)->toString() . "</$name>\n";
}

sub verbose( $self, $val = undef ) {
    return $self->{verbose} if @_ == 1;
    return $self->{verbose} = $val;
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Base - DMARC utility functions

=head1 VERSION

version 2.20261229

=head1 METHODS

=head2 is_public_suffix

Determines if part of a domain is a Top Level Domain (TLD). Examples of TLDs are com, net, org, co.ok, am, and us.

Determination is made by consulting a Public Suffix List. The included PSL is from mozilla.org. See http://publicsuffix.org/list/ for more information, and a link to download the latest PSL.

=head2 update_psl_file

Download a new Public Suffix List file from mozilla and update the installed file with the new copy.

=head2 has_dns_rr

Determine if a DNS Resource Record of the specified type exists at the DNS name provided.

=head2 get_resolver

Returns a (cached) Net::DNS::Resolver object

=head2 set_resolver

Set the Net::DNS::Resolver object to be used for lookups

=head2 is_valid_ip

Determines if the supplied IP address is a valid IPv4 or IPv6 address.

=head2 normalize_domain

Lowercases a domain name and removes a trailing root dot.

=head2 to_ascii_domain

Converts each U-label of a domain to its A-label. The domain may be a
character string or UTF-8 octets; a string that is valid UTF-8 is read as
UTF-8, whatever Perl's internal representation of it.

=head2 is_valid_domain

Determine if a string is a legal RFC 1034 or 1101 host name.

Half the reason to test for domain validity is to shave seconds off our processing time by not having to process DNS queries for illegal host names. The other half is to raise exceptions if methods are being called incorrectly.

=head1 SEE ALSO

Mozilla Public Suffix List: http://publicsuffix.org/list/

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
