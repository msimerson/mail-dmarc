package Mail::DMARC::Report::URI;
use strict;
use warnings;
use feature 'signatures';

our $VERSION = '2.20261229';

use Carp;
use URI;

# Each external destination costs a DNS query, so a domain owner must not be
# able to list an unlimited number of them.
my $MAX_URIS = 10;

sub new($class) {
    return bless {}, $class;
}

sub parse( $self, $str = undef ) {
    $str or croak "URI string is required!";

    my @valids = ();
    foreach my $raw ( split /,/, $str ) {

        #       warn "raw: $raw\n";
        my ( $u, $size_f ) = split /!/, $raw;
        next if !defined $u;

        # #39: a bare address is a common slip for a mailto: URI
        $u = "mailto:$u" if $u =~ m{^[^:/@]+@[^:/@]+$};
        next if defined $size_f && $size_f !~ /\A\d+[kmgt]?\z/i;
        my $bytes = $self->get_size_limit($size_f);

        # RFC 9989 4.7: ignore unsupported schemes. Check before URI->new, which
        # permanently allocates a symbol table for each unknown scheme it sees.
        next if $u !~ /^(mailto|https?):/i;
        my $scheme = lc $1;

        my $uri = URI->new($u);
        my $address;
        if ( 'mailto' eq $scheme ) {
            next if defined $uri->fragment;
            my ( $local, $host )
                = $uri->opaque =~ /\A([^\s\@:?]+)\@([A-Za-z0-9._-]+)(?:\?|\z)/ or next;
            $uri = URI->new("mailto:$local\@$host");

            # RFC 6068 2: decoded, it must still be the one address
            $local =~ s/%([0-9A-Fa-f]{2})/chr hex $1/ge;
            next if $local =~ /[^\x21-\x7E]|[\@<>,;:"()\\]/;
            $address = "$local\@$host";
        }
        elsif ( !$uri->host ) {
            next;
        }

        push @valids, { max_bytes => $bytes, uri => $uri, address => $address };
        last if @valids == $MAX_URIS;
    }
    return \@valids;
}

sub get_size_limit( $self, $size = undef ) {
    return 0     if !defined $size;      # no limit
    return $size if $size =~ /^\d+$/;    # no units, raw byte count

 # 6.3 Formal Definition
 # units are considered to be powers of two; a kilobyte is 2^10, a megabyte is 2^20,
    my $unit = lc chop $size;
    return $size * ( 2**10 ) if 'k' eq $unit;
    return $size * ( 2**20 ) if 'm' eq $unit;
    return $size * ( 2**30 ) if 'g' eq $unit;
    return $size * ( 2**40 ) if 't' eq $unit;
    croak "unrecognized unit ($unit) in size ($size)";
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Report::URI - a DMARC report URI

=head1 VERSION

version 2.20261229

=head1 SYNOPSIS

  use Mail::DMARC::URI;
  my $duri = Mail::DMARC::URI->new;
  my $uri_ref = $duri->parse('mailto:rua@example.com,mailto:rua@external.otherdomain.com');
  foreach my $u ( @$uri_ref ) {
      my $method = $u->{uri};
      my $max    = $u->{max_bytes};
      ... do some URI stuff ...
  };

=head1 DESCRIPTION

defines a generic syntax for identifying a resource.  The DMARC
mechanism uses this as the format by which a Domain Owner specifies
the destination for the two report types that are supported.

The place such URIs are specified (see Section 6.2) allows a list of
these to be provided.  A report is to be sent to each listed URI.
Mail Receivers MAY impose a limit on the number of URIs that receive
reports, but MUST support at least two.  The list of URIs is
separated by commas (ASCII 0x2C).  This module returns the first 10
supported URIs and ignores the rest.

Each URI can have associated with it a maximum report size that may
be sent to it.  This is accomplished by appending an exclamation
point (ASCII 0x21), followed by a maximum size indication, before a
separating comma or terminating semi-colon.

Thus, a DMARC URI is a URI within which any commas or exclamation
points are percent-encoded per [URI], followed by an OPTIONAL
exclamation point and a maximum size specification, and, if there are
additional reporting URIs in the list, a comma and the next URI.

For example, the URI "mailto:reports@example.com!50m" would request a
report be sent via email to "reports@example.com" so long as the
report payload does not exceed 50 megabytes.

A formal definition is provided in Section 6.3.

=head1 ABNF

  dmarc-uri = URI [ "!" 1*DIGIT [ "k" / "m" / "g" / "t" ] ]
            ; "URI" is imported from [URI]; commas (ASCII 0x2c)
            ; and exclamation points (ASCII 0x21) MUST be encoded

URI is imported from RFC 3986: https://www.ietf.org/rfc/rfc3986.txt

mailto, http, and https URIs are parsed, but reports are only sent to
mailto URIs. Examples:

    https://www.ietf.org/rfc/rfc3986.txt
    mailto:John.Doe@example.com

With an optional size limit (see SIZE LIMIT).

A mailto URI must name exactly one address, which is returned as C<address>.
Authorize and send to that, rather than parsing the URI again.

=head1 SIZE LIMIT

A size limitation in a dmarc-uri, if provided, is interpreted as a
count of units followed by an OPTIONAL unit size ("k" for kilobytes,
"m" for megabytes, "g" for gigabytes, "t" for terabytes).  Without a
unit, the number is presumed to be a basic byte count.  Note that the
units are considered to be powers of two; a kilobyte is 2^10, a
megabyte is 2^20, etc.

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
