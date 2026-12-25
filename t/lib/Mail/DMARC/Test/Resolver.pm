package Mail::DMARC::Test::Resolver;
use strict;
use warnings;

use parent 'Net::DNS::Resolver::Mock';

# Net::DNS::Resolver::Mock answers NOERROR for every name. Real DNS answers
# NXDOMAIN for a name with no records of any type below or at it, which RFC
# 9989 3.2.13 makes the only sign that a domain does not exist.
sub send {
    my ( $self, $name, $type ) = @_;
    my $packet = $self->SUPER::send( $name, $type ) or return;

    ( my $owner = lc $name ) =~ s/\.\z//;
    my $exists = grep {/\A(?:[^:]*\.)?\Q$owner\E:/} keys %{ $self->{zonefile_cache} || {} };
    $packet->header->rcode('NXDOMAIN') if !$exists;
    return $packet;
}

1;
