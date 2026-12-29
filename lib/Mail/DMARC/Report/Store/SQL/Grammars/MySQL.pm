package Mail::DMARC::Report::Store::SQL::Grammars::MySQL;
our $VERSION = '2.20261230';
use strict;
use warnings;
use feature 'signatures';
use parent 'Mail::DMARC::Report::Store::SQL::Grammars::Base';

sub language {
    return 'mysql';
}

sub dsn {
    return 'mysql';
}

sub select_columns {
    return <<'EO_WIDTHS'
SELECT column_name AS name, character_maximum_length AS width,
    character_set_name AS charset,
    column_type AS type
FROM information_schema.columns
WHERE table_schema = DATABASE() AND table_name = ?
EO_WIDTHS
        ;
}

sub select_index_names {
    return "SELECT DISTINCT INDEX_NAME AS name FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE()";
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Report::Store::SQL::Grammars::MySQL - Grammar for working with mysql databases.

=head1 VERSION

version 2.20261230

=head1 SYPNOSIS

Allow DMARC to be able to speak to MySQL databases.

=head1 DESCRIPTION

Uses the SQL in L<Mail::DMARC::Report::Store::SQL::Grammars::Base> as it is.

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
