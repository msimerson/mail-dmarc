package Mail::DMARC::Report::Store::SQL::Grammars::PostgreSQL;
our $VERSION = '2.20261230';
use strict;
use warnings;
use feature 'signatures';
use parent 'Mail::DMARC::Report::Store::SQL::Grammars::Base';

sub language {
    return 'postgresql';
}

sub dsn {
    return 'Pg';
}

sub select_columns {
    return <<'EO_WIDTHS'
SELECT column_name AS name, character_maximum_length AS width,
    (SELECT 'pg_' || pg_encoding_to_char(encoding) FROM pg_database WHERE datname = current_database()) AS charset
FROM information_schema.columns
WHERE table_schema = current_schema() AND table_name = ?
EO_WIDTHS
        ;
}

sub select_index_names {
    return "SELECT indexname AS name FROM pg_indexes WHERE schemaname = current_schema()";
}

sub end_column {
    return '"end"';
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Report::Store::SQL::Grammars::PostgreSQL - Grammar for working with pgsql databases.

=head1 VERSION

version 2.20261230

=head1 SYPNOSIS

Allow DMARC to be able to speak to PostgreSQL databases.

=head1 DESCRIPTION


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
