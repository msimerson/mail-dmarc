package Mail::DMARC::Report::Store::SQL::Grammars::SQLite;
our $VERSION = '2.20261230';
use strict;
use warnings;
use feature 'signatures';
use parent 'Mail::DMARC::Report::Store::SQL::Grammars::Base';

sub language {
    return 'sqlite';
}

sub dsn {
    return 'SQLite';
}

sub select_index_names {
    return "SELECT name FROM sqlite_master WHERE type = 'index'";
}

# DBD::SQLite binds a packed IP as TEXT. In the varbinary column (NUMERIC
# affinity) newer SQLite (3.53+) turns TEXT like "1\0..." into the integer 1,
# so IPs are written as BLOBs, which affinity leaves alone. Comparing
# CAST(... AS BLOB) matches both those and the TEXT rows older versions wrote.
sub ip_column( $self, $column ) {
    return "CAST($column AS BLOB)";
}

# report_record_spf and report_record_dkim have no id column in SQLite
sub insertion_order( $self, $alias, $columns ) {
    return "ORDER BY $alias.rowid ASC";
}

sub select_text_source_ip {
    return "SELECT 1 FROM report_record WHERE typeof(source_ip)='text' LIMIT 1";
}

sub upgrade_text_source_ip {
    return
        "UPDATE report_record SET source_ip=CAST(source_ip AS BLOB) WHERE typeof(source_ip)='text'";
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Report::Store::SQL::Grammars::SQLite - Grammar for working with sqlite databases.

=head1 VERSION

version 2.20261230

=head1 SYPNOSIS

Allow DMARC to be able to speak to SQLite databases.

=head1 DESCRIPTION

Stores source IPs as BLOBs. Otherwise uses the SQL in
L<Mail::DMARC::Report::Store::SQL::Grammars::Base>.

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
