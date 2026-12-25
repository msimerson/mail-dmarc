package Mail::DMARC::Test::Store;
use strict;
use warnings;

use Exporter 'import';
use File::Temp ();

our @EXPORT_OK = qw( $TEST_DB $TEST_INI test_ini );

# One SQLite database per test process, so the test files can run in parallel.
my $dir = File::Temp->newdir;
our $TEST_DB  = "$dir/reports-test.sqlite";
our $TEST_INI = test_ini('t/mail-dmarc.ini');

sub test_ini {
    my ($ini) = @_;
    open my $in, '<', $ini or die "open $ini: $!";
    my $text = do { local $/; <$in> };
    close $in;
    $text =~ s{dbname=t/reports-test\.sqlite}{dbname=$TEST_DB}g;

    my ($name) = $ini =~ m{([^/]+)\z};
    my $copy = "$dir/$name";
    open my $out, '>', $copy or die "open $copy: $!";
    print {$out} $text;
    close $out;
    return $copy;
}

1;
