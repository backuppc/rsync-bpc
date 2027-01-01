#!/usr/bin/perl

# If files can't be stored, rsync_bpc must report it.  Otherwise the backup looks complete, but it can't be restored.
#
#     make && prove t/
#
# By default just each 7th step is tested.  With TEST_ALL_STEPS=1 all of them are tested.

use strict;
use warnings;

use Cwd;
use FindBin;
use Test::More;
use lib "$FindBin::Bin/lib";
use TestRsyncBpc;

my $Every = $ENV{TEST_ALL_STEPS} ? 1 : 7;

#
# Contents that can't be compressed much
#
sub random
{
    my($size) = @_;
    return join("", map { pack("N", rand(1 << 32)) } 1 .. $size / 4);
}

srand(1);

subtest(
    "files can't be larger than a limit" => sub {
        client("small" => "small\n", "dir/a" => random(3000), "dir/b" => random(40000), "dir/c" => random(3 << 20));
        client("large" => random(12 << 20), "dir/link" => "= dir/a");
        $Limit = 1;
        isnt(backup(), 0, "exit status");
        $Limit = undef;
        is(backup(), 0, "the next backup");
        is(join(" ", wrong((nums())[-1], tree($Client))), "", "it is complete");
    }
);

subtest(
    "a single step fails" => sub {
        start();
        client(map { ("dir$_/file" => random(4000), "dir$_/same" => "same\n") } 1 .. 5);
        client("link" => "= dir1/file");
        backup();
        client(map { ("dir$_/file" => random(4000), "dir$_/new" => random(5000)) } 1 .. 5);
        client("link2" => "= dir2/file", "large" => random(9 << 20));
        symlink("somewhere/else$_", "$Client/symlink$_") foreach ( 1 .. 3 );
        my $second = tree($Client);
        copy("$Dir/pool", "$Dir/pool.saved");
        is(backup(), 0, "backup without an error");
        my $steps = $Steps;
        my @wrong;
        for ( my $step = 1 ; $step <= $steps ; $step += $Every ) {
            copy("$Dir/pool.saved", "$Dir/pool");
            my $status = backup($step, -1);
            push(@wrong, map {"$_ is wrong, but the exit status is 0 (step $step)"} wrong(1, $second)) if ( !$status );
        }
        is(join("\n", splice(@wrong, 0, 20)), "", "the errors are reported");
    }
);

subtest(
    "the path of a directory is too long for its attributes" => sub {
        start();
        client("dir/file" => "file\n");
        is(backup(), 0, "backup");
        #
        # The directory itself could be created on the server, but not the file with the attributes of its files
        #
        my $cwd = Cwd::getcwd();
        my $max = 4095 - 30 - length("$Pc/1/f%2f");
        chdir($Client);
        for ( my $len = 0 ; $len < $max ; $len += 102 ) {
            my $part = "y" x ($max - $len > 102 ? 100 : $max - $len);
            mkdir($part) && chdir($part) or die("Can't create $part: $!\n");
        }
        writeFile("deep", "deep\n");
        chdir($cwd);
        client("dir/new" => "new\n");
        foreach my $num ( 1, 2 ) {
            is(backup() >> 8, 23, "only some files can't be stored");
            run(0, 0, "--bpc-bkup-num", $num, "--bpc-bkup-merge", "$num/3/4", "/dir", "host:$Dir/restore$num/");
            ok(-f "$Dir/restore$num/dir/new", "the other ones are in the backup");
        }
        system("rm", "-r", "$Client/" . "y" x 100);
        is(backup(), 0, "backup without this directory");
        is(join(" ", wrong(3, tree($Client))), "", "it is complete");
    }
);

done_testing();
