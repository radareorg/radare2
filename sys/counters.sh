#!/bin/sh
echo "# Counters"

printf -- "XXX\t"
git grep XXX libr | wc -l
printf -- "if 0\t"
git grep 'if 0' libr | wc -l
printf -- "TODO\t"
git grep TODO libr | wc -l
printf -- "GLOBALS\t"
git grep R_TH_LOCAL libr | grep -v include | grep -v OK | wc -l
printf -- "BROKEN\t"
git grep BROKEN=1 test/db |wc -l

printf -- "RBinCur\t"
git grep r_bin_cur libr |wc -l

printf -- "strcpy\t"
git grep 'strcpy (' libr | grep -v sdb | grep -v gnu | wc -l
printf -- "sprintf\t"
git grep 'sprintf (' libr | grep -v test | grep -v sdb | grep -v gnu | wc -l

printf -- "eUsage\t"
git grep 'eprintf (' libr | grep Usage | wc -l

printf -- "f(char)\t"
git grep 'free ((char' libr | wc -l

printf -- "isdigit\t"
git grep 'isdigit' libr | wc -l

printf -- "f(void)\t"
git grep 'free ((void' libr | wc -l

printf -- "Cannot\t"
git grep eprintf libr/| grep -i cannot |wc -l

printf -- "http:/\t"
git grep 'http:/' libr/| grep -v '/io/' |wc -l
printf -- "strtok\t"
git grep 'strtok (' libr/|wc -l

printf -- "R2_590\t"
git grep 'R2_590' libr/| wc -l
printf -- "R2_600\t"
git grep 'R2_600' libr/| wc -l
printf -- "R2_610\t"
git grep 'R2_610' libr/| wc -l
