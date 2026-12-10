#!/usr/bin/python3

import os

commands = [
    "./netos_test_lms -o 1 -t 5 -q 0",
    "./netos_test_lms -o 1 -t 5 -q 1",
    "./netos_test_lms -o 1 -t 5 -q 2",
    "./netos_test_lms -o 2 -t 6 -q 0",
    "./netos_test_lms -o 3 -t 5 -q 1",
]

for cmd in list(commands):
    os.system(cmd)

