#!/usr/bin/env python3
"""Patch an isolated dperf source copy to pause immediately before rte_eal_init."""
from pathlib import Path

source = Path("/home/sungwoo/dperf/src/dpdk.c")
target = Path("/home/sungwoo/GOWN/admission/candidate_20260923/dperf_src/src/dpdk.c")
data = source.read_text()
needle = "    if (rte_eal_init(argc, argv) < 0) {"
assert data.count(needle) == 1
data = data.replace(needle,
    '    fprintf(stderr, "GOWN_EAL_WAIT pid=%ld\\n", (long)getpid());\n'
    '    fflush(stderr);\n'
    '    raise(SIGSTOP);\n'
    + needle)
if "#include <signal.h>" not in data:
    data = "#include <signal.h>\n#include <unistd.h>\n" + data
target.write_text(data)
