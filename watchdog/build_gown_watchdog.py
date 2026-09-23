from pathlib import Path
import shlex
import subprocess

here = Path(__file__).resolve().parent
build = Path('/home/sungwoo/bpftime/build/tools/bpftimetool')
flags = {}
for line in (build / 'CMakeFiles/bpftimetool.dir/flags.make').read_text().splitlines():
    if line.startswith('CXX_') and ' = ' in line:
        key, val = line.split(' = ', 1)
        flags[key] = shlex.split(val)

source = here / 'gown_policy_watchdog.cpp'
obj = here / 'gown_policy_watchdog.o'
binary = here / 'gown_policy_watchdog'
subprocess.run(['/usr/bin/c++', *flags['CXX_DEFINES'],
                *flags['CXX_INCLUDES'], *flags['CXX_FLAGS'],
                '-c', str(source), '-o', str(obj)], check=True, cwd=build)
link = shlex.split((build / 'CMakeFiles/bpftimetool.dir/link.txt').read_text())
link = [str(obj) if x == 'CMakeFiles/bpftimetool.dir/main.cpp.o' else x
        for x in link]
link[link.index('-o') + 1] = str(binary)
subprocess.run(link, check=True, cwd=build)
subprocess.run(['/usr/bin/cc', '-O2', '-Wall', '-Wextra',
                str(here / 'gown_watchdog_sidecar.c'), '-o',
                str(here / 'gown_prologue_watchdog')], check=True)
print(binary)
print(here / 'gown_prologue_watchdog')
