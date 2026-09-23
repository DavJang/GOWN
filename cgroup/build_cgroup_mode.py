"""Build GOWN's opt-in bpftime cgroup mode without replacing existing artifacts."""
from pathlib import Path
import shlex
import subprocess

root = Path('/home/sungwoo/GOWN')
src = root / 'ebpf/bpftime_variant/comm_filter_bpftime_cgroup.bpf.c'
obj = root / 'ebpf/bpftime_variant/comm_filter_bpftime_cgroup.bpf.o'
loader_src = root / 'loader/comm_loader_cgroup.c'
loader_bin = root / 'loader/comm_loader_cgroup'
subprocess.run(['clang-15', '-O2', '-g', '-target', 'bpf',
                '-D__TARGET_ARCH_x86', f'-I{root / "ebpf/bpftime_variant"}',
                '-I/usr/include/x86_64-linux-gnu', '-c', str(src), '-o', str(obj)], check=True)
subprocess.run(['gcc', '-O2', '-pthread', f'-I{root}', str(loader_src),
                '-o', str(loader_bin), '-lbpf', '-lelf', '-lz'], check=True)

build = Path('/home/sungwoo/bpftime/build/tools/bpftimetool')
flags = {}
for line in (build / 'CMakeFiles/bpftimetool.dir/flags.make').read_text().splitlines():
    if line.startswith('CXX_') and ' = ' in line:
        key, val = line.split(' = ', 1)
        flags[key] = shlex.split(val)
watch_src = root / 'watchdog/gown_policy_watchdog_cgroup.cpp'
watch_obj = root / 'cgroup/gown_policy_watchdog_cgroup.o'
watch_bin = root / 'watchdog/gown_policy_watchdog_cgroup'
subprocess.run(['/usr/bin/c++', *flags['CXX_DEFINES'], *flags['CXX_INCLUDES'],
                *flags['CXX_FLAGS'], '-c', str(watch_src), '-o', str(watch_obj)],
               check=True, cwd=build)
link = shlex.split((build / 'CMakeFiles/bpftimetool.dir/link.txt').read_text())
link = [str(watch_obj) if x == 'CMakeFiles/bpftimetool.dir/main.cpp.o' else x
        for x in link]
link[link.index('-o') + 1] = str(watch_bin)
subprocess.run(link, check=True, cwd=build)
print(obj, loader_bin, watch_bin, sep='\n')
