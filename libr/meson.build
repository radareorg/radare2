use_gpl = not get_option('nogpl')
user_plugins = get_option('plugins').split(',')

r_core_sources = []
r_core_additional_sources = []
r_core_additional_inc = []
r_core_additional_deps = []
core_plugins = []

esil_plugins = [ 'dummy', 'forth', 'null' ]
asm_plugins = [ 'null', 'att2intel' ]
anal_plugins = [ 'null', 'autoname', 'a2f', 'tcc', 'blaze', 'tp', 'sbpf', 'jni', 'path', 'drcov', 'callargs' ]
arch_plugins = [ 'null' ]
bin_plugins = [ 'null' ]
bin_demangle_plugins = get_option('demanglers')
bin_ldr_plugins = [ 'ldr_linux' ]
bin_xtr_plugins = []
io_plugins = [ 'malloc', 'cyclic', 'xattr', 'fd', 'tap', 'content', 'default', 'null', 'rbuf', 'r2pipe' ]
fs_plugins = [ 'r2', 'posix', 'io', 'ubifs', 'bfs', 'btrfs', 'fatmacho', 'omflib', 'sep64', 'fossil', 'p9', 'tmp', 'apfs', 'ofs', 'ffs' ]

if get_option('use_zip')
  io_plugins += [ 'zip' ]
  fs_plugins += [ 'zip' ]
endif
bp_plugins = [ 'null' ]
muta_plugins = [ 'null' ]
core_plugins += [ 'prj', 'writedwarf', 'agD', 'pseudo' ]
if get_option('want_panels')
  core_plugins += [ 'panels' ]
endif
if get_option('want_mmc')
  core_plugins += [ 'mmc' ]
endif
egg_plugins = [ 'xor' ]
debug_plugins = [ 'null', 'io', 'esil', 'rap' ]
lang_plugins = [ 'lib', 'pipe', 'qjs', 'tsc', 'spp' ]

if get_option('nogpl')
  user_plugins += ['nogrub']
endif
if get_option('use_libsqsh')
  libsqsh_dep = dependency('libsqsh', version: '>=1.4.0', required: false)
  if libsqsh_dep.found()
  fs_plugins += ['squashfs']
endif
endif

# This must be splitted in meson.builds for each module
# meson split is results in 1 empty element when splitting an empty string :facepalm:
if user_plugins.contains('apple') or user_plugins.contains('macos') or user_plugins.contains('ios')
  io_plugins += [
    'dsc',
    'mach',
  ]
  bin_plugins += [
    'mach0', 'mach064',
    'dyldcache',
    'xnu_kernelcache',
  ]
  bin_xtr_plugins += [
    'xtr_dyldcache',
    'xtr_xalz',
  ]
endif
if user_plugins.contains('python')
  bin_plugins += [ 'python' ]
  arch_plugins += [ 'pyc', 'pickle' ]
endif
if user_plugins.contains('bf')
  bin_plugins += [ 'bf' ]
  bp_plugins += [ 'bf' ]
  debug_plugins += [ 'bf' ]
  io_plugins += [ 'bfdbg' ]
endif
if user_plugins.contains('android')
  bin_plugins += [
    'elf', 'elf64',
    'art', 'nso', 'nro'
  ]
  bin_ldr_plugins += [
    'ldr_linux'
  ]
endif
if user_plugins.contains('x86')
  arch_plugins += [ 'x86_cs', 'x86_nz' ]
  bp_plugins += [ 'x86' ]
  asm_plugins += [ 'x86' ]
endif
if user_plugins.contains('x86_zydis') and get_option('want_zydis')
  arch_plugins += [ 'x86_zydis' ]
endif
if user_plugins.contains('web')
  io_plugins += [ 'http' ]
  io_plugins += [ 'r2web' ]
endif
if user_plugins.contains('arm')
  anal_plugins += [ 'six' ]
  core_plugins += []
  arch_plugins += [ 'arm', 'arm_cs'  ]
  bp_plugins += [ 'arm' ]
  asm_plugins += [ 'arm' ]
endif
if user_plugins.contains('v850')
  arch_plugins += [ 'v810' ]
  if use_gpl
    arch_plugins += [ 'v850' ]
  endif
  asm_plugins += [ 'v850' ]
endif
if user_plugins.contains('wasm')
  bin_plugins += [ 'wasm' ]
  arch_plugins += [ 'wasm' ]
  asm_plugins += [ 'wasm' ]
endif
if user_plugins.contains('sparc')
  arch_plugins += [ 'sparc_cs' ]
  bp_plugins += [ 'sparc' ]
  # missing parse_plugins += [ 'sparc' ]
endif
if user_plugins.contains('mips')
  arch_plugins += [ 'mips_cs' ]
  if use_gpl
    arch_plugins += [ 'mips_gnu' ]
  endif
  bp_plugins += [ 'mips' ]
  asm_plugins += [ 'mips' ]
endif
if user_plugins.contains('dalvik')
  bin_plugins += [ 'dex' ]
  arch_plugins += [ 'dalvik' ]
  asm_plugins += [ 'dalvik' ]
endif
if user_plugins.contains('loongarch') and use_gpl
  arch_plugins += [ 'loongarch_gnu' ]
endif
if user_plugins.contains('elf')
  bin_plugins += [ 'elf', 'elf64' ]
endif
if user_plugins.contains('pe')
  bin_plugins += [ 'pe', 'pe64', 'coff', 'xcoff64', 'mz', 'ne' ]
  bin_xtr_plugins += [ 'xtr_pemixed' ]
endif

# default plugins if none is defined
if get_option('plugins') == ''
  arch_plugins += [
    '6502',
    '6502_cs',
    '8051',
    'amd29k',
    'any_as',
    'any_vasm',
    'arm',
    'arm_cs',
    'bf',
    'bpf',
    'bpf_cs',
    'chip8',
    'cr16',
    'dalvik',
    'dis',
    'e0c62',
    'ebc',
    'evm',
    'fslsp',
    'gb',
    'h8300',
    'i4004',
    'i8080',
    'java',
    'jdh8',
    'kvx',
    'lh5801',
    'lm32',
    'lua',
    'm680x_cs',
    'm68k_cs',
    'mcore',
    'mcs96',
    'mips_cs',
    'msp430',
    'or1k',
    'pic',
    'ppc_cs',
    'propeller',
    'pyc',
    'pickle',
    'riscv_cs',
    'rsp',
    's1c88',
    's390_cs',
    'sm5xx',
    'sh_cs',
    'snes',
    'sparc_cs',
    'tms320',
    'tricore_cs',
    'v810',
    'wasm',
    'ws',
    'x86_cs',
    'x86_nz',
    'xap',
    'xcore_cs',
  ]

  if get_option('want_zydis')
    arch_plugins += [ 'x86_zydis' ]
  endif

  if use_gpl
    arch_plugins += [
      'alpha',
      'arc',
      'arm_gnu',
      'avr',
      'cris',
      'lanai',
      'stm8',
      'loongarch_gnu',
      'm68k_gnu',
      'mips_gnu',
      'nds32',
      'nios2',
      'pdp11',
      'ppc_gnu',
      'riscv',
      's390_gnu',
      'sh',
      'sparc_gnu',
      'tricore',
      'v850',
      'vax',
      'xtensa',
      'z80',
    # 'hppa_gnu',
    ]
  endif

  if get_option('use_v35')
    arch_plugins += ['arm_v35']
  endif

  bin_plugins += [
    'art',
    'pyc',
    'avr',
    'bflt',
    'bios',
    'bootimg',
    'cgc',
    'coff',
    'dex',
    'dis',
    'dmp64',
    'dol',
    'dyldcache',
    'elf',
    'elf64',
    'fs',
    'io',
    'java',
    'le',
    'lua',
    'hunk',
    'mach0',
    'mach064',
    'mbn',
    'mdt',
    'mdmp',
    'mclf',
    'menuet',
    'msx',
    'mz',
    'ne',
    'nes',
    'nin3ds',
    'ninds',
    'ningb',
    'ningba',
    'nro',
    'nso',
    'omf',
    'off',
    'p9',
    'pe',
    'pe64',
    'pebble',
    'pef',
    'prg',
    'psxexe',
    'qnx',
    'rel',
    's390',
    'sfc',
    'smd',
    'sms',
    'symbols',
    'te',
    'vsf',
    'wasm',
    'xbe',
    'xcoff64',
    'xnu_kernelcache',
    'xtac',
    'z64',
    'zimg',
  ]

  bin_ldr_plugins += [
    'ldr_linux'
  ]

  bin_xtr_plugins += [
    'xtr_dyldcache',
    'xtr_xalz',
  ]

  bp_plugins += [
    'arm',
    'bf',
    'mips',
    'ppc',
    'sh',
    'x86'
  ]

  core_plugins += [
    'agD',
    'java'
  ]

  muta_plugins += [
    'add',
    'aes',
    'aes_cbc',
    'aes_wrap',
    'base64',
    'base91',
    'bech32',
    'blowfish',
    'charset_pokemon',
    'cps2',
    'des',
    'ed25519',
    'entropy',
    'md5',
    'null',
    'punycode',
    'rc',
    'rot',
    'serpent',
    'sha',
    'sip',
    'sm4',
    'ssdeep',
    'strhash',
    'xor',
  ]

  debug_plugins += [
    'bf',
    'bochs',
    'gdb',
    'native',
    'winkd',
  ]
  if use_gpl
    debug_plugins += [ 'qnx' ]
  endif

  egg_plugins += [
    'exec',
    #'shya',
  ]

  fs_plugins += [ ]

  if not get_option('nogpl')
    fs_plugins += [
      'cpio', 'ext2', 'fat', 'fb', 'hfs',
      'hfsplus', 'iso9660', 'jfs', 'minix',
      'ntfs', 'reiserfs', 'sfs', 'tar',
      'udf', 'ufs', 'ufs2', 'xfs'
    ]
  endif

io_plugins += [
    'ar',
    'fd',
    'reg',
    'bfdbg',
    'bochs',
    'debug',
    'ebpf',
    'gdb',
    'gprobe',
    'gzip',
    'haiku',
    'http',
    'ihex',
    'srec',
    'mach',
    'mmap',
    'procpid',
    'ptrace',
    'r2k',
    'r2web',
    'rap',
    'rbuf',
    'self',
    'shm',
    'sparse',
    'socket',
    'tcpslurp',
    'uf2',
    'winkd',
    'winedbg',
  ]
  if use_gpl
    io_plugins += [ 'qnx' ]
  endif
  if get_option('use_zip')
    io_plugins += [ 'zip' ]
  endif
  if host_machine.system() == 'windows'
    io_plugins += [
      'windbg',
      'w32dbg',
      'w32',
    ]
    debug_plugins += 'windbg'
  else
    io_plugins += [
      'sysgdb',
    ]
  endif

  lang_plugins += [
    'asm',
    'c',
    'go',
    'lib',
    'rust',
    's',
    'nim',
    'v',
    'vala',
    'zig',
  ]

  if host_machine.system() != 'windows'
    lang_plugins += [
      'pipe',
      'cpipe'
    ]
  endif

  asm_plugins += [
    'lua',
    '6502',
    '8051',
    'bf',
    'bpf',
    'cosmac',
    'e0c62',
    'evm',
    'arm',
    'avr',
    'chip8',
    'dalvik',
    'gb',
    'h8300',
    'java',
    'm68k',
    'mips',
    'pickle',
    'ppc',
    'riscv',
    's1c88',
    's390',
    'sh',
    'sm5xx',
    'stm8',
    'sparc',
    'tms320',
    'tricore',
    'v850',
    'vax',
    'x86',
    'xtensa',
    'z80',
    'wasm',
    'msp430',
  ]
endif


include_files = [
  'include/r2naked.h',
  'include/rvc.h',
  'include/r_agraph.h',
  'include/r_anal.h',
  'include/r_anal_priv.h',
  'include/r_arch.h',
  'include/r_esil.h',
  'include/r_asm.h',
  'include/r_bin.h',
  'include/r_bin_dwarf.h',
  'include/r_bind.h',
  'include/r_bp.h',
  'include/r_cmd.h',
  'include/r_codemeta.h',
  'include/r_config.h',
  'include/r_cons.h',
  'include/r_core.h',
  'include/r_core_task.h',
  'include/r_core_priv.h',
  'include/r_muta.h',
  'include/r_muta/charset.h',
  'include/r_debug.h',
  'include/r_drx.h',
  'include/r_egg.h',
  'include/r_endian.h',
  'include/r_flag.h',
  'include/r_fs.h',
  'include/r_getopt.h',
  'include/r_hash.h',
  'include/r_heap_glibc.h',
  'include/r_heap_jemalloc.h',
  'include/r_io.h',
  'include/r_lang.h',
  'include/r_lib.h',
  'include/r_list.h',
  'include/r_magic.h',
  'include/r_main.h',
  'include/ptrace_wrap.h',
  'include/r_qrcode.h',
  'include/r_reg.h',
  'include/r_regex.h',
  'include/r_search.h',
  'include/r_sign.h',
  'include/r_skiplist.h',
  'include/r_socket.h',
  'include/r_syscall.h',
  'include/r_th.h',
  'include/r_types.h',
  'include/r_types_base.h',
  'include/r_types_null.h',
  'include/r_types_overflow.h',
  'include/r_util.h',
  'include/r_event.h',
  'include/r_vec.h',
]

install_headers(include_files, install_dir: r2_incdir)

r_util_files = [
  'include/r_util/bplist.h',
  'include/r_util/r_trie.h',
  'include/r_util/pj.h',
  'include/r_util/libc.h',
  'include/r_util/r_alloc.h',
  'include/r_util/r_arena.h',
  'include/r_util/r_asn1.h',
  'include/r_util/r_assert.h',
  'include/r_util/r_axml.h',
  'include/r_util/r_base32.h',
  'include/r_util/r_xml.h',
  'include/r_util/r_strs.h',
  'include/r_util/r_strs_store.h',
  'include/r_util/r_base36.h',
  'include/r_util/r_base64.h',
  'include/r_util/r_base91.h',
  'include/r_util/r_big.h',
  'include/r_util/r_bits.h',
  'include/r_util/r_bitmap.h',
  'include/r_util/r_bitset.h',
  'include/r_util/r_buf.h',
  'include/r_util/r_type.h',
  'include/r_util/r_debruijn.h',
  'include/r_util/r_diff.h',
  'include/r_util/r_bloom.h',
  'include/r_util/r_file.h',
  'include/r_util/r_graph.h',
  'include/r_util/r_graph_drawable.h',
  'include/r_util/r_hex.h',
  'include/r_util/r_idpool.h',
  'include/r_util/r_intervaltree.h',
  'include/r_util/r_itv.h',
  'include/r_util/r_json.h',
  'include/r_util/r_log.h',
  'include/r_util/r_mem.h',
  'include/r_util/r_name.h',
  'include/r_util/r_new_rbtree.h',
  'include/r_util/r_num.h',
  'include/r_util/r_panels.h',
  'include/r_util/r_pkcs7.h',
  'include/r_util/r_pool.h',
  'include/r_util/r_print.h',
  'include/r_util/r_protobuf.h',
  'include/r_util/r_punycode.h',
  'include/r_util/r_queue.h',
  'include/r_util/r_range.h',
  'include/r_util/r_rbtree.h',
  'include/r_util/r_ref.h',
  'include/r_util/r_freeze.h',
  'include/r_util/r_sandbox.h',
  'include/r_util/r_signal.h',
  'include/r_util/r_spaces.h',
  'include/r_util/r_stack.h',
  'include/r_util/r_str.h',
  'include/r_util/r_str_any.h',
  'include/r_util/r_str_constpool.h',
  'include/r_util/r_str_util.h',
  'include/r_util/r_strbuf.h',
  'include/r_util/r_strpool.h',
  'include/r_util/r_cfloat.h',
  'include/r_util/r_sys.h',
  'include/r_util/r_table.h',
  'include/r_util/r_time.h',
  'include/r_util/r_token.h',
  'include/r_util/r_tree.h',
  'include/r_util/r_uleb128.h',
  'include/r_util/r_utf16.h',
  'include/r_util/r_utf32.h',
  'include/r_util/r_utf8.h',
  'include/r_util/r_w32.h',
  'include/r_util/r_w32dw.h',
  'include/r_util/r_x509.h',
  'include/r_util/r_xml.h',
]

r_core_additional_inc = []
subdir('xps')

install_headers(r_util_files, install_dir: join_paths(r2_incdir, 'r_util'))

r_muta_files = [
  'include/r_muta/r_aes.h',
#'include/r_muta/r_des.h',
  'include/r_muta/r_ed25519.h',
  'include/r_muta/r_sm4.h'
]
install_headers(r_muta_files, install_dir: join_paths(r2_incdir, 'r_muta'))

r_anal_files = [
  'include/r_anal/op.h',
  'include/r_anal/hint.h',
]
install_headers(r_anal_files, install_dir: join_paths(r2_incdir, 'r_anal'))

r_esil_files = [
  'include/r_esil.h',
]
install_headers(r_esil_files, install_dir: join_paths(r2_incdir, 'r_esil'))

sflib_common_files = [
  'include/sflib/common/sftypes.h',
  'include/sflib/common/sfsocketcall.h',
]

sflib_arch = [
  'darwin-arm-64',
  'darwin-x86-32',
  'darwin-x86-64',
  'freebsd-x86-32',
  'linux-arm-32',
  'linux-arm-64',
  'linux-x86-32',
  'linux-x86-64',
]

sflib_arch_files = [
  'sflib.h',
  'sfsyscall.h',
  'sfsysnr.h'
]

install_headers(sflib_common_files, install_dir: join_paths(r2_incdir, 'sflib', 'common'))
foreach arch : sflib_arch
  foreach file : sflib_arch_files
    dst = join_paths('include', 'sflib', arch, file)
    install_headers(dst, install_dir: join_paths(r2_incdir, 'sflib', arch))
  endforeach
endforeach

sdb_readlink_script = '''#script
import os
import sys
infile = sys.argv[1]
if os.name == 'nt' and os.path.getsize(infile) <= 64:
    with open(infile) as sdb_txt:
        fname = sdb_txt.readline()
    if fname.endswith('.sdb.txt'):
        infile = fname
else:
    infile = os.path.basename(infile)
print(infile)
'''

sdb_readlink_cmd = [
  py3_exe,
  '-c',
  sdb_readlink_script
]
