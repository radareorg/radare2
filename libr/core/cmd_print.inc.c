/* radare - LGPL - Copyright 2009-2026 - pancake */

#if R_INCLUDE_BEGIN

#define R_CORE_MAX_DISASM (1024 * 1024 * 8)
#define PF_USAGE_STR "pf[.k[.f[=v]]|[v]]|[n]|[0|cnt][fmt] [a0 a1 ...]"

static int printzoomcallback(void *user, int mode, ut64 addr, ut8 *bufz, ut64 size);
static int cmd_print(void *data, const char *input);

static void print_bytes(RCore *core, const ut8 *buf, int len, const char *fmt, const char sep) {
	char *s = r_print_bytes (core->print, buf, len, fmt, sep);
	if (s) {
		r_cons_println (core->cons, s);
		free (s);
	}
}

// clang-format off
static RCoreHelpMessage help_msg_pa = {
	"Usage: pa[edD]", "[asm|hex]", "Print (dis)assembly",
	"pa", " [assembly]", "print hexpairs of the given assembly expression",
	"paD", " [hexpairs]", "print assembly expression from hexpairs and show hexpairs",
	"pad", " [hexpairs]", "print assembly expression from hexpairs (alias for pdx, pix)",
	"pade", " [hexpairs]", "print ESIL expression from hexpairs",
	"pae", " [assembly]", "print ESIL expression of the given assembly expression",
	NULL
};

static RCoreHelpMessage help_msg_psz = {
	"Usage: psz[jl]", "", "Print zero-terminated string",
	"psz", "", "print zero-terminated string",
	"psz*", "", "r2 command to write the null-terminated string in here",
	"pszj", "", "print zero-terminated string as json",
	"pszl", "", "print strlen of zero-terminated string in current address",
	NULL
};

static RCoreHelpMessage help_msg_psp = {
	"Usage: psp[124j]", "", "Print pascal string",
	"psp", "", "print zero-terminated string, taking length defined by the first byte (psp1)",
	"psp1", "", "same as psp",
	"psp2", "", "same as psp, but taking 2 byte for length",
	"psp4", "", "same as psp, but using 4 byte dword (honoring cfg.bigendian) for length",
	"pspj", "", "print pascal string in JSON",
	"pspw", "", "print zero-terminated 16bit wide string (length in first byte)",
	"pspw1", "", "same as pspw",
	"pspw2", "", "same as pspw, but taking 2 byte for length",
	"pspw4", "", "same as pspW, but using 4 byte dword (honoring cfg.bigendian) for length",
	"pspwj", "", "print pascal 16bit wide string in JSON",
	"pspW", "", "print zero-terminated 32bit wide string (length in first byte)",
	"pspW1", "", "same as pspW",
	"pspW2", "", "same as pspW, but taking 2 byte for length",
	"pspW4", "", "same as pspW, but using 4 byte dword (honoring cfg.bigendian) for length",
	"pspWj", "", "print pascal 32bit wide string in JSON",
	NULL
};

static RCoreHelpMessage help_msg_p8 = {
	"Usage: p8[*fjx]", " [len]", "8bit hexpair list of bytes (see pcj)",
	"p8", " ([len])", "print hexpairs string",
	"p8,", "", "comma separated 0xhexadecimal bytes",
	"p8*", "", "display r2 commands to write this block",
	"p8b", "", "print hexpairs of basic block",
	"p8d", "", "space separated list of byte values in decimal",
	"p8f", "[j]", "print hexpairs of function (linear)",
	"p8fm", "[j]", "print linear function byte:mask pattern (zero-filled bbgaps)",
	"p8j", "", "print hexpairs in JSON array",
	"p8s", "", "space separated hex bytes",
	"p8x", "", "print hexpairs honoring hex.cols",
	NULL
};

static RCoreHelpMessage help_msg_pm = {
	"Usage: pm[d]", " [file|directory|len]", "Print magic data or render Markdown",
	"pm", " [file|directory]", "set libmagic reference (see /m?)",
	"pmd", " [len]", "render Markdown at current address (default: block size; pmd $s for whole file)",
	"e", " dir.magic", "defaults to " R_JOIN_2_PATHS (R2_PREFIX, R2_SDB_MAGIC),
	NULL
};

static RCoreHelpMessage help_msg_pp = {
	"Usage: pp[0|1|2|4|8|a|d|f|n] [len]", "", "print patterns",
	"pp0", " [len]", "print buffer filled with zeros",
	"pp1", " [len]", "incremental byte pattern (honors addr low bits, bsize)",
	"pp2", " [len]", "print incremental word pattern",
	"pp4", " [len]", "print incremental dword pattern",
	"pp8", " [len]", "print incremental qword pattern",
	"ppa", "[lu] [len]", "print latin alphabet patterns (lowercase/uppercase)",
	"ppd", " [len]", "print debruijn pattern (see ragg2 -P, -q and wopD)",
	"ppf", " [len]", "print buffer filled with 0xff",
	"ppn", " [len]", "print numeric pin patterns",
	NULL
};

static RCoreHelpMessage help_msg_pc = {
	"Usage:", "pc", " # Print in code",
	"pc",  "", "C",
	"pc*", "", "print 'wx' r2 commands",
	"pcA", "", ".bytes with instructions in comments",
	"pca", "", "GAS .byte blob",
	"pcc", "", "C char * multiline string",
	"pcd", "", "C dwords (8 byte)",
	"pch", "", "C half-words (2 byte)",
	"pci", "", "C array of bytes with instructions",
	"pcJ", "", "javascript",
	"pcj", "", "json",
	"pck", "", "kotlin",
	"pco", "", "Objective-C",
	"pcp", "", "python",
	"pcq", "", "quiet C (include-friendly)",
	"pcr", "", "rust",
	"pcg", "", "Golang",
	"pcS", "", "shellscript that reconstructs the bin",
	"pcs", "", "string",
	"pcn", "", "space separated list of numbers",
	"pcv", "", "JaVa",
	"pcV", "", "V (vlang.io)",
	"pcw", "", "C words (4 byte)",
	"pcy", "", "yara",
	"pcY", "", "quiet yara",
	"pcz", "", "Swift",
	NULL
};

static RCoreHelpMessage help_msg_p6 = {
	"Usage: p6[d|e][s|z]", " [len]", "base64 decoding/encoding",
	"p6d", "[s|z] [len]", "decode current block as base64",
	"p6e", "[s|z][len]", "encode current block in base64",
	"p6ez", "", "encode base64 zero-terminated string",
	"p6es", " hello world", "encode given string to base64",
	"p6ds", " AAA=", "decode given base64 string",
	"p6dz", "", "decode null-terminated base64 string in block",
	NULL
};

static RCoreHelpMessage help_msg_pF = {
	"Usage: pF[abJopxABX][*vqjz]", "[len]", "parse ASN1, PKCS, X509, DER, protobuf, axml, JWT",
	"pFa", "[jqt] [len]", "decode ASN1/DER from current block (PEM is B64(DER))",
	"pFA", "[j] [len]", "decode Android Binary XML from current block",
	"pFb", "[vj] [len]", "decode raw proto buffers in (verbose, JSON) format",
	"pFB", "[j] [len]", "decode Apple XML or binary plist from current block",
	"pFJ", "[len]", "decode JWT from current block",
	"pFJz", "[len]", "decode null-terminated JWT from current block",
	"pFo", "[j] [len]", "decode ASN1 OID",
	"pFp", "[j] [len]", "decode PKCS7",
	"pFx", "[j] [len]", "Same with X509",
	"pFX", " [len]", "print decompressed xz block",
	NULL
};

static RCoreHelpMessage help_msg_pri = {
	"Usage: pri", "[abcmn1234rsg]", "print raw images (source row width in pixels: hex.cols)",
	"prin", "t [msg]", "print a message",
	"pria", "[4]", "RGB/RGBA image as ASCII characters",
	"prib", "[4]", "RGB/RGBA image as truecolor Braille (2x4 pixels per cell, monochrome with scr.color=0)",
	"pric", "[4]", "RGB/RGBA image as truecolor ASCII (plain ASCII with scr.color=0)",
	"prim", "[4]", "RGB/RGBA truecolor mosaic (2x4 pixels, ASCII with scr.color=0)",
	"pri1", " [len]", "packed 1bpp bitmap as ASCII (hex.cols pixels, hex.stride bytes; 0=tight)",
	"pri1u", " [len]", "packed 1bpp bitmap as Unicode half blocks",
	"pri2", " [len]", "8x8 2bpp-tiles",
	"pri3", " [file]", "print 3D stereogram image of current block",
	"pris", "", "sixel image",
	"prig", "", "greyscale image",
	"prir", "", "RGB image (same as pri)",
	"pri4", "", "RGBA image",
	NULL
};

static RCoreHelpMessage help_msg_pr = {
	"Usage: pr[glx]", "[size]", "print N raw bytes",
	"prc", "[=fep..]", "print bytes as colors in palette",
	"prg", "[?]", "print raw GUNZIPped block",
	"pri", "[abcmA12r]", "print raw image, 1bit image, honor hex.cols",
	"print", "[f][ln]", "print, println, printf, printfln",
	"prl", "", "print raw with lines offsets",
	"prx", "", "printable chars with real offset (hyew)",
	"prz", "", "print raw zero terminated string",
	NULL
};

static RCoreHelpMessage help_msg_prg = {
	"Usage: prg[?ijlor]", " [len]", "print raw inflated/decompressed block",
	"prg", "", "print gunzipped data of current block",
	"prgl", "", "decompress a raw LZ4 block (adjust blocksize)",
	"prgj", "", "decode one LZ4 frame or LZMA-Alone stream, print sizes and one block of hex JSON",
	"prgi", "", "show consumed bytes when inflating",
	"prgo", "", "show output bytes after inflating",
	"prgr", "", "print raw deflate decompressed data (no ZLIB headers)",
	NULL
};

static RCoreHelpMessage help_msg_p = {
	"Usage:", "p[=68abcdDfiImrstuxz] [arg|len] [@addr]", "",
	// "p", "[b|B|xb] [len] ([S])", "bindump N bits skipping S bytes",
	// "p", "[iI][df] [len]", "print N ops/bytes (f=func) (see pi? and pdi)",
	//"p", "[kK] [len]", "print key in randomart (K is for mosaic)",
	"p-", "[?][jh] [mode]", "bar|json|histogram blocks (mode: e?search.in)",
	"p6", "[de] [len]", "base64 decode/encode",
	"p8", "[?][bdfsjx] [len]", "8bit hexpair list of bytes",
	"p=", "[?][bep] [N] [L] [b]", "show entropy/printable chars/chars bars",
	"pa", "[?][edD] [arg]", "pa:assemble  pa[dD]:disasm or pae: esil from hex",
	"pA", "[n_ops]", "show n_ops address and type",
	"pb", "[?] [n]", "bitstream of N bits",
	"pB", "[?] [n]", "bitstream of N bytes",
	"pc", "[?][p] [len]", "output C (or python) format",
	"pC", "[aAcdDxw] [rows]", "print disassembly in columns (see hex.cols and pdi)",
	"pd", "[?] [sz] [a] [b]", "disassemble N opcodes (pd) or N bytes (pD)",
	"pf", "[?][.name] [fmt]", "print formatted data (pf.name, pf.name $<expr>)",
	"pF", "[?][apx]", "print asn1, pkcs7 or x509",
	"pg", "[?][x y w h] [cmd]", "create new visual gadget or print it (see pg?)",
	"ph", "[?][=|hash] ([len])", "calculate hash for a block",
	"pi", "[?][bdefrj] [num]", "print instructions",
	"pI", "[?][iI][df] [len]", "print N instructions/bytes (f=func)",
	"pj", "[?] [len]", "print as indented JSON",
	"pk", " [len]", "print key in randomart",
	"pK", " [len]", "print key in randomart whole-screen mosaic",
	"pl", "[?][format] [arg]", "print list of data (pl Ffvc)",
	"pm", "[?] [magic]", "print libmagic data (see pm? and /m?)",
	"pmd", " [len]", "render N bytes as Markdown (default: block size)",
	"po", "[?] hex", "print operation applied to block (see po?)",
	"pp", "[?][sz] [len]", "print patterns, (see pp?)",
	"pq", "[?][is] [len]", "print QR code with the first Nbytes",
	"pr", "[?][glx] [len]", "print N raw bytes (in lines or hexblocks, 'g'unzip)",
	"ps", "[?][pwz] [len]", "print pascal/wide/zero-terminated strings",
	"pt", "[?][dn] [len]", "print different timestamps",
	"pu", "[w] [len]", "print N url encoded bytes (w=wide)",
	"puuid[467]", "", "print UUID v4, v6 or v7",
	"pv", "[?][ejh] [mode]", "show value of given size (1, 2, 4, 8)",
	"pwd", "", "display current working directory",
	"px", "[?][owq] [len]", "hexdump of N bytes (o=octal, w=32bit, q=64bit)",
	"py", "([-:file]) [expr]", "print clipboard (yp) or run python (py:file, py-)",
	"pz", "[?] [len]", "print zoom view (see pz?)",
	"pkill", " [process-name]", "kill all processes with the given name",
	"pushd", " [dir]", "cd to dir and push current directory to stack",
	"popd", "[-a][-h]", "pop dir off top of stack and cd to it",
	NULL
};

static RCoreHelpMessage help_msg_puuid = {
	"Usage:", "puuid[467]", "print UUID v4, v6 or v7",
	"puuid", "", "print random UUID v4",
	"puuid4", "", "print random UUID v4",
	"puuid6", "", "print timestamp UUID v6",
	"puuid7", "", "print Unix timestamp UUID v7",
	NULL
};

static RCoreHelpMessage help_msg_pxd = {
	"Usage:", "pxd[1248] ([len])", "show decimal byte/short/word/dword dumps",
	"pxd", "", "show base10 signed decimal hexdumps",
	"pxd1", "", "show byte hexdump (int8_t)",
	"pxd2", "", "show short hexdump (int16_t)",
	"pxd4", "", "show dword hexdump (int32_t)",
	"pxd8", "", "show qword hexdump (int64_t)",
	NULL
};

static RCoreHelpMessage help_msg_pxu = {
	"Usage:", "pxu[1248] ([len])", "show unsigned decimal byte/short/word/dword dumps",
	"pxu", "", "show base10 unsigned decimal hexdumps",
	"pxu1", "", "show byte hexdump (int8_t)",
	"pxu2", "", "show short hexdump (int16_t)",
	"pxu4", "", "show dword hexdump (int32_t)",
	"pxu8", "", "show qword hexdump (int64_t)",
	NULL
};

static RCoreHelpMessage help_msg_prc = {
	"Usage:", "prc=[#] ([size]) ", "see p=? to find valid values for #",
	"prc", "", "print bytes as colors in palette",
	"prcb", "", "print nibble bits as colors in palette",
	"prcn", "", "print nibbles as colors in palette",
	"prc=e", "", "entropy",
	NULL
};

static RCoreHelpMessage help_msg_p_equal = {
	"Usage:", "p=[=bep?][qj] [N] ([len]) ([offset]) ", "show entropy/printable chars/chars bars",
	"e ", "zoom.in", "specify range for zoom",
	"p=", "", "print bytes of current block in bars",
	"p==", "[..]", "same subcommands as p=, using column bars instead of rows",
	"p=", "0", "number of 0x00 bytes for each filesize/blocksize",
	"p=", "2", "short (signed int16) bars, good for waves",
	"p=", "a", "analysis bbs maps",
	"p=", "A", "analysis stats maps (see p-)",
	"p=", "b", "same as above",
	"p=", "c", "number of calls per block",
	"p=", "d", "min/max/number of unique bytes in block",
	"p=", "e", "entropy for each filesize/blocksize",
	"p=", "F", "number of 0xFF bytes for each filesize/blocksize",
	"p=g", "[j] [N]", "filesystem allocation and file extents (see p=g?)",
	"p=", "i", "number of invalid instructions per block",
	"p=", "j", "number of jumps and conditional jumps in block",
	"p=", "m", "number of flags and marks in block",
	"p=", "p", "number of printable bytes for each filesize/blocksize",
	"p=", "s", "number of syscall and privileged instructions",
	"p=", "z", "number of chars in strings in block",
	NULL
};

static RCoreHelpMessage help_msg_pj = {
	"Usage:", "pj[..] [size]", "",
	"pj", "", "print current block as indented JSON",
	"pj.", "", "print as indented JSON from 0 to the current offset",
	"pj..", "", "print JSON path from 0 to the current offset",
	NULL
};

static RCoreHelpMessage help_msg_p_minus = {
	"Usage:", "p-[hej] [nblocks] ", "bar|json|histogram blocks",
	"p-", " [nblocks]", "show ascii-art bar of metadata in file boundaries",
	"p-e", " [nblocks]", "show ascii-art bar of entropy per block",
	"p-ej", " [nblocks]", "show entropy blocks in json format",
	"p-h", " [nblocks]", "show histogram analysis of metadata per block",
	"p-j", " [nblocks]", "show json format",
	NULL
};

static RCoreHelpMessage help_msg_pdf = {
	"Usage:", "pdf[sj]", " # disassemble function (needs to be analized with 'af' or so)",
	"pdf", "", "disassemble function in a linear way (see pdfr)",
	"pdfj", "", "disassemble function in json (see pdfJ)",
	"pdfr", "", "disassemble function recursively (alias for pdr)",
	"pdfs", "", "disassemble function summary (see also pdsf)",
	NULL,
};

static RCoreHelpMessage help_msg_pd = {
	"Usage:", "p[dD][ajbrfils] [[-]len]", " # Print N bytes/instructions bw/forward",
	"NOTE: ", "len", "parameter can be negative",
	"NOTE: ", "", "Pressing ENTER on empty command will repeat last print command in next page",
	"pD", " N", "disassemble N bytes",
	"pd", " -N", "disassemble N instructions backwards",
	"pd", " N", "disassemble N instructions",
	"pd:", "[cmd]", "run a decompiler plugin (pd:c pseudo, pd:g r2ghidra, pd:w r2zword, ..)",
	"pd--", " N", "context disassembly of N instructions",
	"pda", "", "disassemble all possible opcodes (byte per byte)",
	"pdaj", "", "disassemble all possible opcodes (byte per byte) in JSON",
	"pdb", "[j]", "disassemble basic block (j for JSON)",
	"pdc", "[?][c]", "decompile with cmd.pdc (see pdc.highlight)",
	"pdcb", "", "decompile the current basic block using cmd.pdc",
	"pdC", "", "show comments found in N instructions",
	"pde", "[q|qq|j] N", "disassemble N instructions following execution flow from current PC",
	"pdo", " N", "convert esil expressions of N instructions to C (pdO for bytes)",
	"pdf", "[?]", "disassemble function",
	"pdi", "", "like 'pi', with offset and bytes",
	"pdj", "", "disassemble to json",
	"pdJ", "", "formatted disassembly like pd as json",
	"pdk", "[?]", "disassemble all methods of a class",
	"pdl", "", "show instruction sizes",
	"pdp", "", "disassemble by following pointers to read ropchains",
	"pdr", "", "recursive disassemble across the function graph",
	"pdr.", "", "recursive disassemble across the function graph (from current basic block)",
	"pdR", "", "recursive disassemble block size bytes without analyzing functions",
	"pds", "[?]", "print disasm summary, showing referenced names",
	"pdu", "[aceios?]", "disassemble instructions until condition",
	"pd,", " [n] [query]", "disassemble N instructions in a table (see dtd for debug traces)",
	"pdx", " [hex]", "alias for pad or pix",
	NULL
};

static RCoreHelpMessage help_msg_pds = {
	"Usage:", "pds[*|b|f|s] [N]", "Print strings in the disassembly",
	"pds", "[?]", "print disasm summary, showing referenced names",
	"pds*", "[?]", "print r2 commands addings comments for each string reference",
	"pdsb", " [N]", "basic block summary",
	"pdsf", "[sjq]", "show function summary of strings, calls, variables, references..",
	"pdss", " [N]", "string summary in current function",
	NULL
};

static RCoreHelpMessage help_msg_pde = {
	"Usage:", "pde[q|qq|j] [N]", "Disassemble N instructions following execution flow from current PC",
	"pde", "", "disassemble N instructions following execution flow from current PC",
	"pdeq", "", "disassemble N instructions following execution flow from current PC (like pdi)",
	"pdeqq", "", "disassemble N instructions following execution flow from current PC (like pi)",
	"pdej", "", "disassemble N instructions following execution flow from current PC in JSON",
	NULL
};

static RCoreHelpMessage help_msg_ph = {
	"Usage:", "ph", " [algorithm] ([size])",
	"ph", " md5", "compute md5 hash of current block",
	"ph", ":md5", "same as 'ph md5' (colon acts as a space)",
	"ph", " sha1 32 @ 0x1000", "calculate sha1 of 32 bytes starting at 0x1000",
	"ph", "", "list available hash plugins (same as Lh and phl/phL)",
	"phj", "", "list available hash plugins in json",
	NULL
};

static RCoreHelpMessage help_msg_pdu = {
	"Usage:", "pdu[abciors][j]", "Disassemble instructions until condition",
	"pdua", "[j] [addr]", "disassemble until address",
	"pdub", "[j]", "disassemble until end of basic block",
	"pduc", "[j]", "disassemble until call",
	//"pdue", "[j] [expr]", "disassemble until esil expression",
	"pdui", "[j] [inst]", "disassemble until instruction (e.g.: add esp, 0x20)",
	"pduo", "[j] [opcode]", "disassemble until opcode (e.g.: mul)",
	"pdur", "[j]", "disassemble until ret",
	"pdus", "[j]", "disassemble until syscall",
	NULL
};

static RCoreHelpMessage help_msg_pfb = {
	"Usage:", "pfb", "print formatted bitfields",
	"pfb", " [fmt] [fnames]", "print formatted bitfield in ascii art",
	"pfbc", " [fmt] [fnames]", "same as pfb, but using C syntax",
	"pfbj", " [fmt] [fnames]", "same as pfb but in json output",
	"pfbq", " [fmt] [fnames]", "same as pfb, but quieter oneliner",
	"pfbd", " [fmt] [fnames]", "same as pfb, but for debugging reasons",
	"Examples:", "", "",
	" ", "pfb 3b4b foo bar", "2 bitfields, first of 3 bits and second of 4",
	" ", "pfb 3b+4b foo bar", "same as above, the + sign is ignored",
	" ", "pfb 3b..4b foo bar", "same as above, but separated by 2 unused bits",
	" ", "pfb 3b2.4b foo bar", "same as above, you can use digits and dot",
	NULL
};

static RCoreHelpMessage help_msg_pf = {
	"Usage:", PF_USAGE_STR, "",
	"Commands:", "", "",
	"pf", " fmt", "show data using the given format-string (see 'pf\?\?' and 'pf\?\?\?')",
	"pf", "?", "help on commands",
	"pf", "??", "help on format characters",
	"pf", "???", "show usage examples",
	"pf* ", "fmt_name|fmt", "show data using (named) format as r2 flag create commands",
	"pf*.", "fmt_name.field_name=33", "show the r2 command that sets the field",
	"pf.", "", "list all format definitions",
	"pf.", "fmt_name", "show data using named format",
	"pf.", "fmt_name.field_name", "show specific data field using named format",
	"pf.", "fmt_name.field_name=33", "set new value for the specified field in named format",
	"pf.", "fmt_name.field_name[i]", "show element i of array field_name",
	"pf.", "fmt_name [0|cnt]fmt", "define a new named format",
	"pf?", "fmt_name", "show the definition of a named format",
	"pfb", "[?] bitfmt", "print formatted bitfields",
	"pfc", " fmt_name|fmt", "show data using (named) format as C string",
	"pfd.", "fmt_name", "show data using named format as graphviz commands",
	"pfj ", "fmt_name|fmt", "show data using (named) format in JSON",
	"pfo", " fdf_name", "load a Format Definition File (fdf)",
	"pfo", "", "list all format definition files (fdf)",
	"pfp", " printf-fmt", "convert a printf-style format string to a pf format string (honors asm.bits)",
	"pfq", " fmt ...", "quiet print format (do now show address)",
	"pfs", "[.fmt_name|fmt]", "print the size of (named) format in bytes",
	"pfv.", "fmt_name[.field]", "print value(s) only for named format. Useful for one-liners",
	NULL
};

static RCoreHelpMessage help_detail_pf = {
	"Usage:", PF_USAGE_STR, "",
	"Format:", "", "",
	" ", "b", "byte (unsigned)",
	" ", "B", "resolve enum bitfield (see t?)",
	" ", "c", "char (signed byte)",
	" ", "C", "byte in decimal",
	" ", "d", "dword (4 bytes in hex) (see 'i' and 'x')",
	" ", "D", "disassemble one opcode",
	" ", "e", "temporally swap endian",
	" ", "E", "resolve enum name (see t?)",
	" ", "f", "float value (4 bytes)",
	" ", "g", "BF16 value (2 bytes)",
	" ", "F", "double value (8 bytes)",
	" ", "G", "long double value (16 bytes (10 with padding))",
	" ", "i", "signed integer value (4 bytes) (see 'd' and 'x')",
	" ", "n", "next char specifies size of signed value (1, 2, 4 or 8 byte(s))",
	" ", "N", "next char specifies size of unsigned value (1, 2, 4 or 8 byte(s))",
	" ", "o", "octal value (4 byte)",
	" ", "p", "pointer reference (2, 4 or 8 bytes)",
	" ", "q", "quadword (8 bytes)",
	" ", "Q", "uint128_t (16 bytes)",
	" ", "r", "CPU register `pf r (eax)plop`",
	" ", "s", "32bit pointer to string (4 bytes)",
	" ", "S", "64bit pointer to string (8 bytes)",
	" ", "t", "UNIX timestamp (4 bytes)",
	" ", "T", "show Ten first bytes of buffer",
	" ", "u", "uleb128 (variable length)",
	" ", "w", "word (2 bytes unsigned short in hex)",
	" ", "x", "0xHEX value and flag (fd @ addr) (see 'd' and 'i')",
	" ", "X", "show formatted hexpairs",
	" ", "z", "null terminated string",
	" ", "Z", "null terminated wide string",
	" ", "?", "data structure `pf ? (struct_name)example_name`",
	" ", "*", "next char is a pointer (honors asm.bits)",
	" ", "+", "toggle show flags for each offset",
	" ", ":", "skip 4 bytes",
	" ", ".", "skip 1 byte",
	" ", ";", "rewind 4 bytes",
	" ", ",", "rewind 1 byte",
	NULL
};

static RCoreHelpMessage help_detail2_pf = {
	"Usage:", PF_USAGE_STR, "",
	"Examples:", "", "",
	"pf", " 3xi foo bar", "3-array of struct, each with named fields: 'foo' as hex, and 'bar' as int",
	"pf", " B (BitFldType)arg_name`", "bitfield type",
	"pf", " E (EnumType)arg_name`", "enum type",
	"pf", " *z*i*w nb name blob", "print the pointers with given labels",
	"pf", " iwq foo bar troll", "iwq format with foo, bar, troll as fields",
	"pf", " 0iwq foo bar troll", "same as above, but considered as a union (all fields at offset 0)",
	"pf.", "obj xxdz prev next size name", "define the obj format as xxdz",
	"pf", " obj=xxdz prev next size name", "same as above",
	"pf.", "plop ? (troll)mystruct", "use structure troll previously defined",
	"pfj.", "plop @ 0x14", "apply format object at the given offset",
	"pf", " 10xiz pointer length string", "print a size 10 array of the xiz struct with its field names",
	"pf", " 5sqw string quad word", "print an array with sqw struct along with its field names",
	"pf", " 3? (bifc)", "print 3 times the following format (bifc)",
	"pf", " [4]w[7]i", "print an array of 4 words and then an array of 7 integers",
	"pf", " ic...?i foo bar \"(pf xw yo foo)troll\" yo", "print nested anonymous structures",
	"pf", " :..x", "print value located 6 bytes from current offset",
	"pf", " \";x\"", "print value located 4 bytes before current offset",
	"pf", " [10]z[3]i[10]Zb", "print an fixed size str, widechar, and var",
	"pfj", " +F @ 0x14", "print the content at given offset with flag",
	"pf", " n2", "print signed short (2 bytes) value. Use N instead of n for printing unsigned values",
	"pf", " [2]? (plop)structname @ 0", "prints an array of structs",
	"pf", " eqew bigWord beef", "swap endianness and print with given labels",
	"pf", ".foo rr (eax)reg1 (eip)reg2", "create object referencing to register values ",
	"pf", " tt troll plop", "print time stamps with labels troll and plop",
	NULL
};

static RCoreHelpMessage help_msg_pi = {
	"Usage:", "pi[bdefrj] [num]", "",
	"pia", "", "print all possible opcodes (byte per byte)",
	"pib", "", "print instructions of basic block",
	"pid", "", "alias for pdi",
	"pie", "[?]", "print esil of N instructions",
	"piE", "[?]", "print esil of N bytes",
	"pif", "[?]", "print instructions of function",
	"pij", "", "print N instructions in JSON",
	"pir", "", "like 'pdr' but with 'pI' output",
	"piu", "[q] [optype]", "disassemble up to instruction of given <optype> (See /atl)",
	"pix", "  [hexpairs]", "alias for pdx and pad",
	NULL
};

static RCoreHelpMessage help_msg_piE = {
	"Usage:", "piE[q]", " # print esil of N bytes",
	"piE", "", "print esil of the instructions found in N bytes",
	"piEq", "", "same as above but without displaying the instruction address",
	// "piEj", "", "same but in JSON format",
	NULL
};

static RCoreHelpMessage help_msg_pie = {
	"Usage:", "pie[bqf]", " # print esil of N instructions",
	"pie", "", "print esil of N instructions",
	"pieb", "", "alias for `pie $Fi`",
	"pieq", "", "same as above but hiding the offset",
	"pief", "", "print esil of all the function basic blocks",
	"piefq", "", "same as above but hiding the offset",
	// "piej", "", "same but in JSON format",
	NULL
};

static RCoreHelpMessage help_msg_pif = {
	"Usage:", "pif[cj]", " # print instructions from function",
	"pif", "", "print function instructions",
	"pifj", "", "same as above but in JSON format",
	"pifc", "", "print all calls from this function", // pif~call?
	"pifcj", "", "print all calls from this function in JSON format",
	NULL
};

static RCoreHelpMessage help_msg_po = {
	"Usage:", "po[24aAdlmorsxS]", " [hexpairs] @ addr[!bsize] (see also `poke`)",
	"po[24aAdlmorsx]", "", "without hexpair values, clipboard is used",
	"po2", " [val]", "2=  2 byte endian swap",
	"po4", " [val]", "4=  4 byte endian swap",
	"poa", " [val]", "+=  addition (f.ex: poa 0102)",
	"poA", " [val]", "&=  and",
	"pod", " [val]", "/=  divide",
	"poD", " [algo] [key] [iv]", "Print block decryption",
	"poE", " [algo] [key] [iv]", "Print block encryption",
	"pol", " [val]", "<<= shift left",
	"pom", " [val]", "*=  multiply",
	"poo", " [val]", "|=  or",
	"por", " [val]", ">>= shift right",
	"pos", " [val]", "-=  substraction",
	"pox", " [val]", "^=  xor  (f.ex: pox 0x90)",
	"poS", " [algo] [key]", "Compute and print block signature",
	NULL
};

static RCoreHelpMessage help_msg_pq = {
	"Usage:", "pq[?isz] [len]", "generate QR code in ascii art",
	"pq", " 32", "print QR code with the current 32 bytes",
	"pqi", "", "print inverted QR code",
	"pqs", "", "print QR code with current string in current offset",
	"pqz", "", "alias for pqs",
	NULL
};

static RCoreHelpMessage help_msg_ps = {
	"Usage:", "ps[abijqpsuwWxz+] [len]", "Print String (optionally specify the length)",
	"ps", "[j]", "print string until a first non-printable character",
	"ps+", "[j]", "print libc++ std::string (same-endian, ascii, zero-terminated)",
	"psa", "", "print any type of string (psp/psw/psW/psz/..)",
	"psb", "", "print strings in current block",
	"psi", "", "print string inside curseek",
	"psn", "[l] [len]", "print string until newline",
	"psp", "[?][j]", "print pascal string",
	"psq", "", "alias for pqs",
	"pss", "", "print string in screen (wrap width)",
	"pso", "[j]", "print string constructed with immediates (Swift)",
	"psu", "[zj]", "print utf16 unicode (json)",
	"psw", "[j]", "print 16bit wide string",
	"psW", "[j]", "print 32bit wide string",
	"psx", "", "show string with escaped chars",
	"psz", "[?] [lj]", "print zero-terminated string",
	NULL
};

static RCoreHelpMessage help_msg_pt = {
	"Usage: pt", "[dn]", "print timestamps",
	"pt.", "", "print current time",
	"pt", "", "print UNIX time (32 bit `cfg.bigendian`) Since January 1, 1970",
	"ptb", "", "print BEAT time (Swatch Internet Time)",
	"ptd", "", "print DOS time (32 bit `cfg.bigendian`) Since January 1, 1980",
	"pth", "", "print HFS time (32 bit `cfg.bigendian`) Since January 1, 1904",
	"ptn", "", "print NTFS time (64 bit `cfg.bigendian`) Since January 1, 1601",
	NULL
};

static RCoreHelpMessage help_msg_pv = {
	"Usage: pv[1248z][udj]", "", "Print value(s) of given size and endian",
	"pv", "", "print bytes based on asm.bits",
	"pv1", "[udj]", "print 1 byte in memory",
	"pv2", "[udj]", "print 2 bytes in memory",
	"pv4", "[udj]", "print 4 bytes in memory",
	"pv8", "[udj]", "print 8 bytes in memory",
	"pvp", "[udj]", "print 4 or 8 bytes depending on asm.bits",
	"pve", " [1234] ([bsize])", "print value with any endian (reorder bytes with the 1234 order)",
	"pvz", "", "print value as string (alias for ps)",
	NULL
};

static RCoreHelpMessage help_msg_px = {
	"Usage:", "px[0afoswqWqQ][f]", " # Print heXadecimal",
	"px", "", "show hexdump",
	"px--", "[n]", "context hexdump (the hexdump version of pd--3)",
	"px/", "", "same as x/ in gdb (help x)",
	"px*", "", "same as pc* or p8*, print r2 commands as in hexdump",
	"px0", "", "8bit hexpair list of bytes until zero byte",
	"px3", "", "24bit hexdump",
	"pxa", "", "show annotated hexdump",
	"pxA", "[?]", "show op analysis color map",
	"pxb", "", "dump bits in hexdump form", // should be px1?
	"pxB", "", "dump bits in bitmap form", // should be something else?: D
	"pxc", "", "show hexdump with comments",
	"pxd", "[?1248]", "signed integer dump (1 byte, 2 and 4)",
	"pxe", "", "emoji hexdump! :)",
	"pxf", "", "show hexdump of current function",
	"pxh", "", "show hexadecimal half-words dump (16bit)",
	"pxH", "", "same as above, but one per line",
	"pxi", "", "HexII compact binary representation",
	"pxl", "", "display N lines (rows) of hexdump",
	"pxo", "", "show octal dump",
	"pxq", "", "show hexadecimal quad-words dump (64bit)",
	"pxQ", "[q]", "same as above, but one per line",
	"pxr", "[1248][qj]", "show hexword references (q=quiet, j=json)",
	"pxs", "", "show hexadecimal in sparse mode (see hex.gaplines)",
	"pxt", "[*.] [origin]", "show delta pointer table in r2 commands",
	"pxu", "[?1248]", "unsigned integer dump (1 byte, 2 and 4)",
	"pxw", "", "show hexadecimal words dump (32bit)",
	"pxW", "[q]", "same as above, but one per line (q=quiet)",
	"pxx", "", "show N bytes of hex-less hexdump",
	"pxX", "", "show N words of hex-less hexdump",
	NULL
};

static RCoreHelpMessage help_msg_pz = {
	"Usage: pz[mode][j] [len]", "", "print zoomed blocks (filesize/N)",
	"e ", "zoom.maxsz", "max size of block",
	"e ", "zoom.from", "start address",
	"e ", "zoom.to", "end address",
	"e ", "zoom.byte", "specify how to calculate each byte",
	"pz0", "[j]", "number of bytes with value '0'",
	"pza", "[j]", "analysis bbs maps",
	"pzA", "[j]", "analysis stats maps",
	"pzc", "[j]", "number of calls per block",
	"pzd", "[j]", "number of unique bytes in block",
	"pze", "[j]", "calculate entropy and expand to 0-255 range",
	"pzf", "[j]", "count of flags in block (same as pzm)",
	"pzF", "[j]", "number of bytes with value 0xFF",
	"pzg", "[j] [N]", "filesystem allocation and file extents (same as p=g)",
	"pzh", "[j]", "head (first byte value); This is the default mode",
	"pzi", "[j]", "number of invalid instructions per block",
	"pzm", "[j]", "number of flags and marks in block (same as pzf)",
	"pzp", "[j]", "number of printable chars",
	"pzs", "[j]", "strings in range (same as pzz)",
	"pzz", "[j]", "number of chars in strings in block (same as pzs)",
	// "WARNING: On big files, use 'zoom.byte=h' or restrict ranges\n");
	NULL
};

static RCoreHelpMessage help_msg_pxA = {
	"Usage: pxA [len]", "", "show op analysis color map",
	"$$", "", "int/swi/trap/new",
	"+-*/", "", "math ops",
	"->", "", "push",
	"..", "", "nop",
	"<-", "", "pop",
	"<<>>", "", "shift ops",
	"==", "", "cmp/test",
	"XX", "", "invalid",
	"_C", "", "call",
	"_J", "", "jump",
	"_R", "", "ret",
	"cJ", "", "conditional jump",
	"io", "", "in/out ops",
	"mv", "", "move,lea,li",
	"|&^", "", "bin ops",
	NULL
};

static RCoreHelpMessage help_msg_pg = {
	"Usage: pg[-]", "[asm|hex]", "print (dis)assembled",
	"pg", " [x y w h cmd]", "add a new gadget",
	"pg", "", "print them all",
	"pg", "*", "print the gadgets as r2 commands",
	"pg-", "*", "remove all the gadgets",
	NULL
};

static const ut32 colormap16[16] = {
#if 0
	// rainbow from r2ai
	0x303030,
	0xffff00,
	0x00ff00,
	0x00ff00,
	0x00ffff,
	0x0000ff,
	0x8a2be2,
	0x4b0082,
	0x800080,
	0xff00ff,
	0xff69b4,
	0xfa8072,
	0xffdab9,
	0xffd700,
	0xc0c0c0,
	0xff0000,
#else
	0xe71d43, // Dark Red
	0xff0000, // Red
	0xff6e00, // Orange
	0xffc300, // Orange Yellow
	0xffff00, // Yellow
	0xaad500, // Lime
	0x55aa00, // Grass Green
	0x008000, // Forest Green
	0x005555, // Dark Teal
	0x002baa, // Navy
	0x0000ff, // Blue
	0x3200ac, // Purple
	0x4b0082, // Magenta
	0x812ba6, // Dark Pink
	0xb857ca, // Light Pink
	0xd03a87, // Salmon
#endif
};

static const ut32 colormap[256] = {
	0x000000, 0x560000, 0x640000, 0x750000, 0x870000, 0x9b0000, 0xb00000, 0xc60000, 0xdd0000, 0xf50000, 0xff0f0f, 0xff2828, 0xff4343, 0xff5e5e, 0xff7979, 0xfe9595,
	0x4c1600, 0x561900, 0x641e00, 0x752300, 0x872800, 0x9b2e00, 0xb03400, 0xc63b00, 0xdd4200, 0xf54900, 0xff570f, 0xff6928, 0xff7b43, 0xff8e5e, 0xffa179, 0xfeb595,
	0x4c3900, 0x564000, 0x644b00, 0x755700, 0x876500, 0x9b7400, 0xb08400, 0xc69400, 0xdda600, 0xf5b800, 0xffc30f, 0xffc928, 0xffd043, 0xffd65e, 0xffdd79, 0xfee495,
	0x4c4c00, 0x565600, 0x646400, 0x757500, 0x878700, 0x9b9b00, 0xb0b000, 0xc6c600, 0xdddd00, 0xf5f500, 0xffff0f, 0xffff28, 0xffff43, 0xffff5e, 0xffff79, 0xfffe95,
	0x324c00, 0x395600, 0x426400, 0x4e7500, 0x5a8700, 0x679b00, 0x75b000, 0x84c600, 0x93dd00, 0xa3f500, 0xafff0f, 0xb7ff28, 0xc0ff43, 0xc9ff5e, 0xd2ff79, 0xdbfe95,
	0x1f4c00, 0x235600, 0x296400, 0x307500, 0x388700, 0x409b00, 0x49b000, 0x52c600, 0x5cdd00, 0x66f500, 0x73ff0f, 0x82ff28, 0x91ff43, 0xa1ff5e, 0xb1ff79, 0xc1fe95,
	0x004c00, 0x005600, 0x006400, 0x007500, 0x008700, 0x009b00, 0x00b000, 0x00c600, 0x00dd00, 0x00f500, 0x0fff0f, 0x28ff28, 0x43ff43, 0x5eff5e, 0x79ff79, 0x95fe95,
	0x004c19, 0x00561c, 0x006421, 0x007527, 0x00872d, 0x009b33, 0x00b03a, 0x00c642, 0x00dd49, 0x00f551, 0x0fff5f, 0x28ff70, 0x43ff81, 0x5eff93, 0x79ffa6, 0x95feb8,
	0x004c4c, 0x005656, 0x006464, 0x007575, 0x008787, 0x009b9b, 0x00b0b0, 0x00c6c6, 0x00dddd, 0x00f5f5, 0x0ffffe, 0x28fffe, 0x43fffe, 0x5efffe, 0x79ffff, 0x95fffe,
	0x00394c, 0x004056, 0x004b64, 0x005775, 0x006587, 0x00749b, 0x0084b0, 0x0094c6, 0x00a6dd, 0x00b8f5, 0x0fc3ff, 0x28c9ff, 0x43d0ff, 0x5ed6ff, 0x79ddff, 0x95e4fe,
	0x00264c, 0x002b56, 0x003264, 0x003a75, 0x004387, 0x004d9b, 0x0058b0, 0x0063c6, 0x006edd, 0x007af5, 0x0f87ff, 0x2893ff, 0x43a1ff, 0x5eaeff, 0x79bcff, 0x95cafe,
	0x00134c, 0x001556, 0x001964, 0x001d75, 0x002187, 0x00269b, 0x002cb0, 0x0031c6, 0x0037dd, 0x003df5, 0x0f4bff, 0x285eff, 0x4372ff, 0x5e86ff, 0x799aff, 0x95b0fe,
	0x19004c, 0x1c0056, 0x210064, 0x270075, 0x2d0087, 0x33009b, 0x3a00b0, 0x4200c6, 0x4900dd, 0x5100f5, 0x5f0fff, 0x7028ff, 0x8143ff, 0x935eff, 0xa679ff, 0xb895fe,
	0x33004c, 0x390056, 0x420064, 0x4e0075, 0x5a0087, 0x67009b, 0x7500b0, 0x8400c6, 0x9300dd, 0xa300f5, 0xaf0fff, 0xb728ff, 0xc043ff, 0xc95eff, 0xd279ff, 0xdb95fe,
	0x4c004c, 0x560056, 0x640064, 0x750075, 0x870087, 0x9b009b, 0xb000b0, 0xc600c6, 0xdd00dd, 0xf500f5, 0xfe0fff, 0xfe28ff, 0xfe43ff, 0xfe5eff, 0xfe79ff, 0xfe95fe,
	0x4c0032, 0x560039, 0x640042, 0x75004e, 0x87005a, 0x9b0067, 0xb00075, 0xc60084, 0xdd0093, 0xf500a3, 0xff0faf, 0xff28b7, 0xff43c0, 0xff5ec9, 0xff79d2, 0xffffff,
};

// clang-format on

// Helper to get entropy value via RMuta
static double cmd_print_entropy(RCore *core, const ut8 *data, ut64 len) {
	RMutaResult res = r_muta_process_simple (core->muta, "entropy", data, len);
	double entropy = res.entropy;
	r_muta_result_free (&res);
	// Normalize entropy from 0-8 to 0-1
	return len? entropy / log2 ((double)R_MIN (len, 256)): 0;
}

static char *cmd_print_hash(RCore *core, const char *algo, const ut8 *data, int len) {
	RMutaResult res = r_muta_process_simple (core->muta, algo, data, len);
	char *result = NULL;
	if (res.success && res.output) {
		if (res.text_output) {
			// Output is already text (e.g., entropy), copy as-is
			result = r_str_ndup ((const char *)res.output, res.output_len);
		} else {
			// Output is binary, convert to hex
			result = r_hex_bin2strdup (res.output, res.output_len);
		}
	}
	r_muta_result_free (&res);
	return result? result: r_hash_tostring (NULL, algo, data, len);
}

static void __cmd_pad(RCore *core, const char *arg) {
	if (*arg == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_pa, "pad", 0, false);
		return;
	}
	r_asm_set_pc (core->rasm, core->addr);
	bool is_pseudo = r_config_get_b (core->config, "asm.pseudo");
	RAsmCode *acode = r_asm_mdisassemble_hexstr (core->rasm, is_pseudo? core->rasm->parse: NULL, arg);
	if (acode) {
		r_cons_print (core->cons, acode->assembly);
		r_asm_code_free (acode);
	} else {
		R_LOG_ERROR ("Invalid hexstr");
	}
}

static bool is_unalloc(RCore *core, ut64 addr, RVecRIORegion *regions, RIORegion **region, size_t *region_idx) {
	if (core->io->va && regions) {
		if (!*region) {
			if (*region_idx >= RVecRIORegion_length (regions)) {
				return true;
			}
			*region = RVecRIORegion_at (regions, *region_idx);
		}
		if (*region) {
			if (addr < (*region)->itv.addr) {
				return true;
			}
			if (addr >= r_itv_end ((*region)->itv)) {
				*region = NULL;
				(*region_idx)++;
				return is_unalloc (core, addr, regions, region, region_idx);
			}
		}
	} else if (!core->print->iob.is_valid_offset (core->print->iob.io, addr, false)) {
		return true;
	}
	return false;
}

static void apply_unalloc_color(RCore *core, char **color, char *ch, bool show_color, const char *chars) {
	if (show_color) {
		free (*color);
		*color = strdup (Color_RESET);
		if (*ch == ' ') {
			*ch = '.';
		}
	} else if (chars && strchr (chars, *ch)) {
		*ch = '?';
	}
}

static void first_flag_chars(const char *name, char *ch, char *ch2) {
	name = r_name_filter_ro (name);
	const bool two = name[0] && name[1];
	*ch = two? name[0]: ' ';
	*ch2 = two? name[1]: name[0]; // two? 1: 0];
}

// nibble-level colordump
static char *get_color(RCons *cons, ut8 ch) {
	ut32 c0 = colormap16[ch];
	const int brightness = ((c0 & 0xff0000) >> 16) + 2 *((c0 & 0xff00) >> 8) + (c0 & 0xff) / 2;
	// char *str = r_str_newf ("rgb:%s rgb:%06x", brightness <= 0x7f * 3? "fff": "000", c0);
	char *str = r_str_newf ("rgb:%s rgb:%06x", brightness <= 0x40 * 3? "aaa": "222", c0);
	char *res = r_cons_pal_parse (cons, str, NULL);
	free (str);
	return res;
}

static char *core_font_render_cfg(RCore *core, const char *key, const char *s) {
	const char *font = r_config_get (core->config, key);
	return R_STR_ISNOTEMPTY (font)? r_font_render (s, font): NULL;
}

static bool core_strbuf_append_font_cfg(RCore *core, RStrBuf *sb, const char *key, const char *s) {
	char *rendered = core_font_render_cfg (core, key, s);
	bool ok = r_strbuf_append (sb, rendered? rendered: s);
	free (rendered);
	return ok;
}

static void append_section_addr_prefix(RCore *core, ut64 at, bool show_section, bool show_offset, RStrBuf *sb) {
	if (show_section) {
		r_print_section_strbuf (core->print, sb, at);
	}
	if (show_offset) {
		RStrBuf asb;
		r_strbuf_init (&asb);
		r_print_addr_strbuf (core->print, &asb, at);
		core_strbuf_append_font_cfg (core, sb, "scr.font.addr", r_strbuf_get (&asb));
		r_strbuf_fini (&asb);
	}
}

#include "r/stream.inc.c"

static void cmd_prcn(RCore *core, const ut8 *block, int len, bool bitsmode) {
	int i, j;
	char *color0;
	char *color1;
	int cols = r_config_get_i (core->config, "hex.cols");
	const bool show_color = r_config_get_b (core->config, "scr.color");
	const bool show_flags = r_config_get_b (core->config, "asm.flags");
	const bool show_section = r_config_get_b (core->config, "hex.section");
	const bool show_offset = r_config_get_b (core->config, "hex.addr");
	// const bool show_cursor = core->print->cur_enabled;
	const bool show_unalloc = core->print->flags & R_PRINT_FLAGS_UNALLOC;
	if (cols < 1 || cols > 0xfffff) {
		cols = 32;
	}
	RCons *cons = core->cons;
	RVecRIORegion *regions = NULL;
	RIORegion *region = NULL;
	size_t region_idx = 0;
	if (show_unalloc && core->io->va) {
		RInterval itv = { core->addr, (ut64)len };
		regions = r_io_bank_get_regions (core->io, core->io->bank, itv);
	}
	RStrBuf *sb = r_strbuf_new ("");
	for (i = 0; i < len; i += cols) {
		append_section_addr_prefix (core, core->addr + i, show_section, show_offset, sb);
		for (j = i; j < i + cols; j++) {
			if (j >= len) {
				break;
			}
			ut8 ch0 = (block[j] >> 4) & 0xf;
			ut8 ch1 = block[j] & 0xf;
			if (show_unalloc && is_unalloc (core, core->addr + j, regions, &region, &region_idx)) {
				ch0 = core->print->io_unalloc_ch;
				ch1 = core->print->io_unalloc_ch;
			}
			if (show_color) {
				color0 = get_color (cons, ch0);
				color1 = get_color (cons, ch1);
			} else {
				color0 = strdup ("");
				color1 = strdup ("");
			}
			if (bitsmode) {
				char color0bits[8] = { 0 };
				char color1bits[8] = { 0 };
				const ut8 b0[1] = { ch0 | ch0 << 4 };
				const ut8 b1[1] = { ch1 | ch1 << 4 };
				r_str_bits (color0bits, b0, 4, NULL);
				r_str_bits (color1bits, b1, 4, NULL);
				r_strbuf_appendf (sb, "%s%s%s%s%s ", color0, color0bits, color1, color1bits, show_color ? Color_RESET : "");
			} else {
				r_strbuf_appendf (sb, "%s%01x%s%01x%s", color0, ch0, color1, ch1, show_color ? Color_RESET : "");
			}
			free (color0);
			free (color1);
		}
		if (show_color) {
			r_strbuf_append (sb, Color_RESET);
		}
		if (show_flags) {
			RFlagItem *fi = r_flag_get_in (core->flags, core->addr + j);
			if (fi) {
				r_strbuf_appendf (sb, " ; %s", fi->name);
			}
		}
		r_strbuf_append (sb, "\n");
	}
	r_cons_print (cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
	RVecRIORegion_free (regions);
}

// colordump
static void cmd_prc(RCore *core, const ut8 *block, int len) {
	const char *chars = " .,:;!O@#";
	bool square = r_config_get_i (core->config, "scr.square");
	int i, j;
	char ch, ch2, *color;
	int cols = r_config_get_i (core->config, "hex.cols");
	const bool show_color = r_config_get_b (core->config, "scr.color");
	const bool show_flags = r_config_get_b (core->config, "asm.flags");
	const bool show_section = r_config_get_b (core->config, "hex.section");
	const bool show_offset = r_config_get_b (core->config, "hex.addr");
	const bool show_cursor = core->print->cur_enabled;
	const bool show_unalloc = core->print->flags & R_PRINT_FLAGS_UNALLOC;
	RVecRIORegion *regions = NULL;
	RIORegion *region = NULL;
	size_t region_idx = 0;
	if (show_unalloc && core->io->va) {
		RInterval itv = { core->addr, (ut64)len };
		regions = r_io_bank_get_regions (core->io, core->io->bank, itv);
	}
	RStrBuf *sb = r_strbuf_new ("");
	if (cols < 1 || cols > 0xfffff) {
		cols = 32;
	}
	for (i = 0; i < len; i += cols) {
		append_section_addr_prefix (core, core->addr + i, show_section, show_offset, sb);
		for (j = i; j < i + cols; j++) {
			if (j >= len) {
				break;
			}
			if (show_color) {
				ut32 color_val = colormap[block[j]];
				int brightness = ((color_val & 0xff0000) >> 16) + 2 *((color_val & 0xff00) >> 8) + (color_val & 0xff) / 2;
				char *str = r_str_newf ("rgb:%s rgb:%06x",
					brightness <= 0x7f * 3? "fff": "000",
					color_val);
				color = r_cons_pal_parse (core->cons, str, NULL);
				free (str);
				ch = (show_cursor && core->print->cur == j)? '_': ' ';
			} else {
				color = strdup ("");
				if (show_cursor && core->print->cur == j) {
					ch = '_';
				} else {
					const int idx = (int) (((double)block[j] / 255) *(strlen (chars) - 1));
					ch = chars[idx];
				}
			}
			if (show_unalloc && is_unalloc (core, core->addr + j, regions, &region, &region_idx)) {
				ch = core->print->io_unalloc_ch;
				apply_unalloc_color (core, &color, &ch, show_color, chars);
			}
			if (square) {
				if (show_flags) {
					RFlagItem *fi = r_flag_get_in (core->flags, core->addr + j);
					if (fi) {
						first_flag_chars (fi->name, &ch, &ch2);
					} else {
						ch2 = ch;
					}
				} else {
					ch2 = ch;
				}
				r_strbuf_appendf (sb, "%s%c%c", color, ch, ch2);
			} else {
				r_strbuf_appendf (sb, "%s%c", color, ch);
			}
			free (color);
		}
		if (show_color) {
			r_strbuf_append (sb, Color_RESET);
		}
		r_strbuf_append (sb, "\n");
	}
	r_cons_print (core->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
	RVecRIORegion_free (regions);
}

static char *print_unescape_dup(const char *input) {
	char *msg = r_str_trim_dup (input);
	if (!msg) {
		return NULL;
	}
	if (*msg == '"' || *msg == '\'') {
		r_str_trim_args (msg);
	}
	r_str_unescape (msg);
	return msg;
}

static bool print_format_apply(RCore *core, RStrBuf *sb, char conv, const char *arg) {
	st64 sval = (st64)r_num_math (core->num, arg);
	ut64 val = (ut64)sval;
	switch (conv) {
	case 's':
		r_strbuf_append (sb, arg? arg: "");
		return true;
	case 'c':
		r_strbuf_appendf (sb, "%c", (int)val);
		return true;
	case 'p':
		r_strbuf_appendf (sb, "%p", (void *)(uintptr_t)val);
		return true;
	case 'd':
	case 'i':
		r_strbuf_appendf (sb, "%" PFMT64d, sval);
		return true;
	case 'u':
		r_strbuf_appendf (sb, "%" PFMT64u, val);
		return true;
	case 'o':
		r_strbuf_appendf (sb, "%" PFMT64o, val);
		return true;
	case 'x':
		r_strbuf_appendf (sb, "%" PFMT64x, val);
		return true;
	}
	return false;
}

static char *print_format_string(RCore *core, const char *input) {
	int argc = 0;
	char **argv = r_str_argv (input, &argc);
	if (!argv || argc < 1) {
		r_str_argv_free (argv);
		return NULL;
	}
	char *fmt = print_unescape_dup (argv[0]);
	if (!fmt) {
		r_str_argv_free (argv);
		return NULL;
	}
	RStrBuf *sb = r_strbuf_new ("");
	const char *p = fmt;
	int argi = 1;
	while (*p) {
		if (*p != '%') {
			r_strbuf_append_n (sb, p++, 1);
			continue;
		}
		if (p[1] == '%') {
			r_strbuf_append_n (sb, "%", 1);
			p += 2;
			continue;
		}
		const char *spec_start = p++;
		while (*p && !(isalpha ((ut8)*p) || *p == '%')) {
			p++;
		}
		if (!*p) {
			r_strbuf_append (sb, spec_start);
			break;
		}
		if (*p == '%') {
			r_strbuf_append_n (sb, "%", 1);
			p++;
			continue;
		}
		char conv = *p++;
		char *spec = r_str_ndup (spec_start, (int)(p - spec_start));
		if (!spec) {
			break;
		}
		if (strchr (spec, '*') || conv == 'n' || argi >= argc) {
			r_strbuf_append (sb, spec);
			free (spec);
			continue;
		}
		char *arg = print_unescape_dup (argv[argi++]);
		if (!arg || !print_format_apply (core, sb, conv, arg)) {
			r_strbuf_append (sb, spec);
		}
		free (spec);
		free (arg);
	}
	free (fmt);
	r_str_argv_free (argv);
	return r_strbuf_drain (sb);
}

static void cmd_printmsg(RCore *core, const char *input) {
	if (!strcmp (input, "ln")) {
		r_cons_newline (core->cons);
		return;
	}
	if (r_str_startswith (input, "ln ")) {
		char *msg = print_unescape_dup (input + 3);
		if (msg) {
			r_cons_println (core->cons, msg);
			free (msg);
		}
		return;
	}
	if (r_str_startswith (input, " ")) {
		char *msg = print_unescape_dup (input + 1);
		if (msg) {
			r_cons_print (core->cons, msg);
			free (msg);
		}
		return;
	}
	if (r_str_startswith (input, "f ")) {
		char *out = print_format_string (core, input + 2);
		if (out) {
			r_cons_print (core->cons, out);
			free (out);
		} else {
			r_cons_cmd_help_match (core->cons, help_msg_pr, "print", 0, true);
		}
		return;
	}
	if (r_str_startswith (input, "fln ")) {
		char *out = print_format_string (core, input + 4);
		if (out) {
			r_cons_println (core->cons, out);
			free (out);
		} else {
			r_cons_cmd_help_match (core->cons, help_msg_pr, "print", 0, true);
		}
		return;
	}
	r_cons_cmd_help_match (core->cons, help_msg_pr, "print", 0, true);
}

static void cmd_prc_zoom(RCore *core, const char *input) {
	const char *chars = " .,:;!O@#";
	bool square = r_config_get_b (core->config, "scr.square");
	int i, j;
	char ch, ch2, *color;
	int cols = r_config_get_i (core->config, "hex.cols");
	bool show_color = r_config_get_b (core->config, "scr.color");
	bool show_flags = r_config_get_b (core->config, "asm.flags");
	bool show_cursor = core->print->cur_enabled;
	bool show_offset = r_config_get_b (core->config, "hex.addr");
	bool show_unalloc = core->print->flags & R_PRINT_FLAGS_UNALLOC;
	RVecRIORegion *regions = NULL;
	RIORegion *region = NULL;
	size_t region_idx = 0;
	int len = core->blocksize;
	if (show_unalloc && core->io->va) {
		RInterval itv = { core->addr, (ut64)len };
		regions = r_io_bank_get_regions (core->io, core->io->bank, itv);
	}
	ut64 from = 0, to = 0;
	if (cols < 1 || cols > 0xfffff) {
		cols = 32;
	}
	RList *list = r_core_get_boundaries_prot (core, -1, NULL, "zoom");
	if (list && r_list_length (list) > 0) {
		RIOMap *map;
		RListIter *iter;
		from = ((RIOMap *)list->head->data)->itv.addr;
		r_list_foreach (list, iter, map) {
			to = r_io_map_end (map);
		}
	} else {
		from = core->addr;
		to = from + len;
	}
	r_list_free (list);

	core->print->zoom->mode = (input && *input)? input[1]: 'e';
	r_print_zoom_buf (core->print, printzoomcallback, core, from, to, len, len);
	ut8 *block = core->print->zoom->buf;
	len = R_MIN (len, core->print->zoom->size);
	RStrBuf *sb = r_strbuf_new ("");
	for (i = 0; i < len; i += cols) {
		append_section_addr_prefix (core, core->addr + i, false, show_offset, sb);
		for (j = i; j < i + cols; j++) {
			if (j >= len) {
				break;
			}
			if (show_color) {
				char *str = r_str_newf ("rgb:fff rgb:%06x", colormap[block[j]]);
				color = r_cons_pal_parse (core->cons, str, NULL);
				free (str);
				if (show_cursor && core->print->cur == j) {
					ch = '_';
				} else {
					ch = ' ';
				}
			} else {
				color = strdup ("");
				if (show_cursor && core->print->cur == j) {
					ch = '_';
				} else {
					const int idx = (int) (((double)block[j] / 255) *(strlen (chars) - 1));
					ch = chars[idx];
				}
			}
			if (show_unalloc && is_unalloc (core, core->addr + j, regions, &region, &region_idx)) {
				ch = core->print->io_unalloc_ch;
				apply_unalloc_color (core, &color, &ch, show_color, chars);
			}
			if (square) {
				if (show_flags) {
					RFlagItem *fi = r_flag_get_in (core->flags, core->addr + j);
					if (fi) {
						first_flag_chars (fi->name, &ch, &ch2);
					} else {
						ch2 = ch;
					}
				} else {
					ch2 = ch;
				}
				r_strbuf_appendf (sb, "%s%c%c", color, ch, ch2);
			} else {
				r_strbuf_appendf (sb, "%s%c", color, ch);
			}
			free (color);
		}
		if (show_color) {
			r_strbuf_append (sb, Color_RESET);
		}
		r_strbuf_append (sb, "\n");
	}
	r_cons_print (core->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
	RVecRIORegion_free (regions);
}

static void cmd_pCd(RCore *core, const char *input) {
	int h, w = r_cons_get_size (core->cons, &h);
	int colwidth = (int) ((double)r_config_get_i (core->config, "hex.cols") * 2.5);
	if (colwidth < 1) {
		colwidth = 16;
	}
	int i, columns = w / colwidth;
	int rows = h - 2;
	int obsz = core->blocksize;
	int user_rows = r_num_math (core->num, input);
	char *o_ab = strdup (r_config_get (core->config, "asm.bytes"));
	r_config_set_b (core->config, "asm.bytes", false);
	if (user_rows > 0) {
		rows = user_rows + 1;
	}
	r_cons_push (core->cons);
	int flags = r_cons_canvas_flags (core->cons);
	RConsCanvas *c = r_cons_canvas_new (core->cons, w, rows, flags);
	ut64 osek = core->addr;
	c->color = r_config_get_i (core->config, "scr.color");
	r_core_block_size (core, rows * 32);
	for (i = 0; i < columns; i++) {
		(void)r_cons_canvas_gotoxy (c, i *(w / columns), 0);
		char *cmd = r_str_newf ("pid %d @i:%d", rows, rows * i);
		char *dis = r_core_cmd_str (core, cmd);
		r_cons_canvas_write (c, dis);
		free (cmd);
		free (dis);
	}
	r_core_block_size (core, obsz);
	r_core_seek (core, osek, true);

	r_cons_pop (core->cons);
	r_cons_canvas_print (c);
	r_cons_canvas_free (c);
	r_config_set (core->config, "asm.bytes", o_ab);
	free (o_ab);
}

static void findMethodBounds(RVecRBinSymbol *methods, ut64 *min, ut64 *max) {
	RBinSymbol *sym;
	ut64 at_min = UT64_MAX;
	ut64 at_max = 0LL;

	R_VEC_FOREACH (methods, sym) {
		if (sym->vaddr && sym->vaddr != UT64_MAX) {
			if (sym->vaddr < at_min) {
				at_min = sym->vaddr;
			}
			if (sym->vaddr + sym->attr.size > at_max) {
				at_max = sym->vaddr + sym->attr.size;
			}
		}
	}
	*min = at_min;
	*max = at_max;
}

static ut64 findClassBounds(RCore *core, const char *input, int *len) {
	RList *cs = r_bin_get_classes (core->bin);
	RBinClass *c = r_list_first (cs);
	if (c) {
		ut64 min = 0, max = 0;
		findMethodBounds (&c->methods, &min, &max);
		if (len) {
			*len = (max - min);
		}
		return min;
	}
	return 0;
}

static void cmd_pCD(RCore *core, const char *input) {
	int i, h, w = r_cons_get_size (core->cons, &h);
	int rows = h - 2;
	int obsz = core->blocksize;
	int user_rows = r_num_math (core->num, input);
	char *o_ao = strdup (r_config_get (core->config, "asm.addr"));
	char *o_ab = strdup (r_config_get (core->config, "asm.bytes"));
	r_config_set_b (core->config, "asm.bytes", false);
	if (user_rows > 0) {
		rows = user_rows + 1;
	}
	r_cons_push (core->cons);
	int flags = r_cons_canvas_flags (core->cons);
	RConsCanvas *c = r_cons_canvas_new (core->cons, w, rows, flags);
	ut64 osek = core->addr;
	c->color = r_config_get_i (core->config, "scr.color");
	r_core_block_size (core, rows * 32);
	char *cmd = NULL;
	int columns = 2;
	const char *stack_cmd = core->stkcmd;
	if (R_STR_ISEMPTY (stack_cmd)) {
		stack_cmd = "px";
	}
	for (i = 0; i < columns; i++) {
		switch (i) {
		case 0:
			(void)r_cons_canvas_gotoxy (c, 0, 0);
			cmd = r_str_newf ("dr;?e;?e backtrace:;dbt");
			break;
		case 1:
			(void)r_cons_canvas_gotoxy (c, 28, 0);
			// cmd = r_str_newf ("pxw 128@r:SP;pd@r:PC");
			cmd = r_str_newf ("%s 128@r:SP;pd@ 0x%" PFMT64x, stack_cmd, osek);
			break;
		}
		char *dis = r_core_cmd_str (core, cmd);
		r_cons_canvas_write (c, dis);
		free (cmd);
		free (dis);
	}
	r_core_block_size (core, obsz);
	r_core_seek (core, osek, true);

	r_cons_pop (core->cons);
	r_cons_canvas_print (c);
	r_cons_canvas_free (c);
	r_config_set (core->config, "asm.bytes", o_ab);
	free (o_ao);
	free (o_ab);
}

static void cmd_pCx(RCore *core, const char *input, const char *xcmd) {
	int h, w = r_cons_get_size (core->cons, &h);
	int hex_cols = r_config_get_i (core->config, "hex.cols");
	int colwidth = hex_cols * 5;
	int i, columns = (int) ((double)w / (colwidth * 0.9));
	int rows = h - 2;
	int user_rows = r_num_math (core->num, input);
	r_config_set_i (core->config, "hex.cols", colwidth / 5);
	if (user_rows > 0) {
		rows = user_rows + 1;
	}
	int flags = r_cons_canvas_flags (core->cons);
	RConsCanvas *c = r_cons_canvas_new (core->cons, w, rows, flags);
	if (!c) {
		R_LOG_ERROR ("Couldn't allocate a canvas with %d rows", rows);
		goto err;
	}

	ut64 tsek = core->addr;
	c->color = r_config_get_i (core->config, "scr.color");
	int bsize = hex_cols * rows;
	if (!strcmp (xcmd, "pxA")) {
		bsize *= 12;
	}
	for (i = 0; i < columns; i++) {
		(void)r_cons_canvas_gotoxy (c, i *(w / columns), 0);
		char *cmd = r_str_newf ("%s %d @ %" PFMT64u, xcmd, bsize, tsek);
		char *dis = r_core_cmd_str (core, cmd);
		if (dis) {
			r_cons_canvas_write (c, dis);
			free (dis);
		}
		free (cmd);
		tsek += bsize - 32;
	}

	r_cons_canvas_print (c);
	r_cons_canvas_free (c);
err:
	r_config_set_i (core->config, "hex.cols", hex_cols);
}

static char get_string_type(const ut8 *buf, ut64 len) {
	ut64 needle = 0;
	int rc, i;
	char str_type = 0;

	if (!buf) {
		return '?';
	}
	while (needle < len) {
		rc = r_utf8_decode (buf + needle, len - needle, NULL);
		if (!rc) {
			needle++;
			continue;
		}
		if (needle + rc + 2 < len &&
			buf[needle + rc + 0] == 0x00 &&
			buf[needle + rc + 1] == 0x00 &&
			buf[needle + rc + 2] == 0x00) {
			str_type = 'w';
		} else {
			str_type = 'a';
		}
		for (rc = i = 0; needle < len; i += rc) {
			RRune r;
			if (str_type == 'w') {
				if (needle + 1 < len) {
					r = buf[needle + 1] << 8 | buf[needle];
					rc = 2;
				} else {
					break;
				}
			} else {
				rc = r_utf8_decode (buf + needle, len - needle, &r);
				if (rc > 1) {
					str_type = 'u';
				}
			}
			/*Invalid sequence detected*/
			if (!rc) {
				needle++;
				break;
			}
			if (!r) {
				/* The classification describes the string at the start of
				 * the buffer, so its NUL terminator ends the scan. Walking
				 * on would reclassify the trailing zero padding as a wide
				 * string and hide an ordinary ascii string. */
				return str_type;
			}
			needle += rc;
		}
	}
	return str_type;
}

static void cmd_print_eq_dict(RCore *core, const ut8 *block, int bsz) {
	int i;
	int min = -1;
	int max = 0;
	int dict = 0;
	int range = 0;
	bool histogram[256] = { 0 };
	for (i = 0; i < bsz; i++) {
		const ut8 v = block[i];
		if (!histogram[v]) {
			histogram[v] = true;
			min = min == -1? v: R_MIN (min, v);
			max = R_MAX (max, v);
			dict++;
		}
	}
	range = max - min;
	r_cons_printf (core->cons, "min:              %d  0x%x\n", min, min);
	r_cons_printf (core->cons, "max:              %d  0x%x\n", max, max);
	r_cons_printf (core->cons, "unique (count):   %d  0x%x\n", dict, dict);
	r_cons_printf (core->cons, "range (max-min):  %d  0x%x\n", range, range);
	r_cons_printf (core->cons, "size (of block):  %d  0x%x\n", bsz, bsz);
}

R_API void r_core_set_asm_configs(RCore *core, char *arch, ut32 bits, int segoff) {
	r_config_set (core->config, "asm.arch", arch);
	r_config_set_i (core->config, "asm.bits", bits);
	// XXX - this needs to be done here, because
	// if arch == x86 and bits == 16, segoff automatically changes
	r_config_set_i (core->config, "asm.addr.segment", segoff);
}

static bool pdu_has_help(const char *input) {
	return input[1] == '?' || (input[1] && input[2] == '?');
}

static bool pdu_has_json(const char *input) {
	return input[1] == 'j';
}

static int pdu_print_until_opcode_json(RCore *core, ut64 addr, ut8 *buf, int len, const char *opcode) {
	int ret;
	PJ *pj = r_core_pj_new (core);
	pj_a (pj);
	ret = r_core_print_disasm_json_ipi (core, addr, buf, len, 0, pj, opcode, false);
	pj_end (pj);
	r_cons_println (core->cons, pj_string (pj));
	pj_free (pj);
	return ret;
}

static int pdu_print_until(RCore *core, ut64 addr, ut8 *buf, int len, enum r_pdu_condition_t type, const char *condition, bool json) {
	if (json && type == pdu_opcode) {
		return pdu_print_until_opcode_json (core, addr, buf, len, condition);
	}
	return r_core_print_disasm (core, addr, buf, len, 0, type, condition, false, json, NULL, NULL);
}

static int pdu_print_until_addr(RCore *core, ut64 to, bool json) {
	const ut64 addr = core->addr;
	if (to < addr) {
		R_LOG_ERROR ("Can't print until an earlier address");
		return 2;
	}
	if (to == addr) {
		R_LOG_ERROR ("Can't print until the start address");
		return 2;
	}
	return r_core_cmdf (core, "%s %" PFMT64u, json? "pdJ": "pD", to - addr);
}

static int cmd_pdu(RCore *core, const char *input) {
	int ret = 0;
	const char *sep = strchr (input, ' ');
	if (!sep) {
		sep = strstr (input, "..");
	}
	const char *arg = sep? r_str_trim_head_ro (sep): NULL;

	ut64 addr = core->addr;
	int len = core->blocksize;
	ut8 *buf = malloc (len);
	if (buf) {
		r_io_read_at (core->io, addr, buf, len);
	} else {
		R_LOG_ERROR ("Cannot allocate %d byte(s)", len);
		return 1;
	}

	switch (*input) {
	case 'a': // "pdua"
	{
		if (pdu_has_help (input) || !arg) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pdua", 0, true);
			break;
		}
		ut64 to = 0;
		if (r_str_startswith (arg, "..")) {
			to = r_num_tail (core->num, core->addr, arg + 2);
			to++; // one more
		} else {
			to = r_num_math (core->num, arg);
		}
		if (!to || r_num_failed (core->num)) {
			R_LOG_ERROR ("Couldn't parse address \"%s\"", arg);
			ret = 1;
			break;
		}
		ret = pdu_print_until_addr (core, to, pdu_has_json (input));
	}
	break;
	case 'b': // "pdub"
		if (pdu_has_help (input)) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pdub", 0, true);
			break;
		}
		{
			RAnalBlock *bb = r_anal_bb_from_offset (core->anal, addr);
			if (!bb) {
				R_LOG_ERROR ("Cannot find basic block at 0x%08" PFMT64x, addr);
				ret = 1;
				break;
			}
			ret = pdu_print_until_addr (core, bb->addr + bb->size, pdu_has_json (input));
		}
		break;
	case 'c': // "pduc"
		if (pdu_has_help (input)) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pduc", 0, true);
			break;
		}
		ret = pdu_print_until (core, addr, buf, len, pdu_opcode, "call", pdu_has_json (input));
		break;
#if 0
	case 'e': // "pdue"
		if (input[1] == '?' || input[2] == '?' || !arg) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pdue", 0, true);
			break;
		}
		ret = r_core_print_disasm (core, addr, buf, len, 0, esil, arg, false,
				input[1] == 'j', NULL, NULL);
		break;
#endif
	case 'i': // "pdui"
		if (pdu_has_help (input) || !arg) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pdui", 0, true);
			break;
		}
		ret = pdu_print_until (core, addr, buf, len, pdu_instruction, arg, pdu_has_json (input));
		break;
	case 'o': // "pduo"
		if (pdu_has_help (input) || !arg) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pduo", 0, true);
			break;
		}
		ret = pdu_print_until (core, addr, buf, len, pdu_opcode, arg, pdu_has_json (input));
		break;
	case 'r': // "pdur"
		if (pdu_has_help (input)) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pdur", 0, true);
			break;
		}
		ret = pdu_print_until (core, addr, buf, len, pdu_opcode, "ret", pdu_has_json (input));
		break;
	case 's': // "pdus"
		if (pdu_has_help (input)) {
			r_cons_cmd_help_match (core->cons, help_msg_pdu, "pdus", 0, true);
			break;
		}
		ret = pdu_print_until (core, addr, buf, len, pdu_opcode, "syscall", pdu_has_json (input));
		break;
	case '?': // "pdu?"
	default:
		r_cons_cmd_help (core->cons, help_msg_pdu);
		break;
	}

	free (buf);
	return ret;
}

static void cmd_pDj(RCore *core, const char *arg) {
	int bsize = r_num_math (core->num, arg);
	if (bsize < 0) {
		bsize = -bsize;
	}
	PJ *pj = r_core_pj_new (core);
	pj_a (pj);
	ut8 *buf = malloc (bsize);
	if (buf) {
		r_io_read_at (core->io, core->addr, buf, bsize);
		r_core_print_disasm_json_ipi (core, core->addr, buf, bsize, 0, pj, NULL, false);
		free (buf);
	} else {
		R_LOG_ERROR ("Cannot allocate %d byte(s)", bsize);
	}
	pj_end (pj);
	r_cons_println (core->cons, pj_string (pj));
	pj_free (pj);
}

static void cmd_pdj(RCore *core, const char *arg, ut8 *block) {
	int nblines = r_num_math (core->num, arg);
	ut8 *buf = block;
	ut8 *mybuf = NULL;
	int buflen = core->blocksize;
	if (nblines < 0 && nblines > -0xffff) {
		// backward window can be larger than the block, like pd/pdi grow it
		const int maxopsz = R_MAX (1, r_arch_info (core->anal->arch, R_ARCH_INFO_MAXOP_SIZE));
		const int needed = -nblines * maxopsz;
		if (needed > buflen) {
			mybuf = malloc (needed);
			if (mybuf) {
				buf = mybuf;
				buflen = needed;
			}
		}
	}
	PJ *pj = r_core_pj_new (core);
	pj_a (pj);
	r_core_print_disasm_json_ipi (core, core->addr, buf, buflen, nblines, pj, NULL, false);
	pj_end (pj);
	r_cons_println (core->cons, pj_string (pj));
	pj_free (pj);
	free (mybuf);
}

static bool cmd_p_minus_entropy_count(RCore *core, ut64 from, ut64 to, ut64 *count, ut64 *total) {
	ut8 buf[4096];
	while (from < to) {
		const int len = (int)R_MIN ((ut64)sizeof (buf), to - from);
		if (!r_io_read_at (core->io, from, buf, len)) {
			return false;
		}
		int i;
		for (i = 0; i < len; i++) {
			count[buf[i]]++;
		}
		*total += len;
		from += len;
	}
	return true;
}

static int cmd_p_minus_entropy_value_ranges(RCore *core, RList *ranges, ut64 at, ut64 ate) {
	if (ate <= at) {
		return -1;
	}
	ut64 count[256] = { 0 };
	ut64 total = 0;
	bool ok = true;
	if (!ranges || r_list_empty (ranges)) {
		ok = cmd_p_minus_entropy_count (core, at, ate, count, &total);
	} else {
		const ut64 maxsz = core->blocksize_max > 0
			? R_MIN ((ut64)ST32_MAX, (ut64)core->blocksize_max)
			: (ut64)ST32_MAX;
		RListIter *iter;
		RIOMap *map;
		r_list_foreach (ranges, iter, map) {
			ut64 from = R_MAX (at, r_io_map_begin (map));
			ut64 to = R_MIN (ate, r_io_map_end (map));
			if (from >= to) {
				continue;
			}
			ut64 len = to - from;
			if (len > maxsz || total > maxsz - len) {
				continue;
			}
			if (!cmd_p_minus_entropy_count (core, from, to, count, &total)) {
				ok = false;
				break;
			}
		}
	}
	if (!ok) {
		return -1;
	}
	if (total < 2) {
		return 0;
	}
	double h = 0;
	int i;
	for (i = 0; i < 256; i++) {
		if (count[i]) {
			double p = (double)count[i] / total;
			h -= p * log2 (p);
		}
	}
	return (int)(255 * h / log2 ((double)R_MIN (total, 256)));
}

static void cmd_p_minus_e(RCore *core, RList *ranges, ut64 at, ut64 ate) {
	int entropy = cmd_p_minus_entropy_value_ranges (core, ranges, at, ate);
	if (entropy < 0) {
		return;
	}
	entropy = 9 * entropy / 200; // normalize entropy from 0 to 9
	if (r_config_get_i (core->config, "scr.color")) {
		const char *color =
			(entropy > 6)? Color_BGRED: (entropy > 3)? Color_BGGREEN
								: Color_BGBLUE;
		r_cons_printf (core->cons, "%s%d" Color_RESET, color, entropy);
	} else {
		r_cons_printf (core->cons, "%d", entropy);
	}
}

static void print_format_help_help_help_help(RCore *core) {
	R_LOG_WARN ("STOP IT");
}

static void cmd_pFx(RCore *core, const char *input, const ut8 *data, int size) {
	RASN1Object *obj = r_asn1_object_parse (data, data, size, input[1]);
	if (!obj) {
		R_LOG_ERROR ("cannot parse asn1 object");
		return;
	}
	RX509Certificate *x509 = r_x509_certificate_parse (obj);
	if (x509) {
		if (input[1] == 'j') { // "pFxj"
			PJ *pj = r_core_pj_new (core);
			r_x509_certificate_json (pj, x509);
			char *res = pj_drain (pj);
			if (res) {
				r_cons_println (core->cons, res);
				free (res);
			}
		} else {
			RStrBuf *sb = r_strbuf_new ("");
			r_x509_certificate_dump (x509, NULL, sb);
			char *res = r_strbuf_drain (sb);
			if (res) {
				r_cons_println (core->cons, res);
				free (res);
			}
		}
		r_x509_certificate_free (x509);
	} else {
		R_LOG_ERROR ("Malformed object: did you supply enough data? try to change the block size (see b?)");
	}
}

#include "cmd_print_plist.inc.c"

static void cmd_print_fromage(RCore *core, const char *input, const ut8 *data, int size) {
	switch (*input) {
	case 'a': // "pFa" // DER/ASN1 encoding
	{
		int fmt = input[1];

		if (fmt == 't' && !r_config_get_b (core->config, "scr.utf8")) {
			R_LOG_ERROR ("Tree view requires utf8 support");
			break;
		}
		RAsn1 *a = r_asn1_new (data, size, fmt);
		// RASN1Object *asn1 = r_asn1_object_parse (data, data, size, fmt);
		if (a) {
			char *res = r_asn1_tostring (a);
			// char *res = r_asn1_object_tostring (asn1, 0, NULL, fmt);
			r_asn1_free (a);
			if (res) {
				r_cons_println (core->cons, res);
				free (res);
			}
		} else {
			R_LOG_ERROR ("Malformed object: did you supply enough data? try to change the block size (see b?)");
		}
	}
	break;
	case 'X': // "pFX" un-xz
	{
		size_t out_len = 0;
		ut8 *out = r_sys_unxz (data, size, &out_len);
		if (out) {
			r_cons_write (core->cons, (const char *)out, out_len);
			free (out);
		}
	}
	break;
	case 'x': // "pFx" x509
		cmd_pFx (core, input, data, size);
		break;
	case 'o': // "pFo" asn1 oid
	{
		const char fmt = input[1];
		RAsn1 *a = r_asn1_new (data, size, fmt);
		if (a) {
			char *oid = r_asn1_oid (a);
			if (oid) {
				r_cons_println (core->cons, oid);
				free (oid);
			}
			r_asn1_free (a);
		}
	}
	break;
	case 'p': // "pFp"
	{
		RCMS *cms = r_pkcs7_cms_parse (data, size);
		if (cms) {
			if (input[1] == 'j') {
				PJ *pj = r_pkcs7_cms_json (cms);
				if (pj) {
					char *res = pj_drain (pj);
					r_cons_println (core->cons, res);
					free (res);
				}
			} else {
				char *res = r_pkcs7_cms_tostring (cms);
				if (res) {
					r_cons_println (core->cons, res);
					free (res);
				}
			}
			r_pkcs7_cms_free (cms);
		} else {
			R_LOG_ERROR ("Malformed object: did you supply enough data? try to change the block size (see b?)");
		}
	}
	break;
	case 'b': // "pFb"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pF, "pFb", 0, false);
		} else {
			char *s = r_protobuf_decode (data, size, input[1]);
			if (s) {
				r_cons_print (core->cons, s);
				free (s);
			}
		}
		break;
	case 'J': // "pFJ"
		if (input[1] == '?' || (input[1] == 'z' && input[2] == '?')) {
			r_cons_cmd_help_match (core->cons, help_msg_pF, "pFJ", 0, false);
		} else if (input[1] && input[1] != ' ' && input[1] != 'z') {
			r_core_return_invalid_command (core, "pFJ", input[1]);
		} else {
			const bool is_zero_terminated = input[1] == 'z';
			const int token_len = is_zero_terminated? r_str_nlen ((const char *)data, size): size;
			char *token = r_str_trim_ndup ((const char *)data, token_len);
			if (!token) {
				break;
			}
			char *s = r_str_jwtdec (token);
			if (s) {
				r_cons_println (core->cons, s);
				free (s);
			} else {
				R_LOG_ERROR ("Malformed JWT");
			}
			free (token);
		}
		break;
	case 'A': // "pFA"
	{
		const bool is_json = input[1] == 'j';
		PJ *pj = is_json ? r_core_pj_new (core) : NULL;
		char *s = r_axml_decode (data, size, pj);
		if (is_json) {
			if (s) {
				free (s);
				s = pj_drain (pj);
			} else {
				pj_free (pj);
			}
		}
		if (s) {
			r_cons_print (core->cons, s);
			if (is_json) {
				r_cons_newline (core->cons);
			}
			free (s);
		} else {
			R_LOG_ERROR ("Malformed object: did you supply enough data? try to change the block size (see b?)");
		}
		break;
	}
	case 'B': // "pFB"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pF, "pFB", 0, true);
		} else {
			PJ *pj = r_core_pj_new (core);
			if (size > 0) {
				if (data[0] == '<' || data[0] == 0xef || IS_WHITECHAR (data[0])) {
					if (!plist_xml (pj, data, size)) {
						pj_free (pj);
						R_LOG_ERROR ("XML plist parse error");
						break;
					}
				} else if (!r_bplist_parse (pj, data, size)) {
					R_LOG_ERROR ("bplist parse error");
				}
			} else {
				pj_o (pj);
				pj_end (pj);
			}
			char *s = pj_drain (pj);
			if (input[1] == 'j') {
				r_cons_println (core->cons, s);
			} else {
				char *r = r_print_json_human (s);
				r_cons_println (core->cons, r);
				free (r);
			}
			free (s);
		}
		break;
	case '?': // "pF?"
		r_cons_cmd_help (core->cons, help_msg_pF);
		break;
	default:
		r_core_return_invalid_command (core, "pF", input[0]);
		break;
	}
}

R_API void r_core_gadget_free(RCoreGadget *g) {
	if (g) {
		free (g->cmd);
		free (g);
	}
}

static void cmd_print_gadget(RCore *core, const char *_input) {
	if (*_input == '?') { // "pg?"
		r_cons_cmd_help (core->cons, help_msg_pg);
		return;
	}
	RCorePriv *priv = core->priv;
	if (priv->gadgets_running && (*_input == '-' || *_input == ' ' || !*_input)) {
		// nested draws are skipped, changes would free the gadget being run
		if (*_input) {
			R_LOG_ERROR ("Gadgets cannot be changed from a gadget command");
		}
		return;
	}
	if (*_input == '-') { // "pg-"
		// TODO support selecting one
		r_list_free (core->gadgets);
		core->gadgets = r_list_newf ((RListFree)r_core_gadget_free);
	} else if (*_input == '*') { // "pg*"
		RCoreGadget *g;
		RListIter *iter;
		r_list_foreach (core->gadgets, iter, g) {
			r_cons_printf (core->cons, "\"pg %d %d %d %d %s\"\n", g->x, g->y, g->w, g->h, g->cmd);
		}
	} else if (*_input == 'b') { // "pgb"
		R_LOG_TODO ("Change gadget background color");
	} else if (*_input == 'm') { // "pgm"
		int nth = atoi (_input + 1);
		RCoreGadget *g = r_list_get_n (core->gadgets, nth);
		if (g) {
			char *input = strdup (_input);
			char *space = strchr (input, ' ');
			if (space) {
				space++;
			} else {
				space = "";
			}
			RList *args = r_str_split_list (space, " ", 0);
			char *x = r_list_pop_head (args);
			char *y = r_list_pop_head (args);
			char *w = r_list_pop_head (args);
			char *h = r_list_pop_head (args);
			if (x && y && w && h) {
				g->x = r_num_math (core->num, x);
				g->y = r_num_math (core->num, y);
				g->w = r_num_math (core->num, w);
				g->h = r_num_math (core->num, h);
			}
			r_list_free (args);
			free (input);
		}
	} else if (*_input == ' ') { // "pg "
		char *input = strdup (_input);
		RList *args = r_str_split_list (input, " ", 0);
		char *x = r_list_pop_head (args);
		char *y = r_list_pop_head (args);
		char *w = r_list_pop_head (args);
		char *h = r_list_pop_head (args);
		if (x && y && w && h) {
			int X = r_num_math (core->num, x);
			int Y = r_num_math (core->num, y);
			int W = r_num_math (core->num, w);
			int H = r_num_math (core->num, h);
			char *cmd = r_str_list_join (args, " ");
			if (cmd) {
				// eprintf ("%d %d %d %d (%s)\n", X, Y, W, H, cmd);
				if (*cmd) {
					RCoreGadget *g = R_NEW0 (RCoreGadget);
					g->x = X;
					g->y = Y;
					g->w = W;
					g->h = H;
					g->cmd = cmd;
					r_list_append (core->gadgets, g);
				} else {
					free (cmd);
				}
			}
		}
		r_list_free (args);
		free (input);
	} else if (!*_input) { // "pg"
		RCoreGadget *g;
		RListIter *iter;
		priv->gadgets_running++;
		r_list_foreach (core->gadgets, iter, g) {
			char *res = r_core_cmd_str (core, g->cmd);
			if (res) {
				r_cons_print_at (core->cons, res, g->x, g->y, g->w, g->h);
				free (res);
			}
		}
		priv->gadgets_running--;
	} else {
		r_cons_cmd_help (core->cons, help_msg_pg);
	}
}

static ut64 read_val(RBitmap *bm, int pos, int sz, bool be) {
	int i;
	ut64 n = 0;
#if 0
	0 1 2 3 4 5 6 7
	^
	7 6 5 4 3 2 1 0
		^
	7-2 = 5
	7-3 = 4
#endif
	// be = true;
	for (i = 0; i < sz; i++) {
		int epos = pos + i;
		if (!be) {
			int w = (pos + i) % 8;
			int bytepos = (pos + i) - w;
			epos = bytepos + (7 - w);
		}
		bool bitset = r_bitmap_test (bm, epos);
		// eprintf ("chk %d %d\n", epos, bitset);
		if (bitset) {
			n += (1ULL << (sz - 1 - i));
		}
	}
	return n;
}

enum {
	PFB_DBG,
	PFB_JSN = 'j',
	PFB_COD = 'c',
	PFB_QUI = 'q',
	PFB_ART
};

typedef struct {
	int sz;
	int pos;
	ut64 value;
	const char *name;
	bool skip;
} RLart;

static RLart *lart_add(RList *list, const char *name, int pos, int sz, ut64 value, bool skip) {
	RLart *la = R_NEW0 (RLart);
	la->sz = sz;
	la->pos = pos;
	la->name = name;
	la->value = value;
	la->skip = skip;
	r_list_append (list, la);
	return la;
}

static RList *lart_new(void) {
	return r_list_newf (free);
}

static void lart_free(RList *list) {
	r_list_free (list);
}

static int whatbpos(const char *arg) {
	int bpos = 0;
	int n = 0;
	while (*arg && *arg != ' ') {
		if (isdigit (*arg)) {
			n = atoi (arg);
			if (n > 64) {
				R_LOG_ERROR ("Too large. Max is 64");
				return bpos;
			}
			arg = r_str_trim_head_digits (arg) - 1;
		} else if (*arg == '.') {
			if (n < 1) {
				n = 1;
			}
			bpos += n;
			n = 0;
		} else if (*arg == '+') {
			// used to separate tokens
			// for example 3+3:4b  -> [0..3] + [6..10]
		} else if (*arg == 'b') {
			bpos += n;
			n = 0;
		}
		arg++;
	}
	return bpos;
}

static void pfb(RCore *core, const char *arg, int mode) {
	const char *fmt = r_str_trim_head_ro (arg);
	int n = 0;
	const char *names = strchr (fmt, ' ');
	const bool be = r_config_get_b (core->config, "cfg.bigendian");
	RList *lnames = names? r_str_split_duplist (names + 1, " ", true): NULL;
	unsigned int i = 0;
	int bpos = 0;
	ut64 v = 0;
	PJ *pj = NULL;
	if (mode == PFB_JSN) {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}

	const ut32 bsize = core->blocksize;
	const ut8 *bytes = core->block;
	RBitmap *bm = r_bitmap_new ((size_t)bsize * 8);
	if (!bm) {
		R_LOG_ERROR ("Cannot allocate bitmap");
		r_list_free (lnames);
		pj_free (pj);
		return;
	}
	r_bitmap_set_bytes (bm, bytes, bsize);
	RList *lart = lart_new ();

	if (mode == PFB_COD) {
		r_cons_printf (core->cons, "struct bitfield {\n");
	} else if (mode == PFB_QUI) {
		ut64 bv = 0;
		int maxpos = whatbpos (arg);
		if (maxpos < 0 || maxpos > 63) {
			R_LOG_ERROR ("invalid bit position");
			goto beach;
		}
		int bit;
		for (bit = 0; bit < maxpos; bit++) {
			bool v = read_val (bm, bit, 1, false);
			if (v) {
				bv |= 1ULL << (be? bit: maxpos - bit - 1);
			}
		}
		r_cons_printf (core->cons, "0x%08" PFMT64x ":", bv);
	}
	if (!strchr (arg, 'b')) {
		R_LOG_ERROR ("pfb format requires at least one 'b'");
		goto beach;
	}
	while (*arg && *arg != ' ') {
		if (isdigit (*arg)) {
			n = atoi (arg);
			if (n > 64) {
				R_LOG_ERROR ("Too large. Max is 64");
				goto beach;
			}
			arg = r_str_trim_head_digits (arg) - 1;
		} else if (*arg == '.') {
			// skip bit
			if (n < 1) {
				n = 1;
			}
			const char *name = lnames? r_list_get_n (lnames, i): "unused";
			if (mode == PFB_COD) {
				r_cons_printf (core->cons, "    unsigned %s: %d; // 0x%08" PFMT64x "\n", name, n, v);
			}
			lart_add (lart, "?", bpos, n, v, true);
			bpos += n;
			n = 0;
			i++;
		} else if (*arg == '+') {
			// used to separate tokens
			// for example 3+3:4b  -> [0..3] + [6..10]
		} else if (*arg == 'b') {
			if (n < 1) {
				R_LOG_ERROR ("Invalid bitformat string");
				goto beach;
			}
			const char *name = lnames? r_list_get_n (lnames, i): NULL;
			const bool be = r_config_get_b (core->config, "cfg.bigendian");
			v = read_val (bm, bpos, n, be);
			switch (mode) {
			case PFB_QUI:
				if (R_STR_ISNOTEMPTY (name)) {
					r_cons_printf (core->cons, " %s[%d..%d]=%" PFMT64d, name, bpos, bpos + n, v);
				} else {
					r_cons_printf (core->cons, " %s[%d..%d]=%" PFMT64d, "unnamed", bpos, bpos + n, v);
				}
				break;
			case PFB_JSN:
				pj_o (pj);
				if (name) {
					pj_ks (pj, "name", name);
				}
				pj_kn (pj, "off", bpos);
				pj_kn (pj, "size", n);
				pj_kn (pj, "value", v);
				pj_end (pj);
				break;
			case PFB_DBG:
				r_cons_printf (core->cons, "field: %u\n", i);
				if (R_STR_ISNOTEMPTY (name)) {
					r_cons_printf (core->cons, " name: %s\n", name);
				}
				r_cons_printf (core->cons, "  off: %d\n", bpos);
				r_cons_printf (core->cons, "  siz: %d\n", n);
				r_cons_printf (core->cons, "  val: %" PFMT64d "\n", v);
				break;
			case PFB_COD:
				if (R_STR_ISNOTEMPTY (name)) {
					r_cons_printf (core->cons, "    unsigned %s: %d; // 0x%08" PFMT64x "\n", name, n, v);
				} else {
					r_cons_printf (core->cons, "    unsigned: %d; // 0x%08" PFMT64x "\n", n, v);
				}
				break;
			case PFB_ART:
				lart_add (lart, name, bpos, n, v, false);
				break;
			}
			i++;
			bpos += n;
			n = 0;
		}
		arg++;
	}
	if (mode == PFB_COD) {
		r_cons_printf (core->cons, "}\n");
	} else if (mode == PFB_QUI) {
		r_cons_newline (core->cons);
	} else if (mode == PFB_JSN) {
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
	} else if (mode == PFB_ART) {
		ut64 bv = 0;
		for (i = 0; i < bpos; i++) {
			bool v = read_val (bm, i, 1, false);
			r_cons_printf (core->cons, "%d", v? 1: 0);
			if (v) {
				int bit = be? i: bpos - i - 1;
				if (bit < 64) {
					bv |= 1ULL << bit;
				}
			}
		}
		r_cons_printf (core->cons, "     0x%08" PFMT64x "\n", bv);
		RLart *la;
		RListIter *iter;
		// one column per bit, the connector of the last field sits at most at bpos
		char *firstline = r_str_pad (NULL, 0, ' ', bpos + 2);
		if (!firstline) {
			goto beach;
		}
		int padsz = 0;
		r_list_foreach (lart, iter, la) {
			if (la->skip) {
				int i;
				for (i = 0; i < la->sz; i++) {
					r_cons_printf (core->cons, " ");
				}
			} else if (la->sz == 1) {
				r_cons_printf (core->cons, "V");
			} else {
				r_cons_printf (core->cons, "\\");
				int i;
				for (i = 0; i < la->sz - 2; i++) {
					r_cons_printf (core->cons, "_");
				}
				r_cons_printf (core->cons, "/");
			}
			padsz = la->pos - 1 + (la->sz / 2);
			if (!la->skip) {
				firstline[padsz + 1] = '|';
			}
		}
		firstline[padsz + 2] = 0;
		int totalpad = padsz + 4;
		r_cons_newline (core->cons);
		r_list_reverse (lart);
		r_list_foreach (lart, iter, la) {
			int padsz = la->pos - 1 + (la->sz / 2);
			char *v = r_str_newf ("%s= %" PFMT64d " (0x%" PFMT64x ")",
				la->name? la->name: "",
				la->value,
				la->value);
			char *pad2 = r_str_pad (NULL, 0, '-', totalpad - padsz);
			char *pad = r_str_ndup (firstline, padsz + 1);
			if (la->skip) {
				// do nothing here
			} else if (la->value > 0xffff) {
				r_cons_printf (core->cons, "%s`-%s %8s = 0x%016" PFMT64x " @ %d + %d\n", pad? pad: "", pad2, la->name? la->name: "", la->value, la->pos, la->sz);
			} else {
				r_cons_printf (core->cons, "%s`-%s %8s = %4" PFMT64o "o %5" PFMT64d "   0x%02" PFMT64x " @ %d + %d\n", pad? pad: "", pad2, la->name? la->name: "", la->value, la->value, la->value, la->pos, la->sz);
			}
			free (pad);
			free (pad2);
			free (v);
		}
		free (firstline);
	}
beach:
	r_bitmap_free (bm);
	lart_free (lart);
	r_list_free (lnames);
	pj_free (pj);
}

static void cmd_pfb(RCore *core, const char *_input) {
	switch (_input[2]) {
	case ' ':
		pfb (core, r_str_trim_head_ro (_input + 2), PFB_ART);
		break;
	case 'q': // "pfbq"
		pfb (core, r_str_trim_head_ro (_input + 3), PFB_QUI);
		break;
	case 'j': // "pfbj"
		pfb (core, r_str_trim_head_ro (_input + 3), PFB_JSN);
		break;
	case 'c': // "pfbc"
		pfb (core, r_str_trim_head_ro (_input + 3), PFB_COD);
		break;
	case 'd': // "pfbd"
		pfb (core, r_str_trim_head_ro (_input + 3), PFB_DBG);
		break;
	case '?':
		r_cons_cmd_help (core->cons, help_msg_pfb);
		break;
	case 0:
		R_LOG_ERROR ("pfb requires an argument. Check pfb? for help");
		break;
	default:
		r_core_return_invalid_command (core, "pfb", _input[2]);
		break;
	}
}

static void cmd_pfp(RCore *core, const char *_input) {
	switch (_input[2]) {
	case ' ':
		{
			const char *fmt = r_str_trim_head_ro (_input + 2);
			if (R_STR_ISEMPTY (fmt)) {
				r_cons_cmd_help_match (core->cons, help_msg_pf, "pfp", 0, true);
				break;
			}
			char *s = r_str_printfmt (fmt, r_config_get_i (core->config, "asm.bits"), '*');
			if (!s) {
				R_LOG_ERROR ("Cannot map printf format string to pf");
				break;
			}
			r_cons_println (core->cons, s);
			free (s);
		}
		break;
	case '?':
	case 0:
		r_cons_cmd_help_match (core->cons, help_msg_pf, "pfp", 0, true);
		break;
	default:
		r_core_return_invalid_command (core, "pfp", _input[2]);
		break;
	}
}

static bool is_pfo_file(const char *fn) {
	if (*fn != '.') {
		if (r_str_endswith (fn, ".r2")) {
			return true;
		}
		if (r_str_endswith (fn, ".h")) {
			return true;
		}
	}
	return false;
}
static void cmd_print_format(RCore *core, const char *_input, const ut8 *block, int len) {
	char *input = NULL;
	int mode = R_PRINT_MUSTSEE;
	if (_input[1] == '2') {
		// "pf2"
		_input++;
	}
	switch (_input[1]) {
	case '*': // "pf*"
		_input++;
		mode = R_PRINT_SEEFLAGS;
		break;
	case 'q': // "pfq"
		_input++;
		mode = R_PRINT_QUIET | R_PRINT_MUSTSEE;
		break;
	case 'd': // "pfd"
		_input++;
		mode = R_PRINT_DOT;
		break;
	case 'j': // "pfj"
		_input++;
		mode = R_PRINT_JSON;
		break;
	case 'v': // "pfv"
		_input++;
		mode = R_PRINT_VALUE | R_PRINT_MUSTSEE;
		break;
	case 'c': // "pfc"
		_input++;
		mode = R_PRINT_STRUCT;
		break;
	case 's': // "pfs"
		{
			const char *val = NULL;
			_input += 2;
			if (*_input == '.') {
				_input++;
				val = sdb_get (core->print->formats, _input, NULL);
				if (val) {
					r_cons_printf (core->cons, "%d\n", r_print_format_struct_size (core->print, val, mode, 0));
				} else {
					R_LOG_WARN ("Struct %s not defined", _input);
					r_cons_cmd_help_match (core->cons, help_msg_pf, "pfs", 0, true);
				}
			} else if (*_input == ' ') {
			while (*_input == ' ' && *_input != '\0') {
					_input++;
				}
				if (*_input) {
					r_cons_printf (core->cons, "%d\n", r_print_format_struct_size (core->print, _input, mode, 0));
				} else {
					R_LOG_WARN ("Struct %s not defined", _input);
					r_cons_cmd_help_match (core->cons, help_msg_pf, "pfs", 0, true);
				}
			} else {
				r_cons_cmd_help_match (core->cons, help_msg_pf, "pfs", 0, true);
			}
			return;
		}
	case '?': // "pf?"
		_input += 2;
		if (*_input) {
			if (*_input == '?') {
				_input++;
				if (_input && *_input == '?') {
					_input++;
					if (_input && *_input == '?') {
						print_format_help_help_help_help (core);
					} else {
						r_cons_cmd_help (core->cons, help_detail2_pf);
					}
				} else {
					r_cons_cmd_help (core->cons, help_detail_pf);
				}
			} else {
				const char *struct_name = r_str_trim_head_ro (_input);
				const char *val = sdb_const_get (core->print->formats, struct_name, NULL);
				if (val) {
					r_cons_printf (core->cons, "%s\n", val);
				} else {
					R_LOG_ERROR ("Struct %s is not defined", _input);
				}
			}
		} else {
			r_cons_cmd_help (core->cons, help_msg_pf);
		}
		return;
	case 'b': // "pfb"
		cmd_pfb (core, _input);
		return;
	case 'p': // "pfp"
		cmd_pfp (core, _input);
		return;
	case 'o': // "pfo"
		if (_input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pf, "pfo", 0, true);
		} else if (_input[2] == ' ') {
			const char *fname = r_str_trim_head_ro (_input + 3);
			char *tmp = r_str_newf (R_JOIN_2_PATHS (R2_SDB_FORMAT, "%s"), fname);
			char *path = r_str_r2_prefix (tmp);
			if (r_str_endswith (_input, ".h")) {
				char *error_msg = NULL;
				const char *dir = r_config_get (core->config, "dir.types");
				char *out = r_anal_cparse_file (core->anal, path, dir, &error_msg);
				if (out) {
					r_anal_save_parsed_type (core->anal, out);
					r_core_cmd0 (core, ".ts*");
					free (out);
				} else {
					R_LOG_ERROR ("Cannot parse: %s", error_msg);
				}
			} else {
				/// XXX not sure what this code is suposed to be used for
				char *home = r_xdg_datadir ("format");
				if (!r_core_cmd_file (core, home) && !r_core_cmd_file (core, path)) {
					if (!r_core_cmd_file (core, _input + 3)) {
						R_LOG_ERROR ("pfo: cannot open format file at '%s'", path);
					}
				}
				free (home);
			}
			free (path);
			free (tmp);
		} else {
			RList *files;
			RListIter *iter;
			const char *fn;
			char *home = r_xdg_datadir ("format");
			if (home) {
				files = r_sys_dir (home);
				if (files) {
					r_list_sort (files, (RListComparator)strcmp);
					r_list_foreach (files, iter, fn) {
						if (is_pfo_file (fn)) {
							r_cons_println (core->cons, fn);
						}
					}
					r_list_free (files);
				}
				free (home);
			}
			char *path = r_str_r2_prefix (R2_SDB_FORMAT R_SYS_DIR);
			if (path) {
				files = r_sys_dir (path);
				if (files) {
					r_list_sort (files, (RListComparator)strcmp);
					r_list_foreach (files, iter, fn) {
						if (is_pfo_file (fn)) {
							r_cons_println (core->cons, fn);
						}
					}
					r_list_free (files);
				}
				free (path);
			}
		}
		return;
	} // switch

	input = strdup (_input);
	/* syntax aliasing bridge for 'pf foo=xxd' -> 'pf.foo xxd' */
	if (input[1] == ' ') {
		char *eq = strchr (input + 2, '=');
		if (eq) {
			input[1] = '.';
			*eq = ' ';
		}
	}

	bool listFormats = false;
	if (input[1] == '.') {
		listFormats = true;
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pf, "pf.", 0, false);
			return;
		}
	} else if (!strcmp (input, "*") && mode == R_PRINT_SEEFLAGS) {
		listFormats = true;
	}

	core->print->reg = core->dbg->reg;
	core->print->get_register = r_reg_get;
	core->print->get_register_value = r_reg_get_value;

	int o_blocksize = core->blocksize;

	if (listFormats) {
		core->print->num = core->num;
		/* print all stored format */
		if (!input[1] || !input[2]) { // "pf."
			SdbListIter *iter;
			SdbKv *kv;
			SdbList *sdbls = sdb_foreach_list (core->print->formats, true);
			ls_foreach (sdbls, iter, kv) {
				const char *key = sdbkv_key (kv);
				const char *value = sdbkv_value (kv);
				if (!strpbrk (value, "\r\n")) {
					char *name = r_name_check (key)? NULL: r_name_filter_dup (key);
					r_cons_printf (core->cons, "'pf.%s %s\n", name? name: key, value);
					free (name);
				}
			}
			/* delete a format */
		} else if (input[1] && input[2] == '-') { // "pf-"
			if (input[3] == '*') { // "pf-*"
				sdb_free (core->print->formats);
				core->print->formats = sdb_new0 ();
			} else { // "pf-xxx"
				sdb_unset (core->print->formats, input + 3, 0);
			}
		} else {
			char *name = strdup (input + (input[1]? 2: 1));
			char *space = strchr (name, ' ');
			char *eq = strchr (name, '=');
			char *dot = strchr (name, '.');
			if (dot) {
				*dot = 0;
			}
			if (!space && !sdb_const_get (core->print->formats, name, NULL)) {
				R_LOG_ERROR ("Unknown format name '%s'", name);
				goto err_name;
			}
			if (dot) {
				*dot = '.';
			}
			if (space) {
				const char *afterspace = r_str_trim_head_ro (space + 1);
				if (*afterspace == '=' && eq) {
					r_str_cpy (space, afterspace);
					space = NULL;
				}
			}

			if (eq && !dot) {
				*eq = ' ';
				space = eq;
				eq = NULL;
			}

			/* store a new format */
			if (space && (!eq || space < eq)) {
				*space++ = 0;
				if (strchr (name, '.')) {
					R_LOG_ERROR ("Struct or fields name can not contain a dot (%s)", name);
				} else {
					// pf.foo=xxx
					sdb_set (core->print->formats, name, space, 0);
				}
				goto err_name;
			}

			if (!strchr (name, '.') && !sdb_const_get (core->print->formats, name, NULL)) {
				R_LOG_ERROR ("Cannot find '%s' format", name);
				goto err_name;
			}

			char *delim = strchr (name, '.');
			if (delim) {
				int len = delim - name;
				if (len > 0) {
					name[len] = '\0';
				}
			}

			/* Load format from name into fmt to get the size */
			/* Make sure the structure will be printed entirely */
			int bufsize = core->blocksize;
			char *fmt = sdb_get (core->print->formats, name, NULL);
			if (fmt) {
				int struct_size = r_print_format_struct_size (core->print, fmt, mode, 0);
				free (fmt);
				if (struct_size < 0) {
					goto err_name;
				}
				// TODO: what is +10 magic number?
				// Backtracks to commit e5e23c237755cdeb13ba15938c93ada590e453db / issue #2808
				bufsize = R_MAX (bufsize, struct_size + 10);
			}
			ut8 *buf = r_core_readblock (core, bufsize);
			if (!buf) {
				goto err_name;
			}
			/* display a format */
			if (dot) {
				*dot++ = 0;
				eq = strchr (dot, '=');
				if (eq) { // Write mode (pf.field=value)
					*eq++ = 0;
					r_str_trim_tail (name);
					mode = (mode == R_PRINT_SEEFLAGS)? R_PRINT_MUSTSET | R_PRINT_SETCMD: R_PRINT_MUSTSET;
					r_print_format (core->print, core->addr, buf, bufsize, name, mode, eq, dot);
				} else {
					r_print_format (core->print, core->addr, buf, bufsize, name, mode, NULL, dot);
				}
			} else {
				r_print_format (core->print, core->addr, buf, bufsize, name, mode, NULL, NULL);
			}
			free (buf);
err_name:
			free (name);
		}
	} else {
		/* Make sure the structure will be printed entirely */
		ut8 *buf = NULL;
		const char *fmt = r_str_trim_head_ro (input + 1);
		int struct_sz = r_print_format_struct_size (core->print, fmt, mode, 0);
		if (struct_sz < 0) {
			goto err_buf;
		}
		int size = R_MAX (core->blocksize, struct_sz);
		if (size < 1) {
			goto err_buf;
		}
		buf = calloc (1, size);
		if (!buf) {
			goto err_buf;
		}
		r_io_read_at (core->io, core->addr, buf, size);

		char *args = strdup (fmt);
		if (!args) {
			goto err_args;
		}

		/* check if fmt is '\d+ \d+<...>', common mistake due to usage string */
		char *save_ptr = NULL;
		const char *arg1 = r_str_tok_r (args, " ", &save_ptr);
		if (arg1 && r_str_isnumber (arg1)) {
			r_cons_cmd_help_match (core->cons, help_msg_pf, "pf", 0, true);
			goto err_arg1;
		}
		r_print_format (core->print, core->addr, buf, size, fmt, mode, NULL, NULL);
err_arg1:
		free (args);
err_args:
		free (buf);
	err_buf:;
	}
	free (input);
	r_core_block_size (core, o_blocksize);
}

// > pxa
/* In this function, most of the buffers have 4 times
 * the required length. This is because we supports colours,
 * that are 4 chars long. */
#define append_both(x) do { \
		r_strbuf_append (sbytes, (x)); \
		r_strbuf_append (schars, (x)); \
	} while (0)
static void annotated_hexdump(RCore *core, const char *str, int len) {
	if (!str || len < 1) {
		return;
	}
	const int usecolor = r_config_get_i (core->config, "scr.color");
	int nb_cols = r_config_get_i (core->config, "hex.cols");
	core->print->use_comments = r_config_get_i (core->config, "hex.comments");
	int flagsz = r_config_get_i (core->config, "hex.flagsz");
	bool show_section = r_config_get_b (core->config, "hex.section");
	bool show_offset = r_config_get_b (core->config, "hex.addr");
	const ut8 *buf = core->block;
	ut64 addr = core->addr;
	int color_idx = 0;
	RStrBuf *sbytes = r_strbuf_new ("");
	RStrBuf *schars = r_strbuf_new ("");
	ut64 fend = UT64_MAX;
	int i, j, low, max, here, rows;
	bool marks = false, setcolor = true;
	char *colors[10] = { NULL };
	if (usecolor) {
		for (i = 0; i < R_ARRAY_SIZE (colors); i++) {
			colors[i] = r_cons_rainbow_get (core->cons, i, R_ARRAY_SIZE (colors), false);
		}
	}
	const int col = core->print->col;
	RFlagItem *curflag = NULL;
	char **note = NULL;
	ut8 *note_type = NULL;
	bool html = r_config_get_b (core->config, "scr.html");
	int nb_cons_cols;
	bool compact = false;

	if (core->print) {
		compact = core->print->flags & R_PRINT_FLAGS_COMPACT;
	}
	char *format = compact? " %X %X": " %X %X ";

	// Adjust the number of columns
	if (nb_cols < 1) {
		nb_cols = 16;
	}
	nb_cols -= (nb_cols % 2); // nb_cols should be even
	if (nb_cols < 1) {
		goto cleanup;
	}

	nb_cons_cols = 12 + nb_cols * 2 + (nb_cols / 2);
	nb_cons_cols += 17;
	rows = len / nb_cols;

	note = calloc (nb_cols, sizeof (char *));
	if (!note) {
		goto cleanup;
	}
	note_type = calloc (nb_cols, sizeof (ut8));
	if (!note_type) {
		goto cleanup;
	}

	char addrpad[32];
	int addrpadlen = snprintf (addrpad, 0, "%08" PFMT64x, addr) - 8;
	if (addrpadlen > 0) {
		memset (addrpad, ' ', addrpadlen);
		addrpad[addrpadlen] = 0;
		r_strbuf_append (sbytes, addrpad);
	} else {
		*addrpad = 0;
		addrpadlen = 0;
	}
	if (show_offset) {
		r_strbuf_append (sbytes, "- offset -  ");
	}
	for (i = 0; i < nb_cols; i += 2) {
		r_strbuf_appendf (sbytes, format, (i & 0xf), (i + 1) & 0xf);
	}
	if (!compact) {
		// trim last space
		int slen = r_strbuf_length (sbytes);
		if (slen > 0) {
			r_strbuf_slice (sbytes, 0, slen - 1);
		}
	}
	r_strbuf_append (sbytes, "  ");
	for (i = 0; i < nb_cols; i++) {
		r_strbuf_appendf (sbytes, "%0X", i % 17);
	}
	if (usecolor) {
		r_cons_printf (core->cons, "%s%s%s", Color_GREEN, r_strbuf_get (sbytes), Color_RESET);
	} else {
		r_cons_print (core->cons, r_strbuf_get (sbytes));
	}
	r_cons_newline (core->cons);

	// hexdump
	for (i = 0; i < rows; i++) {
		r_strbuf_set (sbytes, "");
		r_strbuf_set (schars, "");
		ut64 ea = addr;
		if (core->print->pava) {
			r_io_p2v (core->io, addr, &ea);
		}
		if (usecolor) {
			r_strbuf_append (sbytes, core->cons->context->pal.addr);
		}
		if (show_section) {
			const char *name = r_core_get_section_name (core, ea);
			r_strbuf_appendf (sbytes, "%20s ", name);
		}
		char addrbuf[64];
		snprintf (addrbuf, sizeof (addrbuf), "0x%08" PFMT64x, ea);
		char *rendered_addr = core_font_render_cfg (core, "scr.font.addr", addrbuf);
		r_strbuf_append (sbytes, rendered_addr? rendered_addr: addrbuf);
		free (rendered_addr);
		if (usecolor) {
			r_strbuf_append (sbytes, Color_RESET);
		}
		r_strbuf_append (sbytes, (col == 1)? " |": "  ");
		bool hadflag = false, colored = false;
		for (j = 0; j < nb_cols; j++) {
			setcolor = true;
			R_FREE (note[j]);
			note_type[j] = 0;

			// TODO: in pava mode we should read addr or ea? // imho ea. but wat about hdrs and such
			RIntervalNode *meta_node = r_meta_get_in (core->anal, ea + j, R_META_TYPE_FORMAT);
			RAnalMetaItem *meta = meta_node? meta_node->data: NULL;
			if (meta && meta->type == R_META_TYPE_FORMAT && meta_node->start == addr + j) {
				print_format_at (core, meta_node->start, meta->str, R_PRINT_MUSTSEE, true);
				if (usecolor) {
					append_both (Color_INVERT);
				}
				hadflag = true;
			}
			// collect comments
			const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, addr + j);
			if (comment) {
				note[j] = r_str_newf (";%s", comment);
				note_type[j] = 1;
				marks = true;
			}
			// collect functions
			RAnalFunction *fcn = r_anal_get_function_at (core->anal, addr + j);
			if (fcn) {
				if (show_section) {
					r_cons_printf (core->cons, "%20s ", "");
				}
				if (usecolor) {
					r_cons_printf (core->cons, "%s/fcn.%s%s\n", Color_YELLOW, fcn->name, Color_RESET);
				} else {
					r_cons_printf (core->cons, "/fcn.%s\n", fcn->name);
				}
			}
			const RVecFlagItemPtr *list = r_flag_get_vec (core->flags, addr + j);
			RFlagItem **iter;
			RFlagItem *fi;
			ut64 flagsize = 0;
			ut64 flagaddr = 0;
			bool found = false;
			const char *flagname = NULL;
			const ut64 at = addr + j;
			if (!list || RVecFlagItemPtr_empty (list)) {
				// get flag fnear and check for size
				RFlagItem *fnear = r_flag_get_at (core->flags, at, true);
				if (fnear) {
					if (fnear->addr <= at) {
						if (fnear->addr + fnear->size >= at) {
							found = true;
						}
					}
					if (found) {
						flagaddr = fnear->addr;
						if (fnear->addr == at) {
							flagname = fnear->name;
						}
						if (!curflag) {
							curflag = fnear;
						}
					}
				}
			} else {
				r_flag_item_vec_foreach (list, iter, fi) {
					flagsize = R_MAX (flagsize, fi->size);
					const char *fi_color = r_flag_item_set_color (core->flags, fi, NULL);
					if (fi_color) {
						curflag = fi;
					}
					if (!flagaddr || fi_color) {
						flagaddr = fi->addr;
						if (fi->addr == at) {
							flagname = fi->name;
						}
						if (!fi_color) {
							curflag = fi;
						}
					}
				}
				if (curflag) {
					found = true;
				}
			}
			// collect flags
			if (found) {
				if (flagsz) {
					flagsize = flagsz;
				}
				if (flagsize) {
					fend = addr + flagsize;
				} else {
					fend = addr + j + flagsize;
				}
				const char *name = flagname? r_name_filter_ro (flagname): NULL;
				if (name) {
					free (note[j]);
					note[j] = r_str_prepend (strdup (name), "/");
					note_type[j] = 2;
				} else {
					free (note[j]);
					note[j] = NULL;
					note_type[j] = 0;
				}
				marks = true;
				color_idx++;
				color_idx %= 10;
				if (show_section) {
					r_cons_printf (core->cons, "%20s ", "");
				}
				if (flagaddr == addr + j) {
					if (usecolor) {
						append_both (Color_INVERT);
					}
					hadflag = true;
				}
			} else {
				// Are we past the current flag?
				if (curflag && addr + j > (curflag->addr + curflag->size)) {
					setcolor = false;
					curflag = NULL;
				}
				// Turn colour off if we're at the end of the current flag
				if (fend == UT64_MAX || fend <= addr + j) {
					setcolor = false;
				}
			}
			here = (i * nb_cols) + j;
			const ut8 ch = here < core->blocksize? buf[here]: core->io->Oxff;
			if (usecolor) {
				const char *flag_color = r_flag_color_at (core->flags, at);
				char *flag_ansi = flag_color? r_cons_pal_parse (core->cons, flag_color, NULL): NULL;
				const char *bytecolor = flag_ansi;
				if (!bytecolor) {
					const RFlagItemMeta *flag_meta = curflag? r_flag_get_meta (core->flags, curflag->id): NULL;
					bytecolor = setcolor && (!flag_meta || !flag_meta->color)
						? colors[color_idx]: r_print_byte_color (core->print, at, ch);
				}
				if (bytecolor) {
					append_both (bytecolor);
				} else if (colored) {
					append_both (Color_RESET);
				}
				colored = bytecolor;
				free (flag_ansi);
			}
			if (core->print->ocur != -1) {
				low = R_MIN (core->print->cur, core->print->ocur);
				max = R_MAX (core->print->cur, core->print->ocur);
			} else {
				low = max = core->print->cur;
			}
			if (core->print->cur_enabled) {
				bool incur = (low == max)? (low == here): (here >= low && here < max);
				if (incur) {
					if (html || !usecolor) {
						append_both ("[");
					} else {
						append_both (Color_INVERT);
					}
				}
			}
			r_strbuf_appendf (sbytes, "%02x", ch & 0xff);
			if (hadflag && usecolor) {
				append_both (Color_INVERT_RESET);
				hadflag = false;
			}
			const char pch = IS_PRINTABLE (ch)? ch: '.';
			r_strbuf_append_n (schars, &pch, 1);
			if (!html && usecolor && core->print->cur_enabled && max == here) {
				append_both (Color_RESET);
				colored = false;
			}
			if (j < (nb_cols - 1) && (j % 2) && !compact) {
				r_strbuf_append_n (sbytes, " ", 1);
			}
			if (fend != UT64_MAX && fend == addr + j + 1) {
				if (usecolor) {
					append_both (Color_RESET);
					colored = false;
				}
				fend = UT64_MAX;
			}
		}
		if (usecolor) {
			append_both (Color_RESET);
		}
		r_strbuf_append (sbytes, (col == 1)? "| ": (col == 2)? " |": "  ");
		if (col == 2) {
			r_strbuf_append (schars, "|");
		}

		if (marks) { // show comments and flags
			int hasline = 0;
			int out_sz = nb_cons_cols + 20;
			char *out = calloc (out_sz, sizeof (char));
			ut8 *out_type = calloc (out_sz, sizeof (ut8));
			if (!out || !out_type) {
				free (out);
				free (out_type);
				goto print_row;
			}
			memset (out, ' ', nb_cons_cols - 1);
			for (j = 0; j < nb_cols; j++) {
				if (note[j]) {
					int off = (j * 3) - (j / 2) + 13;
					int notej_len = strlen (note[j]);
					int sz = R_MIN (notej_len, nb_cons_cols - off);
					if (compact) {
						off -= (j / 2);
					} else {
						if (j % 2) {
							off--;
						}
					}
					memcpy (out + off, note[j], sz);
					if (sz < notej_len) {
						out[off + sz - 2] = '.';
						out[off + sz - 1] = '.';
					}
					memset (out_type + off, note_type[j], sz);
					hasline = (out[off] != ' ');
					R_FREE (note[j]);
					note_type[j] = 0;
				}
			}
			out[out_sz - 1] = 0;
			if (hasline) {
				r_cons_print (core->cons, addrpad);
				char *s = out + 1;
				size_t slen = strlen (s);
				size_t k = 0;
				while (k < slen) {
					ut8 type = out_type[k + 1];
					size_t next = k + 1;
					while (next < slen && out_type[next + 1] == type) {
						next++;
					}
					char tmp = s[next];
					s[next] = 0;
					const char *font = type == 2? "scr.font.flag": type == 1? "scr.font.cmt": NULL;
					char *rendered = font? core_font_render_cfg (core, font, s + k): NULL;
					r_cons_print (core->cons, rendered? rendered: s + k);
					free (rendered);
					s[next] = tmp;
					k = next;
				}
				r_cons_newline (core->cons);
			}
			marks = false;
			free (out);
			free (out_type);
		}
print_row:
		r_cons_print (core->cons, r_strbuf_get (sbytes));
		r_cons_print (core->cons, r_strbuf_get (schars));

		if (core->print->use_comments) {
			for (j = 0; j < nb_cols; j++) {
				char *comment = core->print->get_comments (core->print->user, addr + j);
				if (comment) {
					char *rendered = core_font_render_cfg (core, "scr.font.cmt", comment);
					r_cons_printf (core->cons, " ; %s", rendered? rendered: comment);
					free (rendered);
					free (comment);
				}
			}
		}

		r_cons_newline (core->cons);
		addr += nb_cols;
	}

cleanup:
	if (note) {
		for (i = 0; i < nb_cols; i++) {
			R_FREE (note[i]);
		}
		free (note);
	}
	free (note_type);
	r_strbuf_free (sbytes);
	r_strbuf_free (schars);
	for (i = 0; i < R_ARRAY_SIZE (colors); i++) {
		R_FREE (colors[i]);
	}
}
#undef append_both

R_API void r_core_print_examine(RCore *core, const char *str) {
	char cmd[128];
	ut64 addr = core->addr;
	int size = core->anal->config->bits / 4;
	int count = atoi (str);
	int i, n;
	if (count < 1) {
		count = 1;
	}
	if (count > ST32_MAX / 8) {
		count = ST32_MAX / 8;
	}
	// skip count
	str = r_str_trim_head_digits (str);
	// "px/" alone isn't a full command.
	if (!str[0]) {
		return;
	}
#if 0
	Size letters are b (byte), h (halfword), w (word), g (giant, 8 bytes).
#endif
	switch (str[1]) {
	case 'b': size = 1; break;
	case 'h': size = 2; break;
	case 'd': size = 4; break;
	case 'w': size = 4; break;
	case 'g': size = 8; break;
	}
	const char *p = strchr (str, ' ');
	if (p) {
		addr = r_num_math (core->num, p + 1);
	}
	switch (*str) {
	case '?':
		eprintf (
			"Format is x/[num][format][size]\n"
			"Num specifies the number of format elements to display\n"
			"Format letters are o(octal), x(hex), d(decimal), u(unsigned decimal),\n"
			"  t(binary), f(float), a(address), i(instruction), c(char) and s(string),\n"
			"  T(OSType), A(floating point values in hex).\n"
			"Size letters are b(byte), h(halfword), w(word), g(giant, 8 bytes).\n");
		break;
	case 's': // "x/s"
		r_core_cmdf (core, "psb %d @ 0x%" PFMT64x, count * size, addr);
		break;
	case 'o': // "x/o"
		r_core_cmdf (core, "pxo %d @ 0x%" PFMT64x, count * size, addr);
		break;
	case 'f':
	case 'A': // XXX (float in hex wtf)
		n = 3;
		snprintf (cmd, sizeof (cmd), "pxo %d @ 0x%" PFMT64x, count * size, addr);
		strcpy (cmd, "pf ");
		for (i = 0; i < count && n < sizeof (cmd); i++) {
			cmd[n++] = 'f';
		}
		cmd[n] = 0;
		r_core_cmd0 (core, cmd);
		break;
	case 'w':
		size = 4;
		// fallthrough
	case 'x':
		switch (size) {
		default:
		case 1:
			r_core_cmdf (core, "px %d @ 0x%" PFMT64x, count, addr);
			break;
		case 2:
			r_core_cmdf (core, "px%c %d @ 0x%" PFMT64x, 'h', count * 2, addr);
			break;
		case 4:
			r_core_cmdf (core, "px%c %d @ 0x%" PFMT64x, 'w', count * 4, addr);
			break;
		case 8:
			r_core_cmdf (core, "px%c %d @ 0x%" PFMT64x, 'q', count * 8, addr);
			break;
		}
		break;
	case 'a':
	case 'd':
		r_core_cmdf (core, "pxw %d @ 0x%" PFMT64x, count * size, addr);
		break;
	case 'i':
		r_core_cmdf (core, "pid %d @ 0x%" PFMT64x, count, addr);
		break;
	}
}

struct count_pz_t {
	RSpace *flagspace;
	ut64 addr;
	ut64 size;
	int *ret;
};

static bool count_pzs(RFlagItem *fi, void *u) {
	struct count_pz_t *user = (struct count_pz_t *)u;
	if (fi->space == user->flagspace && fi->size > 0 && user->size > 0
			&& R_INBETWEEN (user->addr, user->addr + user->size - 1,
				fi->addr, fi->addr + fi->size - 1)) {
		(*user->ret)++;
	}
	return true;
}
static bool count_pzf(RFlagItem *fi, void *u) {
	struct count_pz_t *user = (struct count_pz_t *)u;
	if (fi->addr <= user->addr && user->addr < fi->addr + fi->size) {
		(*user->ret)++;
	}
	return true;
}

static int printzoomcallback(void *cbarg, int mode, ut64 addr, ut8 *bufz, ut64 size) {
	RCore *core = (RCore *)cbarg;
	int j, ret = 0;
	struct count_pz_t u;

	switch (mode) {
	case 'a':
		{
			RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, addr, 0);
			int value = 0;
			if (fcn) {
				value = (int)RVecAnalBlockPtr_length (&fcn->bbs);
			}
			return value;
		}
		break;
	case 'A':
		{
			RCoreAnalStats *as = r_core_anal_get_stats (core, addr, addr + size * 2, size);
			int value = 0;
			if (as) {
				int i;
				for (i = 0; i < 1; i++) {
					value += as->block[i].functions;
					value += as->block[i].in_functions;
					value += as->block[i].comments;
					value += as->block[i].symbols;
					value += as->block[i].flags;
					value += as->block[i].strings;
					value += as->block[i].blocks;
					value *= 20;
				}
				r_core_anal_stats_free (as);
			}
			return value;
		}
		break;
	case '0': // "pz0"
		for (j = 0; j < size; j++) {
			if (bufz[j] == 0) {
				ret++;
			}
		}
		break;
	case 'e': // "pze"
		ret = (ut8) (cmd_print_entropy (core, bufz, size) * 255);
		break;
	case 'f': // "pzf"
		u.addr = addr;
		u.ret = &ret;
		r_flag_foreach (core->flags, count_pzf, &u);
		break;
	case 'F': // "pzF"
		for (j = 0; j < size; j++) {
			if (bufz[j] == 0xff) {
				ret++;
			}
		}
		break;
	case 'p': // "pzp"
		for (j = 0; j < size; j++) {
			if (IS_PRINTABLE (bufz[j])) {
				ret++;
			}
		}
		break;
	case 'z': // "pzz" strings (alias for 's', for p= compatibility)
	case 's': // "pzs"
		u.flagspace = r_flag_space_get (core->flags, R_FLAGS_FS_STRINGS);
		u.addr = addr;
		u.size = size;
		u.ret = &ret;
		r_flag_foreach (core->flags, count_pzs, &u);
		break;
	case 'c': // "pzc" calls
	case 'i': // "pzi" invalid instructions
		{
			ut64 off;
			for (off = 0; off < size; ) {
				RAnalOp *op = r_core_anal_op (core, addr + off, R_ARCH_OP_MASK_BASIC);
				if (op) {
					if (mode == 'c') {
						switch (op->type) {
						case R_ANAL_OP_TYPE_RCALL:
						case R_ANAL_OP_TYPE_UCALL:
						case R_ANAL_OP_TYPE_CALL:
							ret++;
							break;
						}
					} else if (mode == 'i') {
						if (op->size < 1 || op->type == R_ANAL_OP_TYPE_ILL || op->type == R_ANAL_OP_TYPE_TRAP) {
							ret++;
						}
					}
					off += (op->size > 0) ? op->size : 1;
					r_anal_op_free (op);
				} else {
					if (mode == 'i') {
						ret++;
					}
					off++;
				}
			}
		}
		break;
	case 'd': // "pzd" unique bytes
		{
			bool seen[256] = { 0 };
			for (j = 0; j < size; j++) {
				seen[bufz[j]] = true;
			}
			for (j = 0; j < 256; j++) {
				if (seen[j]) {
					ret++;
				}
			}
		}
		break;
	case 'm': // "pzm" marks/flags (same as 'f', for p= compatibility)
		for (j = 0; j < size; j++) {
			if (r_flag_get_at (core->flags, addr + j, false)) {
				ret++;
			}
		}
		break;
	case 'h': // "pzh" head
	default:
		ret = *bufz;
	}
	return ret;
}

R_API void r_core_print_cmp(RCore *core, ut64 from, ut64 to) {
	long int delta = 0;
	int col = core->cons->columns > 123;
	ut8 *b = malloc (core->blocksize);
	ut64 addr = core->addr;
	memset (b, 0xff, core->blocksize);
	delta = addr - from;
	r_io_read_at (core->io, to + delta, b, core->blocksize);
	r_print_hexdiff (core->print, core->addr, core->block, to + delta, b, core->blocksize, col);
	free (b);
}

static void cmd_print_pwn(const RCore *core) {
	r_cons_printf (core->cons, "easter egg license has expired\n");
}

static int cmd_print_pxA(RCore *core, int len, const char *input) {
	RConsPrintablePalette *pal = &core->cons->context->pal;
	bool show_offset = true;
	int cols = r_config_get_i (core->config, "hex.cols");
	bool show_color = r_config_get_b (core->config, "scr.color");
	bool onechar = r_config_get_b (core->config, "hex.onechar");
	bool hex_offset = r_config_get_b (core->config, "hex.addr");
	bool bgcolor_in_heap = false;
	bool show_cursor = core->print->cur_enabled;
	char buf[2];
	char *bgcolor, *fgcolor, *text;
	ut64 i, c, oi;
	RAnalOp op;
	ut8 *data;
	int datalen;
	if (*input == 'v') {
		const int rows = core->cons->rows;
		if (cols < 1 || cols > 0xffff || rows < 1) {
			R_LOG_ERROR ("Invalid length");
			return 0;
		}
		st64 dl = (st64)cols * 8 * rows;
		if (dl < 1 || dl > ST32_MAX) {
			R_LOG_ERROR ("Invalid length");
			return 0;
		}
		datalen = (int)dl;
		data = malloc (datalen);
		if (!data) {
			R_LOG_ERROR ("Cannot allocate %d byte(s)", datalen);
			return 0;
		}
		r_io_read_at (core->io, core->addr, data, datalen);
		len = datalen;
	} else {
		data = core->block;
		datalen = core->blocksize;
	}
	if (len < 1) {
		len = datalen;
	}
	if (len < 0 || len > datalen) {
		R_LOG_ERROR ("Invalid length");
		return 0;
	}
	if (onechar) {
		cols *= 4;
	} else {
		cols *= 2;
	}
	RCons *cons = core->cons;
	if (show_offset) {
		char offstr[128];
		snprintf (offstr, sizeof (offstr), "0x%08" PFMT64x "  ", core->addr);
		if (strlen (offstr) > 12) {
			cols -= ((strlen (offstr) - 12) * 2);
		}
	}
	for (oi = i = c = 0; i < len; c++) {
		if (i && (cols != 0) && ! (c % cols)) {
			show_offset = true;
			r_cons_printf (core->cons, "  %" PFMT64u "\n", i - oi);
			oi = i;
		}
		if (show_offset && hex_offset) {
			r_cons_printf (core->cons, "0x%08" PFMT64x "  ", core->addr + i);
			show_offset = false;
		}
		if (bgcolor_in_heap) {
			free (bgcolor);
			bgcolor_in_heap = false;
		}
		bgcolor = Color_BGBLACK;
		fgcolor = Color_WHITE;
		text = NULL;
		if (r_anal_op (core->anal, &op, core->addr + i, data + i, len - i, R_ARCH_OP_MASK_BASIC) <= 0) {
			op.type = 0;
			bgcolor = Color_BGRED;
			op.size = 1;
		}
		switch (op.type) {
		case R_ANAL_OP_TYPE_LEA:
		case R_ANAL_OP_TYPE_MOV:
		case R_ANAL_OP_TYPE_CAST:
		case R_ANAL_OP_TYPE_LENGTH:
		case R_ANAL_OP_TYPE_CMOV:
			text = "mv";
			bgcolor = pal->mov;
			fgcolor = Color_YELLOW;
			break;
		case R_ANAL_OP_TYPE_PUSH:
		case R_ANAL_OP_TYPE_UPUSH:
		case R_ANAL_OP_TYPE_RPUSH:
			bgcolor = pal->push;
			fgcolor = Color_WHITE;
			text = "->";
			break;
		case R_ANAL_OP_TYPE_IO:
			bgcolor = pal->swi;
			fgcolor = Color_WHITE;
			text = "io";
			break;
		case R_ANAL_OP_TYPE_TRAP:
		case R_ANAL_OP_TYPE_SWI:
		case R_ANAL_OP_TYPE_NEW:
			// bgcolor = Color_BGRED;
			bgcolor = pal->trap; // r_cons_swap_ground (pal->trap);
			fgcolor = Color_WHITE;
			text = "$$";
			break;
		case R_ANAL_OP_TYPE_POP:
			text = "<-";
			bgcolor = r_cons_swap_ground (pal->pop);
			bgcolor_in_heap = true;
			fgcolor = Color_WHITE;
			break;
		case R_ANAL_OP_TYPE_NOP:
			fgcolor = Color_WHITE;
			bgcolor = r_cons_swap_ground (pal->nop);
			bgcolor_in_heap = true;
			text = "..";
			break;
		case R_ANAL_OP_TYPE_MUL:
			fgcolor = Color_BLACK;
			bgcolor = r_cons_swap_ground (pal->math);
			bgcolor_in_heap = true;
			text = "_*";
			break;
		case R_ANAL_OP_TYPE_DIV:
			bgcolor = r_cons_swap_ground (pal->math);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "_/";
			break;
		case R_ANAL_OP_TYPE_AND:
			bgcolor = r_cons_swap_ground (pal->bin);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "_&";
			break;
		case R_ANAL_OP_TYPE_XOR:
			bgcolor = r_cons_swap_ground (pal->bin);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "_^";
			break;
		case R_ANAL_OP_TYPE_OR:
			bgcolor = r_cons_swap_ground (pal->bin);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "_|";
			break;
		case R_ANAL_OP_TYPE_SHR:
			bgcolor = r_cons_swap_ground (pal->bin);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = ">>";
			break;
		case R_ANAL_OP_TYPE_SHL:
			bgcolor = r_cons_swap_ground (pal->bin);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "<<";
			break;
		case R_ANAL_OP_TYPE_SUB:
			bgcolor = r_cons_swap_ground (pal->math);
			bgcolor_in_heap = true;
			fgcolor = Color_WHITE;
			text = "--";
			break;
		case R_ANAL_OP_TYPE_ADD:
			bgcolor = r_cons_swap_ground (pal->math);
			bgcolor_in_heap = true;
			fgcolor = Color_WHITE;
			text = "++";
			break;
		case R_ANAL_OP_TYPE_JMP:
		case R_ANAL_OP_TYPE_UJMP:
		case R_ANAL_OP_TYPE_IJMP:
		case R_ANAL_OP_TYPE_RJMP:
		case R_ANAL_OP_TYPE_IRJMP:
		case R_ANAL_OP_TYPE_MJMP:
			bgcolor = r_cons_swap_ground (pal->jmp);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "_J";
			break;
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_UCJMP:
			bgcolor = r_cons_swap_ground (pal->cjmp);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "cJ";
			break;
		case R_ANAL_OP_TYPE_CALL:
		case R_ANAL_OP_TYPE_UCALL:
		case R_ANAL_OP_TYPE_ICALL:
		case R_ANAL_OP_TYPE_RCALL:
		case R_ANAL_OP_TYPE_IRCALL:
		case R_ANAL_OP_TYPE_UCCALL:
			bgcolor = r_cons_swap_ground (pal->call);
			bgcolor_in_heap = true;
			fgcolor = Color_WHITE;
			text = "_C";
			break;
		case R_ANAL_OP_TYPE_ACMP:
		case R_ANAL_OP_TYPE_CMP:
			bgcolor = r_cons_swap_ground (pal->cmp);
			bgcolor_in_heap = true;
			fgcolor = Color_BLACK;
			text = "==";
			break;
		case R_ANAL_OP_TYPE_RET:
			bgcolor = r_cons_swap_ground (pal->ret);
			bgcolor_in_heap = true;
			fgcolor = Color_WHITE;
			text = "_R";
			break;
		case -1:
		case R_ANAL_OP_TYPE_ILL:
		case R_ANAL_OP_TYPE_UNK:
			bgcolor = r_cons_swap_ground (pal->invalid);
			bgcolor_in_heap = true;
			fgcolor = Color_WHITE;
			text = "XX";
			break;
#if 0
		default:
			color = Color_BGCYAN;
			fgcolor = Color_BLACK;
			break;
#endif
		}
		int opsz = R_MAX (op.size, 1);
		if (show_cursor) {
			if (core->print->cur >= i && core->print->cur < i + opsz) {
				r_cons_invert (cons, 1, 1);
			}
		}
		if (onechar) {
			if (text) {
				if (text[0] == '_' || text[0] == '.') {
					buf[0] = text[1];
				} else {
					buf[0] = text[0];
				}
			} else {
				buf[0] = '.';
			}
			buf[1] = 0;
			text = buf;
		}
		if (show_color) {
			if (!text) {
				text = "  ";
			}
			r_cons_printf (core->cons, "%s%s%s\x1b[0m", bgcolor, fgcolor, text);
		} else {
			if (text) {
				r_cons_print (core->cons, text);
			} else {
				r_cons_print (core->cons, "  ");
			}
		}
		if (show_cursor) {
			if (core->print->cur >= i && core->print->cur < i + opsz) {
				r_cons_invert (cons, 0, 1);
			}
		}
		i += opsz;
		r_anal_op_fini (&op);
	}
	r_cons_printf (core->cons, "  %" PFMT64d "\n", i - oi);
	if (bgcolor_in_heap) {
		free (bgcolor);
	}
	if (data != core->block) {
		free (data);
	}

	return true;
}

static void print_encrypted_block(RCore *core, const char *algo, const char *key, int direction, const char *iv) {
	int keylen = 0;
	ut8 *binkey = NULL;
	if (!strncmp (key, "s:", 2)) {
		binkey = (ut8 *)strdup (key + 2);
		keylen = strlen (key + 2);
	} else {
		binkey = (ut8 *)strdup (key);
		keylen = r_hex_str2bin (key, binkey);
	}
	if (!binkey) {
		return;
	}
	if (keylen < 1) {
		const char *mode = (direction == R_MUTA_OP_ENCRYPT)? "Encryption": "Decryption";
		R_LOG_ERROR ("%s key not defined", mode);
		free (binkey);
		return;
	}
	if (!r_muta_algo_supports (core->muta, algo, R_MUTA_TYPE_CRYPTO)) {
		R_LOG_ERROR ("Unknown %s algorithm '%s'", ((direction == R_MUTA_OP_ENCRYPT)? "encryption": "decryption"), algo);
		free (binkey);
		return;
	}
	RMutaSession *cj = r_muta_use (core->muta, algo);
	ut8 *biniv = NULL;
	if (r_muta_session_set_key (cj, binkey, keylen, 0, direction)) {
		if (iv) {
			size_t ivsize = strlen (iv) + 1;
			biniv = malloc (ivsize);
			if (!biniv) {
				goto beach;
			}
			int ivlen = r_hex_str2bin (iv, biniv);
			if (ivlen < 1) {
				ivlen = ivsize - 1;
				memcpy (biniv, iv, ivsize);
			}
			if (!r_muta_session_set_iv (cj, biniv, ivlen)) {
				R_LOG_ERROR ("Invalid IV");
				goto beach;
			}
		}
		r_muta_session_update (cj, (const ut8 *)core->block, core->blocksize);

		int result_size = 0;
		ut8 *result = r_muta_session_get_output (cj, &result_size);
		if (result) {
			print_bytes (core, result, result_size, "%02x", 0);
			free (result);
		}
	}
beach:
	r_muta_session_free (cj);
	free (biniv);
	free (binkey);
}

static void cmd_print_op(RCore *core, const char *input) {
	ut8 *buf = NULL;
	if (!input[0]) {
		return;
	}
	switch (input[1]) {
	case 'a':
	case 's':
	case 'A':
	case 'x':
	case 'r':
	case 'l':
	case 'm':
	case 'd':
	case 'o':
	case '2':
	case '4':
		if (input[2]) { // parse val from arg
			buf = r_core_transform_op (core, input + 3, input[1]);
		} else { // use clipboard instead of val
			buf = r_core_transform_op (core, NULL, input[1]);
		}
		break;
	case 'n':
		buf = r_core_transform_op (core, "ff", 'x');
		break;
	case 'k':
		if (input[2] == 'e') { // "poke"
			R_LOG_ERROR ("Missing plugin. Run: r2pm -ci r2poke");
		} else {
			r_cons_cmd_help (core->cons, help_msg_po);
		}
		break;
	case 'S': // "poS"
		{
			char *cmd = strdup (input);
			RList *args = r_str_split_list (cmd, " ", 0);
			char *algo = NULL;
			ut8 *binkey = NULL;
			RMutaSession *cj = NULL;
			if (args) {
				algo = r_list_get_n (args, 1);
			}
		if (!args || !algo) {
				char *s = r_muta_list (core->muta, R_MUTA_TYPE_SIGN, 0);
				r_cons_print (core->cons, s);
				free (s);
				r_cons_cmd_help_match (core->cons, help_msg_po, "poS", 0, true);
				goto beach;
			}
			if (!r_muta_algo_supports (core->muta, algo, R_MUTA_TYPE_SIGN)) {
				R_LOG_ERROR ("Unsupported signature algorithm: %s", algo);
				goto beach;
			}
			char *key = r_list_get_n (args, 2);
			if (!key) {
				R_LOG_ERROR ("Private key not defined");
				goto beach;
			}
			cj = r_muta_use (core->muta, algo);
			binkey = (ut8 *)strdup (key);
			int keylen = r_hex_str2bin (key, binkey);
			if (!keylen) {
				R_LOG_ERROR ("Invalid key");
				goto beach;
			}
			if (!r_muta_session_set_key (cj, binkey, keylen, 0, R_MUTA_OP_ENCRYPT)) {
				goto beach;
			}
			r_muta_session_update (cj, (const ut8 *)core->block, core->blocksize);

			int result_size = 0;
			ut8 *result = r_muta_session_get_output (cj, &result_size);
			if (result) {
				print_bytes (core, result, result_size, "%02x", 0);
				free (result);
			}
beach:
			r_muta_session_free (cj);
			free (binkey);
			r_list_free (args);
			free (cmd);
			break;
		}
	case 'D': // "poD"
	case 'E': // "poE"
		{
			int direction = (input[1] == 'E')? R_MUTA_OP_ENCRYPT: R_MUTA_OP_DECRYPT;
			char *cmd = strdup (input);
			RList *args = r_str_split_list (cmd, " ", 0);
			char *algo = NULL;
			if (args) {
				algo = r_list_get_n (args, 1);
			}
		if (!args || !algo) {
				char *s = r_muta_list (core->muta, R_MUTA_TYPE_CRYPTO, 0);
				r_cons_print (core->cons, s);
				free (s);
				r_cons_cmd_help_match (core->cons, help_msg_po, "po", input[1], true);
				r_list_free (args);
				free (cmd);
				break;
			}
			char *key = r_list_get_n (args, 2);
			if (!key) {
				const char *mode = (direction == R_MUTA_OP_ENCRYPT)? "Encryption": "Decryption";
				R_LOG_ERROR ("%s key not defined", mode);
				r_list_free (args);
				free (cmd);
				break;
			}
			char *iv = r_list_get_n (args, 3);
			print_encrypted_block (core, algo, key, direction, iv);
			r_list_free (args);
			free (cmd);
			break;
		}
	case '\0':
	case '?':
	default:
		r_cons_cmd_help (core->cons, help_msg_po);
		break;
	}
	if (buf) {
		r_print_hexdump (core->print, core->addr, buf, core->blocksize, 16, 1, 1);
		free (buf);
	}
}

static void printraw(RCore *core, int len, int mode) {
	ut8 *buf = r_core_readblock (core, len);
	if (!buf) {
		return;
	}
	r_print_raw (core->print, core->addr, buf, len, mode);
	free (buf);
}

static void _handle_call(RCore *core, char *line, char **str) {
	if (core->rasm && core->rasm->config && !strcmp (core->rasm->config->arch, "x86")) {
		*str = strstr (line, "call ");
		if (!*str) {
			if (strstr (line, "[reloc.")) {
				*str = strstr (line, "jmp ");
				char *bra = strchr (line, ']');
				if (bra) {
					*bra = 0;
				}
			}
		}
	} else if (core->rasm && core->rasm->config && !strcmp (core->rasm->config->arch, "arm")) {
		*str = strstr (line, " b ");
		if (*str && strstr (*str, " 0x")) {
			/*
			 * avoid treating branches to
			 * non-symbols as calls
			 */
			*str = NULL;
		}
		if (!*str) {
			*str = strstr (line, "bl ");
		}
		if (!*str) {
			*str = strstr (line, "bx ");
		}
	}
}

static char *strpfx(char *line) {
	static const char *prefixes[] = {
		" reloc.", " fn.", " obj.", " str.",
		" imp.", " fcn.", " hit.", " sub.", NULL
	};
	int i;
	for (i = 0; prefixes[i]; i++) {
		char *str = strstr (line, prefixes[i]);
		if (str) {
			return str;
		}
	}
	return NULL;
}
// TODO: this is just a PoC, the disasm loop should be rewritten
// TODO: this is based on string matching, it should be written upon RAnalOp to know
// when we have a call and such
static void disasm_strings(RCore *core, const char *input, RAnalFunction *fcn) {
	const char *linecolor = NULL;
	char *ox, *qo, *string = NULL;
	char *line, *s, *string2 = NULL;
	char *switchcmp = NULL;
	int i, count;
	int use_color = r_config_get_i (core->config, "scr.color");
	bool show_comments = r_config_get_b (core->config, "asm.comments");
	bool show_offset = r_config_get_b (core->config, "asm.addr");
	bool orig_show_offset = show_offset;
	int asm_tabs = r_config_get_i (core->config, "asm.tabs");
	bool scr_html = r_config_get_b (core->config, "scr.html");
	bool asm_bytes = r_config_get_b (core->config, "asm.bytes");
	bool asm_dwarf = r_config_get_b (core->config, "asm.dwarf");
	bool asm_flags = r_config_get_b (core->config, "asm.flags");
	bool asm_cmt_right = r_config_get_b (core->config, "asm.cmt.right");
	bool asm_emu = r_config_get_b (core->config, "asm.emu");
	bool emu_str = r_config_get_b (core->config, "emu.str");
	r_config_set_i (core->config, "emu.str", true);
	RConsPrintablePalette *pal = &core->cons->context->pal;
	// force defaults
	r_config_set_i (core->config, "scr.color", COLOR_MODE_DISABLED);
	r_config_set_b (core->config, "asm.dwarf", true);
	r_config_set_i (core->config, "asm.tabs", 0);
	r_config_set_b (core->config, "asm.bytes", false);
	r_config_set_b (core->config, "scr.html", false);
	r_config_set_b (core->config, "asm.cmt.right", true);
	r_config_set_b (core->config, "asm.addr", true);

	if (strchr (input, 'q')) { // "pdsfq"
		show_offset = false;
	}
	PJ *pj = NULL;
	if (strchr (input + 2, 'j')) { // "pdsfj"
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	bool pdsfs = false;
	if (strchr (input + 2, 's')) { // "pdsfs"
		pdsfs = true;
	}

	r_cons_push (core->cons);
	line = NULL;
	s = NULL;
	if (r_str_startswith (input, "dsb")) {
		RAnalBlock *bb = r_anal_bb_from_offset (core->anal, core->addr);
		if (bb) {
			line = s = r_core_cmd_strf (core, "pD %" PFMT64u " @ 0x%08" PFMT64x, bb->size, bb->addr);
		}
	} else if (!strncmp (input, "dsf", 3) || !strncmp (input, "dsr", 3)) {
		RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_NULL);
		if (fcn) {
			line = s = r_core_cmd_str (core, "pdr");
		} else {
			R_LOG_ERROR ("Cannot find function");
			r_config_set_i (core->config, "scr.color", use_color);
			r_config_set_i (core->config, "asm.cmt.right", asm_cmt_right);
			r_cons_pop (core->cons);
			goto restore_conf;
		}
	} else if (r_str_startswith (input, "ds ")) {
		line = s = r_core_cmd_strf (core, "pD %s", input + 3);
	} else {
		line = s = r_core_cmd_str (core, "pd");
	}
	r_cons_pop (core->cons);

	r_config_set_b (core->config, "scr.html", scr_html);
	r_config_set_i (core->config, "scr.color", use_color);
	r_config_set_i (core->config, "asm.cmt.right", asm_cmt_right);
	count = r_str_split (s, '\n');
	if (R_STR_ISEMPTY (line) || count < 1) {
		//	R_FREE (s);
		goto restore_conf;
	}
	ut64 addr = UT64_MAX;
	ut64 oaddr = UT64_MAX;
	// r_core_cmd0 (core, "afs"); // TODO include function name
	for (i = 0; i < count; i++) {
		addr = UT64_MAX;
		char *str;
		if (strstr (line, "XREF from")) {
			line += strlen (line) + 1;
			continue;
		}
		ox = strstr (line, "0x");
		qo = strchr (line, '\"');
		R_FREE (string);
		if (ox && ox < line + 20) {
			addr = r_num_get (NULL, ox);
			oaddr = addr;
		}
		if (qo) {
			char *qoe = strrchr (qo + 1, '"');
			if (qoe) {
				int raw_len = qoe - qo - 1;
				int actual_len = 0;
				char *ptr = qo + 1;
				for (; ptr < qoe; ptr++) {
					if (*ptr == '\\' && ptr + 1 < qoe) {
						int i, body_len;
						switch (*(ptr + 1)) {
						case 'x':
							body_len = 3;
							break;
						case 'u':
							body_len = 5;
							break;
						case 'U':
							body_len = 9;
							break;
						default:
							body_len = 1;
						}
						for (i = 0; i < body_len && ptr < qoe; i++) {
							ptr++;
						}
					}
					actual_len++;
				}
				if (actual_len > 2) {
					string = r_str_ndup (qo, raw_len + 2);
				}
				linecolor = R_CONS_COLOR (comment);
			}
		}
		ox = strstr (line, "; 0x");
		if (!ox) {
			ox = strstr (line, "@ 0x");
		}
		if (ox) {
			char *qoe = strchr (ox + 3, ' ');
			if (!qoe) {
				qoe = strchr (ox + 3, '\x1b');
			}
			int len = qoe? qoe - ox: strlen (ox + 3);
			string2 = r_str_ndup (ox + 2, len - 1);
			if (r_num_get (NULL, string2) < 0x100) {
				R_FREE (string2);
			}
		}
		if (asm_flags && pj == NULL && !pdsfs) {
			str = strstr (line, ";-- ");
			if (str) {
				if (!r_str_startswith (str + 4, "case")) {
					r_cons_printf (core->cons, "%s\n", str);
				}
			}
		}
		// eprintf ("--> (%s)\n", line);
		if (pdsfs) {
			str = strstr (line, " str.");
		} else {
#define USE_PREFIXES 1
#if USE_PREFIXES
			str = strpfx (line);
#else
			if (strchr (line, ';')) {
				const char *dot = r_str_rchr (line, NULL, '.');
				if (dot) {
					const char *o = r_str_rchr (line, dot, ' ');
					if (o) {
						str = (char *)o;
					} else {
						R_LOG_WARN ("missing summary reference: %s", dot);
					}
				}
			}
#endif
		}
		if (str) {
			char *atsign = strchr (str, '@');
			if (atsign) {
				*atsign = 0;
			}
			char *qoe = strchr (str + 1, '\x1b');
			if (!qoe) {
				qoe = strchr (str + 1, ';');
				if (!qoe) {
					qoe = strchr (str + 1, ' ');
				}
			}
			if (qoe) {
				free (string2);
				string2 = r_str_ndup (str + 1, qoe - str - 1);
			} else {
				free (string2);
				string2 = strdup (str + 1);
			}
			if (string2) {
				R_FREE (string);
				string = string2;
				string2 = NULL;
			}
		}
		R_FREE (string2);
		if (pdsfs) {
			str = NULL;
		} else {
			_handle_call (core, line, &str);
			if (!str) {
				str = strstr (line, "sym.");
				if (!str) {
					str = strstr (line, "reloc.");
					if (!str) {
						str = strstr (line, "fcn.");
					}
				}
			}
		}
		if (str) {
			char *qoe = strchr (str, ';');
			if (qoe) {
				str = r_str_ndup (str, qoe - str);
			} else {
				str = strdup (str);
			}
		}
		if (str) {
			string2 = strdup (str);
			linecolor = R_CONS_COLOR (call);
		}
		if (!string && string2) {
			string = string2;
			string2 = NULL;
		}
		if (strstr (line, "XREF")) {
			addr = UT64_MAX;
		}
		if (addr == UT64_MAX) {
			addr = oaddr;
			oaddr = UT64_MAX;
		}
		if (addr != UT64_MAX) {
			const char *str = NULL;
			if (show_comments && !pdsfs) {
				char *comment = r_core_anal_get_comments (core, addr);
				if (R_STR_ISNOTEMPTY (comment)) {
					if (!switchcmp || strcmp (comment, switchcmp)) {
						if (pj) {
							pj_o (pj);
							pj_kn (pj, "addr", addr);
							pj_ks (pj, "comment", comment);
							pj_end (pj);
						} else {
							if (show_offset) {
								r_cons_printf (core->cons, "%s0x%08" PFMT64x " ", use_color? pal->addr: "", addr);
							}
							r_cons_printf (core->cons, "%s%s\n", use_color? pal->comment: "", comment);
						}
					}
					if (r_str_startswith (comment, "switch table")) {
						free (switchcmp);
						switchcmp = strdup (comment);
					}
					R_FREE (comment);
				}
			}

			if (fcn && !pj) {
				bool label = false;
				/* show labels, basic blocks and (conditional) branches */
				RAnalBlock *bb;
				RAnalBlock **iter;
				R_VEC_FOREACH (&fcn->bbs, iter) {
					bb = *iter;
					if (addr == bb->jump) {
						if (show_offset) {
							r_cons_printf (core->cons, "%s0x%08" PFMT64x ":\n", use_color? Color_YELLOW: "", addr);
						}
						label = true;
						break;
					}
				}
				if (!label && strstr (line, "->")) {
					r_cons_printf (core->cons, "%s0x%08" PFMT64x ":\n", use_color? Color_YELLOW: "", addr);
				}
				if (strstr (line, "=<")) {
					R_VEC_FOREACH (&fcn->bbs, iter) {
						bb = *iter;
						if (addr >= bb->addr && addr < bb->addr + bb->size) {
							const char *op;
							if (use_color) {
								op = (bb->fail == UT64_MAX)? Color_GREEN "jmp": "cjmp";
							} else {
								op = (bb->fail == UT64_MAX)? "jmp": "cjmp";
							}
							if (show_offset) {
								r_cons_printf (core->cons, "%s0x%08" PFMT64x " " Color_RESET, use_color? pal->addr: "", addr);
							}
							r_cons_printf (core->cons, "%s 0x%08" PFMT64x "%s\n", op, bb->jump, use_color? Color_RESET: "");
							break;
						}
					}
				}
			}
			if (R_STR_ISNOTEMPTY (string)) {
				if (r_str_startswith (string, "0x")) {
					str = string;
				}
				if (string2 && r_str_startswith (string2, "0x")) {
					str = string2;
				}
				ut64 ptr = r_num_math (NULL, str);
				RFlagItem *flag = NULL;
				if (str) {
					flag = r_core_flag_get_by_spaces (core->flags, false, ptr);
				}
				if (!flag) {
					if (r_str_startswith (string, "0x")) {
						R_FREE (string);
					}
					if (string2 && r_str_startswith (string2, "0x")) {
						R_FREE (string2);
					}
				}
				if (addr != UT64_MAX && addr != UT32_MAX) {
					r_str_trim (string);
					if (string2) {
						r_str_trim (string2);
					}
					if (pdsfs) {
						RFlagItem *strflag = NULL;
						if (r_str_startswith (string, "str.")) {
							// AT&T syntax appends operands: "str.foo, %rdi"
							char *name = r_str_ndup (string, strcspn (string, ", "));
							strflag = r_flag_get (core->flags, name);
							free (name);
						}
						if (strflag) {
							char *ns = r_core_cmd_str_at (core, strflag->addr, "psj~{string}");
							r_str_trim (ns);
							ns = r_str_replace_all (ns, "\n", "\\n");
							ns = r_str_replace_all (ns, "\r", "\\r");
							ns = r_str_replace_all (ns, "\t", "\\t");
							free (string);
							string = ns;
						}
					}
					// eprintf ("---> %s\n", string);
					if (pj) {
						pj_o (pj);
						pj_kn (pj, "addr", addr);
						if (flag) {
							pj_ks (pj, "name", flag->name);
						}
						if (R_STR_ISNOTEMPTY (string)) {
							pj_ks (pj, "text", string);
						}
						pj_end (pj);
					} else if (use_color) {
						if (show_offset) {
							r_cons_printf (core->cons, "%s0x%08" PFMT64x " " Color_RESET, use_color? pal->addr: "", addr);
						}
						if (string2 && strstr (string2, string)) {
							R_FREE (string2);
						}
						r_cons_printf (core->cons, "%s%s%s%s%s%s%s\n", r_str_get (linecolor), r_str_get (string2), string2? " ": "", string, flag? " ": "", flag? flag->name: "", Color_RESET);
					} else {
						if (show_offset) {
							r_cons_printf (core->cons, "0x%08" PFMT64x " ", addr);
						}
						if (string2 && strstr (string2, string)) {
							R_FREE (string2);
						}
						r_cons_printf (core->cons, "%s%s%s%s%s\n", r_str_get (string2), string2? " ": "", string, flag? " ": "", flag? flag->name: "");
					}
				}
			}
		}
		free (str);
		line += strlen (line) + 1;
	}
	// r_cons_printf (core->cons, "%s", s);
restore_conf:
	R_FREE (string2);
	R_FREE (string);
	R_FREE (s);
	R_FREE (switchcmp);
	r_config_set_b (core->config, "asm.addr", orig_show_offset);
	r_config_set_b (core->config, "asm.dwarf", asm_dwarf);
	r_config_set_b (core->config, "asm.bytes", asm_bytes);
	r_config_set_i (core->config, "asm.tabs", asm_tabs);
	r_config_set_b (core->config, "scr.html", scr_html);
	r_config_set_b (core->config, "asm.emu", asm_emu);
	r_config_set_b (core->config, "emu.str", emu_str);
	if (pj) {
		pj_end (pj);
		char *s = pj_drain (pj);
		r_cons_println (core->cons, s);
		free (s);
	}
}

// Compute hash incrementally in chunks for large data sizes using RMuta API
static char *cmd_print_hash_incremental(RCore *core, const char *algo, ut64 addr, ut64 len) {
	if (R_STR_ISEMPTY (algo)) {
		return NULL;
	}
	RMutaPlugin *h = r_muta_find (core->muta, algo);
	if (!h || h->type != R_MUTA_TYPE_HASH) {
		R_LOG_ERROR ("Unknown hash '%s', use Lh to list the hash plugins", algo);
		return NULL;
	}
	// One-shot plugins share the update and end callback and emit a digest on every call
	if (!h->update || !h->end || h->update == h->end) {
		return NULL;
	}
	RMutaSession *ms = r_muta_use (core->muta, algo);
	if (!ms) {
		return NULL;
	}
	ut64 chunksize = core->blocksize;
	ut8 *buf = malloc (chunksize);
	if (!buf) {
		r_muta_session_free (ms);
		return NULL;
	}
	ut64 remaining = len;
	ut64 off = addr;
	r_cons_break_push (core->cons, NULL, NULL);
	while (remaining > 0 && !r_cons_is_breaked (core->cons)) {
		ut64 toread = R_MIN (remaining, chunksize);
		r_io_read_at (core->io, off, buf, toread);
		r_muta_session_update (ms, buf, toread);
		remaining -= toread;
		off += toread;
	}
	r_cons_break_pop (core->cons);
	if (remaining > 0) {
		free (buf);
		r_muta_session_free (ms);
		return NULL;
	}
	free (buf);
	r_muta_session_end (ms, NULL, 0);
	int outlen = 0;
	ut8 *output = r_muta_session_get_output (ms, &outlen);
	char *result = (output && outlen > 0)? r_hex_bin2strdup (output, outlen): NULL;
	free (output);
	r_muta_session_free (ms);
	return result;
}

static bool cmd_print_ph(RCore *core, const char *input) {
	char *algo = NULL;
	ut64 len = core->blocksize;

	const char i0 = input[0];
	if (i0 == '?') {
		r_cons_cmd_help (core->cons, help_msg_ph);
		return true;
	}
	if (!i0 || i0 == 'l' || i0 == 'L') {
		char *s = r_muta_list (core->muta, R_MUTA_TYPE_HASH, 'q');
		r_cons_print (core->cons, s);
		free (s);
		return true;
	}
	if (i0 == 'j') { // "phj"
		char *s = r_muta_list (core->muta, R_MUTA_TYPE_ALL, 'j');
		r_cons_print (core->cons, s);
		free (s);
		return true;
	}
	if (i0 == 'J') { // "phJ"
		char *s = r_muta_list (core->muta, R_MUTA_TYPE_HASH, 'J');
		r_cons_print (core->cons, s);
		free (s);
		return true;
	}
	if (i0 == ':') {
		input++;
	}
	input = r_str_trim_head_ro (input);
	char *cmd = strdup (input);
	RList *args = r_str_split_list (cmd, " ", 0);
	if (args) {
		algo = r_list_get_n (args, 0);
	}
	char *len_str = r_list_get_n (args, 1);
	if (len_str) {
		len = r_num_math (core->num, len_str);
	}
	// Use incremental hashing for large sizes that exceed the block size limit
	if (len > core->blocksize_max) {
		char *hash_result = cmd_print_hash_incremental (core, algo, core->addr, len);
		if (hash_result) {
			r_cons_printf (core->cons, "%s\n", hash_result);
			free (hash_result);
			free (cmd);
			r_list_free (args);
			return true;
		}
		// Fall through to try the muta-based approach if incremental doesn't support this algo
	}
	if (len > ST32_MAX) {
		R_LOG_ERROR ("Cannot hash 0x%" PFMT64x " bytes in a single block", len);
		free (cmd);
		r_list_free (args);
		return false;
	}
	ut8 *buf = r_core_readblock (core, len);
	if (!buf) {
		free (cmd);
		r_list_free (args);
		return false;
	}
	char *hash_result = cmd_print_hash (core, algo, buf, len);
	if (hash_result) {
		r_cons_printf (core->cons, "%s\n", hash_result);
		free (hash_result);
	}
	free (buf);
	free (cmd);
	r_list_free (args);
	return false;
}

static ut32 convert(ut8 *data, const char *bo) {
	ut32 n = 0;
	while (*bo) {
		int i = *bo - '0';
		if (i < 1 || i > 4) {
			break;
		}
		n <<= 8;
		n |= (data[i - 1] & 0xff);
		bo++;
	}
	return n;
}

static void cmd_print_pv(RCore *core, const char *input, bool useBytes) {
	const char *stack[] = {
		"ret", "arg0", "arg1", "arg2", "arg3", "arg4", NULL
	};
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->print->config);
	int blocksize = core->blocksize;
	ut8 *block = r_core_readblock (core, 0);
	if (!block) {
		return;
	}
	ut8 *orig_block = block;
	ut8 *heaped_block = NULL;
	ut8 *block_end = block + blocksize;
	int i, n = core->rasm->config->bits / 8;
	int type = 'v';
	bool fixed_size = true;
	switch (input[0]) {
	case 'p': // "pvp"
		input++;
		break;
	case '0':
		// pvp0 == 'pvp 0'
		return;
	case '1': // "pv1"
		n = 1;
		input++;
		break;
	case '2': // "pv2"
		n = 2;
		input++;
		break;
	case '4': // "pv4"
		n = 4;
		input++;
		break;
	case '8': // "pv8"
		n = 8;
		input++;
		break;
	default:
		if (*input && input[1] == 'j') {
			input++;
		}
		fixed_size = false;
		break;
	}
	const char *arg = strchr (input, ' ');
	arg = arg? r_str_trim_head_ro (arg + 1): input;

	st64 repeat = r_num_math (core->num, arg);
	if (repeat < 0) {
		repeat = 1;
	}
	if (useBytes && n > 0 && repeat > 0) {
		repeat /= n;
	}
	if (repeat < 1) {
		repeat = 1;
	}
	if (repeat > ST32_MAX / 8) {
		R_LOG_ERROR ("Invalid length");
		free (orig_block);
		return;
	}
	// variables can be
	switch (input[0]) {
	case 'z': // "pvz"
		type = 'z';
		if (input[1]) {
			input++;
		} else {
			r_core_cmd0 (core, "ps");
			break;
		}
		for (i = 0; stack[i]; i++) {
			if (!strcmp (input + 1, stack[i])) {
				if (type == 'z') {
					r_core_cmdf (core, "ps @ [`drn sp`+%d]", n * i);
				} else {
					r_core_cmdf (core, "?v [`drn sp`+%d]", n * i);
				}
			}
		}
		break;
	case '*': // "pv*"
		{
			for (i = 0; i < repeat; i++) {
				const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config);
				ut64 at = core->addr + (i * n);
				ut8 buf[8];
				r_io_read_at (core->io, at, buf, sizeof (buf));
				ut8 *b = buf;
				switch (n) {
				case 1:
					r_cons_printf (core->cons, "f pval.0x%08" PFMT64x "=%d\n", at, r_read_ble8 (b));
					break;
				case 2:
					r_cons_printf (core->cons, "f pval.0x%08" PFMT64x "=%d\n", at, r_read_ble16 (b, be));
					break;
				case 4:
					r_cons_printf (core->cons, "f pval.0x%08" PFMT64x "=%d\n", at, r_read_ble32 (b, be));
					break;
				case 8:
				default:
					r_cons_printf (core->cons, "f pval.0x%08" PFMT64x "=%" PFMT64d "\n", at, r_read_ble64 (b, be));
					break;
				}
			}
			break;
		}
	case 'u': // "pvu" // unsigned
	case 'd': // "pvd" // signed
		do {
			repeat--;
			const int p_bits = core->rasm->config->bits / 8;
			if (block + 8 >= block_end) {
				int blockdelta = block - core->block;
				if (heaped_block) {
					blockdelta = block - heaped_block;
					free (heaped_block);
				}
				blocksize = ((1 + repeat) * 8) + 8;
				block_end = block + blocksize;
				heaped_block = calloc (blocksize, 1);
				if (!heaped_block) {
					break;
				}
				r_io_read_at (core->io, core->addr + blockdelta, heaped_block, blocksize);
				block = heaped_block;
			}
			ut64 v;
			if (!fixed_size) {
				n = 0;
			}
			switch (n) {
			case 1:
				v = r_read_ble8 (block);
				if (*input == 'u') {
					r_cons_printf (core->cons, "%u\n", (unsigned char)v);
				} else {
					r_cons_printf (core->cons, "%d\n", (signed char)v);
				}
				block += 1;
				break;
			case 2:
				v = r_read_ble16 (block, be);
				if (*input == 'u') {
					r_cons_printf (core->cons, "%u\n", (unsigned short)v);
				} else {
					r_cons_printf (core->cons, "%d\n", (short)v);
				}
				block += 2;
				break;
			case 4:
				v = r_read_ble32 (block, be);
				if (*input == 'u') {
					r_cons_printf (core->cons, "%u\n", (ut32)v);
				} else {
					r_cons_printf (core->cons, "%d\n", (st32)v);
				}
				block += 4;
				break;
			case 8:
				v = r_read_ble64 (block, be);
				if (*input == 'u') {
					r_cons_printf (core->cons, "%" PFMT64u "\n", (ut64)v);
				} else {
					r_cons_printf (core->cons, "%" PFMT64d "\n", (st64)v);
				}
				block += 8;
				break;
			default:
				v = r_read_ble64 (block, be);
				switch (p_bits) { // core->rasm->config->bits / 8) {
				case 1: r_cons_printf (core->cons, "%" PFMT64d "\n", v & UT8_MAX); break;
				case 2: r_cons_printf (core->cons, "%" PFMT64d "\n", v & UT16_MAX); break;
				case 4: r_cons_printf (core->cons, "%" PFMT64d "\n", v & UT32_MAX); break;
				case 8: r_cons_printf (core->cons, "%" PFMT64d "\n", v & UT64_MAX); break;
				default: break;
				}
				block += p_bits;
				break;
			}
		} while (repeat > 0);
		free (heaped_block);
		break;
	case 'j': // "pvj"
		{
			PJ *pj = r_core_pj_new (core);
			pj_a (pj);
			ut64 at = core->addr;
			for (i = 0; i < repeat; i++) {
				ut8 buf[8];
				r_io_read_at (core->io, at, buf, sizeof (buf));
				char *str = r_core_cmd_strf (core, "ps@0x%" PFMT64x, at);
				r_str_trim (str);
				char *p = str;
				if (p) {
					while (*p) {
					if (*p == '\\' && p[1] == 'x') {
							memmove (p, p + 4, strlen (p + 4) + 1);
						}
						p++;
					}
				}
				// r_num_get is gonna use a dangling pointer since the internal
				// token that RNum holds ([$$]) has been already freed by r_core_cmd_str
				// r_num_math reload a new token so the dangling pointer is gone
				pj_o (pj);
				pj_k (pj, "value");
				switch (n) {
				case 1:
					pj_i (pj, r_read_ble8 (buf));
					break;
				case 2:
					pj_n (pj, r_read_ble16 (buf, R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config)));
					break;
				case 4:
					pj_n (pj, r_read_ble32 (buf, R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config)));
					break;
				case 8:
				default:
					pj_n (pj, r_read_ble64 (buf, R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config)));
					break;
				}
				pj_ks (pj, "string", str);
				pj_kn (pj, "address", at);
				pj_end (pj);
				free (str);
				at += n;
			}
			pj_end (pj);
			r_cons_println (core->cons, pj_string (pj));
			pj_free (pj);
			break;
		}
	case 'e': // "pve"
	{
		int size = 4; // default is 4.. or asm.bits?
		const char *byteorder = r_config_get_b (core->config, "cfg.bigendian")
			? "1234"
			: "4321";
		if (strchr (input, ' ')) {
			size = atoi (input + 1);
			byteorder = r_str_trim_head_ro (input + 2);
		} else {
			size = strlen (byteorder);
		}
		int length = size;
		const char *space = strchr (byteorder, ' ');
		if (space) {
			length = atoi (space + 1);
		}
		int i = 0;
		if (size < 1 || length < 0 || length + size > 0xfffff) {
			R_LOG_ERROR ("Invalid size");
			break;
		}
		// convert reads up to 4 bytes regardless of the step size
		const int datalen = length + R_MAX (size, 4);
		ut8 *data = calloc (datalen, 1);
		if (data) {
			(void)r_io_read_at (core->io, core->addr, data, datalen);
			while (i < length) {
				ut32 n = convert (data + i, byteorder);
				r_cons_printf (core->cons, "0x%08" PFMT64x "  %d (0x%08x)\n", core->addr + i, n, n);
				i += size;
			}
			free (data);
		}
	}
	break;
	case '?': // "pv?"
		r_cons_cmd_help (core->cons, help_msg_pv);
		break;
	default:;
		// ut64 delta = 0;
		size_t bs = ((repeat + 8) * n);
		heaped_block = calloc (repeat + 8, n);
		if (!heaped_block) {
			break;
		}
		r_io_read_at (core->io, core->addr, heaped_block, bs);
		block = heaped_block;
		bool breaks = repeat > 1024;
		if (breaks) {
			r_cons_break_push (core->cons, NULL, NULL);
		}
		do {
			if (breaks && r_cons_is_breaked (core->cons)) {
				break;
			}
			repeat--;
			const int p_bits = core->rasm->config->bits / 8;
#if 0
			if (block + 8 >= block_end) {
				if (heaped_block) {
					free (heaped_block);
				}
				blocksize = ((1 + repeat) * 8) + 8;
				block_end = block + blocksize;
				heaped_block = calloc (blocksize, 1);
				if (!heaped_block) {
					R_LOG_ERROR ("invalid block size");
					break;
				}
				r_io_read_at (core->io, core->addr + delta, heaped_block, blocksize);
				block = heaped_block;
			}
#endif
			ut64 v;
			// delta += n;
			if (!fixed_size) {
				n = 0;
			}
			switch (n) {
			case 1:
				v = r_read_ble8 (block);
				r_cons_printf (core->cons, "0x%02" PFMT64x "\n", v);
				block += 1;
				break;
			case 2:
				v = r_read_ble16 (block, be);
				r_cons_printf (core->cons, "0x%04" PFMT64x "\n", v);
				block += 2;
				break;
			case 4:
				v = r_read_ble32 (block, be);
				r_cons_printf (core->cons, "0x%08" PFMT64x "\n", v);
				block += 4;
				break;
			case 8:
				v = r_read_ble64 (block, be);
				r_cons_printf (core->cons, "0x%016" PFMT64x "\n", v);
				block += 8;
				break;
			default:
				v = r_read_ble64 (block, be);
				switch (p_bits) { // core->rasm->config->bits / 8)
				case 1: r_cons_printf (core->cons, "0x%02" PFMT64x "\n", v & UT8_MAX); break;
				case 2: r_cons_printf (core->cons, "0x%04" PFMT64x "\n", v & UT16_MAX); break;
				case 4: r_cons_printf (core->cons, "0x%08" PFMT64x "\n", v & UT32_MAX); break;
				case 8: r_cons_printf (core->cons, "0x%016" PFMT64x "\n", v & UT64_MAX); break;
				default: break;
				}
				block += p_bits;
				break;
			}
		} while (repeat > 0);
		if (breaks) {
			r_cons_break_pop (core->cons);
		}
		free (heaped_block);
		break;
	}
	free (orig_block);
}

static const char *bar_json_key(int mode);

static void bar_json_begin(PJ *pj, int mode, ut64 blocksize, ut64 from, ut64 size) {
	pj_o (pj);
	pj_kn (pj, "blocksize", blocksize);
	pj_kn (pj, "address", from);
	pj_kn (pj, "size", size);
	pj_k (pj, bar_json_key (mode));
	pj_a (pj);
}

static void bar_json_value(PJ *pj, ut64 addr, int value) {
	pj_o (pj);
	pj_kn (pj, "addr", addr);
	pj_ki (pj, "value", value);
	pj_end (pj);
}

static int cmd_print_block_perm(RList *list, int perm, ut64 at, ut64 ate) {
	if (perm || !list) {
		return perm;
	}
	RListIter *iter;
	RIOMap *map;
	r_list_foreach (list, iter, map) {
		if (r_io_map_begin (map) < ate && r_io_map_end (map) > at) {
			perm |= map->perm;
		}
	}
	return perm;
}

static void pj_ki_nz(PJ *pj, const char *key, int value) {
	if (value) {
		pj_ki (pj, key, value);
	}
}

static void cmd_print_block_json(PJ *pj, RCoreAnalStatsItem *b, RList *list, ut64 at, ut64 size) {
	pj_o (pj);
	pj_kn (pj, "offset", at);
	pj_kn (pj, "size", size);
	pj_ki_nz (pj, "flags", b->flags);
	pj_ki_nz (pj, "functions", b->functions);
	pj_ki_nz (pj, "blocks", b->blocks);
	pj_ki_nz (pj, "in_functions", b->in_functions);
	pj_ki_nz (pj, "comments", b->comments);
	pj_ki_nz (pj, "symbols", b->symbols);
	pj_ki_nz (pj, "strings", b->strings);
	const int perm = cmd_print_block_perm (list, b->perm, at, at + size);
	if (perm) {
		pj_ks (pj, "perm", r_str_rwx_i (perm));
	}
	if (b->color) {
		pj_ks (pj, "color", b->color);
	}
	pj_end (pj);
}

static bool cmd_print_blocks(RCore *core, const char *input) {
	bool result = false;
	char mode = input[0];
	char submode = 0;
	RList *list = NULL;
	RCoreAnalStats *as = NULL;
	RTable *t = NULL;
	PJ *pj = NULL;
	if (mode == '?') {
		r_cons_cmd_help (core->cons, help_msg_p_minus);
		return false;
	}

	if (mode && mode != ' ') {
		input++;
		if (input[0] && input[0] != ' ') {
			submode = input[0];
			input++;
		}
	}
	const bool is_json = mode == 'j' || (mode == 'e' && submode == 'j');

	int w = (input[0] == ' ')
		? (int)r_num_math (core->num, input + 1)
		: (int) (core->print->cols * 2.7);

	if (w == 0) {
		r_cons_cmd_help (core->cons, help_msg_p_minus);
		return false;
	}
	int cols = r_config_get_i (core->config, "hex.cols");
	// int cols = r_cons_get_size (core->cons, NULL) - 30;
	ut64 off = core->addr;
	ut64 from = UT64_MAX;
	ut64 to = 0;

	list = r_core_get_boundaries_prot (core, -1, NULL, "search");
	if (!list) {
		result = true;
		if (is_json) {
			r_cons_println (core->cons, "{}");
		}
		goto cleanup;
	}
	RListIter *iter;
	RIOMap *map;
	r_list_foreach (list, iter, map) {
		ut64 f = r_io_map_begin (map);
		ut64 t = r_io_map_end (map);
		if (f < from) {
			from = f;
		}
		if (t > to) {
			to = t;
		}
	}
	if (from == UT64_MAX || to <= from) {
		result = true;
		if (is_json) {
			r_cons_println (core->cons, "{}");
		}
		goto cleanup;
	}
	ut64 piece = R_MAX ((to - from) / R_MAX (cols, w), 1);
	as = r_core_anal_get_stats (core, from, to, piece);
	if (!as) {
		if (is_json) {
			r_cons_println (core->cons, "{}");
		}
		goto cleanup;
	}

	switch (mode) {
	case '-': // "p--"
#if 0
		{
			RConsPixel *p = r_cons_pixel_new (80, 80);
			r_cons_pixel_set (p, 5, 5, 1);
			r_cons_pixel_fill (p, 10, 10, 30, 30, 1);
			char *s = r_cons_pixel_drain (p);
			r_cons_printf (core->cons, "%s%c", s, 10);
			free (s);
		}
#else
		r_print_graphline (core->print, core->block, core->blocksize);
#endif
		goto cleanup;
	case 'j': // "p-j"
		pj = r_core_pj_new (core);
		pj_o (pj);
		pj_kn (pj, "from", from);
		pj_kn (pj, "to", to);
		pj_kn (pj, "blocksize", piece);
		pj_k (pj, "ranges");
		pj_a (pj);
		r_list_foreach (list, iter, map) {
			pj_o (pj);
			pj_kn (pj, "from", r_io_map_begin (map));
			pj_kn (pj, "to", r_io_map_end (map));
			pj_end (pj);
		}
		pj_end (pj);
		pj_k (pj, "blocks");
		pj_a (pj);
		break;
	case 'h': // "p-h"
		{
			t = r_core_table_new (core, "navbar");
			if (!t) {
				goto cleanup;
			}
			t->showMode |= SHOW_SUM;
			r_table_set_columnsf (t, "sddddd", "offset", "flags", "funcs", "cmts", "syms", "str");
			break;
		}
	case 'e':
		if (submode == 'j') {
			pj = r_core_pj_new (core);
			bar_json_begin (pj, mode, piece, from, to - from);
		} else {
			r_cons_printf (core->cons, "0x%08" PFMT64x " [", from);
		}
		break;
	default:
		r_cons_printf (core->cons, "0x%08" PFMT64x " [", from);
	}

	const bool use_color = r_config_get_i (core->config, "scr.color");
	int i;
	for (i = 0; i < ((to - from) / piece); i++) {
		ut64 at = from + (piece * i);
		ut64 ate = at + piece;
		ut64 p = (at - from) / piece;
		switch (mode) {
		case 'j':
			cmd_print_block_json (pj, &as->block[p], list, at, piece);
			break;
		case 'h':
			if ((as->block[p].flags) || (as->block[p].functions) || (as->block[p].comments) || (as->block[p].symbols) || (as->block[p].strings)) {
				r_strf_var (atstr, 32, "0x%09" PFMT64x, at);
				r_table_add_rowf (t, "sddddd", atstr, as->block[p].flags, as->block[p].functions, as->block[p].comments, as->block[p].symbols, as->block[p].strings);
			}
			break;
		case 'e': // p-e
			if (submode == 'j') {
				int entropy = cmd_p_minus_entropy_value_ranges (core, list, at, ate);
				if (entropy >= 0) {
					bar_json_value (pj, at, entropy);
				}
			} else {
				cmd_p_minus_e (core, list, at, ate);
			}
			break;
		default: // p--
			{
				RCons *cons = core->cons;
				if (off >= at && off < ate) {
					r_cons_write (cons, "^", 1);
				} else {
					RIOMap *s = r_io_map_get_at (core->io, at);
					if (use_color) {
						if (s) {
							if (s->perm & R_PERM_X) {
								r_cons_print (cons, cons->context->pal.graph_trufae);
							} else {
								r_cons_print (cons, cons->context->pal.graph_true);
							}
						} else {
							r_cons_print (cons, cons->context->pal.graph_false);
						}
					}
					if (as->block[p].strings > 0) {
						r_cons_write (cons, "z", 1);
					} else if (as->block[p].symbols > 0) {
						r_cons_write (cons, "s", 1);
					} else if (as->block[p].functions > 0) {
						r_cons_write (cons, "F", 1);
					} else if (as->block[p].comments > 0) {
						r_cons_write (cons, "c", 1);
					} else if (as->block[p].flags > 0) {
						r_cons_write (cons, ".", 1);
					} else if (as->block[p].in_functions > 0) {
						r_cons_write (cons, "f", 1);
					} else {
						r_cons_write (cons, "_", 1);
					}
				}
			}
			break;
		}
	}
	if (is_json) {
		pj_end (pj);
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
	} else if (mode == 'h') {
		char *table_string = r_table_tostring (t);
		if (!table_string) {
			goto cleanup;
		}
		r_cons_printf (core->cons, "\n%s\n", table_string);
		free (table_string);
	} else {
		if (use_color) {
			r_cons_print (core->cons, Color_RESET);
		}
		r_cons_printf (core->cons, "] 0x%08" PFMT64x "\n", to);
	}
	result = true;
cleanup:
	pj_free (pj);
	r_table_free (t);
	r_list_free (list);
	r_core_anal_stats_free (as);
	return result;
}

static bool checkAnalType(RAnalOp *op, int t) {
	if (t == 'c') {
		switch (op->type) {
		case R_ANAL_OP_TYPE_RCALL:
		case R_ANAL_OP_TYPE_UCALL:
		case R_ANAL_OP_TYPE_CALL:
			return true;
		}
	} else if (t == 's') {
		if (op->family == R_ANAL_OP_FAMILY_PRIV) {
			return true;
		}
		switch (op->type) {
		case R_ANAL_OP_TYPE_SWI:
			return true;
		}
	} else if (t == 'i') {
		switch (op->type) {
		case R_ANAL_OP_TYPE_TRAP:
		case R_ANAL_OP_TYPE_ILL:
			return true;
		}
	} else if (t == 'j') {
		switch (op->type) {
		case R_ANAL_OP_TYPE_JMP:
		// case R_ANAL_OP_TYPE_RJMP:
		// case R_ANAL_OP_TYPE_UJMP:
		case R_ANAL_OP_TYPE_CJMP:
			return true;
		default:
			break;
		}
	}
	return false;
}

static inline void matchBar(ut8 *ptr, int i) {
	if (ptr[i] < 0xff) {
		ptr[i]++;
	}
}

// Compute bar/zoom values for an array of blocks. Shared by p= and p== commands.
static ut8 *compute_bar_blocks(RCore *core, int mode, RList *ranges, ut64 from, int nblocks, ut64 blocksize, int skipblocks) {
	if (nblocks < 1 || blocksize < 1 || skipblocks < 0) {
		return NULL;
	}
	ut64 blocks = (ut64)nblocks + (ut64)skipblocks;
	if (blocks < (ut64)nblocks || blocks > UT64_MAX / blocksize) {
		R_LOG_ERROR ("Invalid range");
		return NULL;
	}
	ut64 size = (ut64)nblocks * blocksize;
	if (from > UT64_MAX - (blocks * blocksize)) {
		R_LOG_ERROR ("Invalid range");
		return NULL;
	}
	const bool oversized = blocksize > (ut64)(size_t)-1 || (core->blocksize_max && size > core->blocksize_max);
	const bool ranged_entropy = mode == 'e' && ranges && !r_list_empty (ranges) && oversized;
	if (mode != 'A' && !ranged_entropy && oversized) {
		R_LOG_ERROR ("Block size too big");
		return NULL;
	}
	ut8 *ptr = calloc (1, nblocks);
	if (!ptr) {
		return NULL;
	}
	if (ranged_entropy) {
		int i;
		for (i = 0; i < nblocks; i++) {
			ut64 at = from + (ut64)(i + skipblocks) * blocksize;
			int entropy = cmd_p_minus_entropy_value_ranges (core, ranges, at, at + blocksize);
			ptr[i] = entropy < 0? 0: (ut8)entropy;
		}
		return ptr;
	}
	// Batch analysis stats mode
	if (mode == 'A') {
		ut64 to = from + (blocksize * nblocks);
		RCoreAnalStats *as = r_core_anal_get_stats (core, from, to, blocksize);
		if (as) {
			int i;
			for (i = 0; i < nblocks; i++) {
				int value = 0;
				value += as->block[i].functions;
				value += as->block[i].in_functions;
				value += as->block[i].comments;
				value += as->block[i].symbols;
				value += as->block[i].flags;
				value += as->block[i].strings;
				value += as->block[i].blocks;
				ptr[i] = R_MIN (255, value);
			}
			r_core_anal_stats_free (as);
		} else {
			R_FREE (ptr);
		}
		return ptr;
	}
	// Instruction analysis modes
	if (mode == 'a' || mode == 'c' || mode == 'i' || mode == 'j' || mode == 's') {
		int i;
		ut64 j;
		for (i = 0; i < nblocks; i++) {
			if (r_cons_is_breaked (core->cons)) {
				break;
			}
			ut64 off = from + (i + skipblocks) * blocksize;
			for (j = 0; j < blocksize; j++) {
				if (mode == 'a') {
					RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, off + j, 0);
					if (fcn) {
						ptr[i] = (int)RVecAnalBlockPtr_length (&fcn->bbs);
					}
					continue;
				}
				RAnalOp *op = r_core_anal_op (core, off + j, R_ARCH_OP_MASK_BASIC);
				if (op) {
					if (op->size < 1) {
						if (mode == 'i') {
							matchBar (ptr, i);
						}
					} else if (checkAnalType (op, mode)) {
						matchBar (ptr, i);
					}
					if (op->size > 0) {
						j += op->size - 1;
					}
					r_anal_op_free (op);
				} else if (mode == 'i') {
					matchBar (ptr, i);
				}
			}
		}
		return ptr;
	}
	// Byte-based modes: read each block and compute
	ut8 *buf = calloc (1, blocksize);
	if (!buf) {
		free (ptr);
		return NULL;
	}
	int i;
	for (i = 0; i < nblocks; i++) {
		ut64 off = from + blocksize * (i + skipblocks);
		r_io_read_at (core->io, off, buf, blocksize);
		ut64 j;
		int k = 0;
		int slen = 0;
		switch (mode) {
		case '0':
			for (j = 0; j < blocksize; j++) {
				if (!buf[j]) {
					k++;
				}
			}
			ptr[i] = (blocksize > 0) ? R_MIN (255, 256 * (ut64)k / blocksize) : 0;
			break;
		case 'f':
		case 'F':
			for (j = 0; j < blocksize; j++) {
				if (buf[j] == 0xff) {
					k++;
				}
			}
			ptr[i] = (blocksize > 0) ? R_MIN (255, 256 * (ut64)k / blocksize) : 0;
			break;
		case 'p':
			for (j = 0; j < blocksize; j++) {
				if (IS_PRINTABLE (buf[j])) {
					k++;
				}
			}
			ptr[i] = (blocksize > 0) ? R_MIN (255, 256 * (ut64)k / blocksize) : 0;
			break;
		case 'd':
			{
				bool histogram[256] = { 0 };
				for (j = 0; j < blocksize; j++) {
					if (!histogram[buf[j]]) {
						histogram[buf[j]] = true;
						k++;
					}
				}
				ptr[i] = R_MIN (k, 255);
			}
			break;
		case 'z':
			for (j = 0; j < blocksize; j++) {
				if (IS_PRINTABLE (buf[j])) {
					if (j + 1 < blocksize && buf[j + 1] == 0) {
						k++;
						j++;
					}
					if (slen++ > 8) {
						k++;
					}
				} else {
					slen = 0;
				}
			}
			ptr[i] = (blocksize > 0) ? R_MIN (255, 256 * (ut64)k / blocksize) : 0;
			break;
		case 'e':
			ptr[i] = (ut8) (255 * cmd_print_entropy (core, buf, blocksize));
			break;
		case 'm':
			for (j = 0; j < blocksize; j++) {
				if (r_flag_get_at (core->flags, off + j, false)) {
					matchBar (ptr, i);
				}
			}
			break;
		default:
			ptr[i] = buf[0];
			break;
		}
	}
	free (buf);
	return ptr;
}

static const char *bar_json_key(int mode) {
	switch (mode) {
	case '0': return "zero";
	case 'e': return "entropy";
	case 'F': return "ff";
	case 'p': return "printable";
	case 'z': return "strings";
	case 'm': return "marks";
	case 'j': return "jumps";
	case 'A': return "analysis";
	case 'a': return "basicblocks";
	case 'c': return "calls";
	case 'd': return "unique";
	case 'i': return "invalid";
	case 's': return "syscalls";
	default: return "data";
	}
}

static void cmd_print_bars(RCore *core, const char *input) {
	if (r_str_endswith (input, "?")) {
		r_cons_cmd_help (core->cons, help_msg_p_equal);
		return;
	}
	bool print_bars = false;
	ut8 *ptr = NULL;
	// p=e [nblocks] [totalsize] [skip]
	int nblocks = -1;
	ut64 totalsize = UT64_MAX;
	int skipblocks = -1;
	RIOMap *map;
	RListIter *iter;
	ut64 from = 0, to = 0;
	RList *list = r_core_get_boundaries_prot (core, -1, NULL, "zoom");
	if (!list) {
		goto beach;
	}
	const bool empty_zoom_boundaries = r_list_empty (list);

	ut64 blocksize = 0;
	int mode = 'b'; // e, p, b, ...
	int submode = 0; // q, j, ...

	if (input[0]) {
		const char *spc = strchr (input, ' ');
		if (spc) {
			ut64 v = r_num_math (core->num, spc + 1);
			if (v < 1 || v > (ut64)ST32_MAX) {
				goto beach;
			}
			nblocks = (int)v;
			spc = strchr (spc + 1, ' ');
			if (spc) {
				totalsize = r_num_math (core->num, spc + 1);
				spc = strchr (spc + 1, ' ');
				if (spc) {
					v = r_num_math (core->num, spc + 1);
					if (v > (ut64)ST32_MAX) {
						goto beach;
					}
					skipblocks = (int)v;
				}
			}
		}
		mode = input[1];
		if (mode && mode != ' ' && input[2]) {
			submode = input[2];
		}
	}
	if (skipblocks < 0) {
		skipblocks = 0;
	}
	if (empty_zoom_boundaries && submode == 'j') {
		r_cons_println (core->cons, "{}");
		goto beach;
	}
	if (totalsize == UT64_MAX) {
		if (r_config_get_b (core->config, "cfg.debug")) {
			RDebugMap *map = r_debug_map_get (core->dbg, core->addr);
			if (map) {
				totalsize = map->addr_end - map->addr;
				from = map->addr;
			}
		} else {
			if (core->io && core->io->desc) {
				totalsize = r_io_fd_size (core->io, core->io->desc->fd);
				if ((st64)totalsize < 1) {
					totalsize = UT64_MAX;
				}
			}
			if (totalsize == UT64_MAX) {
				R_LOG_ERROR ("Cannot determine file size");
				goto beach;
			}
		}
	}
	blocksize = (blocksize > 0)? (totalsize / blocksize): core->blocksize;
	if (blocksize < 1) {
		R_LOG_ERROR ("Invalid block size: %d", (int)blocksize);
		goto beach;
	}
	if (!r_config_get_b (core->config, "cfg.debug")) {
		RIOMap *map1 = r_list_first (list);
		if (map1) {
			from = r_io_map_begin (map1);
			to = r_io_map_end (map1);
			r_list_foreach (list, iter, map) {
				from = R_MIN (from, r_io_map_begin (map));
				to = R_MAX (to, r_io_map_end (map));
			}
			totalsize = to - from;
		} else {
			from = core->addr;
		}
	}
	if (nblocks < 1) {
		ut64 blocks = totalsize / blocksize;
		if (blocks < 1 || blocks > (ut64)ST32_MAX) {
			R_LOG_ERROR ("Invalid block count: 0x%" PFMT64x, blocks);
			goto beach;
		}
		nblocks = (int)blocks;
	} else {
		blocksize = totalsize / nblocks;
		if (blocksize < 1) {
			R_LOG_ERROR ("Invalid block size: %d", (int)blocksize);
			goto beach;
		}
	}
	switch (mode) {
	case '?': // bars
		r_cons_cmd_help (core->cons, help_msg_p_equal);
		break;
	case '=': // "p=="
		if (submode == '?') {
			r_cons_cmd_help (core->cons, help_msg_p_equal);
		} else if (submode && submode != ' ') {
			ptr = compute_bar_blocks (core, submode, submode == 'e'? list: NULL, from, nblocks, blocksize, skipblocks);
			if (ptr) {
				char *s = r_print_columns (core->print, ptr, nblocks, 14);
				r_cons_print (core->cons, s);
				free (s);
			}
		} else {
			ptr = calloc (1, nblocks);
			if (ptr) {
				r_io_read_at (core->io, from, ptr, nblocks);
				char *s = r_print_columns (core->print, ptr, nblocks, 14);
				r_cons_print (core->cons, s);
				free (s);
			}
		}
		break;
	case '2': // "p=2"
		{
			short *word = (short *)core->block;
			int i, words = core->blocksize / 2;
			int step = r_num_math (core->num, input + 2);
			if (step < 0) {
				step = 0;
			}
			ut64 oldword = 0;
			for (i = 0; i < words; i++) {
				ut64 word64 = word[i] + ST16_MAX;
				r_cons_printf (core->cons, "0x%08" PFMT64x " %8d  ", core->addr + (i * 2), word[i]);
				r_print_progressbar (core->print, word64 * 100 / UT16_MAX, 60, NULL);
				r_cons_printf (core->cons, " %" PFMT64d, word64 - oldword);
				oldword = word64;
				r_cons_newline (core->cons);
				i += step;
			}
		}
		break;
	case 'd': // "p=d"
		ptr = NULL;
		if (submode == 'j' || submode == 'q') {
			ptr = compute_bar_blocks (core, mode, NULL, from, nblocks, blocksize, skipblocks);
			if (ptr) {
				print_bars = true;
			}
			break;
		}
		{
			ut64 bufsz = (input[2])
				? r_num_math (core->num, input + 3)
				: 0;
			if (bufsz < 1) {
				bufsz = core->blocksize;
			}
			ut8 *buf = r_core_readblock (core, bufsz);
			if (buf) {
				cmd_print_eq_dict (core, buf, bufsz);
				free (buf);
			}
		}
		break;
	case '0': // "p=0" 0x00 bytes
	case 'e': // "p=e" entropy
	case 'F': // "p=F" 0xff bytes
	case 'p': // "p=p" printable chars
	case 'z': // "p=z" zero terminated strings
	case 'm': // "p=m" marks/flags
	case 'j': // "p=j" cjmp and jmp
	case 'A': // "p=A" anal info
	case 'a': // "p=a" bb info
	case 'c': // "p=c" calls
	case 'i': // "p=i" invalid
	case 's': // "p=s" syscalls
		ptr = compute_bar_blocks (core, mode, mode == 'e'? list: NULL, from, nblocks, blocksize, skipblocks);
		if (ptr) {
			print_bars = true;
		}
		break;
	case 'b': // bytes
	case '\0':
		ptr = calloc (1, nblocks);
		if (ptr) {
			r_io_read_at (core->io, from, ptr, nblocks);
			r_print_fill (core->print, ptr, nblocks, from, blocksize);
		}
		R_FREE (ptr);
		break;
	default:
		r_core_return_invalid_command (core, "p=", mode);
		break;
	}
	if (print_bars) {
		bool hex_offset = r_config_get_i (core->config, "hex.addr");
		if (hex_offset) {
			core->print->flags |= R_PRINT_FLAGS_OFFSET;
		} else {
			core->print->flags &= ~R_PRINT_FLAGS_OFFSET;
		}
		int i;
		switch (submode) {
		case 'E':
			{
				// The Shannon estimate over n bytes is biased low by
				// ~255/(2*n*ln2) bits (~23/n normalized), so ideal random
				// data scores ~1-23/n at blocksize n; blocks under 256
				// bytes are mostly-unique and score near 1.0. Flag blocks
				// above 93% of that random-data expectation.
				double erand = (blocksize < 256) ? 0.97 : 1.0 - (23.0 / (double)blocksize);
				double threshold = 0.93 * erand;
				r_cons_printf (core->cons, "DECIMAL        HEXADECIMAL   ENTROPY\n");
				r_cons_printf (core->cons, "--------------------------------------------------------------------------------\n");
				bool in_high_entropy = false;
				for (i = 0; i < nblocks; i++) {
					ut64 off = from + (blocksize * i);
					double ent = (double)ptr[i] / 255.0;
					if (!in_high_entropy && ent > threshold) {
						r_cons_printf (core->cons, "%-13" PFMT64d " 0x%-11" PFMT64x " Rising entropy edge (%f)\n", off, off, ent);
						in_high_entropy = true;
					} else if (in_high_entropy && ent < threshold) {
						r_cons_printf (core->cons, "%-13" PFMT64d " 0x%-11" PFMT64x " Falling entropy edge (%f)\n", off, off, ent);
						in_high_entropy = false;
					}
				}
			}
			break;
		case 'j':
			{
				PJ *pj = r_core_pj_new (core);
				bar_json_begin (pj, mode, blocksize, from, totalsize);
				for (i = 0; i < nblocks; i++) {
					ut8 ep = ptr[i];
					ut64 off = blocksize * i;
					off += from;
					bar_json_value (pj, off, ep);
				}
				pj_end (pj);
				pj_end (pj);
				r_cons_println (core->cons, pj_string (pj));
				pj_free (pj);
			}
			break;
		case 'q':
			for (i = 0; i < nblocks; i++) {
				ut64 off = from + (blocksize * i);
				if (core->print->cur_enabled) {
					if (i == core->print->cur) {
						r_cons_printf (core->cons, "> ");
						r_core_return_value (core, off);
					} else {
						r_cons_printf (core->cons, "  ");
					}
				}
				r_cons_printf (core->cons, "0x%08" PFMT64x " %d %d\n", off, i, ptr[i]);
			}
			break;
		default:
			core->print->num = core->num;
			r_print_fill (core->print, ptr, nblocks, from, blocksize);
			break;
		}
	}
beach:
	r_list_free (list);
	free (ptr);
}

/* TODO: integrate this into r_anal */
static void _pointer_table(RCore *core, ut64 origin, ut64 offset, const ut8 *buf, int len, int step, int mode) {
	int i;
	ut64 addr;
	st32 *delta; // only for step == 4
	if (step < 1) {
		step = 4;
	}
	if (!r_io_is_valid_offset (core->io, origin, 0) ||
		!r_io_is_valid_offset (core->io, offset, 0)) {
		return;
	}
	if (origin != offset) {
		switch (mode) {
		case '*':
			r_cons_printf (core->cons, "CC-@ 0x%08" PFMT64x "\n", origin);
			r_cons_printf (core->cons, "CC switch table @ 0x%08" PFMT64x "\n", origin);
			r_cons_printf (core->cons, "axd 0x%" PFMT64x " 0x%08" PFMT64x "\n", origin, offset);
			break;
		case '.':
			r_core_cmdf (core, "CC-@ 0x%08" PFMT64x, origin);
			r_core_cmdf (core, "CC switch table @ 0x%08" PFMT64x, origin);
			r_core_cmdf (core, "f switch.0x%08" PFMT64x "=0x%08" PFMT64x, origin, origin);
			r_core_cmdf (core, "f jmptbl.0x%08" PFMT64x "=0x%08" PFMT64x, offset, offset); // origin, origin);
			r_core_cmdf (core, "axd 0x%" PFMT64x " 0x%08" PFMT64x, origin, offset);
			break;
		}
	} else if (mode == '.') {
		r_core_cmdf (core, "CC-@ 0x%08" PFMT64x, origin);
		r_core_cmdf (core, "CC switch basic block @ 0x%08" PFMT64x, offset);
		r_core_cmdf (core, "f switch.0x%08" PFMT64x "=0x%08" PFMT64x, offset, offset);
	}
	int n = 0;
	for (i = 0; (i + sizeof (st32)) <= len; i += step, n++) {
		delta = (st32 *) (buf + i);
		addr = offset + *delta;
		if (!r_io_is_valid_offset (core->io, addr, 0)) {
			// Lets check for jmptbl with not relative addresses
			// Like: jmp dword [eax*4 + jmptbl.0x5435345]
			if (!r_io_is_valid_offset (core->io, *delta, 0)) {
				break;
			}
			addr = *delta;
		}
		if (mode == '*') {
			r_cons_printf (core->cons, "af case.%d.0x%" PFMT64x " 0x%08" PFMT64x "\n", n, offset, addr);
			r_cons_printf (core->cons, "ax 0x%" PFMT64x " 0x%08" PFMT64x "\n", offset, addr);
			r_cons_printf (core->cons, "ax 0x%" PFMT64x " 0x%08" PFMT64x "\n", addr, offset); // wrong, but useful because forward xrefs dont work :?
			r_cons_printf (core->cons, "aho case 0x%" PFMT64x " 0x%08" PFMT64x " @ 0x%08" PFMT64x "\n", (ut64)i, addr, offset + i); // wrong, but useful because forward xrefs dont work :?
			r_cons_printf (core->cons, "ahs %d @ 0x%08" PFMT64x "\n", step, offset + i);
		} else if (mode == '.') {
			r_core_cmdf (core, "af case.%d.0x%" PFMT64x " @ 0x%08" PFMT64x, n, offset, addr);
			r_core_cmdf (core, "ax 0x%" PFMT64x " 0x%08" PFMT64x, offset, addr);
			r_core_cmdf (core, "ax 0x%" PFMT64x " 0x%08" PFMT64x, addr, offset); // wrong, but useful because forward xrefs dont work :?
			// r_core_cmdf (core, "CC+ case %d: 0x%08"PFMT64x " @ 0x%08"PFMT64x, i / step, addr, origin);
			r_core_cmdf (core, "CCu case %d: @ 0x%08" PFMT64x, n, addr); //, origin);
			r_core_cmdf (core, "aho case %d 0x%08" PFMT64x " @ 0x%08" PFMT64x, n, addr, offset + i); // wrong, but useful because forward xrefs dont work :?
			r_core_cmdf (core, "ahs %d @ 0x%08" PFMT64x, step, offset + i);
		} else {
			r_cons_printf (core->cons, "0x%08" PFMT64x " -> 0x%08" PFMT64x "\n", offset + i, addr);
		}
	}
}

static void cmd_pp(RCore *core, const char *_input) {
	if (_input[0] == '?') {
		r_cons_cmd_help (core->cons, help_msg_pp);
		return;
	}
	if (_input[0] && _input[1] == '?') {
		char subcmd[4] = "ppx";
		subcmd[2] = _input[0];
		if (r_cons_cmd_help_match (core->cons, help_msg_pp, subcmd, 0, true) < 1) {
			r_core_return_invalid_command (core, "pp", _input[0]);
		}
		return;
	}
	char *input = strdup (_input);
	const char *arg = r_str_nextword (input, ' ');
	size_t i, j;
	st64 len = arg? r_num_math (core->num, arg): core->blocksize;
	if (len < 1 || len > core->blocksize_max) {
		R_LOG_ERROR ("Invalid length");
		free (input);
		return;
	}
	RStrBuf *sb = r_strbuf_new ("");
	const bool be = r_config_get_b (core->config, "cfg.bigendian");
	switch (input[0]) {
	case 'd': // "ppd"
		// debruijn pattern
		{
			ut8 *buf = (ut8 *)r_debruijn_pattern (len, 0, NULL);
			if (buf) {
				for (i = 0; i < len; i++) {
					r_strbuf_appendf (sb, "%02x", buf[i]);
				}
				free (buf);
			}
		}
		break;
	case '1': // "pp1"
		// incremental byte sequence
		{
			int min = (core->addr & 0xff);
			for (i = 0; i < len; i++) {
				r_strbuf_appendf (sb, "%02x", (int) (i + min) & 0xff);
			}
		}
		break;
	case '2': // "pp2"
		// incremental half word sequences
		{
			int min = (core->addr & 0xffff);
			for (i = 0; i < len; i++) {
				ut16 val = (ut16)((i + min) & 0xffff);
				if (be) {
					r_strbuf_appendf (sb, "%02x%02x", val & 0xff, (val >> 8) & 0xff);
				} else {
					r_strbuf_appendf (sb, "%04x", val);
				}
			}
		}
		break;
	case '4': // "pp4"
		// incremental word sequences
		{
			ut32 min = (core->addr & UT32_MAX);
			for (i = 0; i < len; i++) {
				ut32 val = (ut32)((i + min) & UT32_MAX);
				if (be) {
					r_strbuf_appendf (sb, "%02x%02x%02x%02x",
						val & 0xff, (val >> 8) & 0xff,
						(val >> 16) & 0xff, (val >> 24) & 0xff);
				} else {
					r_strbuf_appendf (sb, "%08x", val);
				}
			}
		}
		break;
	case '8': // "pp8"
		// incremental qword sequences
		{
			ut64 min = (core->addr);
			for (i = 0; i < len; i++) {
				ut64 val = i + min;
				if (be) {
					r_strbuf_appendf (sb, "%02x%02x%02x%02x%02x%02x%02x%02x",
						(ut32)(val & 0xff), (ut32)((val >> 8) & 0xff),
						(ut32)((val >> 16) & 0xff), (ut32)((val >> 24) & 0xff),
						(ut32)((val >> 32) & 0xff), (ut32)((val >> 40) & 0xff),
						(ut32)((val >> 48) & 0xff), (ut32)((val >> 56) & 0xff));
				} else {
					r_strbuf_appendf (sb, "%016" PFMT64x, val);
				}
			}
		}
		break;
	case 'f': // "ppf"
		for (i = 0; i < len; i++) {
			r_strbuf_appendf (sb, "%02x", 0xff);
		}
		break;
	case '0': // "pp0"
		for (i = 0; i < len; i++) {
			r_strbuf_appendf (sb, "%02x", 0);
		}
		break;
	case 'a':
		// latin alphabet
		{
			i = core->addr;
			size_t bs = 4; // XXX hardcoded
			ut8 *buf = calloc (bs, 1);
			if (buf) {
				// for (;i>0;i--) { incDigitBuffer (buf, bs); }
				for (i = 0; i < len; i++) {
					incAlphaBuffer (buf, bs);
					for (j = 0; j < bs; j++) {
						r_strbuf_appendf (sb, "%c", buf[j]? buf[j]: 'A');
					}
					r_strbuf_append (sb, " ");
				}
				free (buf);
			}
		}
		break;
	case 'n': // "ppn"
		// numeric pin patterns
		{
			i = core->addr;
			size_t bs = 4; // XXX hardcoded
			ut8 *buf = calloc (bs, 1);
			if (buf) {
				// for (;i>0;i--) { incDigitBuffer (buf, bs); }
				for (i = 0; i < len; i++) {
					incDigitBuffer (buf, bs);
					for (j = 0; j < bs; j++) {
						r_strbuf_appendf (sb, "%c", buf[j]? buf[j]: '0');
					}
					r_strbuf_append (sb, " ");
				}
				free (buf);
			}
		}
		break;
	default:
		r_core_return_invalid_command (core, "pp", input[0]);
		r_strbuf_free (sb);
		free (input);
		return;
	}
	r_cons_println (core->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
	free (input);
}

static void pr_bb(RCore *core, RAnalFunction *fcn, RAnalBlock *b, bool emu, ut64 saved_gp, ut8 *saved_arena, int saved_arena_size, char p_type, bool fromHere) {
	bool show_flags = r_config_get_b (core->config, "asm.flags");
	core->anal->gp = saved_gp;
	if (fromHere) {
		if (b->addr < core->addr) {
			core->cons->null = true;
		} else {
			core->cons->null = false;
		}
	}
	if (emu) {
		if (b->parent_reg_arena) {
			ut64 gp;
			r_reg_arena_restore (core->anal->reg, b->parent_reg_arena);
			r_reg_arena_free (b->parent_reg_arena);
			b->parent_reg_arena = NULL;
			gp = r_reg_getv (core->anal->reg, "gp");
			if (gp) {
				core->anal->gp = gp;
			}
		} else {
			r_reg_arena_poke (core->anal->reg, saved_arena, saved_arena_size);
		}
	}
	if (b->parent_stackptr != INT_MAX) {
		core->anal->stackptr = b->parent_stackptr;
	}
	if (b->size > INT_MAX) {
		R_LOG_ERROR ("Block size too big at 0x%" PFMT64x, b->addr);
		return;
	}
	const int len = (int)b->size;
	ut8 *buf = malloc (len);
	if (!buf) {
		R_LOG_ERROR ("Cannot allocate %d byte(s)", len);
		return;
	}

	if (r_io_nread_at (core->io, b->addr, buf, len) < 0) {
		R_LOG_ERROR ("Cannot read %d byte(s) at 0x%" PFMT64x, len, b->addr);
		free (buf);
		return;
	}

	if (p_type == 'D') {
		r_core_print_disasm (core, b->addr, buf, len, len, 0, NULL, true, false, NULL, NULL);
	} else {
		r_core_print_disasm_instructions_with_buf (core, b->addr, buf, len, 0);
	}
	free (buf);

	if (b->jump != UT64_MAX) {
		if (b->jump > b->addr) {
			RAnalBlock *jumpbb = r_anal_get_block_at (b->anal, b->jump);
			if (jumpbb && r_list_contains (jumpbb->fcns, fcn)) {
				if (emu && core->anal->last_disasm_reg && !jumpbb->parent_reg_arena) {
					jumpbb->parent_reg_arena = r_reg_arena_clone (core->anal->last_disasm_reg);
				}
				if (jumpbb->parent_stackptr == INT_MAX && jumpbb->stackptr != INT_MAX && b->stackptr != INT_MAX) {
					jumpbb->parent_stackptr = core->anal->stackptr + b->stackptr;
				}
			}
		}
		if (p_type == 'D' && show_flags) {
			r_cons_printf (core->cons, "| // true: 0x%08" PFMT64x, b->jump);
		}
	}
	if (b->fail != UT64_MAX) {
		if (b->fail > b->addr) {
			RAnalBlock *failbb = r_anal_get_block_at (b->anal, b->fail);
			if (failbb && r_list_contains (failbb->fcns, fcn)) {
				if (emu && core->anal->last_disasm_reg && !failbb->parent_reg_arena) {
					failbb->parent_reg_arena = r_reg_arena_clone (core->anal->last_disasm_reg);
				}
				if (failbb->parent_stackptr == INT_MAX && failbb->stackptr != INT_MAX && b->stackptr != INT_MAX) {
					failbb->parent_stackptr = core->anal->stackptr + b->stackptr;
				}
			}
		}
		if (p_type == 'D' && show_flags) {
			r_cons_printf (core->cons, "  false: 0x%08" PFMT64x, b->fail);
		}
	}
	if (p_type == 'D' && show_flags) {
		r_cons_newline (core->cons);
	}
}

static void disasm_until_optype(RCore *core, ut64 addr, char type_print, ut32 optype, ut32 mask, int limit) {
	const bool show_color = core->print->flags & R_PRINT_FLAGS_COLOR;
	const char *offsetColor = show_color? core->cons->context->pal.addr: "";
	int i;
	for (i = 0; i < limit; i++) {
		RAnalOp *op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_DISASM);
		if (!op) {
			R_LOG_ERROR ("[pdp] Cannot get op at 0x%08" PFMT64x, addr);
			break;
		}
		const char *mnem = op->mnemonic;
		if (type_print == 'q') {
			r_cons_printf (core->cons, "%s\n", mnem);
		} else if (show_color) {
			r_cons_printf (core->cons, "%s0x%08" PFMT64x Color_RESET "  %10s %s\n", offsetColor, addr, "", mnem);
		} else {
			r_cons_printf (core->cons, "0x%08" PFMT64x "  %10s %s\n", addr, "", mnem);
		}
		if (op->type == optype || (op->type & mask) == optype) {
			r_anal_op_free (op);
			break;
		}
		addr = (op->type == R_ANAL_OP_TYPE_JMP)? op->jump: addr + op->size;
		r_anal_op_free (op);
	}
}

static void disasm_ropchain(RCore *core, ut64 addr, char type_print) {
	ut8 *buf = calloc (core->blocksize, 1);
	(void)r_io_read_at (core->io, addr, buf, core->blocksize);
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->print->config);
	const int bits = core->rasm->config->bits;
	const int step = (bits == 64)? 8: 4;
	const ut32 mask = R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_TYPE_COND;
	RStrBuf *sb = r_strbuf_new ("");
	int p;
	for (p = 0; p + step <= core->blocksize; p += step) {
		ut64 n = (bits == 64)? r_read_ble64 (buf + p, be): r_read_ble32 (buf + p, be);
		r_strbuf_appendf (sb, "[0x%08" PFMT64x "] 0x%08" PFMT64x "\n", addr + p, n);
		disasm_until_optype (core, n, type_print, R_ANAL_OP_TYPE_RET, mask, 1024);
	}
	r_cons_print (core->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
	free (buf);
}

static void disasm_recursive(RCore *core, ut64 addr, int count, char type_print) {
	RAnalOp aop = { 0 };
	int ret;
	ut8 buf[128];
	PJ *pj = NULL;
	if (type_print == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	while (count-- > 0) {
		r_io_read_at (core->io, addr, buf, sizeof (buf));
		r_anal_op_fini (&aop);
		ret = r_anal_op (core->anal, &aop, addr, buf, sizeof (buf), R_ARCH_OP_MASK_BASIC);
		if (ret < 0 || aop.size < 1) {
			addr++;
			continue;
		}
		//	r_core_cmdf (core, "pD %d @ 0x%08"PFMT64x, aop.size, addr);
		if (type_print == 'j') {
			r_core_print_disasm_json_ipi (core, addr, buf, sizeof (buf), 1, pj, NULL, false);
		} else {
			r_core_cmdf (core, "pd 1 @ 0x%08" PFMT64x, addr);
		}
		switch (aop.type) {
		case R_ANAL_OP_TYPE_JMP:
			addr = aop.jump;
			continue;
		case R_ANAL_OP_TYPE_UCJMP:
			break;
		case R_ANAL_OP_TYPE_RET:
			count = 0; // stop disassembling when hitting RET
			break;
		default:
			break;
		}
		addr += aop.size;
	}
	if (type_print == 'j') {
		pj_end (pj);
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
		pj_free (pj);
	}
}

static void func_walk_blocks(RCore *core, RAnalFunction *f, char input, char type_print, bool fromHere) {
	RAnalBlock **iter;
	RAnalBlock *b = NULL;
	const char *orig_bb_middle = r_config_get (core->config, "asm.bbmiddle");
	r_config_set_i (core->config, "asm.bbmiddle", false);
	PJ *pj = NULL;
	ut64 oseek = core->addr;

	// XXX: hack must be reviewed/fixed in code analysis
	if (!b) {
		if ((int)RVecAnalBlockPtr_length (&f->bbs) >= 1) {
			ut32 fcn_size = r_anal_function_realsize (f);
			b = *RVecAnalBlockPtr_last (&f->bbs);
			if (b->size > fcn_size) {
				b->size = fcn_size;
			}
		}
	}
	r_anal_function_sort_blocks (f);
	if (input == 'j' && b) { // "pdrj"
		pj = r_core_pj_new (core);
		pj_o (pj);
		pj_ks (pj, "name", f->name);
		pj_ka (pj, "bbs");
		R_VEC_FOREACH (&f->bbs, iter) {
			b = *iter;
			pj_o (pj);
			pj_kn (pj, "addr", b->addr);
			pj_ka (pj, "ops");
			if (fromHere) {
				core->cons->null = (b->addr < core->addr);
			}
			ut8 *buf = malloc (b->size);
			if (buf) {
				r_io_read_at (core->io, b->addr, buf, b->size);
				r_core_print_disasm_json_ipi (core, b->addr, buf, b->size, 0, pj, NULL, false);
				free (buf);
			} else {
				R_LOG_ERROR ("Cannot allocate %" PFMT64u " byte(s)", b->size);
			}
			pj_end (pj);
			pj_end (pj);
		}
		pj_end (pj);
		pj_end (pj);
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
		pj_free (pj);
	} else {
		bool asm_lines = r_config_get_b (core->config, "asm.lines.jmp");
		bool emu = r_config_get_b (core->config, "asm.emu");
		ut64 saved_gp = 0;
		int saved_arena_size = 0;
		ut8 *saved_arena = NULL;
		int saved_stackptr = core->anal->stackptr;
		if (emu) {
			saved_gp = core->anal->gp;
			saved_arena = r_reg_arena_peek (core->anal->reg, &saved_arena_size);
		}
		r_config_set_i (core->config, "asm.lines.jmp", 0);
		// asm.anal and run hints can split or delete blocks and the function itself
		const ut64 fcn_addr = f->addr;
		size_t i;
		RFreeze *blocks = r_anal_function_freeze_blocks (f);
		r_freeze_foreach (blocks, i, b) {
			if (r_anal_get_function_at (core->anal, fcn_addr) != f) {
				break;
			}
			pr_bb (core, f, b, emu, saved_gp, saved_arena, saved_arena_size, type_print, fromHere);
		}
		r_freeze_release (blocks);
		if (emu) {
			core->anal->gp = saved_gp;
			if (saved_arena) {
				r_reg_arena_poke (core->anal->reg, saved_arena, saved_arena_size);
				R_FREE (saved_arena);
			}
		}
		core->anal->stackptr = saved_stackptr;
		r_config_set_i (core->config, "asm.lines.jmp", asm_lines);
	}
	r_config_set (core->config, "asm.bbmiddle", orig_bb_middle);
	r_core_seek (core, oseek, SEEK_SET);
}

#define P(x) (IS_PRINTABLE (x)? (x): '.')

// normalize hex.cols value to valid column count (1, 2, 4, or 8)
static int get_columns_for(int cols) {
	int c = cols / 4;
	if (c % 2) {
		c++;
	}
	if (c < 1) {
		return 1;
	}
	if (c > 8 || c == 3 || c == 5 || c == 6 || c == 7) {
		return (c >= 6) ? 8 : 4;
	}
	return c;
}

static void print_json_string(RCore *core, const char *block, int len, const char *type) {
	const char *section_name = r_core_get_section_name (core, core->addr);
	if (section_name && strlen (section_name) < 1) {
		section_name = "unknown";
	} else if (section_name) {
		// cleaning useless spaces in section name in json data.
		section_name = r_str_trim_head_ro (section_name);
		char *p;
		for (p = (char *)section_name; *p && *p != ' '; p++) {
		}
		*p = '\0';
	}
	if (!section_name) {
		section_name = "unknown";
	}
	if (!type) {
		switch (get_string_type (core->block, len)) {
		case 'w': type = "wide"; break;
		case 'a': type = "ascii"; break;
		case 'u': type = "utf"; break;
		default: type = "unknown"; break;
		}
	}
	bool is_wide = !strcmp (type, "wide");
	size_t slen = r_str_nlen (block, len);
	char *tblock = (char *)block;
	if (is_wide && len > 0) {
		int i;
		// dewide
		tblock = r_mem_dup (block, len);
		if (!tblock) {
			return;
		}
		for (i = 0; i < len; i++) {
			if (i + 1 < len && tblock[i] && !tblock[i + 1]) {
				memmove (tblock + i + 1, tblock + i + 2, len - i - 2);
			} else {
				tblock[i] = 0;
				break;
			}
		}
		slen = strlen (tblock);
	}
	PJ *pj = r_core_pj_new (core);
	pj_o (pj);
	pj_k (pj, "string");
	// TODO: add pj_kd for data to pass key (string) and value (data,len) instead of pj_ks which null terminates
	char *str = r_str_utf16_encode (tblock, slen); // XXX just block + len should be fine, pj takes care of this
	pj_raw (pj, "\"");
	pj_raw (pj, str);
	free (str);
	pj_raw (pj, "\"");
	pj_kn (pj, "offset", core->addr);
	pj_ks (pj, "section", section_name);
	pj_ki (pj, "length", slen);
	pj_ks (pj, "type", type);
	pj_end (pj);
	r_cons_println (core->cons, pj_string (pj));
	pj_free (pj);
	if (tblock != block) {
		free (tblock);
	}
}

static char *__op_refs(RCore *core, RAnalOp *op, int n) {
	RStrBuf *sb = r_strbuf_new ("");
	if (n) {
		// RList *list = r_anal_xrefs_get_from (core->anal, op->addr);
		RVecAnalRef *xrefs = r_anal_xrefs_get (core->anal, op->addr);
		if (xrefs) {
			RAnalRef *ref;
			R_VEC_FOREACH (xrefs, ref) {
				r_strbuf_appendf (sb, "0x%08" PFMT64x " ", ref->at);
			}
			RVecAnalRef_free (xrefs);
		}
	} else {
		if (op->jump != UT64_MAX) {
			r_strbuf_appendf (sb, "0x%08" PFMT64x " ", op->jump);
		}
		if (op->fail != UT64_MAX) {
			r_strbuf_appendf (sb, "0x%08" PFMT64x " ", op->fail);
		}
		if (op->ptr != UT64_MAX) {
			if (r_io_is_valid_offset (core->io, op->ptr, false)) {
				r_strbuf_appendf (sb, "0x%08" PFMT64x " ", op->ptr);
			}
		}
	}
	char *res = r_strbuf_drain (sb);
	r_str_trim (res);
	return res;
}

static void r_core_disasm_table(RCore *core, int l, const char *input) {
	int i;
	RTable *t = r_core_table_new (core, "disasm");
	const char *arg = strchr (input, ' ');
	if (arg) {
		input = arg + 1;
	}
	r_table_set_columnsf (t, "snssssss", "name", "addr", "bytes", "disasm", "comment", "esil", "refs", "xrefs");
	const int minopsz = 1;
	const int options = R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT | R_ARCH_OP_MASK_DISASM | R_ARCH_OP_MASK_ESIL;
	ut64 ea = core->addr;
	for (i = 0; i < l; i++) {
		RAnalOp *op = r_core_anal_op (core, ea, options);
		if (!op || op->size < 1) {
			i += minopsz;
			ea += minopsz;
			continue;
		}
		const char *comment = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, ea);
		// TODO parse/filter op->mnemonic for better disasm
		ut8 *bytes = malloc (op->size);
		if (!bytes) {
			break;
		}
		r_io_read_at (core->io, ea, bytes, op->size); // XXX ranalop should contain the bytes like rasmop do
		char *sbytes = r_hex_bin2strdup (bytes, op->size);
		RFlagItem *fi = r_flag_get_in (core->flags, ea);
		char *fn = fi? fi->name: "";
		const char *esil = R_STRBUF_SAFEGET (&op->esil);
		char *refs = __op_refs (core, op, 0);
		char *xrefs = __op_refs (core, op, 1);
		r_table_add_rowf (t, "sXssssss", fn, ea, sbytes, op->mnemonic, r_str_get (comment), esil, refs, xrefs);
		free (sbytes);
		free (bytes);
		free (xrefs);
		free (refs);
		ea += op->size;
		r_anal_op_free (op);
	}
	bool show_table = true;
	if (R_STR_ISNOTEMPTY (input)) {
		show_table = r_table_query (t, input);
	}
	if (show_table) {
		char *ts = r_table_tostring (t);
		r_cons_printf (core->cons, "%s", ts); // \n?
		free (ts);
	}
	r_table_free (t);
}

// the caller controls the size of the buffer is enough for the base wordsize
static ut64 read_value(const ut8 *buf, int base, int be) {
	if (base == 8) {
		return r_read_ble64 (buf, be);
	}
	if (base == 4) {
		return r_read_ble32 (buf, be) & UT32_MAX;
	}
	if (base == 2) {
		return r_read_ble16 (buf, be) & UT16_MAX;
	}
	return *buf;
}

static void cmd_pxr(RCore *core, int len, int mode, int wordsize, const char *arg) {
	PJ *pj = NULL;
	RTable *t = NULL;
	if (mode == ',') {
		t = r_core_table_new (core, "pxr");
		RTableColumnType *n = r_table_type ("number");
		RTableColumnType *s = r_table_type ("string");
		r_table_add_column (t, n, "addr", 0);
		r_table_add_column (t, n, "value", 0);
		r_table_add_column (t, s, "refs", 0);
	}
	if (mode == 'j') {
		pj = r_core_pj_new (core);
	}
	RCons *cons = core->cons;
	ut64 o_offset = core->addr;
	if (mode == 'j' || mode == ',' || mode == '*' || mode == 'q') {
		size_t i;
		const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config);
		if (pj) {
			pj_a (pj);
		}
		const ut8 *buf = core->block;

		bool withref = false;
		int end = R_MIN (core->blocksize, len);
		ut64 at = o_offset;
		for (i = 0; i + wordsize < end; i += wordsize) {
			ut64 addr = o_offset + i;
			ut64 val = read_value (buf + i, wordsize, be);
			if (pj) {
				pj_o (pj);
				pj_kn (pj, "addr", addr);
				pj_kn (pj, "value", val);
			}

			// XXX: this only works in little endian
			withref = false;
			char *refs = NULL;
			core->addr = at + i;
			if (core->print->hasrefs) {
				char *rstr = core->print->hasrefs (core->print->user, val, true);
				if (R_STR_ISNOTEMPTY (rstr)) {
					r_str_trim (rstr);
					if (pj) {
						char *ns = r_str_escape (rstr);
						pj_ks (pj, "refstr", r_str_trim_head_ro (ns));
						pj_k (pj, "ref");
						const int hex_depth = r_config_get_i (core->config, "hex.depth");
						free (r_core_anal_hasrefs_to_depth (core, val, pj, hex_depth));
						pj_end (pj);
						free (ns);
					}
					withref = true;
				}
				refs = rstr;
			}
			if (mode == '*' && R_STR_ISNOTEMPTY (refs)) {
				// Show only the mapped ones?
				r_cons_printf (core->cons, "'f pxr.%" PFMT64x "=0x%" PFMT64x "\n", val, addr);
			} else if (mode == 'q' && R_STR_ISNOTEMPTY (refs)) {
				r_cons_printf (core->cons, "%s\n", refs);
			}
			if (t) {
				r_table_add_rowf (t, "xxs", addr, val, refs);
			}
			R_FREE (refs);
			if (!withref && pj) {
				pj_end (pj);
			}
		}
		core->addr = at;
		if (t) {
			if (r_table_query (t, arg? arg + 1: NULL)) {
				char *s = r_table_tostring (t);
				r_cons_println (cons, s);
				free (s);
			}
			r_table_free (t);
		}
		if (pj) {
			pj_end (pj);
			r_cons_println (cons, pj_string (pj));
			pj_free (pj);
		}
	} else {
		const int ocols = core->print->cols;
		int bitsize = core->rasm->config->bits;
		/* Thumb is 16bit arm but handles 32bit data */
		if (bitsize == 16) {
			bitsize = 32;
		}
		core->print->cols = 1;
		core->print->flags |= R_PRINT_FLAGS_REFS;
		r_cons_break_push (cons, NULL, NULL);
		r_print_hexdump (core->print, core->addr, core->block, R_MIN (len, core->blocksize), wordsize * 8, bitsize / 8, 1);
		r_cons_break_pop (cons);
		core->print->flags &= ~R_PRINT_FLAGS_REFS;
		core->print->cols = ocols;
	}
	core->addr = o_offset;
}

#define USE_PREAD 0
static ut8 *R_NULLABLE decode_text(RCore *core, ut64 offset, size_t len, bool zeroend) {
	// out[len] is always written, so len 0 still needs a byte for it
	ut8 *out = calloc (len + 1, 10);
	if (!out) {
		return NULL;
	}
#if USE_PREAD
	const ut64 va = core->addr;
	RIOMap *map = r_io_map_get_at (core->io, va);
	int dl = 0;
	if (map) {
		ut64 pa = va - map->itv.addr + map->delta;
		dl = r_io_fd_read_at (core->io, map->fd, pa, out, len);
		if (dl < 0) {
			dl = 0;
		}
	}
	if (dl >= 0 && dl <= len) {
		out[dl] = 0;
	}
	if (zeroend) {
		len = (size_t)r_str_nlen ((const char *)out, len);
	}
#else
	RIOMap *map = r_io_map_get_at (core->io, core->addr);
	ut64 maxlen = len;
	if (map) {
		ut64 mapend = map->itv.addr + map->itv.size + map->delta;
		ut64 left = mapend - core->addr;
		maxlen = R_MIN (maxlen, left);
	}
	if (core->io && core->io->desc) {
		ut64 fsz = r_io_desc_size (core->io->desc);
		if (fsz != UT64_MAX && offset < fsz) {
			maxlen = R_MIN (maxlen, fsz - offset);
		}
	}
	len = maxlen;
	bool ret = len > 0? r_io_read_at (core->io, core->addr, out, len): false;
	if (zeroend) {
		if (ret) {
			len = (size_t)r_str_nlen ((const char *)out, len);
		} else {
			len = 0;
		}
	}
#endif
	out[len] = 0;
	if (core->charset_session && core->print->charset_decode) {
		ut8 *decoded = r_muta_session_decode_string (core->charset_session, out, len, core->print->charset_decode, core->print->charset_ctx);
		if (decoded) {
			free (out);
			out = decoded;
		}
	}
	return out;
}

static bool cmd_pi(RCore *core, const char *input, int len, int l, ut8 *block) {
	// len is block_len
	char ch = input[1];
	if (ch == '+' || ch == '-' || isdigit (ch)) {
		ch = ' ';
		l = r_num_math (core->num, input + 1);
	}
	switch (ch) {
	case '?':
		r_cons_cmd_help (core->cons, help_msg_pi);
		break;
	case 'u': // "piu" disasm until given optype
	{
		int optype = -1;
		ut32 mask = R_ANAL_OP_TYPE_MASK;
		char print_type = 0;
		const char *_input = input;
		if (_input[2] && _input[2] != ' ') {
			print_type = _input[2];
			_input++;
		}
		if (_input[2] && _input[3]) {
			// TODO: add limit as arg
			char *instruction = r_str_word_get_first (_input + 3);
			optype = r_anal_optype_from_string (instruction);
			if (optype == -1) {
				optype = R_ANAL_OP_TYPE_RET;
			} else if (!(optype & R_ANAL_OP_TYPE_COND)) {
				// Ignore COND when the conditional form has no distinct name.
				const char *conditional = r_anal_optype_tostring (optype | R_ANAL_OP_TYPE_COND);
				if (!strcmp (instruction, conditional)) {
					mask &= ~R_ANAL_OP_TYPE_COND;
				}
			}
			free (instruction);
		} else {
			optype = R_ANAL_OP_TYPE_RET;
		}
		disasm_until_optype (core, core->addr, print_type, optype, mask, 1024);
	}
	break;
	case 'x': // "pix"
		__cmd_pad (core, r_str_trim_head_ro (input + 2));
		break;
	case 'a': // "pia" is like "pda", but with "pi" output
		if (l != 0) {
			r_core_print_disasm_all (core, core->addr, l, len, 'i');
		}
		break;
	case 'j': // pij is the same as pdj
		if (l != 0) {
			cmd_pdj (core, input + 2, block);
		}
		break;
	case 'd': // "pid" is the same as pdi
		if (l != 0) {
			r_core_disasm_pdi (core, l, 0, 0);
		}
		break;
	case 'E': // "piE"
		switch (input[2]) {
		case 0:
		case ' ':
			if (l != 0) {
				r_core_disasm_pdi (core, 0, l, 'e');
			}
			break;
		case 'q':
			{
				const bool orig = r_config_get_b (core->config, "asm.addr");
				r_config_set_b (core->config, "asm.addr", false);
				if (l != 0) {
					r_core_disasm_pdi (core, 0, l, 'e');
				}
				r_config_set_b (core->config, "asm.addr", orig);
			}
			break;
		case '?':
			r_cons_cmd_help (core->cons, help_msg_piE);
			break;
		}
		break;
	case 'e': // "pie"
		if (strchr (input + 2, '?')) { // "pie?"
			r_cons_cmd_help (core->cons, help_msg_pie);
		} else if (input[2] == 'b') { // "pieb"
			RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, 0);
			if (fcn) {
				r_core_cmd0 (core, "pie $Fi");
			} else {
				R_LOG_ERROR ("no function to pieb in 0x%08" PFMT64x, core->addr);
			}
		} else if (input[2] == 'f') { // "pief"
			const bool asm_addr = r_config_get_b (core->config, "asm.addr");
			if (input[3] == 'q') { // "piefq"
				r_config_set_b (core->config, "asm.addr", false);
			}
			ut64 orig = core->addr;
			RAnalBlock *bb;
			RAnalBlock **iter;
			RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, orig, 0);
			if (fcn) {
				R_VEC_FOREACH (&fcn->bbs, iter) {
					bb = *iter;
					r_core_seek (core, orig, true);
					r_core_disasm_pdi (core, bb->ninstr, 0, 'e');
				}
				r_core_seek (core, orig, true);
			}
			r_config_set_b (core->config, "asm.addr", asm_addr);
		} else if (input[2] == 'q') { // "pieq"
			const bool orig = r_config_get_b (core->config, "asm.addr");
			r_config_set_b (core->config, "asm.addr", false);
			if (l != 0) {
				r_core_disasm_pdi (core, l, 0, 'e');
			}
			r_config_set_b (core->config, "asm.addr", orig);
		} else {
			if (l != 0) {
				r_core_disasm_pdi (core, l, 0, 'e');
			}
		}
		break;
	case 'f': // "pif"
		if (input[2] == '?') { // "pif?"
			r_cons_cmd_help (core->cons, help_msg_pif);
		} else if (input[2] == 'j') {
			r_core_cmdf (core, "pdfj%s", input + 3);
		} else if (input[2] == 'c') { // "pifc"
			PJ *pj = NULL;

			// check for bounds
			if (input[3] != 0) {
				if (input[3] == 'j') { // "pifcj"
					pj = r_core_pj_new (core);
					pj_a (pj);
				}
			}
			// get function in current offset
			RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM);

			// validate that a function was found in the given address
			if (!f) {
				// print empty json object
				if (pj) {
					pj_end (pj);
					r_cons_println (core->cons, pj_string (pj));
					pj_free (pj);
				}
				break;
			}

			// get all the calls of the function
			RVecAnalRef *refs = r_core_anal_fcn_get_calls (core, f);

			// sanity check
			if (refs && !RVecAnalRef_empty (refs)) {
				// store current configurations
				RConfigHold *hc = r_config_hold_new (core->config);
				r_config_hold (hc, "asm.addr", "asm.comments", "asm.tabs", "asm.bytes", "emu.str", NULL);

				// temporarily replace configurations
				r_config_set_b (core->config, "asm.addr", false);
				r_config_set_b (core->config, "asm.comments", false);
				r_config_set_i (core->config, "asm.tabs", 0);
				r_config_set_b (core->config, "asm.bytes", false);
				r_config_set_b (core->config, "emu.str", false);

				// iterate over all call references
				RAnalRef *refi;
				R_VEC_FOREACH (refs, refi) {
					if (pj) {
						RAnalFunction *f = r_anal_get_fcn_in (core->anal, refi->addr, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM);
						char *dst = f? strdup (f->name): r_str_newf ("0x%08" PFMT64x, refi->addr);
						char *dst2 = NULL;
						RAnalOp *op = r_core_anal_op (core, refi->addr, R_ARCH_OP_MASK_BASIC);
						RBinReloc *rel = r_core_getreloc (core, refi->addr, op? op->size: 1);
						if (rel) {
							if (rel->import) {
								dst2 = r_bin_name_tostring (rel->import->name);
							} else if (rel->symbol) {
								dst2 = r_bin_name_tostring (rel->symbol->name);
							}
						} else {
							dst2 = dst;
						}
						pj_o (pj);
						pj_ks (pj, "dest", dst2);
						pj_kn (pj, "addr", refi->addr);
						pj_kn (pj, "at", refi->at);
						pj_end (pj);
						r_anal_op_free (op);
						free (dst);
					} else {
						char *s = r_core_cmd_strf (core, "pdi %i @ 0x%08" PFMT64x, 1, refi->at);
						r_cons_printf (core->cons, "%s", s);
						free (s);
					}
				}

				// restore saved configuration
				r_config_hold_restore (hc);
				r_config_hold_free (hc);
			}
			RVecAnalRef_free (refs);

			// print json object
			if (pj) {
				pj_end (pj);
				r_cons_println (core->cons, pj_string (pj));
				pj_free (pj);
			}
		} else if (l != 0) {
			RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM);
			if (f) {
				ut32 bsz = core->blocksize;
				// int fsz = r_anal_function_realsize (f);
				int fsz = r_anal_function_linear_size (f); // we want max-min here
				r_core_block_size (core, fsz);
				r_core_print_disasm_instructions (core, fsz, 0);
				r_core_block_size (core, bsz);
			} else {
				r_core_print_disasm_instructions (core, core->blocksize, l);
			}
		}
		break;
	case 'r': // "pir"
	{
		RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM);
		if (f) {
			func_walk_blocks (core, f, input[2], 'I', input[2] == '.');
		} else {
			R_LOG_ERROR ("Cannot find function at 0x%08" PFMT64x, core->addr);
			r_core_return_value (core, 0);
		}
	}
	break;
	case 'b': // "pib"
	{
		RAnalBlock *b = r_anal_bb_from_offset (core->anal, core->addr);
		if (b) {
			r_core_print_disasm_instructions (core, b->size - (core->addr - b->addr), 0);
		} else {
			R_LOG_ERROR ("Cannot find function at 0x%08" PFMT64x, core->addr);
			r_core_return_value (core, 0);
		}
	}
	break;
	default: // "pi"
		if (l != 0) {
			r_core_print_disasm_instructions (core, 0, l);
		}
		break;
	}
	return false;
}

static void core_print_decompile(RCore *core, const char *input) {
	int i, count = r_num_get (core->num, input);
	if (count < 1) {
		count = 1;
	}
	ut64 addr = core->addr;
	int minopsize = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
	const int bits = r_config_get_i (core->config, "asm.bits");
	RCons *cons = core->cons;
	REsilC *ec = r_esil_toc_new (core->anal, bits);
	for (i = 0; i < count; i++) {
		RAnalOp *op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_ESIL);
		if (!op) {
			addr += minopsize;
			continue;
		}
		const char *es = R_STRBUF_SAFEGET (&op->esil);
		r_esil_set_pc (ec->esil, addr);
		r_cons_printf (cons, "addr_0x%08" PFMT64x "_0: // %s\n", addr, es);
		char *cstr = r_esil_toc (ec, es);
		if (cstr) {
			r_cons_printf (cons, "%s", cstr);
			free (cstr);
		}
		addr += (op->size > 0)? op->size: minopsize;
		r_anal_op_free (op);
	}
	r_esil_toc_free (ec);
}

static void cmd_print_pcA(RCore *core, ut64 addr, const ut8 *data, int len) {
	RStrBuf *sb = r_strbuf_new ("");
	if (!sb) {
		return;
	}
	r_strbuf_appendf (sb, "sub_0x%08" PFMT64x ":\n", addr);
	int i, j;
	for (i = 0; i < len; i++) {
		RAnalOp asmop = {0};
		(void)r_asm_disassemble (core->rasm, &asmop, data + i, len - i);
		int sz = asmop.size;
		if (sz < 1) {
			sz = 1;
		}
		r_strbuf_append (sb, " .byte ");
		for (j = 0; j < sz; j++) {
			r_strbuf_appendf (sb, "%s0x%02x", j? ", ": "", data[i]);
			i++;
		}
		r_strbuf_appendf (sb, "  // %s\n", asmop.mnemonic);
		i--;
		r_anal_op_fini (&asmop);
	}
	r_strbuf_appendf (sb, ".equ shellcode_len, %d\n", len);
	char *s = r_strbuf_drain (sb);
	if (s) {
		r_cons_print (core->cons, s);
		free (s);
	}
}

static void cmd_print_pxb(RCore *core, const ut8 *data, int len, const char *input) {
	const int cols = r_config_get_i (core->config, "hex.cols");
	ut32 n;
	ut64 n64;
	int columns = get_columns_for (cols);
	int lastc = columns - 1;
	int i, c;
	RStrBuf *sb = r_strbuf_new ("");
	char buf[32];
	const bool be = r_config_get_b (core->config, "cfg.bigendian");
	for (i = c = 0; i < len; i++, c++) {
		if (c == 0) {
			ut64 ea = core->addr + i;
			if (core->print->pava) {
				r_io_p2v (core->io, ea, &ea);
			}
			r_print_section_strbuf (core->print, sb, ea);
			r_print_offset_strbuf (core->print, sb, ea, 0, 0, NULL);
		}
		r_str_bits (buf, data + i, 8, NULL);

		// split bits
		memmove (buf + 5, buf + 4, 5);
		buf[4] = 0;
		r_print_cursor_strbuf (core->print, sb, i, 1, 1);
		if (input[1] == 'B') {
			r_str_replace_ch (buf, '0', '.', true);
			r_str_replace_ch (buf + 5, '0', '.', true);
		}
		r_strbuf_appendf (sb, "%s_%s  ", buf, buf + 5);
		r_print_cursor_strbuf (core->print, sb, i, 1, 0);
		if (c == lastc) {
			const ut8 *b = data + i - lastc;
			switch (columns) {
			case 1:
				n = b[0];
				r_strbuf_appendf (sb, "0x%02x  %c\n", n, P (b[0]));
				break;
			case 2:
				n = r_read_be16 (b);
				r_strbuf_appendf (sb, "0x%04x  %c%c\n", n, P (b[0]), P (b[1]));
				break;
			case 4:
				n = r_read_be32 (b);
				if (be) {
					n = r_read_be32 (&n);
				}
				r_strbuf_appendf (sb, "0x%08x  %c%c%c%c\n", n,
					P (b[0]), P (b[1]), P (b[2]), P (b[3]));
				break;
			case 8:
				n64 = r_read_be64 (b);
				if (be) {
					n64 = r_read_be64 (&n64);
				}
				r_strbuf_appendf (sb, "0x%016" PFMT64x "  %c%c%c%c%c%c%c%c\n", n64,
					P (b[0]), P (b[1]), P (b[2]), P (b[3]),
					P (b[4]), P (b[5]), P (b[6]), P (b[7]));
				break;
			}
			c = -1;
		}
	}
	char *s = r_strbuf_drain (sb);
	r_cons_print (core->cons, s);
	free (s);
}
#undef P

static void bitimage(RCore *core, const ut8 *data, size_t data_size, bool unicode) {
	if (!data || data_size < 1) {
		return;
	}
	const int cols = r_config_get_i (core->config, "hex.cols");
	if (cols < 1) {
		return;
	}
	const size_t row_bytes = ((size_t)cols + 7) / 8;
	if (data_size < row_bytes) {
		return;
	}
	size_t stride = r_config_get_i (core->config, "hex.stride");
	if (!stride) {
		stride = row_bytes;
	} else if (stride < row_bytes) {
		R_LOG_ERROR ("hex.stride must fit hex.cols pixels");
		return;
	}
	RStrBuf *sb = r_strbuf_new ("");
	const size_t rows = 1 + (data_size - row_bytes) / stride;
	size_t y;
	for (y = 0; y < rows; y += unicode? 2: 1) {
		int x;
		for (x = 0; x < cols; x++) {
			const ut8 mask = 0x80 >> (x & 7);
			unsigned pixel = !!(data[y * stride + x / 8] & mask);
			if (unicode) {
				if (y + 1 < rows && (data[(y + 1) * stride + x / 8] & mask)) {
					pixel |= 2;
				}
				r_strbuf_append (sb, (const char *[]) {" ", "▀", "▄", "█"}[pixel]);
			} else {
				r_strbuf_append (sb, pixel? "##": "  ");
			}
		}
		r_strbuf_append (sb, "\n");
	}
	r_cons_print (core->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
}

static void cmd_pri_image(RCore *core, const ut8 *buf, size_t bsz, int cols, int mode, int components) {
	char *s = r_cons_image (buf, bsz, cols, mode, components);
	if (s) {
		r_cons_print (core->cons, s);
	}
	free (s);
}

static void cmd_pri(RCore *core, const char *input, int l) {
	int cols = r_config_get_i (core->config, "hex.cols");
	bool has_color = r_config_get_i (core->config, "scr.color") > 0;
	size_t bsz = core->blocksize;
	ut8 *buf = r_core_readblock (core, bsz);
	if (!buf) {
		return;
	}
	switch (input[2]) {
	case '?':
		r_cons_cmd_help (core->cons, help_msg_pri);
		break;
	case 'n':
		cmd_printmsg (core, input + 4);
		break;
	case '1':
		if (input[3] == '?' || (input[3] == 'u' && input[4] == '?')) {
			r_cons_cmd_help_match (core->cons, help_msg_pri, "pri1", 0, true);
		} else {
			bitimage (core, buf, R_MIN (bsz, (size_t)l), input[3] == 'u');
		}
		break;
	case '2': // "pri2"
		if (l) {
			if (input[3] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_p, "pr2", 0, true);
			} else {
				RConsContext *c = core->cons->context;
				const char **colors = (const char *[]){
					c->pal.mov, // black
					c->pal.nop, // dark
					c->pal.cmp, // light
					c->pal.jmp, // white
				};
				const int cols = r_config_get_i (core->config, "hex.cols");
				r_print_2bpp_tiles (core->print, buf, l - 1, cols / 4, colors);
			}
		}
		break;
	case '3': // "pri3" [file]
		if (input[3] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_p, "pr3", 0, true);
		} else if (input[3] == ' ') {
			char *data = r_file_slurp (input + 4, NULL);
			if (data) {
				char *res = r_print_stereogram (data, 78, 20);
				char *out = r_print_stereogram_render (core->print, res);
				r_cons_println (core->cons, out);
				free (out);
				free (res);
				free (data);
			} else {
				R_LOG_ERROR ("Could not open '%s'", input + 2);
			}
		} else {
			char *res = r_print_stereogram_bytes (buf, l);
			char *out = r_print_stereogram_render (core->print, res);
			r_cons_println (core->cons, out);
			free (out);
			free (res);
		}
		break;
	case 'a':
	case 'b':
	case 'c':
	case 'm':
		if (input[3] == '?' || (input[3] == '4' && input[4] == '?')) {
			const char command[] = { 'p', 'r', 'i', input[2], 0 };
			r_cons_cmd_help_match (core->cons, help_msg_pri, command, 0, true);
		} else {
			const int mode = has_color? input[2]: (input[2] == 'b'? 'B': 'a');
			cmd_pri_image (core, buf, bsz, cols, mode, input[3] == '4'? 4: 3);
		}
		break;
	case 'g': // gresycale
		cmd_pri_image (core, buf, bsz, cols, 'g', 3);
		break;
	case 's': // sixel
		cmd_pri_image (core, buf, bsz, cols, 's', 3);
		break;
	case '4':
		cmd_pri_image (core, buf, bsz, cols, 'r', 4);
		break;
	case 'r':
	default:
		cmd_pri_image (core, buf, bsz, cols, has_color? 'r': 'a', 3);
		break;
	}
	free (buf);
}

static bool check_string_pointer(RCore *core, ut64 addr) {
	ut8 buf[16];
	r_io_read_at (core->io, addr, buf, sizeof (buf));
	ut64 p64 = r_read_le64 (buf);
	ut64 p32 = (ut64)r_read_le32 (buf);
	ut64 prel = core->addr + (st32)r_read_le32 (buf);
	return check_string_at (core, p64, true)
		|| check_string_at (core, p32, true)
		|| check_string_at (core, prel, true);
}

static void cmd_psa(RCore *core, const char *_) {
	bool found = check_string_at (core, core->addr, true) || check_string_pointer (core, core->addr);
	r_core_return_value (core, found? R_CMD_RC_SUCCESS: R_CMD_RC_FAILURE);
}

static void core_print_string_or_json(RCore *core, const ut8 *data, int len, const char *type, int options, bool json) {
	if (json) {
		print_json_string (core, (const char *)data, len, type);
	} else {
		r_print_string (core->print, core->addr, data, len, options);
	}
}

static bool append_cursor_char(RPrint *p, int idx, char ch, RStrBuf *sb) {
	return r_print_cursor_strbuf (p, sb, idx, 1, 1)
		&& r_strbuf_appendf (sb, "%c", ch)
		&& r_print_cursor_strbuf (p, sb, idx, 1, 0);
}

static void cmd_print_psb(RCore *core, const ut8 *block, int len, bool quiet) {
	RStrBuf *sb = r_strbuf_new ("");
	if (!sb) {
		return;
	}
	if (!quiet) {
		r_print_offset_strbuf (core->print, sb, core->addr, 0, 0, NULL);
	}
	bool hasnl = false;
	int i;
	for (i = 0; i < len; i++) {
		const char ch = (char)block[i];
		if (ch == '\n') {
			r_strbuf_append (sb, "\n");
			if (!quiet) {
				r_print_offset_strbuf (core->print, sb, core->addr + i, 0, 0, NULL);
			}
			hasnl = true;
			continue;
		}
		if (!ch) {
			if (core->print->cur_enabled && core->print->cur == i) {
				append_cursor_char (core->print, i, '.', sb);
			}
			if (!hasnl) {
				r_strbuf_append (sb, "\n");
				if (!quiet) {
					r_print_offset_strbuf (core->print, sb, core->addr + i, 0, 0, NULL);
				}
			}
			hasnl = true;
			continue;
		}
		hasnl = false;
		if (IS_PRINTABLE (ch)) {
			if (core->print->cur_enabled && core->print->cur == i) {
				append_cursor_char (core->print, i, ch, sb);
			} else {
				r_strbuf_appendf (sb, "%c", ch);
			}
		} else if (core->print->cur_enabled && core->print->cur == i) {
			append_cursor_char (core->print, i, '.', sb);
		}
	}
	r_cons_print (core->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
}

static void print_pascal_string(RCore *core, const ut8 *data, const int data_len, const char *input, int len) {
	int disp = 1;
	int slen = 0;
	int options = R_PRINT_STRING_ZEROEND;
	ut32 rawlen = 0;
	bool dojson = false;
	if (input[0] == 'p') {
		input++;
	}
	switch (input[0]) {
	case 'w': // pspw
		options |= R_PRINT_STRING_WIDE;
		input++;
		break;
	case 'W': // pspW
		options |= R_PRINT_STRING_WIDE32;
		input++;
		break;
	}
	switch (input[0]) {
	case '?': // "psp?"
		r_cons_cmd_help (core->cons, help_msg_psp);
		return;
	case '0': // "psp0"
		return;
	case '1': // "psp1"
		disp = 1;
		input++;
		break;
	case '2': // "psp2"
		disp = 2;
		input++;
		break;
	case '4': // "psp4"
		disp = 4;
		input++;
		break;
	case ' ':
		input++;
		break;
	}
	if (len < 1) {
		return;
	}
	if (input[0] == 'j') {
		dojson = true;
	}
	if (!data || data_len < disp) {
		return;
	}
	const bool be = r_config_get_b (core->config, "cfg.bigendian");
	switch (disp) {
	case 2:
		rawlen = r_read_ble16 (data, be);
		break;
	case 4:
		rawlen = r_read_ble32 (data, be);
		break;
	default:
		rawlen = data[0];
		break;
	}
	const ut32 maxlen = (ut32)(data_len - disp);
	if (rawlen <= maxlen && rawlen <= INT_MAX) {
		slen = (int)rawlen;
		const char *arg = ((options & R_PRINT_STRING_WIDE) == R_PRINT_STRING_WIDE)? "wide": ((options & R_PRINT_STRING_WIDE32) == R_PRINT_STRING_WIDE32)? "wide32" : NULL;
		core_print_string_or_json (core, data + disp, slen, arg, options, dojson);
		core->num->value = slen;
	} else {
		R_LOG_WARN ("String longer than current block");
		core->num->value = 0; // error
	}
}

static void cmd_pxe(RCore *core, const char *input, int len) {
	if (input[1] == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_px, "pxe", 0, false);
		return;
	}
	if (len < 1) {
		return;
	}
	// Emoji lookup table: each entry is a 2-byte suffix for UTF-8 emoji (0xF0 0x9F + suffix)
	// Maps byte value 0x00-0xFF to emoji characters in the range U+1F300-U+1F585
	// Each emoji at index i is stored at positions i*2 and i*2+1
	static const ut8 emoji[512] = {
		0x8c,0x80, 0x8c,0x82, 0x8c,0x85, 0x8c,0x88, 0x8c,0x99, 0x8c,0x9e, 0x8c,0x9f, 0x8c,0xa0,
		0x8c,0xb0, 0x8c,0xb1, 0x8c,0xb2, 0x8c,0xb3, 0x8c,0xb4, 0x8c,0xb5, 0x8c,0xb7, 0x8c,0xb8,
		0x8c,0xb9, 0x8c,0xba, 0x8c,0xbb, 0x8c,0xbc, 0x8c,0xbd, 0x8c,0xbe, 0x8c,0xbf, 0x8d,0x80,
		0x8d,0x81, 0x8d,0x82, 0x8d,0x83, 0x8d,0x84, 0x8d,0x85, 0x8d,0x86, 0x8d,0x87, 0x8d,0x88,
		0x8d,0x89, 0x8d,0x8a, 0x8d,0x8b, 0x8d,0x8c, 0x8d,0x8d, 0x8d,0x8e, 0x8d,0x8f, 0x8d,0x90,
		0x8d,0x91, 0x8d,0x92, 0x8d,0x93, 0x8d,0x94, 0x8d,0x95, 0x8d,0x96, 0x8d,0x97, 0x8d,0x98,
		0x8d,0x9c, 0x8d,0x9d, 0x8d,0x9e, 0x8d,0x9f, 0x8d,0xa0, 0x8d,0xa1, 0x8d,0xa2, 0x8d,0xa3,
		0x8d,0xa4, 0x8d,0xa5, 0x8d,0xa6, 0x8d,0xa7, 0x8d,0xa8, 0x8d,0xa9, 0x8d,0xaa, 0x8d,0xab,
		0x8d,0xac, 0x8d,0xad, 0x8d,0xae, 0x8d,0xaf, 0x8d,0xb0, 0x8d,0xb1, 0x8d,0xb2, 0x8d,0xb3,
		0x8d,0xb4, 0x8d,0xb5, 0x8d,0xb6, 0x8d,0xb7, 0x8d,0xb8, 0x8d,0xb9, 0x8d,0xba, 0x8d,0xbb,
		0x8d,0xbc, 0x8e,0x80, 0x8e,0x81, 0x8e,0x82, 0x8e,0x83, 0x8e,0x84, 0x8e,0x85, 0x8e,0x88,
		0x8e,0x89, 0x8e,0x8a, 0x8e,0x8b, 0x8e,0x8c, 0x8e,0x8d, 0x8e,0x8e, 0x8e,0x8f, 0x8e,0x92,
		0x8e,0x93, 0x8e,0xa0, 0x8e,0xa1, 0x8e,0xa2, 0x8e,0xa3, 0x8e,0xa4, 0x8e,0xa5, 0x8e,0xa6,
		0x8e,0xa7, 0x8e,0xa8, 0x8e,0xa9, 0x8e,0xaa, 0x8e,0xab, 0x8e,0xac, 0x8e,0xad, 0x8e,0xae,
		0x8e,0xaf, 0x8e,0xb0, 0x8e,0xb1, 0x8e,0xb2, 0x8e,0xb3, 0x8e,0xb4, 0x8e,0xb5, 0x8e,0xb7,
		0x8e,0xb8, 0x8e,0xb9, 0x8e,0xba, 0x8e,0xbb, 0x8e,0xbd, 0x8e,0xbe, 0x8e,0xbf, 0x8f,0x80,
		0x8f,0x81, 0x8f,0x82, 0x8f,0x83, 0x8f,0x84, 0x8f,0x86, 0x8f,0x87, 0x8f,0x88, 0x8f,0x89,
		0x8f,0x8a, 0x90,0x80, 0x90,0x81, 0x90,0x82, 0x90,0x83, 0x90,0x84, 0x90,0x85, 0x90,0x86,
		0x90,0x87, 0x90,0x88, 0x90,0x89, 0x90,0x8a, 0x90,0x8b, 0x90,0x8c, 0x90,0x8d, 0x90,0x8e,
		0x90,0x8f, 0x90,0x90, 0x90,0x91, 0x90,0x92, 0x90,0x93, 0x90,0x94, 0x90,0x95, 0x90,0x96,
		0x90,0x97, 0x90,0x98, 0x90,0x99, 0x90,0x9a, 0x90,0x9b, 0x90,0x9c, 0x90,0x9d, 0x90,0x9e,
		0x90,0x9f, 0x90,0xa0, 0x90,0xa1, 0x90,0xa2, 0x90,0xa3, 0x90,0xa4, 0x90,0xa5, 0x90,0xa6,
		0x90,0xa7, 0x90,0xa8, 0x90,0xa9, 0x90,0xaa, 0x90,0xab, 0x90,0xac, 0x90,0xad, 0x90,0xae,
		0x90,0xaf, 0x90,0xb0, 0x90,0xb1, 0x90,0xb2, 0x90,0xb3, 0x90,0xb4, 0x90,0xb5, 0x90,0xb6,
		0x90,0xb7, 0x90,0xb8, 0x90,0xb9, 0x90,0xba, 0x90,0xbb, 0x90,0xbc, 0x90,0xbd, 0x90,0xbe,
		0x91,0x80, 0x91,0x82, 0x91,0x83, 0x91,0x84, 0x91,0x85, 0x91,0x86, 0x91,0x87, 0x91,0x88,
		0x91,0x89, 0x91,0x8a, 0x91,0x8b, 0x91,0x8c, 0x91,0x8d, 0x91,0x8e, 0x91,0x8f, 0x91,0x90,
		0x91,0x91, 0x91,0x92, 0x91,0x93, 0x91,0x94, 0x91,0x95, 0x91,0x96, 0x91,0x97, 0x91,0x98,
		0x91,0x99, 0x91,0x9a, 0x91,0x9b, 0x91,0x9c, 0x91,0x9d, 0x91,0x9e, 0x91,0x9f, 0x91,0xa0,
		0x91,0xa1, 0x91,0xa2, 0x91,0xa3, 0x91,0xa4, 0x91,0xa5, 0x91,0xa6, 0x91,0xa7, 0x91,0xa8,
		0x91,0xa9, 0x91,0xaa, 0x91,0xae, 0x91,0xaf, 0x91,0xba, 0x91,0xbb, 0x91,0xbc, 0x91,0xbd,
		0x91,0xbe, 0x91,0xbf, 0x92,0x80, 0x92,0x81, 0x92,0x82, 0x92,0x83, 0x92,0x84, 0x92,0x85
	};
	int cols = core->print->cols;
	if (cols < 1) {
		cols = 1;
	}
	ut8 *block = malloc (len);
	if (!block) {
		return;
	}
	ut64 at = core->addr;
	if (!r_io_read_at (core->io, at, block, len)) {
		R_LOG_ERROR ("Unable to read at 0x%08"PFMT64x, at);
		free (block);
		return;
	}
	RStrBuf *sb = r_strbuf_new ("");
	int i, j;
	for (i = 0; i < len; i += cols) {
		r_print_addr_strbuf (core->print, sb, at + i);
		for (j = i; j < i + cols; j++) {
			if (j < len) {
				const ut8 bj = block[j];
				r_strbuf_appendf (sb, "\xf0\x9f%c%c ", emoji[bj * 2], emoji[bj * 2 + 1]);
			} else {
				r_strbuf_append (sb, "  ");
			}
		}
		r_strbuf_append (sb, " ");
		for (j = i; j < len && j < i + cols; j++) {
			r_print_byte_strbuf (core->print, sb, at + j, "%c", j, block[j]);
		}
		r_strbuf_append (sb, "\n");
	}
	free (block);
	char *s = r_strbuf_drain (sb);
	r_cons_print (core->cons, s);
	free (s);
}

static void p8fm(RCore *core, ut64 addr, int mode) {
	if (mode == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_p8, "p8fm", 0, false);
		return;
	}
	RAnalFunction *fcn = r_anal_get_function_at (core->anal, addr);
	if (!fcn) {
		R_LOG_ERROR ("Cannot p8fm at 0x%08" PFMT64x, addr);
		return;
	}
	RStrBuf *sbb = r_strbuf_new (""); // bytes
	RStrBuf *sbm = r_strbuf_new (""); // mask
	ut64 minat = r_anal_function_min_addr (fcn);
	ut64 maxat = r_anal_function_max_addr (fcn);
	bool linear = true;
	ut64 at;
	for (at = minat; at < maxat; at++) {
		RAnalBlock *bb = r_anal_bb_from_offset (core->anal, at);
		if (bb) {
			char *bbdata = r_core_cmd_strf (core, "'0x%" PFMT64x "'abm", at);
			r_str_trim (bbdata);
			char *bbmask = strchr (bbdata, ':');
			if (bbmask) {
				*bbmask++ = 0;
				r_strbuf_append (sbb, bbdata);
				r_strbuf_append (sbm, bbmask);
			} else {
				R_LOG_ERROR ("Unexpected output from abm: (0x%08" PFMT64x ")=(%s)", at, bbdata);
			}
			free (bbdata);
			at = bb->addr + bb->size - 1;
		} else {
			// data gap.. skipping byte
			r_strbuf_append (sbb, "00");
			r_strbuf_append (sbm, "00");
			linear = false;
		}
	}

	char *sb = r_strbuf_drain (sbb);
	char *sm = r_strbuf_drain (sbm);
	if (mode == 'j') {
		PJ *pj = r_core_pj_new (core);
		pj_o (pj);
		pj_ks (pj, "type", "function");
		pj_kb (pj, "linear", linear);
		pj_kn (pj, "addr", fcn->addr);
		pj_kn (pj, "size", maxat - minat);
		pj_ks (pj, "data", sb);
		pj_ks (pj, "mask", sm);
		pj_end (pj);
		char *s = pj_drain (pj);
		r_cons_println (core->cons, s);
		free (s);
	} else {
		r_cons_printf (core->cons, "%s:%s\n", sb, sm);
	}
	free (sb);
	free (sm);
}

static int cmd_pd(RCore *core, const char *input, int len, int l, ut8 *block) {
	int ret = 0;
	const size_t addrbytes = core->io->addrbytes;
	ut64 use_blocksize = core->blocksize;
	ut8 bw_disassemble = false;
	ut32 pd_result = false, processed_cmd = false;
	bool formatted_json = false;
	const bool asm_addr_segment = r_config_get_b (core->config, "asm.addr.segment");
	if (input[1] && input[2]) {
		// "pd--" // context disasm
		if (!strncmp (input + 1, "--", 2)) {
			char *offs = r_str_newf ("%s", input + 2);
			if (offs) {
				ut64 sz = r_num_math (core->num, offs);
				char *fmt;
				char *next;
				if (((st64)sz * -1) > core->addr) {
					// the offset is smaller than the negative value
					// so only print -offset
					fmt = r_str_newf ("d %" PFMT64d, -1 * core->addr);
					next = r_str_newf ("d %s", input + 3);
				} else {
					fmt = r_str_newf ("d %s", input + 2);
					next = r_str_newf ("d %s", input + 3);
				}
				if (fmt && next) {
					cmd_print (core, fmt);
					cmd_print (core, next);
				}
				free (fmt);
				free (next);
				free (offs);
			}
			ret = 0;
			goto beach;
		}
	}

	if (input[1] == 'x') { // pdx
		__cmd_pad (core, r_str_trim_head_ro (input + 2));
		return 0;
	}

	const char *sp = (input[1] == '.' || input[1] == '+')
		? input + 2
		: strchr (input + 1, ' ');

	if (isdigit (input[1])) {
		sp = input + 1;
	} else if (!sp && input[1] == '-') {
		sp = input + 1;
	}
	if (sp) {
		int n = (int)r_num_math (core->num, r_str_trim_head_ro (sp));
		// int n = (int) r_num_math (NULL, r_str_trim_head_ro (sp));
		if (!n) {
			goto beach;
		}
		use_blocksize = n;
	}

	int mbs = core->blocksize_max;
	if (core->blocksize_max < use_blocksize && (int)use_blocksize < -mbs) {
		R_LOG_ERROR ("Block size is too large (%" PFMT64u "<%" PFMT64u "). Did you mean 'p%c @ 0x%08" PFMT64x "' instead?",
			(ut64)core->blocksize_max,
			(ut64)use_blocksize,
			input[0],
			(ut64)use_blocksize);
		goto beach;
	} else if (core->blocksize_max < use_blocksize && (int)use_blocksize > -mbs) {
		bw_disassemble = true;
		l = use_blocksize; // negative
		use_blocksize = (ut64) - (st64)use_blocksize;
	} else {
		l = use_blocksize;
	}
	// may be unnecessary, fixes 'pd 1;pdj 100;pd 1' bug
#if 0
	core->addr = at; // "pd" doesnt know about the current offset for pd -X
#endif
	r_core_block_read (core);

	switch (input[1]) {
	case 'C': // "pdC"
		r_core_disasm_pdi (core, l, 0, 'C');
		pd_result = false;
		processed_cmd = true;
		break;
	case 'v': // "pdv" // east decompiler
	case 'd': // "pdd" // r2dec
	case 'z': // "pdz" // retdec
	case 'g': // "pdg" // r2ghidra
	case 'w': // "pdw" // r2zword
	{
		char cmd_name[4] = { 'p', 'd', input[1], '\0' };
		if (!print_fallbackcmd (core, cmd_name)) {
			R_LOG_ERROR ("Missing plugin for '%s'", cmd_name);
		}
		r_core_return_code (core, 1);
		processed_cmd = true;
		break;
	}
	case ':': // "pd:"
		if (input[2] == '?') {
			// nothing
		} else if (!input[2]) {
			r_core_cmd0 (core, "pd:?");
		} else {
			// "d:g" is the base key of pd:g, pd:gj and pd:g?
			char cmd_name[5];
			snprintf (cmd_name, sizeof (cmd_name), "p%.3s", input);
			if (!print_fallbackcmd (core, cmd_name)) {
				R_LOG_ERROR ("Unknown subcommand");
			}
		}
		return 0;
	case ',': // "pd,"
	case 't': // "pdt" // R_DEPRECATE pdt imho
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pd,", 0, true);
			return 0;
		} else {
			r_core_disasm_table (core, l, r_str_trim_head_ro (input + 2));
			pd_result = 0;
			processed_cmd = true;
		}
		break;
	case 'k': // "pdk" -print class
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdk", 0, true);
			return 0;
		} else {
			int len = 0;
			ut64 at = findClassBounds (core, r_str_trim_head_ro (input + 2), &len);
			return r_core_cmdf (core, "pD %d @ %" PFMT64u, len, at);
		}
		break;
	case 'i': // "pdi" // "pDi"
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdi", 0, true);
			return 0;
		} else {
			processed_cmd = true;
			if (*input == 'D') {
				r_core_disasm_pdi (core, 0, l, 0);
			} else {
				r_core_disasm_pdi (core, l, 0, 0);
			}
			pd_result = false;
		}
		break;
	case 'a': // "pda"
		processed_cmd = true;
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pda", 0, false);
		} else if (input[2] == 'j' && input[3] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdaj", 0, true);
		} else {
			r_core_print_disasm_all (core, core->addr, l, len, input[2]);
			pd_result = true;
		}
		break;
	case 'o': // "pdo"
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdo", 0, true);
			return 0;
		}
		core_print_decompile (core, input + 2);
		pd_result = true;
		processed_cmd = true;
		break;
	case 'e': // "pde"
		processed_cmd = true;
		if (!core->fixedblock && !sp) {
			l /= 4;
		}
		if (input[2] == '?') { // "pde?"
			r_cons_cmd_help (core->cons, help_msg_pde);
			return 0;
		};
		int mode = R_MODE_PRINT;
		if (input[2] == 'j') {
			if (input[3] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_pde, "pdej", 0, true);
				return 0;
			}
			mode = R_MODE_JSON;
		} else if (input[2] == 'q') {
			if (input[3] == 'q') { // "pdeqq"
				if (input[4] == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_pde, "pdeqq", 0, true);
					return 0;
				}
				mode = R_MODE_SIMPLEST; // Like pi
			} else { // "pdeq"
				if (input[3] == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_pde, "pdeq", 0, false);
					return 0;
				}
				mode = R_MODE_SIMPLE; // Like pdi
			}
		}
		r_core_disasm_pde (core, l, mode);
		pd_result = true;
		break;
	case 'R': // "pdR"
		processed_cmd = true;
		if (input[2] == 'j') {
			disasm_recursive (core, core->addr, use_blocksize, 'j');
		} else {
			disasm_recursive (core, core->addr, use_blocksize, 'D');
		}
		pd_result = true;
		break;
	case 'r': // "pdr"
		processed_cmd = true;
		if (input[2] == '?') { // "pdr?"
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdr", 0, false);
			pd_result = true;
			break;
		} else if (input[2] == '.' && input[3] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdr.", 0, true);
		} else {
			RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, 0);
			// R_ANAL_FCN_TYPE_FCN|R_ANAL_FCN_TYPE_SYM);
			if (f) {
				func_walk_blocks (core, f, input[2], 'D', input[2] == '.');
			} else {
				R_LOG_ERROR ("Cannot find function at 0x%08" PFMT64x, core->addr);
			}
			pd_result = true;
		}
		break;
	case 'b': // "pdb"
		processed_cmd = true;
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdb", 0, true);
		} else {
			RAnalBlock *b = r_anal_bb_from_offset (core->anal, core->addr);
			if (b) {
				ut8 *block = malloc (b->size + 1);
				if (block) {
					r_io_read_at (core->io, b->addr, block, b->size);
					if (input[2] == 'j') {
						PJ *pj = r_core_pj_new (core);
						pj_a (pj);
						r_core_print_disasm_json_ipi (core, b->addr, block, b->size, 0, pj, NULL, false);
						pj_end (pj);
						r_cons_printf (core->cons, "%s\n", pj_string (pj));
						pj_free (pj);
					} else {
						int dislen = r_core_print_disasm (
							core, b->addr, block, b->size, b->size, 0, NULL, true, input[2] == 'J', NULL, NULL);
						r_core_return_value (core, dislen);
					}
					free (block);
					pd_result = false;
				}
			} else {
				R_LOG_ERROR ("Cannot find function at 0x%08" PFMT64x, core->addr);
				r_core_return_value (core, 0);
			}
		}
		break;
	case 's': // "pds"
		processed_cmd = true;
		if (input[2] == '?') {
			r_cons_cmd_help (core->cons, help_msg_pds);
		} else if (input[2] == '*') {
			if (input[3] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_pds, "pds*", 0, false);
				break;
			}
			char *s = r_core_cmd_str (core, "pdsf@e:scr.color=0");
			r_str_ansi_filter (s, NULL, NULL, strlen (s));
			RList *items = r_str_split_list (s, "\n", 0);
			char *it;
			RListIter *iter;
			r_list_foreach (items, iter, it) {
				if (r_str_startswith (it, "0x") && strchr (it, '"')) {
					char *sp = strchr (it, ' ');
					if (sp) {
						*sp = 0;
						r_cons_printf (core->cons, "'@%s'CC string: %s\n", it, sp + 1);
					}
				}
			}
			r_list_free (items);
			free (s);
		} else {
			if (input[2] && input[3] == '?') {
				r_cons_cmd_help (core->cons, help_msg_pds);
			} else {
				disasm_strings (core, input, NULL);
			}
		}
		break;
	case 'f': // "pdf"
		processed_cmd = true;
		if (input[2] == '?') {
			r_cons_cmd_help (core->cons, help_msg_pdf);
		} else if (input[2] == 's') { // "pdfs"
			ut64 oseek = core->addr;
			int oblock = core->blocksize;
			RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM);
			if (f) {
				ut32 rs = r_anal_function_realsize (f);
				ut32 fs = r_anal_function_linear_size (f);
				r_core_seek (core, oseek, SEEK_SET);
				r_core_block_size (core, R_MAX (rs, fs));
				disasm_strings (core, input, f);
				r_core_block_size (core, oblock);
				r_core_seek (core, oseek, SEEK_SET);
			}
			processed_cmd = true;
		} else if (input[2] == 0 || input[2] == 'j' || input[2] == 'r') {
			ut32 bsz = core->blocksize;
			RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_ROOT);
			if (!f) {
				f = r_anal_get_fcn_in (core->anal, core->addr, 0);
			}
			RAnalBlock **locs_it;
			if (f) {
				if (input[2] == 'r') { // "pdfr"
					r_core_cmd0 (core, "pdr");
				} else if (input[2] == 'j') { // "pdfj"
					RAnalBlock *b;
					ut32 fcn_size = r_anal_function_realsize (f);
					const char *orig_bb_middle = r_config_get (core->config, "asm.bbmiddle");
					r_config_set_i (core->config, "asm.bbmiddle", false);
					PJ *pj = r_core_pj_new (core);
					pj_o (pj);
					pj_ks (pj, "name", f->name);
					pj_kn (pj, "size", fcn_size);
					pj_kn (pj, "addr", f->addr);
					pj_k (pj, "ops");
					pj_a (pj);
					r_anal_function_sort_blocks (f);
					R_VEC_FOREACH (&f->bbs, locs_it) {
						b = *locs_it;
						ut8 *buf = malloc (b->size);
						if (buf) {
							r_io_read_at (core->io, b->addr, buf, b->size);
							r_core_print_disasm_json_ipi (core, b->addr, buf, b->size, 0, pj, NULL, false);
							free (buf);
						} else {
							R_LOG_ERROR ("Cannot allocate %" PFMT64u " byte(s)", b->size);
						}
					}
					pj_end (pj);
					pj_end (pj);
					r_cons_printf (core->cons, "%s\n", pj_string (pj));
					pj_free (pj);
					pd_result = false;
					r_config_set (core->config, "asm.bbmiddle", orig_bb_middle);
				} else {
					ut64 linearsz = r_anal_function_linear_size (f);
					ut64 realsz = r_anal_function_realsize (f);
					if (realsz + 4096 < linearsz) {
						R_LOG_ERROR ("Linear size differs too much from the bbsum, please use pdr instead");
					} else {
						ut64 at = f->addr; // TODO: should be min from r_anal_function_get_range ()?
						ut64 sz = R_MAX (linearsz, realsz);
						ut8 *buf = calloc (sz, 1);
						if (buf) {
							(void)r_io_read_at (core->io, at, buf, sz);
							int dislen = r_core_print_disasm (core, at, buf, sz, sz, 0, NULL, true, false, NULL, f);
							r_core_return_value (core, dislen);
							free (buf);
							// r_core_cmdf (core, "pD %d @ 0x%08" PFMT64x, f->_size > 0? f->_size: r_anal_function_realsize (f), f->addr);
						}
					}
					pd_result = false;
				}
			} else {
				R_LOG_ERROR ("pdf: Cannot find function at 0x%08" PFMT64x, core->addr);
				processed_cmd = true;
				r_core_return_value (core, 0);
			}
			if (bsz != core->blocksize) {
				r_core_block_size (core, bsz);
			}
		} else {
			r_core_return_invalid_command (core, "pdf", input[2]);
		}
		l = 0;
		break;
	case 'p': // "pdp"
		processed_cmd = true;
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pd, "pdp", 0, true);
			pd_result = true;
			break;
		};
		disasm_ropchain (core, core->addr, 'D');
		pd_result = true;
		break;
	case 'l': // "pdl"
		processed_cmd = true;
		{
			RAnalOp asmop;
			int j, ret;
			if (!l) {
				l = len;
			}
			r_cons_break_push (core->cons, NULL, NULL);
			RStrBuf *sb = r_strbuf_new ("");
			int i = 0;
			for (j = 0; i < core->blocksize && j < l; i += ret, j++) {
				ret = r_asm_disassemble (core->rasm, &asmop, block + i, len - i);
				if (r_cons_is_breaked (core->cons)) {
					r_anal_op_fini (&asmop);
					break;
				}
				r_strbuf_appendf (sb, "%d\n", ret);
				if (ret < 1) {
					ret = 1;
				}
				r_anal_op_fini (&asmop);
			}
			r_cons_print (core->cons, r_strbuf_get (sb));
			r_strbuf_free (sb);
			r_cons_break_pop (core->cons);
			pd_result = false;
		}
		break;
	case 'j': // "pdj"
		processed_cmd = true;
		if (*input == 'D') {
			cmd_pDj (core, input + 2);
		} else {
			cmd_pdj (core, input + 2, block);
		}
		pd_result = false;
		break;
	case 'J': // pdJ
		formatted_json = true;
		break;
	case 0: // "pd"
		/* "pd" -> will disassemble blocksize/4 instructions */
		if (!core->fixedblock && *input == 'd') {
			l /= 4;
		}
		break;
	case '?': // "pd?"
		processed_cmd = true;
		r_cons_cmd_help (core->cons, help_msg_pd);
		pd_result = false;
	case '.':
	case '-':
	case '+':
	case '0':
	case '1':
	case '2':
	case '3':
	case '4':
	case '5':
	case '6':
	case '7':
	case '8':
	case '$':
	case '9':
	case ' ':
		break;
	default:
		R_LOG_ERROR ("Invalid pd subcommand");
		return 0;
	}
	if (formatted_json) {
		RConsContext *c = core->cons->context;
		if (c->is_html) {
			c->is_html = false;
			c->was_html = true;
		}
	}
	if (!processed_cmd) {
		ut64 addr = core->addr;
		ut8 *block1 = NULL;
		ut64 start;

		if (bw_disassemble) {
			int bs1 = (core->blocksize * 2) + 64;
			block1 = malloc (bs1);
			if (l < 0) {
				l = -l;
			}
			if (block1) {
				if (*input == 'D') { // pD
					free (block1);
					if (! (block1 = malloc (l))) {
						goto beach;
					}
					r_io_read_at (core->io, addr - l, block1, l);
					int dislen = r_core_print_disasm (core, addr - l, block1, l, l, 0, NULL, true, formatted_json, NULL, NULL);
					r_core_return_value (core, dislen);
				} else { // pd
					start = r_core_prevop_addr_force (core, core->addr, l);
					int instr_len = core->addr - start;
					ut64 prevaddr = core->addr;
					int bs = core->blocksize;
					int bs2 = addrbytes * instr_len;
					if (bs2 > bs) {
						bs1 += bs2 + 32;
						bs2 = bs1;
						bs = bs2;
						ut8 *tmpblock = realloc (block1, bs1);
						if (!tmpblock) {
							R_LOG_ERROR ("Memory reallocation failed");
							free (block1);
							goto beach;
						}
						block1 = tmpblock;
					}
					r_io_read_at (core->io, prevaddr - instr_len, block1, bs1);
					r_core_seek (core, prevaddr - instr_len, true);
					int dislen = r_core_print_disasm (core,
						core->addr,
						block1,
						R_MAX (bs, bs1),
						l,
						0,
						NULL,
						false,
						formatted_json,
						NULL,
						NULL);
					r_core_return_value (core, dislen);
					r_core_seek (core, prevaddr, true);
					r_core_seek_arch_bits (core, prevaddr);
				}
			}
		} else {
			// XXX: issue with small blocks
			if (*input == 'D' && use_blocksize > 0) {
				l = use_blocksize;
				if (l > R_CORE_MAX_DISASM) { // pD
					R_LOG_ERROR ("Block size too big");
					return 1;
				}
				block1 = malloc (addrbytes * l);
				if (block1) {
					r_io_read_at (core->io, addr, block1, addrbytes * l);
					int dislen = r_core_print_disasm (core,
						addr,
						block1,
						addrbytes * l,
						l,
						0,
						NULL,
						true,
						formatted_json,
						NULL,
						NULL);
					r_core_return_value (core, dislen);
				} else {
					R_LOG_ERROR ("Cannot allocate %" PFMTSZu " byte(s)", addrbytes * l);
				}
			} else {
				const int buf_size = core->blocksize;
				// commands run while listing can realloc core->block
				block1 = core->block? r_mem_dup (core->block, buf_size): NULL;
				if (block1) {
					if (!l) {
						l = use_blocksize;
						if (!core->fixedblock) {
							l /= 4;
						}
					}
					core->num->value = r_core_print_disasm (core,
						addr,
						block1,
						buf_size,
						l,
						0,
						NULL,
						false,
						formatted_json,
						NULL,
						NULL);
				}
			}
		}
		free (block1);
		if (formatted_json) {
			r_cons_newline (core->cons);
		}
	}
	r_config_set_b (core->config, "asm.addr.segment", asm_addr_segment);
	if (processed_cmd) {
		ret = pd_result;
		goto beach;
	}
beach:
	return ret;
}

static void cmd_pa_esil(RCore *core, const ut8 *buf, int len) {
	int printed = 0;
	while (printed < len) {
		RAnalOp *aop = r_anal_op_new ();
		if (r_anal_op (core->anal, aop, core->addr + printed, buf + printed, len - printed, R_ARCH_OP_MASK_ESIL) < 1 || aop->size < 1) {
			R_LOG_ERROR ("Cannot decode instruction");
			r_anal_op_free (aop);
			break;
		}
		r_cons_println (core->cons, R_STRBUF_SAFEGET (&aop->esil));
		printed += aop->size;
		r_anal_op_free (aop);
	}
}

static void cmd_pa(RCore *core, const char *input) {
	const char *arg = NULL;
	if (input[1] != '\0') {
		arg = r_str_trim_head_ro (input + 2);
	}
	if (input[1] == 'e') { // "pae"
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pa, "pae", 0, true);
		} else {
			r_asm_set_pc (core->rasm, core->addr);
			RAsmCode *acode = r_asm_assemble (core->rasm, input + 2);
			if (acode) {
				cmd_pa_esil (core, acode->bytes, acode->len);
				r_asm_code_free (acode);
			}
		}
	} else if (input[1] == 'D') { // "paD"
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_pa, "paD", 0, true);
		} else {
			r_core_cmdf (core, "pdi@x:%s", input + 2);
		}
	} else if (input[1] == 'd') { // "pad*"
		switch (input[2]) {
		case 'e': // "pade"
			if (input[3] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_pa, "pade", 0, true);
			} else {
				char *hex_arg = calloc (1, strlen (arg) + 1);
				if (hex_arg) {
					int bufsz = r_hex_str2bin (arg + 1, (ut8 *)hex_arg);
					if (bufsz > 0) {
						cmd_pa_esil (core, (const ut8 *)hex_arg, bufsz);
					}
					free (hex_arg);
				}
			}
			break;
		case ' ': // "pad"
			__cmd_pad (core, arg);
			break;
		case '?': // "pad?"
			r_cons_cmd_help_match (core->cons, help_msg_pa, "pad", 0, false);
			break;
		default:
			r_cons_cmd_help (core->cons, help_msg_pa);
			break;
		}
	} else if (input[1] == '?') {
		if (input[2] == 'j') {
			r_cons_cmd_help_json (core->cons, help_msg_pa);
		} else {
			r_cons_cmd_help (core->cons, help_msg_pa);
		}
	} else {
		r_asm_set_pc (core->rasm, core->addr);
		RAsmCode *acode = r_asm_assemble (core->rasm, input + 1);
		if (acode) {
			if (!acode->len) {
				r_cons_cmd_help_match (core->cons, help_msg_pa, "pa", 0, false);
			} else {
				char *hex = r_hex_bin2strdup (acode->bytes, acode->len);
				r_cons_println (core->cons, hex);
				free (hex);
			}
			r_asm_code_free (acode);
		}
	}
}

static void cmd_print_bits(RCore *core, const ut8 *block, int len, int from, int to) {
	if (len < 0 || len > ST32_MAX / 8) {
		R_LOG_ERROR ("Invalid length");
		return;
	}
	const int size = len * 8;
	if (to < 0 && from >= 0) {
		to = size;
	}
	char *buf = malloc (size + 1);
	if (!buf) {
		R_LOG_ERROR ("Cannot allocate %d byte(s)", size);
		return;
	}
	r_str_bits (buf, block, size, NULL);
	if (from >= 0 && to >= 0) {
		const int buf_len = strlen (buf);
		from = R_MIN (from, buf_len);
		if (to < buf_len) {
			buf[to] = 0;
		}
		r_cons_println (core->cons, buf + from);
	}
	free (buf);
}

static void cmd_pb(RCore *core, const char *input, const ut8 *block, int l, int len) {
	if (input[1] == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_p, "pb", 0, true);
		return;
	}
	if (l == 0) {
		return;
	}
	int from = 0;
	int to = -1;
	const char *spc = strchr (input, ' ');
	if (spc) {
		int bits = r_num_math (core->num, spc + 1);
		if (bits < 1) {
			bits = 1;
		}
		spc = strchr (spc + 1, ' ');
		if (spc) {
			from = r_num_math (core->num, spc + 1);
		}
		if (from > 0 && bits > INT_MAX - from) {
			R_LOG_ERROR ("Invalid length");
			return;
		}
		to = from + bits;
	}
	cmd_print_bits (core, block, len, from, to);
}

static void cmd_pxc(RCore *core, const char *input, int l, int len) {
	if (input[2] == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_px, "pxc", 0, true);
		return;
	}
	int ocomments = core->print->use_comments;
	core->print->use_comments = core->print->flags & R_PRINT_FLAGS_COMMENT;
	ut64 from = r_config_get_i (core->config, "diff.from");
	ut64 to = r_config_get_i (core->config, "diff.to");
	if (from == to && !from) {
		r_core_block_size (core, len);
		len = core->blocksize;
		r_print_hexdump (core->print, core->addr, core->block, core->blocksize, 16, 1, 1);
	} else {
		r_core_print_cmp (core, from, to);
	}
	core->num->value = len;
	core->print->use_comments = ocomments;
}

static int cmd_print_md(RCore *core, const char *input) {
	if (*input == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_pm, "pmd", 0, true);
		return 0;
	}
	input = r_str_trim_head_ro (input);
	const char *error = NULL;
	ut64 length = *input? r_num_math_err (core->num, input, &error): core->blocksize;
	size_t size;
	if (error || length > ST32_MAX || r_add_overflow_size_t ((size_t)length, 1, &size)) {
		R_LOG_ERROR ("Invalid Markdown length");
		return 1;
	}
	if (!length) {
		return 0;
	}
	char *markdown = malloc (size);
	if (!markdown) {
		R_LOG_ERROR ("Cannot allocate Markdown buffer");
		return 1;
	}
	int nread = r_io_nread_at (core->io, core->addr, (ut8 *)markdown, (int)length);
	if (nread < 0) {
		R_LOG_ERROR ("Cannot read Markdown at 0x%08"PFMT64x, core->addr);
		free (markdown);
		return 1;
	}
	markdown[nread] = 0;
	char *text = r_core_md2txt (core, markdown, false);
	free (markdown);
	if (!text) {
		return 1;
	}
	r_cons_print (core->cons, text);
	free (text);
	return 0;
}

static void uuid_v6(ut8 uuid[16]) {
	const ut64 timestamp = r_time_now () * 10 + 0x01b21dd213814000ULL;
	uuid[0] = timestamp >> 52;
	uuid[1] = timestamp >> 44;
	uuid[2] = timestamp >> 36;
	uuid[3] = timestamp >> 28;
	uuid[4] = timestamp >> 20;
	uuid[5] = timestamp >> 12;
	uuid[6] = 0x60 | ((timestamp >> 8) & 0x0f);
	uuid[7] = timestamp;
	uuid[8] = (uuid[8] & 0x3f) | 0x80;
	uuid[10] |= 1;
}

static void uuid_v7(ut8 uuid[16]) {
	const ut64 timestamp = r_time_now () / R_USEC_PER_MSEC;
	uuid[0] = timestamp >> 40;
	uuid[1] = timestamp >> 32;
	uuid[2] = timestamp >> 24;
	uuid[3] = timestamp >> 16;
	uuid[4] = timestamp >> 8;
	uuid[5] = timestamp;
	uuid[6] = (uuid[6] & 0x0f) | 0x70;
	uuid[8] = (uuid[8] & 0x3f) | 0x80;
}

static void cmd_print_uuid(RCore *core, const char *input) {
	const char version = *input;
	if (version == '?' && !input[1]) {
		r_cons_cmd_help (core->cons, help_msg_puuid);
		return;
	}
	if (version && (input[1] || (version != '4' && version != '6' && version != '7'))) {
		r_core_return_invalid_command (core, "puuid", version);
		return;
	}
	ut8 uuid[16];
	if (!r_num_randbuf (uuid, sizeof (uuid))) {
		R_LOG_ERROR ("OS entropy unavailable for UUID generation");
		r_core_return_value (core, 1);
		r_core_return_code (core, R_CMD_RC_FAILURE);
		return;
	}
	switch (version) {
	case '6':
		uuid_v6 (uuid);
		break;
	case '7':
		uuid_v7 (uuid);
		break;
	default:
		uuid[6] = (uuid[6] & 0x0f) | 0x40;
		uuid[8] = (uuid[8] & 0x3f) | 0x80;
		break;
	}
	char hex[2 * sizeof (uuid) + 1];
	r_hex_bin2str (uuid, sizeof (uuid), hex);
	r_cons_printf (core->cons, "%.8s-%.4s-%.4s-%.4s-%.12s\n", hex, hex + 8, hex + 12, hex + 16, hex + 20);
}

#include "cmd_print_fs.inc.c"

static int cmd_print(void *data, const char *input) {
	RCore *core = (RCore *)data;
	if (r_str_startswith (input, "=g") || r_str_startswith (input, "zg")) {
		return cmd_print_fs_zoom (core, input + 2);
	}
	if (input[0] == 'z' && (!input[1] || input[1] == ' ' || input[1] == 'j')
			&& core->print->zoom->mode == 'g') {
		return cmd_print_fs_zoom (core, input + 1);
	}
	st64 l;
	int i, len, ret;
	ut8 *block = NULL;
	bool myblock = false;
	ut32 tbs = core->blocksize;
	ut64 n, off, from, to, at, ate, piece;
	ut64 tmpseek = UT64_MAX;
	i = l = len = ret = 0;
	n = off = from = to = at = ate = piece = 0;

	if (input[0] == 'm' && input[1] == 'd') { // "pmd"
		return cmd_print_md (core, input + 2);
	}

	/* !strncmp (input, "du", 2) */
	if (input[0] == 'd' && input[1] == 'u') { // "pdu"
		/* hijack here for now, idk how to more cleanly integrate it */
		return cmd_pdu (core, input + 2);
	}
	if (r_str_startswith (input, "ushd")) { // "pushd"
		bool halp = true;
		const char *arg = strchr (input, ' ');
		if (arg) {
			arg = r_str_trim_head_ro (arg + 1);
			if (*arg) {
				halp = false;
				if (r_syscmd_pushd (arg)) {
					r_core_return_value (core, 0);
				} else {
					r_core_return_value (core, 1);
				}
			}
		}
		if (halp) {
			r_cons_cmd_help_match (core->cons, help_msg_p, "pushd", 0, true);
			r_core_return_value (core, 1);
		}
		return 0;
	}
	if (r_str_startswith (input, "opd")) { // "popd"
		bool all = strstr (input, "-a");
		bool halp = strstr (input, "-h");
		if (halp) {
			r_cons_cmd_help_match (core->cons, help_msg_p, "popd", 0, true);
			r_core_return_value (core, 1);
		} else {
			bool suc = all
				? r_syscmd_popalld ()
				: r_syscmd_popd ();
			if (suc) {
				r_core_return_value (core, 0);
			} else {
				R_LOG_ERROR ("Nothing was pushd. Cannot popd");
				r_core_return_value (core, 1);
			}
		}
		return 0;
	}

	r_print_init_rowoffsets (core->print);
	off = UT64_MAX;
	l = len = core->blocksize;
	if (input[0] && input[1]) {
		int idx = (input[0] == 'h')? 2: 1;
		const char *p = off? strchr (input + idx, ' '): NULL;
		if (!p) {
			p = strchr (input, '-');
			if (p) {
				p--;
			}
		}
		if (p) {
			l = (int)r_num_math (core->num, p + 1);
			/* except disasm and memoryfmt (pd, pm) and overlay (po) and hash (ph) */
			if (input[0] != 'd' && input[0] != 't' && input[0] != 'D' && input[0] != 'm' &&
				input[0] != 'a' && input[0] != 'f' && input[0] != 'i' &&
				input[0] != 'I' && input[0] != 'o' && input[0] != 'h') {
				if (l < 0) {
					off = core->addr + l;
					l = -l;
					tmpseek = core->addr;
				}
				len = l;
				if (l > core->blocksize) {
					if (!r_core_block_size (core, l)) {
						goto beach;
					}
				}
			} else {
				len = l;
			}
		}
	}
	/* pf, pm and pa don't take a length and never read the block, so don't size an allocation from their argument */
	if (input[0] && strchr ("fma", input[0])) {
		len = core->blocksize;
	} else if (len < 0) {
		if (len == ST32_MIN) {
			R_LOG_ERROR ("Invalid print length");
			goto beach;
		}
		len = -len;
	}
	if (len > core->blocksize) {
		block = calloc (1, len);
		if (block) {
			r_io_read_at (core->io, core->addr - len, block, len);
			myblock = true;
		} else {
			len = core->blocksize;
			block = core->block;
		}
	} else {
		block = core->block;
	}

	if (input[0] != 'd' && input[0] != 'm' && input[0] != 'a' && input[0] != 'f' && input[0] != 'i' && input[0] != 'h') {
		n = core->blocksize_max;
		i = (int)n;
		if (i != n) {
			i = 0;
		}
		if (i && l > i) {
			R_LOG_ERROR ("Block size is too large (0x%" PFMT64x " < 0x%" PFMT64x "). Did you mean 'p%c @ %s' instead?",
				n,
				l,
				*input,
				*input? r_str_trim_head_ro (input + 1): "");
			goto beach;
		}
	}
	if (input[0] == 'x' || input[0] == 'D') {
		if (l > 0 && tmpseek == UT64_MAX) {
			if (!r_core_block_size (core, l)) {
				R_LOG_ERROR ("This block size is too big. Did you mean 'p%c @ %s' instead?", *input, input + 2);
				goto beach;
			}
			if (!myblock) {
				block = core->block;
			}
		}
	}

	if (input[0] && input[0] != 'z' && input[1] == 'f' && input[0] != 'p' && input[2] != '?') {
		RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, 0);
		// R_ANAL_FCN_TYPE_FCN|R_ANAL_FCN_TYPE_SYM);
		if (f) {
			len = r_anal_function_linear_size (f);
			if (len > core->blocksize) {
				len = core->blocksize;
			}
		} else {
			R_LOG_ERROR ("Cannot find function at 0x%08" PFMT64x, core->addr);
			r_core_return_value (core, 0);
			goto beach;
		}
	}
	// TODO figure out why `f eax=33; f test=eax; pa call test` misassembles if len is 0
	r_core_return_value (core, len? len: core->blocksize);
	if (off != UT64_MAX) {
		r_core_seek (core, off, SEEK_SET);
		r_core_block_read (core);
	}
	const char ch0 = *input;
	switch (ch0) {
	case 'w': // "pw"
		if (input[1] == 'n') { // "pwn"
			cmd_print_pwn (core);
		} else if (input[1] == 'd') { // "pwd"
			if (r_sandbox_check (R_SANDBOX_GRAIN_FILES | R_SANDBOX_GRAIN_DISK)) {
				char *cwd = r_sys_getdir ();
				if (cwd) {
					r_cons_println (core->cons, cwd);
					free (cwd);
				}
			}
		} else {
			r_cons_println (core->cons, "| pwd               display current working directory");
		}
		break;
	case 'j': // "pj"
		if (input[1] == '?') {
			r_cons_cmd_help (core->cons, help_msg_pj);
		} else if (input[1] == '.') {
			if (input[2] == '.') {
				ut8 *data = calloc (core->addr + 1, 1);
				if (data) {
					data[core->addr] = 0;
					(void)r_io_read_at (core->io, 0, data, core->addr);
					char *res = r_print_json_path ((const char *)data, core->addr);
					if (res) {
						r_cons_println (core->cons, res);
						free (res);
					}
					free (data);
				} else {
					R_LOG_ERROR ("Cannot allocate %d", (int) (core->addr));
				}
			} else {
				r_core_cmdf (core, "pj %" PFMT64u " @ 0", core->addr);
			}
		} else {
			if (core->blocksize < 4 || !memcmp (core->block, "\xff\xff\xff\xff", 4)) {
				R_LOG_ERROR ("Cannot read");
			} else {
				char *res = r_print_json_indent ((const char *)core->block, true, "  ", NULL);
				r_cons_printf (core->cons, "%s\n", res);
				free (res);
			}
		}
		break;
	case 'h': // "ph"
		cmd_print_ph (core, input + 1);
		break;
	case 'v': // "pv"
		cmd_print_pv (core, input + 1, false);
		break;
	case 'V': // "pv"
		cmd_print_pv (core, input + 1, true);
		break;
	case '-': // "p-"
		return cmd_print_blocks (core, input + 1);
	case '=': // "p="
		cmd_print_bars (core, input);
		break;
	case 'A': // "pA"
	{
		const ut64 saved_from = r_config_get_i (core->config, "search.from"),
			saved_to = r_config_get_i (core->config, "search.to"),
			saved_maxhits = r_config_get_i (core->config, "search.maxhits");

		int want = r_num_math (core->num, input + 1);
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_p, "pA", 0, false);
		} else {
			r_config_set_i (core->config, "search.maxhits", want);
			r_config_set_i (core->config, "search.from", core->addr);
			r_config_set_i (core->config, "search.to", core->addr + core->blocksize);
			r_core_cmd0 (core, "/a");
			r_config_set_i (core->config, "search.maxhits", saved_maxhits);
			r_config_set_i (core->config, "search.from", saved_from);
			r_config_set_i (core->config, "search.to", saved_to);
		}
	}
	break;
	case 'a': // "pa"
		cmd_pa (core, input);
		break;
	case 'b': // "pb"
		cmd_pb (core, input, block, l, len);
		break;
	case 'B': // "pB"
		{
			if (input[1] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_p, "pB", 0, true);
			} else if (l != 0) {
				if (!r_core_block_size (core, len)) {
					len = core->blocksize;
				}
				cmd_print_bits (core, core->block, len, 0, -1);
			}
		}
		break;
	case 'I': // "pI"
		switch (input[1]) {
		case 'j': // "pIj" is the same as pDj
			if (l != 0) {
				if (input[2]) {
					cmd_pDj (core, input + 2);
				} else {
					r_strf_var (numstr, 32, "%d", core->blocksize);
					cmd_pDj (core, numstr);
				}
			}
			break;
		case 'f': // "pIf"
		{
			const RAnalFunction *f = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_FCN | R_ANAL_FCN_TYPE_SYM);
			if (f) {
				r_core_print_disasm_instructions (core,
					r_anal_function_linear_size ((RAnalFunction *)f),
					0);
				break;
			}
		}
		case 'd': // "pId" is the same as pDi
			if (l) {
				r_core_disasm_pdi (core, 0, l, 0);
			}
			break;
		case '?': // "pi?"
			r_cons_cmd_help (core->cons, help_msg_pi);
			break;
		default:
			if (l) {
				r_core_print_disasm_instructions (core, l, 0);
			}
			break;
		}
		break;
	case 'i': // "pi"
		if (cmd_pi (core, input, len, l, block)) {
			break;
		}
		goto beach;
	case 'D': // "pD"
	case 'd': // "pd"
		ret = cmd_pd (core, input, len, l, block);
		break;
	case 'p': // "pp"
		cmd_pp (core, input + 1);
		break;
	case 's': // "ps"
		switch (input[1]) {
		case '?': // "ps?"
			r_cons_cmd_help (core->cons, help_msg_ps);
			break;
		case 'o':
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "pso", 0, true);
			} else {
				char *s = print_analstr (core, core->addr, 128);
				if (s) {
					if (input[2] == 'j') {
						PJ *pj = r_core_pj_new (core);
						pj_o (pj);
						pj_kn (pj, "addr", core->addr);
						pj_ks (pj, "text", s);
						pj_end (pj);
						free (s);
						s = pj_drain (pj);
					}
					r_cons_printf (core->cons, "%s\n", s);
					free (s);
					r_core_return_code (core, 0);
				} else {
					// do nothing, just return error code
					r_core_return_code (core, 1);
				}
			}
			break;
		case 'i': // "psi"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psi", 0, true);
			} else if (l > 0) {
				ut8 *buf = malloc (1024 + 1);
				int delta = 512;
				ut8 *p, *b;
				if (!buf) {
					return 0;
				}
				buf[1024] = 0;
				if (core->addr < delta) {
					delta = core->addr;
				}
				p = buf + delta;
				r_io_read_at (core->io, core->addr - delta, buf, 1024);
				for (b = p; b > buf; b--) {
					if (!IS_PRINTABLE (*b)) {
						b++;
						break;
					}
				}
				b[r_str_pnlen ((const char *)b, (int)(buf + 1024 - b))] = 0;
				r_cons_println (core->cons, (const char *)b);
				// r_print_string (core->print, core->addr, b,
				// strlen ((const char *)b), 0);
				free (buf);
			}
			break;
		case 'n': // "psn"
		{
			bool length_only = input[2] == 'l';
			if (input[2] == '?' || (length_only && input[3] == '?')) {
				r_cons_printf (core->cons, "Usage: psn[l] [len] - print string until newline or maxlen\n");
				break;
			}
			if (!len) {
				if (length_only) {
					r_cons_println (core->cons, "0");
				}
				break;
			}
			char *buf = calloc (1, len);
			if (!buf) {
				break;
			}
			if (!r_io_read_at (core->io, core->addr, (ut8 *)buf, len)) {
				R_LOG_ERROR ("cannot read");
				free (buf);
				break;
			}
			const char *nl = r_str_nchr (buf, '\n', len);
			if (length_only) {
				r_cons_printf (core->cons, "%d\n", nl? (int)(nl - buf): 0);
			} else {
				r_cons_write (core->cons, buf, nl? (int)(nl - buf): len);
				r_cons_newline (core->cons);
			}
			free (buf);
			break;
		}
		case 'x': // "psx"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psx", 0, true);
			} else if (l > 0) {
				r_print_string (core->print, core->addr, block, len, R_PRINT_STRING_ESC_NL);
			}
			break;
		case 'a': // "psa"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psa", 0, true);
			} else {
				cmd_psa (core, input + 1);
			}
			break;
		case 'b': // "psb"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psb", 0, true);
			} else if (l > 0) {
				cmd_print_psb (core, block, core->blocksize, input[2] == 'q');
			}
			break;
		case 'z': // "psz"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psz", 0, true);
			} else if (l > 0) {
				ut8 *s = decode_text (core, core->addr, l, true);
				if (!s) {
					break;
				}
				if (input[2] == 'j') { // pszj
					print_json_string (core, (const char *)s, r_str_nlen ((const char *)s, l), NULL);
				} else if (input[2] == '*') {
					char *a = r_str_ndup ((const char *)s, l);
					char *b = (char *)r_base64_encode_dyn ((const ut8 *)a, -1);
					if (b) {
						r_cons_printf (core->cons, "w6e %s\n", b);
						free (b);
					} else {
						R_LOG_ERROR ("Cannot b64 encode");
					}
					free (a);
				} else if (input[2] == '?') {
					r_cons_cmd_help (core->cons, help_msg_psz);
				} else if (input[2] == 'c' || input[2] == 'l') {
					r_cons_printf (core->cons, "%d\n", (int)r_str_nlen ((const char *)s, l));
				} else {
					const int slen = (int)r_str_nlen ((const char *)s, l);
					r_print_string (core->print, core->addr, s, slen, R_PRINT_STRING_ZEROEND);
				}
				free (s);
			}
			break;
		case 'p': // "psp"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psp", 0, true);
			} else {
				print_pascal_string (core, block, len, input + 2, l);
			}
			break;
		case 'w': // "psw"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psw", 0, true);
			} else if (l > 0) {
				core_print_string_or_json (core, block, len, "wide", R_PRINT_STRING_WIDE | R_PRINT_STRING_ZEROEND, input[2] == 'j');
			}
			break;
		case 'W': // "psW"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psW", 0, true);
			} else if (l > 0) {
				core_print_string_or_json (core, block, len, "wide32", R_PRINT_STRING_WIDE32 | R_PRINT_STRING_ZEROEND, input[2] == 'j');
			}
			break;
		case 'j': // "psj"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psj", 0, true);
			} else {
				ut8 *s = decode_text (core, core->addr, l, false);
				if (s) {
					core_print_string_or_json (core, s, l, NULL, 0, true);
					free (s);
				}
			}
			break;
		case ' ': // "ps"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "ps", 0, true);
			} else {
				ut8 *s = decode_text (core, core->addr, l, false);
				if (s) {
					r_print_string (core->print, core->addr, s, l, 0);
					free (s);
				}
			}
			break;
		case 'u': // "psu"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psu", 0, true);
			} else if (l > 0) {
				bool json = input[2] == 'j'; // "psuj"
				if (input[2] == 'z') { // "psuz"
					int i, z;
					const char *p = (const char *)block;
					for (i = 0, z = 0; i < len; i++) {
						// looking for double zeros '\0\0'.
						if (!p[i] && !z) {
							z = 1;
						} else if (!p[i] && z) {
							len = i - 1;
							break;
						}
					}
					json = input[3] == 'j'; // "psuzj"
				}
				if (json) { // psuj
					print_json_string (core, (const char *)block, len, "utf16");
				} else {
					char *str = r_str_utf16_encode ((const char *)block, len);
					r_cons_println (core->cons, str);
					free (str);
				}
			}
			break;
		case 'q': // "psq"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "psq", 0, true);
			} else {
				r_core_cmd0 (core, "pqs");
			}
			break;
		case 's': // "pss"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "pss", 0, true);
			} else if (l > 0) {
				int h, w = r_cons_get_size (core->cons, &h);
				int colwidth = r_config_get_i (core->config, "hex.cols") * 2;
				core->print->width = (colwidth == 32)? w: colwidth; // w;
				const int n = (len == core->blocksize)? (h * w) / 3: len;
				ut8 *buf = r_core_readblock (core, n);
				if (buf) {
					r_print_string (core->print, core->addr, buf, n, R_PRINT_STRING_WRAP);
					free (buf);
				}
			}
			break;
		case '+': // "ps+"
			if (input[2] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_ps, "ps+", 0, true);
			} else if (l > 0) {
				const bool json = input[2] == 'j'; // ps+j
				ut64 bitness = r_config_get_i (core->config, "asm.bits");
				if (bitness != 32 && bitness != 64) {
					R_LOG_ERROR ("bitness of %" PFMT64u " not supported", bitness);
					break;
				}
				if (*block & 0x1) { // "long" string
					const bool be = r_config_get_b (core->config, "cfg.bigendian");
					if (bitness == 64) {
						r_core_cmdf (core, "ps%c @ 0x%" PFMT64x, json? 'j': ' ', r_read_ble64 (block + 16, be));
					} else {
						r_core_cmdf (core, "ps%c @ 0x%" PFMT32x, json? 'j': ' ', r_read_ble32 (block + 8, be));
					}
				} else {
					core_print_string_or_json (core, block + 1, len, NULL, R_PRINT_STRING_ZEROEND, json);
				}
			}
			break;
		case 0:
			{
			if (!core->charset_session || !core->print->charset_decode) {
					r_print_string (core->print, core->addr, block, len, R_PRINT_STRING_ZEROEND | R_PRINT_STRING_ONLY_PRINTABLE);
				} else if (len > 0) {
					ut8 *data = malloc (len);
					if (data) {
						r_io_read_at (core->io, core->addr, data, len);
						char *out = (char *)r_muta_session_decode_string (core->charset_session, data, len, core->print->charset_decode, core->print->charset_ctx);
						if (out) {
							const int outlen = (int)strlen (out) + 1;
							const int plen = R_MIN (len, outlen);
							r_print_string (core->print, core->addr, (const ut8 *)out, plen, R_PRINT_STRING_ZEROEND);
							free (out);
						}
						free (data);
					}
				}
				break;
			}
		default: // "ps"
			r_core_return_invalid_command (core, "ps", input[2]);
			break;
		}
		break;
	case 'm': // "pm"
		if (input[1] == '?') {
			r_cons_cmd_help (core->cons, help_msg_pm);
		} else if (input[1] == 'j') { // "pmj"
			const char *filename = r_str_trim_head_ro (input + 2);
			PJ *pj = r_core_pj_new (core);
			r_core_magic (core, filename, true, pj);
			r_cons_println (core->cons, pj_string (pj));
			pj_free (pj);
		} else {
			// XXX: need cmd_magic header for r_core_magic
			const char *filename = r_str_trim_head_ro (input + 1);
			r_core_magic (core, filename, true, NULL);
		}
		break;
	case 'u': // "pu"
		if (r_str_startswith (input, "uuid")) {
			cmd_print_uuid (core, input + 4);
		} else if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_p, "pu", 0, true);
		} else {
			if (l > 0) {
				r_print_string (core->print, core->addr, block, len, R_PRINT_STRING_URLENCODE | ((input[1] == 'w')? R_PRINT_STRING_WIDE: 0));
			}
		}
		break;
	case 'c': // "pc"
		if (input[1] == '?') {
			r_cons_cmd_help (core->cons, help_msg_pc);
		} else if (l) {
			const ut8 *buf = block;
			if (input[1] == 'A') { // "pcA"
				cmd_print_pcA (core, core->addr, buf, len);
			} else {
				r_print_code (core->print, core->addr, buf, len, input[1]);
			}
		}
		break;
	case 'C': // "pC"
		switch (input[1]) {
		case 0:
			cmd_pCd (core, "");
			break;
		case ' ':
		case 'd': // "pCd"
			cmd_pCd (core, input + 2);
			break;
		case 'D': // "pCD"
			cmd_pCD (core, input + 2);
			break;
		case 'a': // "pCa"
			cmd_pCx (core, input + 2, "pxa");
			break;
		case 'A': // pCA"
			cmd_pCx (core, input + 2, "pxA");
			break;
		case 'x': // "pCx"
			cmd_pCx (core, input + 2, "px");
			break;
		case 'w': // "pCw"
			cmd_pCx (core, input + 2, "pxw");
			break;
		case 'c': // "pCc"
			cmd_pCx (core, input + 2, "pc");
			break;
		default:
			r_cons_cmd_help_match (core->cons, help_msg_p, "pC", 0, true);
			break;
		}
		break;
	case 'r': // "pr"
		/* If charset decoding is enabled, decode the current block and print only decoded output. */
		if (l > 0 && core->charset_session && core->print->charset_decode) {
			char *out = (char *)r_muta_session_decode_string (core->charset_session, core->block, len, core->print->charset_decode, core->print->charset_ctx);
			if (out) {
				r_cons_write (core->cons, out, (int)strlen (out));
				free (out);
			}
			ret = true;
			goto beach;
		}
		switch (input[1]) {
		case 'i':
			cmd_pri (core, input, l);
			break;
		case 'c': // "prc" // color raw dump
			switch (input[2]) {
			case '?':
				// TODO: change =e to colorized =mode
				R_LOG_INFO ("See pz? and p=?");
				// TODO: replace pz? help text with "See also"
				r_cons_cmd_help (core->cons, help_msg_prc);
				break;
			case '=': // "prc="
				if (input[3] == '?') {
					r_cons_cmd_help (core->cons, help_msg_p_equal);
				} else {
					cmd_prc_zoom (core, input + 2);
				}
				break;
			case 'b': // "prcb"
				cmd_prcn (core, block, len, true);
				break;
			case 'n': // "prcn"
				cmd_prcn (core, block, len, false);
				break;
			default:
				cmd_prc (core, block, len);
				break;
			}
			break;
		case '?':
			r_cons_cmd_help (core->cons, help_msg_pr);
			break;
		case 'g': // "prg" // gunzip
			switch (input[2]) {
			default:
			case '?':
				r_cons_cmd_help (core->cons, help_msg_prg);
				break;
			case 'r': // "prgr" // raw deflate
			{
				int outlen = 0;
				int inConsumed = 0;
				ut8 *out;
				out = r_inflate_raw (block, core->blocksize, &inConsumed, &outlen);
				if (out) {
					r_cons_write (core->cons, (const char *)out, outlen);
					free (out);
				} else {
					R_LOG_ERROR ("inflate failed: raw deflate decompression error");
				}
			}
			break;
			case 'j': // "prgj"
				print_stream_json (core);
				break;
			case 'l': // "prgl" // lz4
			{
				int consumed = 0;
				int olen = 0;
				ut8 *obuf = r_inflate_lz4 (block, len, &consumed, &olen);
				if (obuf) {
					for (i = 0; i < olen; i += 32) {
						int left = R_MIN (olen - i, 32);
						r_cons_printf (core->cons, "wx+");
						print_bytes (core, obuf + i, left, "%02x", 0);
					}
					free (obuf);
				} else {
					R_LOG_ERROR ("Invalid input size %d", olen);
				}
			}
			break;
			case 'i': // "prgi"
			{
				int outlen = 0;
				int inConsumed = 0;
				ut8 *out;
				out = r_inflate (block, core->blocksize, &inConsumed, &outlen);
				r_cons_printf (core->cons, "%d\n", inConsumed);
				free (out);
			}
			break;
			case 'o': // "prgo"
			{
				int outlen = 0;
				ut8 *out;
				out = r_inflate (block, core->blocksize, NULL, &outlen);
				r_cons_printf (core->cons, "%d\n", outlen);
				free (out);
			}
			break;
			case 0:
			case ' ':
				{
					int outlen = 0;
					ut8 *out;
					out = r_inflate (block, core->blocksize, NULL, &outlen);
					if (out) {
						r_cons_write (core->cons, (const char *)out, outlen);
					}
					free (out);
				}
			}
			break;
		/* TODO: compact */
		case 'l': // "prl"
			if (l != 0) {
				printraw (core, len, 1);
			}
			break;
		case 'x': // "prx"
#if 0
			if (l != 0) {
				printraw (core, len, 2);
			}
#else
		{
			int a = r_config_get_i (core->config, "hex.bytes");
			r_config_set_i (core->config, "hex.bytes", false);
			r_core_cmdf (core, "px%s", input + 1);
			r_config_set_i (core->config, "hex.bytes", a);
		}
#endif
		break;
		case 'z': // "prz"
			if (l != 0) {
				printraw (core, strlen ((const char *)core->block), 0);
			}
			break;
		default:
			if (l != 0) {
				if (core->charset_session && core->print->charset_decode) {
					char *out = (char *)r_muta_session_decode_string (core->charset_session, core->block, len, core->print->charset_decode, core->print->charset_ctx);
					if (out) {
						r_cons_write (core->cons, out, (int)strlen (out));
						free (out);
					}
					return true;
				}
				printraw (core, len, 0);
			}
			break;
		}
		break;
	case 'y': // "py"
		switch (input[1]) {
		case '?':
			r_cons_cmd_help_match (core->cons, help_msg_p, "py", 0, false);
			break;
		case '-':
			if (r_config_get_b (core->config, "scr.interactive")) {
				int sz;
				char *data = r_stdin_slurp (&sz);
				if (data) {
					const char *const fn = ".tmp.py";
					r_file_dump (fn, (ut8 *)data, sz, false);
					r_core_callf (core, ". %s", fn);
					r_file_rm (fn);
					free (data);
				}
			} else {
				R_LOG_ERROR ("requires interactive shell");
			}
			break;
		case ':':
			r_core_callf (core, "#!python %s", input + 2);
			break;
		case ' ':
			{
				char *data = (char *)r_str_trim_head_ro (input + 2);
				int sz = strlen (data);
				if (R_STR_ISNOTEMPTY (data)) {
					const char *const fn = ".tmp.py";
					if (r_file_dump (fn, (ut8 *)data, sz, false)) {
						r_core_callf (core, ". %s", fn);
					}
					r_file_rm (fn);
				}
			}
			break;
		case 0:
			r_core_call (core, "yp");
			break;
		}
		break;
	case 'o': // "po"
		cmd_print_op (core, input);
		break;
	case 'x': // "px"
		if (input[1] == '-' && input[2] == '-') {
			int rowsize = r_config_get_i (core->config, "hex.cols");
			int ctxlines = r_num_math (core->num, input + 3);
			if (ctxlines < 0) {
				ctxlines = 0;
			}
			int size = rowsize + (rowsize * ctxlines * 2);
			ut64 addr = core->addr - (rowsize * ctxlines);
			r_core_cmdf (core, "px %d@0x%08" PFMT64x, size, addr);
			break;
		} else {
			bool show_offset = r_config_get_i (core->config, "hex.addr");
			if (show_offset) {
				core->print->flags |= R_PRINT_FLAGS_OFFSET;
			} else {
				core->print->flags &= ~R_PRINT_FLAGS_OFFSET;
			}
			int show_header = r_config_get_i (core->config, "hex.header");
			if (show_header) {
				core->print->flags |= R_PRINT_FLAGS_HEADER;
			} else {
				core->print->flags &= ~R_PRINT_FLAGS_HEADER;
			}
			/* Don't show comments in default case */
			core->print->use_comments = false;
		}
		r_cons_break_push (core->cons, NULL, NULL);
		switch (input[1]) {
		case 'j': // "pxj"
			if (len < core->blocksize) {
				r_print_jsondump (core->print, core->block, R_MIN (core->blocksize, len), 8);
			} else {
				ut8 *data = malloc (len + 1);
				if (data) {
					memset (data, core->io->Oxff, len + 1);
					r_io_read_at (core->io, core->addr, data, len);
					r_print_jsondump (core->print, data, len, 8);
					free (data);
				}
			}
			break;
		case '*': // "px*"
			r_core_cmd0 (core, "pc*");
			break;
		case '/': // "px/"
			r_core_print_examine (core, input + 2);
			break;
		case '?':
			r_cons_cmd_help (core->cons, help_msg_px);
			break;
		case '0': // "px0"
			if (l != 0) {
				int len = r_str_nlen ((const char *)core->block, core->blocksize);
				print_bytes (core, core->block, len, "%02x", 0);
			}
			break;
		case 'a': // "pxa"
			if (l != 0) {
				if (len % 16) {
					len += 16 - (len % 16);
				}
				annotated_hexdump (core, input + 2, len);
			}
			break;
		case 'x': // "pxx"
			if (l != 0) {
				core->print->flags |= R_PRINT_FLAGS_NONHEX;
				r_print_hexdump (core->print, core->addr, core->block, len, 8, 1, 1);
				core->print->flags &= ~R_PRINT_FLAGS_NONHEX;
			}
			break;
		case 'X': // "pxX"
			if (l != 0) {
				ut8 *buf = calloc (len, 4);
				if (buf) {
					r_io_read_at (core->io, core->addr, buf, len * 4);
					core->print->flags |= R_PRINT_FLAGS_NONHEX;
					r_print_hexdump (core->print, core->addr, buf, len * 4, 8, 1, 1);
					core->print->flags &= ~R_PRINT_FLAGS_NONHEX;
					free (buf);
				}
			}
			break;
		case 'A': // "pxA"
			if (input[2] == '?') {
				r_cons_cmd_help (core->cons, help_msg_pxA);
			} else if (l) {
				cmd_print_pxA (core, len, input + 2);
			}
			break;
		case 'b': // "pxb"
		case 'B': // "pxB"
			if (l != 0) {
				cmd_print_pxb (core, block, len, input);
			}
			break;
		case 'c': // "pxc"
			if (l != 0) {
				cmd_pxc (core, input, l, len);
			}
			break;
		case 'i': // "pxi"
			if (l != 0) {
				core->print->show_offset = r_config_get_i (core->config, "hex.addr");
				r_print_hexii (core->print, core->addr, core->block, core->blocksize, r_config_get_i (core->config, "hex.cols"));
			}
			break;
		case 'o': // "pxo"
			if (l != 0) {
				r_print_hexdump (core->print, core->addr, core->block, len, 8, 1, 1);
			}
			break;
		case 't': // "pxt"
		{
			ut64 origin = core->addr;
			const char *arg = strchr (input, ' ');
			if (arg) {
				origin = r_num_math (core->num, arg + 1);
			}
			// _pointer_table does r_core_cmd with @, so it modifies core->block
			// and this results in an UAF access when iterating over the jmptable
			// so we do a new allocation to avoid that issue
			ut8 *block = calloc (len, 1);
			if (block) {
				memcpy (block, core->block, len);
				_pointer_table (core, origin, core->addr, block, len, 4, input[2]);
				free (block);
			}
		}
		break;
		case 'u': // "pxu" // unsigned numbers
		case 'd': // "pxd" // signed numbers
			if (input[2] == '?') {
				if (input[1] == 'u') {
					r_cons_cmd_help (core->cons, help_msg_pxu);
				} else {
					r_cons_cmd_help (core->cons, help_msg_pxd);
				}
			} else if (l != 0) {
				switch (input[2]) {
				case '1': // "pxd1"
					// 1 byte signed words (byte)
					if (input[3] == 'j') {
						r_print_jsondump (core->print, core->block, len, 8);
					} else {
						const int nfmt = (input[1] == 'u')? -2: -1;
						r_print_hexdump (core->print, core->addr, core->block, len, nfmt, 4, 1);
					}
					break;
				case '2': // "pxd2"
					// 2 byte signed words (short)
					if (input[3] == 'j') {
						r_print_jsondump (core->print, core->block, len, 16);
					} else {
						const int nfmt = (input[1] == 'u')? -11: -10;
						r_print_hexdump (core->print, core->addr, core->block, len, nfmt, 2, 1);
					}
					break;
				case '8':
					if (input[3] == 'j') {
						r_print_jsondump (core->print, core->block, len, 64);
					} else {
						const int nfmt = (input[1] == 'u')? -9: -8;
						r_print_hexdump (core->print, core->addr, core->block, len, nfmt, 8, 1);
					}
					break;
				case '4':
				case ' ':
				case 'j':
				case 0:
					// 4 byte signed words
					if (input[2] == 'j' || (input[2] && input[3] == 'j')) {
						r_print_jsondump (core->print, core->block, len, 32);
					} else {
						const int nfmt = (input[1] == 'u')? 11: 10;
						r_print_hexdump (core->print, core->addr, core->block, len, nfmt, 4, 1);
					}
					break;
				default:
					r_cons_cmd_help (core->cons, help_msg_pxd);
					break;
				}
			}
			break;
		case '3': // "px3"
			if (l != 0) {
				if (input[2] == 'j') {
					r_print_jsondump (core->print, core->block, len, 24);
				} else {
					r_print_hexdump (core->print, core->addr, core->block, len, 48, 3, 1);
				}
			}
			break;
		case 'w': // "pxw"
			if (l != 0) {
				if (input[2] == 'j') {
					r_print_jsondump (core->print, core->block, len, 32);
				} else {
					r_print_hexdump (core->print, core->addr, core->block, len, 32, 4, 1);
				}
			}
			break;
		case 'W': // "pxW"
			if (l) {
				bool printOffset = (input[2] != 'q' && r_config_get_i (core->config, "hex.addr"));
				bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->print->config);
				len = len - (len % 4);
				RStrBuf sb;
				r_strbuf_init (&sb);
				RVecPrintColorSpan *flag_colors = r_print_color_spans (core->print, core->addr, len);
				for (i = 0; i < len; i += 4) {
					const char *a, *b;
					char *fn;
					RPrint *p = core->print;
					RFlagItem *f;
					ut32 v = r_read_ble32 (core->block + i, be);
					a = r_print_word_color (p, flag_colors, core->addr + i, core->addr + i, v, false);
					b = R_STR_ISNOTEMPTY (a)? Color_RESET: "";
					a = r_str_get (a);
					f = r_flag_get_at (core->flags, v, true);
					fn = NULL;
					if (f) {
						st64 delta = (v - f->addr);
						if (delta >= 0 && delta < 8192) {
							if (v == f->addr) {
								fn = strdup (f->name);
							} else {
								fn = r_str_newf ("%s+%" PFMT64d,
									f->name,
									v - f->addr);
							}
						}
					}
					if (printOffset) {
						r_print_section_strbuf (core->print, &sb, core->addr + i);
						r_strbuf_appendf (&sb, "0x%08" PFMT64x " %s0x%08" PFMT64x "%s%s%s\n", (ut64)core->addr + i, a, (ut64)v, b, fn? " ": "", r_str_get (fn));
					} else {
						r_strbuf_appendf (&sb, "%s0x%08" PFMT64x "%s\n", a, (ut64)v, b);
					}
					free (fn);
				}
				r_cons_print (core->cons, r_strbuf_get (&sb));
				r_strbuf_fini (&sb);
				RVecPrintColorSpan_free (flag_colors);
			}
			break;
		case 'r': // "pxr"
			if (l) {
				int mode = input[2];
				int wordsize = core->anal->config->bits / 8;
				if (mode == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_px, "pxr", 0, false);
					break;
				}
				if (mode && isdigit (mode)) {
					char tmp[2] = { input[2], 0 };
					wordsize = atoi (tmp);
					mode = input[3];
				}
				switch (wordsize) {
				case 1:
				case 2:
				case 4:
				case 8:
					cmd_pxr (core, len, mode, wordsize, mode? strchr (input, mode): NULL);
					break;
				default:
					R_LOG_ERROR ("Invalid word size. Use 1, 2, 4 or 8");
					break;
				}
			}
			break;
		case 'h': // "pxh"
			if (l) {
				if (input[2] == 'j') {
					r_print_jsondump (core->print, core->block, len, 16);
				} else {
					r_print_hexdump (core->print, core->addr, core->block, len, 32, 2, 1);
				}
			}
			break;
		case 'H': // "pxH"
			if (l != 0) {
				const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
				len = len - (len % 2);
				RVecPrintColorSpan *flag_colors = r_print_color_spans (core->print, core->addr, len);
				for (i = 0; i < len; i += 2) {
					const char *a, *b;
					char *fn;
					RPrint *p = core->print;
					RFlagItem *f;
					ut64 v = (ut64)r_read_ble16 (core->block + i, be);
					a = r_print_word_color (p, flag_colors, core->addr + i, core->addr + i, v, false);
					b = R_STR_ISNOTEMPTY (a)? Color_RESET: "";
					a = r_str_get (a);
					f = r_flag_get_at (core->flags, v, true);
					fn = NULL;
					if (f) {
						st64 delta = (v - f->addr);
						if (delta >= 0 && delta < 8192) {
							if (v == f->addr) {
								fn = strdup (f->name);
							} else {
								fn = r_str_newf ("%s+%" PFMT64d, f->name, v - f->addr);
							}
						}
					}
					r_cons_printf (core->cons, "0x%08" PFMT64x " %s0x%04" PFMT64x "%s %s\n", (ut64)core->addr + i, a, v, b, r_str_get (fn));
					free (fn);
				}
				RVecPrintColorSpan_free (flag_colors);
			}
			break;
		case 'q': // "pxq"
			if (l) {
				int bs = core->blocksize;
				if (r_core_block_size (core, len)) {
					r_core_block_read (core);
				}
				if (input[2] == 'j') {
					r_print_jsondump (core->print, core->block, len, 64);
				} else {
					r_print_hexdump (core->print, core->addr, core->block, len, 64, 8, 1);
				}
				if (bs != core->blocksize) {
					r_core_block_size (core, bs);
				}
			}
			break;
		case 'Q': // "pxQ"
			// TODO. show if flag name, or inside function
			if (l) {
				bool printOffset = (input[2] != 'q' && r_config_get_i (core->config, "hex.addr"));
				const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
				len = len - (len % 8);
				RStrBuf sb;
				r_strbuf_init (&sb);
				RVecPrintColorSpan *flag_colors = r_print_color_spans (core->print, core->addr, len);
				for (i = 0; i < len; i += 8) {
					const char *a, *b;
					char *fn;
					RPrint *p = core->print;
					RFlagItem *f;
					ut64 v = r_read_ble64 (core->block + i, be);
					a = r_print_word_color (p, flag_colors, core->addr + i, core->addr + i, v, false);
					b = R_STR_ISNOTEMPTY (a)? Color_RESET: "";
					a = r_str_get (a);
					f = r_flag_get_at (core->flags, v, true);
					fn = NULL;
					if (f) {
						st64 delta = (v - f->addr);
						if (delta >= 0 && delta < 8192) {
							if (v == f->addr) {
								fn = strdup (f->name);
							} else {
								fn = r_str_newf ("%s+%" PFMT64d, f->name, v - f->addr);
							}
						}
					}
					if (printOffset) {
						r_print_section_strbuf (core->print, &sb, core->addr + i);
						r_strbuf_appendf (&sb, "0x%08" PFMT64x " %s0x%016" PFMT64x "%s %s\n", (ut64)core->addr + i, a, v, b, r_str_get (fn));
					} else {
						r_strbuf_appendf (&sb, "%s0x%016" PFMT64x "%s\n", a, v, b);
					}
					free (fn);
				}
				r_cons_print (core->cons, r_strbuf_get (&sb));
				r_strbuf_fini (&sb);
				RVecPrintColorSpan_free (flag_colors);
			}
			break;
		case 's': // "pxs"
			if (l) {
				core->print->flags |= R_PRINT_FLAGS_SPARSE;
				r_print_hexdump (core->print, core->addr, core->block, len, 16, 1, 1);
				core->print->flags &= (((ut32)-1) &(~R_PRINT_FLAGS_SPARSE));
			}
			break;
		case 'e': // "pxe" // emoji dump
			cmd_pxe (core, input, l);
			break;
		case 'l': // "pxl"
			len = core->print->cols * len;
			/* fallthrough */
		default:
			if (l) {
				ut64 from = r_config_get_i (core->config, "diff.from");
				ut64 to = r_config_get_i (core->config, "diff.to");
				if (from == to && !from) {
					const char *sp = NULL;
					if (input[1] == '.') {
						sp = input + 2;
					}
					if (isdigit (input[1])) {
						sp = input + 1;
					}
					if (sp) {
						int n = (int)r_num_math (core->num, r_str_trim_head_ro (sp));
						if (!n) {
							goto beach;
						}
						len = n;
					}
					if (!r_core_block_size (core, len)) {
						len = core->blocksize;
					}
					r_core_block_read (core);
					r_print_hexdump (core->print, r_core_pava (core, core->addr), core->block, len, 16, 1, 1);
				} else {
					r_core_print_cmp (core, from, to);
				}
				core->num->value = len;
			}
			break;
		}
		r_cons_break_pop (core->cons);
		break;
	case '6': // "p6"
		switch (input[1]) {
		case 'd': // "p6d"
			switch (input[2]) {
			case '?':
				r_cons_cmd_help_match (core->cons, help_msg_p6, "p6d", 0, true);
				break;
			case 's': // "p6ds"
				if (input[3] == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_p6, "p6ds", 0, true);
				} else {
					char *a = r_str_trim_dup (input + 3);
					char *out = malloc ((4 + strlen (a)) * 4);
					if (out && r_base64_decode ((ut8 *)out, (const char *)a, strlen (a), true) > 0) {
						r_cons_println (core->cons, (const char *)out);
					} else {
						R_LOG_ERROR ("r_base64_decode: invalid stream");
					}
					free (a);
					free (out);
				}
				break;
			case 'z': // "p6dz"
				if (input[3] == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_p6, "p6dz", 0, true);
				} else {
					len = r_str_nlen ((const char *)block, len);
					int olen;
					ut8 *out = r_base64_decode_dyn ((const char *)block, len, &olen, false);
					if (out && olen > 0) {
						r_cons_println (core->cons, (const char *)out);
					} else {
						R_LOG_ERROR ("r_base64_decode: invalid stream");
					}
					free (out);
				}
				break;
			default: {
				len = len > core->blocksize? core->blocksize: len;
				// only decode the leading base64 run, otherwise the tolerant
				// decoder harvests alphabet bytes from trailing binary garbage
				int blen = 0;
				while (blen < len) {
					const ut8 c = block[blen];
					if (!(IS_UPPER (c) || IS_LOWER (c) || (c >= '0' && c <= '9')
							|| c == '+' || c == '/' || c == '-' || c == '_'
							|| c == '=' || IS_WHITECHAR (c))) {
						break;
					}
					blen++;
				}
				int olen;
				ut8 *out = r_base64_decode_dyn ((const char *)block, blen, &olen, false);
				if (out && olen > 0) {
					r_cons_println (core->cons, (const char *)out);
				} else {
					R_LOG_ERROR ("r_base64_decode: invalid stream");
				}
				free (out);
				break;
			}
			}
			break;
		case 'e': // "p6e"
			switch (input[2]) {
			case '?':
				r_cons_cmd_help_match (core->cons, help_msg_p6, "p6e", 0, true);
				break;
			case 's': // "p6es"
				if (input[3] == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_p6, "p6es", 0, true);
				} else {
					char *a = r_str_trim_dup (input + 3);
					char *out = r_base64_encode_dyn ((const ut8 *)a, strlen (a));
					if (out) {
						r_cons_println (core->cons, out);
					}
					free (a);
					free (out);
				}
				break;
			case 'z': // "p6ez"
				if (input[3] == '?') {
					r_cons_cmd_help_match (core->cons, help_msg_p6, "p6ez", 0, true);
				} else {
					len = r_str_nlen ((const char *)block, len);
					char *out = r_base64_encode_dyn (block, len);
					if (out) {
						r_cons_println (core->cons, out);
					}
					free (out);
				}
				break;
			default: {
				len = len > core->blocksize? core->blocksize: len;
				char *out = r_base64_encode_dyn (block, len);
				if (out) {
					r_cons_println (core->cons, out);
				}
				free (out);
				break;
			}
			}
			break;
		case '?':
		default:
			r_cons_cmd_help (core->cons, help_msg_p6);
			break;
		}
		break;
	case '8': // "p8"
		if (input[1] == '?') {
			r_cons_cmd_help (core->cons, help_msg_p8);
		} else if (l) {
			bool rad = strchr (input, '*');
			if (!r_core_block_size (core, len)) {
				len = core->blocksize;
			}
			if (input[1] == 'j') { // "p8j"
				r_core_cmdf (core, "pcj %s", input + 2);
			} else if (input[1] == 's') { // "p8s"
				r_core_block_read (core);
				block = core->block;
				print_bytes (core, block, l, "%02x", ' ');
			} else if (input[1] == ',') { // "p8,"
				r_core_block_read (core);
				block = core->block;
				print_bytes (core, block, l, "0x%02x", ',');
			} else if (input[1] == 'x') { // "p8x"
				r_core_block_read (core);
				block = core->block;
				int cols = r_config_get_i (core->config, "hex.cols");
				if (cols < 1) {
					cols = 1;
				}
				int i;
				for (i = 0; i < len; i += cols) {
					if (rad) {
						r_cons_printf (core->cons, "wx+ ");
					}
					print_bytes (core, block + i, R_MIN (cols, len - i), "%02x", 0);
				}
			} else if (input[1] == 'd') { // "p8d"
				int i;
				for (i = 0; i < len; i++) {
					r_cons_printf (core->cons, "%d ", block[i]);
				}
				r_cons_newline (core->cons);
			} else if (input[1] == 'b') { // "p8b"
				r_core_cmdf (core, "p8 $BS @ $BB");
			} else if (input[1] == 'f') { // "p8f"
				ut64 at = core->addr;
				switch (input[2]) {
				case 'm':
					p8fm (core, at, input[3]);
					break;
				case 'j':
				case 0:
					if (r_anal_get_function_at (core->anal, at)) {
						r_core_cmdf (core, "p8%c $FS @ $FB", input[2]);
					} else {
						R_LOG_ERROR ("Cannot find function here");
					}
					break;
				case '?':
					r_cons_cmd_help_match (core->cons, help_msg_p8, "p8f", 0, false);
					break;
				default:
					r_core_return_invalid_command (core, "p8f", input[2]);
					break;
				}
			} else {
				if (!rad && input[1] && input[1] != ' ') {
					r_core_return_invalid_command (core, "p8", input[1]);
					break;
				}
				r_core_block_read (core);
				block = core->block;
				if (rad) {
					r_cons_printf (core->cons, "wx+ ");
				}
				print_bytes (core, block, len, "%02x", 0);
			}
		}
		break;
	case 'g': // "pg"
		cmd_print_gadget (core, input + 1);
		break;
	case 'f': // "pf"
		cmd_print_format (core, input, block, len);
		break;
	case 'F': // "pF"
		cmd_print_fromage (core, input + 1, block, len);
		break;
	case 'k': // "pk"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_p, "pk", 0, false);
		} else if (r_str_startswith (input, "kill")) {
			RListIter *iter;
			RDebugPid *pid;
			const char *arg = strchr (input, ' ');
			RDebugPlugin *plugin = R_UNWRAP3 (core->dbg, current, plugin);
			if (plugin && plugin->pids) {
				RList *pids = plugin->pids (core->dbg, 0);
				if (pids && R_STR_ISNOTEMPTY (arg)) {
					arg++;
					r_list_foreach (pids, iter, pid) {
						if (strstr (pid->path, arg)) {
							r_cons_printf (core->cons, "dk 9 %d\n", pid->pid);
						}
						// r_debug_kill (core->dbg, pid->pid, pid->pid, 9); // kill -9
					}
				}
				r_list_free (pids);
			}
		} else if (l > 0) {
			len = len > core->blocksize? core->blocksize: len;
			char *s = r_print_randomart (block, len, core->addr);
			r_cons_println (core->cons, s);
			free (s);
		}
		break;
	case 'K': // "pK"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_p, "pK", 0, true);
		} else if (l > 0) {
			len = len > core->blocksize? core->blocksize: len;
			int w, h;
			RConsCanvas *c;
			w = r_cons_get_size (core->cons, &h);
			ut64 offset0 = core->addr;
			int cols = (w / 20);
			int rows = (h / 12);
			int i, j;
			char *s;
			if (rows < 1) {
				rows = 1;
			}
			int flags = r_cons_canvas_flags (core->cons);
			c = r_cons_canvas_new (core->cons, w, rows * 11, flags);
			for (i = 0; i < rows; i++) {
				for (j = 0; j < cols; j++) {
					r_cons_canvas_gotoxy (c, j * 20, i * 11);
					core->addr += len;
					r_io_read_at (core->io, core->addr, core->block, len);
					s = r_print_randomart (core->block, len, core->addr);
					r_cons_canvas_write (c, s);
					free (s);
				}
			}
			r_cons_canvas_print (c);
			r_cons_canvas_free (c);
			r_io_read_at (core->io, offset0, core->block, len);
			core->addr = offset0;
			r_cons_printf (core->cons, "\n");
		}
		break;
	case 'n': // easter
		R_LOG_ERROR ("easter egg license has expired");
		break;
	case 'l': // "pl"
		r_print_list (core, r_str_trim_head_ro (input + 1));
		break;
	case 't': // "pt"
		switch (input[1]) {
		case '.': // "pt." same as "date"
		{
			char *nostr = r_time_secs_tostring (r_time_today ());
			r_cons_println (core->cons, nostr);
			free (nostr);
		}
		break;
		case ' ':
		case '\0':
#if 0
			// len must be multiple of 4 since r_mem_copyendian move data in fours - sizeof (ut32)
			if (len < sizeof (ut32)) {
				R_LOG_WARN ("You should change the block size: b %d", (int) sizeof (ut32));
			}
			if (len % sizeof (ut32)) {
				len = len - (len % sizeof (ut32));
			}
			for (l = 0; l < len; l += sizeof (ut32)) {
				r_print_date_unix (core->print, block + l, sizeof (ut32));
			}
#else
			if (len < sizeof (ut32)) {
				R_LOG_WARN ("You should change the block size: b %d", (int)sizeof (ut32));
			} else {
				RPrint *p = core->print;
				const bool be = (p && p->config)? R_ARCH_CONFIG_IS_BIG_ENDIAN (p->config): R_SYS_ENDIAN;
				for (l = 0; l + sizeof (ut32) <= len; l += sizeof (ut32)) {
					ut32 hnxts = r_read_ble32 (block + l, be);
					ut64 ts = r_time_unix_today (hnxts, p->datezone);
					char *s = r_time_secs_tostring (ts);
					r_cons_printf (core->cons, "%s\n", s);
					free (s);
				}
			}
#endif
			break;
		case 'h': // "pth"
#if 1
			// len must be multiple of 4 since r_mem_copyendian move data in fours - sizeof (ut32)
			if (len < sizeof (ut32)) {
				R_LOG_WARN ("We need at least 4 bytes");
			} else {
				RPrint *p = core->print;
				const bool be = (p && p->config)? R_ARCH_CONFIG_IS_BIG_ENDIAN (p->config): R_SYS_ENDIAN;
				for (l = 0; l + sizeof (ut32) <= len; l += sizeof (ut32)) {
					ut32 hfsts = r_read_ble32 (block + l, be);
					ut64 ts = r_time_hfs_today (hfsts, p->datezone);
					char *s = r_time_secs_tostring (ts);
					r_cons_printf (core->cons, "%s\n", s);
					free (s);
				}
			}
#else
			// len must be multiple of 4 since r_mem_copyendian move data in fours - sizeof (ut32)
			if (len < sizeof (ut32)) {
				R_LOG_WARN ("Change the block size: b %d", (int)sizeof (ut32));
			}
			for (l = 0; l < len; l += sizeof (ut32)) {
				r_print_date_hfs (core->print, block + l, sizeof (ut32));
			}
#endif
			break;
		case 'b': // "ptb"
			if (len < sizeof (ut64)) {
				R_LOG_WARN ("Change the block size: b %d", (int)sizeof (ut64));
			}
			if (len % sizeof (ut64)) {
				len = len - (len % sizeof (ut64));
			}
			for (l = 0; l < len; l += sizeof (ut64)) {
				ut64 ts = r_read_le64 (block + l);
				int sb, beats = r_time_beats (ts, &sb);
				r_cons_printf (core->cons, "@%03d.%d\n", beats, sb);
			}
			break;
		case 'd': // "ptd"
			// len must be multiple of 4 since r_print_date_dos read buf+3
			// if block size is 1 or 5 for example it reads beyond the buffer
			if (len < sizeof (ut32)) {
				R_LOG_WARN ("Change the block size: b %d", (int)sizeof (ut32));
			}
			if (len % sizeof (ut32)) {
				len = len - (len % sizeof (ut32));
			}
			for (l = 0; l < len; l += sizeof (ut32)) {
				r_print_date_dos (core->print, block + l, sizeof (ut32));
			}
			break;
		case 'n': // "ptn"
			if (len < sizeof (ut64)) {
				R_LOG_WARN ("Change the block size: b %d", (int)sizeof (ut64));
			}
			if (len % sizeof (ut64)) {
				len = len - (len % sizeof (ut64));
			}
			for (l = 0; l < len; l += sizeof (ut64)) {
				r_print_date_w32 (core->print, block + l, sizeof (ut64));
			}
			break;
		case '?':
			r_cons_cmd_help (core->cons, help_msg_pt);
			break;
		}
		break;
	case 'q': // "pq"
		switch (input[1]) {
		case '?':
			r_cons_cmd_help (core->cons, help_msg_pq);
			len = 0;
			break;
		case 's': // "pqs" // TODO pqs or pqz or pq0 :D
		case 'z': // for backward compat
			len = r_str_nlen ((const char *)block, core->blocksize);
			break;
		default:
			if (len < 1) {
				len = 0;
			}
			if (len > core->blocksize) {
				len = core->blocksize;
			}
			break;
		}
		if (len > 0) {
			bool inverted = (input[1] == 'i'); // pqi -- inverted colors
			char *res = r_qrcode_gen (block, len, r_config_get_i (core->config, "scr.utf8"), inverted);
			if (res) {
				r_cons_printf (core->cons, "%s\n", res);
				free (res);
			}
		}
		break;
	case 'z': // "pz"
		if (input[1] == '?') {
			r_cons_cmd_help (core->cons, help_msg_pz);
		} else {
			RIOMap *map;
			RListIter *iter;
			RList *list = r_core_get_boundaries_prot (core, -1, NULL, "zoom");
			if (list && r_list_length (list) > 0) {
				RListIter *iter1 = list->head;
				RIOMap *map1 = iter1->data;
				from = map1->itv.addr;
				r_list_foreach (list, iter, map) {
					to = r_io_map_end (map);
				}
			} else {
				from = core->addr;
				to = from + core->blocksize;
			}
			ut64 maxsize = r_config_get_i (core->config, "zoom.maxsz");
			int oldva = core->io->va;
			char *oldmode = NULL;
			bool do_zoom = true;
			bool json = false;
			char mode_ch = input[1];

			if (mode_ch == 'j') {
				// "pzj" = default mode + JSON
				json = true;
				mode_ch = 0;
			} else if (mode_ch && mode_ch != ' ' && input[2] == 'j') {
				// "pzej" = entropy + JSON
				json = true;
			}

			core->io->va = 0;
			if (mode_ch && mode_ch != ' ') {
				if (strchr ("0aAcdefFhimpszm", mode_ch)) {
					char mode_str[2] = { mode_ch, 0 };
					oldmode = strdup (r_config_get (core->config, "zoom.byte"));
					r_config_set (core->config, "zoom.byte", mode_str);
				} else {
					do_zoom = false;
					r_core_return_invalid_command (core, "pz", mode_ch);
				}
			}
			if (do_zoom && l > 0) {
				if (json) {
					ut64 zsize = (to - from);
					zsize = l? zsize / l: 0;
					r_print_zoom_buf (core->print, printzoomcallback, core, from, to, l, (int)maxsize);
					r_print_jsondump (core->print, core->print->zoom->buf, core->print->zoom->size, 8);
				} else {
					r_print_zoom (core->print, printzoomcallback, core, from, to, l, (int)maxsize);
				}
			}
			if (oldmode) {
				r_config_set (core->config, "zoom.byte", oldmode);
			}
			core->io->va = oldva;
			R_FREE (oldmode);
			r_list_free (list);
		}
		break;
	case '?':
		r_cons_cmd_help (core->cons, help_msg_p);
		break;
	default:
		if (*input && input[1] == 'j') {
			r_cons_cmd_help_json (core->cons, help_msg_p);
		} else {
			r_core_return_invalid_command (core, "p", ch0);
		}
		break;
	}
beach:
	if (myblock) {
		free (block);
	}
	if (tmpseek != UT64_MAX && tmpseek != core->addr) {
		r_core_seek (core, tmpseek, SEEK_SET);
		r_core_block_read (core);
	}
	if (tbs != core->blocksize) {
		r_core_block_size (core, tbs);
	}
	return ret;
}

static int cmd_hexdump(void *data, const char *input) {
	char *pcmd = r_str_newf ("x%s", input);
	int rc = cmd_print (data, pcmd);
	free (pcmd);
	return rc;
}

#endif
