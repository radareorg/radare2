/* radare - LGPL - Copyright 2009-2026 - pancake */

#define R_LOG_ORIGIN "cfile"

#include <r_core.h>

static bool close_but_cb(void *user, void *data, ut32 id) {
	RCore *core = (RCore *)user;
	RIODesc *desc = (RIODesc *)data;
	if (core && desc && core->io->desc) {
		if (desc->fd != core->io->desc->fd) {
			// TODO: use the API
			r_core_cmdf (core, "o-%d", desc->fd);
		}
	}
	return true;
}

// TODO: move to IO as a helper? .. rename to close_others? close_therest?
R_API bool r_core_file_close_all_but(RCore *core) {
	r_id_storage_foreach (&core->io->files, close_but_cb, core);
	return true;
}

static bool num_get(RCore *core, const char *str, ut64 *n) {
	const char *err = NULL;
	*n = r_num_get_err (core->num, str, &err);
	return !err;
}

static void load_gp_mips(RCore *core) {
	ut64 e0 = 0;
	bool has_e0 = num_get (core, "entry0", &e0);
	ut64 gp = UT64_MAX;
	bool has_gp = num_get (core, "loc._gp", &gp) && gp != UT64_MAX;
	if (!has_gp && has_e0) {
		r_core_cmd0 (core, "aeim;s entry0;dr PC=entry0");
		r_config_set (core->config, "anal.roregs", "zero"); // gp is writable here
		r_core_cmd0 (core, "10aes");
		gp = r_reg_getv (core->anal->reg, "gp");
		r_core_cmd0 (core, "dr0;aeim");
		// Align MIPS GP to 16-byte boundary
		has_gp = gp != UT64_MAX;
		if (has_gp) {
			gp = (gp + 0xf) & ~(ut64)0xf;
			r_reg_setv (core->anal->reg, "gp", gp);
		}
		r_config_set (core->config, "anal.roregs", "zero,gp");
	}
	if (!has_gp) {
		return;
	}
	// Align MIPS GP to 16-byte boundary
	gp = (gp + 0xf) & ~(ut64)0xf;
	R_LOG_DEBUG ("[mips] gp: 0x%08"PFMT64x, gp);
	r_config_set_i (core->config, "anal.gp", gp);
}

static ut64 sda_base_sym(RCore *core) {
	// flag prefix depends on symbol type: NOTYPE -> loc, OBJECT -> obj
	ut64 v;
	if (num_get (core, "loc._SDA_BASE_", &v) && v != UT64_MAX) {
		return v;
	}
	if (num_get (core, "obj._SDA_BASE_", &v) && v != UT64_MAX) {
		return v;
	}
	return UT64_MAX;
}

static ut64 ppc32_sda_base(RCore *core) {
	RBinInfo *info = r_bin_get_info (core->bin);
	if (!info || !info->type || !strstr (info->type, "EXEC")) {
		return UT64_MAX;
	}
	ut64 sdata = UT64_MAX;
	if (!num_get (core, "section..sdata", &sdata) || sdata == UT64_MAX) {
		return UT64_MAX;
	}
	ut64 base = sdata + 0x8000;
	ut64 sym = sda_base_sym (core);
	if (sym != UT64_MAX && sym != base) {
		// r2 isn't the SDA base (eg. ppc32 TLS pointer)
		return UT64_MAX;
	}
	return base;
}

static ut64 ppc64_toc_base(RCore *core) {
	ut64 opd = UT64_MAX;
	if (num_get (core, "section..opd", &opd) && opd != UT64_MAX) {
		ut8 buf[8];
		if (r_io_read_at (core->io, opd + 8, buf, 8)) {
			ut64 v = r_read_be64 (buf);
			if (v && v != UT64_MAX) {
				return v;
			}
		}
	}
	ut64 t = UT64_MAX;
	bool has_t = num_get (core, "section..toc", &t);
	if (!has_t || t == UT64_MAX) {
		has_t = num_get (core, "section..got", &t);
	}
	if (has_t && t != UT64_MAX) {
		return t + 0x8000;
	}
	return UT64_MAX;
}

static void load_gp_ppc(RCore *core) {
	ut64 gp = (core->rasm->config->bits == 64)? ppc64_toc_base (core): ppc32_sda_base (core);
	if (gp != UT64_MAX) {
		R_LOG_DEBUG ("[ppc] gp: 0x%"PFMT64x, gp);
		r_config_set_i (core->config, "anal.gp", gp);
		r_reg_setv (core->anal->reg, "r2", gp);
	}
}

static void load_gp_m68k(RCore *core) {
	RBinObject *bo = r_bin_cur_object (core->bin);
	if (!core->io->va || !bo || !bo->plugin || strcmp (bo->plugin->meta.name, "hunk") || !bo->relocs || !bo->entries) {
		return;
	}
	const RBinAddr *entry = r_list_first (bo->entries);
	if (!entry) {
		return;
	}
	RAnalOp *op = r_core_anal_op (core, entry->vaddr + bo->baddr_shift, R_ARCH_OP_MASK_BASIC);
	if (!op) {
		return;
	}
	ut64 addr = op->type == R_ANAL_OP_TYPE_CALL? op->jump: op->addr;
	r_anal_op_free (op);
	// Amiga small-data startup calls a helper containing LEA data+$7ffe,A4 followed by RTS.
	ut8 buf[8];
	if (!r_io_read_at (core->io, addr, buf, sizeof (buf)) || r_read_be16 (buf) != 0x49f9 || r_read_be16 (buf + 6) != 0x4e75) {
		return;
	}
	RBinReloc *reloc = r_core_getreloc (core, addr + 2, 1);
	if (!reloc || reloc->type != R_BIN_RELOC_32) {
		return;
	}
	ut64 base = (ut32)(reloc->addend - 0x7ffe) + bo->baddr_shift;
	RBinSection *section = r_bin_get_section_at (bo, base, true);
	if (section && section->is_data && base == section->vaddr + bo->baddr_shift) {
		ut32 gp = base + 0x7ffe;
		r_config_set_i (core->config, "anal.gp", gp);
		r_reg_setv (core->anal->reg, "a4", gp);
	}
}

// R2R db/cmd/cmd_eval
static void load_gp(RCore *core) {
	RArchConfig *cfg = core->rasm->config;
	if (!cfg) {
		return;
	}
	if (r_str_startswith (cfg->arch, "mips")) {
		load_gp_mips (core);
	} else if (!strcmp (cfg->arch, "m68k")) {
		load_gp_m68k (core);
	} else if (r_str_startswith (cfg->arch, "ppc")
			&& (cfg->bits == 64 || cfg->bits == 32)
			&& R_ARCH_CONFIG_IS_BIG_ENDIAN (cfg)) {
		load_gp_ppc (core);
	}
}

R_API bool r_core_file_reopen(RCore *core, const char *args, int perm, int loadbin) {
	const bool isdebug = r_config_get_b (core->config, "cfg.debug");
	char *path;
	ut64 laddr = r_config_get_i (core->config, "bin.laddr");
	RIODesc *odesc = core->io->desc;
	RBinFile *bf = odesc ? r_bin_file_find_by_fd (core->bin, odesc->fd) : NULL;
	char *ofilepath = NULL, *obinfilepath = (bf && bf->file)? strdup (bf->file): NULL;
	bool ret = false;
	ut64 origoff = core->addr;
	if (odesc) {
		if (odesc->referer) {
			ofilepath = odesc->referer;
		} else if (odesc->uri) {
			ofilepath = odesc->uri;
		}
	}

	ut64 new_baddr = UT64_MAX;
	if (args) {
		new_baddr = r_num_math (core->num, args);
		if (new_baddr && new_baddr != UT64_MAX) {
			r_config_set_i (core->config, "bin.baddr", new_baddr);
		} else {
			new_baddr = UT64_MAX;
		}
	}
	if (new_baddr == UT64_MAX) {
		if (core->bin->options.aslr) {
			new_baddr = ((ut64)r_num_rand (32)) << 24;
			r_config_set_i (core->config, "bin.baddr", new_baddr);
		} else {
			new_baddr = r_config_get_i (core->config, "bin.baddr");
		}
	}

	if (!r_sandbox_check (R_SANDBOX_GRAIN_FILES | R_SANDBOX_GRAIN_DISK)) {
		R_LOG_ERROR ("Cannot reopen in sandbox");
		free (obinfilepath);
		return false;
	}
	if (!odesc) {
		R_LOG_ERROR ("No file opened to reopen");
		free (ofilepath);
		free (obinfilepath);
		return false;
	}
	int newpid = odesc->fd;

	if (isdebug) {
		r_debug_kill (core->dbg, core->dbg->pid, core->dbg->tid, 9); // SIGKILL
		do {
			r_debug_continue (core->dbg);
		} while (!r_debug_is_dead (core->dbg));
		r_debug_detach (core->dbg, core->dbg->pid);
		perm = R_PERM_RWX;
	} else if (!perm) {
		// read-only, but sections keep the x bit the file was opened with
		perm = R_PERM_R | (odesc->perm & R_PERM_X);
	}
	if (!ofilepath) {
		R_LOG_ERROR ("Unknown file path");
		free (obinfilepath);
		return false;
	}

	// HACK: move last mapped address to higher place
	// XXX - why does this hack work?
	// when the new memory maps are created.
	path = r_str_trim_dup (ofilepath);
	free (obinfilepath);
	obinfilepath = r_str_trim_dup (ofilepath);

	RIODesc *file = r_core_file_open (core, path, perm, laddr);
	if (isdebug) {
		int newtid = newpid;
		if (core->io->desc) {
			newpid = r_io_fd_get_pid (core->io, core->io->desc->fd);
#if __linux__
			core->dbg->main_pid = newpid;
			newtid = newpid;
#else
			newtid = r_io_fd_get_tid (core->io, core->io->desc->fd);
#endif
		}
		// Reset previous pid and tid
		core->dbg->pid = -1;
		core->dbg->tid = -1;
		core->dbg->recoil_mode = R_DBG_RECOIL_NONE;
		memset (&core->dbg->reason, 0, sizeof (core->dbg->reason));
		// Reopen and attach
		r_core_setup_debugger (core, "native", true);
		r_debug_select (core->dbg, newpid, newtid);
	}

	if (file) {
		bool had_rbin_info = false;

		if (odesc && bf) {
			if (r_bin_file_delete (core->bin, bf->id)) {
				had_rbin_info = true;
			}
		}
		r_io_fd_close (core->io, odesc->fd);
		// close the rest before rbin maps the new file: its zero-filled
		// tails reuse null:// descs that closing them later would unmap
		if (core->io->desc && core->io->desc->fd >= 0) {
			r_core_cmd0 (core, "o-!");
		}
		r_core_file_close_all_but (core);
		R_LOG_INFO ("File %s reopened in %s mode", path, (perm & R_PERM_W)? "read-write": "read-only");
		if (loadbin && (loadbin == 2 || had_rbin_info)) {
			ut64 baddr;
			if (isdebug) {
				baddr = r_debug_get_baddr (core->dbg, path);
			} else if (new_baddr != UT64_MAX) {
				baddr = new_baddr;
			} else {
				if (core->bin->options.aslr) {
					baddr = r_num_rand (32) << 24;
					r_config_set_i (core->config, "bin.baddr", baddr);
				} else {
					baddr = r_config_get_i (core->config, "bin.baddr");
				}
			}
			ret = r_core_bin_load (core, obinfilepath, baddr);
			r_core_bin_update_arch_bits (core);
			if (!ret) {
				R_LOG_ERROR ("Failed to reload rbin for: %s", path);
			}
			origoff = r_num_math (core->num, "entry0");
		}

		// r_core_bin_load runs cmd.load, which can close the new desc
		if (!loadbin && core->bin->cur && r_io_desc_get (core->io, file->fd)) {
			//force here NULL because is causing uaf look this better in future XXX @alvarofe
			core->bin->cur = NULL;
		}
		// close old file
	} else if (odesc) {
		R_LOG_ERROR ("Cannot reopen file: %s with perms 0x%x, attempting to open read-only", path, perm);
		// lower it down back
		//ofile = r_core_file_open (core, path, R_PERM_R, addr);
	} else {
		R_LOG_ERROR ("Cannot reopen");
	}
	if (core->io->desc) {
		core->switch_file_view = 1;
		r_core_block_read (core);
	}
	r_core_seek (core, origoff, true);
	if (isdebug) {
		r_core_cmd0 (core, "arp>$_"); // Fixes a bug where registers are not synced wtf
		// r_debug_reg_sync (core->dbg, R_REG_TYPE_GPR, false); // does nothing
		r_core_cmd0 (core, ".dm*");
		r_core_cmd0 (core, ".dr*");
		r_core_call (core, "sr PC");
	} else {
		load_gp (core);
	}
	// update anal io bind
	r_io_bind (core->io, &(core->anal->iob));
	// This is done to ensure that the file is correctly
	// loaded into the view
	free (obinfilepath);
	//free (ofilepath);
	// causes double free . dont free file here // R_FREE (file);
	free (path);
	return ret;
}

R_API void r_core_sysenv_end(RCore *core, const char *cmd) {
	// TODO: remove tmpfilez
	if (strstr (cmd, "R2_BLOCK")) {
		// remove temporary BLOCK file
		char *f = r_sys_getenv ("R2_BLOCK");
		if (f) {
			r_file_rm (f);
			r_sys_setenv ("R2_BLOCK", NULL);
			free (f);
		}
	}
	r_sys_setenv ("R2_FILE", NULL);
	r_sys_setenv ("R2_BYTES", NULL);
	r_sys_setenv ("R2_OFFSET", NULL);
	r_sys_setenv ("R2_UTF8", NULL);

	// remove temporary R2_CONFIG file
	char *r2_config = r_sys_getenv ("R2_CONFIG");
	if (r2_config) {
		r_file_rm (r2_config);
		r_sys_setenv ("R2_CONFIG", NULL);
		free (r2_config);
	}
}

R_API char *r_core_sysenv_begin(RCore *core, const char *cmd) {
	char *f, *ret = cmd? strdup (cmd): NULL;
	RIODesc *desc = core->io->desc;
	if (cmd && strstr (cmd, "R2_BYTES")) {
		char *s = r_hex_bin2strdup (core->block, core->blocksize);
		r_sys_setenv ("R2_BYTES", s);
		free (s);
	}
	r_strf_buffer (64);
	r_sys_setenv ("RABIN2_PDBSERVER", r_config_get (core->config, "pdb.server"));
	char *r2file = r_core_cmd_str (core, "o.");
	r_str_trim (r2file);
	r_sys_setenv ("R2_FILE", r2file);
	free (r2file);
	if (desc && desc->name) {
		r_sys_setenv ("R2_SIZE", r_strf ("%"PFMT64d, r_io_desc_size (desc)));
		if (cmd && strstr (cmd, "R2_BLOCK")) {
			// replace BLOCK in RET string
			if ((f = r_file_temp ("r2block"))) {
				if (r_file_dump (f, core->block, core->blocksize, 0)) {
					r_sys_setenv ("R2_BLOCK", f);
				}
				free (f);
			}
		}
	}
	r_sys_setenv ("R2_COLOR", r_config_get (core->config, "scr.color"));

	r_sys_setenv ("R2_ADDR", r_strf ("%"PFMT64d, core->addr));
	r_sys_setenv ("R2_XADDR", r_strf ("0x%08"PFMT64x, core->addr));
#if 0
	r_sys_setenv ("R2_OFFSET", r_strf ("%"PFMT64d, core->addr));
	r_sys_setenv ("R2_XOFFSET", r_strf ("0x%08"PFMT64x, core->addr));
#endif
	r_sys_setenv ("R2_BADDR", r_strf ("0x%08"PFMT64x, r_config_get_i (core->config, "bin.baddr")));
	r_sys_setenv ("R2_ENDIAN", R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config)? "big": "little");	// XXX
	r_sys_setenv ("R2_BSIZE", r_strf ("%d", core->blocksize));
#if 0
	// dump current config file so other r2 tools can use the same options
	char *config_sdb_path = NULL;
	int config_sdb_fd = r_file_mkstemp (NULL, &config_sdb_path);
	if (config_sdb_fd >= 0) {
		close (config_sdb_fd);
	}
	Sdb *config_sdb = sdb_new (NULL, config_sdb_path, 0);
	r_config_serialize (core->config, config_sdb);
	sdb_sync (config_sdb);
	sdb_free (config_sdb);
	r_sys_setenv ("R2_CONFIG", config_sdb_path);
#endif
	r_sys_setenv ("RABIN2_LANG", r_config_get (core->config, "bin.lang"));
	r_sys_setenv ("RABIN2_DEMANGLE", r_config_get (core->config, "bin.demangle"));
	r_sys_setenv ("R2_ARCH", r_config_get (core->config, "asm.arch"));
	r_sys_setenv ("R2_BITS", r_strf ("%"PFMT64u, r_config_get_i (core->config, "asm.bits")));
	char *s = sdb_itoas (r_config_get_i (core->config, "scr.color"), 10);
	r_sys_setenv ("R2_COLOR", s);
	free (s);
	r_sys_setenv ("R2_UTF8", r_config_get_b (core->config, "scr.utf8")? "1": "0");
	r_sys_setenv ("R2_IOVA", r_config_get_b (core->config, "io.va")? "1": "0");
#if 0
	free (config_sdb_path);
#endif
	return ret;
}

#if !__linux__ && !R2__WINDOWS__
static bool is_base_map(RDebugMap *map) {
	if ((map->perm & 1) == 1) { // "--x"
		// only used by FreeBSD (and PS5)
		return true;
	}
	if ((map->perm & 5) == 5) { // "r-x"
		return true;
	}
	return false;
}
static ut64 get_base_from_maps(RCore *core, const char *file) {
	RDebugMap *map;
	RListIter *iter;
	ut64 b = 0LL;

	r_debug_map_sync (core->dbg); // update process memory maps
	r_list_foreach (core->dbg->maps, iter, map) {
		if (is_base_map (map)) {
			// TODO: make this more flexible
			// XXX - why "copy/" here?
			if (map->name && strstr (map->name, "copy/")) {
				return map->addr;
			}
			if (file) {
				if (map->file && !strcmp (map->file, file)) {
					return map->addr;
				}
				if (map->name && !strcmp (map->name, file)) {
					return map->addr;
				}
			}
			// XXX - Commented out, as this could unexpected results
			//b = map->addr;
		}
	}
	// fallback resolution copied from cmd_debug.c:r_debug_get_baddr
	r_list_foreach (core->dbg->maps, iter, map) {
		if (is_base_map (map)) {
			return map->addr;
		}
	}

	return b;
}
#endif

#if __linux__ || __APPLE__
static bool setbpint(RCore *r, const char *mode, const char *sym) {
	RBreakpointItem *bp;
	RFlagItem *fi = r_flag_get (r->flags, sym);
	if (!fi) {
		return false;
	}
	bp = r_bp_add_sw (r->dbg->bp, fi->addr, 1, R_BP_PROT_EXEC);
	if (bp) {
		bp->internal = true;
#if __linux__
		bp->data = r_str_newf ("?e %s: %s", mode, sym);
#else
		bp->data = r_str_newf ("?e %s: %s;ps@rdi", mode, sym);
#endif
		return true;
	}
	R_LOG_ERROR ("Cannot set breakpoint at %s", sym);
	return false;
}
#endif

// XXX - need to handle index selection during debugging
static int r_core_file_load_for_debug(RCore *r, ut64 baseaddr, const char * R_NULLABLE filenameuri) {
	RIODesc *desc = r->io->desc;
	RBinFile *bf = NULL;
	RBinPlugin *plugin;
	int xtr_idx = 0; // if 0, load all if xtr is used

	// TODO : Honor file.path eval var too?
	if (filenameuri) {
		if (r_str_startswith (filenameuri, "dbg://")) {
			filenameuri += 6;
		} else if (r_str_startswith (filenameuri, "sysgdb://")) {
			filenameuri += 9;
		}
	}
	if (!desc) {
		return false;
	}
	int fd = desc->fd;
	r_debug_select (r->dbg, r_io_fd_get_pid (r->io, fd),
			r_io_fd_get_tid (r->io, fd));
#if !__linux__
#if !R2__WINDOWS__
	baseaddr = get_base_from_maps (r, filenameuri);
#endif
	if (baseaddr != UT64_MAX) {
		r_config_set_i (r->config, "bin.baddr", baseaddr);
	}
#endif
	RBinFileOptions opt;
	r_bin_file_options_init (&opt, fd, baseaddr, UT64_MAX, false);
	opt.xtr_idx = xtr_idx;
	if (!r_bin_open (r->bin, filenameuri, &opt)) {
		R_LOG_ERROR ("bin.open failed %s", filenameuri);
		if (r_config_get_b (r->config, "bin.str.raw")) {
			r_bin_file_options_init (&opt, fd, baseaddr, UT64_MAX, true);
			opt.xtr_idx = xtr_idx;
			if (!r_bin_open (r->bin, filenameuri, &opt)) {
				return false;
			}
		}
	}

	if (*r_config_get (r->config, "dbg.libs")) {
		r_core_cmd0 (r, ".dmm*");
#if __linux__
		setbpint (r, "dbg.libs", "sym.imp.dlopen");
		setbpint (r, "dbg.libs", "sym.imp.dlmopen");
		setbpint (r, "dbg.unlibs", "sym.imp.dlclose");
#elif __APPLE__
		setbpint (r, "dbg.libs", "sym._dlopen");
		setbpint (r, "dbg.libs", "sym._dlclose");
#endif
	}
	bf = r_bin_cur (r->bin);
	r_core_bin_set_env (r, bf);
	plugin = r_bin_file_cur_plugin (bf);
	const char *plugin_name = plugin? plugin->meta.name: "";
	if (!strcmp (plugin_name, "null")) {
		// set use of raw strings
		// r_config_set_i (r->config, "io.va", false);
		// r_config_set_b (r->config, "bin.str.raw", true);
		// get bin.str.min
		r->bin->options.minstrlen = r_config_get_i (r->config, "bin.str.min");
		r->bin->options.maxstrbuf = r_config_get_i (r->config, "bin.str.maxbuf");
	} else if (bf) {
		RBinObject *obj = r_bin_cur_object (r->bin);
		RBinInfo *info = obj? obj->info: NULL;
		if (plugin && info) {
			r_core_bin_set_arch_bits (r, bf->file, info->arch, info->bits);
		}
	}
	if (!strcmp (plugin_name, "dex")) {
		r_core_cmd0 (r, "'(fix-dex;wx `ph sha1 $s-32 @32` @12 ; wx `ph adler32 $s-12 @12` @8)");
	}

	return true;
}

static int r_core_file_load_for_io_plugin(RCore *r, ut64 baseaddr, ut64 loadaddr) {
	RIODesc *cd = r->io->desc;
	int fd = cd ? cd->fd : -1;
	bool redirected = false;

	if (fd < 0) {
		return -1;
	}
	R_CRITICAL_ENTER (r);
	r_io_use_fd (r->io, fd);
	if (baseaddr == UT64_MAX) {
		if (r->bin->options.aslr) {
			baseaddr = ((ut64)r_num_rand (32)) << 24;
			r_config_set_i (r->config, "bin.baddr", baseaddr);
		}
	}
	RBinFileOptions opt;
repeat:
	r_bin_file_options_init (&opt, fd, baseaddr, loadaddr, r->bin->options.rawstr);
	if (!r_bin_open_io (r->bin, &opt)) {
		// A failed probe can leave a different descriptor's binfile selected.
		r_bin_file_set_cur_binfile (r->bin, NULL);
		R_CRITICAL_LEAVE (r);
		return fd;
	}
	RBinFile *bf = r_bin_cur (r->bin);
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	if (plugin && !strcmp (plugin->meta.name, "prj")) {
		R_CRITICAL_LEAVE (r);
		return fd;
	}
	if (r_core_bin_set_env (r, bf)) {
		if (r->anal->verbose && !sdb_const_get (r->anal->sdb_cc, "default.cc", 0)) {
			R_LOG_WARN ("No calling convention defined for this file, analysis may be inaccurate");
		}
	}
	if (!redirected && plugin && plugin->iouris && bf->file) {
		const char *iouri = plugin->iouri? plugin->iouri (bf): plugin->iouris;
		if (R_STR_ISNOTEMPTY (iouri) && isalpha ((ut8)*iouri) && r_str_endswith (iouri, "://")
			&& strspn (iouri, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+.-") == strlen (iouri) - 3
			&& r_str_cmp_list (plugin->iouris, iouri, ',')) {
			char *uri = r_str_newf ("%s%s", iouri, bf->file);
			RIOPlugin *iop = uri? r_io_plugin_resolve (r->io, uri, false): NULL;
			if (iop && r_str_cmp_list (iop->binuris, iouri, ',')) {
				RIODesc *desc = r_io_desc_open_plugin (r->io, iop, uri, R_PERM_R, 0644);
				if (desc && desc->plugin == iop && desc->uri && !strcmp (desc->uri, uri)) {
					r_bin_file_delete_all (r->bin);
					fd = desc->fd;
					r_io_use_fd (r->io, fd);
					redirected = true;
					free (uri);
					goto repeat;
				}
				if (desc) {
					const int desc_fd = desc->fd;
					if (!r_io_desc_close (desc)) {
						r_io_desc_del (r->io, desc_fd);
					}
				}
			}
			free (uri);
		}
	}
	if (plugin && !strcmp (plugin->meta.name, "null")) {
		RBinObject *obj = r_bin_cur_object (r->bin);
		RBinInfo *info = obj? obj->info: NULL;
		if (!info) {
			R_CRITICAL_LEAVE (r);
			return fd;
		}
		// set use of raw strings
		// r_config_set_i (r->config, "io.va", false);
		// r_config_set_b (r->config, "bin.str.raw", true);
		// get bin.str.min
		r->bin->options.minstrlen = r_config_get_i (r->config, "bin.str.min");
		r->bin->options.maxstrbuf = r_config_get_i (r->config, "bin.str.maxbuf");
	} else if (bf) {
		RBinObject *obj = r_bin_cur_object (r->bin);
		RBinInfo *info = obj? obj->info: NULL;
		if (!info) {
			R_CRITICAL_LEAVE (r);
			return fd;
		}
		if (plugin) {
			r_core_bin_set_arch_bits (r, bf->file, info->arch, info->bits);
		}
	}

	if (plugin && !strcmp (plugin->meta.name, "dex")) {
		r_core_cmd0 (r, "'(fix-dex;wx `ph sha1 $s-32 @32` @12 ; wx `ph adler32 $s-12 @12` @8)");
	}
	R_CRITICAL_LEAVE (r);
	return fd;
}

static bool try_loadlib(RCore *core, const char *lib, ut64 addr) {
	void *p = r_core_file_open (core, lib, 0, addr);
	if (p) {
		r_core_bin_load (core, lib, addr);
		return true;
	}
	return false;
}

R_API bool r_core_file_loadlib(RCore *core, const char *lib, ut64 libaddr) {
	const char *dirlibs = r_config_get (core->config, "dir.libs");
#ifdef R2__WINDOWS__
	char *libdir = r_str_r2_prefix (R2_LIBDIR);
	if (!libdir) {
		libdir = strdup (R2_LIBDIR);
	}
#else
	char *libdir = strdup (R2_LIBDIR);
#endif
	if (!dirlibs || !*dirlibs) {
		dirlibs = "." R_SYS_DIR;
	}
	const char *ldlibrarypath[] = {
		dirlibs,
		libdir,
#ifndef R2__WINDOWS__
		"/usr/local/lib",
		"/usr/lib",
		"/lib",
#endif
		"." R_SYS_DIR,
		NULL
	};
	const char * *libpath = (const char * *) &ldlibrarypath;

	bool ret = false;
#ifdef R2__WINDOWS__
	if (strlen (lib) >= 3 && lib[1] == ':' && lib[2] == '\\') {
#else
	if (*lib == '/') {
#endif
		if (try_loadlib (core, lib, libaddr)) {
			ret = true;
		}
	} else {
		while (*libpath) {
			char *s = r_str_newf ("%s" R_SYS_DIR "%s", *libpath, lib);
			if (try_loadlib (core, s, libaddr)) {
				ret = true;
			}
			free (s);
			if (ret) {
				break;
			}
			libpath++;
		}
	}
	free (libdir);
	return ret;
}

typedef struct {
	const char *name;
	bool found;
} MyFileData;

static bool filecb(void *user, void *data, ut32 id) {
	MyFileData *filedata = user;
	RIODesc *desc = (RIODesc *)data;
	if (!strcmp (desc->name, filedata->name)) {
		filedata->found = true;
	}
	return true;
}

static bool file_is_loaded(RCore *core, const char *lib) {
	MyFileData filedata = {lib, false};
	r_id_storage_foreach (&core->io->files, filecb, &filedata);
	return filedata.found;
}

typedef struct {
	const char *name;
	ut64 addr;
	RBin *bin;
} RCoreLinkData;

static bool linkcb(void *user, void *data, ut32 id) {
	RCoreLinkData *ld = user;
	RIODesc *desc = (RIODesc *)data;

	RBinFile *bf = r_bin_file_find_by_fd (ld->bin, desc->fd);
	RVecRBinSymbol *symbols = bf? r_bin_file_get_symbols_vec (bf): NULL;
	if (symbols) {
		RBinSymbol *sym;
		R_VEC_FOREACH (symbols, sym) {
			const char *sname = r_bin_name_tostring (sym->name);
			if (!strcmp (sname, ld->name)) {
				ld->addr = sym->vaddr;
				return false;
			}
		}
	}
	return true;
}

static bool mustreopen(RCore *core, RIODesc *desc, const char *fn) {
	if (r_str_startswith (fn, "slurp://")) {
		return false;
	}
	if (r_str_startswith (fn, "stdio://")) {
		return false;
	}
	if (r_str_startswith (fn, "file://")) {
		return false;
	}
	if (r_str_startswith (fn, "nocache://")) {
		return false;
	}
	if (r_str_startswith (fn, "mmap://")) {
		return false;
	}
	if (fn && fn[0] != '-' && strcmp (fn, desc->uri)) {
		return true;
	}
	return false;
}

static char *mach0_dsym_path(const char *binary_path) {
	R_RETURN_VAL_IF_FAIL (binary_path, NULL);
	const char *basename = r_file_basename (binary_path);
	return r_str_newf ("%s.dSYM/Contents/Resources/DWARF/%s", binary_path, basename);
}

static const char *mach0_uuid(RBinFile *bf) {
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	if (!plugin || !plugin->meta.name) {
		return NULL;
	}
	if (strcmp (plugin->meta.name, "mach0") && strcmp (plugin->meta.name, "mach064")) {
		return NULL;
	}
	const char *uuid = bf->sdb_info? sdb_const_get (bf->sdb_info, "uuid.0", 0): NULL;
	return uuid && strlen (uuid) == 32? uuid: NULL;
}

static bool mach0_identity_matches(RBinFile *main_bf, RBinFile *dsym_bf) {
	RBinPlugin *main_plugin = r_bin_file_cur_plugin (main_bf);
	RBinPlugin *dsym_plugin = r_bin_file_cur_plugin (dsym_bf);
	if (!main_plugin || !dsym_plugin || !main_plugin->meta.name || !dsym_plugin->meta.name) {
		return false;
	}
	if (strcmp (main_plugin->meta.name, dsym_plugin->meta.name)) {
		return false;
	}
	RBinInfo *main_info = main_bf->bo? main_bf->bo->info: NULL;
	RBinInfo *dsym_info = dsym_bf->bo? dsym_bf->bo->info: NULL;
	if (!main_info || !dsym_info || R_STR_ISEMPTY (main_info->arch) || R_STR_ISEMPTY (dsym_info->arch) ||
		main_info->bits < 1 || main_info->bits != dsym_info->bits || strcmp (main_info->arch, dsym_info->arch)) {
		return false;
	}
	if (R_STR_ISEMPTY (main_info->machine) || R_STR_ISEMPTY (dsym_info->machine) ||
		strcmp (main_info->machine, dsym_info->machine)) {
		return false;
	}
	const char *main_uuid = mach0_uuid (main_bf);
	const char *dsym_uuid = mach0_uuid (dsym_bf);
	return main_uuid && dsym_uuid && !strcmp (main_uuid, dsym_uuid);
}

static void mach0_dsym_restore_main(RBin *bin, RBinFile *main_bf) {
	r_bin_file_set_cur_binfile (bin, main_bf);
	if (bin->sdb && main_bf->sdb) {
		sdb_ns_set (bin->sdb, "cur", main_bf->sdb);
	}
}

static void mach0_dsym_delete_fd_binfiles(RBin *bin, RBinFile *main_bf, RBinFile *keep_bf, int fd) {
	RBinFile *bf;
	RListIter *iter;
	RListIter *tmp;
	r_list_foreach_safe (bin->binfiles, iter, tmp, bf) {
		if (!bf || bf == main_bf || bf == keep_bf || bf->fd != fd) {
			continue;
		}
		if (bin->sdb && bf->sdb) {
			r_strf_var (fdns, 32, "fd.%d", fd);
			sdb_ns_unset (bin->sdb, fdns, bf->sdb);
		}
		r_bin_file_delete (bin, bf->id);
	}
	mach0_dsym_restore_main (bin, main_bf);
}

static void mach0_dsym_umount_fd(RCore *core, int fd) {
	RFSRoot *root;
	while ((root = r_fs_root_by_fd (core->fs, fd))) {
		char *path = strdup (root->path);
		if (!path) {
			break;
		}
		bool unmounted = r_fs_umount (core->fs, path);
		free (path);
		if (!unmounted) {
			break;
		}
	}
}

static R_UNOWNED RBinFile *mach0_load_matching_slice(RBin *bin, RBinFile *main_bf, RBinFile *dsym_bf) {
	if (dsym_bf->bo) {
		return mach0_identity_matches (main_bf, dsym_bf)? dsym_bf: NULL;
	}
	if (!dsym_bf->xtr_data) {
		return NULL;
	}
	RBinFile *matching_bf = NULL;
	RBinXtrData *xtr_data;
	RListIter *iter;
	// slices share the name of dsym_bf, reopening one as a container would free the list being walked
	const bool old_use_xtr = bin->options.use_xtr;
	bin->options.use_xtr = false;
	r_list_foreach (dsym_bf->xtr_data, iter, xtr_data) {
		if (!xtr_data || !xtr_data->buf) {
			continue;
		}
		RBinFileOptions opt;
		r_bin_file_options_init (&opt, dsym_bf->fd, xtr_data->baddr, xtr_data->laddr, bin->options.rawstr);
		opt.filename = dsym_bf->file;
		if (!r_bin_open_buf (bin, xtr_data->buf, &opt)) {
			mach0_dsym_delete_fd_binfiles (bin, main_bf, dsym_bf, dsym_bf->fd);
			continue;
		}
		RBinFile *slice_bf = r_bin_cur (bin);
		if (slice_bf && slice_bf != main_bf && slice_bf != dsym_bf && mach0_identity_matches (main_bf, slice_bf)) {
			matching_bf = slice_bf;
			break;
		}
		mach0_dsym_delete_fd_binfiles (bin, main_bf, dsym_bf, dsym_bf->fd);
	}
	bin->options.use_xtr = old_use_xtr;
	return matching_bf;
}

static void dwarf_cxx_symbol_attrs(Sdb *methods, RVecRBinSymbol *symbols) {
	RBinSymbol *sym;
	R_VEC_FOREACH (symbols, sym) {
		if (sym->attr.lang == R_BIN_LANG_CXX) {
			const char *name = r_bin_name_tostring2 (sym->name, 'o');
			if (name) {
				// Mach-O prefixes external symbols with another underscore.
				sym->attr.flags |= sdb_num_get (methods, r_str_startswith (name, "__Z")? name + 1: name, NULL);
			}
		}
	}
}

// A matched dSYM supplies declarations, but only the executable owns the symbols.
static void dwarf_cxx_apply_attrs(RBinFile *main_bf, RBinFile *debug_bf) {
	Sdb *methods = debug_bf->sdb? sdb_ns (debug_bf->sdb, "dwarf.cxx", 0): NULL;
	if (methods && main_bf->bo) {
		dwarf_cxx_symbol_attrs (methods, &main_bf->bo->symbols_vec);
		RBinClass *klass;
		RListIter *iter;
		r_list_foreach (main_bf->bo->classes, iter, klass) {
			dwarf_cxx_symbol_attrs (methods, &klass->methods);
		}
		sdb_ns_unset (debug_bf->sdb, "dwarf.cxx", methods);
	}
}

static bool load_mach0_dsym_file(RCore *core, RBinFile *main_bf, const char *dsym_path) {
	RIODesc *dsym_desc = r_io_open_nomap (core->io, dsym_path, R_PERM_R, 0644);
	if (!dsym_desc) {
		return false;
	}
	const int dsym_fd = dsym_desc->fd;
	if (!r_io_use_fd (core->io, dsym_fd)) {
		r_io_fd_close (core->io, dsym_fd);
		return false;
	}
	RBinFileOptions opt;
	// The companion is opened at its own base rather than the executable's.
	// Its DWARF already records the executable's absolute addresses, and
	// handing it the executable's base made baddr_shift the difference against
	// the dSYM's own zero base -- one whole image base, which
	// dwarf_relocate_address then added to every address the DWARF carries.
	// Every DW_AT_low_pc landed an image base high, so a complete prototype
	// wrote its fcnlink.<addr> at an address no function occupies and no
	// function's prototype was ever linked to its address.
	r_bin_file_options_init (&opt, dsym_fd, UT64_MAX, 0, core->bin->options.rawstr);
	bool old_skip_symbols = core->bin->options.skip_symbols;
	core->bin->options.skip_symbols = true;
	bool opened = r_bin_open_io (core->bin, &opt);

	RBinFile *dsym_bf = r_bin_file_find_by_fd (core->bin, dsym_fd);
	RBinFile *loaded_bf = opened && dsym_bf && dsym_bf != main_bf?
		mach0_load_matching_slice (core->bin, main_bf, dsym_bf): NULL;
	core->bin->options.skip_symbols = old_skip_symbols;
	bool merged = loaded_bf != NULL;
	if (merged) {
		(void)r_core_bin_info (core, R_CORE_BIN_ACC_ADDRLINE, NULL, R_MODE_SET, true, NULL, NULL);
		dwarf_cxx_apply_attrs (main_bf, loaded_bf);
		r_bin_file_merge (main_bf, loaded_bf);
	}
	mach0_dsym_delete_fd_binfiles (core->bin, main_bf, NULL, dsym_fd);
	mach0_dsym_umount_fd (core, dsym_fd);
	r_io_fd_close (core->io, dsym_fd);
	r_io_use_fd (core->io, main_bf->fd);
	return merged;
}

static void load_mach0_dsym(RCore *core, RBinFile *main_bf) {
	if (!main_bf || !mach0_uuid (main_bf)) {
		return;
	}
	const char *opened_path = r_io_fd_get_name (core->io, main_bf->fd);
	if (R_STR_ISEMPTY (opened_path)) {
		return;
	}
	char *alias_dsym = mach0_dsym_path (opened_path);
	bool loaded = alias_dsym && load_mach0_dsym_file (core, main_bf, alias_dsym);
	char *canonical_path = loaded? NULL: r_file_abspath (opened_path);
	char *canonical_dsym = canonical_path? mach0_dsym_path (canonical_path): NULL;
	if (!loaded && canonical_dsym && (!alias_dsym || strcmp (canonical_dsym, alias_dsym))) {
		load_mach0_dsym_file (core, main_bf, canonical_dsym);
	}
	free (canonical_dsym);
	free (canonical_path);
	free (alias_dsym);
}

R_API bool r_core_bin_load(RCore *r, const char *filenameuri, ut64 baddr) {
	R_RETURN_VAL_IF_FAIL (r && r->io, false);
	const bool has_filename = R_STR_ISNOTEMPTY (filenameuri);
	R_CRITICAL_ENTER (r);
	ut64 laddr = r_config_get_i (r->config, "bin.laddr");
	RIODesc *desc = r->io->desc;
	if (!desc && filenameuri) {
		desc = r_io_desc_get_byuri (r->io, filenameuri);
	}
	if (!desc) {
		// hack for openmany handlers
		if (!filenameuri || *filenameuri == '-') {
			// filenameuri = "malloc://512";
			R_CRITICAL_LEAVE (r);
			return false;
		}
		r_core_file_open (r, filenameuri, 0, baddr);
		desc = r->io->desc;
	}
	bool is_io_load = false;
	if (desc && desc->plugin) {
		is_io_load = true;
		if (r_str_startswith (filenameuri, "frida://")) {
			// dont try to guess the bin file in the address 0 if we are using r2frida
			is_io_load = false;
		}
	}
	r->bin->options.minstrlen = r_config_get_i (r->config, "bin.str.min");
	r->bin->options.maxstrbuf = r_config_get_i (r->config, "bin.str.maxbuf");
	R_CRITICAL_LEAVE (r);
	RIODesc *odesc = r->io->desc;
	bool mustclose = false;
	int raw_fd = -1;
	const int odesc_fd = odesc? odesc->fd: -1;
	if (desc && is_io_load) {
		int desc_fd = desc->fd;
		// TODO? necessary to restore the desc back?
		// Fix to select pid before trying to load the binary
		if (r_io_desc_info (desc).isdbg || r_config_get_b (r->config, "cfg.debug")) {
			r_core_file_load_for_debug (r, baddr, filenameuri);
		} else {
			if (mustreopen (r, desc, filenameuri)) {
				r_core_file_open (r, filenameuri, 0, baddr);
				if (odesc != r->io->desc) {
					mustclose = true;
				}
			}
			desc_fd = r_core_file_load_for_io_plugin (r, baddr, 0LL);
			if (!r_bin_cur (r->bin)) {
				raw_fd = desc_fd;
			}
			desc = r->io->desc;
		}
		r_io_use_fd (r->io, desc_fd);
	} else if (desc != NULL) {
		r_io_use_fd (r->io, desc->fd);
		r_io_map_add (r->io, desc->fd, R_PERM_RWX, 0LL, 0, r_io_desc_size (desc));
	}
	desc = r->io->desc;
	RBinFile *binfile = r_bin_cur (r->bin);
	const int binfile_fd = binfile? binfile->fd: -1;
	const ut32 binfile_id = binfile? binfile->id: UT32_MAX;
	RBinPlugin *bp = R_UNWRAP5 (r, bin, cur, bo, plugin);
	if (bp) {
		char msg[2];
		msg[0] = bp->strfilter;
		msg[1] = 0;
		r_config_set (r->config, "bin.str.filter", msg);
	}
	RBinPlugin *plugin = r_bin_file_cur_plugin (binfile);
	if (plugin && !strcmp (plugin->meta.name, "prj")) {
		char *file = r_str_escape (binfile->file);
		if (!file) {
			return false;
		}
		bool loaded = r_core_callf (r, "prj open \"%s\"", file) == 0;
		free (file);
		if (loaded && !r->io->desc) {
			r_core_file_open (r, "-", R_PERM_RW, 0);
		}
		r_core_block_read (r);
		return loaded;
	}
#if 0
	//r_core_bin_set_env (r, binfile);
	if (plugin && plugin->name) {
		load_scripts_for (r, plugin->name);
	}
#endif
	r_core_bin_export_info (r, R_MODE_SET);
	const char *cmd_load = r_config_get (r->config, "cmd.load");
	const bool has_cmd_load = R_STR_ISNOTEMPTY (cmd_load);
	if (has_cmd_load) {
		r_core_cmdf (r, "%s", cmd_load);
		desc = r->io->desc;
		// the hook may have deleted the binfile
		binfile = r_bin_file_find_by_id (r->bin, binfile_id);
		plugin = r_bin_file_cur_plugin (binfile);
	}

	if (desc && plugin && plugin->meta.name) {
		if (!strcmp (plugin->meta.name, "null")) {
			ut64 size = (desc->name && (r_str_startswith (desc->name, "rap") && strstr (desc->name, "://")))
				? UT64_MAX : r_io_desc_size (desc);
			r_io_map_add (r->io, desc->fd, desc->perm, 0, laddr, size);
			// set use of raw strings
			// r_config_set_b (r->config, "bin.str.raw", true);
			// r_config_set_b (r->config, "io.va", false);
			// get bin.str.min
			r->bin->options.minstrlen = r_config_get_i (r->config, "bin.str.min");
			r->bin->options.maxstrbuf = r_config_get_i (r->config, "bin.str.maxbuf");
		} else if (binfile) {
			RBinObject *obj = r_bin_cur_object (r->bin);
			if (obj) {
				bool va = obj->info ? obj->info->has_va : 0;
				if (!va) {
					r_config_set_i (r->config, "io.va", 0);
				}
				// workaround to map correctly malloc:// and raw binaries
				if (r_io_desc_info (desc).isdbg || (RVecRBinSection_empty (&obj->sections_vec) || !va)) {
					r_io_map_add (r->io, desc->fd, desc->perm, 0, laddr, r_io_desc_size (desc));
				}
				RBinInfo *info = obj->info;
				if (info) {
					r_core_bin_set_arch_bits (r, binfile->file, info->arch, info->bits);
				} else {
					r_core_bin_set_arch_bits (r, binfile->file,
						r_config_get (r->config, "asm.arch"),
						r_config_get_i (r->config, "asm.bits"));
				}
			}
		}
	} else {
		bool basemap = r_config_get_b (r->config, "io.basemap");
		if (!basemap && desc && desc->fd == raw_fd) {
			RList *maps = r_io_map_get_by_fd (r->io, raw_fd);
			basemap = r_list_empty (maps);
			r_list_free (maps);
		}
		if (desc && basemap) {
			r_io_map_add (r->io, desc->fd, desc->perm, 0, laddr, r_io_desc_size (desc));
		}
		if (binfile) {
			r_core_bin_set_arch_bits (r, binfile->file,
					r_config_get (r->config, "asm.arch"),
					r_config_get_i (r->config, "asm.bits"));
		}
	}
	if (desc && r_config_get_i (r->config, "io.exec")) {
		desc->perm |= R_PERM_X;
	}
	if (plugin && plugin->meta.name && !strcmp (plugin->meta.name, "dex")) {
		r_core_cmd0 (r, "'(fix-dex;wx `ph sha1 $s-32 @32` @12;wx `ph adler32 $s-12 @12` @8)");
	}
	if (!r_config_get_b (r->config, "cfg.debug")) {
		load_gp (r);
	}
	if (r_config_get_b (r->config, "bin.libs")) {
		const char *lib;
		RListIter *iter;
		// loading libraries runs cmd.open and cmd.load, which may delete the binfile owning this list
		RList *libs = r_list_newf (free);
		r_list_foreach (r_bin_get_libs (r->bin), iter, lib) {
			r_list_append (libs, strdup (lib));
		}
		r_list_foreach (libs, iter, lib) {
			if (file_is_loaded (r, lib)) {
				continue;
			}
			R_LOG_INFO ("[bin.libs] Opening %s", lib);
			ut64 baddr = (r->io->bits == 64)? 0x60000000000LL: 0x60000000;	// do we really need io->bits?
			if (r_io_map_locate (r->io, &baddr, 0x200000, 1)) {
				r_core_file_loadlib (r, lib, baddr);
			}
		}
		r_list_free (libs);
		r_core_cmd0 (r, "obb 0;s entry0");
		r_config_set_i (r->config, "bin.at", true);
		R_LOG_INFO ("[bin.libs] Linking imports");
		RBinImport *imp;
		RVecRBinImport *imports_vec = r_bin_get_imports_vec (r->bin);
		if (imports_vec) {
			R_VEC_FOREACH (imports_vec, imp) {
			// PLT finding
			char *flagname = r_str_newf ("sym.imp.%s", r_bin_name_tostring2 (imp->name, 'f'));
			RFlagItem *impsym = r_flag_get (r->flags, flagname);
			free (flagname);
			if (!impsym) {
				// R_LOG_ERROR ("Cannot find '%s' import in the PLT", imp->name);
				continue;
			}
			ut64 imp_addr = impsym->addr;
			const char *imp_name = r_bin_name_tostring2 (imp->name, 'o');
			eprintf ("Resolving %s... ", imp_name);
			RCoreLinkData linkdata = {imp_name, UT64_MAX, r->bin};
			r_id_storage_foreach (&r->io->files, linkcb, &linkdata);
			if (linkdata.addr != UT64_MAX) {
				eprintf ("0x%08"PFMT64x, linkdata.addr);
				const ut64 a = linkdata.addr;
				const ut64 b = imp_addr;
				r_core_cmdf (r, "ax 0x%08"PFMT64x" 0x%08"PFMT64x, a, b);
			}
			}
		}
		}
	// load_gp and bin.libs run commands that may delete the binfile
	binfile = r_bin_file_find_by_id (r->bin, binfile_id);
	plugin = r_bin_file_cur_plugin (binfile);
	bool is_core = false;
	if (plugin && plugin->info) {
		RBinInfo *info = plugin->info (binfile);
		if (info && info->type) {
			is_core = strstr (info->type, "CORE");
		}
		r_bin_info_free (info);
	}
	// the bintypecore is a wrong callback that is used only by ELF and must be deprecated. info should be in RBinInfo instead
	// if type == R_BIN_TYPE_CORE, we need to create all the maps
	if (plugin && binfile && is_core) {
		ut64 sp_addr = UT64_MAX;
		RIOMap *stack_map = NULL;
		// Setting the right arch and bits, so regstate will be shown correctly
		if (plugin->info) {
			RBinInfo *inf = plugin->info (binfile);
			if (inf) {
				R_LOG_INFO ("Setting up coredump arch-bits to: %s-%d", inf->arch, inf->bits);
				r_config_set (r->config, "cfg.bigendian", r_str_bool (inf->big_endian));
				r_config_set (r->config, "asm.arch", inf->arch);
				r_config_set_i (r->config, "asm.bits", inf->bits);
				r_reg_set_endian (r->anal->reg, inf->big_endian? R_SYS_ENDIAN_BIG: R_SYS_ENDIAN_LITTLE);
				r_bin_info_free (inf);
			}
		}
		if (binfile->bo->regstate) {
			if (r_reg_arena_set_bytes (r->anal->reg, binfile->bo->regstate)) {
				R_LOG_INFO ("Setting up coredump: Problem while setting the registers");
			} else {
				R_LOG_INFO ("Setting up coredump: Registers have been set");
				const char *regname = r_reg_alias_getname (r->anal->reg, R_REG_ALIAS_SP);
				if (regname) {
					RRegItem *reg = r_reg_get (r->anal->reg, regname, -1);
					if (reg) {
						sp_addr = r_reg_get_value (r->anal->reg, reg);
						stack_map = r_io_map_get_at (r->io, sp_addr);
						r_unref (reg);
					}
				}
				regname = r_reg_alias_getname (r->anal->reg, R_REG_ALIAS_PC);
				if (regname) {
					RRegItem *reg = r_reg_get (r->anal->reg, regname, -1);
					if (reg) {
						ut64 seek = r_reg_get_value (r->anal->reg, reg);
						r_unref (reg);
						r_core_seek (r, seek, true);
					}
				}
			}
		}

		RBinObject *o = binfile->bo;
		int map = 0;
		if (o && o->maps) {
			RList *maps = o->maps;
			RListIter *iter;
			RBinMap *mapcore;

			r_list_foreach (maps, iter, mapcore) {
				RIOMap *iomap = r_io_map_get_at (r->io, mapcore->addr);
				if (iomap && (mapcore->file || stack_map == iomap)) {
					r_io_map_set_name (iomap, r_str_get_fail (mapcore->file, "[stack]"));
				}
				map++;
			}
			r_list_free (maps);
			o->maps = NULL;
		}
		R_LOG_INFO ("Setting up coredump: %d maps have been found and created", map);
		goto beach;
	}
beach:
	if (r_config_get_b (r->config, "bin.dbginfo") && (!has_cmd_load || has_filename)) {
		RBinFile *main_bf = binfile_fd >= 0? r_bin_file_find_by_fd (r->bin, binfile_fd): NULL;
		if (main_bf) {
			dwarf_cxx_apply_attrs (main_bf, main_bf);
			load_mach0_dsym (r, main_bf);
		}
	}
	if (mustclose && odesc_fd >= 0) {
		r_io_use_fd (r->io, odesc_fd);
	}
	r_flag_space_set (r->flags, "*");
	return true;
}

// A hook can yield to another task or reset the core.
static RIODesc *finish_open(RCore *core, RCoreFileOpen *opening) {
	RCorePriv *priv = core->priv;
	RCoreFileOpen **it;
	for (it = &priv->opening; *it; it = &(*it)->prev) {
		if (*it == opening) {
			*it = opening->prev;
			return opening->first;
		}
	}
	return NULL;
}

R_API RIODesc *r_core_file_open_many(RCore *r, const char *file, int perm, ut64 loadaddr) {
	RList *descs = r_io_open_many (r->io, file, perm, 0644);
	if (!descs) {
		return NULL;
	}
	RCorePriv *priv = r->priv;
	RCoreFileOpen opening = { r_list_first (descs), descs, priv->opening };
	priv->opening = &opening;
	const bool incloadaddr = loadaddr == 0;
	RIODesc *fd;
	while ((fd = r_list_pop_head (descs))) {
		r_io_use_fd (r->io, fd->fd);
		ut64 sz = r_io_desc_size (fd);
		r_core_bin_load (r, fd->uri, loadaddr);
		if (incloadaddr && sz != UT64_MAX) {
			loadaddr += sz + (sz % 4096) + 0x4000;
		}
		r_esil_setup (r->anal->esil, r->anal, 0, 0, false);
	}
	fd = finish_open (r, &opening);
	r_list_free (descs);
	return fd;
}

/* loadaddr is r2 -m (mapaddr) */
R_API RIODesc *r_core_file_open(RCore *r, const char *file, int flags, ut64 loadaddr) {
	R_RETURN_VAL_IF_FAIL (r && file, NULL);
	ut64 prev = r_time_now_mono ();

	if (!strcmp (file, "-")) {
		file = "malloc://512";
	}
	//if not flags was passed open it with -r--
	if (!flags) {
		flags = R_PERM_R;
	}
	r->io->bits = r->rasm->config->bits; // TODO: we need an api for this
	RIODesc *fd = r_io_open_nomap (r->io, file, flags, 0644);
	if (r_cons_is_breaked (r->cons)) {
		goto beach;
	}
	if (!fd) {
		fd = r_core_file_open_many (r, file, flags, loadaddr);
		if (fd || !(flags & R_PERM_W)) {
			goto beach;
		}
		fd = r_io_open_nomap (r->io, file, flags, 0644);
		if (!fd) {
			goto beach;
		}
	}
	if (r_io_desc_info (fd).listener) {
		r_core_serve (r, fd);
		r_io_desc_close (fd);
		fd = NULL;
		goto beach;
	}
	const char *cp = r_config_get (r->config, "cmd.open");
	if (R_STR_ISNOTEMPTY (cp)) {
		RCorePriv *priv = r->priv;
		RCoreFileOpen opening = { fd, NULL, priv->opening };
		priv->opening = &opening;
		r_core_cmdf (r, "%s", cp);
		fd = finish_open (r, &opening);
		if (!fd) {
			R_LOG_ERROR ("cmd.open closed the file being opened");
			goto beach;
		}
	}

	r_io_use_fd (r->io, fd->fd);

	r_esil_setup (r->anal->esil, r->anal, 0, 0, false);
	if (r_config_get_b (r->config, "cfg.debug")) {
		RDebugPlugin *plugin = R_UNWRAP3 (r->dbg, current, plugin);
		const bool swstep = (plugin && plugin->canstep)? false: true;
		r_config_set_b (r->config, "dbg.swstep", swstep);
		// Set the correct debug handle
		if (r_io_desc_info (fd).isdbg) {
			char *dh = r_str_ndup (file, (strstr (file, "://") - file));
			if (dh) {
				r_debug_use (r->dbg, dh);
				free (dh);
			}
		}
	}
	// used by r_core_bin_load otherwise won't load correctly
	// this should be argument of r_core_bin_load <shrug>
	if (loadaddr != UT64_MAX) {
		r_config_set_i (r->config, "bin.laddr", loadaddr);
	}
	r_core_cmd0 (r, "=!");
beach:
	r->times->file_open_time = r_time_now_mono () - prev;
	return fd;
}
