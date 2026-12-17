// Classic AmigaOS library calls. Use r2 -A -i scripts/workbench.r2.js program
// or run ". scripts/workbench.r2.js" after "aaa".
// Selected public vectors from classic Amiga FD files, indexed by -LVO.
(() => {
	const bin = r2.cmdj("ij").bin;
	if (bin?.bintype !== "hunk" || bin.arch !== "m68k" || r2.cmd("e io.va").trim() !== "true") {
		return;
	}
	if (r2.cmd("aflc").trim() === "0") {
		r2.error("WARN: Run aaa before loading workbench.r2.js");
		return;
	}
	const libraries = {
		"exec.library": {
			base: "SysBase",
			90: "MakeFunctions", 96: "FindResident", 108: "Alert", 120: "Disable",
			126: "Enable", 132: "Forbid", 138: "Permit", 186: "Allocate",
			192: "Deallocate", 198: "AllocMem", 210: "FreeMem", 216: "AvailMem",
			228: "FreeEntry", 240: "AddHead", 252: "Remove", 258: "RemHead",
			294: "FindTask", 300: "SetTaskPri", 306: "SetSignal", 318: "Wait",
			330: "AllocSignal", 336: "FreeSignal", 354: "AddPort", 360: "RemPort",
			366: "PutMsg", 372: "GetMsg", 378: "ReplyMsg", 384: "WaitPort",
			390: "FindPort", 408: "OldOpenLibrary", 414: "CloseLibrary",
			444: "OpenDevice", 450: "CloseDevice", 456: "DoIO", 462: "SendIO",
			468: "CheckIO", 474: "WaitIO", 480: "AbortIO", 498: "OpenResource",
			522: "RawDoFmt", 534: "TypeOfMem", 552: "OpenLibrary", 558: "InitSemaphore",
			564: "ObtainSemaphore", 570: "ReleaseSemaphore", 624: "CopyMem",
			666: "CreateMsgPort", 672: "DeleteMsgPort", 684: "AllocVec", 690: "FreeVec"
		},
		"dos.library": {
			base: "DOSBase",
			30: "Open", 36: "Close", 42: "Read", 48: "Write", 54: "Input",
			60: "Output", 66: "Seek", 72: "DeleteFile", 90: "UnLock", 96: "DupLock",
			126: "CurrentDir", 132: "IoErr", 216: "IsInteractive", 294: "SelectInput",
			300: "SelectOutput", 576: "GetProgramName"
		},
		"intuition.library": {
			base: "IntuitionBase",
			54: "ClearMenuStrip", 72: "CloseWindow", 204: "OpenWindow", 264: "SetMenuStrip"
		},
		"graphics.library": {
			base: "GfxBase",
			60: "Text", 240: "Move", 306: "RectFill", 342: "SetAPen",
			354: "SetDrMd", 396: "ScrollRaster", 552: "ClipBlit"
		},
		"workbench.library": {
			base: "WorkbenchBase",
			30: "UpdateWorkbench", 48: "AddAppWindowA", 54: "RemoveAppWindow",
			60: "AddAppIconA", 66: "RemoveAppIcon", 72: "AddAppMenuItemA",
			78: "RemoveAppMenuItem", 90: "WBInfo"
		}
	};
	// C types and register order for the public entry points. Library bases
	// are implicit. Install only the signatures encountered in this program.
	const signatures = {
		MakeFunctions: ["uint32_t", "void *target, const void *functions, const void *base", "a0,a1,a2"],
		FindResident: ["void *", "const char *name", "a1"],
		Alert: ["void", "uint32_t alert", "d7"],
		Disable: ["void", "void", ""],
		Enable: ["void", "void", ""],
		Forbid: ["void", "void", ""],
		Permit: ["void", "void", ""],
		Allocate: ["void *", "void *header, uint32_t size", "a0,d0"],
		Deallocate: ["void", "void *header, void *memory, uint32_t size", "a0,a1,d0"],
		AllocMem: ["void *", "uint32_t size, uint32_t flags", "d0,d1"],
		FreeMem: ["void", "void *memory, uint32_t size", "a1,d0"],
		AvailMem: ["uint32_t", "uint32_t flags", "d1"],
		FreeEntry: ["void", "void *entry", "a0"],
		AddHead: ["void", "void *list, void *node", "a0,a1"],
		Remove: ["void", "void *node", "a1"],
		RemHead: ["void *", "void *list", "a0"],
		FindTask: ["void *", "const char *name", "a1"],
		SetTaskPri: ["int8_t", "void *task, int32_t priority", "a1,d0"],
		SetSignal: ["uint32_t", "uint32_t signals, uint32_t mask", "d0,d1"],
		Wait: ["uint32_t", "uint32_t mask", "d0"],
		AllocSignal: ["int8_t", "int32_t signal", "d0"],
		FreeSignal: ["void", "int32_t signal", "d0"],
		AddPort: ["void", "void *port", "a1"],
		RemPort: ["void", "void *port", "a1"],
		PutMsg: ["void", "void *port, void *message", "a0,a1"],
		GetMsg: ["void *", "void *port", "a0"],
		ReplyMsg: ["void", "void *message", "a1"],
		WaitPort: ["void *", "void *port", "a0"],
		FindPort: ["void *", "const char *name", "a1"],
		OldOpenLibrary: ["void *", "const char *name", "a1"],
		CloseLibrary: ["void", "void *library", "a1"],
		OpenDevice: ["int32_t", "const char *name, uint32_t unit, void *request, uint32_t flags", "a0,d0,a1,d1"],
		CloseDevice: ["void", "void *request", "a1"],
		DoIO: ["int32_t", "void *request", "a1"],
		SendIO: ["void", "void *request", "a1"],
		CheckIO: ["void *", "void *request", "a1"],
		WaitIO: ["int32_t", "void *request", "a1"],
		AbortIO: ["int32_t", "void *request", "a1"],
		OpenResource: ["void *", "const char *name", "a1"],
		RawDoFmt: ["void *", "const char *format, void *stream, void *putChar, void *data", "a0,a1,a2,a3"],
		TypeOfMem: ["uint32_t", "const void *address", "a1"],
		OpenLibrary: ["void *", "const char *name, uint32_t version", "a1,d0"],
		InitSemaphore: ["void", "void *semaphore", "a0"],
		ObtainSemaphore: ["void", "void *semaphore", "a0"],
		ReleaseSemaphore: ["void", "void *semaphore", "a0"],
		CopyMem: ["void", "const void *source, void *dest, uint32_t size", "a0,a1,d0"],
		CreateMsgPort: ["void *", "void", ""],
		DeleteMsgPort: ["void", "void *port", "a0"],
		AllocVec: ["void *", "uint32_t size, uint32_t flags", "d0,d1"],
		FreeVec: ["void", "void *memory", "a1"],
		Open: ["uint32_t", "const char *name, int32_t mode", "d1,d2"],
		Close: ["int32_t", "uint32_t file", "d1"],
		Read: ["int32_t", "uint32_t file, void *buffer, int32_t length", "d1,d2,d3"],
		Write: ["int32_t", "uint32_t file, const void *buffer, int32_t length", "d1,d2,d3"],
		Input: ["uint32_t", "void", ""],
		Output: ["uint32_t", "void", ""],
		Seek: ["int32_t", "uint32_t file, int32_t position, int32_t mode", "d1,d2,d3"],
		DeleteFile: ["int32_t", "const char *name", "d1"],
		UnLock: ["void", "uint32_t lock", "d1"],
		DupLock: ["uint32_t", "uint32_t lock", "d1"],
		CurrentDir: ["uint32_t", "uint32_t lock", "d1"],
		IoErr: ["int32_t", "void", ""],
		IsInteractive: ["int32_t", "uint32_t file", "d1"],
		SelectInput: ["uint32_t", "uint32_t file", "d1"],
		SelectOutput: ["uint32_t", "uint32_t file", "d1"],
		GetProgramName: ["int32_t", "char *buffer, int32_t length", "d1,d2"],
		ClearMenuStrip: ["void", "void *window", "a0"],
		CloseWindow: ["void", "void *window", "a0"],
		OpenWindow: ["void *", "void *newWindow", "a0"],
		SetMenuStrip: ["int32_t", "void *window, void *menu", "a0,a1"],
		Text: ["void", "void *rp, const char *text, uint32_t count", "a1,a0,d0"],
		Move: ["void", "void *rp, int16_t x, int16_t y", "a1,d0,d1"],
		RectFill: ["void", "void *rp, int16_t xMin, int16_t yMin, int16_t xMax, int16_t yMax", "a1,d0,d1,d2,d3"],
		SetAPen: ["void", "void *rp, uint32_t pen", "a1,d0"],
		SetDrMd: ["void", "void *rp, uint32_t mode", "a1,d0"],
		ScrollRaster: ["void", "void *rp, int16_t dx, int16_t dy, int16_t xMin, int16_t yMin, int16_t xMax, int16_t yMax", "a1,d0,d1,d2,d3,d4,d5"],
		ClipBlit: ["void", "void *src, int16_t sx, int16_t sy, void *dst, int16_t dx, int16_t dy, int16_t width, int16_t height, uint32_t minterm", "a0,d0,d1,a1,d2,d3,d4,d5,d6"],
		UpdateWorkbench: ["int32_t", "const char *name, uint32_t lock, int32_t action", "a0,a1,d0"],
		AddAppWindowA: ["void *", "uint32_t id, uint32_t data, void *window, void *port, void *tags", "d0,d1,a0,a1,a2"],
		RemoveAppWindow: ["int32_t", "void *window", "a0"],
		AddAppIconA: ["void *", "uint32_t id, uint32_t data, const char *text, void *port, uint32_t lock, void *icon, void *tags", "d0,d1,a0,a1,a2,a3,a4"],
		RemoveAppIcon: ["int32_t", "void *icon", "a0"],
		AddAppMenuItemA: ["void *", "uint32_t id, uint32_t data, const char *text, void *port, void *tags", "d0,d1,a0,a1,a3"],
		RemoveAppMenuItem: ["int32_t", "void *item", "a0"],
		WBInfo: ["int32_t", "uint32_t lock, const char *name, void *screen", "a0,a1,a2"]
	};
	const declared = new Set();
	function declare(method) {
		const signature = signatures[method];
		if (!signature || declared.has(method)) {
			return;
		}
		declared.add(method);
		if (r2.cmd("tk " + method).trim()) {
			return;
		}
		const [ret, args, registers] = signature;
		r2.cmd("td " + ret + " " + method + "(" + args + ")");
		r2.cmd("tk func." + method + ".cc=dyncc:" + registers + ":" + (ret === "void" ? "" : "d0"));
	}
	function libraryName(addr) {
		if (!addr) {
			return;
		}
		const name = r2.cmdj("psj 24 @ " + addr)?.string?.toLowerCase();
		return Object.hasOwn(libraries, name) ? name : undefined;
	}
	const data = r2.cmdj("iSj").filter(s => s.perm.includes("w"));
	const slots = new Map();
	const calls = new Map();
	function saveBase(addr, name) {
		if (data.some(s => addr >= s.vaddr && addr + 4 <= s.vaddr + s.vsize)) {
			slots.set(addr, slots.has(addr) && slots.get(addr) !== name ? null : name);
		}
	}

	// Track the address A6 was loaded from. Only absolute address 4 identifies Exec directly.
	function trace(ops, base) {
		for (const op of ops) {
			op.base = base;
			if (/^2c(78|79)/.test(op.bytes)) {
				base = op.ptr || 0;
			} else if (op.bytes?.startsWith("2c6c")) {
				base = op.ptr > 4 ? op.ptr : 0;
			} else if (/^4e(ae|ee)/.test(op.bytes)) {
				op.vector = 0x10000 - parseInt(op.bytes.slice(4), 16);
			} else if (/^(294e|21ce|23ce)/.test(op.bytes)) {
				op.save = true;
			} else if (/call|ill|unk/.test(op.type) || op.mnemonic?.startsWith("movem") ||
					op.opex?.operands?.some(arg => arg.value === "a6") || /\(a6\)\+|-\(a6\)/.test(op.opcode)) {
				base = 0;
			}
		}
		return base;
	}

	function collect(ops) {
		for (let i = 0; i < ops.length; i++) {
			const op = ops[i];
			if (op.save && op.base === 4) {
				saveBase(op.ptr, "exec.library");
			}
			if (op.vector && op.base) {
				// OpenLibrary takes the library name in A1 and the minimum version in D0.
				const before = /^70../.test(ops[i - 1]?.bytes) ? ops[i - 2] : ops[i - 1];
				calls.set(op.addr, { op, before, after: ops[i + 1] });
			}
		}
	}

	// The linked BeginIO stub gets A6 from io_Device(A1) and calls the device's -30 vector.
	const beginIO = "2f0e226f00082c6900144eaeffe22c5f4e75";
	const stubs = [];
	const functions = new Map(r2.cmdj("aflj").map(f => [f.addr, f]));
	const entry = r2.cmdj("iej")[0]?.vaddr;
	let main;

	// Startup calls the same table walker with D2=-1 before main and D2=0
	// after saving its return value for exit. Use the relocated JSR target.
	function findMain(ops) {
		const tail = ops.slice(-9);
		if (tail.length !== 9 || !/^45ec....584a74ff61..(?:2f2c....){3}4eb9........2f400004$/.test(tail.map(op => op.bytes).join(""))) {
			return;
		}
		const target = functions.get(tail[7].jump);
		if (!target || !/^fcn\.[0-9a-f]+$/.test(target.name)) {
			return;
		}
		const cleanup = r2.cmdj("aoj 4 @ " + (tail[8].addr + tail[8].size));
		if (/^45ec....584a740061..$/.test(cleanup.map(op => op.bytes).join("")) && tail[3].jump && cleanup[3]?.jump === tail[3].jump) {
			return target.addr;
		}
	}

	// At joins retain a base only if every incoming path agrees.
	function analyze(f) {
		const addr = f.addr;
		const blocks = new Map(r2.cmdj("afbj @ " + addr).map(b => [b.addr, b]));
		const pending = [];
		function enter(target, base) {
			const block = blocks.get(target);
			if (block && block.base !== base && block.base !== 0) {
				block.base = block.base === undefined ? base : 0;
				pending.push(block);
			}
		}
		enter(addr, 0);
		while (pending.length) {
			const b = pending.pop();
			b.ops ??= r2.cmdj("aoj " + b.ninstr + " @ " + b.addr);
			const base = trace(b.ops, b.base);
			enter(b.jump, base);
			enter(b.fail, base);
		}
		for (const b of blocks.values()) {
			if (b.ops) {
				collect(b.ops);
				if (addr === entry && !main) {
					main = findMain(b.ops);
				}
			}
		}
		if (f.size === beginIO.length / 2 && /^fcn\.[0-9a-f]+$/.test(f.name) && blocks.get(addr)?.ops[3]?.vector === 30) {
			stubs.push(addr);
		}
	}
	for (const f of functions.values()) {
		analyze(f);
	}

	// Startup callbacks and indirect branches may be outside analyzed functions.
	function followLoads(addr) {
		for (const ref of r2.cmdj("axtj @ " + addr)) {
			if (ref.fcn_addr !== undefined || ref.type !== "DATA" || !ref.opcode?.endsWith(", a6")) {
				continue;
			}
			const ops = r2.cmdj("aoj 12 @ " + ref.from);
			if (ops[0]?.ptr !== addr) {
				continue;
			}
			const end = ops.findIndex(op => /jmp|ret|trap|ill/.test(op.type));
			if (end >= 0) {
				ops.length = end + 1;
			}
			trace(ops, 0);
			collect(ops);
		}
	}
	followLoads(4);
	for (const [addr, name] of slots) {
		if (name === "exec.library") {
			followLoads(addr);
		}
	}

	// The startup loop walks an A5 table of relocated pointers to {base, name} records.
	function autoOpen(addr) {
		const start = addr - 20;
		const bytes = r2.cmd("p8 26 @ " + start).trim();
		// LEA table(A4),A5 ... MOVEA.L 4(A2),A1 / JSR OldOpenLibrary(A6) / MOVE.L D0,(A2)
		if (!/^4bec....264d245b200a67..2c6c....226a00044eaefe682480$/.test(bytes)) {
			return;
		}
		const table = r2.cmdj("aoj 1 @ " + start)[0].ptr;
		const relocs = new Map(r2.cmdj("irj").map(r => [r.vaddr, bin.baddr + r.addend]));
		for (let p = table; relocs.has(p); p += 4) {
			const slot = relocs.get(p);
			const name = libraryName(relocs.get(slot + 4));
			if (name) {
				saveBase(slot, name);
			}
		}
	}
	function library(op) {
		return op.base === 4 ? "exec.library" : slots.get(op.base);
	}
	for (const { op, before, after } of calls.values()) {
		if (library(op) !== "exec.library" || (op.vector !== 552 && op.vector !== 408)) {
			continue;
		}
		if (/^43(fa|ec|f9)/.test(before?.bytes) && /^(2940|21c0|23c0)/.test(after?.bytes)) {
			saveBase(after.ptr, libraryName(before.ptr));
		} else if (op.vector === 408 && before?.bytes === "226a0004") {
			autoOpen(op.addr);
		}
	}
	for (const [addr, name] of slots) {
		if (name && name !== "exec.library") {
			followLoads(addr);
		}
	}
	if (slots.size || main) {
		r2.cmd("fs+*");
		const flags = new Set(r2.cmdj("fj").map(f => f.name));
		if (main && !flags.has("main")) {
			r2.cmd("afn main @ " + main);
		}
		r2.cmd("fs amiga");
		for (const [addr, name] of slots) {
			if (!name) {
				continue;
			}
			const flag = "amiga." + libraries[name].base;
			if (!flags.has(flag)) {
				r2.cmd("f " + flag + " 4 @ " + addr);
				flags.add(flag);
			}
		}
		r2.cmd("fs-");
	}
	for (const { op } of calls.values()) {
		const name = library(op);
		const method = libraries[name]?.[op.vector];
		if (!method) {
			continue;
		}
		declare(method);
		if (!r2.cmd("CC. @ " + op.addr).trim()) {
			r2.cmd("CCu " + name + "." + method + " @ " + op.addr);
		}
	}

	if (stubs.length && !r2.cmdj("zsj").some(s => s.name === "amiga.lib")) {
		r2.cmd("zs+amiga.lib");
		r2.cmd("za amiga.lib.BeginIO b " + beginIO);
		for (const addr of stubs) {
			r2.cmd("z. @ " + addr);
		}
		r2.cmd("zs-");
	}
})();
