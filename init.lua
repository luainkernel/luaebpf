--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Compiles a Lua program file into a BPF ELF object.
--
-- A program file's body is compile-time Lua: `lunatic` compiles the file, and the body runs once,
-- on the host, from that bytecode in the CLI's Lua, and hands the functions it declares to a
-- program constructor. Those functions are the program: `compile` reads their bytecode, lowers it,
-- and returns an object `bpftool prog load` accepts. Anything the subset refuses is an error
-- naming the Lua file and line. `run` loads the object and attaches it, and `stop` takes it down; a
-- program that calls a kernel Lua runtime is run by `lunatik run --dev`. The command `luaebpf` is these
-- calls from a shell; the guide page *Compiling Lua to eBPF* says what a program file may hold, what a
-- program returns and when it stops.
--
-- The compiler compiles for the kernel `lunatik.config` describes, which `make` writes from the
-- kernel tree it is handed: that kernel's version and byte order. It reads that kernel's types
-- from the BTF file it is handed, or from `/sys/kernel/btf/vmlinux`, the running kernel's, and the
-- kernel scripts the body requires from the directory it is handed, or from `/lib/modules/lua`,
-- where Lunatik installs them, and then from the ones luaebpf installs, which a host with no Lunatik
-- compiles with. So a build host compiles for the kernel an image ships when `make` was handed that
-- kernel's tree and the compiler its BTF and the image's kernel scripts.
--
-- Experimental: the compiler, the command `luaebpf`, `lunatik run --dev` and the modules a program file's
-- body requires may change in a minor release.
-- @module luaebpf
-- @usage
-- local luaebpf = require("luaebpf")
--
-- local object = luaebpf.compile("filter.bpf.lua")
-- local image = luaebpf.compile("filter.bpf.lua", "build/vmlinux.btf", "staging/lib/modules/lua")
-- local stripped = luaebpf.compile("filter.bpf.lua", nil, nil, {strip = true})

require("luaebpf.standalone") -- ahead of the modules that require lunatik.class and lunatik.config

local LIBPATH <const> = select(2, ...):match("^(.*/)") .. "lib/?.lua"

-- compile opens the BTF a body reads its layouts from, so both reach one bpf.vmlinux, loaded from LIBPATH
local function fromlib(name)
	return dofile(assert(package.searchpath(name, LIBPATH)))
end
package.preload["bpf.vmlinux"] = fromlib

local maps     = require("luaebpf.maps")
local structops = require("luaebpf.structops")
local programs = require("luaebpf.programs")
local proto    = require("luaebpf.proto")
local emit     = require("luaebpf.emit")
local writer   = require("luaebpf.writer")
local errors   = require("luaebpf.errors")
local runner   = require("luaebpf.runner")
local vmlinux  = require("bpf.vmlinux")

local DROP <const> = "LUAEBPF_DROP"

-- the host's path, through which a body still reaches the compiler's own modules
local HOSTPATH <const> = package.path

local function own(name)
	if name:find("^luaebpf%.") then
		local path, err = package.searchpath(name, HOSTPATH)
		if path == nil then
			return err
		end
		return assert(loadfile(path)), path
	end
end
-- the compiler's luaebpf.*, ahead of the kernel scripts' searcher
table.insert(package.searchers, #package.searchers, own)

local luaebpf = {}

local function runbody(chunk)
	local host, cpath, kept = package.path, package.cpath, {}
	for modname in pairs(package.loaded) do
		kept[modname] = true
	end
	package.path, package.cpath = LIBPATH, "" -- no host module, Lua or C, stands in for a kernel script
	local ok, message = pcall(chunk)
	package.path, package.cpath = host, cpath
	for modname in pairs(package.loaded) do
		if not kept[modname] then
			package.loaded[modname] = nil
		end
	end
	if not ok then
		error(message, 0)
	end
end

---
-- Compiles the program file at `path`. A module an earlier call's body loaded is loaded again, so
-- this call's body reads the kernel scripts it names.
-- @function luaebpf.compile
-- @tparam string path the program file, usually named `<something>.bpf.lua`
-- @tparam[opt] string btffile the kernel's BTF as a raw BTF file, the bytes
--   `/sys/kernel/btf/vmlinux` serves, read once a layout is asked for; that file when absent
-- @tparam[opt] string scripts the one directory the body's `require` reads the kernel scripts from,
--   laid out as `/lib/modules/lua` is; when absent, `/lib/modules/lua` and then the kernel
--   scripts luaebpf installs, for a module the first lacks
-- @tparam[opt] table options `{strip = true}` for an object that holds no text of a source line and
--   names each source file without its directory
-- @treturn string the BPF ELF object
-- @treturn table a line per call into the kernel Lua runtime the compiler met, in that order,
--   `<file>:<line>: calls the runtime '<name>'`
-- @raise `<file>:<line>: <reason>` for every construct the subset refuses,
--   `<path>: no program declared` when the body hands nothing to a constructor,
--   `<btffile>: <reason>`, `<btffile> carries no BTF header` and `<btffile> is shorter than its
--   BTF header says` when a layout is asked of a file that cannot be read, holds no BTF or is cut
--   short, `<btffile> is a <order>-endian BTF, for a <order>-endian object` when the BTF a layout
--   was read from is not in the object's byte order, `<script> carries no '<name>': the kernel
--   scripts under <scripts> predate the compiler` when the kernel script at `<script>` does not
--   carry a table or entry the compiler reads, as `func.map_lookup_elem`, and `'<name>' is declared
--   twice` when a scheduler takes the name of a map or of `luaebpf_errors`
function luaebpf.compile(path, btffile, scripts, options)
	local chunk = proto.load(path)
	programs.reset()
	maps.reset()
	structops.reset()
	vmlinux.open(btffile)
	proto.scripts(scripts)
	runbody(chunk)
	local declared = programs.declared()
	if #declared == 0 then
		error(string.format("%s: no program declared", path), 0)
	end
	local default = path:match("([^/]+)$"):gsub("%.bpf%.lua$", ""):gsub("%.lua$", "")
	for _, program in ipairs(declared) do
		program.name = program.name or default
		program.strip = options and options.strip
	end
	local object, calls = writer.write(declared, os.getenv(DROP))
	vmlinux.check(emit.bigendian)
	return object, calls
end

---
-- Reads back the errors of a compiled program `luaebpf.run` or `lunatik run` attached, from the maps
-- it pinned under its root: how many times the program stopped at each place, a line a stop logs.
-- @function luaebpf.errors
-- @tparam string root the directory of the pins, `/sys/fs/bpf/lunatik/<script>` for `lunatik run`
-- @treturn table|nil a table per place, `{file, line, reason, count}`, in the order the compiler met
--   the places, the count summed over the CPUs; an empty array where the root pins no
--   `luaebpf_errors`, as a program that stops nowhere declares none
-- @treturn string the message, where a pin cannot be read
-- @usage
-- local places = assert(luaebpf.errors("/sys/fs/bpf/lunatik/noudp"))
-- for _, place in ipairs(places) do
-- 	print(place.count, place.file, place.line, place.reason) --> 3  noudp.bpf.lua  8  out of bounds
-- end
luaebpf.errors = errors.read

---
-- Loads an object `compile` wrote, pins its maps under `root` and attaches every program of it to the
-- device, a TC program after those already on its hook, each link pinned as `<program>-<device>-link`. The
-- program runs until `luaebpf.stop`, whatever becomes of the process that called this. A run that fails
-- detaches and removes what it had attached and pinned. One call at a time takes a root.
-- @function luaebpf.run
-- @tparam string object the path of the object
-- @tparam string root the directory of the pins, on a BPF filesystem, which refuses a name with a dot,
--   made where it is missing in a directory that exists
-- @tparam string device the device's name
-- @treturn boolean|nil true
-- @treturn string the message, where the run failed: `<root> already holds pins` among them
-- @usage
-- assert(luaebpf.run("noudp.bpf.o", "/sys/fs/bpf/noudp", "eth0"))
-- assert(luaebpf.stop("/sys/fs/bpf/noudp"))
luaebpf.run = runner.run

---
-- Takes down what `luaebpf.run` started: detaches its programs, and then removes the pins and the root,
-- which stays where another run's root is under it.
-- The programs are off the device once it returns.
-- @function luaebpf.stop
-- @tparam string root the directory of the pins, as `luaebpf.run` took it
-- @treturn boolean|nil true
-- @treturn string the message, where the stop failed: `<root> has no compiled program running` for a
--   directory with no pins, and one naming the file for a directory of other files, which it keeps
luaebpf.stop = runner.stop

return luaebpf

