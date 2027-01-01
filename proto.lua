--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Loads a file as the kernel's Lua compiles it, and hands the translator a function's prototype.
--
-- `lunatic` compiles the file, and the CLI's Lua loads the chunk rewritten in its own numbering, so
-- the program file's body runs the kernel's bytecode and computes as the kernel would, and a
-- function it hands over is that bytecode, read back from its own `string.dump`. A module the body
-- requires from the kernel scripts loads the same way, through the searcher this module puts last
-- in `package.searchers`, from `/lib/modules/lua` and then the copies `luaebpf.standalone` names, or
-- from the directory `luaebpf.proto.scripts` names alone.
-- @module luaebpf.proto

local standalone = require("luaebpf.standalone")
local check      = require("luaebpf.check")
local kernel     = require("luaebpf.bytecode.kernel")
local host       = require("luaebpf.bytecode.host")
local undump     = require("luaebpf.undump")
local shell      = require("crater.shell")

local LUNATIC   <const> = standalone.lunatic .. " -o - -- "
local SCRIPTS   <const> = "/lib/modules/lua" -- the kernel's LUA_ROOT
local MODULES   <const> = "%s/?.lua;%s/?/init.lua" -- the kernel's LUA_PATH_DEFAULT, under a root
local INSTALLED <const> = MODULES:format(SCRIPTS, SCRIPTS) .. ";" .. standalone.scripts
local ELSEWHERE <const> = "a compiled function is defined in the program file or a kernel script it requires, " ..
	"installed as source"
local PREDATES  <const> = "%s carries no '%s': the kernel scripts under %s predate the compiler"

local proto = {}

---
-- The opcode numbers of the kernel's Lua, by name; a name the kernel's Lua lacks raises.
-- @table luaebpf.proto.opcodes
proto.opcodes = setmetatable({}, {__index = function(_, name)
	error(string.format("luaebpf.proto: no opcode '%s' in the kernel's Lua", name), 2)
end})
for name, opcode in pairs(kernel.opcodes) do
	rawset(proto.opcodes, name, opcode.op)
end

local tokernel = {}
for name, opcode in pairs(host.opcodes) do
	local own = kernel.opcodes[name]
	tokernel[opcode.op] = own and own.op
end

local loaded = {}
local modules = INSTALLED
local scripts = {} -- the kernel scripts luaebpf.proto.script read from modules, by name

---
-- Compiles the file at `path` with `lunatic` and loads the chunk in the CLI's Lua.
-- @function luaebpf.proto.load
-- @tparam string path a Lua file, as source or as a chunk `lunatic` wrote
-- @treturn function the chunk's main function
-- @raise `<path>: lunatic could not compile it`, after `lunatic`'s own message, or the error
--   `load` gives a chunk it refuses
function proto.load(path)
	local pipe = io.popen(LUNATIC .. shell.quote(path), "r")
	local bytes = pipe:read("a")
	if not pipe:close() then
		error(string.format("%s: lunatic could not compile it", path), 0)
	end
	local chunk, err = load(undump.rewrite(bytes, path, kernel, host), "=" .. path, "b")
	if chunk == nil then
		error(err, 0)
	end
	local source = debug.getinfo(chunk, "S").source
	if source:sub(1, 1) == "@" then -- a stripped chunk names no file and no line to refuse by
		loaded[source] = true
	end
	return chunk
end

---
-- Reads the kernel scripts a program file's body requires from under `dir` from then on, laid out
-- as the kernel's `require` reads `/lib/modules/lua`; a module `dir` lacks is not found.
-- @function luaebpf.proto.scripts
-- @tparam[opt] string dir the directory; when absent, `/lib/modules/lua` and then the copies
--   `luaebpf.standalone` names, for a module the first lacks
function proto.scripts(dir)
	modules = dir and MODULES:format(dir, dir) or INSTALLED
	scripts = {}
end

local function search(name)
	local path, err = package.searchpath(name, modules)
	if path == nil then
		return err
	end
	return proto.load(path), path
end
table.insert(package.searchers, search) -- last: a module package.path finds is the CLI's Lua and shadows the kernel's

-- kernel scripts older than the compiler lack what it reads, and a nil stops it at a line of its own
local function strict(root, path, t, prefix)
	for key, value in pairs(t) do
		if type(value) == "table" then
			strict(root, path, value, prefix .. key .. ".")
		end
	end
	return setmetatable(t, {__index = function(_, key)
		error(string.format(PREDATES, path, prefix .. key, root), 0)
	end})
end

---
-- Loads the kernel script named `name` from where a program file's body requires one, past any module
-- the host's path holds under that name, once until `luaebpf.proto.scripts` names a directory again:
-- a call in between hands back the same table.
-- @function luaebpf.proto.script
-- @tparam string name a module's name, as a kernel script requires it
-- @treturn table what the script returns
-- @raise the paths searched, where no kernel script carries the name, or what `luaebpf.proto.load`
--   raises; and `<path> carries no '<name>': the kernel scripts under <dir> predate the compiler` where
--   a read names what the table does not carry, `<name>` dotted from it, as `func.map_lookup_elem`
function proto.script(name)
	local script = scripts[name]
	if script == nil then
		local path = assert(package.searchpath(name, modules))
		local root = path:match("^(.*)/" .. name:gsub("%.", "/"))
		script = strict(root, path, proto.load(path)(name, path), "")
		scripts[name] = script
	end
	return script
end

local function renumber(p)
	for _, ins in ipairs(p.code) do
		ins.op = tokernel[ins.op]
	end
	for _, nested in ipairs(p.protos) do
		renumber(nested)
	end
	return p
end

---
-- The prototype of `fn`, a function of a file `luaebpf.proto.load` loaded, its opcodes numbered
-- as the kernel's Lua numbers them.
-- @function luaebpf.proto.read
-- @tparam function fn a Lua function
-- @treturn table `{source, linedefined, lastlinedefined, numparams, isvararg, maxstacksize, nk,
--   code, lines, k, upvalues, protos}`, as `luaebpf.undump.read` returns it
-- @raise `<file>:<line>: a compiled function is defined in the program file or a kernel script it
--   requires, installed as source`
function proto.read(fn)
	local info = debug.getinfo(fn, "S")
	check(info.what ~= "C", "bad argument #1 to 'read' (Lua function expected)")
	if not loaded[info.source] then
		error(string.format("%s:%d: %s", info.short_src, info.linedefined, ELSEWHERE), 0)
	end
	return renumber(undump.read(string.dump(fn), string.format("%s:%d", info.source:sub(2), info.linedefined), host))
end

return proto

