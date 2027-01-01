--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The translator: Lua bytecode in, eBPF instructions out.
--
-- A Lua register lives in a callee-saved eBPF register while there are any, and in the frame's
-- stack otherwise, so a value survives a call without the emitter tracking liveness. Every
-- register also carries a type through the function -- integer, boolean, `nil`, or a value only
-- the compiler holds -- because Lua's truth cannot be read off the bits: `0` is true, and
-- `false` and `nil` are both stored as zero.
--
-- The types are reached by walking the bytecode until the entry states stop widening, since a
-- numeric `for` jumps backwards; the code of the last walk is what is kept.
--
-- Each instruction is lowered by the module beside this one whose member carries its opcode's
-- name, over what `luaebpf.emit.frame` and `luaebpf.emit.abstract` hold. An opcode that reads a value, a
-- field of it, a method off it, a call or the length of it, runs the handler the value's type declares for it
-- (`luaebpf.emit.abstract.Value:handler`), and does its own only with a value whose type declares none.
-- A lowering is called as `lower(frame, pc, ins, state)`, and answers `false` where it carried the state to
-- the instructions that follow itself; its refusals are those `luaebpf.emit.frame.stackframe:refuse` raises.
-- @module luaebpf.emit

local config     = require("lunatik.config")
local insn       = require("luaebpf.insn")
local proto      = require("luaebpf.proto")
local abstract   = require("luaebpf.emit.abstract")
local frames     = require("luaebpf.emit.frame")
local context    = require("luaebpf.emit.context")
local loads      = require("luaebpf.emit.loads")
local arithmetic = require("luaebpf.emit.arithmetic")
local branch     = require("luaebpf.emit.branch")
local forloop    = require("luaebpf.emit.forloop")
local call       = require("luaebpf.emit.call")
local key        = require("luaebpf.emit.key")
local stops      = require("luaebpf.emit.stops")

local ROUNDS   <const> = 16
local NAMELEN  <const> = 15  -- BPF_OBJ_NAME_LEN - 1
local MAYGOTO  <const> = 6 << 16 | 9 << 8 -- KERNEL_VERSION(6, 9, 0): v6.9 and later take may_goto

local opnames = {}
for name, op in pairs(proto.opcodes) do
	opnames[op] = name
end

local emit = {}

---
-- Whether the kernel Lunatik is built for, whose version `lunatik.config` carries, takes the
-- `may_goto` a loop without a proven bound carries in its body.
-- @field luaebpf.emit.maygoto
emit.maygoto = config.kernel_version >= MAYGOTO

---
-- Whether the kernel Lunatik is built for lets a program read a word at any address, as its
-- `HAVE_EFFICIENT_UNALIGNED_ACCESS`, which `lunatik.config` carries, says. Without it the
-- verifier refuses a packet read, or a read of a struct map value's field, wider than a byte at
-- an offset it cannot prove aligned.
-- @field luaebpf.emit.unaligned
emit.unaligned = config.efficient_unaligned_access

---
-- Whether the kernel Lunatik is built for is big-endian, as its `CONFIG_CPU_BIG_ENDIAN`, which
-- `lunatik.config` carries, says. The object is written in that byte order, and a map spec is read
-- in it.
-- @field luaebpf.emit.bigendian
emit.bigendian = config.cpu_big_endian

---
-- The kfuncs of the kernel's iterator, by role, `new`, `next` and `destroy`, which count the passes
-- of a loop whose bound the program computes: the object declares each one a function calls.
-- @field luaebpf.emit.iterator
emit.iterator = frames.iterator

---
-- The name of the map an object counts the errors of its programs in, `luaebpf_errors`, which no
-- map, function or program of a program file takes, whether or not the object declares the map.
-- @field luaebpf.emit.ERRORS
emit.ERRORS = stops.ERRORS

---
-- The map an object counts the errors of its programs in, an entry per place a stop logs.
-- @function luaebpf.emit.counts
-- @tparam table places the line of each place, in the order of its entry
-- @treturn table the map, `{name, type, entries, key, value}`, as `luaebpf.maps` holds one
emit.counts = stops.counts

--- The walk.
-- @section walk

local TBC    <const> = "a to-be-closed variable cannot be compiled"
local VARARG <const> = "a vararg function cannot be compiled"
local TFOR   <const> = "a generic 'for' cannot be compiled"

local refusals = {
	SETUPVAL = "an upvalue cannot be assigned in a compiled function",
	SETLIST = "a table constructor cannot run in the kernel; build it in the file body",
	CONCAT = "'..' cannot be applied in a compiled function",
	CLOSE = TBC,
	TBC = TBC,
	CLOSURE = "a closure cannot be created in a compiled function",
	TAILCALL = "a tail call cannot be compiled",
	VARARG = VARARG,
	VARARGPREP = VARARG,
	GETVARG = VARARG,
	TFORPREP = TFOR,
	TFORCALL = TFOR,
	TFORLOOP = TFOR,
	ERRNNIL = "a 'global' declaration cannot be compiled",
	EXTRAARG = "EXTRAARG reached on its own",
}

local handlers = {}
for name, op in pairs(proto.opcodes) do
	handlers[op] = loads[name] or arithmetic[name] or branch[name] or forloop[name] or call[name] or key[name]
end

-- a fresh code buffer, a label per instruction and the bookkeeping of the walk's earlier pass gone
local function reset(frame)
	frame.code = insn.new()
	frame.labels = {}
	frame.aborted = nil
	frame.sites = {}
	frame.entered = {}
	frame.routes = {}
	frame.rettype = 0
	for pc = 1, #frame.proto.code do
		frame.labels[pc] = frame.code:label()
	end
end

-- the entry state of the first instruction, where the parameters alone are set, and the registers the
-- function takes them in: a struct_ops callback's arrive packed in the context array R1 points to,
-- read as ctx[i], while a device program and a subprogram take theirs in R1, R2 and on
-- (doc/design/luaebpf/kernel-notes.md)
local function prologue(frame)
	local start = {}
	frame.entry[1] = start
	frame.code:source(frame.proto.linedefined)
	if not frame.isprogram then
		frame.code:store(insn.reg.FP, frames.CALLER, insn.reg.R1 + #frame.params)
	end
	for i = 0, frame.proto.maxstacksize - 1 do
		start[i] = abstract.unset
	end
	for i = 0, frame.proto.numparams - 1 do
		if frame.structops then
			frame.code:load(insn.reg.R2, insn.reg.R1, i * frames.SLOT)
			frame:setreg(i, insn.reg.R2)
		else
			frame:setreg(i, insn.reg.R1 + i)
		end
		start[i] = abstract.value{t = frame.params[i + 1], struct = frame.paramstructs[i + 1]}
	end
end

-- one instruction an edge has reached, lowered by the handler of its opcode
local function instruction(frame, pc, entry)
	local state, ins = frames.copy(entry), frame.proto.code[pc]
	local handler = handlers[ins.op]
	frame.code:place(frame.labels[pc])
	frame.code:source(frame.proto.lines[pc])
	local opname = opnames[ins.op]
	frame:check(pc, handler, "%s", refusals[opname] or opname .. " cannot be compiled")
	if handler(frame, pc, ins, state) ~= false then
		frame:reach(pc + 1, state)
	end
end

-- every instruction an edge has reached
local function instructions(frame)
	for pc = 1, #frame.proto.code do
		local entry = frame.entry[pc]
		frame:within(pc)
		if entry ~= nil then
			instruction(frame, pc, entry)
		end
	end
end

-- the tail an abort takes, which only a function that can abort has
local function aborts(frame)
	if frame.aborted == nil then
		return
	end
	local code = frame.code
	code:source(frame.proto.lastlinedefined)
	code:place(frame.aborted)
	if frame.isprogram then
		if frame.drop ~= "verdict" then
			code:set(insn.reg.R0, frame.unit.error)
		end
	else
		code:load(insn.reg.R1, insn.reg.FP, frames.CALLER)
		code:storei(insn.reg.R1, 0, 1)
		-- the verifier cannot pair the flag with the path, so R0 is read on the fall-through too
		code:set(insn.reg.R0, 0)
	end
	code:exit()
end

local function walk(frame)
	reset(frame)
	prologue(frame)
	instructions(frame)
	frame:exits()
	aborts(frame)
	stops.emit(frame)
end

---
-- Lowers one Lua function into a code buffer, left on the frame's `code`.
-- @local
-- @function lower
-- @tparam table frame the frame: `fn`, `proto`, `chunk`, the path a refusal names, `file`, the name a
--   stop logs, `params`, `default`, `isprogram`, `drop`
-- @raise `<chunk>:<line>: <reason>` for every construct the subset refuses
local function lower(frame)
	frame:stack(1, frame:depth())
	frame:check(1, not frame.proto.isvararg, VARARG)
	frame.entry = {}
	frame.bounded = {}
	for _ = 1, ROUNDS do
		frame.changed = false
		frame.calls = {}
		walk(frame)
		if not frame.changed then
			return
		end
	end
	frame:refuse(1, "the compiler did not settle on the types of this function")
end

---
-- Holds every jump of a lowered function to what `bpf_insn`'s `off`, an `s16`, holds, the bounds the
-- kernel's own rewrite of a jump keeps (`bpf_adj_delta_to_off`).
-- @local
-- @function reachable
-- @tparam table frame the frame, its code lowered
-- @raise `<file>:<line>: the function compiles to <n> instructions, and a jump in it spans more than
--   the <S16_MAX> a jump reaches`, the line where the function is defined
local function reachable(frame)
	local offsets = frame.unit.offsets
	frame:check(nil, frame.code:reaches(offsets.MIN, offsets.MAX),
		"the function compiles to %d instructions, and a jump in it spans more than the %d a jump reaches",
		frame.code:len(), offsets.MAX)
end

--- The program.
-- @section program

-- the object names functions, so two Lua locals of the same name get one name each
local function identifier(unit, name)
	local base = (name or "fn"):gsub("[^%w_]", "_"):sub(1, NAMELEN)
	local unique, n = base, 1
	while unit.names[unique] do
		n = n + 1
		unique = base:sub(1, NAMELEN - #tostring(n) - 1) .. "_" .. n
	end
	unit.names[unique] = true
	return unique
end

-- the refusal of an entry handed more arguments than its context or its struct_ops prototype has: a
-- device program takes its context, a struct_ops callback the arguments bpf.scx read from its member
local function arity(entry, params)
	if entry ~= nil and entry.arity ~= nil then
		return entry.arity
	end
	return "a program takes " .. (#params == 1 and "one argument, the context" or "no argument")
end

local function compile(unit, fn, read, name, params, isprogram, entry)
	local frame = frames.new{
		fn = fn, proto = read, unit = unit, params = params, drop = unit.drop,
		default = unit.default, isprogram = isprogram, name = identifier(unit, name), loops = {},
		structops = entry ~= nil and entry.structops, paramstructs = entry ~= nil and entry.structs or {},
	}
	frame.chunk = frame.proto.source:gsub("^@", "")
	frame.file = unit.strip and frame.chunk:match("[^/]*$") or frame.chunk
	frame:check(nil, not isprogram or read.numparams <= #params, "%s", arity(entry, params))
	unit.lowering[fn] = true
	unit.functions[fn] = frame
	table.insert(unit.order, frame)
	lower(frame)
	reachable(frame)
	unit.lowering[fn] = nil
	return frame
end

-- a program compiles a function once, for the arguments of the first call it reaches
local function checkparams(frame, pc, compiled, params)
	frame:check(pc, #compiled.params == #params, "'%s' is called with %d arguments and compiled with %d",
		compiled.name, #params, #compiled.params)
	for i = 1, #params do
		frame:check(pc, compiled.params[i] == params[i], "'%s' is called with a %s and compiled with a %s",
			compiled.name, abstract.typenames[params[i]], abstract.typenames[compiled.params[i]])
	end
end

---
-- Compiles the function a call resolved to, once per program, as a BPF-to-BPF subprogram.
-- @local
-- @function subprogram
-- @tparam table frame the calling frame
-- @tparam integer pc the call site, for the message
-- @tparam function fn the callee
-- @tparam[opt] string name what the caller knows the callee as
-- @tparam table params the type of each argument
-- @treturn table the callee's frame
-- @raise `recursion through '<name>'`, `'<name>' is called with <n> arguments and compiled
--   with <m>`, `'<name>' is called with a <type> and compiled with a <type>`, or `'<name>'
--   takes <n> arguments and is called with <m>`
local function subprogram(frame, pc, fn, name, params)
	local unit = frame.unit
	frame:check(pc, not unit.lowering[fn], "recursion through '%s'", name or "a function")
	local compiled = unit.functions[fn]
	if compiled ~= nil then
		checkparams(frame, pc, compiled, params)
		return compiled
	end
	local read = proto.read(fn)
	-- without this the prologue reads a register the call never set, and the verifier names it
	frame:check(pc, read.numparams <= #params, "'%s' takes %d arguments and is called with %d",
		name or "a function", read.numparams, #params)
	return compile(unit, fn, read, name, params, false)
end

---
-- Compiles one program: its function, and every function that function reaches.
-- @function luaebpf.emit.program
-- @tparam table program `{name, fn, default, error, drop, strip, names, places, context, params, arity,
--   kfunc, actions}`, `context` the struct a device program takes in R1, and `params` the typed
--   parameters a struct_ops callback reads from the context array, each `{t, struct}`, exclusive of
--   `context`
-- @treturn table the frames, the program's own first
-- @raise `a program takes one argument, the context`, `a program takes no argument` where `context`
--   is nil and no `params`, the `arity` a struct_ops callback carries where its function takes more
--   than its member has, and `<file>:<line>: <reason>` for every construct the subset refuses
function emit.program(program)
	local unit = {
		functions = {}, order = {}, lowering = {}, names = program.names or {}, places = program.places,
		default = program.default, error = program.error, drop = program.drop, context = program.context,
		kfunc = program.kfunc, actions = program.actions, strip = program.strip,
		-- no lowering can require luaebpf.emit back; read here, after the body that may set them ran
		maygoto = emit.maygoto, unaligned = emit.unaligned, bigendian = emit.bigendian,
		-- read here, at each compile, so from the directory luaebpf.proto.scripts named for it
		maxstack = proto.script("linux.bpf").max.STACK,
		offsets = proto.script("linux.limits").s16, intmax = proto.script("linux.limits").int.MAX,
		subprogram = subprogram,
	}
	local read = proto.read(program.fn)
	local params, structs = {}, {}
	if program.params ~= nil then
		for i, param in ipairs(program.params) do
			params[i], structs[i] = param.t, param.struct
		end
	elseif program.context ~= nil then
		params = {context.CTX}
	end
	compile(unit, program.fn, read, program.name, params, true,
		{structops = program.params ~= nil, structs = structs, arity = program.arity})
	return unit.order
end

return emit

