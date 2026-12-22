--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The queue maps a program file declares: `queue:push(value)` packs a record below the frame, a number as
-- `string.pack` packs it and a table of a codec's fields as `luaebpf.emit.key` packs a key, and appends it
-- through the kernel's helper; every other use of a queue is refused.
-- @module luaebpf.emit.queue

local insn   = require("luaebpf.insn")
local maps   = require("luaebpf.maps")
local proto  = require("luaebpf.proto")
local shared = require("luaebpf.emit.frame")
local mapkey = require("luaebpf.emit.key")

-- what each opcode that reads a value does, of a queue the body declared, declared in place below
local queuereads = {}

local RECEIVER <const> = 1 -- the call's arguments start past the queue, which OP_CALL counts with them

local queue = {}

local function unindexed(frame, pc, _, _, container)
	frame:refuse(pc, "'%s' is a queue, which a compiled function only pushes to", container.k.name)
end
for _, op in ipairs({"GETTABUP", "GETFIELD", "GETI", "GETTABLE", "SETTABUP", "SETFIELD", "SETI", "SETTABLE"}) do
	queuereads[op] = unindexed
end

-- a record of a scalar spec is the one number string.pack packs, as a field at its start
local function packnumber(frame, pc, state, register, spec)
	local value = state[register]
	if not shared.isinteger(value) then
		frame:refuse(pc, "a map value is a number here")
	end
	local at = frame:zeroed(pc, spec.size)
	frame:into(pc, state, register, insn.reg.R1)
	frame:packfield(pc, at, {offset = 0, size = spec.size, signed = spec.signed}, value.k or true, "map value")
	return at
end

-- refuses a codec with a field at an offset its width does not divide
local function whole(frame, pc, spec)
	for _, field in ipairs(spec.order) do
		if field.offset % field.size ~= 0 then
			frame:refuse(pc, "a push stores a field whole, and %d is not a multiple of its %d bytes", field.offset,
				field.size)
		end
	end
end

local function packtable(frame, pc, state, register, target)
	local built = state[register]
	if not mapkey.is(built) then
		frame:refuse(pc, "the queue '%s' holds a struct; its value is a table of its fields", target.name)
	end
	whole(frame, pc, target.value)
	local source = built:passed(frame, pc, register)
	return state[source]:pack(frame, pc, source, target.value, "map value")
end

-- the offset from the frame pointer of the record the call's one argument makes, as bpf.map encodes it
local function pack(frame, pc, ins, state, target)
	local nargs = ins.b - 1 - RECEIVER
	if nargs ~= 1 then
		frame:refuse(pc, "a push to '%s' takes one value, not %d", target.name, nargs)
	end
	local register = ins.a + RECEIVER + 1
	if target.value.fields == nil then
		return packnumber(frame, pc, state, register, target.value)
	end
	return packtable(frame, pc, state, register, target)
end

-- the helper answers 0 for a record it queued, and an errno, E2BIG from a full queue, for one it did not
local function answer(frame, ins, state)
	local code, queued = frame.code, frame.code:label()
	code:set(insn.reg.R1, 1)
	code:branchi(insn.jump.JEQ, insn.reg.R0, 0, queued)
	code:set(insn.reg.R1, 0)
	code:place(queued)
	frame:setreg(ins.a, insn.reg.R1)
	state[ins.a] = {t = shared.BOOL}
end

function queuereads.method(frame, pc, ins, state, callee)
	if callee.name ~= "push" then
		frame:refuse(pc, "a queue has no method '%s' in a compiled function, which only pushes to it", callee.name)
	end
	local code, bpf, target = frame.code, proto.script("linux.bpf"), callee.recv.k
	local at = pack(frame, pc, ins, state, target)
	code:map(insn.reg.R1, target.name)
	frame:address(insn.reg.R2, at)
	code:set(insn.reg.R3, bpf.update.ANY)
	code:helper(bpf.func.map_push_elem)
	if ins.c > 1 then
		answer(frame, ins, state)
	end
end

---
-- Whether a value the body computed is a queue of this compilation, a map with no key.
-- @function luaebpf.emit.queue.is
-- @tparam table value the value in the abstract state
-- @treturn boolean
function queue.is(value)
	return maps.declares(value.k) and value.k.key == nil
end
shared.kind(shared.OTHER, queue.is, queuereads)

return queue

