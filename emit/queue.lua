--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- The queue maps a program file declares: `queue:push(...)` packs a record below the frame, as
-- `string.pack` or `codec:pack` packs it, and appends it through the kernel's helper; every other use of
-- a queue is refused.
-- @module luaebpf.emit.queue

local insn   = require("luaebpf.insn")
local maps   = require("luaebpf.maps")
local proto  = require("luaebpf.proto")
local shared = require("luaebpf.emit.frame")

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

-- the fields pack takes values for, in its order: a scalar spec is one field, at the record's start
local function fieldsof(spec)
	return spec.order or {{offset = 0, size = spec.size, signed = spec.signed}}
end

-- what a refusal calls the number a field is given
local function named(field)
	return field.name and string.format("map value field '%s'", field.name) or "map value"
end

local function packvalue(frame, pc, state, register, field, at)
	if field.offset % field.size ~= 0 then
		frame:refuse(pc, "a push stores a field whole, and %d is not a multiple of its %d bytes", field.offset,
			field.size)
	end
	local value = state[register]
	if not shared.isinteger(value) then
		frame:refuse(pc, "a map value is a number here")
	end
	frame:into(pc, state, register, insn.reg.R1)
	frame:packfield(pc, at, field, value.k or true, named(field))
end

-- the offset from the frame pointer of the record the call's arguments make
local function pack(frame, pc, ins, state, target)
	local fields, nargs = fieldsof(target.value), ins.b - 1 - RECEIVER
	if nargs ~= #fields then
		frame:refuse(pc, "a push to '%s' is called with %d values, and its spec packs %d", target.name, nargs, #fields)
	end
	local at = frame:zeroed(pc, target.value.size)
	for i, field in ipairs(fields) do
		packvalue(frame, pc, state, ins.a + RECEIVER + i, field, at)
	end
	return at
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

