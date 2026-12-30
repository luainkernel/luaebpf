--
-- SPDX-FileCopyrightText: (c) 2026 Ashwani Kumar Kamal <ashwanikamal.im421@gmail.com>
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Declares a sched_ext scheduler in a program file.
--
-- A scheduler is a `struct sched_ext_ops` the kernel registers as a unit: the functions it carries
-- are its callbacks, each compiled to eBPF and run by the kernel at a scheduling event, and its
-- scalar fields configure it. `scheduler` takes those as a table and hands the callbacks to the
-- compiler; the object it writes carries a `.struct_ops.link` section libbpf (1.2.0 and later)
-- makes a struct_ops map of, which `lunatik run`, with no device, loads and registers with
-- sched_ext through `bpf_map__attach_struct_ops`, pinning the link that holds the scheduler until
-- `lunatik stop` unregisters it. libbpf matches each member the object sets to the kernel's
-- `sched_ext_ops` by name, so the object carries only the members the scheduler names, at the
-- kernel's own byte offsets and whole size.
--
-- `name` is the scheduler's name, and `init` a callback of no arguments that returns `0`, or no
-- value, to let the scheduler load; where Lua would raise, and where a callback computes a value no
-- `s32` holds, it stops and returns `-1`, which sched_ext reads from `init` as the scheduler
-- failing. The callbacks past `init` -- `select_cpu`, `enqueue` and `dispatch` -- take the arguments
-- sched_ext hands them, each typed from the member's prototype in the kernel's BTF: a scalar is a
-- number, and a `struct task_struct *` a kernel pointer, which the compiler refuses every use of but
-- handing it to a kfunc (`luaebpf.emit.kernelptr`). `scx.dsq_insert` is the kfunc that hands a task
-- to a dispatch queue, and `scx.DSQ_GLOBAL` and `scx.SLICE_DFL` the queue and the slice a minimal
-- scheduler inserts it with. The scheduler loads on a kernel built with `CONFIG_SCHED_CLASS_EXT`
-- (6.12 and later), and `scx.dsq_insert` resolves on 6.13 and later, where the kfunc has that name.
-- @module bpf.scx
-- @usage
-- local scx = require("bpf.scx")
--
-- return scx.scheduler{
--     name = "minimal",
--     init = function() return 0 end,
--     -- dispatches nothing, so a wakeup reaches enqueue even where an idle CPU would take the task
--     select_cpu = function(p, prev_cpu, wake_flags) return prev_cpu end,
--     enqueue = function(p, enq_flags) scx.dsq_insert(p, scx.DSQ_GLOBAL, scx.SLICE_DFL, enq_flags) end,
-- }

local programs  = require("luaebpf.programs")
local proto     = require("luaebpf.proto")
local structops = require("luaebpf.structops")
local vmlinux   = require("bpf.vmlinux")
local abstract  = require("luaebpf.emit.abstract")
local kernelptr = require("luaebpf.emit.kernelptr")
local intmax    = proto.script("linux.limits").int.MAX

-- the ops struct the kernel registers; its members' offsets and whole size shift between releases,
-- so the compiler reads them from the target kernel's BTF rather than carrying one release's numbers
local STRUCT <const> = "sched_ext_ops"
-- what a callback returns where Lua would raise, as luascx returns for a kernel callback that raised;
-- sched_ext disables a scheduler whose init returns it (scx_ops_enable)
local STOP <const> = -1
-- what a callback returns where its function returns no value, which lets init load and the rest proceed
local PROCEED <const> = 0
-- the name is the object's symbol, which BTF holds to a C identifier, and the bytes sched_ext copies
-- through bpf_obj_name_cpy, which refuses any byte but a letter, a digit, '_' and '.'
local IDENTIFIER <const> = "^[%a_][%w_]*$"

local INT            <const> = abstract.INT
local KERNEL_POINTER <const> = kernelptr.KERNEL_POINTER

-- the callbacks this slice compiles, in the order their programs are declared; init is mandatory,
-- and each reads its parameter types from its sched_ext_ops member's prototype in the kernel's BTF
local CALLBACKS <const> = {"init", "select_cpu", "enqueue", "dispatch"}

-- a wider integer would reach the kernel cut to its low 32 bits, 1 << 32 as the 0 that loads
local actions = programs.actions({-intmax - 1, intmax}, "an s32")

local scx = {}

-- SCX_SLICE_DFL, the 20ms slice sched_ext refills a task with where a scheduler sets none, and
-- SCX_DSQ_GLOBAL, the built-in global dispatch queue the kernel dispatches from with no callback of
-- the scheduler's: enum scx_public_consts and enum scx_dsq_id_flags, include/linux/sched/ext.h
scx.SLICE_DFL = 20 * 1000000
scx.DSQ_GLOBAL = (1 << 63) | 1

-- scx_bpf_dsq_insert(struct task_struct *p, u64 dsq_id, u64 slice, u64 enq_flags), the kfunc an
-- enqueue hands its task to: a kernel pointer first and three numbers after it. 6.12 named it
-- scx_bpf_dispatch, so the forward resolves on 6.13 and later, where an insert kfunc carries this name
scx.dsq_insert = kernelptr.forward("scx_bpf_dsq_insert", {"pointer", "number", "number", "number"})

-- the refusal of a callback handed more arguments than its sched_ext_ops member's prototype has
local function arity(member, count)
	if count == 0 then
		return ("the scheduler's %s takes no argument"):format(member)
	end
	return ("the scheduler's %s takes at most %d argument%s"):format(member, count, count == 1 and "" or "s")
end

-- the typed parameters of a callback, read from its member's FUNC_PROTO in the kernel's BTF: a
-- pointer to a named struct becomes a kernel pointer carrying that struct, every other parameter a
-- number the kernel holds as a word
local function parameters(member)
	local params = {}
	for _, param in ipairs(vmlinux.prototype(STRUCT, member)) do
		table.insert(params, param.struct and {t = KERNEL_POINTER, struct = param.struct} or {t = INT})
	end
	return params
end

---
-- Declares a scheduler.
-- @function bpf.scx.scheduler
-- @tparam table opts `name`, the scheduler's name, a C identifier cut to the bytes
--   `sched_ext_ops.name` holds; `init`, a callback of no arguments returning an `s32`, `0` where the
--   scheduler is to load; and the optional callbacks `select_cpu`, `enqueue` and `dispatch`, each a
--   function of the arguments its member's prototype names
-- @treturn table the declared `init` program
-- @raise `a program file declares one scheduler`, `a scheduler name is a C identifier, not '<name>'`,
--   `scx.scheduler takes a Lua function` where `init` or a named callback is not one, `the kernel's
--   sched_ext_ops has no callback '<name>'`, `<file>:<line>: scx.scheduler's file declares a device
--   program`, or `the kernel BTF has no struct 'sched_ext_ops'` on a kernel without sched_ext; the
--   compile raises `<file>:<line>: the scheduler's <member> takes no argument` for a callback given
--   more parameters than its member's prototype has
function scx.scheduler(opts)
	-- sched_ext enables one scheduler at a time, refusing another with EBUSY (scx_ops_enable)
	if #structops.declared() > 0 then
		error("a program file declares one scheduler", 2)
	end
	if type(opts.name) ~= "string" or not opts.name:match(IDENTIFIER) then
		error(string.format("a scheduler name is a C identifier, not '%s'", tostring(opts.name)), 2)
	end
	local ops = vmlinux.members(STRUCT)
	local field = ops.members.name
	local name = opts.name:sub(1, field.size - 1)
	local members = {{name = "name", offset = field.offset, bytes = name .. ("\0"):rep(field.size - #name)}}
	local first
	for _, callback in ipairs(CALLBACKS) do
		if callback == "init" or opts[callback] ~= nil then
			local member = ops.members[callback]
			if member == nil then
				error(("the kernel's %s has no callback '%s'"):format(STRUCT, callback), 2)
			end
			local params = parameters(callback)
			local program = {section = "struct_ops/" .. callback, default = PROCEED, error = STOP,
				actions = actions, params = params, arity = arity(callback, #params)}
			table.insert(members, {name = callback, offset = member.offset, program = program})
			local declared = programs.declare("scx.scheduler", opts[callback], program)
			first = first or declared
		end
	end
	structops.declare{name = name, struct = STRUCT, size = ops.size, members = members}
	return first
end

return scx

