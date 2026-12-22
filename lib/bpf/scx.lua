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
-- This first slice takes `name`, the scheduler's name, and `init`, a callback of no arguments that
-- returns `0`, or no value, to let the scheduler load; where Lua would raise, and where it computes a
-- value no `s32` holds, `init` stops and returns `-1`, and sched_ext disables the scheduler. A boolean
-- is refused, "the verdict may be a boolean here; return an action". The scheduler loads on a kernel
-- built with `CONFIG_SCHED_CLASS_EXT` (6.12 and later).
-- @module bpf.scx
-- @usage
-- local scx = require("bpf.scx")
--
-- return scx.scheduler{
--     name = "minimal",
--     init = function() return 0 end,
-- }

local programs  = require("luaebpf.programs")
local proto     = require("luaebpf.proto")
local structops = require("luaebpf.structops")
local vmlinux   = require("bpf.vmlinux")
local intmax    = proto.script("linux.limits").int.MAX

-- the ops struct the kernel registers; its members' offsets and whole size shift between releases,
-- so the compiler reads them from the target kernel's BTF rather than carrying one release's numbers
local STRUCT <const> = "sched_ext_ops"
-- what a callback returns where Lua would raise, as luascx returns for a kernel callback that raised;
-- sched_ext disables a scheduler whose init returns it (scx_ops_enable)
local STOP <const> = -1
-- what init returns where its function returns no value, which lets the scheduler load
local PROCEED <const> = 0
-- the name is the object's symbol, which BTF holds to a C identifier, and the bytes sched_ext copies
-- through bpf_obj_name_cpy, which refuses any byte but a letter, a digit, '_' and '.'
local IDENTIFIER <const> = "^[%a_][%w_]*$"

-- a wider integer would reach the kernel cut to its low 32 bits, 1 << 32 as the 0 that loads
local actions = programs.actions({-intmax - 1, intmax}, "an s32")

local scx = {}

---
-- Declares a scheduler.
-- @function bpf.scx.scheduler
-- @tparam table opts `name`, the scheduler's name, a C identifier cut to the bytes
--   `sched_ext_ops.name` holds, and `init`, a callback of no arguments returning an `s32`, `0` where
--   the scheduler is to load
-- @treturn table the declared `init` program
-- @raise `scx.scheduler takes a Lua function`, `a program file declares one scheduler`, `a scheduler
--   name is a C identifier, not '<name>'`, or
--   `<file>:<line>: a scheduler callback takes no argument yet`, or `the kernel BTF has no struct
--   'sched_ext_ops'` on a kernel without sched_ext
function scx.scheduler(opts)
	-- sched_ext enables one scheduler at a time, refusing another with EBUSY (scx_ops_enable)
	if #structops.declared() > 0 then
		error("a program file declares one scheduler", 2)
	end
	if type(opts.name) ~= "string" or not opts.name:match(IDENTIFIER) then
		error(("a scheduler name is a C identifier, not '%s'"):format(tostring(opts.name)), 2)
	end
	local ops = vmlinux.members(STRUCT)
	local init = assert(ops.members.init, "the kernel's sched_ext_ops has no init member")
	local field = assert(ops.members.name, "the kernel's sched_ext_ops has no name member")
	local program = programs.declare("scx.scheduler", opts.init, {section = "struct_ops/init",
		default = PROCEED, error = STOP, actions = actions})
	local name = opts.name:sub(1, field.size - 1)
	structops.declare{name = name, struct = STRUCT, size = ops.size, members = {
		{name = "init", offset = init.offset, program = program},
		{name = "name", offset = field.offset, bytes = name .. ("\0"):rep(field.size - #name)},
	}}
	return program
end

return scx

