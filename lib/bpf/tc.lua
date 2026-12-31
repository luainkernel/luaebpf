--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Declares a TC program in a program file.
--
-- The body of a program file runs on the host under `luaebpf`; the function it hands to
-- `program` is compiled to eBPF and runs in the kernel on each packet the device receives, or
-- sends. It takes one argument, the context, and returns a verdict, a value of `linux.tc.action`,
-- as a kernel script's tc callback does: `OK`, `SHOT` and `REDIRECT` act, and the rest decides
-- nothing. Where it computes a verdict that is no action, and where Lua would raise, at a read past
-- the packet or a division by 0, the program stops and returns the error verdict its constructor
-- names, where it names none `TC_ACT_SHOT`, which drops the
-- packet, since TC has no verdict for a program error, and logs the error Lua raises there,
-- `<file>:<line>: <reason>`, to the kernel's trace ring through `bpf_trace_printk`, ten lines every
-- five seconds at most, and counts every stop at that line, which `luaebpf --errors` reports;
-- where it returns no value, it returns the default verdict its constructor names. A verdict the
-- compiler holds that is no action, and a boolean, are refused, "the verdict 9 is not a TC action"
-- and "the verdict may be a boolean here; return an action".
--
-- The program's argument is spelled as the kernel's `skb` object: `#skb` is the packet's length,
-- `skb:ifindex()` its device's index, `skb:hash()` its flow hash, `skb:mark()` its mark and
-- `skb:priority()` its priority, which `skb:mark(v)` and `skb:priority(v)` set to a value from 0
-- up to `U32_MAX`, returning it. A value outside them is refused where the compiler holds it, and
-- stops the program where the program computes it. `skb:vlan()` is the ID, from 0 to 4095, of the VLAN
-- tag the skb carries, or nil where it carries none, and the program tests it before it reads it. At
-- ingress that is the frame's first tag, which the kernel or the device took out of the bytes
-- `skb:data()` reads, where a second tag stays; at egress it is the tag a VLAN device left in the skb
-- for the device to insert.
--
-- `skb:vlan(nil)` takes that tag out, and a second tag in the bytes takes its place, so that
-- `skb:vlan()` and `skb:data()` then read the frame as it stands; where the skb carries none and the
-- frame's EtherType is a tag's, it takes out the tag in the bytes. It answers true where the kernel
-- took the step, a frame with no tag included, and false where the kernel refused it, after which the
-- program goes on; a refused step may already have taken the first tag. Any argument but nil is
-- refused, "'vlan' takes nil alone: writing it is not compiled yet", since no tag is written.
--
-- Any other method is refused, `skb:connmark()` among them.
-- `skb.data`/`skb.data_end` are the packet's bounds rather than numbers, and
-- `skb:data()` is the whole packet from `skb->data`, `#skb` bytes long, read as `ctx:packet()` is
-- in `bpf.xdp` whether the skb is linear or not; a layer is refused.
--
-- A call into a kernel Lua runtime `lunatik.runtime` names, `r:run(a, b)`, lowers to
-- `bpf_luatc_run`: it answers the verdict the callback `tc.attach` registered returns, or nil, and
-- the program tests the answer before it reads it. The kernel loads a program that calls it, or that
-- may stop, only under a license it counts as GPL-compatible.
-- @module bpf.tc
-- @usage
-- local tc     = require("bpf.tc")
-- local action = require("linux.tc").action
--
-- return tc.program(function(skb)
--     if #skb > 1500 then
--         skb:priority(1)
--     end
--     return action.OK
-- end, {egress = true, default = action.OK})

local programs = require("luaebpf.programs")
local proto    = require("luaebpf.proto")
local action   = proto.script("linux.tc").action
local func     = proto.script("linux.bpf").func
local limits   = proto.script("linux.limits")

-- libbpf reads the program type and its attach point back from the ELF section name
-- (tools/lib/bpf/libbpf.c)
local INGRESS <const> = "tcx/ingress"
local EGRESS  <const> = "tcx/egress"

-- what lib/luatc.c registers for a TC program, which libbpf resolves in the module's BTF
local KFUNC <const> = "bpf_luatc_run"

-- the ID's bits of a TCI, IEEE 802.1Q's tag control information, under its priority and its DEI
local VID <const> = 0x0fff

-- the verdicts the kernel's tc callback is held to, luakfunc_action's range in lib/luatc.c
local actions = programs.actions(action, "a TC action")

-- what a program reaches on its context, spelled as the kernel's skb object spells it
-- (lib/luaskb.c): '#' reads len and each method the field of its name, but data, which gives the
-- packet, and vlan, which reads the ID out of the tag's TCI where the skb has a tag, as
-- skb_vlan_tag_get_id does, and, called with nil, takes the tag out with the helper `clear` names,
-- which luaskb's vlan does not. A method is of the kind luaebpf.emit.context lowers it by, and one the
-- kernel lets a program write is a readwrite. tc_cls_act_is_valid_access allows a write only to mark,
-- tc_index, priority, tc_classid, cb[0..4], tstamp and queue_mapping, and a write is four bytes
-- wide (net/core/filter.c); that set is kernel policy rather than layout, so BTF cannot supply it.
-- skb:data(layer) starts where the header its layer names does, which no compiled read reaches
-- yet, so the packet proxy is the view from skb->data and refuses a layer. In a tc callback
-- skb:data() reads an skb that is not linear whole, from a copy skb_copy_bits makes of it, and
-- bpf_skb_load_bytes is skb_header_pointer over the context up to an offset of INT_MAX
-- (net/core/filter.c), which reads the same bytes, so the packet proxy reads with it.
local context = {
	struct = "__sk_buff",
	length = "len",
	methods = {
		ifindex = {kind = "read", member = "ifindex"},
		hash = {kind = "read", member = "hash"},
		mark = {kind = "readwrite", member = "mark"},
		priority = {kind = "readwrite", member = "priority"},
		vlan = {kind = "optional", present = "vlan_present", member = "vlan_tci", mask = VID, clear = "skb_vlan_pop"},
		data = {kind = "packet", layered = true},
	},
	packet = {kind = "copied", loadbytes = func.skb_load_bytes, copymax = limits.int.MAX,
		base = "data", limit = "data_end"},
}

local tc = {}

---
-- Declares `fn` as a TC program.
-- @function bpf.tc.program
-- @tparam function fn the program; it takes the context and returns a verdict.
-- @tparam table opts `egress`, which attaches the program on the way out rather than in,
--   `default`, required, the verdict the program returns where its function returns no value, an
--   action, `error`, the verdict it returns where it stops, an action, `TC_ACT_SHOT` where it names
--   none, `name`, what the program is called in the object, cut to the fifteen characters
--   `BPF_OBJ_NAME_LEN` leaves and made unique against the names already taken, and `license`, a
--   string, the license the object declares for every program of the file, `Dual MIT/GPL` where it
--   names none.
-- @treturn table the declared program
-- @raise `tc.program takes a Lua function`, or `<file>:<line>: tc.program's default verdict is not
--   a TC action`, which a missing `default` raises too, and its error verdict alike, or
--   `<file>:<line>: tc.program's license is not a string` or `'<license>' is not '<before>', the
--   license of the programs before it`, the line where `fn` is defined
function tc.program(fn, opts)
	opts = opts or {}
	return programs.declare("tc.program", fn, {section = opts.egress and EGRESS or INGRESS,
		default = opts.default, error = opts.error == nil and action.SHOT or opts.error, name = opts.name,
		license = opts.license, context = context, kfunc = KFUNC, actions = actions})
end

return tc

