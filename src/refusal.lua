--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- How the calls that run, stop, link and pin a compiled program, and read its errors, refuse: inside
-- them a refusal is raised, and the public call answers nil and its message.
-- @module luaebpf.refusal

local loader = require("luaebpf.loader")
local proto  = require("luaebpf.proto")

local refusal = {}

-- the verb a refusal of each method takes in its message
local verbs = {
	adopt = "adopt",
	detach = "detach",
	info = "read",
	lookup = "read",
	pin = "pin",
	program = "open",
	update = "update",
}

local function answered(ok, ...)
	if ok then
		return ...
	end
	return nil, ...
end

---
-- Calls a function and catches what it raises.
-- @function luaebpf.refusal.catch
-- @tparam function inner the function
-- @param ... its arguments
-- @return what `inner` answers, or nil and what it raised
function refusal.catch(inner, ...)
	return answered(pcall(inner, ...))
end

---
-- Takes the answer of a call that refuses with nil and a message.
-- @function luaebpf.refusal.check
-- @param answer the call's first value
-- @tparam[opt] string message its second
-- @return `answer`
-- @raise `message`, as it is, where `answer` is nil or false
function refusal.check(answer, message)
	if not answer then
		error(message, 0)
	end
	return answer
end

---
-- The message of a method of a link or a map that refused.
-- @function luaebpf.refusal.word
-- @tparam string pin the pin of the link or the map
-- @tparam string method the method's name
-- @tparam string reason what the method answered after nil
-- @treturn string `couldn't <verb> <pin>: <reason>`
function refusal.word(pin, method, reason)
	return string.format("couldn't %s %s: %s", verbs[method], pin, reason)
end

---
-- Calls a method of a link or a map, or of an object that takes a map from its pin.
-- @function luaebpf.refusal.ask
-- @param object the link, the map or the object
-- @tparam string pin the pin the message names
-- @tparam string method the method's name
-- @param ... its arguments
-- @return what the method answers
-- @raise `couldn't <verb> <pin>: <reason>` where the method refuses
function refusal.ask(object, pin, method, ...)
	local answer, reason = object[method](object, ...)
	if answer == nil then
		error(refusal.word(pin, method, reason), 0)
	end
	return answer
end

---
-- Opens a pinned map, one that is not there told from one that cannot be opened.
-- @function luaebpf.refusal.openmap
-- @tparam string path the map's pin
-- @treturn map|nil the map, or nil where the path pins nothing
-- @raise the loader's message where the path cannot be opened
function refusal.openmap(path)
	local map, message, errno = loader.openmap(path)
	-- read here, not as this module loads: a compile loads it too, and reads no errno
	if map == nil and errno == proto.script("linux.errno").ENOENT then
		return nil
	end
	return refusal.check(map, message)
end

return refusal

