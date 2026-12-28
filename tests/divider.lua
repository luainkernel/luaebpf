--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- The module strip.bpf.lua requires for the strip case (see strip.sh).

local SHARE <const> = 100

local divider = {}

function divider.share(parts)
	return SHARE // parts
end

return divider

