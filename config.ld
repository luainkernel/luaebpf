-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only

-- LDoc configuration of luaebpf's site, which takes the style of crater; `ldoc .` writes it to site/
project = 'luaebpf'
description = 'Lua compiled to eBPF for Lunatik.'
title = 'luaebpf API Documentation'
sort_modules = true
file = {
	'./src/codec.lua',
	'./src/init.lua',
	'./src/emit',
	'./lib/bpf/map.lua',
	'./lib/bpf/scx.lua',
	'./lib/bpf/tc.lua',
	'./lib/bpf/vmlinux.lua',
	'./lib/bpf/xdp.lua',
	'./lib/linux.lua',
	'./lib/lunatik.lua',
	'./src/links.lua',
	'./src/refusal.lua',
}
dir = 'site'
-- discount renders tables, which the built-in markdown leaves as text
format = 'discount'
-- LDoc writes a backticked name out as <code> before discount runs, so SmartyPants reaches inside it
local unsmart = {ndash = '--', mdash = '---', hellip = '...'}
postprocess_html = function(html)
	return (html:gsub('<code>(.-)</code>', function(code)
		return '<code>' .. code:gsub('&(%a+);', unsmart) .. '</code>'
	end))
end
style = './crater/doc/style'
template = './crater/doc/style'
-- the template renders README.md as the home page and the other topics as the guide
topics = {
	'README.md',
	'./doc/guide/08-luaebpf.md',
	'./doc/guide/09-luaebpf-by-example.md',
}
use_markdown_titles = true
manual_url 'https://www.lua.org/manual/5.5/manual.html'
boilerplate = true
merge = true
sort = true

-- what the site's template reads of this project
vars = {
	github = 'https://github.com/luainkernel/luaebpf',
	headline = {'XDP and TC programs', 'written in Lua'},
	donate = 'https://luainkernel.github.io/lunatik/index.html#support',
	areas = {
		{'compiler', 'Compiler', 'Compiling a program file into a BPF object, and running it on devices.',
			{'^luaebpf$', '^luaebpf%.links$'},
			'M8 6l-6 6 6 6M16 6l6 6-6 6'},
		{'internals', 'Compiler internals', 'The modules the compiler lowers a program with, for whoever extends it.',
			{'^luaebpf%.codec$', '^luaebpf%.emit', '^luaebpf%.refusal$'},
			'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3'},
		{'declarations', 'Program file', 'The modules a program file\'s body requires to declare what the object carries.',
			{},
			'M4 4h16v16H4zM8 9h8M8 13h8M8 17h5'},
	},
}
