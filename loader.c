/*
* SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
* SPDX-License-Identifier: MIT OR GPL-2.0-only
*/

/*
* luaebpf.loader: the libbpf half of `lunatik run`, a C module of the CLI's Lua. It opens a
* script's compiled program, pins the maps the program declares under the script's root, attaches
* every program to a device, a TC one at the place the run names on its hook's chain, and pins each
* link, which keeps the program attached once the command has exited, attaches the program a running
* script's link holds to another device, and reads back an entry of a pinned map. Every function
* answers nil and a message rather than raising, so the CLI decides what to undo.
*/

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <lua.h>
#include <lauxlib.h>

/* below 1.0 a failed call answers an error pointer by default, which every NULL check here misses */
#if LIBBPF_MAJOR_VERSION < 1
#error "luaebpf.loader needs libbpf 1.0"
#endif

#define LUALOADER_OBJECT	"luaebpf.loader"

/* the verifier's log of a rejected program, which the CLI prints as the error */
#define LUALOADER_LOGSIZE	(1 << 16)

/* bpffs refuses a dot in a name (bpf_lookup), and a map name is a C identifier, so a hyphen tells
 * a link's pin from a map's; a program's name holds no hyphen, so the first one ends it, and the
 * device's name follows it */
#define LUALOADER_LINK		"%s/%s-%s-link"

/* the section the compiler lays the line of each place a stop counts at in, whose map is pinned
 * beside the map of the counts under a name of a link's kind */
#define LUALOADER_PLACES	".data.luaebpf_errors"
#define LUALOADER_LINES		"%s/luaebpf_errors-lines"

#define LUALOADER_TCX		"tcx/"

/* the "tcx/" sections, and the tcx options of bpf_link_create, are libbpf 1.3.0 */
#define LUALOADER_HASTCX	(LIBBPF_MAJOR_VERSION > 1 || \
	(LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 3))

/* the flags a tcx attach names its place with, Linux 6.6's (include/uapi/linux/bpf.h), which a uapi
 * header older than the libbpf lacks */
#ifndef BPF_F_BEFORE
#define BPF_F_BEFORE		(1U << 3)
#define BPF_F_AFTER		(1U << 4)
#define BPF_F_LINK		(1U << 13)
#endif

/* BPF_MPROG_MAX @ include/linux/bpf_mprog.h, the programs a tcx chain holds */
#define LUALOADER_CHAIN		64

enum {LUALOADER_FIRST, LUALOADER_BEFORE, LUALOADER_AFTER};

static const char *const lualoader_places[] = {"first", "before", "after", NULL};

typedef struct lualoader_s {
	struct bpf_object *object;
	char log[LUALOADER_LOGSIZE];
} lualoader_t;

/* the root a run's links pin under, the device it attaches to, as named and as a pin spells it, its
 * index, the place the run names, or -1, and the root of the run it names it by */
typedef struct lualoader_run_s {
	const char *root;
	const char *device;
	const char *pin;
	int ifindex;
	int place;
	const char *other;
} lualoader_run_t;

static int lualoader_fail(lua_State *L, const char *format, ...)
{
	va_list args;

	lua_pushnil(L);
	va_start(args, format);
	lua_pushvfstring(L, format, args);
	va_end(args);
	return 2;
}

/* libbpf answers codes of its own above 4000, which strerror does not know */
static const char *lualoader_strerror(int err)
{
	static char message[128];

	libbpf_strerror(err, message, sizeof(message));
	return message;
}

static inline int lualoader_istcx(const struct bpf_program *program)
{
	return strncmp(bpf_program__section_name(program), LUALOADER_TCX, strlen(LUALOADER_TCX)) == 0;
}

/* the device, the place and the other run from the argument on, the device's name as a pin spells
 * it left on the stack, each dot a percent: bpffs refuses a dot, and a device's final name holds no
 * percent (__dev_alloc_name); 0, or 2 with nil and the message pushed */
static int lualoader_checkrun(lua_State *L, lualoader_run_t *run, int arg)
{
	run->device = luaL_checkstring(L, arg);
	run->place = lua_isnoneornil(L, arg + 1) ? -1 : luaL_checkoption(L, arg + 1, NULL, lualoader_places);
	if (run->place > LUALOADER_FIRST)
		run->other = luaL_checkstring(L, arg + 2);
	run->pin = luaL_gsub(L, run->device, ".", "%");
	if ((run->ifindex = (int)if_nametoindex(run->device)) == 0)
		return lualoader_fail(L, "couldn't find device %s", run->device);
	return 0;
}

#if LUALOADER_HASTCX
/* 0 names no link: bpf_link_alloc_id @ kernel/bpf/syscall.c gives ids from 1 */
static __u32 lualoader_linkid(int fd)
{
	struct bpf_link_info info;
	__u32 size = sizeof(info);

	memset(&info, 0, sizeof(info));
	return fd >= 0 && bpf_obj_get_info_by_fd(fd, &info, &size) == 0 ? info.id : 0;
}

/* a map's id may equal a link's */
static inline int lualoader_islink(const char *name)
{
	const char *suffix = strrchr(name, '-');

	return suffix != NULL && strcmp(suffix, "-link") == 0;
}

static inline int lualoader_further(int found, int index, int last)
{
	return found < 0 || (last ? index > found : index < found) ? index : found;
}

/* the index on the chain of the first, or the last, program below the id whose link is pinned under
 * the root; a root or a pin that cannot be read names none */
static int lualoader_find(const char *root, const __u32 *programs, const __u32 *links, __u32 count,
	__u32 below, int last)
{
	int found = -1;
	DIR *dir = opendir(root);
	struct dirent *entry;

	if (dir == NULL)
		return -1;
	while ((entry = readdir(dir)) != NULL) {
		char path[PATH_MAX];
		__u32 id, i;
		int fd;

		if (!lualoader_islink(entry->d_name))
			continue;
		snprintf(path, sizeof(path), "%s/%s", root, entry->d_name);
		fd = bpf_obj_get(path);
		id = lualoader_linkid(fd);
		if (fd >= 0)
			close(fd);
		for (i = 0; id != 0 && i < count; i++)
			if (links[i] == id && programs[i] < below)
				found = lualoader_further(found, (int)i, last);
	}
	closedir(dir);
	return found;
}

/* right after the last program of the run on the chain with an id below the program's, or before
 * its first: a run's ids rise in the order its file declares them, which it keeps on every device
 * whatever order they attach in */
static int lualoader_beside(const lualoader_run_t *run, const __u32 *programs, const __u32 *links, __u32 count,
	__u32 id, __u32 *flags)
{
	int found;

	if ((found = lualoader_find(run->root, programs, links, count, id, 1)) >= 0)
		*flags = BPF_F_AFTER;
	else if ((found = lualoader_find(run->root, programs, links, count, UINT_MAX, 0)) >= 0)
		*flags = BPF_F_BEFORE;
	return found;
}

/* beside the programs of its run on the chain, or with none of them there, the place the run names */
static int lualoader_place(lua_State *L, const lualoader_run_t *run, int program, enum bpf_attach_type type,
	const char *name, struct bpf_link_create_opts *opts)
{
	/* bpf_mprog_query @ kernel/bpf/mprog.c fills no link id where it has no program id to fill */
	__u32 programs[LUALOADER_CHAIN], links[LUALOADER_CHAIN];
	LIBBPF_OPTS(bpf_prog_query_opts, query, .prog_ids = programs, .link_ids = links,
		.count = LUALOADER_CHAIN);
	struct bpf_prog_info info;
	__u32 size = sizeof(info);
	int err, found;

	memset(&info, 0, sizeof(info));
	if ((err = bpf_obj_get_info_by_fd(program, &info, &size)) != 0 ||
		(err = bpf_prog_query_opts(run->ifindex, type, &query)) != 0)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(err));
	found = lualoader_beside(run, programs, links, query.count, info.id, &opts->flags);
	if (found < 0 && run->place > LUALOADER_FIRST) {
		int after = run->place == LUALOADER_AFTER;

		if ((found = lualoader_find(run->other, programs, links, query.count, UINT_MAX, after)) < 0)
			return lualoader_fail(L, "couldn't attach %s: %s has no program at %s's tcx %s", name,
				run->other, run->device, libbpf_bpf_attach_type_str(type) + strlen("tcx_"));
		opts->flags = after ? BPF_F_AFTER : BPF_F_BEFORE;
	}
	else if (found < 0 && run->place == LUALOADER_FIRST)
		opts->flags = BPF_F_BEFORE;
	/* the relative is a link, by its id (BPF_F_ID), which the kernel checks is on this chain */
	if (found >= 0) {
		opts->flags |= BPF_F_LINK;
		opts->tcx.relative_id = links[found];
	}
	return 0;
}
#endif

/* links the program to the run's device, a TC one at its place on its hook's chain, and pins the
 * link under the run's root, which keeps the program attached once the command has exited: 0, or 2
 * with nil and the message pushed */
static int lualoader_link(lua_State *L, const lualoader_run_t *run, int program, enum bpf_attach_type type,
	const char *name)
{
	const char *path = lua_pushfstring(L, LUALOADER_LINK, run->root, name, run->pin);
	LIBBPF_OPTS(bpf_link_create_opts, opts);
	int link, err;

	/* a device takes one XDP program, so there is no chain to take a place on */
	if (type == BPF_XDP && run->place >= 0)
		return lualoader_fail(L, "couldn't attach %s: an XDP program takes no place", name);
#if LUALOADER_HASTCX
	if (type != BPF_XDP && (err = lualoader_place(L, run, program, type, name, &opts)) != 0)
		return err;
#endif
	if ((link = bpf_link_create(program, run->ifindex, type, &opts)) < 0)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(link));
	err = bpf_obj_pin(link, path);
	close(link); /* its pin holds the link, or the close detaches it */
	if (err != 0)
		return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
	lua_pop(L, 1);
	return 0;
}

static int lualoader_open(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	lualoader_t *loader = lua_newuserdatauv(L, sizeof(lualoader_t), 0);
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = loader->log,
		.kernel_log_size = sizeof(loader->log));
	struct bpf_program *program;

	loader->object = NULL; /* the metatable arms __gc before the open answers */
	loader->log[0] = '\0';
	luaL_setmetatable(L, LUALOADER_OBJECT);
	loader->object = bpf_object__open_file(path, &opts);
	if (loader->object == NULL)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	/* below 1.3.0 libbpf reads no program type from the section, and the load fails with EINVAL */
	bpf_object__for_each_program(program, loader->object)
		if (!LUALOADER_HASTCX && lualoader_istcx(program))
			return lualoader_fail(L, "tcx needs libbpf 1.3.0");
	return 1;
}

static int lualoader_gc(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);

	bpf_object__close(loader->object);
	return 0;
}

static int lualoader_load(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	struct bpf_map *lines = bpf_object__find_map_by_name(loader->object, LUALOADER_PLACES);
	struct bpf_map *map;

	/* the emitter writes no pinning attribute, so pin_root_path would reach no map */
	bpf_object__for_each_map(map, loader->object) {
		const char *path;

		if (map == lines)
			path = lua_pushfstring(L, LUALOADER_LINES, root);
		/* .data, which no script opens, and whose dotted name bpffs refuses */
		else if (bpf_map__is_internal(map))
			continue;
		else
			path = lua_pushfstring(L, "%s/%s", root, bpf_map__name(map));
		if (bpf_map__set_pin_path(map, path) != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(errno));
		lua_pop(L, 1);
	}
	/* with a buffer and no log level, libbpf retries a failed load verbosely into the buffer */
	if (bpf_object__load(loader->object) != 0)
		return lualoader_fail(L, "%s", loader->log[0] != '\0' ? loader->log : lualoader_strerror(errno));
	lua_pushboolean(L, 1);
	return 1;
}

/*
* program:attach(root, device[, place[, other]]) attaches every program to the device and pins each
* link under the root as <program>-<device>-link, the device's dots spelled %, so a run that calls it
* once per device runs the same programs over one set of maps on each. An XDP program takes the
* device, and a TC one the tcx ingress or egress its section names, where the first program of the
* run at a hook takes the place named and each one after goes right after the one before it, in the
* order the file declares them. `place` is nil, which attaches last, "first", "before", before the
* first program the run whose root is `other` attached at that hook, or "after", after the last one.
* The kernel keeps the place while other programs attach after it or detach. A place for an XDP
* program, or at a hook where `other` attached none, is refused.
*/
static int lualoader_attach(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	lualoader_run_t run = {.root = luaL_checkstring(L, 2)};
	struct bpf_program *program;
	int err;

	if ((err = lualoader_checkrun(L, &run, 3)) != 0)
		return err;
	bpf_object__for_each_program(program, loader->object)
		if ((err = lualoader_link(L, &run, bpf_program__fd(program),
			bpf_program__expected_attach_type(program), bpf_program__name(program))) != 0)
			return err;
	lua_pushboolean(L, 1);
	return 1;
}

/*
* loader.attach(link, device[, place[, other]]) attaches the program the link pinned at the path
* holds to another device, in that link's hook, and pins the new link beside it, so the device runs
* a running script's program over its maps. A TC program goes right after the programs of the
* script there that its file declares before it, or before those it declares after, and with none
* of them there takes the place, as program:attach does.
*/
static int lualoader_relink(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	const char *entry = strrchr(path, '/');
	lualoader_run_t run = {0};
	struct bpf_link_info info;
	__u32 size = sizeof(info);
	const char *name;
	int link, err, program;

	luaL_argcheck(L, entry != NULL, 1, "not a pin's path");
	if ((err = lualoader_checkrun(L, &run, 2)) != 0)
		return err;
	run.root = lua_pushlstring(L, path, entry - path);
	if ((link = bpf_obj_get(path)) < 0)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	memset(&info, 0, sizeof(info));
	err = bpf_obj_get_info_by_fd(link, &info, &size);
	close(link);
	if (err != 0)
		return lualoader_fail(L, "couldn't read %s: %s", path, lualoader_strerror(err));
	name = lua_pushlstring(L, entry + 1, strcspn(entry + 1, "-")); /* a program's name holds no hyphen */
	if ((program = bpf_prog_get_fd_by_id(info.prog_id)) < 0)
		return lualoader_fail(L, "couldn't open the program of %s: %s", path, lualoader_strerror(errno));
	/* a tcx link's attach type sits where a netns link's does, and the host's uapi may predate tcx */
	err = lualoader_link(L, &run, program, info.type == BPF_LINK_TYPE_XDP ? BPF_XDP : info.netns.attach_type,
		name);
	close(program);
	if (err != 0)
		return err;
	lua_pushboolean(L, 1);
	return 1;
}

/* the release an unlinked pin leaves detaches from a work item (bpf_link_put), this in the call */
static int lualoader_detach(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	struct bpf_link *link = bpf_link__open(path);
	int err;

	if (link == NULL)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	err = bpf_link__detach(link);
	bpf_link__destroy(link);
	if (err != 0)
		return lualoader_fail(L, "couldn't detach %s: %s", path, lualoader_strerror(err));
	lua_pushboolean(L, 1);
	return 1;
}

static inline int lualoader_ispercpu(__u32 type)
{
	return type == BPF_MAP_TYPE_PERCPU_ARRAY || type == BPF_MAP_TYPE_PERCPU_HASH ||
		type == BPF_MAP_TYPE_LRU_PERCPU_HASH || type == BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE;
}

/* nil, the message and the error number, as io.open answers, which tells a path that pins nothing */
static int lualoader_failerrno(lua_State *L, const char *format, const char *path, int err)
{
	lualoader_fail(L, format, path, lualoader_strerror(err));
	lua_pushinteger(L, err);
	return 3;
}

/* the bytes of the entry at the index of the map, or a sequence of each possible CPU's */
static int lualoader_entry(lua_State *L, int map, const char *path, __u32 index)
{
	struct bpf_map_info info;
	__u32 size = sizeof(info);
	int ncpus = 1, percpu, cpu;
	size_t stride;
	char *value;

	memset(&info, 0, sizeof(info));
	if (bpf_obj_get_info_by_fd(map, &info, &size) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	percpu = lualoader_ispercpu(info.type);
	if (percpu && (ncpus = libbpf_num_possible_cpus()) < 0)
		return lualoader_failerrno(L, "couldn't count the CPUs of %s: %s", path, -ncpus);
	/* round_up(value_size, 8), as bpf_map_value_size @ kernel/bpf/syscall.c spaces the CPUs' values */
	stride = percpu ? (info.value_size + 7) & ~7U : info.value_size;
	value = lua_newuserdatauv(L, stride * ncpus, 0);
	if (bpf_map_lookup_elem(map, &index, value) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	if (!percpu) {
		lua_pushlstring(L, value, info.value_size);
		return 1;
	}
	lua_createtable(L, ncpus, 0);
	for (cpu = 0; cpu < ncpus; cpu++) {
		lua_pushlstring(L, value + stride * cpu, info.value_size);
		lua_rawseti(L, -2, cpu + 1);
	}
	return 1;
}

static int lualoader_lookup(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	__u32 index = (__u32)luaL_checkinteger(L, 2);
	int map = bpf_obj_get(path), ret;

	if (map < 0)
		return lualoader_failerrno(L, "couldn't open %s: %s", path, errno);
	ret = lualoader_entry(L, map, path, index);
	close(map);
	return ret;
}

static const luaL_Reg lualoader_mt[] = {
	{"load", lualoader_load},
	{"attach", lualoader_attach},
	{"__gc", lualoader_gc},
	{NULL, NULL}
};

static const luaL_Reg lualoader_lib[] = {
	{"open", lualoader_open},
	{"attach", lualoader_relink},
	{"detach", lualoader_detach},
	{"lookup", lualoader_lookup},
	{NULL, NULL}
};

int luaopen_luaebpf_loader(lua_State *L)
{
	luaL_newmetatable(L, LUALOADER_OBJECT);
	luaL_setfuncs(L, lualoader_mt, 0);
	lua_pushvalue(L, -1);
	lua_setfield(L, -2, "__index");
	lua_pop(L, 1);
	luaL_newlib(L, lualoader_lib);
	return 1;
}

