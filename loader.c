/*
* SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
* SPDX-License-Identifier: MIT OR GPL-2.0-only
*/

/*
* luaebpf.loader: the libbpf half of `lunatik run`, a C module of the CLI's Lua. It opens a
* script's compiled program, pins the maps the program declares under the script's root, attaches
* every program to a device, a TC one at the place the run names on its hook's chain, and pins each
* link, which keeps the program attached once the command has exited, and reads back an entry of a
* pinned map. Every function answers nil and a message rather than raising, so the CLI decides what
* to undo.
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
 * a link's pin from a map's */
#define LUALOADER_LINK		"%s/%s-link"

/* the section the compiler lays the line of each place a stop counts at in, whose map is pinned
 * beside the map of the counts under a name of a link's kind */
#define LUALOADER_PLACES	".data.luaebpf_errors"
#define LUALOADER_LINES		"%s/luaebpf_errors-lines"

#define LUALOADER_TCX		"tcx/"

/* bpf_program__attach_tcx, and the "tcx/" sections it attaches, are libbpf 1.3.0 */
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

/* the device a run attaches to, the place it names, or -1, the root of the run it names it by, and
 * the last program the run attached at each tcx hook, ingress and egress, which the next one there
 * goes after */
typedef struct lualoader_run_s {
	const char *device;
	int ifindex;
	int place;
	const char *other;
	const struct bpf_program *previous[2];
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

/* the index on the chain of the first, or the last, link pinned under the other run's root; a
 * root or a pin that cannot be read names none */
static int lualoader_find(const lualoader_run_t *run, const __u32 *links, __u32 count)
{
	int after = run->place == LUALOADER_AFTER, found = -1;
	DIR *dir = opendir(run->other);
	struct dirent *entry;

	if (dir == NULL)
		return -1;
	while ((entry = readdir(dir)) != NULL) {
		char path[PATH_MAX];
		__u32 id, i;
		int fd;

		if (!lualoader_islink(entry->d_name))
			continue;
		snprintf(path, sizeof(path), "%s/%s", run->other, entry->d_name);
		fd = bpf_obj_get(path);
		id = lualoader_linkid(fd);
		if (fd >= 0)
			close(fd);
		for (i = 0; id != 0 && i < count; i++)
			if (links[i] == id && (found < 0 || (after ? (int)i > found : (int)i < found)))
				found = (int)i;
	}
	closedir(dir);
	return found;
}

/* the link of the first, or the last, program the other run attached at the hook, on the chain the
 * query answers in the order it runs */
static int lualoader_relative(lua_State *L, const struct bpf_program *program, const char *hook,
	const lualoader_run_t *run, __u32 *relative)
{
	const char *name = bpf_program__name(program);
	/* bpf_mprog_query @ kernel/bpf/mprog.c fills no link id where it has no program id to fill */
	__u32 programs[LUALOADER_CHAIN], links[LUALOADER_CHAIN];
	LIBBPF_OPTS(bpf_prog_query_opts, query, .prog_ids = programs, .link_ids = links,
		.count = LUALOADER_CHAIN);
	int err = bpf_prog_query_opts(run->ifindex, bpf_program__expected_attach_type(program), &query);
	int found;

	if (err != 0)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(err));
	if ((found = lualoader_find(run, links, query.count)) < 0)
		return lualoader_fail(L, "couldn't attach %s: %s has no program at %s's tcx %s", name,
			run->other, run->device, hook);
	*relative = links[found];
	return 0;
}

/* the first program of the run at a hook takes the place the run names, the last where it names
 * none, and each one after goes right after the one before it */
static int lualoader_attachtcx(lua_State *L, const struct bpf_program *program, lualoader_run_t *run,
	struct bpf_link **link)
{
	const char *name = bpf_program__name(program);
	const char *hook = bpf_program__section_name(program) + strlen(LUALOADER_TCX);
	const struct bpf_program **previous = &run->previous[strcmp(hook, "egress") == 0];
	LIBBPF_OPTS(bpf_tcx_opts, opts);
	int err;

	/* the program names its place: a chain holds it once (bpf_mprog_exists @ include/linux/bpf_mprog.h) */
	if (*previous != NULL) {
		opts.flags = BPF_F_AFTER;
		opts.relative_fd = bpf_program__fd(*previous);
	}
	else if (run->place == LUALOADER_FIRST)
		opts.flags = BPF_F_BEFORE;
	else if (run->place >= 0) {
		opts.flags = BPF_F_LINK | (run->place == LUALOADER_AFTER ? BPF_F_AFTER : BPF_F_BEFORE);
		if ((err = lualoader_relative(L, program, hook, run, &opts.relative_id)) != 0)
			return err;
	}
	if ((*link = bpf_program__attach_tcx(program, run->ifindex, &opts)) == NULL)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(errno));
	*previous = program;
	return 0;
}
#endif

/* 0 and the link, or the nil and the message lualoader_fail pushed */
static int lualoader_attachprogram(lua_State *L, const struct bpf_program *program, lualoader_run_t *run,
	struct bpf_link **link)
{
	const char *name = bpf_program__name(program);

#if LUALOADER_HASTCX
	if (lualoader_istcx(program))
		return lualoader_attachtcx(L, program, run, link);
#endif
	/* a device takes one XDP program, so there is no chain to take a place on */
	if (run->place >= 0)
		return lualoader_fail(L, "couldn't attach %s: an XDP program takes no place", name);
	if ((*link = bpf_program__attach_xdp(program, run->ifindex)) == NULL)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(errno));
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
* link under the root. An XDP program takes the device, and a TC one the tcx ingress or egress its
* section names, where the first program of the run at a hook takes the place named and each one
* after goes right after the one before it, in the order the file declares them. `place` is nil,
* which attaches last, "first", "before", before the first program the run whose root is `other`
* attached at that hook, or "after", after the last one. The kernel keeps the place while other
* programs attach after it or detach. A place for an XDP program, or at a hook where `other`
* attached none, is refused.
*/
static int lualoader_attach(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	lualoader_run_t run = {.device = luaL_checkstring(L, 3), .place = -1};
	struct bpf_program *program;

	if (!lua_isnoneornil(L, 4))
		run.place = luaL_checkoption(L, 4, NULL, lualoader_places);
	if (run.place > LUALOADER_FIRST)
		run.other = luaL_checkstring(L, 5);
	if ((run.ifindex = (int)if_nametoindex(run.device)) == 0)
		return lualoader_fail(L, "couldn't find device %s", run.device);
	bpf_object__for_each_program(program, loader->object) {
		const char *path = lua_pushfstring(L, LUALOADER_LINK, root, bpf_program__name(program));
		struct bpf_link *link = NULL;
		int err = lualoader_attachprogram(L, program, &run, &link);

		if (err != 0)
			return err;
		err = bpf_link__pin(link, path);
		bpf_link__destroy(link); /* closes the link: its pin holds it, or the close detaches it */
		if (err != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
		lua_pop(L, 1);
	}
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

