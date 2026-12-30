EXTERNAL_PLUGINS=

PONIS=deps.mk r2plugins.h p/meson.build static.cfg

all: $(PONIS)

-include config.mk

p/meson.build:
	:> p/meson.build
	for a in $(EXTERNAL_PLUGINS) ; do \
		if [ "$$a" = "r2ghidra" ]; then \
			echo "if get_option('use_sys_sdb')" >> p/meson.build; \
			echo "  xps_sdb_dep = dependency('sdb')" >> p/meson.build; \
			echo "  xps_sdb_inc = xps_sdb_dep.get_variable(pkgconfig: 'includedir')" >> p/meson.build; \
			echo "else" >> p/meson.build; \
			echo "  xps_sdb_inc = join_paths(meson.project_source_root(), 'subprojects/sdb/include')" >> p/meson.build; \
			echo "endif" >> p/meson.build; \
			echo "add_languages('cpp', native: false)" >> p/meson.build; \
			echo "add_project_arguments('-I' + xps_sdb_inc, language: ['c', 'cpp'])" >> p/meson.build; \
			echo "xps_cc = meson.get_compiler('c')" >> p/meson.build; \
			echo "if xps_cc.has_header('unistd.h')" >> p/meson.build; \
			echo "  add_project_arguments('-DHAVE_UNISTD_H', language: 'c')" >> p/meson.build; \
			echo "endif" >> p/meson.build; \
		fi; \
		echo "subdir('$$a/r2plugin')" >> p/meson.build; \
	done

static.cfg:
	:> static.cfg
	for a in $(EXTERNAL_PLUGINS) ; do cat p/$$a/r2plugin/static.cfg >> static.cfg ; done

deps.mk:
	:> deps.mk
	for a in $(EXTERNAL_PLUGINS) ; do echo "include p/$$a/r2plugin/deps.mk" >> deps.mk ; done

r2plugins.h:
	:> r2plugins.h
	for a in $(EXTERNAL_PLUGINS) ; do \
		T=`cat p/$$a/r2plugin/static.cfg | cut -d . -f 1` ; \
		echo "// includes for $$a" >> r2plugins.h ; \
		for b in $$T ; do \
			echo "// $b" >> r2plugins.h ; \
			echo "#include \"p/$$a/r2plugin/$$b/deps.h\"" >> r2plugins.h ; \
		done ; \
	done

clean:
	rm -f $(PONIS)

.PHONY: $(PONIS) clean all
