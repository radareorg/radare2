/* radare - LGPL - Copyright 2020-2025 - pancake */

#include <rvc.h>
#include <r_core_priv.h>

R_API RProject *r_project_new(void) {
	return R_NEW0 (RProject);
}

R_API bool r_project_rename(RProject *p, const char *newname) {
	R_RETURN_VAL_IF_FAIL (p && newname, false);
	if (!r_project_is_loaded (p)) {
		return false;
	}
	char *new_prjdir = r_file_new (p->path, "..", newname, NULL);
	char *new_name = strdup (newname);
	if (new_name && new_prjdir) {
		free (p->path);
		free (p->name);
		p->path = new_prjdir;
		p->name = new_name;
		r_project_vc_close (p, true);
		return true;
	}
	free (new_prjdir);
	free (new_name);
	return false;
}

R_API bool r_project_is_git(RProject *p) {
	R_RETURN_VAL_IF_FAIL (p, false);
	char *f = r_str_newf ("%s"R_SYS_DIR".git", p->path);
	bool ig = r_file_is_directory (f);
	free (f);
	return ig;
}

R_API void r_project_close(RProject *p) {
	if (p) {
		// close the current project
		R_FREE (p->name);
		R_FREE (p->path);
		r_project_vc_close (p, true);
	}
}

R_API bool r_project_open(RProject *p, const char *name, const char *path) {
	R_RETURN_VAL_IF_FAIL (p && !R_STR_ISEMPTY (name), false);
	if (r_project_is_loaded (p)) {
		if (!strcmp (name, p->name)) {
			return true;
		}
		return false;
	}
	p->name = strdup (name);
	if (path) {
		p->path = strdup (path);
	}
	return true;
}

R_API void r_project_free(RProject *p) {
	if (R_LIKELY (p)) {
		free (p->name);
		free (p->path);
		free (p);
	}
}

R_API bool r_project_is_loaded(RProject *p) {
	R_RETURN_VAL_IF_FAIL (p, false);
	return R_STR_ISNOTEMPTY (p->name);
}

R_IPI void r_project_vc_close(RProject *p, bool save) {
	if (p->rvc) {
		rvc_close (p->rvc, save);
		p->rvc = NULL;
	}
}

R_IPI void r_project_vc_commit(RProject *p, char *path, const char *message, const char *author) {
	// Version control is secondary: never discard an already saved project.
	if (!p->rvc) {
		p->rvc = rvc_open (path, RVC_TYPE_GIT);
	}
	if (!p->rvc) {
		R_LOG_WARN ("Cannot initialize the version control repository, project saved without versioning");
		return;
	}
	RList *paths = r_list_new ();
	if (paths && r_list_append (paths, path)) {
		if (rvc_commit (p->rvc, message, author, paths)) {
			rvc_save (p->rvc);
		} else {
			R_LOG_WARN ("Nothing to commit or version control commit failed, project saved anyway");
		}
	}
	r_list_free (paths);
}


R_IPI bool r_project_save_mkdir(const char *path) {
	return r_sandbox_project_mkdir (path);
}

R_IPI bool r_project_save_dump(const char *path, const ut8 *buf, st64 len) {
	return r_sandbox_project_dump (path, buf, len);
}
