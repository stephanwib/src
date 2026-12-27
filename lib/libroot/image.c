//------------------------------------------------------------------------------
//	Copyright (c) 2004-2024, Bill Hayden
//
//	Permission is hereby granted, free of charge, to any person obtaining a
//	copy of this software and associated documentation files (the "Software"),
//	to deal in the Software without restriction, including without limitation
//	the rights to use, copy, modify, merge, publish, distribute, sublicense,
//	and/or sell copies of the Software, and to permit persons to whom the
//	Software is furnished to do so, subject to the following conditions:
//
//	The above copyright notice and this permission notice shall be included in
//	all copies or substantial portions of the Software.
//
//	THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//	IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//	FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//	AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//	LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
//	FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
//	DEALINGS IN THE SOFTWARE.
//
//	File Name:		image.cpp
//	Authors:		Bill Hayden (hayden@haydentech.com)
//------------------------------------------------------------------------------

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <spawn.h>
#include <errno.h>
#include <elf.h>
#include <link.h>
#include <sys/statvfs.h>
#include <sys/cdefs.h>
#include "Errors.h"

#include "image.h"
#include <dlfcn.h>


extern char **environ;

struct image_info_context {
    int32 wanted;
    int32 current;
    image_info *result;
};

thread_id
load_image(int32 argc, const char **argv, const char **envp)
{
    pid_t pid;
    int error;

    if (argc <= 0 || argv == NULL || argv[0] == NULL)
        return B_BAD_VALUE;

    error = posix_spawnp(&pid, argv[0], NULL, NULL,
        __UNCONST(argv), environ);

    if (error != 0) {
        errno = error;
        return B_ERROR;
    }

    return (thread_id)pid;
}

/*

thread_id 
load_image(int32 argc, const char **argv, const char **envp) {

    pid_t pid;

    if ((pid = fork()) < 0) {
        return B_ERROR;
    }
    else if (pid > 0) {
        return (thread_id)pid;
    }
    else {
     
		execvpe(argv[0], __UNCONST(argv), __UNCONST(envp));

        perror("execvpe failed");
        return B_ERROR;
    }

    return B_ERROR; 
}

*/


image_id
load_add_on(const char* path)
{
	void* hdll = dlopen(path, RTLD_LAZY);

	if (!hdll)
		printf("load_add_on(): dlopen('%s', RTLD_LAZY) failed: %s\n", path, dlerror());

	return hdll;
}


status_t
unload_add_on(image_id imageID)
{
	void* hdll = (void*)imageID;
	return dlclose(hdll) ? B_ERROR : B_OK;
}


status_t
get_image_symbol(image_id imid, const char* name, int32 sclass, void** pptr)
{
	void* hdll = (void*)imid;
	const char* err = NULL;

	*pptr = dlsym(hdll, name);
	err = dlerror();
	if (err)
	{
		printf("get_image_symbol(): dlsym('%s') failed: %s\n", name, err);
		return B_BAD_IMAGE_ID;
	}

	return B_OK;
}



status_t
_get_image_info(image_id image, image_info *info, size_t size)
{
	printf("_get_image_info() called, id: %p\n", image);

	if (!info || size != sizeof(image_info))
		return B_BAD_VALUE;

	if (!image)
		return B_BAD_IMAGE_ID;

	Dl_info dl_info;
	if (dladdr(image, &dl_info) == 0)
		return B_BAD_IMAGE_ID;

	void* text_start = dl_info.dli_fbase;
	void* text_end = NULL;
	void* data_start = text_start;
	void* data_end = NULL;
	char image_path[512] = {0};
	if (dl_info.dli_fname)
		strncpy(image_path, dl_info.dli_fname, sizeof(image_path) - 1);

	// Fill in the image_info structure with best-effort data 
	info->id = image;
	info->type = B_LIBRARY_IMAGE;
	info->sequence = 0;
	info->init_order = 0;
	info->init_routine = NULL;
	info->term_routine = NULL;
	info->device = 0;
	info->node = 0;

	if (image_path[0] != '\0') {
		strncpy(info->name, image_path, MAXPATHLEN - 1);
		info->name[MAXPATHLEN - 1] = '\0';
	} else {
		info->name[0] = '\0';
	}

	info->text = text_start;
	info->data = data_start;
	info->text_size = text_end ? (int32)((char*)text_end - (char*)text_start) : 0;
	info->data_size = data_end ? (int32)((char*)data_end - (char*)data_start) : 0;

	return B_OK;
}


/*

static int
_image_info_callback(struct dl_phdr_info *phdrInfo, size_t size,
    void *cookie)
{
    struct image_info_context *context =
        (struct image_info_context *)cookie;

    Elf_Addr textStart = 0;
    Elf_Addr textEnd = 0;
    Elf_Addr dataStart = 0;
    Elf_Addr dataEnd = 0;
    int i;

    if (context->current++ != context->wanted)
        return 0;

    image_info *info = context->result;
    memset(info, 0, sizeof(*info));

    info->id = context->wanted + 1;
    info->type = (context->wanted == 0)
        ? B_APP_IMAGE : B_LIBRARY_IMAGE;

    const char *name = phdrInfo->dlpi_name;


    if (name != NULL && name[0] != '\0')
        strlcpy(info->name, name, sizeof(info->name));

    for (i = 0; i < phdrInfo->dlpi_phnum; i++) {
        const Elf_Phdr *phdr = &phdrInfo->dlpi_phdr[i];
        Elf_Addr start;
        Elf_Addr end;

        if (phdr->p_type != PT_LOAD || phdr->p_memsz == 0)
            continue;

        start = phdrInfo->dlpi_addr + phdr->p_vaddr;
        end = start + phdr->p_memsz;

        if (end < start)
            continue; 

        if (phdr->p_flags & PF_X) {
            if (textStart == 0 || start < textStart)
                textStart = start;
            if (end > textEnd)
                textEnd = end;
        } else {
            if (dataStart == 0 || start < dataStart)
                dataStart = start;
            if (end > dataEnd)
                dataEnd = end;
        }
    }

    info->text = (void *)textStart;
    info->text_size = (textEnd > textStart)
        ? (size_t)(textEnd - textStart) : 0;

    info->data = (void *)dataStart;
    info->data_size = (dataEnd > dataStart)
        ? (size_t)(dataEnd - dataStart) : 0;

    return 1; 
}

*/

/*
status_t
_get_next_image_info(team_id team, int32 *cookie,
    image_info *info, size_t size)
{
    struct image_info_context context;
    int result;

    if (info == NULL || cookie == NULL || size < sizeof(image_info))
        return B_BAD_VALUE;

    if (team != B_CURRENT_TEAM && team != getpid())
        return B_BAD_VALUE;

    if (*cookie < 0)
        return B_BAD_VALUE;

    context.wanted = *cookie;
    context.current = 0;
    context.result = info;

    result = dl_iterate_phdr(_image_info_callback, &context);

    if (result == 0)
        return B_ERROR;  // no image at this cookie 

    (*cookie)++;
    return B_OK;
}

*/

status_t
_get_next_image_info(team_id team, int32 *cookie, image_info *info, size_t size)
{
	// Cosmoe-specific implementation
	// Only supports 1 image
	
    struct statvfs vfs;
	char buffer[64];

	snprintf(buffer, 64, "/proc/%d/exe", (team == B_CURRENT_TEAM) ? getpid() : team);

    if (statvfs("/proc", &vfs) != 0) {
        fprintf(stderr, "_get_next_image_info: cannot statvfs(/proc): %s\n",
                strerror(errno));
        return B_ERROR;
    }

	if (strcmp(vfs.f_fstypename, "procfs") != 0) {
        fprintf(stderr, "_get_next_image_info: /proc is not a procfs mount (found: %s)\n",
                vfs.f_fstypename);
        return B_ERROR;
    }

	if (cookie && (*cookie == 0))
	{
		*cookie += 1;
		info->type = B_APP_IMAGE;
		info->id = NULL;	// Cosmoe returns some info, but doesn't actually dlopen the image
		ssize_t len = readlink(buffer, info->name, MAXPATHLEN - 1);

		if (len != -1)
		{
			info->name[len] = '\0';
			return B_OK;
		}
	}

	// TODO: pull additional images from /proc/<pid>/maps or /proc/self/maps
	// See also https://github.com/blackle/whereami for public domain code

	printf("_get_next_image_info(): no info for cookie: %d\n", cookie ? *cookie : -1);
	return B_ERROR;
}
