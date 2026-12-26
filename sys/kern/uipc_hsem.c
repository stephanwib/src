/*-
 * Copyright (c) 2023 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Stephan Wiebusch.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */


/* NOTE: This current codebase has a regression, which causes cv_signal() to wake up
 * all waiters, insted of just one. This may introduce incorrect behaviour. The fix was commited
 * on October 8, 2023. See: https://mail-index.netbsd.org/source-changes/2023/10/08/msg147974.html
 * Discussion: https://mail-index.netbsd.org/tech-kern/2025/02/11/msg030023.html
 */

/* TODO:
 *  - Introduce sysctl(7) interface to provide statistics (maybe adjust khsem_max, but complicated).
 *  - Make this a module.
 *  - Review the interface regarding timeout data format.
 */

#include <sys/param.h>
#include <sys/syscallargs.h>
#include <sys/kernel.h>
#include <uvm/uvm.h>
#include <sys/proc.h>
#include <sys/hsem.h>
#include <sys/kmem.h>
#include <sys/kauth.h>


const int khsem_max = 8192;

static kmutex_t                 khsem_mutex               __cacheline_aligned;
static struct khsem             *hsems                    __read_mostly;
static SIMPLEQ_HEAD(, khsem)    khsem_freeq               __cacheline_aligned;
static LIST_HEAD(, khsem)       khsem_used_list           __cacheline_aligned;

/* for exithook_establish() */
static void				*eh_cookie;

static void hsem_exithook(struct proc *p, void *v);

#define PTR_TO_ID(x) (x - hsems)

int
khsem_init(void) 
{
    int i, sz;
    vaddr_t v;

    SIMPLEQ_INIT(&khsem_freeq);
    LIST_INIT(&khsem_used_list);
    mutex_init(&khsem_mutex, MUTEX_DEFAULT, IPL_NONE);

    sz = ALIGN(khsem_max * sizeof(struct khsem));
    sz = round_page(sz);

    v = uvm_km_alloc(kernel_map, sz, 0, UVM_KMF_WIRED|UVM_KMF_ZERO);
	if (v == 0) {
		printf("hsem: cannot allocate memory");
		return ENOMEM;
	}

    hsems = (struct khsem *)v;


    for (i = 0; i < khsem_max; i++) {
        cv_init(&hsems[i].khs_cv, "acquire_sem");
        mutex_init(&hsems[i].khs_interlock, MUTEX_DEFAULT, IPL_NONE);
        hsems[i].khs_state = KHS_FREE;
        SIMPLEQ_INSERT_TAIL(&khsem_freeq, &hsems[i], khs_freeq_entry);
    }

    eh_cookie = exithook_establish(hsem_exithook, NULL);
	
    return 0;
}


static void
khsem_free(struct khsem *khs, bool remove) {

    struct khsem *khs_this;

    KASSERT(mutex_owned(&khsem_mutex));
    KASSERT(mutex_owned(&khs->khs_interlock));
    KASSERT(khs->khs_state == KHS_DELETED);

    if (remove)
        LIST_FOREACH(khs_this, &khsem_used_list, khs_usedq_entry) {
            if (khs_this == khs) {
                LIST_REMOVE(khs_this, khs_usedq_entry);
                break;
            }
        }

    SIMPLEQ_INSERT_TAIL(&khsem_freeq, khs, khs_freeq_entry);
    khs->khs_state = KHS_FREE;

    mutex_exit(&khs->khs_interlock);
}

static struct khsem *
khsem_lookup_byid(sem_id id) {

    if (id < 0 || id >= khsem_max)
        return NULL;

    mutex_enter(&hsems[id].khs_interlock);

    return &hsems[id];
}

static void
fill_hsem_info(const struct khsem *khs, struct sem_info *info)
{
    *info = (struct sem_info) {
        .sem = PTR_TO_ID(khs),
        .pid = khs->khs_owner,
        .count = khs->khs_count,
        .latest_holder = khs->khs_latest_holder
    };

    (void)strlcpy(info->name, khs->khs_name, SEM_MAX_NAME_LENGTH);
}

static int 
khsem_acquire(struct lwp *l, sem_id id, int32_t count, uint32_t flags, int64_t timeout) {

    int error;
    struct khsem *khs;

	if (id < 0)
		return ENOENT;

    if (count <= 0)
        return EINVAL;
    
    if ((flags & (SEM_RELATIVE_TIMEOUT | SEM_ABSOLUTE_TIMEOUT)) == (SEM_RELATIVE_TIMEOUT | SEM_ABSOLUTE_TIMEOUT))
        return EINVAL;

    khs = khsem_lookup_byid(id);
    if (khs == NULL)
        return ENOENT;
    
    if (khs->khs_state != KHS_IN_USE)
    {
        mutex_exit(&khs->khs_interlock);
        return ENOENT;
    }

    if (khs->khs_count - count < 0)
    {
	    
	unsigned wait_until_hz = 0;
	unsigned time_left_hz = 0; /* Initialize to zero = wait forever */

        if (flags & SEM_RELATIVE_TIMEOUT) {
            if (timeout <= 0) {
                mutex_exit(&khs->khs_interlock);
                return EWOULDBLOCK;
            }
	    else
                wait_until_hz = getticks() + mstohz(timeout);
	}

        if (flags & SEM_ABSOLUTE_TIMEOUT) {
            struct timeval uptime;
            uint64_t uptime_ms;

            getmicrouptime(&uptime);
            uptime_ms = (uptime.tv_sec * (uint64_t)1000) + (uptime.tv_usec / 1000);
printf("acquire_sem absolute timeout: requested (ms): %lu, current uptime (ms) %lu\n", timeout, uptime_ms);
			
            if (timeout <= uptime_ms) {
                mutex_exit(&khs->khs_interlock);
printf("acquire_sem absolute timeout: returning immediately...\n");
                return ETIMEDOUT;
            }
            else {
                wait_until_hz = getticks() + mstohz(timeout - uptime_ms);
			    printf("acquire_sem absolute timeout: wait_until_hz (ticks): %u, curr. ticks: %u\n", wait_until_hz, getticks());
			}
        }


        do
        {
//printf("acquire_sem: wait_until_hz: %u, ticks: %u\n", wait_until_hz, getticks());

	    if (flags & (SEM_RELATIVE_TIMEOUT|SEM_ABSOLUTE_TIMEOUT)) {
//printf("acquire_sem: recalculating remaining time\n");
		time_left_hz = wait_until_hz - getticks();
		    
                if(time_left_hz > INT_MAX || time_left_hz == 0) {
		        //printf("sem: timeout, time_left_hz: %u\n", time_left_hz);
			mutex_exit(&khs->khs_interlock);

			return ETIMEDOUT;
	        }
	        //else
		        //printf("sem: ticks to wait left: %u", time_left_hz);
	    }
		    
            khs->khs_waiters++;
            error = cv_timedwait_sig(&khs->khs_cv, &khs->khs_interlock, time_left_hz);
            khs->khs_waiters--;
		
//printf("sem wakeup event. sem: %d, error code: %d, waiters: %d\n", id, error, khs->khs_waiters);
	
            if (khs->khs_state == KHS_DELETED)
            {
                if (khs->khs_waiters == 0) {
                    mutex_enter(&khsem_mutex);
		    khsem_free(khs, true);
		    mutex_exit(&khsem_mutex);
		    }
                else
                    mutex_exit(&khs->khs_interlock);

                return ENOENT;
            }

            if (error)
            {
                if (error == EWOULDBLOCK)
                    error = ETIMEDOUT;
                else if (error == ERESTART)
                    error = EINTR; 

                mutex_exit(&khs->khs_interlock);
                return error;
            }

        } while (khs->khs_count - count < 0);

    }

    khs->khs_latest_holder = l->l_lid;
    khs->khs_count -= count;

    mutex_exit(&khs->khs_interlock);
    return 0;
}

static int 
khsem_release(sem_id id, int32_t count, uint32_t flags) {

    struct khsem *khs;
    
    /* The original implementation has a "do not rescedule" flag, which we do not support */
    (void)flags;

	if (id < 0)
		return ENOENT;

    if (count <= 0)
        return EINVAL;

    khs = khsem_lookup_byid(id);
    if (khs == NULL)
        return ENOENT;
    
    if (khs->khs_state != KHS_IN_USE)
    {
        mutex_exit(&khs->khs_interlock);
        return ENOENT;
    }

	if (((int64_t)khs->khs_count + count) > INT32_MAX) {
		mutex_exit(&khs->khs_interlock);
		return EINVAL;
	}

    khs->khs_count += count;
    cv_signal(&khs->khs_cv);

    mutex_exit(&khs->khs_interlock);

    return 0;
}

static void
hsem_exithook(struct proc *p, void *v)
{
    //printf("Exithook: %s, %d\n", p->p_path, p->p_pid);

    struct khsem *khs_this, *khs_safe;

    mutex_enter(&khsem_mutex);
	
    LIST_FOREACH_SAFE(khs_this, &khsem_used_list, khs_usedq_entry, khs_safe) {
        if (khs_this->khs_owner == p->p_pid &&
	    khs_this->khs_state == KHS_IN_USE) {
		
//printf("sem found: %ld", PTR_TO_ID(khs_this));
		
            mutex_enter(&khs_this->khs_interlock);
            khs_this->khs_state = KHS_DELETED;
            
            if (khs_this->khs_waiters) {
                        cv_broadcast(&khs_this->khs_cv);
                        mutex_exit(&khs_this->khs_interlock);
            }
            else
                khsem_free(khs_this, false);

            LIST_REMOVE(khs_this, khs_usedq_entry);
        }
    }

    mutex_exit(&khsem_mutex);
}


int sys__create_sem(struct lwp *l, const struct sys__create_sem_args *uap, register_t *retval)
{
    /* {
        syscallarg(int32_t) count;
        syscallarg(const char *) name;
    } */

    int error;
    size_t namelen = 0;
    int32_t count = SCARG(uap, count);
    const char *name = SCARG(uap, name);
    char namebuf[SEM_MAX_NAME_LENGTH];
    kauth_cred_t uc = l->l_cred;
    struct khsem *khs;

    if (count < 0)
        return EINVAL;

    if (name != NULL) {
        error = copyinstr(name, namebuf, sizeof(namebuf), &namelen);
        if (error)
            return error;
    }

    mutex_enter(&khsem_mutex);

    if (__predict_false(SIMPLEQ_EMPTY(&khsem_freeq))) {
        mutex_exit(&khsem_mutex);
        return ENOSPC;
    }

    /* Pick a semaphore structure from the free queue and transfer it to the used list */
    khs = SIMPLEQ_FIRST(&khsem_freeq);
    SIMPLEQ_REMOVE_HEAD(&khsem_freeq, khs_freeq_entry);
    LIST_INSERT_HEAD(&khsem_used_list, khs, khs_usedq_entry);
    mutex_enter(&khs->khs_interlock);

    khs->khs_state = KHS_IN_USE;
    mutex_exit(&khsem_mutex);

    khs->khs_count = count;
    khs->khs_owner = l->l_proc->p_pid;
    khs->khs_uid = kauth_cred_geteuid(uc);
    khs->khs_gid = kauth_cred_getegid(uc);

    strlcpy(khs->khs_name,
            (namelen == 0) ? "unnamed semaphore" : namebuf,
            SEM_MAX_NAME_LENGTH);

    mutex_exit(&khs->khs_interlock);

    *retval = PTR_TO_ID(khs);
    return 0;
}


int sys__delete_sem(struct lwp *l, const struct sys__delete_sem_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) sem;
    } */

    struct khsem *khs;
    sem_id id = SCARG(uap, sem);

	if (id < 0)
		return ENOENT;

    khs = khsem_lookup_byid(id);
    if (khs == NULL)
        return ENOENT;
    
    if (khs->khs_state != KHS_IN_USE) {
        mutex_exit(&khs->khs_interlock);
        return ENOENT;
    }

    /* Only the owning process may delete a semaphore */
    if (khs->khs_owner != l->l_proc->p_pid)
    {
        mutex_exit(&khs->khs_interlock);
        return EACCES;
    }

    khs->khs_state = KHS_DELETED;
    if (khs->khs_waiters) {
        cv_broadcast(&khs->khs_cv);
        mutex_exit(&khs->khs_interlock);
        }
    else {
         mutex_enter(&khsem_mutex);
         khsem_free(khs, true);
         mutex_exit(&khsem_mutex);
        }

    *retval = 0;
    return 0;
}


int sys__acquire_sem(struct lwp *l, const struct sys__acquire_sem_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) sem;
    } */

    int error;
    sem_id sem = SCARG(uap, sem);

    error = khsem_acquire(l, sem, 1, 0, 0);

    if (error == 0)
        *retval = 0;

    return error;
}


int sys__acquire_sem_etc(struct lwp *l, const struct sys__acquire_sem_etc_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) sem;
        syscallarg(int32_t) count;
        syscallarg(uint32_t) flags;
        syscallarg(int64_t) timeout;
    } */

    int error;
    sem_id sem = SCARG(uap, sem);
    int32_t count = SCARG(uap, count);
    uint32_t flags = SCARG(uap, flags);
    int64_t timeout = SCARG(uap, timeout);

    error = khsem_acquire(l, sem, count, flags, timeout);
 
    if (error == 0)
        *retval = 0;

    return error;
}


int sys__release_sem(struct lwp *l, const struct sys__release_sem_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) sem;
    } */

    int error;
    sem_id sem = SCARG(uap, sem);

    error = khsem_release(sem, 1, 0);

    if (error == 0)
        *retval = 0;

    return error;
}


int sys__release_sem_etc(struct lwp *l, const struct sys__release_sem_etc_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) sem;
        syscallarg(int32_t) count;
        syscallarg(uint32_t) flags;
    } */

    int error;
    sem_id sem = SCARG(uap, sem);
    int32_t count = SCARG(uap, count);
    uint32_t flags = SCARG(uap, flags);

    error = khsem_release(sem, count, flags);

    if (error == 0)
        *retval = 0;

    return error;
}


int sys__get_sem_count(struct lwp *l, const struct sys__get_sem_count_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) id;
        syscallarg(int32_t *) threadCount;
    } */

    sem_id id = SCARG(uap, id);
    int32_t *threadCount = SCARG(uap, threadCount);
    int error = 0;
    struct khsem *khs;

	if (id < 0)
		return ENOENT;

    khs = khsem_lookup_byid(id);
    if (khs == NULL)
        return ENOENT;

    error = copyout(&khs->khs_count, threadCount, sizeof(int32_t));

    mutex_exit(&khs->khs_interlock);
    
    if (error == 0)
        *retval = 0;

    return error;
}


int sys__set_sem_owner(struct lwp *l, const struct sys__set_sem_owner_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) id;
        syscallarg(pid_t) pid;
    } */

    sem_id id = SCARG(uap, id);
    pid_t new_pid = SCARG(uap, pid);
    struct khsem *khs;
    struct proc *new_proc;

	if (id < 0)
		return ENOENT;

    khs = khsem_lookup_byid(id);
    
    if (khs == NULL)
        return ENOENT;
    
    if (khs->khs_owner == new_pid)
    {
        mutex_exit(&khs->khs_interlock);
        *retval = 0;
        return 0;
    }

	/* Let only the owning process change ownership */
    if (khs->khs_owner != l->l_proc->p_pid)
    {
        mutex_exit(&khs->khs_interlock);
        return EACCES;
    }

    mutex_enter(&khsem_mutex);
    mutex_enter(&proc_lock);
    new_proc = proc_find(new_pid);

    if (!new_proc)
    {
        mutex_exit(&proc_lock);
        mutex_exit(&khsem_mutex);
        mutex_exit(&khs->khs_interlock);

        return ESRCH;
    }

    /* Everything is valid, change ownership */

    khs->khs_owner = new_pid;

    mutex_exit(&proc_lock);
    mutex_exit(&khsem_mutex);
    mutex_exit(&khs->khs_interlock);

    *retval = 0;

    return 0;
}


int sys__get_sem_info(struct lwp *l, const struct sys__get_sem_info_args *uap, register_t *retval)
{
    /* {
        syscallarg(sem_id) sem;
        syscallarg(struct sem_info *) info;
    } */

    sem_id id = SCARG(uap, sem);
    struct sem_info *sem_info_user = SCARG(uap, info);
    int error = 0;
    struct khsem *khs;
    struct sem_info sem_info_kernel;

	if (id < 0)
		return ENOENT;

    khs = khsem_lookup_byid(id);
    if (khs == NULL)
        return ENOENT;
    
    if (khs->khs_state != KHS_IN_USE) {
        mutex_exit(&khs->khs_interlock);
        return ENOENT;
    }

    fill_hsem_info(khs, &sem_info_kernel);
    mutex_exit(&khs->khs_interlock);

    error = copyout(&sem_info_kernel, sem_info_user, sizeof(struct sem_info));

    if (error == 0)
        *retval = 0;

    return error;
}


int sys__get_next_sem_info(struct lwp *l, const struct sys__get_next_sem_info_args *uap, register_t *retval)
{
    /* {
        syscallarg(pid_t) pid;
        syscallarg(int32_t *) cookie;
        syscallarg(struct sem_info *) info;
    } */

    pid_t pid = SCARG(uap, pid);
    int32_t *cookie = SCARG(uap, cookie);
    int i, error;
    uint32_t skip, iter_cookie;
    struct sem_info *sem_info_user = SCARG(uap, info);
    struct sem_info sem_info_kernel;

     // Copy in the initial cookie state
    error = copyin(cookie, &skip, sizeof(uint32_t));
    if (error)
        return error;

    iter_cookie = skip;  // Keep the initial cookie state, will be incremented for the next run

    mutex_enter(&khsem_mutex);
    
    for (i = 0; i < khsem_max; i++)  {
        if (hsems[i].khs_state == KHS_IN_USE && hsems[i].khs_owner == pid) {
            if (skip == 0) {

                mutex_enter(&hsems[i].khs_interlock);
                fill_hsem_info(&hsems[i], &sem_info_kernel);
                mutex_exit(&hsems[i].khs_interlock);

                mutex_exit(&khsem_mutex);

                error = copyout(&sem_info_kernel, sem_info_user, sizeof(struct sem_info));
                if (error)
                    return error;
                
                iter_cookie++;
                error = copyout(&iter_cookie, cookie, sizeof(uint32_t));
                if (error)
                    return error;
                
                return 0;
            } else 
                skip--;
        }
    }

    // Nothing found
    mutex_exit(&khsem_mutex);
    
    return ENOENT;
}
