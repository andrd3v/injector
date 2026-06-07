#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>

#define DYLIB_PATH "/Users/andrei/Downloads/injector/d.dylib"

static pid_t find_pid_by_name(const char *name)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t size = 0;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) < 0) return -1;

    struct kinfo_proc *procs = malloc(size);
    if (!procs) return -1;

    if (sysctl(mib, 4, procs, &size, NULL, 0) < 0)
    {
        free(procs);
        return -1;
    }

    int count = size / sizeof(struct kinfo_proc);
    pid_t result = -1;

    for (int i = 0; i < count; i++)
    {
        if (strcmp(procs[i].kp_proc.p_comm, name) == 0)
        {
            result = procs[i].kp_proc.p_pid;
            break;
        }
    }

    free(procs);
    return result;
}

static mach_vm_address_t remote_alloc(mach_port_t task, mach_vm_size_t size)
{
    mach_vm_address_t addr = 0;
    kern_return_t kr = mach_vm_allocate(task, &addr, size, VM_FLAGS_ANYWHERE);
    if (kr != KERN_SUCCESS)
        return 0;
    return addr;
}

static kern_return_t remote_write(mach_port_t task, mach_vm_address_t addr, const void *data, mach_vm_size_t size)
{
    return mach_vm_write(task, addr, (vm_offset_t)data, (mach_msg_type_number_t)size);
}

static kern_return_t remote_protect(mach_port_t task, mach_vm_address_t addr, mach_vm_size_t size, vm_prot_t prot)
{
    return mach_vm_protect(task, addr, size, FALSE, prot);
}

static kern_return_t remote_call(mach_port_t task, uint64_t func_addr, int argc, const uint64_t *args, uint64_t *out_ret)
{
    if (!MACH_PORT_VALID(task) || func_addr == 0)
        return KERN_INVALID_ARGUMENT;

    if (argc < 0) argc = 0;
    if (argc > 8) argc = 8;

    thread_act_array_t threads = NULL;
    mach_msg_type_number_t thread_count = 0;
    kern_return_t kr = task_threads(task, &threads, &thread_count);
    if (kr != KERN_SUCCESS || thread_count == 0)
        return kr != KERN_SUCCESS ? kr : KERN_FAILURE;

    thread_act_t thread = threads[0];

    kr = thread_suspend(thread);
    if (kr != KERN_SUCCESS)
        goto cleanup;

    arm_thread_state64_t state;
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    kr = thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, &count);
    if (kr != KERN_SUCCESS)
    {
        thread_resume(thread);
        goto cleanup;
    }

    uint64_t orig_pc = __darwin_arm_thread_state64_get_pc(state);

    for (int i = 0; i < argc; i++)
        state.__x[i] = args[i];

    __darwin_arm_thread_state64_set_pc_fptr(state, (void *)func_addr);
    __darwin_arm_thread_state64_set_lr_fptr(state, (void *)orig_pc);

    kr = thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t)&state, ARM_THREAD_STATE64_COUNT);
    if (kr != KERN_SUCCESS)
    {
        thread_resume(thread);
        goto cleanup;
    }

    thread_resume(thread);

    for (int i = 0; i < 5000; i++)
    {
        arm_thread_state64_t cur;
        mach_msg_type_number_t cur_count = ARM_THREAD_STATE64_COUNT;
        kr = thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t)&cur, &cur_count);
        if (kr != KERN_SUCCESS) break;

        if (__darwin_arm_thread_state64_get_pc(cur) == orig_pc)
        {
            if (out_ret) *out_ret = cur.__x[0];
            kr = KERN_SUCCESS;
            goto cleanup;
        }
        usleep(1000);
    }

    kr = KERN_FAILURE;

cleanup:
    for (mach_msg_type_number_t i = 0; i < thread_count; i++)
        mach_port_deallocate(mach_task_self(), threads[i]);
    vm_deallocate(mach_task_self(), (vm_address_t)threads, thread_count * sizeof(thread_act_t));
    return kr;
}

int main(void)
{
    pid_t pid = find_pid_by_name("main");
    if (pid < 0)
    {
        fprintf(stderr, "not found\n");
        return -1;
    }

    printf("pid %d\n", pid);

    mach_port_t task;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr, "task_for_pid failed: %s\n", mach_error_string(kr));
        return -2;
    }

    printf("mach port: %d\n", task);

    const char *dylib_path = DYLIB_PATH;
    size_t path_len = strlen(dylib_path) + 1;

    mach_vm_address_t remote_str = remote_alloc(task, path_len);
    if (!remote_str)
    {
        fprintf(stderr, "remote_alloc failed\n");
        return -3;
    }

    kr = remote_write(task, remote_str, dylib_path, path_len);
    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr, "remote_write failed %s\n", mach_error_string(kr));
        return -4;
    }

    printf("remote string at 0x%llx\n", (unsigned long long)remote_str);

    // dlopen address is the same across processes (shared cache, same slide per boot)
    uint64_t dlopen_addr = (uint64_t)dlsym(RTLD_DEFAULT, "dlopen");
    if (!dlopen_addr)
    {
        fprintf(stderr, "dlopen not found\n");
        return -5;
    }

    printf("dlopen at: 0x%llx\n", (unsigned long long)dlopen_addr);

    uint64_t args[2] = { remote_str, 0x2 /* RTLD_NOW */ };
    uint64_t ret = 0;

    kr = remote_call(task, dlopen_addr, 2, args, &ret);
    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr, "remote_call failed: %s\n", mach_error_string(kr));
        return -6;
    }

    if (ret == 0)
        fprintf(stderr, "dlopen returned NULL\n");
    else
        printf("dlopen handle: 0x%llx\n", (unsigned long long)ret);

    return 0;
}
