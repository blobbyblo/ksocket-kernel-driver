#pragma once

#include <ntifs.h>
#include <ntddk.h>

namespace utils
{
    // Enumerate loaded kernel modules via ZwQuerySystemInformation.
    // Returns { base, size } or { 0, 0 } on failure.
    inline pair<uint64_t, uint32_t> get_driver(const char* name)
    {
        uint32_t pool_size = 0;
        ZwQuerySystemInformation(SystemModuleInformation, &pool_size, 0,
                                 reinterpret_cast<PULONG>(&pool_size));

        const auto pool = ExAllocatePoolWithTag(NonPagedPool, pool_size, 'xutl');
        if (!pool) return {};

        if (!NT_SUCCESS(ZwQuerySystemInformation(SystemModuleInformation, pool, pool_size, 0)))
        {
            ExFreePoolWithTag(pool, 'xutl'); return {};
        }

        const auto list = reinterpret_cast<PSYSTEM_MODULE_INFORMATION>(pool);
        for (auto i = 0u; i < list->ModuleCount; i++)
        {
            const auto& mod = list->Modules[i];
            if (!strstr(reinterpret_cast<const char*>(mod.FullPathName), name)) continue;

            auto result = pair<uint64_t, uint32_t>{
                reinterpret_cast<uint64_t>(mod.ImageBase), mod.ImageSize };
            ExFreePoolWithTag(pool, 'xutl');
            return result;
        }

        ExFreePoolWithTag(pool, 'xutl');
        return {};
    }

    // Walk the PE export table manually (avoids MmGetSystemRoutineAddress restrictions).
    inline uint64_t get_export(uint64_t base, const char* name)
    {
        const auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        const auto nt  = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
        const auto exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
            base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);

        const auto names  = reinterpret_cast<uint32_t*>(base + exp->AddressOfNames);
        const auto ords   = reinterpret_cast<uint16_t*>(base + exp->AddressOfNameOrdinals);
        const auto funcs  = reinterpret_cast<uint32_t*>(base + exp->AddressOfFunctions);

        for (auto i = 0u; i < exp->NumberOfNames; i++)
        {
            if (strcmp(reinterpret_cast<char*>(base + names[i]), name) != 0) continue;
            return base + funcs[ords[i]];
        }
        return 0;
    }

    template <typename T>
    inline T resolve_relative(uint64_t addr)
    {
        // Resolve a RIP-relative lea/mov: [addr+3] holds the 4-byte displacement,
        // instruction is 7 bytes total.
        return T(addr + *reinterpret_cast<int32_t*>(addr + 3) + 7);
    }

    inline uint64_t find_pattern(uint64_t start, uint32_t len, const char* pat, const char* mask)
    {
        const auto data   = reinterpret_cast<const char*>(start);
        const auto plen   = strlen(mask);

        for (auto i = 0u; i <= len - plen; i++)
        {
            bool match = true;
            for (auto j = 0u; j < plen; j++)
            {
                if (!MmIsAddressValid(reinterpret_cast<void*>(
                    reinterpret_cast<uint64_t>(data) + i + j))) { match = false; break; }
                if (mask[j] != '?' && data[i + j] != pat[j]) { match = false; break; }
            }
            if (match) return reinterpret_cast<uint64_t>(data) + i;
        }
        return 0;
    }

    // Remove the vulnerable driver's entry from PiDDB cache so it doesn't appear
    // in the kernel's loaded-driver history. Without this, tools that walk PiDDB
    // can detect the driver even after it unloads.
    inline bool clean_piddb()
    {
        struct PIDDBCACHE_ENTRY
        {
            LIST_ENTRY     List;
            UNICODE_STRING DriverName;
            ULONG          TimeDateStamp;
            NTSTATUS       LoadStatus;
            char           _pad[16];
        };

        const auto [ntbase, ntsize] = get_driver("ntoskrnl.exe");
        if (!ntbase) return false;

        // Signatures locate PiDDBCacheTable and PiDDBCacheLock in ntoskrnl.
        constexpr auto table_sig = "\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x3D\x00\x00\x00\x00\x0F\x83";
        constexpr auto table_msk = "xxx????x????x????xx";
        constexpr auto lock_sig  = "\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x4C\x8B\x8C\x00\x00\x00\x00\x00\x48";
        constexpr auto lock_msk  = "xxx????x????xxx?????x";

        const auto table = resolve_relative<PRTL_AVL_TABLE>(find_pattern(ntbase, ntsize, table_sig, table_msk));
        const auto lock  = resolve_relative<PERESOURCE>(find_pattern(ntbase, ntsize, lock_sig,  lock_msk));
        if (!table || !lock) return false;

        PIDDBCACHE_ENTRY lookup{};
        lookup.DriverName     = RTL_CONSTANT_STRING(L"vdm_x48.sys");
        lookup.TimeDateStamp  = 0x5F8B6C6D;

        ExAcquireResourceExclusiveLite(lock, true);
        auto found = reinterpret_cast<PIDDBCACHE_ENTRY*>(
            RtlLookupElementGenericTableAvl(table, &lookup));
        if (found)
        {
            RemoveEntryList(&found->List);
            RtlDeleteElementGenericTableAvl(table, found);
        }
        ExReleaseResourceLite(lock);

        return found != nullptr;
    }

    // Dynamically resolve a field offset by disassembling a known exported routine
    // that references the field. Avoids hardcoding offsets that change across builds.
    inline int32_t thread_list_entry_offset()
    {
        const auto [base, _] = get_driver("ntoskrnl.exe");
        auto cMmGSR = reinterpret_cast<decltype(&MmGetSystemRoutineAddress)>(
            get_export(base, "MmGetSystemRoutineAddress"));
        UNICODE_STRING name = RTL_CONSTANT_STRING(L"PsGetThreadCreateTime");
        auto fn = reinterpret_cast<uintptr_t>(cMmGSR(&name));
        return (*reinterpret_cast<int32_t*>(fn + 0x3) + 0xB8);
    }

    inline int32_t active_threads_offset()
    {
        const auto [base, _] = get_driver("ntoskrnl.exe");
        auto cMmGSR = reinterpret_cast<decltype(&MmGetSystemRoutineAddress)>(
            get_export(base, "MmGetSystemRoutineAddress"));
        UNICODE_STRING name = RTL_CONSTANT_STRING(L"PsGetProcessImageFileName");
        auto fn = reinterpret_cast<uintptr_t>(cMmGSR(&name));
        return (*reinterpret_cast<int32_t*>(fn + 0x3) + 0x48);
    }

    // Hide the current thread from the thread list (DKOM).
    // Unlinks from the scheduler's thread list and decrements the System process's
    // active thread count so tools scanning running threads won't see it.
    // Note: EAC-flagged at time of writing; BattlEye was not catching it.
    inline void hide_current_thread()
    {
        PEPROCESS system = nullptr;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(4), &system)))
            return;

        (*reinterpret_cast<uint32_t*>(
            reinterpret_cast<uintptr_t>(system) + active_threads_offset()))--;
        ObDereferenceObject(system);

        const auto thread = PsGetCurrentThread();
        reinterpret_cast<PDISPATCHER_HEADER>(thread)->Type = 4;

        const auto entry = reinterpret_cast<PLIST_ENTRY>(
            reinterpret_cast<uintptr_t>(thread) + thread_list_entry_offset());
        entry->Blink->Flink = entry->Flink;
        entry->Flink->Blink = entry->Blink;
        entry->Blink = entry;
        entry->Flink = entry;
    }

    // Walk the target process's InLoadOrderModuleList to find a module by name.
    inline uint64_t get_module(PEPROCESS proc, PWCHAR name)
    {
        UNICODE_STRING uname{};
        RtlInitUnicodeString(&uname, name);

        PLIST_ENTRY head = &PsGetProcessPeb(proc)->Ldr->InLoadOrderModuleList;
        for (auto e = head->Flink; e != head; )
        {
            auto mod = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
            if (RtlCompareUnicodeString(&mod->BaseDllName, &uname, TRUE) == 0)
                return reinterpret_cast<uint64_t>(mod->DllBase);
            e = mod->InLoadOrderLinks.Flink;
        }
        return 0;
    }

    inline bool create_thread(PVOID routine, PVOID param)
    {
        OBJECT_ATTRIBUTES attr;
        InitializeObjectAttributes(&attr, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);
        HANDLE h = nullptr;
        CLIENT_ID cid{};
        const auto status = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, &attr, nullptr,
                                                  &cid, reinterpret_cast<PKSTART_ROUTINE>(routine), param);
        if (NT_SUCCESS(status)) ZwClose(h);
        return NT_SUCCESS(status);
    }
}
