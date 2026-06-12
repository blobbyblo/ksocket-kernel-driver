#pragma once

constexpr auto packet_magic = 0x82777392;
constexpr auto server_ip    = 0x7F000001; // 127.0.0.1
constexpr auto server_port  = 36583;

namespace handler
{
    namespace structs
    {
        enum request_idx : unsigned __int32
        {
            unload           = 0,
            verify_hooked    = 1,
            read_vm          = 2,
            write_vm         = 3,
            force_write_vm   = 4, // RWX page unlock + copy, then restore
            proc_virtual_base = 5,
            proc_unity_base  = 6,
            alloc_mem        = 7,
            completed        = 8,
        };

        struct request
        {
            request_idx         type;
            unsigned __int64    magic;
            unsigned __int32    source_pid;

            union
            {
                struct
                {
                    unsigned __int32    target_pid;
                    unsigned __int64    address;
                    unsigned __int64    buffer;
                    unsigned __int32    size;
                } copy_vm;

                struct
                {
                    unsigned __int32    process_id;
                } base_addr;

                struct
                {
                    unsigned __int32    process_id;
                    wchar_t             module_name[30];
                } module_addr;

                struct
                {
                    unsigned __int32    process_id;
                    unsigned __int64    size;
                    unsigned __int64    address;
                } alloc;

                struct
                {
                    unsigned __int64    result;
                } completed;
            };
        };
    }
}
