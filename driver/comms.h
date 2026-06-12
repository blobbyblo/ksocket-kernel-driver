#pragma once

#include "utils.h"
#include "../shared/handler_shared.h"

// ksocket: Berkeley socket API ported to kernel mode.
// https://github.com/wbenny/ksocket
#include <ksocket/ksocket.h>

namespace handler
{
    namespace comms
    {
        bool server_running = true;

        inline uint64_t dispatch(structs::request& req)
        {
            uint64_t result = 0x0;
            HANDLE client_pid = reinterpret_cast<HANDLE>(req.source_pid);

            switch (req.type)
            {
            case structs::request_idx::unload:
            {
                server_running = false;
                result = 0x1337;
                break;
            }
            case structs::request_idx::read_vm:
            {
                const auto& d = req.copy_vm;

                PEPROCESS src = nullptr, dst = nullptr;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(client_pid, &src))) break;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(d.target_pid), &dst)))
                {
                    ObDereferenceObject(src);
                    break;
                }

                uint64_t copied = 0;
                result = NT_SUCCESS(MmCopyVirtualMemory(
                    dst, reinterpret_cast<void*>(d.address),
                    src, reinterpret_cast<void*>(d.buffer),
                    d.size, UserMode, &copied)) ? copied : 0;

                ObDereferenceObject(src);
                ObDereferenceObject(dst);
                break;
            }
            case structs::request_idx::write_vm:
            {
                const auto& d = req.copy_vm;

                PEPROCESS src = nullptr, dst = nullptr;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(client_pid, &src))) break;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(d.target_pid), &dst)))
                {
                    ObDereferenceObject(src);
                    break;
                }

                uint64_t copied = 0;
                result = NT_SUCCESS(MmCopyVirtualMemory(
                    src, reinterpret_cast<void*>(d.buffer),
                    dst, reinterpret_cast<void*>(d.address),
                    d.size, UserMode, &copied)) ? copied : 0;

                ObDereferenceObject(src);
                ObDereferenceObject(dst);
                break;
            }
            case structs::request_idx::force_write_vm:
            {
                // Write to a protected page: temporarily unlock it with ZwProtectVirtualMemory,
                // copy, then restore original protection.
                const auto& d = req.copy_vm;

                PEPROCESS src = nullptr, dst = nullptr;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(client_pid, &src))) break;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(reinterpret_cast<HANDLE>(d.target_pid), &dst)))
                {
                    ObDereferenceObject(src);
                    break;
                }

                auto page      = reinterpret_cast<void*>(d.address);
                auto page_size = static_cast<uint64_t>(d.size);
                ULONG old_prot = 0;

                KeAttachProcess(dst);
                auto status = ZwProtectVirtualMemory(ZwCurrentProcess(), &page, &page_size,
                                                     PAGE_EXECUTE_READWRITE, &old_prot);
                KeDetachProcess();

                if (NT_SUCCESS(status))
                {
                    uint64_t copied = 0;
                    MmCopyVirtualMemory(src, reinterpret_cast<void*>(d.buffer),
                                        dst, reinterpret_cast<void*>(d.address),
                                        d.size, UserMode, &copied);

                    KeAttachProcess(dst);
                    ZwProtectVirtualMemory(ZwCurrentProcess(), &page, &page_size, old_prot, &old_prot);
                    KeDetachProcess();

                    result = 0x1;
                }

                ObDereferenceObject(src);
                ObDereferenceObject(dst);
                break;
            }
            case structs::request_idx::proc_virtual_base:
            {
                PEPROCESS proc = nullptr;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(
                    reinterpret_cast<HANDLE>(req.base_addr.process_id), &proc))) break;

                result = reinterpret_cast<uint64_t>(PsGetProcessSectionBaseAddress(proc));
                ObDereferenceObject(proc);
                break;
            }
            case structs::request_idx::alloc_mem:
            {
                const auto& d = req.alloc;
                PEPROCESS proc = nullptr;
                if (!NT_SUCCESS(PsLookupProcessByProcessId(
                    reinterpret_cast<HANDLE>(d.process_id), &proc))) break;

                KeAttachProcess(proc);
                auto addr = reinterpret_cast<PVOID>(d.address);
                auto size = d.size;
                ZwAllocateVirtualMemory(ZwCurrentProcess(), &addr, 0, &size,
                                        MEM_COMMIT, PAGE_EXECUTE_READWRITE);
                KeDetachProcess();
                ObDereferenceObject(proc);

                result = reinterpret_cast<uint64_t>(addr);
                break;
            }
            default: break;
            }

            return result;
        }

        // Send the result packet back to the client.
        inline bool reply(SOCKET conn, uint64_t result)
        {
            structs::request pkt{};
            pkt.magic  = packet_magic;
            pkt.type   = structs::request_idx::completed;
            pkt.completed.result = result;
            return send(conn, &pkt, sizeof(pkt), 0) != SOCKET_ERROR;
        }

        // Per-connection handler. Runs synchronously, one client at a time.
        // Multithreading is possible but requires connections to be established
        // before the game launches to avoid race conditions.
        inline void NTAPI client_handler(void* raw_socket)
        {
            const auto conn = SOCKET(ULONG_PTR(raw_socket));
            structs::request pkt{};

            while (true)
            {
                if (recv(conn, &pkt, sizeof(pkt), 0) <= 0) break;
                if (pkt.magic != packet_magic) break;
                if (!reply(conn, dispatch(pkt))) break;
            }

            closesocket(conn);
        }

        // Server thread: spin up the ksocket stack, bind to localhost:server_port,
        // accept connections in a loop.
        inline void NTAPI server_thread(void*)
        {
            // Detected on EAC at the time of writing; safe on BattlEye.
            utils::hide_current_thread();

            if (!NT_SUCCESS(KsInitialize()))
                return;

            SOCKADDR_IN addr{};
            addr.sin_family = AF_INET;
            addr.sin_port   = htons(server_port);

            const auto sock = socket_listen(AF_INET, SOCK_STREAM, 0);
            if (sock == INVALID_SOCKET) { KsDestroy(); return; }

            if (bind(sock,  reinterpret_cast<SOCKADDR*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
                listen(sock, 10) == SOCKET_ERROR)
            {
                closesocket(sock);
                KsDestroy();
                return;
            }

            while (server_running)
            {
                sockaddr  client_addr{};
                socklen_t client_len{};
                const auto client = accept(sock, &client_addr, &client_len);
                if (client == INVALID_SOCKET) break;
                client_handler(reinterpret_cast<void*>(client));
            }

            closesocket(sock);
            KsDestroy();
        }

        inline bool setup() { return utils::create_thread(server_thread, nullptr); }
    }
}
