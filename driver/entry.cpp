#include "comms.h"
#include "utils.h"
#include "../shared/handler_shared.h"

// Called after the mapper drops us into memory.
// mapcom_data carries the base/size of the shared region;
// vuln_section is a pointer into the vulnerable driver's address space
// used to zero its UNICODE_STRING length so it doesn't get added to MmUnloadedDrivers.
extern "C" uint32_t driver_entry(mapcom::data_structure* mapcom_data, void* vuln_section)
{
    // Prevent this driver from appearing in MmUnloadedDrivers.
    reinterpret_cast<PUNICODE_STRING>(
        reinterpret_cast<uint64_t>(vuln_section) + 0x58)->Length = 0;

    if (!utils::clean_piddb())
        return 0x1341;

    if (!handler::comms::setup())
        return 0x1342;

    return 0x1447;
}
