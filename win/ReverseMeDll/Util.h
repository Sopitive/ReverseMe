#pragma once
#include <string>
#include <cstdint>
#include <vector>

namespace Util {

    void InitModuleCache();
    void ShutdownModuleCache();

    bool TryParseAddressExpr(const std::string& expr, void*& outAddr);

    // Runtime VA → module + image offset (uses cache)
    bool RuntimeVaToImageOffset(
        uint64_t runtimeVA,
        std::string& outModule,
        uint64_t& outImageOffset
    );

    std::string HexDump(const uint8_t* data, size_t n, size_t bytesPerLine = 16);
    std::string Hex64(uint64_t v);

}
