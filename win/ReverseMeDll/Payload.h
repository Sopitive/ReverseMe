#pragma once
#include <string>
#include <cstdint>

// Hook control
bool HookExpr(const std::string& expr, std::string& out);
bool UnhookExpr(const std::string& expr, std::string& out);
bool SetMaxFiles(uint32_t n, std::string& out);

// Callers
bool CallNow_NoArgs(const std::string& expr, std::string& out);
bool CallFromSlot(const std::string& expr, uint64_t slot, std::string& out);
bool CallFromJson(const std::string& expr, const std::string& jsonPath, std::string& out);
