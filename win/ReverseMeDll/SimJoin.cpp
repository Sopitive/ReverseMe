#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <iostream>
#include <vector>
#include <cstdint>
#include <string>
#include <thread>
#include "thirdparty/minhook/include/MinHook.h"

typedef uint64_t (__fastcall* FnTrySendPacketToPeer)(void* mgr, uint64_t networkId, void* data, uint32_t size, int32_t flags, int32_t channel);
typedef void (__fastcall* FnOnPacketReceived)(void* mgr, void* packet_chain, void* r8, void* r9);

// --- Templates ---
static uint8_t g_THandshake[] = { 0x08, 0x00, 0xb1, 0x7d, 0xd6, 0x45, 0x85, 0xe8, 0xa5, 0x3b, 0xfb, 0x81, 0x97, 0x00, 0x48, 0x00, 0x00, 0x00 };
static uint8_t g_EConnect50[] = { 
    0x28, 0x00, 0xd4, 0x82, 0x4c, 0x1f, 0xf9, 0x84, 0x70, 0x7b, 0xc1, 0xc1, 0x14, 0x30, 0x02, 0xc4, 
    0xa0, 0x10, 0x6a, 0xd2, 0xe0, 0x75, 0x84, 0xf3, 0x15, 0xd1, 0xc5, 0x83, 0x00, 0x00, 0x00, 0x00, 
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00 
};

// --- State ---
static uint64_t g_TargetId = 0;
static uint64_t g_LocalId  = 0;
static void*    g_Mgr      = nullptr;
static FnTrySendPacketToPeer g_Send = nullptr;
static FnOnPacketReceived    g_OrigOnPacketReceived = nullptr;

// --- Helpers ---
static void PatchId(uint8_t* buf, size_t sz, uint64_t id) {
    uint8_t target[8] = { 0x01, 0xD3, 0x42, 0x29, 0x05, 0xD8, 0x1D, 0xA5 };
    uint8_t repl[8]; for(int i=0; i<8; i++) repl[i] = (id >> (i*8)) & 0xFF;
    for(size_t i=0; i<=sz-8; i++) if(memcmp(buf + i, target, 8) == 0) memcpy(buf + i, repl, 8);
}

// --- Handshake Hook ---
void __fastcall HookedOnPacketReceived(void* mgr, void* chain, void* r8, void* r9) {
    // 1. Extract packet info (RDX is chain, [chain+0] -> buf, [chain+8] -> len)
    // Based on our SNL analysis, the buffer is usually at [chain+0x18] or similar for internal SNL chains
    // Let's use a safe deref check.
    uint8_t* buf = *(uint8_t**)((uintptr_t)chain + 0x18);
    uint32_t len = *(uint32_t*)((uintptr_t)chain + 8);

    if (buf && len >= 18) {
        // Identify Type 3 Challenge from our Target
        // Header: [Len:2][NetworkID:8][...][Type:1]
        // From our captures, the type byte is at offset 0x10 or 0x12
        if (buf[16] == 0x03) {
            std::cout << "[SIM] Transport Challenge received! Sending Type 5 Response...\n";
            uint8_t resp[32];
            memcpy(resp, buf, 18);
            resp[0] = 0x16; // Len 22 + header? 
            resp[16] = 0x05; // Type 5
            // In many SNL versions, we just mirror the challenge data following the type
            g_Send(mgr, g_TargetId, resp, 32, 0, 0);
        }
    }

    g_OrigOnPacketReceived(mgr, chain, r8, r9);
}

void DoSimulatedJoin(uint64_t targetId, uint64_t localId, uint64_t xuid, const char* gamertag) {
    uintptr_t mccBase = (uintptr_t)GetModuleHandleA(nullptr);
    HMODULE hSN = GetModuleHandleA("SimpleNetworkLibrary-x64-Release.dll");
    if (!hSN) return;

    void* ns = *(void**)(mccBase + 0x40016B0);
    if (!ns) return;
    g_Mgr = *(void**)((uintptr_t)ns + 8);
    if (!g_Mgr) return;
    g_Send = (FnTrySendPacketToPeer)(*(void***)g_Mgr)[4];
    g_TargetId = targetId;
    g_LocalId = localId;

    PatchId(g_THandshake, sizeof(g_THandshake), localId);
    PatchId(g_EConnect50, sizeof(g_EConnect50), localId);

    // Initialize Hook
    if (!g_OrigOnPacketReceived) {
        void* target = (void*)((uintptr_t)hSN + 0x20F690);
        MH_CreateHook(target, &HookedOnPacketReceived, (LPVOID*)&g_OrigOnPacketReceived);
        MH_EnableHook(target);
    }

    std::thread([=]() {
        std::cout << "[SIM] Starting Join Sequence for " << gamertag << "...\n";
        
        // 1. Start Handshake
        g_Send(g_Mgr, targetId, g_THandshake, sizeof(g_THandshake), 0, 0);
        
        // 2. Wait for Hook to handle challenge, then send Connect
        Sleep(2000);
        std::cout << "[SIM] Sending 50-byte Engine Connect...\n";
        g_Send(g_Mgr, targetId, g_EConnect50, sizeof(g_EConnect50), 0, 0);

        // 3. Heartbeats
        while (true) {
            Sleep(5000);
            g_Send(g_Mgr, targetId, g_THandshake, sizeof(g_THandshake), 0, 0);
        }
    }).detach();
}
