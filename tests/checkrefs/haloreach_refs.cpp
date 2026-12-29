// check-refs demo fixture for haloreach.dll (names from the annotation store at the time of writing).
// `reverseme names haloreach.dll check-refs tests/checkrefs/haloreach_refs.cpp`
void EngineStartup();          // EngineStartup @0xC390
void Shutdown();               // ShutdownEngineSystems @ 0x18000C8F8
// 0x16888 RunStartupChecks
void Boot();                   // game_engine_boot_player @0x3A4360 (a stale address)
void Ui();                     // UI_Control_Destroy (0x2D32B4)
void Destroy();                // ui_control_free @0x2D32B4 (renamed since)
void Old();                    // RunStartupChecks @0x16800 (the address before an update)
void Mid();                    // Startup_Mid @0x1800168A0
void Stub();                   // see sub_18031EC78
