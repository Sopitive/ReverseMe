#pragma once
// sdk/Builtins3.h -- further third-party library profiles (see Builtins2.h): generic marker text only.
#include "Builtins2.h"

namespace sdk {

inline void AddMiddleware(std::vector<Profile>& v) {
    struct R { const char* n; const char* d; const char* str; double ws; const char* path; const char* fn; };
    static const R rs[] = {
    { "rockall", "Rockall heap allocator (Microsoft Research)", R"(ROCKALL_(FRONT|BACK)_END|Heap constructor failed in ROCKALL|Cache size in constructor for ROCKALL|\bRockall\b)", 0.9, R"([\\/]rockall[\\/])", R"(^(ROCKALL|Rockall)\w*)" },
    { "xaudio2-static", "XAudio2 / X3DAudio / XAPO static component", R"(^X3DAudio(Initialize|Calculate)\w*$|^XAPO\w*$|XAudio2_[0-9]|CXAPOBase|XAUDIO2_[A-Z_]{4,})", 0.8, R"([\\/](xaudio2|xapo)[\\/])", R"(^(X3DAudio|XAPO|CXAPO)\w*)" },
    { "opus", "Opus / SILK codec", R"(libopus|^opus_(decode|encode|packet|multistream|decoder|encoder)\w*$|^silk_\w+$)", 0.8, R"([\\/](opus|silk)[\\/])", R"(^(opus_|silk_)\w+)" },
    { "theora", "Xiph Theora / libvpx", R"(Xiph\.Org libtheora|^theora_\w+$|^vpx_codec_\w+$|libvpx)", 0.8, R"([\\/](theora|libvpx)[\\/])", R"(^(theora_|vpx_)\w+)" },
    { "brotli-bzip2", "Brotli / bzip2 / snappy / lzham", R"(^BrotliDecoder\w+$|^BZ2_\w+$|bzip2/libbzip2|^snappy::|^lzham_\w+$)", 0.85, R"([\\/](brotli|bzip2|snappy|lzham)[\\/])", R"(^(Brotli|BZ2_|lzham_)\w+)" },
    { "oodle", "RAD Oodle compression / network", R"(^Oodle(Lz|Network|Core)\w*$|^OodleLZ_\w+$)", 0.9, R"([\\/]oodle[\\/])", R"(^Oodle\w+)" },
    { "dolby", "Dolby Digital / Atmos decoders", R"(Dolby (Digital|Laboratories)|Dolby Atmos|^dlb_\w+$|^ddp_\w+$)", 0.8, R"([\\/]dolby[\\/])", R"(^(dlb|ddp)_\w+)" },
    { "cryptopp", "Crypto++", R"(^CryptoPP::|Crypto\+\+)", 0.95, R"([\\/]cryptopp[\\/]|[\\/]cryptlib\.)", R"(^CryptoPP)" },
    { "mbedtls-wolfssl", "mbedTLS / wolfSSL / BoringSSL", R"(^mbedtls_\w+$|wolfSSL|wolfcrypt|BoringSSL)", 0.9, R"([\\/](mbedtls|wolfssl|boringssl)[\\/])", R"(^(mbedtls_|wolfSSL_|wc_)\w+)" },
    { "pcre-icu", "PCRE / ICU", R"(PCRE2? [0-9]|^pcre2?_\w+$|ICU [0-9]|^ucnv_\w+$|^uloc_\w+$)", 0.75, R"([\\/](pcre2?|icu)[\\/])", R"(^(pcre2?_|ucnv_|uloc_)\w+)" },
    { "json-yaml", "rapidjson / jsoncpp / nlohmann / yaml-cpp", R"(rapidjson|jsoncpp|nlohmann|yaml-cpp|^Json::|json\.exception\.)", 0.8, R"([\\/](rapidjson|jsoncpp|nlohmann|yaml-cpp)[\\/])", R"(^(rapidjson::|Json::|YAML::))" },
    { "imgui", "Dear ImGui", R"(Dear ImGui|^ImGui::\w+|ImDrawList|ImGuiContext)", 0.9, R"([\\/]imgui[\\/])", R"(^(ImGui::|ImDrawList))" },
    { "physx", "NVIDIA PhysX / NvCloth", R"(PhysX|PxFoundation|^Px(Scene|Actor|Shape|Material)\w*$|NvCloth)", 0.9, R"([\\/](physx|PhysX|nvcloth)[\\/])", R"(^(Px[A-Z]|physx::)\w+)" },
    { "bullet", "Bullet physics", R"(Bullet Physics|btAlignedAllocSetCustom|^bt(Discrete|Collision|Rigid)\w+$)", 0.9, R"([\\/](bullet|BulletCollision|BulletDynamics|LinearMath)[\\/])", R"(^bt(Aligned|Discrete|Collision|Rigid|Dispatcher|Broadphase)\w*)" },
    { "openal-sdl", "OpenAL / SDL / GLFW", R"(\bOpenAL\b|^alc[A-Z]\w+$|^SDL_[A-Za-z]\w+$|^glfw[A-Z]\w+$|\bGLFW\b)", 0.7, R"([\\/](openal|SDL2?|glfw)[\\/])", R"(^(SDL_|glfw[A-Z]|alc[A-Z])\w*)" },
    { "speedtree-umbra", "SpeedTree / Umbra visibility", R"(SpeedTree|^Umbra(::|Tome|Visibility)|^umbra_\w+$)", 0.9, R"([\\/](speedtree|umbra)[\\/])", R"(^(SpeedTree|Umbra)\w+)" },
    { "recast-detour", "Recast / Detour navigation", R"(Recast Navigation|^(rc|dt)(Context|NavMesh|Crowd|PathQueue|Alloc)\w*$)", 0.85, R"([\\/](Recast|Detour|DetourCrowd)[\\/])", R"(^(rc|dt)(Context|NavMesh|Crowd|PathQueue|Alloc)\w*)" },
    { "gameworks", "NVIDIA NvAPI / GFSDK / AMD AGS", R"(^NvAPI_\w+$|^GFSDK_\w+$|nvapi64|^AGS_\w+$|amd_ags)", 0.85, R"([\\/](GFSDK|NvAPI|amd_ags)[\\/])", R"(^(NvAPI_|GFSDK_|AGS_)\w+)" },
    { "directx-helpers", "D3DX / DirectXTex / DirectXTK / DXUT", R"(^D3DX\w+$|d3dx(9|10|11)_[0-9]+|DirectXTex|DirectXTK|DXUT)", 0.75, R"([\\/](DirectXTex|DirectXTK|DXUT)[\\/])", R"(^(D3DX|DXUT)\w+)" },
    { "detours", "Microsoft Detours / MinHook / EasyHook", R"(^Detour(Attach|Detach|Transaction\w+|UpdateThread)$|^MH_(Initialize|CreateHook|EnableHook)$|EasyHook)", 0.9, R"([\\/](detours|minhook|easyhook)[\\/])", R"(^(Detour(Attach|Detach|Transaction\w+)|MH_\w+)$)" },
    { "steamworks", "Valve Steamworks SDK stubs", R"(^SteamAPI_\w+$|steam_api(64)?\.dll|^ISteam[A-Z]\w+$|STEAMCLIENT_INTERFACE_VERSION)", 0.55, R"([\\/]steam(works)?[\\/])", R"(^SteamAPI_\w+)" },
    { "xbox-live", "Xbox Live / GDK service stubs", R"(Microsoft\.Xbox\.Services|^Xbl[A-Z]\w+$|^XUser[A-Z]\w+$|^XAsync\w+$|xgameruntime|xboxlive\.com)", 0.55, R"([\\/](xsapi|XboxServices)[\\/])", R"(^(Xbl[A-Z]|XUser[A-Z]|XAsync)\w+)" },
    { "breakpad", "Breakpad / Crashpad / Sentry crash reporters", R"(google_breakpad|crashpad|^sentry_\w+$)", 0.8, R"([\\/](breakpad|crashpad|sentry)[\\/])", R"(^(google_breakpad|crashpad|sentry_)\w+)" },
    { "ffmpeg", "FFmpeg libav*", R"(libav(codec|format|util)|libsw(scale|resample)|FFmpeg|^(avcodec|avformat|avutil|swscale)_\w+$)", 0.8, R"([\\/]libav\w*[\\/])", R"(^(avcodec|avformat|avutil|swscale)_\w+)" },
    { "flatbuffers-cap", "FlatBuffers / Cap'n Proto / msgpack", R"(flatbuffers::|capnp::|kj::|msgpack::)", 0.85, R"([\\/](flatbuffers|capnp|msgpack)[\\/])", R"(^(flatbuffers|capnp|msgpack)::)" },
    { "embedded-script", "Mono / V8 / Duktape / QuickJS / AngelScript", R"(^mono_\w+$|libmono|MonoDomain|v8::|duktape|JS_NewRuntime|quickjs|angelscript)", 0.75, R"([\\/](mono|v8|duktape|quickjs|angelscript)[\\/])", R"(^(mono_|duk_|JS_)\w+)" },
    };
    for (auto& r : rs) { Profile p = MkProf(r.n, r.d); Add(p.str, r.str, r.ws); Add(p.path, r.path, 0.9); Add(p.fname, r.fn, 0.85); v.push_back(p); }
}

inline void AddMoreProfiles(std::vector<Profile>& v) { AddRuntimeProfiles(v); AddMiddleware(v); }

} // namespace sdk
