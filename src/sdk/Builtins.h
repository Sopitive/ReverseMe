#pragma once
// sdk/Builtins.h -- the shipped SDK profiles. Generic marker text only (public library banners,
// error messages, source-tree names); a profile is evidence, never a list of addresses.
#include "Builtins2.h"

namespace sdk {


inline std::vector<Profile> BuiltinProfiles() {
    std::vector<Profile> v;
    { Profile p = MkProf("havok", "Havok physics (hk*/hkp* classes, hkClass reflection, havok source paths)");
      Add(p.str, R"(^hk[a-z]?[A-Z][A-Za-z0-9_]{2,}$)", 0.85);                 // a class / type name: hkpShape, hkVector4
      Add(p.str, R"(^hk[a-z]?[A-Z][A-Za-z0-9_]*::)", 0.9);                    // "hkPackfileWriter::" assert prefix
      Add(p.str, R"(\bhk[a-z]?[A-Z][A-Za-z0-9_]+ (is|are|not|cannot|must|failed))", 0.8);
      Add(p.str, R"(^Havok |Havok StackTracer|Havok (Physics|Animation))", 0.8);
      Add(p.str, R"(Havok|havok)", 0.2);                                     // game glue says "havok proxies": not the SDK
      Add(p.str, R"(^HK_[A-Z0-9_]{4,}$)", 0.45);                              // HK_SHAPE_SPHERE style enum names
      Add(p.path, R"([\\/]havok[\\/])", 0.97);
      Add(p.fname, R"(^hk[a-z]?[A-Z])", 0.9);
      p.reflect = "hkclass"; v.push_back(p); }
    { Profile p = MkProf("fmod", "FMOD audio engine (FMOD_* errors, fmod source paths)");
      Add(p.str, R"(^FMOD_[A-Z0-9_]+$)", 0.8); Add(p.str, R"(FMOD (Sound System|Ex|Studio)|fmod_(error|ex)\b|Firelight Technologies)", 0.9);
      Add(p.str, R"(^FMOD::)", 0.9); Add(p.path, R"([\\/]fmod[\\/])", 0.9); Add(p.fname, R"(^(FMOD|fmod)_)", 0.9); v.push_back(p); }
    { Profile p = MkProf("zlib", "zlib deflate/inflate (inflate/deflate banners, error texts)");
      Add(p.str, R"(inflate [0-9.]+ Copyright 1995-)", 0.98); Add(p.str, R"(deflate [0-9.]+ Copyright 1995-)", 0.98);
      Add(p.str, R"(^(incorrect header check|invalid stored block lengths|invalid distance too far back|unknown compression method|incorrect data check|invalid block type|too many length or distance symbols|invalid code lengths set|invalid bit length repeat|incompatible version|buffer error|insufficient memory)$)", 0.55);
      Add(p.str, R"(need dictionary.*stream end|insufficient memory.*buffer error.*incompatible version|incorrect header check.*invalid stored block lengths)", 0.95);   // z_errmsg / the inflate error table reached as one record
      Add(p.str, R"(^(incompatible version|invalid bit length repeat|need dictionary)$)", 0.5); p.fprint = "zlib";
      Add(p.str, R"(Jean-loup Gailly|Mark Adler)", 0.9); Add(p.path, R"([\\/]zlib[\\/])", 0.9);
      Add(p.fname, R"(^(inflate|deflate|zlib_|adler32|crc32_z)\w*$)", 0.8); v.push_back(p); }
    { Profile p = MkProf("lua", "Lua interpreter (lua_*/luaL_*, Lua banners and error texts)");
      Add(p.str, R"(\$Lua(Version)?: |Lua 5\.[0-9]|LUA_PATH|LUA_INIT)", 0.95); Add(p.str, R"(attempt to (call|index|perform arithmetic on|concatenate|compare) )", 0.7);
      Add(p.str, R"(^(luaL_|lua_|luaopen_)\w+)", 0.8); Add(p.str, R"(^(_ENV|__index|__newindex|__gc|__mode|__metatable|__tostring)$)", 0.35);
      Add(p.path, R"([\\/]lua[\\/]|[\\/]ltable\.c|[\\/]lvm\.c)", 0.9); Add(p.fname, R"(^lua[L_]\w+)", 0.9); v.push_back(p); }
    { Profile p = MkProf("libpng", "libpng PNG codec");
      Add(p.str, R"(libpng version|Not a PNG file|png_|PNG (signature|unknown|error|warning)|IHDR: )", 0.85);
      Add(p.str, R"(^(IHDR|IDAT|PLTE|IEND|tRNS|gAMA)$)", 0.3); Add(p.path, R"([\\/]libpng[\\/]|[\\/]png(read|write|rutil|mem|set|get|rtran|wtran|error)\.c)", 0.9);
      Add(p.fname, R"(^png_\w+)", 0.9); v.push_back(p); }
    { Profile p = MkProf("libjpeg", "IJG libjpeg / libjpeg-turbo");
      Add(p.str, R"(Corrupt JPEG data|Premature end of JPEG file|Unsupported JPEG|JFIF|Independent JPEG Group|libjpeg|Bogus (Huffman|marker))", 0.85);
      Add(p.str, R"(Copyright \(C\) 19[0-9][0-9]|20[0-9][0-9], Thomas G\. Lane|Wrong JPEG library version|^[0-9] +[0-9]{1,2}-[A-Z][a-z]{2}-(19|20)[0-9]{2}$)", 0.9);
      Add(p.str, R"(Bogus (message|DQT|DHT|buffer)|(Huffman|Quantization) table 0x%02x was not defined|Invalid JPEG file structure|Not a JPEG file: starts with|JPEG parameter struct mismatch|Application transferred too (few|many) scanlines|Maximum supported image dimension|Unsupported marker type|Caution: quantization tables are too coarse)", 0.85);
      Add(p.path, R"([\\/](libjpeg[-.\w]*|jpeg-?[0-9][-.\w]*|jpegsrc)[\\/]|[\\/]j(d|c)(marker|huff|coefct|master|main|apimin|apistd|dctmgr|color|sample|merge|phuff|input|trans|param|init|prepct|mainct|arith|saveopts)\.c)", 0.9);
      Add(p.fname, R"(^(jinit_\w+|jsimd_\w+|jdiv_round_up|jround_up|jcopy_(sample|block)_rows|jzero_far|jpeg_(Create(Compress|Decompress)|destroy\w*|abort\w*|finish_\w+|read_\w+|write_\w+|start_\w+|stdio_\w+|mem_\w+|std_\w+|set_\w+|suppress_\w+|add_quant_table|alloc_\w+|resync_to_restart|save_markers|calc_output_dimensions|consume_input|natural_order|idct_\w+|fdct_\w+|make_\w+|gen_optimal_table|fill_bit_buffer|huff_\w+|input_complete|has_multiple_scans|default_\w+|simple_progression|new_colormap|copy_critical_parameters|c_\w+|d_\w+|zigzag_order|get_small|get_large|free_small|free_large|mem_init|mem_term|open_backing_store|init_memory_mgr))$)", 0.9);
      p.fprint = "libjpeg"; v.push_back(p); }
    { Profile p = MkProf("bink", "RAD Game Tools Bink / Miles / Smacker");
      Add(p.str, R"(Bink|BINK|Smacker|RAD Game Tools|Miles Sound System|Miles Fast 2D)", 0.85);
      Add(p.path, R"([\\/](rad|bink|miles)[\\/])", 0.8); Add(p.fname, R"(^(Bink[A-Z]|AIL_|MSS_)\w*)", 0.9); v.push_back(p); }
    { Profile p = MkProf("openssl", "OpenSSL / LibreSSL (crypto/ssl source paths, ERR strings, EVP/BN names)");
      Add(p.path, R"((^|[\\/])(crypto|ssl)[\\/][A-Za-z0-9_\\/]+\.c$)", 0.95);
      Add(p.str, R"(OpenSSL [0-9]|openssl|^(EVP|BN|RSA|EC|X509|ASN1|SSL|BIO|PEM|OBJ|CRYPTO|DSA|DH)_[A-Za-z0-9_]{3,}$)", 0.8);
      Add(p.str, R"(^(error:%08lX|e_os\.h|SSLv3|TLSv1[.0-9]*|TLS_method)$)", 0.5); Add(p.fname, R"(^(EVP|BN|RSA|ASN1|X509|SSL|BIO|OPENSSL|CRYPTO)_)", 0.9); v.push_back(p); }
    { Profile p = MkProf("scaleform", "Scaleform GFx UI middleware");
      Add(p.str, R"(Scaleform|GFx|GFC_|GFxPlayer)", 0.9); Add(p.path, R"([\\/](scaleform|gfx)[\\/])", 0.9); Add(p.fname, R"(^(GFx|Scaleform)\w+)", 0.9); v.push_back(p); }
    { Profile p = MkProf("wwise", "Audiokinetic Wwise sound engine");
      Add(p.str, R"(Wwise|Audiokinetic|^AK::|AkSoundEngine|^Ak[A-Z]\w{3,}$)", 0.85); Add(p.path, R"([\\/](AK|wwise)[\\/])", 0.85); Add(p.fname, R"(^(AK|Ak)[A-Z]\w+)", 0.85); v.push_back(p); }
    { Profile p = MkProf("vorbis", "Xiph libvorbis / libogg / opus");
      Add(p.str, R"(Xiph\.Org|vorbis|OggS|libvorbis|libopus|opus_|ov_)", 0.7); Add(p.fname, R"(^(vorbis|ogg|opus|ov)_\w+)", 0.9); v.push_back(p); }
    { Profile p = MkProf("freetype", "FreeType font rasteriser");
      Add(p.str, R"(FreeType|FT_[A-Z]\w+|ttf|glyf|cmap)", 0.5); Add(p.path, R"([\\/]freetype[\\/])", 0.95); Add(p.fname, R"(^(FT|TT|T1|CFF|PS)_\w+)", 0.85); v.push_back(p); }
    { Profile p = MkProf("sqlite", "SQLite");
      Add(p.str, R"(sqlite3?_|SQLite format 3|database is locked|no such table|SQLITE_)", 0.8); Add(p.fname, R"(^sqlite3\w*)", 0.95); v.push_back(p); }
    { Profile p = MkProf("curl", "libcurl");
      Add(p.str, R"(libcurl|Curl_|curl_(easy|multi|global)|CURLE_)", 0.9); Add(p.fname, R"(^(curl_|Curl_)\w+)", 0.95); v.push_back(p); }
    { Profile p = MkProf("lz-codecs", "LZ4 / zstd / lzma / snappy / miniz");
      Add(p.str, R"(^(ZSTD_|LZ4_|LZ4F_|lzma_|LZMA_|XZ_)\w+|LZMA SDK|zstd|miniz)", 0.85); Add(p.fname, R"(^(ZSTD|LZ4|lzma|LzmaDec|Lzma2|XXH)_?\w*)", 0.9); v.push_back(p); }
    { Profile p = MkProf("expat-xml", "expat / tinyxml / pugixml");
      Add(p.str, R"(XML_\w+|expat|tinyxml|pugixml|not well-formed \(invalid token\)|unclosed token)", 0.7); Add(p.fname, R"(^(XML_|TiXml|pugi)\w+)", 0.9); v.push_back(p); }
    { Profile p = MkProf("protobuf", "Google protobuf");
      Add(p.str, R"(google\.protobuf|libprotobuf|protobuf)", 0.9); Add(p.path, R"([\\/]google[\\/]protobuf[\\/])", 0.97); Add(p.fname, R"(^google::protobuf)", 0.9); v.push_back(p); }
    { Profile p = MkProf("boost", "Boost libraries");
      Add(p.str, R"(boost::|boost/|Boost\.|BOOST_)", 0.85); Add(p.path, R"([\\/]boost[\\/])", 0.95); Add(p.fname, R"(^boost::)", 0.9); v.push_back(p); }
    { Profile p = MkProf("tbb", "Intel TBB / OpenMP runtime");
      Add(p.str, R"(tbb::|oneTBB|TBB_|libgomp|vcomp|KMP_)", 0.8); Add(p.path, R"([\\/]tbb[\\/])", 0.9); v.push_back(p); }
    AddMoreProfiles(v);
    return v;
}

inline const Profile* FindProfile(const std::vector<Profile>& v, const std::string& name) {
    for (auto& p : v) if (p.name == name) return &p;
    return nullptr;
}

} // namespace sdk
